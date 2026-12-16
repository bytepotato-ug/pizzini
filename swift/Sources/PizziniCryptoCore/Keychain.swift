// Production Keychain wrapper for Pizzini's long-term cryptographic state:
// the Secure-Enclave-wrapped DB seed, the Argon2id salt + params, the
// at-rest-key rotation stamp, the real + duress AppPasscode slots, and the
// legacy migration slots. Rows are device-bound (`...ThisDeviceOnly`) and
// default to `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, because the
// main app's background refresh has to open its database while the phone is
// locked. The Notification Service Extension is not the reason: it never
// touches the Keychain. Rows that are only ever read with the app in the
// foreground (the passcode slots, the passcode attempt counter, the backup
// set key and the transfer resume material) opt into
// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` on iOS through
// `Accessibility.foregroundOnly`, so a locked phone does not hand them out.
// `kSecAttrSynchronizable = false` is set EXPLICITLY: the iCloud-mirroring
// posture of sensitive items is asserted in
// code, not inherited from an iOS default that a future edit to this shared
// wrapper (or an OS-version default change) could silently flip for every
// caller at once. SE-resident keys themselves are created directly in
// `DBKey` via `SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave`;
// this wrapper handles the generic-password rows that pair with them.

import Foundation
import Security

/// The three-valued result of reading one row. A caller that derives an
/// action from a missing row (delete, create, "no passcode set", "counter
/// is zero") must act only on `.notFound`. `.unavailable` means the row may
/// well exist but cannot be read right now (device not yet unlocked after
/// a restart, Keychain daemon not ready, decode failure), so it must be
/// treated as "do nothing and retry later", never as absence.
public enum KeychainLookup: Equatable, Sendable {
    case found(Data)
    /// Exactly `errSecItemNotFound`.
    case notFound
    /// Any other status, and a success that carries no data.
    case unavailable(OSStatus)

    /// The bytes of a found row; `nil` for both other cases. Only for
    /// display, diagnostics and best-effort paths that do not decide
    /// anything from a missing row.
    public var data: Data? {
        if case .found(let d) = self { return d }
        return nil
    }
}

public enum Keychain {
    public enum KeychainError: Error, Sendable {
        case unhandled(OSStatus)
    }

    /// When a row may be read. Both classes are device-bound.
    public enum Accessibility: Sendable {
        /// Readable from the first unlock after a restart on, also while the
        /// phone is locked again (background refresh).
        case afterFirstUnlock
        /// Readable only while the device is unlocked.
        case whenUnlocked

        /// For rows that only the foreground app reads. iOS holds them back
        /// while the phone is locked. macOS keeps `afterFirstUnlock`: what the
        /// stricter class means for the Mac data-protection keychain has not
        /// been measured.
        public static var foregroundOnly: Accessibility {
            #if os(iOS)
            return .whenUnlocked
            #else
            return .afterFirstUnlock
            #endif
        }

        var attribute: CFString {
            switch self {
            case .afterFirstUnlock: return kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            case .whenUnlocked: return kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            }
        }
    }

    /// The accessibility class a row is stored under, `nil` when the row is
    /// absent or the attribute cannot be read now.
    public static func accessibility(account: String) -> Accessibility? {
        let query: [String: Any] = [
            kSecClass as String:             kSecClassGenericPassword,
            kSecAttrService as String:       "app.pizzini",
            kSecAttrAccount as String:       account,
            kSecAttrSynchronizable as String: false,
            kSecReturnAttributes as String:  true,
            kSecMatchLimit as String:        kSecMatchLimitOne,
        ].merging(platformAttributes) { current, _ in current }
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let attrs = item as? [String: Any],
              let value = attrs[kSecAttrAccessible as String] as? String else { return nil }
        if value == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String { return .whenUnlocked }
        if value == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String { return .afterFirstUnlock }
        return nil
    }

    /// Extra attributes every Keychain query of this app must carry.
    ///
    /// On macOS, `SecItem*` talks to the legacy file-based login keychain
    /// unless `kSecUseDataProtectionKeychain` is set. That keychain has no
    /// `kSecAttrAccessible` classes, ignores the device-bound,
    /// after-first-unlock posture the rest of this file asserts, and does
    /// not hold Secure Enclave keys with access-control flags. Setting it
    /// puts the Mac on the same data-protection keychain iOS uses, so the
    /// wrapper behaves identically on both. It is not set on iOS, where
    /// the data-protection keychain is the only one (the key is documented
    /// as having no effect there) and the queries stay exactly as they were.
    public static var platformAttributes: [String: Any] {
        #if os(macOS)
        return [kSecUseDataProtectionKeychain as String: true]
        #else
        return [:]
        #endif
    }

    /// `secItemCopy` is the seam for tests: the status paths that need a locked
    /// device cannot be produced on a simulator.
    public static func lookup(
        account: String,
        secItemCopy: (CFDictionary, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus = SecItemCopyMatching,
    ) -> KeychainLookup {
        let query: [String: Any] = [
            kSecClass as String:             kSecClassGenericPassword,
            kSecAttrService as String:       "app.pizzini",
            kSecAttrAccount as String:       account,
            // Match only non-synchronizable items — every item this
            // wrapper writes is `false`, and being explicit keeps a
            // read from ever picking up an iCloud-mirrored row that
            // some other code path (or a restore) introduced.
            kSecAttrSynchronizable as String: false,
            kSecReturnData as String:        true,
            kSecMatchLimit as String:        kSecMatchLimitOne,
        ].merging(platformAttributes) { current, _ in current }
        var item: CFTypeRef?
        let status = secItemCopy(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            if let data = item as? Data { return .found(data) }
            return .unavailable(errSecDecode)
        case errSecItemNotFound:
            return .notFound
        default:
            return .unavailable(status)
        }
    }

    @discardableResult
    public static func write(_ data: Data, account: String, accessibility: Accessibility = .afterFirstUnlock) -> Bool {
        // Upsert: try update first, fall back to add.
        let query: [String: Any] = [
            kSecClass as String:             kSecClassGenericPassword,
            kSecAttrService as String:       "app.pizzini",
            kSecAttrAccount as String:       account,
            // Scope the match to non-synchronizable rows so the
            // update targets the item this wrapper owns.
            kSecAttrSynchronizable as String: false,
        ].merging(platformAttributes) { current, _ in current }
        let updateAttrs: [String: Any] = [
            kSecValueData as String:          data,
            kSecAttrAccessible as String:     accessibility.attribute,
            // Assert "never mirrored to iCloud Keychain" in code, not
            // by relying on the default.
            kSecAttrSynchronizable as String: false,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttrs as CFDictionary)
        if updateStatus == errSecSuccess { return true }

        var addAttrs = query
        addAttrs[kSecValueData as String]      = data
        addAttrs[kSecAttrAccessible as String] = accessibility.attribute
        // `kSecAttrSynchronizable: false` is already in `query`, which
        // `addAttrs` copies — the added item is explicitly local-only.
        let addStatus = SecItemAdd(addAttrs as CFDictionary, nil)
        return addStatus == errSecSuccess
    }

    @discardableResult
    public static func delete(account: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String:             kSecClassGenericPassword,
            kSecAttrService as String:       "app.pizzini",
            kSecAttrAccount as String:       account,
            // `kSecAttrSynchronizableAny` on delete so a row written
            // under EITHER policy is still removable — a wipe must not
            // leave an orphan behind just because some prior build (or
            // a restore) marked the item synchronizable.
            kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
        ].merging(platformAttributes) { current, _ in current }
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}
