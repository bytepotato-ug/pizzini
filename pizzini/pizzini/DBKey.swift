import CryptoKit
import Foundation
import os
import PizziniCryptoCore
import PizziniDB
import Security

/// At-rest key derivation log channel. Console.app filter:
/// `subsystem:app.pizzini category:dbkey`. The messages emitted
/// here are static strings (no sensitive interpolation) because
/// anything covering the actual key material or Argon2id output
/// would be a leak — we only log policy decisions ("params below
/// floor", etc.).
private let dbKeyLog = Logger(subsystem: "app.pizzini", category: "dbkey")

/// Derives the SQLCipher database key.
///
/// Threefold chain, in order:
///
/// 1. **Secure Enclave wrap.** A 32-byte random `seed` is generated on
///    first launch and encrypted to a SE-resident P-256 key whose
///    private half never leaves the chip. On iOS 26 / macOS 26 and later
///    the wrap is HYBRID (`DBKeyHybridWrap`, format v2): the seed is
///    encrypted under a key derived from BOTH a P-256 ECDH secret and a
///    Secure Enclave ML-KEM-1024 secret, so a quantum break of P-256
///    alone does not open it. Older OS versions keep the P-256-only ECIES
///    wrap; an existing legacy wrap is rewrapped on the first launch of a
///    capable OS (`DBKeyWrapManager.migrateToHybridBestEffort`). The
///    ciphertext lives in Keychain under `Self.wrapAccount`; the SE key
///    handles live under `Self.enclaveTag` (P-256) and
///    `Self.kemAccount` (ML-KEM). All are tagged
///    `AfterFirstUnlockThisDeviceOnly` because the main app opens its
///    database during a background refresh while the phone is locked.
///    The notification service extension is not the reason: it never
///    reads the Keychain. Nothing here is bound to the app code or to
///    biometry, so the chain is readable after the first unlock.
///
/// 2. **Argon2id stretch.** The unwrapped seed is mixed with a
///    Keychain-resident `salt` (32 random bytes) under Argon2id with
///    the production parameter set (M=64 MiB, T=3, P=1 — ~250 ms on
///    iPhone 12 / ~80 ms on iPhone 15 Pro). Parameters are recorded
///    in Keychain too so a future hardware-aware bump can re-derive
///    and `PRAGMA rekey` without losing what the old DB was keyed
///    with.
///
/// 3. **SQLCipher key.** The 32-byte Argon2id output is the raw
///    SQLCipher key, fed to the DB via `PRAGMA key = "x'<hex>'"`
///    inside `PizziniDB.Database`.
///
/// Erasure path (used by the future duress-passphrase task):
///   delete `wrapAccount` and `enclaveTag` from Keychain + `unlink`
///   the database file. The seed is unrecoverable without the SE
///   key; the SE key is unrecoverable without the Keychain handle.
enum DBKey {
    enum DBKeyError: Error {
        case enclaveUnavailable(OSStatus)
        case wrapFailed
        case unwrapFailed
        case keychainWriteFailed
        case missingMaterial
        /// A Keychain row could not be read (not: is not there). Nothing was created or changed.
        case keychainUnavailable(OSStatus)
    }

    /// Keychain account for the SE-wrapped seed ciphertext. Distinct
    /// from the legacy `device-store` / `app-state` / `outbox` slots
    /// so a `Storage.resetEverything` doesn't blow away the wrap by
    /// accident.
    static let wrapAccount = "db-key-wrap"
    /// Keychain account for the opaque handle (`dataRepresentation`) of the
    /// Secure Enclave ML-KEM-1024 key used by the hybrid seed wrap (format
    /// v2, `DBKeyHybridWrap`). Absent while the wrap is still the legacy
    /// P-256-only ECIES item. The handle is useless off this device.
    static let kemAccount = "db-key-wrap-kem"
    /// Keychain account for the per-install Argon2id salt.
    static let saltAccount = "db-kdf-salt"
    /// Staging slot for the at-rest key rotation. `rotateKeyMaterial`
    /// writes the new salt here BEFORE `db.rekey`, so a crash between
    /// the rekey and the promotion of the new salt to `saltAccount`
    /// is recoverable: `bootstrap`'s `deriveKey` retries under the
    /// staged salt before giving up. Cleared once the salt is
    /// promoted, and on `eraseKeyMaterial`.
    static let stagedSaltAccount = "db-kdf-salt-staged"
    /// Keychain account for the JSON-encoded Argon2id parameters
    /// (memoryKiB, timeIterations, parallelism). Stored in a
    /// separate slot from the salt so a parameter rotation doesn't
    /// require a salt rotation.
    static let paramsAccount = "db-kdf-params"
    /// Application tag for the SE-resident P-256 wrapping key.
    static let enclaveTag = "app.pizzini.db-wrap-key".data(using: .utf8)!
    /// Wall-clock (epoch seconds, big-endian u64) of the
    /// last at-rest-key rotation. Read on launch to decide whether
    /// `rotationDue` should fire; written by `rotateKeyMaterial`.
    /// Missing slot is treated as "rotate immediately" — the first
    /// post-install launch performs an initial rotation so the salt
    /// that ships in the first DB write is independent of any
    /// material reachable to an attacker who exfiltrated the
    /// pre-install Keychain (e.g. a profile-installed enterprise
    /// app sharing the access group).
    static let lastRotationAccount = "db-key-last-rotation"
    /// How often the at-rest key is rotated. Default 7 days
    /// balances "wall of forgotten plaintext recovers in ~52
    /// per-year" against the ~250 ms Argon2id + a one-time VACUUM
    /// cost the user pays on the first launch each week.
    static let rotationInterval: TimeInterval = 7 * 24 * 60 * 60

    /// Codable shape persisted under `paramsAccount`.
    struct StoredParams: Codable {
        let memoryKiB: UInt32
        let timeIterations: UInt32
        let parallelism: UInt32
    }

    /// Derive the 32-byte database key. Creates the SE key + seed +
    /// salt on first call; reuses them on every subsequent call.
    /// `params` defaults to the production preset; callers that need
    /// fast tests (or run inside CI where 250 ms × every-test would
    /// be noticeable) pass a smaller preset via `Argon2id.Params`.
    static func deriveKey(
        params: Argon2id.Params = .production,
        persistParams: Bool = true,
    ) throws -> Data {
        var seed = try unwrapOrCreateSeed()
        defer {
            // PZ-M9: the unwrapped seed plaintext is no longer needed
            // once Argon2id has consumed it. Wipe our copy here rather
            // than waiting for ARC, which may not run until the next
            // autorelease pool drain and leaves the bytes in heap
            // memory until then. The returned DB key is a separate
            // buffer; its caller (SQLiteStorage.bootstrap) is
            // responsible for wiping it after handing it to
            // `Database(rawKey:)`.
            seed.withUnsafeMutableBytes { ptr in
                if let base = ptr.baseAddress {
                    _ = memset(base, 0, ptr.count)
                }
            }
        }
        let salt = try loadOrCreateSalt()
        let key = try Argon2id.derive(
            passphrase: seed,
            salt: salt,
            params: params,
            outputLength: 32,
        )
        if persistParams {
            try persistParamsIfMissing(params)
        }
        return key
    }

    /// Wipe the wrap + salt + params slots. Combined with `unlink` of
    /// the database file this is the cryptographic-erasure primitive
    /// for the duress-passphrase flow.
    ///
    /// The wrap row is plain-deleted first (a single atomic Keychain
    /// op — see the body comment); the remaining rows are deleted
    /// after a best-effort overwrite (see `secureDeleteKeychainSlot`).
    /// The SE key itself cannot leak
    /// its private half (the chip's attestation guarantees that), so a
    /// plain delete of its handle is sufficient — but the delete can
    /// still fail (`errSecInteractionNotAllowed` while the device is
    /// locked-after-first-unlock, key in use), so its status is checked.
    ///
    /// Returns `true` only if every key-material delete is confirmed.
    /// The duress path uses the return value to decide whether the
    /// wipe genuinely completed — it must not report a completed wipe
    /// while a usable decryption path survives.
    @discardableResult
    static func eraseKeyMaterial() -> Bool {
        var ok = true
        // The wrap row is what `isInitialized` (and therefore the
        // bootstrap orphan check) gates on. Delete it with a plain,
        // single Keychain op FIRST — before any overwrite-then-delete
        // on the other slots — so a force-quit can never catch the
        // wrap row present-but-overwritten-with-noise. That
        // intermediate state still reads as `isInitialized == true`,
        // which would defeat the orphan check and leave a duress-wiped
        // device showing an error banner behind a passcode gate
        // instead of a clean fresh-install surface. A plain
        // `SecItemDelete` flips `isInitialized` false atomically;
        // re-introducing that window for the sake of a best-effort
        // overwrite (see `secureDeleteKeychainSlot`) is not worth it.
        ok = Keychain.delete(account: wrapAccount) && ok
        // The counter of the rollback guard belongs to the database that is going away; a fresh database starts its own.
        KeychainRollbackCounter.erase()
        // The ML-KEM handle: without it a hybrid wrap cannot be opened.
        ok = secureDeleteKeychainSlot(account: kemAccount) && ok
        ok = secureDeleteKeychainSlot(account: saltAccount) && ok
        ok = secureDeleteKeychainSlot(account: paramsAccount) && ok
        // The rotation timestamp lives in Keychain too — if
        // we left it around, a future reinstall would inherit a
        // stale "last rotated" mark and the first-launch initial
        // rotation would be skipped. Drop the slot here so reinstall
        // = fresh rotation cycle.
        ok = secureDeleteKeychainSlot(account: lastRotationAccount) && ok
        // Staging slot for the crash-atomic rekey (see
        // `rotateKeyMaterial`). If a rotation was interrupted before
        // the staged salt was promoted, the slot is still on disk and
        // must go too.
        ok = secureDeleteKeychainSlot(account: stagedSaltAccount) && ok
        ok = deleteEnclaveKey() && ok
        return ok
    }

    /// Best-effort overwrite of a Keychain row with same-sized random
    /// bytes, then delete it. Used by `eraseKeyMaterial` (duress flow)
    /// and by the AppPasscode slot teardown.
    ///
    /// The overwrite is a best-effort hardening step, not a guarantee:
    /// `keychain-2.db` sits on a wear-levelled copy-on-write filesystem
    /// and iOS does not promise that overwriting a row's value rewrites
    /// the prior ciphertext page rather than allocating a fresh one.
    /// The actual at-rest protection is the iOS class-key model — the
    /// row's ciphertext is itself class-key-encrypted. The unlink
    /// (`SecItemDelete`) is the load-bearing step; its status is the
    /// return value.
    @discardableResult
    private static func secureDeleteKeychainSlot(account: String) -> Bool {
        // Best effort: the delete below is what counts, so an unreadable row is simply deleted without the overwrite.
        if let existing = Keychain.lookup(account: account).data {
            var noise = [UInt8](repeating: 0, count: max(existing.count, 16))
            let rc = SecRandomCopyBytes(kSecRandomDefault, noise.count, &noise)
            if rc == errSecSuccess {
                _ = Keychain.write(Data(noise), account: account)
            }
        }
        return Keychain.delete(account: account)
    }

    /// Convenience: True iff the SE-wrap exists. Used by the
    /// migration runner to tell "first launch with SQLCipher" from
    /// "ordinary re-launch".
    static var isInitialized: Bool { keyMaterialState == .present }

    /// What the Keychain says about the database key material. Anything that
    /// deletes or creates because key material is missing must act on
    /// `.absent` only: `.unavailable` means a row could not be read (for
    /// example before the first unlock after a restart), not that it is gone.
    enum KeyMaterialState: Equatable {
        /// The wrap row and the salt row are both there.
        case present
        /// Definitively not initialized: the wrap row is not found, or it is found and the salt row is not.
        case absent
        /// A lookup that the decision needs was not readable.
        case unavailable(OSStatus)
    }

    static var keyMaterialState: KeyMaterialState { keyMaterialState(lookup: { Keychain.lookup(account: $0) }) }

    static func keyMaterialState(lookup: (String) -> KeychainLookup) -> KeyMaterialState {
        switch lookup(wrapAccount) {
        case .unavailable(let status): return .unavailable(status)
        case .notFound: return .absent
        case .found:
            switch lookup(saltAccount) {
            case .found: return .present
            case .notFound: return .absent
            case .unavailable(let status): return .unavailable(status)
            }
        }
    }

    // MARK: - SE-backed seed wrap

    /// The production wrap manager: Keychain rows, the Secure Enclave
    /// P-256 key, and the Secure Enclave ML-KEM-1024 factory where the OS
    /// has one (iOS 26 / macOS 26). Below that the factory is nil and the
    /// manager keeps the P-256-only ECIES wrap, exactly as before.
    nonisolated static func wrapManager() -> DBKeyWrapManager {
        var factory: DBKeyKEMFactory?
        if #available(iOS 26.0, macOS 26.0, *) {
            factory = SecureEnclaveMLKEM1024Factory()
        }
        return DBKeyWrapManager(
            store: KeychainItemStore(),
            wrapAccount: wrapAccount,
            kemAccount: kemAccount,
            p256: enclavePrivateKey,
            kemFactory: factory,
            failures: hybridFailures,
        )
    }

    /// Last reason the hybrid wrap could not be set up in this process.
    static let hybridFailures = HybridFailureLog()

    /// Which format the seed wrap currently has. For diagnostics and tests.
    static var wrapFormat: DBKeyWrapManager.Format { wrapManager().format() }

    /// What the settings screen shows about the stored key's protection.
    static var wrapStatus: WrapStatus { wrapManager().status() }

    nonisolated static func unwrapOrCreateSeed() throws -> Data {
        // PZ-M9: the returned seed is wiped by the caller (`deriveKey`).
        try wrapManager().unwrapOrCreateSeed()
    }

    /// Domain separation for the attachment sealing key. The version is part
    /// of the string so a later format can derive an unrelated key.
    nonisolated static let attachmentSealingInfo = "pizzini.attachment-seal.v1"

    /// The key that seals attachment files on disk. It comes from the same
    /// seed as the database key, so the wipe (which deletes the wrap row the
    /// seed is recovered from, see `eraseKeyMaterial`) makes every sealed file
    /// unreadable in one step. The seed does not change when the at-rest key
    /// is rotated (only the salt does), so files stay readable across weekly
    /// rotations. `wrap` is a seam for tests.
    nonisolated static func deriveAttachmentSealingKey(
        wrap: DBKeyWrapManager = wrapManager(),
    ) throws -> SymmetricKey {
        var seed = try wrap.unwrapOrCreateSeed()
        defer {
            // The plaintext seed is only needed for the one derivation.
            seed.withUnsafeMutableBytes { ptr in
                if let base = ptr.baseAddress {
                    _ = memset(base, 0, ptr.count)
                }
            }
        }
        return attachmentSealingKey(fromSeed: seed)
    }

    /// Pure derivation step: HKDF-SHA256 over the seed, empty salt, fixed info.
    nonisolated static func attachmentSealingKey(fromSeed seed: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: seed),
            salt: Data(),
            info: Data(attachmentSealingInfo.utf8),
            outputByteCount: 32,
        )
    }

    private static func enclavePrivateKey() throws -> SecKey {
        let query: [String: Any] = [
            kSecClass as String:                kSecClassKey,
            kSecAttrApplicationTag as String:   enclaveTag,
            kSecAttrKeyType as String:          kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String:            true,
            // macOS: look in the data-protection keychain, where the
            // Secure Enclave key lives (no-op set on iOS).
        ].merging(Keychain.platformAttributes) { current, _ in current }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let item {
            return (item as! SecKey)
        }
        if status == errSecItemNotFound {
            return try createEnclaveKey()
        }
        throw DBKeyError.enclaveUnavailable(status)
    }

    private static func enclavePublicKey() throws -> SecKey {
        let priv = try enclavePrivateKey()
        guard let pub = SecKeyCopyPublicKey(priv) else {
            throw DBKeyError.enclaveUnavailable(errSecInternalError)
        }
        return pub
    }

    private static func createEnclaveKey() throws -> SecKey {
        // Access control:
        //   - `.privateKeyUsage`     allow the SE key to participate
        //                            in `SecKeyCreateDecryptedData`.
        //   - accessibility tier: after first unlock, this device
        //     only, because the main app's background refresh
        //     opens the database while the phone is locked. A
        //     stricter tier (e.g. `.devicePasscode`, or
        //     when-unlocked) would make that refresh wait for the
        //     next unlock. The notification service extension does
        //     not read the Keychain and plays no part in this.
        var acError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            .privateKeyUsage,
            &acError,
        ) else {
            throw DBKeyError.enclaveUnavailable(errSecInternalError)
        }

        let attrs: [String: Any] = [
            kSecAttrKeyType as String:           kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String:     256,
            // `kSecAttrTokenIDSecureEnclave` is what makes this an
            // SE-resident key. Without it we'd get a software ECC
            // key, defeating the hardware-binding goal.
            kSecAttrTokenID as String:           kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String:       true,
                kSecAttrApplicationTag as String:    enclaveTag,
                kSecAttrAccessControl as String:     access,
            ],
            // macOS: without this flag the key would be created in the
            // legacy file-based keychain, which does not honour the
            // accessibility class above (no-op on iOS).
        ].merging(Keychain.platformAttributes) { current, _ in current }

        var cfError: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &cfError) else {
            throw DBKeyError.enclaveUnavailable(errSecInternalError)
        }
        return key
    }

    /// Delete the SE-resident wrapping key handle. Returns `true` only
    /// if the delete is confirmed — `errSecItemNotFound` counts as
    /// confirmed-gone. A failure here (e.g. `errSecInteractionNotAllowed`
    /// when the device is locked-after-first-unlock) leaves a usable SE
    /// key behind; the caller (`eraseKeyMaterial`) propagates that so
    /// the duress flow never reports a wipe it did not actually finish.
    @discardableResult
    private static func deleteEnclaveKey() -> Bool {
        let query: [String: Any] = [
            kSecClass as String:               kSecClassKey,
            kSecAttrApplicationTag as String:  enclaveTag,
            kSecAttrKeyType as String:         kSecAttrKeyTypeECSECPrimeRandom,
        ].merging(Keychain.platformAttributes) { current, _ in current }
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    // MARK: - Salt + params

    private static func loadOrCreateSalt() throws -> Data {
        // A salt that cannot be read must not be replaced: the new one would
        // make every key derived so far (and the database it keys) unreachable.
        switch Keychain.lookup(account: saltAccount) {
        case .found(let salt) where salt.count >= 16: return salt
        case .unavailable(let status): throw DBKeyError.keychainUnavailable(status)
        case .found, .notFound: break
        }
        var bytes = [UInt8](repeating: 0, count: 32)
        let rc = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard rc == errSecSuccess else {
            throw DBKeyError.wrapFailed
        }
        let salt = Data(bytes)
        guard Keychain.write(salt, account: saltAccount) else {
            throw DBKeyError.keychainWriteFailed
        }
        return salt
    }

    private static func persistParamsIfMissing(_ params: Argon2id.Params) throws {
        switch Keychain.lookup(account: paramsAccount) {
        case .found: return
        case .unavailable(let status): throw DBKeyError.keychainUnavailable(status)
        case .notFound: break
        }
        let stored = StoredParams(
            memoryKiB: params.memoryKiB,
            timeIterations: params.timeIterations,
            parallelism: params.parallelism,
        )
        let data = try JSONEncoder().encode(stored)
        guard Keychain.write(data, account: paramsAccount) else {
            throw DBKeyError.keychainWriteFailed
        }
    }

    /// Every Argon2id preset a Pizzini build has ever keyed a
    /// database under. The persisted `db-kdf-params` Keychain row is
    /// attacker-reachable (a profile-installed enterprise app sharing
    /// an access group, a Cellebrite staging attack), so it is
    /// advisory, not authoritative — the set of parameters the code
    /// will actually key a DB under must be this small, code-defined,
    /// audit-visible list, not "anything above a floor."
    ///
    /// Only `.production` has ever shipped. If a future hardware-aware
    /// tuning bump lands, its preset is appended here (and `bootstrap`
    /// gains it as a `keyingFailed` fallback automatically — see
    /// `historicallyShippedParams`).
    static let acceptedParamPresets: [Argon2id.Params] = [.production]

    /// Presets a `keyingFailed` open should retry under, in order.
    /// `bootstrap` walks this list when the stored-params-derived key
    /// does not open the on-disk DB — the DB could legitimately have
    /// been keyed under any preset this code has shipped, and the
    /// (mutable, attacker-reachable) params row is not authoritative
    /// enough to brick the store over.
    static let historicallyShippedParams: [Argon2id.Params] = [.production]

    /// Restore the Argon2id parameters under which this database was
    /// last keyed. Returns the production preset if no params row
    /// exists (first install path) — that's also what got written.
    ///
    /// **Validation against tampered params.** A Keychain row written
    /// before first launch by another process could plant weakened
    /// parameters; Pizzini would then mint the DB key under them and
    /// an offline Argon2id grind becomes feasible against a captured
    /// extraction. The gate below is an exact-match allowlist: the
    /// stored params must equal one of `acceptedParamPresets` (today,
    /// only `.production`) or they are treated as tampered and
    /// `.production` is used instead. An open `>=` floor would let an
    /// attacker key the DB at any work factor above the floor — half
    /// production, say — which is still pure attack surface until a
    /// hardware-aware lowering path actually ships. The legitimate use
    /// case for non-production params is unit tests, which use
    /// `Argon2id.Params` directly rather than the Keychain round-trip.
    static func loadStoredParams() -> Argon2id.Params {
        guard
            // Unreadable falls back to the production preset, the only one accepted anyway, and nothing is written.
            let data = Keychain.lookup(account: paramsAccount).data,
            let stored = try? JSONDecoder().decode(StoredParams.self, from: data)
        else {
            return .production
        }
        let params = Argon2id.Params(
            memoryKiB: stored.memoryKiB,
            timeIterations: stored.timeIterations,
            parallelism: stored.parallelism,
        )
        if paramsFailMinimumStrength(params) {
            dbKeyLog.notice("stored Argon2id params not an accepted preset — using production")
            return .production
        }
        return params
    }

    /// True if stored params are NOT one of `acceptedParamPresets`.
    /// The set of KDF parameters the code will key a database under
    /// is a small, code-defined, audit-visible set — not "anything
    /// above an arbitrary floor." Internal (not private) so tests can
    /// pin the allowlist — see `DBKeyParamsFloorTests`.
    static func paramsFailMinimumStrength(_ p: Argon2id.Params) -> Bool {
        !acceptedParamPresets.contains(p)
    }

    // MARK: - Timed at-rest key rotation

    /// True iff the at-rest key has not been rotated within
    /// `rotationInterval`. The first post-install launch always
    /// returns true (no slot present → treat as "due"), giving
    /// the user a fresh salt that's not reachable to any
    /// pre-install Keychain reader.
    static func rotationDue(now: Date = Date()) -> Bool {
        let bytes: Data
        switch Keychain.lookup(account: lastRotationAccount) {
        case .found(let d) where d.count == MemoryLayout<UInt64>.size: bytes = d
        // Not readable now: do not start a rotation that cannot write its staging rows either.
        case .unavailable: return false
        case .found, .notFound: return true
        }
        let epoch = bytes.withUnsafeBytes { raw -> UInt64 in
            let beValue = raw.loadUnaligned(as: UInt64.self)
            return UInt64(bigEndian: beValue)
        }
        let last = Date(timeIntervalSince1970: TimeInterval(epoch))
        return now.timeIntervalSince(last) >= rotationInterval
    }

    /// Run a full at-rest key rotation against the already-open
    /// `db`. The caller owns the live DB connection (so we don't
    /// open + close + re-open here, which would require the host
    /// to thread a fresh handle through the entire app). Steps:
    ///
    ///   1. Derive a fresh 32-byte key from a brand-new salt
    ///      (existing SE-wrapped seed; existing Argon2id params).
    ///   2. Stage the new salt to `stagedSaltAccount` BEFORE the
    ///      rekey, so a crash after the rekey can still recover the
    ///      key that opens the on-disk DB.
    ///   3. `sqlite3_rekey_v2` to re-encrypt every page under the
    ///      new key.
    ///   4. `VACUUM` to rewrite the entire file, purging any
    ///      orphaned plaintext-shaped bytes the rekey alone left
    ///      behind (SQLite doesn't reclaim freelist pages without
    ///      vacuum; a wiped page on disk under the old key is
    ///      still recoverable forensically until those bytes are
    ///      overwritten).
    ///   5. Promote the staged salt to `saltAccount` and write a
    ///      fresh rotation timestamp, then clear the staging slot.
    ///   6. Return the new key so the caller can keep it in
    ///      memory for the rest of the session.
    ///
    /// **Crash-atomicity.** The staged salt is written before the
    /// rekey, so at no instant does the persisted material fail to
    /// derive a key that opens the on-disk DB:
    ///   - Crash before rekey: `saltAccount` still derives the live
    ///     key; the orphan staged salt is ignored on next launch.
    ///   - Crash between rekey and salt promotion: `saltAccount`
    ///     derives the OLD key, but `stagedSaltAccount` derives the
    ///     NEW key — `bootstrap` tries the staged salt as a fallback
    ///     (`deriveKey(useStagedSalt:)`) and recovers the DB without
    ///     data loss.
    ///   - Crash after promotion: the next launch re-rotates
    ///     (timestamp not yet written) — wasteful but safe.
    static func rotateKeyMaterial(
        liveDB db: Database,
        params: Argon2id.Params = DBKey.loadStoredParams(),
        now: Date = Date(),
    ) throws -> Data {
        let seed = try unwrapOrCreateSeed()

        // Step 1: fresh salt + fresh derivation.
        var saltBytes = [UInt8](repeating: 0, count: 32)
        let saltRC = SecRandomCopyBytes(kSecRandomDefault, saltBytes.count, &saltBytes)
        guard saltRC == errSecSuccess else { throw DBKeyError.wrapFailed }
        let newSalt = Data(saltBytes)
        let newKey = try Argon2id.derive(
            passphrase: seed,
            salt: newSalt,
            params: params,
            outputLength: 32,
        )

        // Step 2: stage the new salt BEFORE the rekey. This is the
        // crash-atomicity hook — if the process dies after the rekey
        // but before the salt is promoted, `bootstrap` can still
        // recover the DB from this staged copy.
        guard Keychain.write(newSalt, account: stagedSaltAccount) else {
            throw DBKeyError.keychainWriteFailed
        }

        // Step 3: SQLCipher rekey. Throws on failure; DB stays
        // openable under the old key in that case (the staged salt
        // is then a harmless orphan the next launch ignores).
        try db.rekey(newRawKey: newKey)

        // Step 4: vacuum. Releases freelist pages back as
        // ciphertext-under-the-new-key bytes; before this call
        // the old plaintext-on-disk pattern can still be
        // reconstructed by a forensic analyst with the
        // pre-rotation key.
        try db.execute("VACUUM;")

        // Step 5: promote the staged salt to the live slot, then the
        // rotation timestamp. A crash AFTER the salt write but before
        // the timestamp write means we'll rotate again on the next
        // launch — wasteful but safe.
        guard Keychain.write(newSalt, account: saltAccount) else {
            throw DBKeyError.keychainWriteFailed
        }
        // Staging slot is now redundant — clear it so a later
        // unrelated crash-recovery doesn't find a stale staged salt.
        Keychain.delete(account: stagedSaltAccount)
        var epochBE = UInt64(now.timeIntervalSince1970).bigEndian
        let stampBytes = withUnsafeBytes(of: &epochBE) { Data($0) }
        guard Keychain.write(stampBytes, account: lastRotationAccount) else {
            throw DBKeyError.keychainWriteFailed
        }

        return newKey
    }

    /// Derive the database key using the *staged* rotation salt
    /// (`stagedSaltAccount`) rather than the live one. Used by
    /// `SQLiteStorage.bootstrap` as the recovery path when a key
    /// derived from `saltAccount` fails the SQLCipher smoke-read —
    /// the symptom of a rotation crash between `db.rekey` and the
    /// salt promotion. Returns nil if no staged salt is present.
    static func deriveKeyWithStagedSalt(params: Argon2id.Params = .production) throws -> Data? {
        let stagedSalt: Data
        switch Keychain.lookup(account: stagedSaltAccount) {
        case .found(let d) where d.count >= 16: stagedSalt = d
        case .unavailable(let status): throw DBKeyError.keychainUnavailable(status)
        case .found, .notFound: return nil
        }
        let seed = try unwrapOrCreateSeed()
        return try Argon2id.derive(
            passphrase: seed,
            salt: stagedSalt,
            params: params,
            outputLength: 32,
        )
    }

    /// Promote the staged rotation salt to the live slot. Called by
    /// `bootstrap` after the staged-salt recovery path succeeds, so
    /// subsequent launches derive the correct key from `saltAccount`
    /// directly. Best-effort: a failure here just means the next
    /// launch repeats the staged-salt recovery.
    static func promoteStagedSalt() {
        guard let stagedSalt = Keychain.lookup(account: stagedSaltAccount).data else { return }
        if Keychain.write(stagedSalt, account: saltAccount) {
            Keychain.delete(account: stagedSaltAccount)
        }
    }
}
