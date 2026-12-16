import Foundation
import PizziniCryptoCore

/// PZ-C7: Keychain-backed persistence for `LockoutState`.
///
/// Stored as a JSON blob in a single Keychain row under
/// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` on iOS (same accessibility
/// as the passcode slots themselves; only the foreground app reads it), so the counter survives an app
/// kill, a force-quit, and a reboot — an attacker can't reset the
/// lockout by closing the app.
///
/// The blob is small and fixed-shape, so a write is constant-time at
/// the Keychain layer across all three verify outcomes (`LockManager`
/// calls `save(...)` once before and once after a verify, regardless of
/// match; see `PasscodeLockoutPolicy.nextState` for the value rule).
enum PasscodeLockoutStore {
    /// Account label for the Keychain row. Distinct from the passcode
    /// slot accounts (`AppPasscode.realSlotAccount`/`duressSlotAccount`)
    /// so a corrupt lockout blob can't be misread as passcode material
    /// or vice versa.
    static let account = "app-passcode-lockout-v1"

    /// What the Keychain row held: a state, or "cannot be read".
    enum Read: Equatable {
        case state(LockoutState)
        /// The row exists but does not decode. Not "zero attempts" either:
        /// the caller treats it as a counter already past the long-pause
        /// threshold, stamped now, so damage costs at most one pause.
        case corrupt
        /// The row could not be read right now (before the first unlock
        /// after a restart, a Keychain daemon that is not ready). The
        /// counter is unknown, so it must not be taken as zero attempts:
        /// that would hand an attacker a fresh budget.
        case unavailable(OSStatus)
    }

    /// Load the persisted state. A missing row (fresh install or after a
    /// reset) reads as `LockoutState.empty`; a row that cannot be read is
    /// `unavailable` and a row that does not decode is `corrupt`, never
    /// "zero attempts".
    static func load(
        lookup: (String) -> KeychainLookup = { Keychain.lookup(account: $0) },
    ) -> Read {
        switch lookup(account) {
        case .notFound:
            return .state(.empty)
        case .unavailable(let status):
            return .unavailable(status)
        case .found(let data):
            guard let decoded = try? JSONDecoder().decode(LockoutState.self, from: data) else {
                return .corrupt
            }
            return .state(decoded)
        }
    }

    /// Persist `state`. Returns `false` on a Keychain write failure; the
    /// caller then refuses the attempt (an attempt that cannot be counted
    /// is not verified).
    @discardableResult
    static func save(_ state: LockoutState) -> Bool {
        guard let data = try? JSONEncoder().encode(state) else {
            return false
        }
        return Keychain.write(data, account: account, accessibility: .foregroundOnly)
    }

    /// Clear the persisted state. Used by the wipe path
    /// (`Storage.eraseAndReinitialize`) so a post-wipe install starts
    /// at zero attempts (per the "post-wipe surface = fresh install"
    /// principle that the duress feature depends on).
    static func reset() {
        _ = Keychain.delete(account: account)
    }
}
