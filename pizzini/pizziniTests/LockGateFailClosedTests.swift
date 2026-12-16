import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The app lock must never look "off" because the Keychain could not be read: an unreadable code row or counter row is
/// "unknown", the lock stays closed, and the real answer is taken once the rows can be read.
@MainActor
@Suite("Lock gate fails closed")
struct LockGateFailClosedTests {
    /// A Keychain that answers with scripted lookups per account.
    private final class FakeKeychain {
        var answer: KeychainLookup = .notFound
        var overrides: [String: KeychainLookup] = [:]
        func lookup(_ account: String) -> KeychainLookup { overrides[account] ?? answer }
        /// Lookups only: writes and deletes are swallowed so nothing reaches the real Keychain.
        var ops: AppPasscode.KeychainOps {
            AppPasscode.KeychainOps(lookup: lookup, write: { _, _ in true }, delete: { _ in })
        }
    }

    private final class Knobs {
        var gate: AppPasscode.PasscodeGate = .none
        var biometric = false
        var waiting = false
        var lockout: PasscodeLockoutStore.Read = .state(.empty)
    }

    private func manager(_ knobs: Knobs) -> LockManager {
        LockManager(environment: LockManager.Environment(
            biometricLockEnabled: { knobs.biometric },
            passcodeGate: { knobs.gate },
            storageWaiting: { knobs.waiting },
            lockoutRead: { knobs.lockout },
        ))
    }

    @Test("an unreadable code row is unknown, a definite miss is none, a readable slot is set")
    func gateIsThreeValued() {
        let keychain = FakeKeychain()
        keychain.answer = .unavailable(errSecInteractionNotAllowed)
        #expect(AppPasscode.passcodeGate(ops: keychain.ops) == .unknown)
        keychain.answer = .notFound
        #expect(AppPasscode.passcodeGate(ops: keychain.ops) == .none)
        keychain.overrides[AppPasscode.realSlotAccount] = .found(Data(repeating: 7, count: 64))
        #expect(AppPasscode.passcodeGate(ops: keychain.ops) == .set)
        // One slot set wins over an unreadable sibling; an unreadable legacy row alone is not "none" either.
        keychain.overrides[AppPasscode.duressSlotAccount] = .unavailable(errSecInteractionNotAllowed)
        #expect(AppPasscode.passcodeGate(ops: keychain.ops) == .set)
        keychain.overrides = [AppPasscode.legacyRealHashAccount: .unavailable(errSecNotAvailable)]
        #expect(AppPasscode.passcodeGate(ops: keychain.ops) == .unknown)
    }

    @Test("unreadable code row: gate active and locked; readable and no code, no Face ID: unlocked")
    func unreadableCodeRowLocksThenReleases() {
        let knobs = Knobs()
        knobs.gate = .unknown
        let lock = manager(knobs)
        #expect(lock.isLockGateActive)
        #expect(lock.isLocked)

        // Still unreadable: nothing changes.
        lock.reevaluateAfterStorageReady()
        #expect(lock.isLocked)

        knobs.gate = .none
        lock.reevaluateAfterStorageReady()
        #expect(!lock.isLockGateActive)
        #expect(!lock.isLocked)
    }

    @Test("a store that cannot be opened yet keeps the lock closed; once open, Face ID or a code decides")
    func waitingStoreLocksThenDecides() {
        let knobs = Knobs()
        knobs.waiting = true
        let lock = manager(knobs)
        #expect(lock.isLocked)
        #expect(lock.isLockGateActive)

        // Waiting still: a re-evaluation must not open the lock.
        lock.reevaluateAfterStorageReady()
        #expect(lock.isLocked)

        knobs.waiting = false
        knobs.biometric = true
        lock.reevaluateAfterStorageReady()
        #expect(lock.isLocked)
        #expect(lock.isLockGateActive)
    }

    @Test("a code that turns out to be set keeps the lock closed")
    func readableCodeKeepsLock() {
        let knobs = Knobs()
        knobs.gate = .unknown
        let lock = manager(knobs)
        knobs.gate = .set
        lock.reevaluateAfterStorageReady()
        #expect(lock.isLocked)
    }

    @Test("a launch with a definite answer is not touched by a later re-evaluation")
    func definiteLaunchIsNotReevaluated() {
        let knobs = Knobs()
        knobs.gate = .set
        let lock = manager(knobs)
        #expect(lock.isLocked)
        // The user unlocked; the code row is removed later. A re-evaluation must not re-lock or unlock anything by itself.
        lock.unlockBecauseDisabled()
        knobs.gate = .none
        lock.reevaluateAfterStorageReady()
        #expect(!lock.isLocked)
    }

    @Test("no code and no Face ID with everything readable starts unlocked")
    func freshInstallStartsUnlocked() {
        let lock = manager(Knobs())
        #expect(!lock.isLocked)
        #expect(!lock.isLockGateActive)
    }

    @Test("an unreadable lockout counter is not zero attempts: nothing is verified")
    func unreadableCounterIsNotZero() {
        let keychain = FakeKeychain()
        keychain.answer = .unavailable(errSecInteractionNotAllowed)
        #expect(PasscodeLockoutStore.load(lookup: keychain.lookup) == .unavailable(errSecInteractionNotAllowed))
        keychain.answer = .notFound
        #expect(PasscodeLockoutStore.load(lookup: keychain.lookup) == .state(.empty))
        // A row that does not decode is not zero attempts either.
        keychain.answer = .found(Data("not json".utf8))
        #expect(PasscodeLockoutStore.load(lookup: keychain.lookup) == .corrupt)
        let state = LockoutState(attempts: 7, lastFailedAt: Date(timeIntervalSince1970: 1_000))
        keychain.answer = .found((try? JSONEncoder().encode(state)) ?? Data())
        #expect(PasscodeLockoutStore.load(lookup: keychain.lookup) == .state(state))

        let knobs = Knobs()
        knobs.gate = .set
        knobs.lockout = .unavailable(errSecInteractionNotAllowed)
        let lock = manager(knobs)
        #expect(lock.submitPasscode("whatever-it-is") == .unavailable)
        #expect(lock.isLocked)
    }
}
