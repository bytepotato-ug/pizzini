import Foundation
import Testing
@testable import pizzini

/// Rules for choosing a passcode (weak codes, equality with the duress
/// passcode) and the counted check of the current code in the settings.
/// The weak and strong lists are shared test vectors with the Android app.
@MainActor
@Suite("Passcode rules", .serialized)
struct AppPasscodeRulesTests {
    static let weak = [
        "111111", "000000", "aaaaaa", "123456", "654321", "abcdef", "987654321",
        "121212", "123123", "abcabc", "112233", "QWERTY", "Password", "Pizzini",
        "12345678",
    ]
    static let notWeak = [
        "123457", "112234", "1234567a", "correct horse", "Zx9!qL", "159357",
        "12341234", "abcdeg",
    ]

    @Test("the shared list of weak codes is rejected", arguments: weak)
    func weakCodesAreWeak(_ code: String) {
        #expect(AppPasscode.isWeak(code))
    }

    @Test("the shared list of acceptable codes is accepted", arguments: notWeak)
    func acceptableCodesAreNotWeak(_ code: String) {
        #expect(!AppPasscode.isWeak(code))
    }

    @Test("a new code is checked for emptiness, length and weakness in that order")
    func validationOrder() {
        #expect(throws: AppPasscode.PasscodeError.self) { try AppPasscode.validateNewCode("") }
        do { try AppPasscode.validateNewCode("11111") } catch AppPasscode.PasscodeError.tooShort { } catch { Issue.record("\(error)") }
        do { try AppPasscode.validateNewCode("111111") } catch AppPasscode.PasscodeError.tooWeak { } catch { Issue.record("\(error)") }
        #expect(throws: Never.self) { try AppPasscode.validateNewCode("correct horse") }
    }

    @Test("a weak duress passcode is refused before anything is counted")
    func weakDuressRefusedWithoutCounting() {
        var calls = 0
        do {
            try AppPasscode.setDuressPasscode("123456", currentRealPasscode: "whatever", verify: { _ in
                calls += 1
                return .ok
            })
            Issue.record("a weak duress passcode was accepted")
        } catch AppPasscode.PasscodeError.tooWeak {
        } catch {
            Issue.record("\(error)")
        }
        #expect(calls == 0)
    }

    @Test("the settings check of the current code shares the lock screen's counter")
    func settingsGuessesShareCounter() {
        let rig = CounterRig()
        let lock = rig.lock()
        for _ in 0..<6 {
            do {
                try AppPasscode.setDuressPasscode("duressed", currentRealPasscode: "wrong", verify: { lock.verifyForSettings($0) })
                Issue.record("a wrong current code was accepted")
            } catch AppPasscode.PasscodeError.realPasscodeIncorrect {
            } catch {
                Issue.record("\(error)")
            }
        }
        if case .state(let s) = rig.stored { #expect(s.attempts == 6) } else { Issue.record("no state") }
        do {
            try AppPasscode.setDuressPasscode("duressed", currentRealPasscode: "wrong", verify: { lock.verifyForSettings($0) })
            Issue.record("the seventh guess was not held back")
        } catch AppPasscode.PasscodeError.blocked {
        } catch {
            Issue.record("\(error)")
        }
        // The lock screen reads the same counter, so it waits too.
        guard case .blocked = lock.verifyForSettings("wrong") else {
            Issue.record("the counter is not shared")
            return
        }
    }

    @Test("the duress passcode typed as the current code in the settings does not wipe")
    func duressTypedInSettingsDoesNotWipe() {
        let rig = CounterRig()
        rig.match = .duress
        let lock = rig.lock()
        do {
            try AppPasscode.setDuressPasscode("duressed", currentRealPasscode: "duress", verify: { lock.verifyForSettings($0) })
            Issue.record("accepted")
        } catch AppPasscode.PasscodeError.realPasscodeIncorrect {
        } catch {
            Issue.record("\(error)")
        }
        #expect(!lock.wipeInFlight)
    }

    @Test("changing the app passcode needs the current code, a blocked or unreadable check changes nothing")
    func changeNeedsCurrent() {
        // A gate that reads "set" is simulated through the verifier only for
        // the failure outcomes: they all stop before any write.
        #expect(throws: AppPasscode.PasscodeError.self) {
            try AppPasscode.requireCurrent("x", verify: { _ in .wrong })
        }
        do { try AppPasscode.requireCurrent("x", verify: { _ in .unavailable }) } catch AppPasscode.PasscodeError.unavailable { } catch { Issue.record("\(error)") }
        let until = Date(timeIntervalSince1970: 1_700_000_100)
        do { try AppPasscode.requireCurrent("x", verify: { _ in .blocked(retryAt: until) }) } catch AppPasscode.PasscodeError.blocked(let at) { #expect(at == until) } catch { Issue.record("\(error)") }
        #expect(throws: Never.self) { try AppPasscode.requireCurrent("x", verify: { _ in .ok }) }
    }
}

/// With the Keychain: equality with the duress passcode and the change flow.
@MainActor
@Suite("Passcode rules in the Keychain", .serialized, .enabled(if: KeychainTestSupport.usable, KeychainTestSupport.skipReason))
struct AppPasscodeRulesKeychainTests {
    @Test("a new app passcode equal to the duress passcode is rejected and the old one stays")
    func newRealEqualsDuressRejected() throws {
        AppPasscode.eraseAll()
        defer { AppPasscode.eraseAll() }
        try AppPasscode.setPasscode("realreal")
        try AppPasscode.setDuressPasscode("duressed")
        do {
            try AppPasscode.setPasscode("duressed", current: "realreal", verify: { _ in .ok })
            Issue.record("accepted")
        } catch AppPasscode.PasscodeError.sameAsExisting {
        } catch {
            Issue.record("\(error)")
        }
        #expect(AppPasscode.verifyPasscode("realreal"))
        #expect(AppPasscode.check("duressed") == .duress)
    }

    @Test("a weak new app passcode is rejected and nothing is written")
    func weakRealRejected() {
        AppPasscode.eraseAll()
        defer { AppPasscode.eraseAll() }
        #expect(throws: AppPasscode.PasscodeError.self) { try AppPasscode.setPasscode("123456") }
        #expect(!AppPasscode.isPasscodeSet)
        #expect(!AppPasscode.anyRowPresent())
    }

    @Test("with a code set, a change without the current code or with a wrong one is refused")
    func changeRequiresCurrentWhenSet() throws {
        AppPasscode.eraseAll()
        defer { AppPasscode.eraseAll() }
        try AppPasscode.setPasscode("realreal")
        #expect(throws: AppPasscode.PasscodeError.self) {
            try AppPasscode.setPasscode("another one", current: nil, verify: { _ in .ok })
        }
        #expect(throws: AppPasscode.PasscodeError.self) {
            try AppPasscode.setPasscode("another one", current: "x", verify: { _ in .wrong })
        }
        #expect(AppPasscode.verifyPasscode("realreal"))
        try AppPasscode.setPasscode("another one", current: "realreal", verify: { _ in .ok })
        #expect(AppPasscode.verifyPasscode("another one"))
    }

    @Test("with no code set, the first code needs no current code")
    func firstCodeNeedsNoCurrent() throws {
        AppPasscode.eraseAll()
        defer { AppPasscode.eraseAll() }
        try AppPasscode.setPasscode("first code", current: nil, verify: { _ in .wrong })
        #expect(AppPasscode.verifyPasscode("first code"))
    }
}

/// A counter, a clock and a check that stay in memory.
@MainActor
private final class CounterRig {
    var stored: PasscodeLockoutStore.Read = .state(.empty)
    var match: AppPasscode.Match = .neither

    func lock() -> LockManager {
        LockManager(environment: LockManager.Environment(
            biometricLockEnabled: { false },
            passcodeGate: { .set },
            storageWaiting: { false },
            lockoutRead: { self.stored },
            lockoutWrite: { state in
                self.stored = .state(state)
                return true
            },
            lockoutClock: {
                LockoutClockReading(mono: 1000, bootId: "boot-A", wall: Date(timeIntervalSince1970: 1_700_000_000))
            },
            checkPasscode: { _ in self.match }
        ))
    }
}
