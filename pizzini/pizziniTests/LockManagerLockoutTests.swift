import Foundation
import Testing
@testable import pizzini

/// The failed-attempt brake at the lock screen and in the settings: the
/// order of reads, writes and the check, the duress passcode in a wait, and
/// the outcomes that must close rather than open.
@MainActor
@Suite("Lock manager lockout")
struct LockManagerLockoutTests {
    /// A counter row, a clock and a check that record what happens to them.
    @MainActor private final class Rig {
        var stored: PasscodeLockoutStore.Read = .state(.empty)
        var writes: [LockoutState] = []
        var writeFailures = 0
        var events: [String] = []
        var match: AppPasscode.Match = .neither
        var checks = 0
        var mono = 1000.0
        var boot = "boot-A"
        var wall = Date(timeIntervalSince1970: 1_700_000_000)
        /// What the counter held at the moment of each check.
        var storedAtCheck: [LockoutState] = []

        var environment: LockManager.Environment {
            LockManager.Environment(
                biometricLockEnabled: { false },
                passcodeGate: { .set },
                storageWaiting: { false },
                lockoutRead: { self.stored },
                lockoutWrite: { state in
                    if self.writeFailures > 0 {
                        self.writeFailures -= 1
                        self.events.append("writeFailed")
                        return false
                    }
                    self.writes.append(state)
                    self.stored = .state(state)
                    self.events.append("write")
                    return true
                },
                lockoutClock: { LockoutClockReading(mono: self.mono, bootId: self.boot, wall: self.wall) },
                checkPasscode: { _ in
                    self.checks += 1
                    self.events.append("check")
                    if case .state(let s) = self.stored { self.storedAtCheck.append(s) }
                    return self.match
                },
            )
        }

        func lock() -> LockManager { LockManager(environment: environment) }

        /// A counter as if `attempts` failures were recorded at the current clock.
        func seed(attempts: Int, mono: Double? = nil, boot: String? = nil) {
            stored = .state(LockoutState(
                attempts: attempts,
                lastFailedAt: wall,
                lastFailedMono: mono ?? self.mono,
                bootId: boot ?? self.boot
            ))
        }
    }

    @Test("the duress passcode wipes even during a wait")
    func duressDuringBlockWipes() {
        let rig = Rig()
        rig.seed(attempts: 20)
        rig.match = .duress
        let lock = rig.lock()
        #expect(lock.submitPasscode("duress") == .duress)
        #expect(rig.checks == 1)
    }

    @Test("the real passcode during a wait stays locked and does not change the counter")
    func realDuringBlockStaysLocked() {
        let rig = Rig()
        rig.seed(attempts: 20)
        let before = rig.stored
        rig.match = .real
        let lock = rig.lock()
        let outcome = lock.submitPasscode("real")
        guard case .lockedOut = outcome else {
            Issue.record("expected lockedOut, got \(outcome)")
            return
        }
        #expect(lock.isLocked)
        #expect(rig.stored == before)
        #expect(rig.writes.isEmpty)
        // The check ran all the same, so the wait costs what a try costs.
        #expect(rig.checks == 1)
    }

    @Test("the wait ends on the monotonic clock, not the wall clock")
    func waitFollowsTheMonotonicClock() {
        let rig = Rig()
        rig.seed(attempts: 8)
        rig.wall = rig.wall.addingTimeInterval(2 * 86_400)
        rig.mono += 2
        let lock = rig.lock()
        guard case .lockedOut = lock.submitPasscode("x") else {
            Issue.record("a wall clock set forward must not end the wait")
            return
        }
        rig.mono += 2.1
        #expect(lock.submitPasscode("x") == .wrong)
    }

    @Test("after a restart the wait starts over and the counter is stamped again")
    func restartRestamps() {
        let rig = Rig()
        rig.seed(attempts: 8, mono: 1000, boot: "boot-A")
        rig.boot = "boot-B"
        rig.mono = 5
        let lock = rig.lock()
        guard case .lockedOut(let retryAt) = lock.submitPasscode("x") else {
            Issue.record("expected lockedOut after a restart")
            return
        }
        #expect(abs(retryAt.timeIntervalSince(rig.wall) - 4) < 0.0001)
        #expect(rig.writes.count == 1)
        #expect(rig.writes.first == LockoutState(attempts: 8, lastFailedAt: rig.wall, lastFailedMono: 5, bootId: "boot-B"))
    }

    @Test("an attempt is on record before the check starts")
    func countBeforeCheck() {
        let rig = Rig()
        rig.seed(attempts: 2)
        let lock = rig.lock()
        _ = lock.submitPasscode("x")
        // Whatever happens during the check (a kill, a crash), the counter
        // already held the attempt.
        #expect(rig.storedAtCheck.first?.attempts == 3)
        #expect(rig.events.first == "write")
        #expect(rig.events.dropFirst().first == "check")
    }

    @Test("every branch writes the counter twice, in the same order around the check")
    func sameWriteShape() {
        for match in [AppPasscode.Match.real, .duress, .neither] {
            let rig = Rig()
            rig.seed(attempts: 3)
            rig.match = match
            _ = rig.lock().submitPasscode("x")
            #expect(rig.events == ["write", "check", "write"], "\(match)")
        }
    }

    @Test("a real or duress entry leaves the same zeroed counter")
    func realAndDuressLeaveTheSameState() {
        var finals: [LockoutState] = []
        for match in [AppPasscode.Match.real, .duress] {
            let rig = Rig()
            rig.seed(attempts: 3)
            rig.match = match
            _ = rig.lock().submitPasscode("x")
            if let last = rig.writes.last { finals.append(last) }
        }
        #expect(finals == [.empty, .empty])
    }

    @Test("a wrong entry counts once")
    func wrongCountsOnce() {
        let rig = Rig()
        rig.seed(attempts: 1)
        #expect(rig.lock().submitPasscode("x") == .wrong)
        if case .state(let s) = rig.stored { #expect(s.attempts == 2) } else { Issue.record("no state") }
    }

    @Test("a counter that does not decode closes the lock and is stored so the wait can end")
    func unreadableCounterFailsClosed() {
        let rig = Rig()
        rig.stored = .corrupt
        rig.match = .real
        let lock = rig.lock()
        guard case .lockedOut = lock.submitPasscode("real") else {
            Issue.record("a corrupt counter must not read as zero attempts")
            return
        }
        #expect(lock.isLocked)
        // Stored as past the long pause, so it can run out.
        if case .state(let s) = rig.stored {
            #expect(s.attempts == PasscodeLockoutPolicy.production.longPauseAfter + 1)
        } else {
            Issue.record("the corrupt row was not replaced")
        }
        rig.mono += 3601
        #expect(lock.submitPasscode("real") == .unlocked)
    }

    @Test("a counter that cannot be read verifies nothing")
    func unavailableCounter() {
        let rig = Rig()
        rig.stored = .unavailable(-25308)
        #expect(rig.lock().submitPasscode("x") == .unavailable)
        #expect(rig.checks == 0)
        #expect(rig.writes.isEmpty)
    }

    @Test("a counter that cannot be written rejects the attempt without a check")
    func writeFailureRejects() {
        let rig = Rig()
        rig.writeFailures = 2
        rig.match = .real
        let lock = rig.lock()
        #expect(lock.submitPasscode("real") == .unavailable)
        #expect(rig.checks == 0)
        #expect(lock.isLocked)
    }

    @Test("a single write failure is retried once")
    func writeIsRetriedOnce() {
        let rig = Rig()
        rig.writeFailures = 1
        #expect(rig.lock().submitPasscode("x") == .wrong)
        #expect(rig.checks == 1)
    }

    @Test("more than 50 failures ends after the long pause, never in a permanent lock")
    func noPermanentLock() {
        let rig = Rig()
        rig.seed(attempts: 60)
        rig.match = .real
        let lock = rig.lock()
        guard case .lockedOut(let retryAt) = lock.submitPasscode("real") else {
            Issue.record("expected the long pause")
            return
        }
        #expect(abs(retryAt.timeIntervalSince(rig.wall) - 3600) < 0.0001)
        rig.mono += 3600
        #expect(lock.submitPasscode("real") == .unlocked)
    }

    // MARK: - The check in the settings

    @Test("the settings check shares the counter with the lock screen")
    func settingsCheckSharesTheBudget() {
        let rig = Rig()
        rig.seed(attempts: 4)
        let lock = rig.lock()
        #expect(lock.verifyForSettings("x") == .wrong)
        if case .state(let s) = rig.stored { #expect(s.attempts == 5) } else { Issue.record("no state") }
        #expect(rig.events == ["write", "check", "write"])
        // The sixth failure is the first one that has to wait.
        #expect(lock.verifyForSettings("x") == .wrong)
        guard case .blocked = lock.verifyForSettings("x") else {
            Issue.record("the settings check must honour the wait")
            return
        }
    }

    @Test("the settings check resets the counter on success and treats the duress passcode as wrong")
    func settingsCheckOutcomes() {
        let rig = Rig()
        rig.seed(attempts: 3)
        rig.match = .real
        let lock = rig.lock()
        #expect(lock.verifyForSettings("real") == .ok)
        #expect(rig.stored == .state(.empty))

        rig.seed(attempts: 3)
        rig.match = .duress
        #expect(lock.verifyForSettings("duress") == .wrong)
        // Nothing was wiped or started: the counted attempt stays on record.
        if case .state(let s) = rig.stored { #expect(s.attempts == 4) } else { Issue.record("no state") }
        #expect(!lock.wipeInFlight)
    }

    @Test("the settings check does not run on an unreadable counter")
    func settingsCheckUnavailable() {
        let rig = Rig()
        rig.stored = .unavailable(-25308)
        #expect(rig.lock().verifyForSettings("x") == .unavailable)
        #expect(rig.checks == 0)
    }
}
