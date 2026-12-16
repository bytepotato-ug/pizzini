import Foundation
import Testing
@testable import pizzini

/// The wait before the lock drops, which must be the same for the real
/// and the duress passcode.
@MainActor
@Suite("Unlock latency ceiling")
struct UnlockLatencyTests {
    @Test("the ceiling is the larger of the floor, three checks and the slowest wipe seen")
    func ceilingVectors() {
        #expect(UnlockLatency.ceiling(checkDuration: 0.5, wipeFloor: 0) == 3.0)
        #expect(UnlockLatency.ceiling(checkDuration: 1.5, wipeFloor: 0) == 4.5)
        #expect(UnlockLatency.ceiling(checkDuration: 0.5, wipeFloor: 4.5) == 4.5)
        #expect(UnlockLatency.ceiling(checkDuration: 0.9, wipeFloor: 0) == 3.0)
    }

    @Test("a slow wipe raises the floor for the next entry and never lowers it")
    func wipeFloorOnlyRises() {
        UnlockLatency.resetWipeFloorForTesting()
        defer { UnlockLatency.resetWipeFloorForTesting() }
        UnlockLatency.recordWipe(duration: 4.0)
        #expect(UnlockLatency.wipeFloor == 4.5)
        UnlockLatency.recordWipe(duration: 1.0)
        #expect(UnlockLatency.wipeFloor == 4.5)
        #expect(UnlockLatency.ceiling(checkDuration: 0.5, wipeFloor: UnlockLatency.wipeFloor) == 4.5)
    }

    @Test("the time left never goes negative")
    func remainingClamps() {
        #expect(UnlockLatency.remaining(ceiling: 3.0, elapsed: 0.25) == 2.75)
        #expect(UnlockLatency.remaining(ceiling: 3.0, elapsed: 5.0) == 0)
    }
}

@MainActor
@Suite("Real unlock waits for the ceiling")
struct RealUnlockWaitsForCeilingTests {
    private func lock() -> LockManager {
        var stored = PasscodeLockoutStore.Read.state(.empty)
        let env = LockManager.Environment(
            biometricLockEnabled: { false },
            passcodeGate: { .set },
            storageWaiting: { false },
            lockoutRead: { stored },
            lockoutWrite: { state in stored = .state(state); return true },
            lockoutClock: { LockoutClockReading(mono: 1000, bootId: "b", wall: Date(timeIntervalSince1970: 1_700_000_000)) },
            checkPasscode: { _ in .real },
        )
        return LockManager(environment: env)
    }

    @Test("the lock stays up after the real passcode until the unlock is completed")
    func lockHeldUntilCompleted() {
        let lm = lock()
        #expect(lm.isLocked)
        #expect(lm.submitPasscode("real") == .unlocked)
        #expect(lm.isLocked)
        #expect(lm.unlockInFlight)
        // A second entry in the wait is bounced and does not count.
        #expect(lm.submitPasscode("real") == .wrong)
        lm.completeUnlock()
        #expect(!lm.isLocked)
        #expect(!lm.unlockInFlight)
        #expect(!lm.isPasscodeSheetPresented)
    }

    @Test("completing without an accepted passcode does not unlock")
    func completeNeedsAcceptedPasscode() {
        let lm = lock()
        lm.completeUnlock()
        #expect(lm.isLocked)
    }

    @Test("locking again during the wait cancels the pending unlock")
    func relockCancelsPendingUnlock() {
        let lm = lock()
        #expect(lm.submitPasscode("real") == .unlocked)
        lm.lockNow()
        #expect(lm.isLocked)
        #expect(!lm.unlockInFlight)
        lm.completeUnlock()
        #expect(lm.isLocked)
    }

    @Test("the check duration of the entry is recorded")
    func checkDurationRecorded() {
        let lm = lock()
        _ = lm.submitPasscode("real")
        #expect(lm.lastCheckDuration >= 0)
    }
}
