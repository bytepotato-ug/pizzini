import Foundation
import Testing
@testable import pizzini

/// PZ-C7: pure-predicate tests for the passcode-lockout state machine.
/// These exercise `PasscodeLockoutPolicy.decision` + `.nextState` in
/// isolation: no Keychain, no clock, no LockManager, so the lockout
/// invariants can be verified on the simulator without entitlements.
@Suite("Passcode lockout policy (PZ-C7)")
struct PasscodeLockoutPolicyTests {

    private static let production = PasscodeLockoutPolicy.production
    private static let boot = "boot-A"
    private static let wall = Date(timeIntervalSince1970: 1_700_000_000)

    private static func reading(mono: Double, boot: String = PasscodeLockoutPolicyTests.boot, wall: Date = PasscodeLockoutPolicyTests.wall) -> LockoutClockReading {
        LockoutClockReading(mono: mono, bootId: boot, wall: wall)
    }

    private static func state(_ attempts: Int, mono: Double? = 1000, boot: String? = PasscodeLockoutPolicyTests.boot) -> LockoutState {
        LockoutState(attempts: attempts, lastFailedAt: wall, lastFailedMono: mono, bootId: boot)
    }

    private func isBlocked(_ d: LockoutDecision) -> (retryAt: Date, restamp: Bool)? {
        if case .blocked(let retryAt, let restamp) = d { return (retryAt, restamp) }
        return nil
    }

    // MARK: - decision(): the twelve shared vectors (the Android policy checks the same numbers)

    @Test("the shared lockout vectors")
    func sharedVectors() {
        struct Row {
            let attempts: Int
            let last: Double?
            let boot: String?
            let now: Double
            let nowBoot: String
            let blocked: Bool
            let restamp: Bool
            let remaining: Double?
        }
        let rows: [Row] = [
            Row(attempts: 5, last: 1000, boot: "boot-A", now: 1000, nowBoot: "boot-A", blocked: false, restamp: false, remaining: nil),
            Row(attempts: 6, last: 1000, boot: "boot-A", now: 1000.5, nowBoot: "boot-A", blocked: true, restamp: false, remaining: 0.5),
            Row(attempts: 6, last: 1000, boot: "boot-A", now: 1001.0, nowBoot: "boot-A", blocked: false, restamp: false, remaining: nil),
            Row(attempts: 11, last: 1000, boot: "boot-A", now: 1031, nowBoot: "boot-A", blocked: true, restamp: false, remaining: 1),
            Row(attempts: 12, last: 1000, boot: "boot-A", now: 1059, nowBoot: "boot-A", blocked: true, restamp: false, remaining: 1),
            Row(attempts: 50, last: 1000, boot: "boot-A", now: 1060, nowBoot: "boot-A", blocked: false, restamp: false, remaining: nil),
            Row(attempts: 51, last: 1000, boot: "boot-A", now: 4599, nowBoot: "boot-A", blocked: true, restamp: false, remaining: 1),
            Row(attempts: 51, last: 1000, boot: "boot-A", now: 4600, nowBoot: "boot-A", blocked: false, restamp: false, remaining: nil),
            Row(attempts: 1000, last: 1000, boot: "boot-A", now: 4599, nowBoot: "boot-A", blocked: true, restamp: false, remaining: 1),
            // Another boot: the full delay (4 s after 8 failures) starts now.
            Row(attempts: 8, last: 1000, boot: "boot-A", now: 5, nowBoot: "boot-B", blocked: true, restamp: true, remaining: 4),
            // A counter from an older build has no boot id.
            Row(attempts: 8, last: nil, boot: nil, now: 5, nowBoot: "boot-B", blocked: true, restamp: true, remaining: 4),
        ]
        for (i, row) in rows.enumerated() {
            let state = LockoutState(attempts: row.attempts, lastFailedAt: Self.wall, lastFailedMono: row.last, bootId: row.boot)
            let d = Self.production.decision(state: state, now: Self.reading(mono: row.now, boot: row.nowBoot))
            let b = isBlocked(d)
            #expect((b != nil) == row.blocked, "row \(i)")
            if let b {
                #expect(b.restamp == row.restamp, "row \(i)")
                if let remaining = row.remaining {
                    #expect(abs(b.retryAt.timeIntervalSince(Self.wall) - remaining) < 0.0001, "row \(i)")
                }
            }
        }
    }

    @Test("winding the wall clock forward does not end the wait")
    func wallClockIsIgnored() {
        let twoDaysLater = Self.wall.addingTimeInterval(2 * 86_400)
        let d = Self.production.decision(
            state: Self.state(8),
            now: Self.reading(mono: 1002, wall: twoDaysLater)
        )
        #expect(isBlocked(d) != nil)
    }

    @Test("the delay table: grace, doubling, cap, long pause, no overflow")
    func delays() {
        #expect(Self.production.delay(attempts: 0) == 0)
        #expect(Self.production.delay(attempts: 5) == 0)
        #expect(Self.production.delay(attempts: 6) == 1)
        #expect(Self.production.delay(attempts: 7) == 2)
        #expect(Self.production.delay(attempts: 11) == 32)
        #expect(Self.production.delay(attempts: 12) == 60)
        #expect(Self.production.delay(attempts: 50) == 60)
        #expect(Self.production.delay(attempts: 51) == 3600)
        #expect(Self.production.delay(attempts: Int.max / 2) == 3600)
    }

    @Test("a clock that went backwards is not evidence of elapsed time")
    func monotonicGoingBackwardsRestamps() {
        let d = Self.production.decision(state: Self.state(8, mono: 1000), now: Self.reading(mono: 10))
        #expect(isBlocked(d)?.restamp == true)
    }

    @Test("a record with no failure on record at all cannot be waited on")
    func emptyStampAllows() {
        let d = Self.production.decision(
            state: LockoutState(attempts: 7, lastFailedAt: nil),
            now: Self.reading(mono: 1)
        )
        #expect(d == .allow)
    }

    @Test("there is no permanent lock: every count past 50 ends after the long pause")
    func noPermanentLock() {
        for attempts in 51...60 {
            let state = Self.state(attempts)
            #expect(isBlocked(Self.production.decision(state: state, now: Self.reading(mono: 1000 + 3599))) != nil)
            #expect(Self.production.decision(state: state, now: Self.reading(mono: 1000 + 3600)) == .allow)
        }
    }

    // MARK: - nextState() and the stamps

    @Test
    func realResetsTheCounter() {
        let counted = Self.state(8)
        #expect(PasscodeLockoutPolicy.nextState(after: .real, counted: counted) == .empty)
    }

    /// The load-bearing duress invariant: a duress unlock must produce
    /// the SAME persisted state as a real unlock. Otherwise an attacker
    /// who sees the post-attempt lockout state could tell whether the
    /// duress PIN was the one that matched.
    @Test
    func duressProducesIdenticalStateToReal() {
        let counted = Self.state(9)
        let afterReal = PasscodeLockoutPolicy.nextState(after: .real, counted: counted)
        let afterDuress = PasscodeLockoutPolicy.nextState(after: .duress, counted: counted)
        #expect(afterReal == afterDuress)
        #expect(afterReal == .empty)
    }

    @Test
    func neitherKeepsTheCountedState() {
        let counted = Self.state(5)
        #expect(PasscodeLockoutPolicy.nextState(after: .neither, counted: counted) == counted)
    }

    @Test
    func countedAddsOneAndStampsAllThreeClocks() {
        let now = Self.reading(mono: 77, boot: "boot-C", wall: Self.wall.addingTimeInterval(9))
        let next = PasscodeLockoutPolicy.counted(Self.state(4), now: now)
        #expect(next == LockoutState(attempts: 5, lastFailedAt: now.wall, lastFailedMono: 77, bootId: "boot-C"))
    }

    // MARK: - LockoutState codable round-trip (the Keychain blob format)

    @Test
    func lockoutStateRoundTripsViaJSON() throws {
        let original = Self.state(12)
        let decoded = try JSONDecoder().decode(LockoutState.self, from: JSONEncoder().encode(original))
        #expect(decoded == original)
    }

    @Test
    func emptyLockoutStateRoundTrips() throws {
        let decoded = try JSONDecoder().decode(LockoutState.self, from: JSONEncoder().encode(LockoutState.empty))
        #expect(decoded == .empty)
    }

    @Test("a counter written by an earlier build still decodes, without the new stamps")
    func earlierCounterDecodes() throws {
        let old = Data(#"{"attempts":7,"lastFailedAt":700000000}"#.utf8)
        let decoded = try JSONDecoder().decode(LockoutState.self, from: old)
        #expect(decoded.attempts == 7)
        #expect(decoded.lastFailedMono == nil)
        #expect(decoded.bootId == nil)
    }
}
