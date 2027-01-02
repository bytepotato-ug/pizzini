import Foundation

/// PZ-C7: passcode-lockout state machine.
///
/// Goal: after enough failed app-passcode attempts, refuse further
/// attempts with exponential backoff and, past a count, a long pause, so an
/// attacker with the device can't brute-force the PIN at Argon2id speed (~4
/// guesses/sec on an iPhone 12). There is no permanent lock: a long pause
/// keeps guessing slow without letting a stranger lock the owner out for
/// good. Persisted across app kill and reboot via the Keychain (see
/// `PasscodeLockoutStore`).
///
/// Time: the wait is measured on a monotonic clock stamped together with
/// the boot session it belongs to (`LockoutClock`). Winding the wall clock
/// forward does not shorten it. After a restart the stamp cannot be
/// trusted, so the wait starts again from the full delay.
///
/// CRITICAL invariant (the duress feature depends on it): the lockout
/// must not let an attacker distinguish "I entered the duress PIN" from
/// "I entered the real PIN" from "I entered a wrong PIN" via observable
/// side effects. Two pieces:
///   1. `AppPasscode.check(_:)` is already constant-time across the
///      three outcomes (always two Argon2id derivations + masked
///      selection — see its comment).
///   2. The lockout update must take the same code path in all three
///      branches, with the same operation count and payload shape: the
///      counter is written once BEFORE the check (counted first, so a
///      killed process cannot dodge the count) and once after it, in
///      every branch. `nextState(after:prior:now:)` encodes the second
///      write: both `.real` and `.duress` reset the counter to zero (an
///      attacker cannot tell from the post-attempt lockout state which
///      one matched), and `.neither` keeps the counted state.
///
/// The duress passcode is never slowed down: a blocked attempt still runs
/// the check, and a duress match wipes as usual.

/// Persisted lockout state. `attempts` is the count of failed unlock
/// attempts since the last successful unlock (real or duress);
/// `lastFailedAt` is the wall-clock instant of the most recent failure
/// (kept for showing "try again at"); `lastFailedMono` and `bootId` are
/// the monotonic stamp the wait is really measured against.
struct LockoutState: Sendable, Equatable, Codable {
    var attempts: Int
    /// Wall-clock instant of the most recent failure. `nil` when there
    /// are no failures on record (fresh install, or just after a
    /// successful unlock that reset the counter).
    var lastFailedAt: Date?
    /// Monotonic seconds at the most recent failure. `nil` for a counter
    /// written by an older build.
    var lastFailedMono: Double?
    /// Boot session `lastFailedMono` belongs to. `nil` for a counter
    /// written by an older build.
    var bootId: String?

    init(attempts: Int, lastFailedAt: Date?, lastFailedMono: Double? = nil, bootId: String? = nil) {
        self.attempts = attempts
        self.lastFailedAt = lastFailedAt
        self.lastFailedMono = lastFailedMono
        self.bootId = bootId
    }

    static let empty = LockoutState(attempts: 0, lastFailedAt: nil)
}

/// One reading of the clocks the lockout needs.
struct LockoutClockReading: Sendable, Equatable {
    var mono: Double
    var bootId: String
    var wall: Date
}

/// Result of consulting the lockout policy BEFORE the (slow) passcode
/// verify.
enum LockoutDecision: Equatable, Sendable {
    /// Attempt allowed: the caller counts it and proceeds to the check.
    case allow
    /// Temporarily blocked until `retryAt` (wall-clock, for display). A
    /// real or wrong entry cannot unlock meanwhile; the duress passcode
    /// still works. `restamp` is true when the stored stamp was from an
    /// earlier boot (or an older build): the caller must persist `stamped`
    /// so the wait is measured from now.
    case blocked(retryAt: Date, restamp: Bool)
}

/// The policy itself. Pure value type: `decision` and `nextState` are
/// pure functions, so the whole state machine can be exhaustively unit-
/// tested without touching the Keychain or the system clock.
struct PasscodeLockoutPolicy: Sendable, Equatable {
    /// Number of failures tolerated with no backoff. Argon2id at the
    /// production cost is ~250 ms; the first few failures are typically
    /// honest typos and we don't want to punish them with friction.
    let graceAttempts: Int
    /// Backoff base. Delay after attempt `N` (where `N > graceAttempts`)
    /// is `min(base * 2^(N - graceAttempts - 1), cap)`.
    let backoffBaseSeconds: TimeInterval
    /// Upper bound on the backoff delay between attempts.
    let backoffCapSeconds: TimeInterval
    /// Strictly above this count the delay between attempts is
    /// `longPauseSeconds` instead of the capped backoff.
    let longPauseAfter: Int
    let longPauseSeconds: TimeInterval

    /// Production policy: 5 free typo allowance, then 1, 2, 4, 8, ...
    /// seconds capped at one minute, and one hour between attempts past 50
    /// failures. The first 50 attempts cost roughly 40 minutes; after that
    /// an attacker gets 24 guesses a day, while the owner who forgot the
    /// code is never locked out for good.
    static let production = PasscodeLockoutPolicy(
        graceAttempts: 5,
        backoffBaseSeconds: 1,
        backoffCapSeconds: 60,
        longPauseAfter: 50,
        longPauseSeconds: 3600
    )

    /// Wait required after the `attempts`-th failure.
    func delay(attempts: Int) -> TimeInterval {
        if attempts <= graceAttempts { return 0 }
        if attempts > longPauseAfter { return longPauseSeconds }
        // Cap the exponent before pow() so 2^N stays in a sane range.
        let exponent = min(attempts - graceAttempts - 1, 40)
        return min(backoffBaseSeconds * pow(2.0, Double(exponent)), backoffCapSeconds)
    }

    /// Pure decision: should this attempt proceed? `now` carries the
    /// monotonic clock, the boot session and the wall clock (display only).
    func decision(state: LockoutState, now: LockoutClockReading) -> LockoutDecision {
        if state.attempts <= graceAttempts { return .allow }
        // A record with no failure on record at all (nothing was ever
        // stamped) cannot be waited on.
        if state.lastFailedAt == nil, state.lastFailedMono == nil, state.bootId == nil {
            return .allow
        }
        let wait = delay(attempts: state.attempts)
        if let last = state.lastFailedMono,
           let boot = state.bootId,
           boot == now.bootId,
           now.mono >= last {
            let remaining = last + wait - now.mono
            if remaining > 0 {
                return .blocked(retryAt: now.wall.addingTimeInterval(remaining), restamp: false)
            }
            return .allow
        }
        // Another boot, an older build's counter, or a clock that went
        // backwards: the stamp is not evidence of elapsed time, so the
        // full wait starts now.
        return .blocked(retryAt: now.wall.addingTimeInterval(wait), restamp: true)
    }

    /// The state with its stamp moved to `now`, attempts unchanged.
    static func restamped(_ state: LockoutState, now: LockoutClockReading) -> LockoutState {
        LockoutState(
            attempts: state.attempts,
            lastFailedAt: now.wall,
            lastFailedMono: now.mono,
            bootId: now.bootId
        )
    }

    /// The state after counting one more failure at `now`.
    static func counted(_ state: LockoutState, now: LockoutClockReading) -> LockoutState {
        LockoutState(
            attempts: state.attempts + 1,
            lastFailedAt: now.wall,
            lastFailedMono: now.mono,
            bootId: now.bootId
        )
    }

    /// Pure update after the verify. `counted` is the state that was
    /// written BEFORE the verify. The caller MUST persist whatever this
    /// returns in EVERY branch (no early-return on `.real`/`.duress`) so
    /// the cost of the post-verify Keychain write is identical across the
    /// three outcomes. The invariant (`.real` and `.duress` produce the
    /// same value, the zeroed state) is what stops an attacker from
    /// inferring the duress hit from the post-attempt persisted state.
    static func nextState(
        after match: AppPasscode.Match,
        counted: LockoutState
    ) -> LockoutState {
        switch match {
        case .real, .duress:
            // Both successful unlocks reset the counter. Treating
            // `.duress` identically to `.real` is the load-bearing
            // anti-leak property, see the file-level comment.
            return LockoutState.empty
        case .neither:
            return counted
        }
    }
}
