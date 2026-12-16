package app.pizzini.android.lock

import kotlin.math.min
import kotlin.math.pow

/** What a typed passcode turned out to be (`AppPasscode.Match` on iOS). */
enum class Match { REAL, DURESS, NEITHER }

/** How long the app stays unlocked after it left the screen (`AutoLockTimeout` on iOS). */
enum class AutoLock(val seconds: Long, val code: Int) {
    IMMEDIATELY(0, 0),
    ONE_MINUTE(60, 1),
    FIVE_MINUTES(5 * 60, 2),
    FIFTEEN_MINUTES(15 * 60, 3),
    ;

    /** True when [to] keeps the app unlocked for longer than this setting (only that needs a confirmation; tightening is free). */
    fun loosens(to: AutoLock): Boolean = to.seconds > seconds

    companion object {
        fun fromCode(code: Int): AutoLock = entries.firstOrNull { it.code == code } ?: IMMEDIATELY
    }
}

/** Rules for the passcodes themselves, ported from `AppPasscode.swift`. */
object PasscodeRules {
    /** Minimum length (in characters), shared by the app passcode and the duress passcode. */
    const val MIN_LENGTH = 6

    /**
     * A duress passcode within this edit distance of the app passcode is refused at setup: one slip of a finger on the real
     * passcode (a wrong, an extra, a missing character, or two neighbours swapped) must not land on the duress passcode and wipe.
     */
    const val MAX_CONFUSABLE_EDIT_DISTANCE = 1

    /** True when [duress] is within [MAX_CONFUSABLE_EDIT_DISTANCE] of [real] (identical strings included). */
    fun duressTooSimilarToReal(real: String, duress: String): Boolean = osaDistance(real, duress) <= MAX_CONFUSABLE_EDIT_DISTANCE

    /**
     * Optimal string alignment distance (restricted Damerau-Levenshtein): the fewest insertions, deletions, substitutions and
     * swaps of two neighbours that turn [a] into [b], counted over Unicode code points (`unicodeScalars` on iOS).
     */
    fun osaDistance(a: String, b: String): Int {
        val s = a.codePoints().toArray()
        val t = b.codePoints().toArray()
        val n = s.size
        val m = t.size
        if (n == 0) return m
        if (m == 0) return n
        val d = Array(n + 1) { IntArray(m + 1) }
        for (i in 0..n) d[i][0] = i
        for (j in 0..m) d[0][j] = j
        for (i in 1..n) {
            for (j in 1..m) {
                val cost = if (s[i - 1] == t[j - 1]) 0 else 1
                var best = min(min(d[i - 1][j] + 1, d[i][j - 1] + 1), d[i - 1][j - 1] + cost)
                if (i > 1 && j > 1 && s[i - 1] == t[j - 2] && s[i - 2] == t[j - 1]) best = min(best, d[i - 2][j - 2] + 1)
                d[i][j] = best
            }
        }
        return d[n][m]
    }

    /** Codes people reach for first; kept equal to the list on iOS. Compared after [fold]. */
    private val COMMON_CODES = setOf(
        "112233", "123321", "696969", "159753", "147258", "147258369", "qwerty", "qwertz", "qwerty123", "password", "passcode",
        "pizzini", "letmein", "iloveyou", "abc123",
    )

    /** ASCII lower case only (A to Z), as a code point list: the same folding as iOS, no locale rules. */
    private fun fold(passcode: String): IntArray =
        passcode.codePoints().map { if (it in 'A'.code..'Z'.code) it + ('a'.code - 'A'.code) else it }.toArray()

    /**
     * True when [passcode] is among the first things a guesser tries: one character repeated, a run that counts up or down by one
     * (123456, 654321, abcdef), a unit of one to three characters repeated (121212, abcabc), or one of [COMMON_CODES]. The wait after
     * wrong entries only helps against guesses that are not ordered by how likely they are, so these are refused when a code is
     * chosen (never when one is typed to unlock).
     */
    fun isWeak(passcode: String): Boolean {
        val c = fold(passcode)
        val n = c.size
        if (n == 0) return false
        if (c.all { it == c[0] }) return true
        if (n >= 2) {
            val step = c[1] - c[0]
            if ((step == 1 || step == -1) && (1 until n).all { c[it] - c[it - 1] == step }) return true
        }
        for (unit in 1..3) {
            if (n % unit == 0 && n / unit >= 2 && c.indices.all { c[it] == c[it % unit] }) return true
        }
        return String(c, 0, n) in COMMON_CODES
    }

    /** Length in characters as the user counts them (code points; iOS counts grapheme clusters, the two agree for ASCII). */
    fun length(passcode: String): Int = passcode.codePointCount(0, passcode.length)
}

/**
 * Persisted failed-attempt state (`LockoutState`). [lastFailedAtMillis] is the wall clock time of the latest failure (null when
 * there is none on record); it only feeds the "try again at" text. The wait itself runs on [lastFailedMonoMillis]
 * (`SystemClock.elapsedRealtime`, which counts through sleep and cannot be moved by changing the clock) and is only believed
 * within the same start of the phone, named by [bootId]. Both are [NONE] when unknown (a record of the first layout).
 */
data class LockoutState(
    val attempts: Int,
    val lastFailedAtMillis: Long?,
    val lastFailedMonoMillis: Long = NONE,
    val bootId: Long = NONE,
) {
    companion object {
        const val NONE = -1L
        val EMPTY = LockoutState(0, null)
    }
}

sealed interface LockoutDecision {
    /** The attempt may proceed. */
    data object Allow : LockoutDecision

    /**
     * Temporarily blocked until [retryAtMillis] (wall clock, for display only). [restamped] is set when the wait could not be
     * measured (another start of the phone, or a record without the new stamps) and therefore starts again from now: the caller
     * writes it, so the new wait survives a restart of the app.
     */
    data class Blocked(val retryAtMillis: Long, val restamped: LockoutState? = null) : LockoutDecision
}

/**
 * The backoff state machine of `PasscodeLockoutPolicy.swift`. Pure functions, so it is tested without a clock or a disk.
 *
 * The anti-leak rule the duress feature depends on: [nextState] gives the SAME value for [Match.REAL] and [Match.DURESS] (the
 * counter is reset), and the caller writes it in every branch, so nothing that is stored shows which passcode matched.
 *
 * There is deliberately no permanent block: a wrong guess must never destroy or lock away the owner's data for good, and a
 * reinstall is no recovery for a lock that only ever needed time. Past [longPauseAfter] failures the wait is [longPauseSeconds].
 */
data class LockoutPolicy(
    val graceAttempts: Int,
    val backoffBaseSeconds: Double,
    val backoffCapSeconds: Double,
    val longPauseAfter: Int,
    val longPauseSeconds: Long,
) {
    /** The wait after [attempts] failures. */
    fun delayMillis(attempts: Int): Long {
        if (attempts <= graceAttempts) return 0
        if (attempts > longPauseAfter) return longPauseSeconds * 1000
        // The exponent is bounded so that a huge counter cannot overflow the power into infinity.
        val exponent = min(attempts - graceAttempts - 1, 40)
        return (min(backoffBaseSeconds * 2.0.pow(exponent), backoffCapSeconds) * 1000).toLong()
    }

    /**
     * Whether an attempt may run now. [nowMonoMillis] and [nowBootId] come from the device, [nowWallMillis] only turns the rest
     * of the wait into a time of day. Within the same start the wait is measured on the monotonic clock, so setting the
     * wall clock forward changes nothing. In any other case (another start, a counter without stamps, a monotonic clock that
     * went backwards) the time since the last failure cannot be proven, so the full wait starts again from now.
     */
    fun decision(state: LockoutState, nowMonoMillis: Long, nowBootId: Long, nowWallMillis: Long): LockoutDecision {
        if (state.attempts <= graceAttempts) return LockoutDecision.Allow
        // Nothing was ever stamped (a damaged record): fail open, as before. The counter is stamped on every attempt.
        if (state.lastFailedAtMillis == null && state.lastFailedMonoMillis < 0 && state.bootId < 0) return LockoutDecision.Allow
        val delay = delayMillis(state.attempts)
        val sameStart = state.lastFailedMonoMillis >= 0 && state.bootId == nowBootId && nowMonoMillis >= state.lastFailedMonoMillis
        if (sameStart) {
            val until = state.lastFailedMonoMillis + delay
            return if (nowMonoMillis < until) LockoutDecision.Blocked(nowWallMillis + (until - nowMonoMillis)) else LockoutDecision.Allow
        }
        return LockoutDecision.Blocked(
            nowWallMillis + delay,
            state.copy(lastFailedAtMillis = nowWallMillis, lastFailedMonoMillis = nowMonoMillis, bootId = nowBootId),
        )
    }

    companion object {
        /**
         * Five typos for free, then 1, 2, 4, 8 ... seconds up to one minute, and an hour for every attempt above 50 failures
         * (24 guesses a day instead of a lock for good).
         */
        val PRODUCTION = LockoutPolicy(
            graceAttempts = 5,
            backoffBaseSeconds = 1.0,
            backoffCapSeconds = 60.0,
            longPauseAfter = 50,
            longPauseSeconds = 3600,
        )

        /** The state after an attempt that did not match; written BEFORE the check, so a process that dies mid-check still counted. */
        fun counted(prior: LockoutState, nowWallMillis: Long, nowMonoMillis: Long, nowBootId: Long): LockoutState =
            LockoutState(if (prior.attempts == Int.MAX_VALUE) prior.attempts else prior.attempts + 1, nowWallMillis, nowMonoMillis, nowBootId)

        fun nextState(after: Match, counted: LockoutState): LockoutState = when (after) {
            Match.REAL, Match.DURESS -> LockoutState.EMPTY
            Match.NEITHER -> counted
        }
    }
}
