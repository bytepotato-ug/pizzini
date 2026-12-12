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

    /** Length in characters as the user counts them (code points; iOS counts grapheme clusters, the two agree for ASCII). */
    fun length(passcode: String): Int = passcode.codePointCount(0, passcode.length)
}

/**
 * Persisted failed-attempt state (`LockoutState`). [lastFailedAtMillis] is wall clock time of the latest failure, or null when
 * there is none on record. The wall clock is used on purpose: the counter has to mean something after a reboot.
 */
data class LockoutState(val attempts: Int, val lastFailedAtMillis: Long?) {
    companion object {
        val EMPTY = LockoutState(0, null)
    }
}

sealed interface LockoutDecision {
    /** The attempt may proceed to the (slow) verification. */
    data object Allow : LockoutDecision

    /** Temporarily blocked until [retryAtMillis]. The verification does NOT run, so waiting out the backoff also costs no CPU. */
    data class Blocked(val retryAtMillis: Long) : LockoutDecision

    /** The hard ceiling is passed. There is deliberately no wipe here: a wrong guess must never destroy the owner's data. */
    data object PermanentlyLocked : LockoutDecision
}

/**
 * The backoff state machine of `PasscodeLockoutPolicy.swift`. Pure functions, so it is tested without a clock or a disk.
 *
 * The anti-leak rule the duress feature depends on: [nextState] gives the SAME value for [Match.REAL] and [Match.DURESS] (the
 * counter is reset), and the caller writes it in every branch, so nothing that is stored shows which passcode matched.
 */
data class LockoutPolicy(
    val graceAttempts: Int,
    val backoffBaseSeconds: Double,
    val backoffCapSeconds: Double,
    val hardCeiling: Int,
) {
    fun decision(attempts: Int, lastFailedAtMillis: Long?, nowMillis: Long): LockoutDecision {
        if (attempts > hardCeiling) return LockoutDecision.PermanentlyLocked
        if (attempts <= graceAttempts) return LockoutDecision.Allow
        // Past the grace: wait until the last failure plus the delay. Without a timestamp (a damaged record) fail open.
        val last = lastFailedAtMillis ?: return LockoutDecision.Allow
        val exponent = min(attempts - graceAttempts - 1, 40)
        val delaySeconds = min(backoffBaseSeconds * 2.0.pow(exponent), backoffCapSeconds)
        val retryAt = last + (delaySeconds * 1000).toLong()
        return if (nowMillis < retryAt) LockoutDecision.Blocked(retryAt) else LockoutDecision.Allow
    }

    companion object {
        /** Five typos for free, then 1, 2, 4, 8 ... seconds up to one minute, and a permanent block above 50 failures. */
        val PRODUCTION = LockoutPolicy(graceAttempts = 5, backoffBaseSeconds = 1.0, backoffCapSeconds = 60.0, hardCeiling = 50)

        fun nextState(after: Match, prior: LockoutState, nowMillis: Long): LockoutState = when (after) {
            Match.REAL, Match.DURESS -> LockoutState.EMPTY
            Match.NEITHER -> LockoutState(prior.attempts + 1, nowMillis)
        }
    }
}
