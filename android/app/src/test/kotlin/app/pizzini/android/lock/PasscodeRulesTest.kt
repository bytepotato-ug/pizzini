package app.pizzini.android.lock

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The rules pinned down by `DuressPinSimilarityTests.swift` and `PasscodeLockoutPolicyTests.swift`. */
class PasscodeRulesTest {
    // ───── similarity (DuressPinSimilarityTests) ─────

    @Test
    fun osaDistanceCountsTheFourTypoClasses() {
        assertEquals(0, PasscodeRules.osaDistance("123456", "123456"))
        assertEquals(1, PasscodeRules.osaDistance("123456", "123457")) // substitution
        assertEquals(1, PasscodeRules.osaDistance("123456", "12346")) // deletion
        assertEquals(1, PasscodeRules.osaDistance("123456", "1234567")) // insertion
        assertEquals(1, PasscodeRules.osaDistance("123456", "123465")) // adjacent swap
        assertEquals(2, PasscodeRules.osaDistance("123456", "123478"))
        assertEquals(3, PasscodeRules.osaDistance("", "abc"))
        assertEquals(3, PasscodeRules.osaDistance("abc", ""))
    }

    @Test
    fun osaDistanceCountsCodePointsNotUtf16Units() {
        // One emoji is two UTF-16 units; swapping it for another is ONE substitution.
        assertEquals(1, PasscodeRules.osaDistance("abcde😀", "abcde😁"))
        assertEquals(6, PasscodeRules.length("abcde😀"))
    }

    @Test
    fun thresholdIsTheImmediateTypoNeighbourhood() {
        assertEquals(1, PasscodeRules.MAX_CONFUSABLE_EDIT_DISTANCE)
        assertEquals(6, PasscodeRules.MIN_LENGTH)
    }

    @Test
    fun rejectsADuressPinOneTypoFromTheRealPin() {
        val real = "918273"
        for (duress in listOf("918273", "918274", "91827", "9182730", "918237")) {
            assertTrue(duress, PasscodeRules.duressTooSimilarToReal(real, duress))
        }
    }

    @Test
    fun acceptsADuressPinTwoOrMoreEditsAway() {
        val real = "918273"
        for (duress in listOf("918200", "024681", "91827300")) assertFalse(duress, PasscodeRules.duressTooSimilarToReal(real, duress))
    }

    // ───── lockout policy (PasscodeLockoutPolicyTests) ─────

    private val policy = LockoutPolicy(graceAttempts = 3, backoffBaseSeconds = 1.0, backoffCapSeconds = 8.0, hardCeiling = 10)
    private val t0 = 1_700_000_000_000L

    @Test
    fun graceAttemptsAreAllowed() {
        for (n in 0..3) assertEquals("attempts=$n", LockoutDecision.Allow, policy.decision(n, null, t0))
    }

    @Test
    fun firstAttemptPastGraceBlocksUntilTheBaseDelay() {
        val d = policy.decision(4, t0, t0 + 500)
        assertEquals(LockoutDecision.Blocked(t0 + 1000), d)
        // Exactly at the retry time the attempt is allowed.
        assertEquals(LockoutDecision.Allow, policy.decision(4, t0, t0 + 1000))
    }

    @Test
    fun backoffDoublesAndIsCapped() {
        for ((attempts, delay) in listOf(5 to 2L, 6 to 4L, 7 to 8L, 8 to 8L, 9 to 8L, 10 to 8L)) {
            assertEquals("attempts=$attempts", LockoutDecision.Blocked(t0 + delay * 1000), policy.decision(attempts, t0, t0 + delay * 1000 - 500))
        }
    }

    @Test
    fun theHardCeilingIsPermanent() {
        val d = policy.decision(policy.hardCeiling + 1, t0, t0 + 86_400_000L * 365)
        assertEquals(LockoutDecision.PermanentlyLocked, d)
    }

    @Test
    fun aMissingTimestampFailsOpen() {
        assertEquals(LockoutDecision.Allow, policy.decision(7, null, t0))
    }

    @Test
    fun productionPolicyIsFiveFreeThenOneMinuteCapAndFiftyCeiling() {
        val p = LockoutPolicy.PRODUCTION
        assertEquals(5, p.graceAttempts)
        assertEquals(50, p.hardCeiling)
        assertEquals(LockoutDecision.Allow, p.decision(5, t0, t0))
        assertEquals(LockoutDecision.Blocked(t0 + 1_000), p.decision(6, t0, t0))
        assertEquals(LockoutDecision.Blocked(t0 + 60_000), p.decision(40, t0, t0))
        assertEquals(LockoutDecision.Allow, p.decision(50, t0, t0 + 60_000))
        assertEquals(LockoutDecision.PermanentlyLocked, p.decision(51, t0, t0 + 60_000))
    }

    @Test
    fun realResetsTheCounter() {
        assertEquals(LockoutState.EMPTY, LockoutPolicy.nextState(Match.REAL, LockoutState(7, t0), t0))
    }

    /** The load bearing duress invariant: a duress entry leaves the same persisted state as a real unlock. */
    @Test
    fun duressProducesTheStateOfAnUnlock() {
        val prior = LockoutState(9, t0)
        assertEquals(LockoutPolicy.nextState(Match.REAL, prior, t0), LockoutPolicy.nextState(Match.DURESS, prior, t0))
        assertEquals(LockoutState.EMPTY, LockoutPolicy.nextState(Match.DURESS, prior, t0))
    }

    @Test
    fun neitherIncrementsAndStampsTheTime() {
        val next = LockoutPolicy.nextState(Match.NEITHER, LockoutState(4, t0), t0 + 10_000)
        assertEquals(LockoutState(5, t0 + 10_000), next)
    }
}
