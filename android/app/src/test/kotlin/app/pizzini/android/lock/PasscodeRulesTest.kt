package app.pizzini.android.lock

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The rules pinned down by `DuressPinSimilarityTests.swift` and `PasscodeLockoutPolicyTests.swift`. */
class PasscodeRulesTest {
    // ───── easy guesses ─────

    @Test
    fun theEasyGuessesAreWeak() {
        for (code in listOf("111111", "000000", "aaaaaa", "123456", "654321", "abcdef", "987654321", "121212", "123123", "abcabc", "112233", "QWERTY", "Password", "Pizzini", "12345678")) {
            assertTrue(code, PasscodeRules.isWeak(code))
        }
    }

    @Test
    fun otherCodesAreNotWeak() {
        for (code in listOf("123457", "112234", "1234567a", "correct horse", "Zx9!qL", "159357", "12341234", "abcdeg")) {
            assertFalse(code, PasscodeRules.isWeak(code))
        }
    }

    @Test
    fun theWeakRulesCountCodePointsAndFoldOnlyAscii() {
        assertTrue(PasscodeRules.isWeak("😀😀😀😀😀😀"))
        assertTrue(PasscodeRules.isWeak("ÄÖÄÖÄÖ"))
        assertFalse(PasscodeRules.isWeak("ÄÖäöÄÖ"))
        assertFalse(PasscodeRules.isWeak(""))
    }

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

    // ───── lockout policy (the shared table of the iOS PasscodeLockoutPolicyTests) ─────

    private val policy = LockoutPolicy.PRODUCTION
    private val wall = 1_700_000_000_000L
    private val boot = 7L

    /** A counter whose last failure was at [last] seconds on the monotonic clock, in the same start as [boot]. */
    private fun state(attempts: Int, lastSeconds: Double = 1000.0, bootId: Long = boot, mono: Boolean = true) =
        LockoutState(attempts, wall, if (mono) (lastSeconds * 1000).toLong() else -1, bootId)

    private fun at(attempts: Int, nowSeconds: Double, state: LockoutState = state(attempts)) =
        policy.decision(state, (nowSeconds * 1000).toLong(), boot, wall + 5_000_000)

    private fun assertBlockedFor(restSeconds: Double, d: LockoutDecision) {
        assertTrue(d.toString(), d is LockoutDecision.Blocked)
        assertEquals(wall + 5_000_000 + (restSeconds * 1000).toLong(), (d as LockoutDecision.Blocked).retryAtMillis)
    }

    @Test
    fun graceAttemptsAreAllowed() {
        for (n in 0..5) assertEquals("attempts=$n", LockoutDecision.Allow, at(n, 1000.0))
    }

    @Test
    fun theSharedTableOfValues() {
        assertBlockedFor(0.5, at(6, 1000.5))
        assertEquals(LockoutDecision.Allow, at(6, 1001.0))
        assertBlockedFor(1.0, at(11, 1031.0))
        assertBlockedFor(1.0, at(12, 1059.0)) // the cap is 60 s, not 64
        assertEquals(LockoutDecision.Allow, at(12, 1060.0))
        assertEquals(LockoutDecision.Allow, at(50, 1060.0))
        assertBlockedFor(1.0, at(51, 4599.0))
        assertEquals(LockoutDecision.Allow, at(51, 4600.0))
        assertBlockedFor(1.0, at(1000, 4599.0)) // no overflow of the power
        assertEquals(LockoutDecision.Allow, at(1000, 4600.0))
    }

    @Test
    fun theDelayTable() {
        for ((n, seconds) in listOf(0 to 0L, 5 to 0L, 6 to 1L, 7 to 2L, 11 to 32L, 12 to 60L, 50 to 60L, 51 to 3600L, 1000 to 3600L, Int.MAX_VALUE to 3600L)) {
            assertEquals("attempts=$n", seconds * 1000, policy.delayMillis(n))
        }
    }

    @Test
    fun anotherStartRestartsTheFullWaitAndStampsTheCounter() {
        val d = policy.decision(state(8, 1000.0, bootId = 3), 5_000, boot, wall)
        assertTrue(d is LockoutDecision.Blocked)
        d as LockoutDecision.Blocked
        assertEquals(wall + 4_000, d.retryAtMillis)
        assertEquals(LockoutState(8, wall, 5_000, boot), d.restamped)
    }

    @Test
    fun anotherBootIdRestartsTheWaitEvenWhenTheMonotonicClockRanForward() {
        // The last failure was at 1000 s of the previous start; the new start already shows 5000 s. Only the boot id tells
        // that these two readings are not comparable, so the full wait of 4 s starts again.
        val d = policy.decision(state(8, 1000.0, bootId = 3), 5_000_000, boot, wall)
        assertTrue(d is LockoutDecision.Blocked)
        d as LockoutDecision.Blocked
        assertEquals(wall + 4_000, d.retryAtMillis)
        assertEquals(LockoutState(8, wall, 5_000_000, boot), d.restamped)
    }

    @Test
    fun aCounterOfTheFirstLayoutRestartsTheFullWait() {
        val old = LockoutState(8, wall - 3_600_000)
        val d = policy.decision(old, 5_000, boot, wall) as LockoutDecision.Blocked
        assertEquals(wall + 4_000, d.retryAtMillis)
        assertEquals(LockoutState(8, wall, 5_000, boot), d.restamped)
    }

    @Test
    fun theWallClockHasNoSayInTheSameStart() {
        // Two days forward on the wall clock, two seconds on the monotonic one: still blocked (delay of 8 attempts is 4 s).
        val d = policy.decision(state(8, 1000.0), 1_002_000, boot, wall + 2 * 86_400_000L)
        assertTrue(d is LockoutDecision.Blocked)
        assertNull((d as LockoutDecision.Blocked).restamped)
        assertEquals(wall + 2 * 86_400_000L + 2_000, d.retryAtMillis)
    }

    @Test
    fun aMonotonicClockThatWentBackwardsIsAnotherStart() {
        val d = policy.decision(state(8, 1000.0), 500_000, boot, wall)
        assertNotNull((d as LockoutDecision.Blocked).restamped)
    }

    @Test
    fun withoutABootIdTheMonotonicClockAloneCarriesTheWait() {
        val s = LockoutState(8, wall, 1_000_000, LockoutState.NONE)
        assertEquals(LockoutDecision.Allow, policy.decision(s, 1_004_000, LockoutState.NONE, wall))
        assertNull((policy.decision(s, 1_001_000, LockoutState.NONE, wall) as LockoutDecision.Blocked).restamped)
    }

    @Test
    fun aCounterNeverStampedFailsOpen() {
        assertEquals(LockoutDecision.Allow, policy.decision(LockoutState(7, null), 1000, boot, wall))
    }

    @Test
    fun productionPolicyIsFiveFreeThenOneMinuteCapAndAnHourAboveFifty() {
        assertEquals(5, policy.graceAttempts)
        assertEquals(50, policy.longPauseAfter)
        assertEquals(3600L, policy.longPauseSeconds)
    }

    @Test
    fun realResetsTheCounter() {
        assertEquals(LockoutState.EMPTY, LockoutPolicy.nextState(Match.REAL, state(7)))
    }

    /** The load bearing duress invariant: a duress entry leaves the same persisted state as a real unlock. */
    @Test
    fun duressProducesTheStateOfAnUnlock() {
        val counted = LockoutPolicy.counted(state(9), wall, 2_000, boot)
        assertEquals(LockoutPolicy.nextState(Match.REAL, counted), LockoutPolicy.nextState(Match.DURESS, counted))
        assertEquals(LockoutState.EMPTY, LockoutPolicy.nextState(Match.DURESS, counted))
    }

    @Test
    fun neitherKeepsTheCountedState() {
        val counted = LockoutPolicy.counted(LockoutState(4, wall), wall + 10_000, 2_000, boot)
        assertEquals(LockoutState(5, wall + 10_000, 2_000, boot), counted)
        assertEquals(counted, LockoutPolicy.nextState(Match.NEITHER, counted))
    }
}
