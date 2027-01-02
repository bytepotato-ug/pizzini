package app.pizzini.android.lock

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ConfirmedPresenceTest {
    private var now = 1_000L
    private fun issue() = ConfirmedPresence { now }

    @Test
    fun aFreshTokenIsRedeemedOnce() {
        val t = issue()
        now += 119_000
        assertTrue(t.redeem())
        assertFalse(t.redeem())
    }

    @Test
    fun theLastSecondCountsAndTheNextOneDoesNot() {
        val edge = issue()
        now += 120_000
        assertTrue(edge.redeem())
        val late = issue()
        now += 121_000
        assertFalse(late.redeem())
    }

    @Test
    fun anExpiredTokenIsGoneEvenIfItIsTriedAgainWithinTheWindow() {
        val t = issue()
        now += 121_000
        assertFalse(t.redeem())
        now -= 100_000
        assertFalse(t.redeem())
    }

    @Test
    fun aClockThatWentBackwardsInvalidatesTheToken() {
        val t = issue()
        now -= 10_000
        assertFalse(t.redeem())
    }

    @Test
    fun onlyAFreshConfirmationPermitsASettingChange() {
        assertFalse(null.permitsSettingChange())
        assertFalse(Confirmation.Cancelled.permitsSettingChange())
        assertTrue(Confirmation.Unavailable.permitsSettingChange())
        val c = Confirmation.Confirmed(issue())
        assertTrue(c.permitsSettingChange())
        assertFalse(c.permitsSettingChange())
        val old = Confirmation.Confirmed(issue())
        now += 121_000
        assertFalse(old.permitsSettingChange())
    }
}
