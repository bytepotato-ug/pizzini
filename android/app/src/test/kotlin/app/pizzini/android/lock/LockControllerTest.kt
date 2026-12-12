package app.pizzini.android.lock

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class LockControllerTest {
    private val clocks = Clocks()
    private val kdf = FakeKdf()
    private val store = MemoryLockStore()

    private fun fresh() = controller(store, clocks, kdf)

    private fun withPasscodes(duress: Boolean = true, autoLock: AutoLock = AutoLock.IMMEDIATELY): LockController {
        val c = fresh()
        c.setPasscode("real-pass-1", null)
        if (duress) c.setDuressPasscode("duress-pass-2", "real-pass-1")
        c.setAutoLock(autoLock)
        return c
    }

    private fun errorOf(block: () -> Unit): PasscodeError = assertThrows(PasscodeException::class.java) { block() }.error

    // ───── cold start and the auto lock ─────

    @Test
    fun aColdStartIsLockedOnlyWhenAPasscodeIsSet() {
        assertFalse(fresh().locked.value)
        withPasscodes(duress = false)
        assertTrue(fresh().locked.value)
    }

    @Test
    fun theDuressPasscodeAloneCountsAsAGate() {
        store.saved = LockState(null, PasscodeVerifier(kdf).makeSlot("duress-pass-2"), LockoutState.EMPTY, AutoLock.IMMEDIATELY)
        assertTrue(fresh().locked.value)
    }

    @Test
    fun nothingLocksWithoutAPasscode() {
        val c = fresh()
        c.onBackgrounded()
        clocks.uptime += 3_600_000
        c.onForegrounded()
        assertFalse(c.locked.value)
    }

    @Test
    fun anUnreadableStateAtStartLocksInsteadOfOpening() {
        withPasscodes()
        store.unavailable = true
        val c = fresh()
        assertTrue(c.locked.value)
        assertEquals(PasscodeOutcome.Unavailable, c.submit("real-pass-1"))
        // After the next unlock of the phone the same controller reads the state and works.
        store.unavailable = false
        assertEquals(PasscodeOutcome.Unlocked, c.submit("real-pass-1"))
    }

    @Test
    fun theAutoLockTimeIsHonoured() {
        val cases = listOf(
            AutoLock.IMMEDIATELY to 0L,
            AutoLock.ONE_MINUTE to 60_000L,
            AutoLock.FIVE_MINUTES to 300_000L,
            AutoLock.FIFTEEN_MINUTES to 900_000L,
        )
        for ((timeout, ms) in cases) {
            store.saved = null
            val c = withPasscodes(autoLock = timeout)
            c.unlock()
            // One millisecond short (not for "immediately"): still open.
            if (ms > 0) {
                c.onBackgrounded()
                clocks.uptime += ms - 1
                c.onForegrounded()
                assertFalse("$timeout just before", c.locked.value)
            }
            c.onBackgrounded()
            clocks.uptime += ms
            c.onForegrounded()
            assertTrue("$timeout at the limit", c.locked.value)
        }
    }

    @Test
    fun aReturnWithoutANoteLocks() {
        val c = withPasscodes(autoLock = AutoLock.FIFTEEN_MINUTES)
        c.unlock()
        c.onForegrounded()
        assertTrue(c.locked.value)
    }

    @Test
    fun aRotationDoesNotLock() {
        val c = withPasscodes()
        c.unlock()
        c.onConfigurationChange()
        c.onForegrounded()
        assertFalse(c.locked.value)
        // The skip is used once: the next return without a note locks again.
        c.onForegrounded()
        assertTrue(c.locked.value)
    }

    @Test
    fun theWallClockCannotExtendTheUnlockWindow() {
        val c = withPasscodes(autoLock = AutoLock.ONE_MINUTE)
        c.unlock()
        c.onBackgrounded()
        clocks.wall -= 7 * 86_400_000L // the clock is wound back
        clocks.uptime += 61_000
        c.onForegrounded()
        assertTrue(c.locked.value)
    }

    // ───── entry ─────

    @Test
    fun theRealPasscodeUnlocksOnlyWhenTheCallerDropsTheLock() {
        val c = withPasscodes()
        c.lockNow()
        assertEquals(PasscodeOutcome.Unlocked, c.submit("real-pass-1"))
        assertTrue(c.locked.value) // the coordinator pads first
        assertTrue(c.busy)
        c.unlock()
        assertFalse(c.locked.value)
        assertFalse(c.busy)
    }

    @Test
    fun aWrongEntryKeepsTheLockAndCountsUp() {
        val c = withPasscodes()
        assertEquals(PasscodeOutcome.Wrong, c.submit("nope-nope"))
        assertEquals(1, store.saved!!.lockout.attempts)
        assertEquals(clocks.wall, store.saved!!.lockout.lastFailedAtMillis)
    }

    @Test
    fun theDuressPasscodeAsksForAWipeAndRefusesEverythingMeanwhile() {
        val c = withPasscodes()
        assertEquals(PasscodeOutcome.Duress, c.submit("duress-pass-2"))
        assertTrue(c.busy)
        // A panicked second entry, even the right one, is bounced as wrong while the wipe runs.
        assertEquals(PasscodeOutcome.Wrong, c.submit("real-pass-1"))
        c.finishDuress()
        assertFalse(c.locked.value)
        assertFalse(c.busy)
    }

    @Test
    fun theStateAfterRealAndAfterDuressIsTheSame() {
        val a = withPasscodes()
        assertEquals(PasscodeOutcome.Wrong, a.submit("nope-nope"))
        val before = store.saved!!
        val savesBefore = store.saves.get()
        a.submit("real-pass-1")
        val afterReal = store.saved!!.lockout
        assertEquals(savesBefore + 1, store.saves.get())

        store.saved = before
        val b = fresh()
        b.submit("duress-pass-2")
        assertEquals(afterReal, store.saved!!.lockout)
        assertEquals(LockoutState.EMPTY, afterReal)
        assertEquals(savesBefore + 2, store.saves.get())
    }

    @Test
    fun everyKindOfEntryWritesTheStateOnceAndCostsTwoDerivations() {
        for (entry in listOf("real-pass-1", "duress-pass-2", "wrong-entry")) {
            store.saved = null
            val c = withPasscodes()
            val saves = store.saves.get()
            val calls = kdf.calls.get()
            c.submit(entry)
            assertEquals(entry, saves + 1, store.saves.get())
            assertEquals(entry, calls + 2, kdf.calls.get())
        }
    }

    // ───── lockout ─────

    @Test
    fun afterFiveFreeTyposTheBackoffStartsAndRunsNoHash() {
        val c = withPasscodes()
        repeat(5) { assertEquals(PasscodeOutcome.Wrong, c.submit("nope-nope")) }
        assertEquals(PasscodeOutcome.Wrong, c.submit("nope-nope")) // the sixth wrong one is still tried; then the delay starts
        val calls = kdf.calls.get()
        val out = c.submit("real-pass-1")
        assertTrue(out is PasscodeOutcome.LockedOut)
        assertEquals(clocks.wall + 1_000, (out as PasscodeOutcome.LockedOut).retryAtMillis)
        assertEquals("a blocked attempt runs no password hash", calls, kdf.calls.get())
        clocks.wall += 1_000
        assertEquals(PasscodeOutcome.Unlocked, c.submit("real-pass-1"))
    }

    @Test
    fun theLockoutSurvivesAKillOfTheProcess() {
        val c = withPasscodes()
        repeat(7) { c.submit("nope-nope") }
        val again = fresh() // a new process on the same store
        assertTrue(again.locked.value)
        assertTrue(again.submit("real-pass-1") is PasscodeOutcome.LockedOut)
    }

    @Test
    fun aPermanentLockIsNotAWipe() {
        store.saved = LockState(PasscodeVerifier(kdf).makeSlot("real-pass-1"), null, LockoutState(51, clocks.wall), AutoLock.IMMEDIATELY)
        val c = fresh()
        assertEquals(PasscodeOutcome.PermanentlyLocked, c.submit("real-pass-1"))
        assertFalse(store.erased)
        assertNotNull(store.saved!!.real)
    }

    @Test
    fun aFailedWriteOfTheCounterDoesNotStopTheUnlock() {
        val c = withPasscodes()
        store.failSave = true
        assertEquals(PasscodeOutcome.Unlocked, c.submit("real-pass-1"))
    }

    // ───── settings rules ─────

    @Test
    fun aPasscodeMustBeLongEnough() {
        val c = fresh()
        assertEquals(PasscodeError.EMPTY, errorOf { c.setPasscode("", null) })
        assertEquals(PasscodeError.TOO_SHORT, errorOf { c.setPasscode("12345", null) })
        c.setPasscode("123456", null)
        assertTrue(c.config.value.hasPasscode)
    }

    @Test
    fun changingOrRemovingNeedsTheCurrentPasscode() {
        val c = withPasscodes(duress = false)
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.setPasscode("new-pass-33", null) })
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.setPasscode("new-pass-33", "wrong") })
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.removePasscode("wrong") })
        c.setPasscode("new-pass-33", "real-pass-1")
        assertTrue(c.verifyReal("new-pass-33"))
        assertFalse(c.verifyReal("real-pass-1"))
    }

    @Test
    fun theDuressPasscodeNeedsTheRealOneAndMustDifferFromIt() {
        val c = fresh()
        assertEquals(PasscodeError.NO_REAL_PASSCODE, errorOf { c.setDuressPasscode("duress-pass-2", "x") })
        c.setPasscode("918273", null)
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.setDuressPasscode("024681", "918272") })
        for (similar in listOf("918273", "918274", "91827", "9182730", "918237")) {
            assertEquals(similar, PasscodeError.TOO_SIMILAR_TO_REAL, errorOf { c.setDuressPasscode(similar, "918273") })
        }
        assertEquals(PasscodeError.TOO_SHORT, errorOf { c.setDuressPasscode("02468", "918273") })
        assertFalse(c.config.value.hasDuress)
        c.setDuressPasscode("918200", "918273") // two edits: fine
        assertTrue(c.config.value.hasDuress)
    }

    @Test
    fun theAppPasscodeCannotBecomeTheDuressPasscode() {
        val c = withPasscodes()
        assertEquals(PasscodeError.SAME_AS_EXISTING, errorOf { c.setPasscode("duress-pass-2", "real-pass-1") })
    }

    @Test
    fun removingThePasscodeRemovesTheDuressPasscodeAndOpensTheGate() {
        val c = withPasscodes()
        c.removePasscode("real-pass-1")
        assertEquals(LockConfig(false, false, AutoLock.IMMEDIATELY), c.config.value)
        assertFalse(c.gateActive)
        assertFalse(fresh().locked.value)
    }

    @Test
    fun aFailedSaveLeavesTheOldStateAndSaysSo() {
        val c = withPasscodes(duress = false)
        store.failSave = true
        assertEquals(PasscodeError.SAVE_FAILED, errorOf { c.setPasscode("new-pass-33", "real-pass-1") })
        assertTrue(c.verifyReal("real-pass-1"))
        assertFalse(c.verifyReal("new-pass-33"))
    }

    @Test
    fun settingsAreReadBackAfterARestart() {
        withPasscodes(autoLock = AutoLock.FIVE_MINUTES)
        val c = fresh()
        assertEquals(LockConfig(true, true, AutoLock.FIVE_MINUTES), c.config.value)
    }
}
