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
        c.setPasscode("real-pass-1", null, confirmed())
        if (duress) c.setDuressPasscode("duress-pass-2", "real-pass-1")
        c.setAutoLock(autoLock, confirmed())
        return c
    }

    // Through the counted check, as the settings do: there is no uncounted way to ask.
    private fun isReal(c: LockController, entry: String): Boolean = c.confirmCurrent(entry) == ConfirmOutcome.Ok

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
    fun runtimeExceptionStaysLocked() {
        withPasscodes()
        store.broken = IllegalStateException("provider died")
        // No crash at start, no open lock: the app stays locked and answers "not available".
        val c = fresh()
        assertTrue(c.locked.value)
        assertEquals(PasscodeOutcome.Unavailable, c.submit("real-pass-1"))
        c.onForegrounded()
        assertTrue(c.locked.value)
        store.broken = null
        assertEquals(PasscodeOutcome.Unlocked, c.submit("real-pass-1"))
    }

    @Test
    fun theResetNoticeIsRaisedOnceAndStaysDismissed() {
        store.wasReset = true
        val c = fresh()
        assertTrue(c.resetNotice.value)
        c.acknowledgeResetNotice()
        assertFalse(c.resetNotice.value)
        // A later save must not bring it back.
        c.setPasscode("real-pass-1", null, confirmed())
        assertFalse(c.resetNotice.value)
    }

    @Test
    fun noResetNoticeWithoutAReset() {
        assertFalse(fresh().resetNotice.value)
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
        assertEquals(savesBefore + 2, store.saves.get())

        store.saved = before
        val b = fresh()
        b.submit("duress-pass-2")
        assertEquals(afterReal, store.saved!!.lockout)
        assertEquals(LockoutState.EMPTY, afterReal)
        assertEquals(savesBefore + 4, store.saves.get())
    }

    @Test
    fun everyKindOfEntryWritesTheStateTwiceAndCostsTwoDerivations() {
        for (entry in listOf("real-pass-1", "duress-pass-2", "wrong-entry")) {
            store.saved = null
            val c = withPasscodes()
            val saves = store.saves.get()
            val calls = kdf.calls.get()
            c.submit(entry)
            assertEquals(entry, saves + 2, store.saves.get())
            assertEquals(entry, calls + 2, kdf.calls.get())
        }
    }

    // ───── lockout ─────

    @Test
    fun afterFiveFreeTyposTheBackoffStarts() {
        val c = withPasscodes()
        repeat(5) { assertEquals(PasscodeOutcome.Wrong, c.submit("nope-nope")) }
        assertEquals(PasscodeOutcome.Wrong, c.submit("nope-nope")) // the sixth wrong one is still tried; then the delay starts
        val calls = kdf.calls.get()
        val out = c.submit("real-pass-1")
        assertTrue(out is PasscodeOutcome.LockedOut)
        assertEquals(clocks.wall + 1_000, (out as PasscodeOutcome.LockedOut).retryAtMillis)
        assertEquals("a blocked attempt is checked all the same, so it costs the same", calls + 2, kdf.calls.get())
        clocks.wall += 1_000
        clocks.uptime += 1_000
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

    private fun seed(attempts: Int, mono: Long = clocks.uptime, boot: Long = clocks.boot, duress: Boolean = true) {
        val v = PasscodeVerifier(kdf)
        store.saved = LockState(
            v.makeSlot("real-pass-1"),
            if (duress) v.makeSlot("duress-pass-2") else null,
            LockoutState(attempts, clocks.wall, mono, boot),
            AutoLock.IMMEDIATELY,
        )
    }

    @Test
    fun duressDuringBlockWipes() {
        seed(20)
        val c = fresh()
        assertEquals(PasscodeOutcome.Duress, c.submit("duress-pass-2"))
        assertTrue(c.busy)
        c.finishDuress()
        assertTrue(store.erased)
    }

    @Test
    fun realDuringBlockStaysLocked() {
        seed(20)
        val c = fresh()
        val calls = kdf.calls.get()
        val out = c.submit("real-pass-1")
        assertEquals(PasscodeOutcome.LockedOut(clocks.wall + 60_000), out)
        assertEquals("the check runs anyway, so the time says nothing", calls + 2, kdf.calls.get())
        assertEquals("a blocked entry is not counted", 20, store.saved!!.lockout.attempts)
        assertTrue(c.locked.value)
        assertFalse(c.busy)
        // The real passcode does not get in after the wait only because it was typed during it: it has to be typed again.
        assertEquals(PasscodeOutcome.LockedOut(clocks.wall + 60_000), c.submit("wrong-entry-1"))
        assertEquals(20, store.saved!!.lockout.attempts)
    }

    @Test
    fun countBeforeCheck() {
        // What is on disk while the hash runs is what a process that dies inside the check leaves behind.
        withPasscodes()
        var onDiskDuringCheck = -1
        val spying = object : Kdf {
            override fun derive(passphrase: ByteArray, salt: ByteArray): ByteArray {
                onDiskDuringCheck = store.saved!!.lockout.attempts
                return kdf.derive(passphrase, salt)
            }
        }
        val c = LockController(store, PasscodeVerifier(spying), { clocks.wall }, { clocks.uptime }, { clocks.boot })
        assertEquals(PasscodeOutcome.Unlocked, c.submit("real-pass-1"))
        assertEquals(1, onDiskDuringCheck)
        assertEquals(LockoutState.EMPTY, store.saved!!.lockout)
    }

    @Test
    fun unreadableCounterFailsClosed() {
        withPasscodes()
        store.unavailable = true
        val c = fresh()
        assertTrue(c.locked.value)
        val calls = kdf.calls.get()
        assertEquals(PasscodeOutcome.Unavailable, c.submit("real-pass-1"))
        assertEquals("nothing is checked", calls, kdf.calls.get())
        assertEquals(ConfirmOutcome.Unavailable, c.confirmCurrent("real-pass-1"))
    }

    @Test
    fun noPermanentLock() {
        for (attempts in 51..60) {
            seed(attempts)
            val c = fresh()
            assertEquals(PasscodeOutcome.LockedOut(clocks.wall + 3_600_000), c.submit("real-pass-1"))
            assertFalse(store.erased)
            assertNotNull(store.saved!!.real)
        }
        // After the hour the real passcode opens it again.
        seed(55)
        clocks.uptime += 3_600_000
        clocks.wall += 3_600_000
        assertEquals(PasscodeOutcome.Unlocked, fresh().submit("real-pass-1"))
    }

    @Test
    fun writeFailureRejects() {
        val c = withPasscodes()
        store.failSave = true
        val calls = kdf.calls.get()
        assertEquals(PasscodeOutcome.Unavailable, c.submit("real-pass-1"))
        assertEquals("an attempt that cannot be counted is not checked", calls, kdf.calls.get())
        assertFalse(c.busy)
        store.failSave = false
        store.failNextSaves = 1 // one failure is retried
        assertEquals(PasscodeOutcome.Unlocked, c.submit("real-pass-1"))
    }

    @Test
    fun sameWriteShape() {
        for (entry in listOf("real-pass-1", "duress-pass-2", "wrong-entry")) {
            seed(2)
            val c = fresh()
            val before = store.saves.get()
            c.submit(entry)
            assertEquals(entry, before + 2, store.saves.get())
            assertEquals(entry, LockState.SIZE, store.saved!!.encode().size)
        }
    }

    @Test
    fun theWallClockCannotShortenTheWait() {
        seed(8)
        val c = fresh()
        clocks.wall += 2 * 86_400_000L
        clocks.uptime += 2_000 // the wait of 8 failures is 4 s
        assertTrue(c.submit("real-pass-1") is PasscodeOutcome.LockedOut)
        clocks.uptime += 2_000
        assertEquals(PasscodeOutcome.Unlocked, c.submit("real-pass-1"))
    }

    @Test
    fun aRestartOfThePhoneRestartsTheWait() {
        seed(8)
        clocks.boot += 1
        clocks.uptime = 3_000
        val c = fresh()
        val out = c.submit("real-pass-1")
        assertEquals(PasscodeOutcome.LockedOut(clocks.wall + 4_000), out)
        assertEquals(clocks.boot, store.saved!!.lockout.bootId)
        assertEquals(3_000L, store.saved!!.lockout.lastFailedMonoMillis)
        assertEquals(8, store.saved!!.lockout.attempts)
        clocks.uptime += 3_999
        assertTrue(fresh().submit("real-pass-1") is PasscodeOutcome.LockedOut)
        clocks.uptime += 1
        assertEquals(PasscodeOutcome.Unlocked, fresh().submit("real-pass-1"))
    }

    @Test
    fun aRestartOfThePhoneRestartsTheWaitEvenWhenTheUptimeIsLarger() {
        seed(8)
        clocks.boot += 1
        clocks.uptime += 3_600_000 // looks like an hour has passed, but the reading belongs to another start
        val c = fresh()
        assertEquals(PasscodeOutcome.LockedOut(clocks.wall + 4_000), c.submit("real-pass-1"))
        assertEquals(clocks.boot, store.saved!!.lockout.bootId)
        assertEquals(clocks.uptime, store.saved!!.lockout.lastFailedMonoMillis)
        assertEquals(8, store.saved!!.lockout.attempts)
    }

    @Test
    fun aCounterOfTheFirstLayoutIsStampedAtTheFirstAttempt() {
        seed(8, mono = -1, boot = -1)
        val c = fresh()
        assertEquals(PasscodeOutcome.LockedOut(clocks.wall + 4_000), c.submit("real-pass-1"))
        assertEquals(clocks.uptime, store.saved!!.lockout.lastFailedMonoMillis)
    }

    @Test
    fun aFailedWriteOfTheSecondStepDoesNotStopTheUnlock() {
        val c = withPasscodes()
        store.failNextSaves = 0
        val saves = store.saves.get()
        val real = object : LockStateStore by store {
            var n = 0
            override fun save(state: LockState): Boolean = if (++n == 2) false else store.save(state)
        }
        val c2 = LockController(real, PasscodeVerifier(kdf), { clocks.wall }, { clocks.uptime }, { clocks.boot })
        assertEquals(PasscodeOutcome.Unlocked, c2.submit("real-pass-1"))
        assertEquals(saves + 1, store.saves.get())
        assertNotNull(c)
    }

    // ───── confirmCurrent ─────

    @Test
    fun confirmCurrentSharesTheBudgetOfTheLockScreen() {
        val c = withPasscodes()
        repeat(3) { assertEquals(ConfirmOutcome.Wrong, c.confirmCurrent("nope-nope")) }
        assertEquals(3, store.saved!!.lockout.attempts)
        repeat(2) { assertEquals(PasscodeOutcome.Wrong, c.submit("nope-nope")) }
        assertEquals(ConfirmOutcome.Wrong, c.confirmCurrent("nope-nope"))
        // Six failures: the settings are blocked as well and check nothing.
        val calls = kdf.calls.get()
        assertEquals(ConfirmOutcome.Blocked(clocks.wall + 1_000), c.confirmCurrent("real-pass-1"))
        assertEquals(calls, kdf.calls.get())
        clocks.uptime += 1_000
        clocks.wall += 1_000
        assertEquals(ConfirmOutcome.Ok, c.confirmCurrent("real-pass-1"))
        assertEquals(LockoutState.EMPTY, store.saved!!.lockout)
    }

    @Test
    fun confirmCurrentTakesTheDuressPasscodeForWrongAndWipesNothing() {
        val c = withPasscodes()
        assertEquals(ConfirmOutcome.Wrong, c.confirmCurrent("duress-pass-2"))
        assertEquals(1, store.saved!!.lockout.attempts)
        assertFalse(c.busy)
        assertFalse(store.erased)
    }

    // ───── settings rules ─────

    @Test
    fun aPasscodeMustBeLongEnough() {
        val c = fresh()
        assertEquals(PasscodeError.EMPTY, errorOf { c.setPasscode("", null, confirmed()) })
        assertEquals(PasscodeError.TOO_SHORT, errorOf { c.setPasscode("12345", null, confirmed()) })
        c.setPasscode("123457", null, confirmed())
        assertTrue(c.config.value.hasPasscode)
    }

    @Test
    fun anEasilyGuessedPasscodeIsRefusedForBothCodes() {
        val c = fresh()
        for (weak in listOf("111111", "123456", "abcabc", "Password")) {
            assertEquals(weak, PasscodeError.TOO_WEAK, errorOf { c.setPasscode(weak, null, confirmed()) })
        }
        assertFalse(c.config.value.hasPasscode)
        c.setPasscode("918273", null, confirmed())
        for (weak in listOf("000000", "654321", "112233", "QWERTY")) {
            assertEquals(weak, PasscodeError.TOO_WEAK, errorOf { c.setDuressPasscode(weak, "918273") })
            assertEquals(weak, PasscodeError.TOO_WEAK, errorOf { c.setPasscode(weak, "918273") })
        }
        assertFalse(c.config.value.hasDuress)
        // Typing a weak code at the lock screen is not refused: the rule is for choosing, and an old code must still unlock.
        assertEquals(PasscodeOutcome.Wrong, c.submit("123456"))
    }

    @Test
    fun theFormOfANewCodeIsCheckedBeforeTheCurrentOneIsCounted() {
        val c = withPasscodes()
        assertEquals(PasscodeError.TOO_WEAK, errorOf { c.setPasscode("111111", "wrong-wrong") })
        assertEquals(PasscodeError.TOO_SHORT, errorOf { c.setPasscode("abc", "wrong-wrong") })
        assertEquals(PasscodeError.TOO_WEAK, errorOf { c.setDuressPasscode("123456", "wrong-wrong") })
        assertEquals(0, store.saved!!.lockout.attempts)
        // A well formed code with a wrong current one does count, in the counter of the lock screen.
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.setPasscode("new-pass-33", "wrong-wrong") })
        assertEquals(1, store.saved!!.lockout.attempts)
        // The right current code resets it.
        c.setPasscode("new-pass-33", "real-pass-1")
        assertEquals(0, store.saved!!.lockout.attempts)
    }

    @Test
    fun aBlockedChangeReportsWhenToTryAgain() {
        val c = withPasscodes()
        repeat(6) { assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.setPasscode("new-pass-33", "nope-nope") }) }
        val e = assertThrows(PasscodeException::class.java) { c.setPasscode("new-pass-33", "real-pass-1") }
        assertEquals(PasscodeError.LOCKED_OUT, e.error)
        assertEquals(clocks.wall + 1_000, e.retryAtMillis)
        val d = assertThrows(PasscodeException::class.java) { c.setDuressPasscode("duress-pass-3", "real-pass-1") }
        assertEquals(PasscodeError.LOCKED_OUT, d.error)
    }

    @Test
    fun changingOrRemovingNeedsTheCurrentPasscode() {
        val c = withPasscodes(duress = false)
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.setPasscode("new-pass-33", null) })
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.setPasscode("new-pass-33", "wrong") })
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.removePasscode("wrong") })
        c.setPasscode("new-pass-33", "real-pass-1")
        assertTrue(isReal(c, "new-pass-33"))
        assertFalse(isReal(c, "real-pass-1"))
    }

    @Test
    fun theDuressPasscodeNeedsTheRealOneAndMustDifferFromIt() {
        val c = fresh()
        assertEquals(PasscodeError.NO_REAL_PASSCODE, errorOf { c.setDuressPasscode("duress-pass-2", "x") })
        c.setPasscode("918273", null, confirmed())
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.setDuressPasscode("024681", "918272") })
        for (similar in listOf("918273", "918274", "9182730", "918237")) {
            assertEquals(similar, PasscodeError.TOO_SIMILAR_TO_REAL, errorOf { c.setDuressPasscode(similar, "918273") })
        }
        assertEquals(PasscodeError.TOO_SHORT, errorOf { c.setDuressPasscode("02468", "918273") })
        // A neighbour that is too short is refused for its length, which is checked first.
        assertEquals(PasscodeError.TOO_SHORT, errorOf { c.setDuressPasscode("91827", "918273") })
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
        // The entry cannot be counted, so the current passcode is not even checked: nothing changes.
        assertEquals(PasscodeError.UNAVAILABLE, errorOf { c.setPasscode("new-pass-33", "real-pass-1") })
        store.failSave = false
        assertTrue(isReal(c, "real-pass-1"))
        assertFalse(isReal(c, "new-pass-33"))
        store.failSave = true
        // The first passcode has no entry to count, so the write of the passcode itself is what fails.
        val first = controller(MemoryLockStore().also { it.failSave = true }, clocks, kdf)
        assertEquals(PasscodeError.SAVE_FAILED, errorOf { first.setPasscode("real-pass-1", null, confirmed()) })
        assertFalse(first.config.value.hasPasscode)
    }

    @Test
    fun settingsAreReadBackAfterARestart() {
        withPasscodes(autoLock = AutoLock.FIVE_MINUTES)
        val c = fresh()
        assertEquals(LockConfig(true, true, AutoLock.FIVE_MINUTES), c.config.value)
    }

    // ───── sensitive changes ─────

    @Test
    fun removeDuressNeedsCurrent() {
        val c = withPasscodes()
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.removeDuressPasscode("wrong-wrong") })
        // The duress passcode itself is no way to take the duress passcode away, and it wipes nothing here.
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.removeDuressPasscode("duress-pass-2") })
        assertTrue(c.config.value.hasDuress)
        assertFalse(store.erased)
        c.removeDuressPasscode("real-pass-1")
        assertFalse(c.config.value.hasDuress)
        assertTrue(c.config.value.hasPasscode)
    }

    @Test
    fun removingTheDuressPasscodeWithoutAnAppPasscodeAsksForNothing() {
        store.saved = LockState(null, PasscodeVerifier(kdf).makeSlot("duress-pass-2"), LockoutState.EMPTY, AutoLock.IMMEDIATELY)
        val c = fresh()
        c.removeDuressPasscode("")
        assertFalse(c.config.value.hasDuress)
    }

    @Test
    fun theSettingsCurrentPasscodeChecksShareTheBudgetOfTheLockScreen() {
        val c = withPasscodes()
        // Six wrong guesses through the four settings that ask for the passcode.
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.removeDuressPasscode("nope-nope") })
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.setPasscode("new-pass-33", "nope-nope") })
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.setDuressPasscode("duress-pass-3", "nope-nope") })
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.removePasscode("nope-nope") })
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.removeDuressPasscode("nope-nope") })
        assertEquals(PasscodeError.REAL_INCORRECT, errorOf { c.setPasscode("new-pass-33", "nope-nope") })
        assertEquals(6, store.saved!!.lockout.attempts)
        // Blocked: the right passcode is not even checked, and nothing changes.
        val calls = kdf.calls.get()
        val e = assertThrows(PasscodeException::class.java) { c.removePasscode("real-pass-1") }
        assertEquals(PasscodeError.LOCKED_OUT, e.error)
        assertEquals(clocks.wall + 1_000, e.retryAtMillis)
        assertEquals(calls, kdf.calls.get())
        assertTrue(c.config.value.hasPasscode)
        clocks.uptime += 1_000
        clocks.wall += 1_000
        c.removePasscode("real-pass-1")
        assertFalse(c.config.value.hasPasscode)
    }

    @Test
    fun anUnreadableCounterStopsTheChangeBeforeAnythingIsChecked() {
        val c = withPasscodes()
        store.failSave = true
        val calls = kdf.calls.get()
        assertEquals(PasscodeError.UNAVAILABLE, errorOf { c.removeDuressPasscode("real-pass-1") })
        assertEquals(calls, kdf.calls.get())
        assertTrue(c.config.value.hasDuress)
    }

    @Test
    fun theFirstPasscodeNeedsAFreshDeviceConfirmation() {
        val c = fresh()
        for (none in listOf(null, Confirmation.Cancelled)) {
            assertEquals(PasscodeError.NOT_CONFIRMED, errorOf { c.setPasscode("real-pass-1", null, none) })
            assertFalse(c.config.value.hasPasscode)
        }
        // A token that was already used does not do it twice.
        val used = ConfirmedPresence { 0L }.also { it.redeem() }
        assertEquals(PasscodeError.NOT_CONFIRMED, errorOf { c.setPasscode("real-pass-1", null, Confirmation.Confirmed(used)) })
        assertFalse(c.config.value.hasPasscode)
        // A phone without a screen lock has nothing to confirm with: the form's own checks are the only step.
        c.setPasscode("real-pass-1", null, Confirmation.Unavailable)
        assertTrue(c.config.value.hasPasscode)
    }

    @Test
    fun theFirstPasscodeTokenIsUsedUpByTheChange() {
        val c = fresh()
        val token = Confirmation.Confirmed(ConfirmedPresence { 0L })
        c.setPasscode("real-pass-1", null, token)
        c.removePasscode("real-pass-1")
        assertEquals(PasscodeError.NOT_CONFIRMED, errorOf { c.setPasscode("real-pass-2", null, token) })
    }

    @Test
    fun autoLockLoosenRule() {
        val order = AutoLock.entries
        assertEquals(listOf(AutoLock.IMMEDIATELY, AutoLock.ONE_MINUTE, AutoLock.FIVE_MINUTES, AutoLock.FIFTEEN_MINUTES), order)
        for ((i, from) in order.withIndex()) {
            for ((j, to) in order.withIndex()) {
                assertEquals("$from to $to", j > i, from.loosens(to))
                val c = controller(MemoryLockStore(), clocks, kdf)
                c.setPasscode("real-pass-1", null, confirmed())
                c.setAutoLock(from, confirmed())
                if (j > i) {
                    // Longer: nothing without the device lock, and the setting stays.
                    for (none in listOf(null, Confirmation.Cancelled)) {
                        assertEquals(PasscodeError.NOT_CONFIRMED, errorOf { c.setAutoLock(to, none) })
                        assertEquals(from, c.config.value.autoLock)
                    }
                    c.setAutoLock(to, confirmed())
                } else {
                    // The same or shorter needs nothing.
                    c.setAutoLock(to)
                }
                assertEquals(to, c.config.value.autoLock)
            }
        }
    }
}
