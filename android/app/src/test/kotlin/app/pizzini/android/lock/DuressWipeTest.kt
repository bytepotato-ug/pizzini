package app.pizzini.android.lock

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class DuressWipeTest {
    /** Records every step; [keyResults] says what each call of destroyKeys returns. */
    private class Steps(var keyResults: MutableList<Boolean> = mutableListOf(true), val failing: Set<String> = emptySet()) : WipeSteps {
        val log = mutableListOf<String>()

        private fun step(name: String) {
            log += name
            if (name in failing) throw IllegalStateException("$name failed")
        }

        override fun quiesce() = step("quiesce")
        override fun destroyKeys(): Boolean {
            log += "destroyKeys"
            return if (keyResults.size > 1) keyResults.removeAt(0) else keyResults[0]
        }

        override fun eraseLockState() = step("eraseLockState")
        override fun eraseData() = step("eraseData")
        override suspend fun reinitialize() = step("reinitialize")
    }

    private val order = listOf("quiesce", "destroyKeys", "eraseLockState", "eraseData", "reinitialize")

    @Test
    fun theStepsRunInTheOrderOfTheIosWipeKeysFirst() = runTest {
        val s = Steps()
        assertTrue(DuressWipe(s).run())
        assertEquals(order, s.log)
    }

    @Test
    fun aKeyThatCannotBeConfirmedGoneIsRetriedBoundedly() = runTest {
        val s = Steps(mutableListOf(false, false, true))
        assertTrue(DuressWipe(s).run())
        assertEquals(3, s.log.count { it == "destroyKeys" })
        // The later steps come only after the keys.
        assertEquals(order.first(), s.log.first())
        assertTrue(s.log.indexOf("eraseData") > s.log.lastIndexOf("destroyKeys"))
    }

    @Test
    fun aKeyThatStaysIsReportedButNothingIsSkipped() = runTest {
        val s = Steps(mutableListOf(false))
        assertFalse(DuressWipe(s, keyRetries = 2).run())
        assertEquals(3, s.log.count { it == "destroyKeys" })
        assertEquals(listOf("eraseLockState", "eraseData", "reinitialize"), s.log.filter { it in order && it != "quiesce" && it != "destroyKeys" })
    }

    @Test
    fun aStepThatThrowsDoesNotStopTheOnesAfterIt() = runTest {
        for (failing in listOf("quiesce", "eraseLockState", "eraseData")) {
            val s = Steps(failing = setOf(failing))
            assertFalse(failing, DuressWipe(s).run())
            assertEquals(failing, order, s.log)
        }
    }

    @Test
    fun aThrowingKeyDeleteCountsAsNotConfirmed() = runTest {
        val s = object : WipeSteps by Steps() {
            var n = 0
            override fun destroyKeys(): Boolean {
                n++
                throw IllegalStateException("keystore")
            }
        }
        assertFalse(DuressWipe(s, keyRetries = 2).run())
        assertEquals(3, s.n)
    }

    // ───── the coordinator: wipe before the lock drops, one latency for both ─────

    private class Rig(testScope: kotlinx.coroutines.test.TestScope) {
        val clocks = Clocks()
        val store = MemoryLockStore()
        val c = controller(store, clocks).also {
            it.setPasscode("real-pass-1", null)
            it.setDuressPasscode("duress-pass-2", "real-pass-1")
            it.lockNow() // as after a cold start with a passcode
        }
        var wipes = 0
        var lockedDuringWipe: Boolean? = null
        val coordinator = LockCoordinator(
            c,
            wipe = {
                wipes++
                lockedDuringWipe = c.locked.value
                // The wipe takes a second of virtual time.
                kotlinx.coroutines.delay(1_000)
                true
            },
            nowMillis = { testScope.testScheduler.currentTime },
            context = StandardTestDispatcher(testScope.testScheduler),
        )
    }

    @Test
    fun theWipeRunsBeforeTheLockDropsAndTheWipeStateIsFreshInstall() = runTest {
        val r = Rig(this)
        assertTrue(r.c.locked.value)
        assertEquals(PasscodeOutcome.Duress, r.coordinator.submit("duress-pass-2"))
        assertEquals(1, r.wipes)
        assertEquals("the lock is still up while the wipe runs", true, r.lockedDuringWipe)
        assertFalse(r.c.locked.value)
        // The passcodes went with the wipe: the state is that of a fresh install.
        assertTrue(r.store.erased)
        assertFalse(r.c.config.value.hasPasscode)
        assertFalse(r.c.config.value.hasDuress)
    }

    @Test
    fun realAndDuressTakeTheSameTimeToDropTheLock() = runTest {
        val duress = Rig(this)
        var t0 = testScheduler.currentTime
        duress.coordinator.submit("duress-pass-2")
        val duressTook = testScheduler.currentTime - t0

        val real = Rig(this)
        t0 = testScheduler.currentTime
        real.coordinator.submit("real-pass-1")
        val realTook = testScheduler.currentTime - t0

        assertEquals(LockCoordinator.LATENCY_CEILING_MILLIS, duressTook)
        assertEquals(duressTook, realTook)
        assertFalse(real.c.locked.value)
        assertEquals(0, real.wipes)
    }

    @Test
    fun aWipeThatOverrunsTheCeilingPaysNoPadding() = runTest {
        val r = Rig(this)
        val slow = LockCoordinator(r.c, wipe = { kotlinx.coroutines.delay(5_000); true }, nowMillis = { testScheduler.currentTime }, context = StandardTestDispatcher(testScheduler))
        val t0 = testScheduler.currentTime
        slow.submit("duress-pass-2")
        assertEquals(5_000, testScheduler.currentTime - t0)
    }

    @Test
    fun aWrongEntryReturnsAtOnceWithoutPadding() = runTest {
        val r = Rig(this)
        val t0 = testScheduler.currentTime
        assertEquals(PasscodeOutcome.Wrong, r.coordinator.submit("nope-nope"))
        assertEquals(0, testScheduler.currentTime - t0)
        assertTrue(r.c.locked.value)
        assertEquals(0, r.wipes)
    }

    @Test
    fun aWipeThatThrowsStillEndsWithTheLockDroppedAndThePasscodesGone() = runTest {
        val r = Rig(this)
        val broken = LockCoordinator(r.c, wipe = { throw IllegalStateException("disk") }, nowMillis = { testScheduler.currentTime }, context = StandardTestDispatcher(testScheduler))
        assertEquals(PasscodeOutcome.Duress, broken.submit("duress-pass-2"))
        assertFalse(r.c.locked.value)
        assertFalse(r.c.config.value.hasPasscode)
    }
}
