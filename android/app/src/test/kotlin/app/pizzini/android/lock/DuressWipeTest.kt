package app.pizzini.android.lock

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import app.pizzini.android.push.DistributorBus
import app.pizzini.android.push.Distributor
import app.pizzini.android.push.PushController
import app.pizzini.android.push.PushSink
import app.pizzini.android.push.PushState
import app.pizzini.android.push.PushStore
import kotlin.concurrent.thread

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
            it.setPasscode("real-pass-1", null, confirmed())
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
            wipeFloor = WipeFloor(),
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
        val slow = LockCoordinator(r.c, wipe = { kotlinx.coroutines.delay(5_000); true }, nowMillis = { testScheduler.currentTime }, context = StandardTestDispatcher(testScheduler), wipeFloor = WipeFloor())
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
    fun lockScreenSubmitDoesNotCrash() = runTest {
        // The store fails with a provider error after the controller has loaded: the entry is "not available", never an exception.
        val store = MemoryLockStore()
        val c = controller(store, Clocks(), FakeKdf())
        c.setPasscode("real-pass-1", null, confirmed())
        store.broken = IllegalStateException("provider died")
        val coordinator = LockCoordinator(c, wipe = { true }, nowMillis = { testScheduler.currentTime }, context = StandardTestDispatcher(testScheduler))
        assertEquals(PasscodeOutcome.Unavailable, coordinator.submit("real-pass-1"))
        assertFalse(c.busy)
        // And a lock state that cannot be loaded at all.
        val closed = MemoryLockStore().also { it.broken = IllegalStateException("provider died") }
        val c2 = controller(closed, Clocks(), FakeKdf())
        assertTrue(c2.locked.value)
        val coordinator2 = LockCoordinator(c2, wipe = { true }, nowMillis = { testScheduler.currentTime }, context = StandardTestDispatcher(testScheduler))
        assertEquals(PasscodeOutcome.Unavailable, coordinator2.submit("real-pass-1"))
    }

    @Test
    fun aWipeThatThrowsStillEndsWithTheLockDroppedAndThePasscodesGone() = runTest {
        val r = Rig(this)
        val broken = LockCoordinator(r.c, wipe = { throw IllegalStateException("disk") }, nowMillis = { testScheduler.currentTime }, context = StandardTestDispatcher(testScheduler))
        assertEquals(PasscodeOutcome.Duress, broken.submit("duress-pass-2"))
        assertFalse(r.c.locked.value)
        assertFalse(r.c.config.value.hasPasscode)
    }

    // ───── the adaptive ceiling: max(3 s, 3 * check, slowest wipe + 0.5 s) ─────

    @Test
    fun theCeilingFormulaMatchesTheSharedVectors() {
        fun ceiling(check: Long, floor: Long) = LockCoordinator.ceilingMillis(check, floor)
        assertEquals(3_000, ceiling(500, 0))
        assertEquals(4_500, ceiling(1_500, 0))
        assertEquals(4_500, ceiling(500, 4_500))
        assertEquals(3_000, ceiling(900, 0))
    }

    @Test
    fun theFloorIsTheSlowestWipePlusHalfASecondAndOnlyRises() {
        val f = WipeFloor()
        assertEquals(0, f.millis())
        f.observe(4_000)
        assertEquals(4_500, f.millis())
        f.observe(1_000)
        assertEquals(4_500, f.millis())
    }

    /** A clock that the slow check can push forward on top of the scheduler's virtual time. */
    private class SlowCheck(private val extra: java.util.concurrent.atomic.AtomicLong, private val millis: Long) : Kdf {
        private val inner = FakeKdf()
        override fun derive(passphrase: ByteArray, salt: ByteArray): ByteArray {
            extra.addAndGet(millis)
            return inner.derive(passphrase, salt)
        }
    }

    @Test
    fun aSlowCheckRaisesTheCeilingForBothBranches() = runTest {
        for (entry in listOf("real-pass-1", "duress-pass-2")) {
            val extra = java.util.concurrent.atomic.AtomicLong()
            val clock = { testScheduler.currentTime + extra.get() }
            val c = controller(MemoryLockStore(), Clocks(), SlowCheck(extra, 600))
            c.setPasscode("real-pass-1", null, confirmed())
            c.setDuressPasscode("duress-pass-2", "real-pass-1")
            c.lockNow()
            extra.set(0)
            val coordinator = LockCoordinator(
                c,
                wipe = { true },
                nowMillis = clock,
                context = StandardTestDispatcher(testScheduler),
                wipeFloor = WipeFloor(),
            )
            val t0 = clock()
            coordinator.submit(entry)
            val took = clock() - t0
            // Only the check moves the extra clock, so it is the measured check time.
            val check = extra.get()
            assertTrue("$entry check $check", check > 1_000)
            assertEquals(entry, 3 * check, took)
        }
    }

    @Test
    fun aWipeThatOverranTheCeilingIsCoveredFromThenOn() = runTest {
        val floor = WipeFloor()
        val first = Rig(this)
        val coordinator = LockCoordinator(first.c, wipe = { kotlinx.coroutines.delay(4_000); true }, nowMillis = { testScheduler.currentTime }, context = StandardTestDispatcher(testScheduler), wipeFloor = floor)
        var t0 = testScheduler.currentTime
        coordinator.submit("duress-pass-2")
        assertEquals("the first overrun is visible, once", 4_000, testScheduler.currentTime - t0)
        // A fresh device state in the same process: both branches now take the observed wipe time plus the margin.
        val second = Rig(this)
        val again = LockCoordinator(second.c, wipe = { kotlinx.coroutines.delay(4_000); true }, nowMillis = { testScheduler.currentTime }, context = StandardTestDispatcher(testScheduler), wipeFloor = floor)
        t0 = testScheduler.currentTime
        again.submit("duress-pass-2")
        assertEquals(4_500, testScheduler.currentTime - t0)
        val third = Rig(this)
        val real = LockCoordinator(third.c, wipe = { true }, nowMillis = { testScheduler.currentTime }, context = StandardTestDispatcher(testScheduler), wipeFloor = floor)
        t0 = testScheduler.currentTime
        real.submit("real-pass-1")
        assertEquals(4_500, testScheduler.currentTime - t0)
    }

    private class QuietBus : DistributorBus {
        override fun distributors() = listOf(Distributor("io.heckel.ntfy", "ntfy"))
        override fun register(distributor: String, token: String) {}
        override fun unregister(distributor: String, token: String) {}
        override fun ack(distributor: String, token: String, id: String) {}
    }

    private class MemStore : PushStore {
        var state = PushState()
        override fun load() = state
        override fun save(state: PushState) { this.state = state }
    }

    /** A registered controller whose sink runs [onForget] when the relays are told to forget the endpoint. */
    private fun registered(log: MutableList<String>, onForget: (PushController) -> Unit): PushController {
        lateinit var c: PushController
        val sink = object : PushSink {
            override fun desire(endpoint: String?) {
                if (endpoint == null) {
                    log += "disable"
                    onForget(c)
                }
            }
        }
        c = PushController(MemStore(), QuietBus(), sink, newToken = { "token1" })
        c.enable()
        c.choose(c.ui.value.distributors.single().pkg)
        c.onNewEndpoint("token1", "https://ntfy.example.org/upAAAAAAAAAAAA?up=1", null, null)
        return c
    }

    @Test
    fun pushDeregisteredBeforeTheOfflineHold() {
        val log = mutableListOf<String>()
        val c = registered(log) { ctl -> thread { Thread.sleep(50); synchronized(log) { log += "relaysForgot" }; ctl.relaysForgot() } }
        assertTrue(c.disableAndAwaitRelays(5_000))
        synchronized(log) { log += "offlineHold" }
        assertEquals(listOf("disable", "relaysForgot", "offlineHold"), log)
    }

    @Test
    fun aRelayThatNeverAnswersDelaysTheWipeByAboutOneSecondOnly() {
        val log = mutableListOf<String>()
        val c = registered(log) { }
        val start = System.nanoTime()
        assertFalse(c.disableAndAwaitRelays(1_000))
        val ms = (System.nanoTime() - start) / 1_000_000
        assertTrue("waited $ms ms", ms in 900..3_000)
    }

    @Test
    fun nothingToTellTheRelaysMeansNoWait() {
        val c = PushController(MemStore(), QuietBus(), object : PushSink { override fun desire(endpoint: String?) {} })
        val start = System.nanoTime()
        assertTrue(c.disableAndAwaitRelays(5_000))
        assertTrue((System.nanoTime() - start) / 1_000_000 < 500)
    }
}
