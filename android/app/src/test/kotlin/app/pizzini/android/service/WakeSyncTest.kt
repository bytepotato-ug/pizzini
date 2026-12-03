package app.pizzini.android.service

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The wake-up sync on virtual time: the bounds are asserted in milliseconds, not hoped for. */
@OptIn(ExperimentalCoroutinesApi::class)
class WakeSyncTest {
    private class FakePort(var persistMillis: Long = 0) : SyncPort {
        override val relaysOnline = MutableStateFlow(0)
        override val incoming = MutableSharedFlow<String>(extraBufferCapacity = 8)
        val log = ArrayList<String>()
        var settleCalls = 0
        var released = 0
        var acquired = 0
        var unacked = 0
        override fun acquire() { acquired++; log += "acquire" }
        override suspend fun settle(maxMillis: Long) {
            settleCalls++
            log += "settle"
            // The engine's ACK follows the write; settle waits for it.
            delay(minOf(persistMillis, maxMillis))
            unacked = 0
            log += "settled"
        }
        override fun release() { released++; log += "release" }
    }

    private class Notes : WakeNotifier {
        var count = 0
        override fun newMessage() { count++ }
    }

    private val limits = WakeLimits(connectMillis = 75_000, quietMillis = 8_000, totalMillis = 110_000, settleMillis = 10_000)

    @Test
    fun aMessageIsFetchedAcknowledgedAndNotifiedOnceWithoutContent() = runTest {
        val port = FakePort(persistMillis = 300)
        val notes = Notes()
        launch {
            delay(5_000); port.relaysOnline.value = 3
            delay(1_000); port.unacked = 1; port.incoming.emit("peer-a")
            delay(500); port.unacked = 2; port.incoming.emit("peer-b")
        }
        val r = wakeSync(port, notes, limits)
        assertEquals(WakeResult.FETCHED, r)
        assertEquals("one notification however many messages", 1, notes.count)
        assertEquals(0, port.unacked)
        assertEquals("ACKs settled before the engine is released", listOf("acquire", "settle", "settled", "release"), port.log)
        // 5 s connect + 1.5 s of messages + 8 s quiet, nothing more but the settle.
        assertTrue("took ${currentTime}", currentTime in 14_000..16_000)
    }

    @Test
    fun connectedWithNothingWaitingPostsNothing() = runTest {
        val port = FakePort()
        val notes = Notes()
        port.relaysOnline.value = 2
        val r = wakeSync(port, notes, limits)
        assertEquals(WakeResult.NOTHING, r)
        assertEquals(0, notes.count)
        assertEquals(1, port.released)
        assertEquals(8_000L, currentTime)
    }

    @Test
    fun noRelayInTimeIsReportedAndStillSaysThatAMessageWaits() = runTest {
        val port = FakePort()
        val notes = Notes()
        val r = wakeSync(port, notes, limits)
        assertEquals(WakeResult.UNREACHABLE, r)
        assertEquals(1, notes.count)
        assertEquals(75_000L, currentTime)
        assertEquals(1, port.released)
    }

    @Test
    fun aRelayThatTrickleMessagesForeverIsCutOffAtTheCeiling() = runTest {
        val port = FakePort()
        val notes = Notes()
        port.relaysOnline.value = 1
        val trickle = launch {
            while (true) {
                delay(3_000)
                port.incoming.emit("x")
            }
        }
        val r = wakeSync(port, notes, limits)
        trickle.cancel()
        assertEquals(WakeResult.FETCHED, r)
        assertTrue("ceiling plus settle, was $currentTime", currentTime in 110_000..120_000)
        assertEquals(1, port.released)
        assertEquals(1, notes.count)
    }

    @Test
    fun theEngineIsReleasedEvenWhenTheSyncIsCancelled() = runTest {
        val port = FakePort()
        val job = launch { wakeSync(port, Notes(), limits) }
        delay(2_000)
        job.cancel()
        job.join()
        assertEquals(1, port.acquired)
        assertEquals(1, port.released)
        assertEquals(1, port.settleCalls)
    }

    @Test
    fun theSettleWaitIsBounded() = runTest {
        val port = FakePort(persistMillis = 60_000)
        port.relaysOnline.value = 1
        wakeSync(port, Notes(), limits)
        assertTrue("settle waited at most 10 s, total was $currentTime", currentTime <= 8_000 + 10_000)
    }

    @Test
    fun theNotifierCannotBeGivenAnyMessageData() {
        // The interface has no parameter: a sender, a text or a conversation cannot be passed even by mistake.
        val m = WakeNotifier::class.java.methods.single { it.name == "newMessage" }
        assertEquals(0, m.parameterCount)
    }
}
