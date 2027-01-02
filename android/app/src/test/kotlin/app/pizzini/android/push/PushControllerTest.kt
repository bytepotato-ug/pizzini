package app.pizzini.android.push

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PushControllerTest {
    private val ntfy = Distributor("io.heckel.ntfy", "ntfy")
    private val nextPush = Distributor("org.nextpush", "NextPush")
    private val endpointA = "https://ntfy.example.org/upAAAAAAAAAAAA?up=1"
    private val endpointB = "https://ntfy.example.org/upBBBBBBBBBBBB?up=1"

    private class FakeBus(var installed: List<Distributor>) : DistributorBus {
        val calls = ArrayList<String>()
        override fun distributors() = installed
        override fun register(distributor: String, token: String) { calls += "register $distributor $token" }
        override fun unregister(distributor: String, token: String) { calls += "unregister $distributor $token" }
        override fun ack(distributor: String, token: String, id: String) { calls += "ack $distributor $token $id" }
    }

    private class MemStore(var state: PushState = PushState()) : PushStore {
        var saves = 0
        override fun load() = state
        override fun save(state: PushState) { this.state = state; saves++ }
    }

    private class FakeSink : PushSink {
        val wishes = ArrayList<String?>()
        override fun desire(endpoint: String?) { wishes += endpoint }
    }

    /** Push switched on and [ntfy] named by the user, the state most tests start from. */
    private fun PushController.enableNtfy() {
        enable()
        choose(ntfy.pkg)
    }

    @Test
    fun aBroadcastThatCannotBeReadOrIsNotOursIsDropped() {
        val extras = mapOf("token" to "t", "endpoint" to endpointA, "id" to "x".repeat(101))
        val ok = PushMessage.read({ UnifiedPushProtocol.ACTION_NEW_ENDPOINT }, extras::get)!!
        assertEquals("t", ok.token)
        assertEquals(endpointA, ok.endpoint)
        assertNull("an over long id is ignored", ok.id)
        var reads = 0
        assertNull(PushMessage.read({ "com.example.OTHER" }, { reads++; "" }))
        assertNull(PushMessage.read({ null }, { reads++; "" }))
        assertEquals("extras of a foreign action are not touched", 0, reads)
        assertNull(PushMessage.read({ UnifiedPushProtocol.ACTION_MESSAGE }, { throw RuntimeException("bad parcel") }))
        assertNull(PushMessage.read({ UnifiedPushProtocol.ACTION_MESSAGE }, { throw OutOfMemoryError("huge") }))
        assertNull(PushMessage.read({ throw RuntimeException("bad intent") }, { "" }))
    }

    private var n = 0
    private fun controller(bus: FakeBus, store: MemStore = MemStore(), sink: FakeSink = FakeSink()) =
        PushController(store, bus, sink, newToken = { "token${++n}" })

    @Test
    fun noDistributorMeansNoDistributorAndNothingIsSent() {
        val bus = FakeBus(emptyList())
        val c = controller(bus)
        assertEquals(PushStatus.OFF, c.ui.value.status)
        c.enable()
        assertEquals(PushStatus.NO_DISTRIBUTOR, c.ui.value.status)
        assertTrue(bus.calls.isEmpty())
    }

    @Test
    fun theOnlyDistributorIsNotUsedUntilTheUserNamesIt() {
        val bus = FakeBus(listOf(ntfy))
        val store = MemStore()
        val c = controller(bus, store)
        c.enable()
        c.start()
        c.retry()
        assertTrue(bus.calls.isEmpty())
        assertNull(store.state.distributor)
        assertEquals(PushStatus.CHOOSE, c.ui.value.status)
        c.choose(ntfy.pkg)
        assertEquals(listOf("register io.heckel.ntfy token1"), bus.calls)
        assertEquals(PushStatus.WAITING, c.ui.value.status)
        assertEquals("io.heckel.ntfy", store.state.distributor)
    }

    @Test
    fun severalDistributorsWaitForTheUsersChoice() {
        val bus = FakeBus(listOf(ntfy, nextPush))
        val c = controller(bus)
        c.enable()
        assertEquals(PushStatus.CHOOSE, c.ui.value.status)
        assertTrue(bus.calls.isEmpty())
        c.choose(nextPush.pkg)
        assertEquals(listOf("register org.nextpush token1"), bus.calls)
        assertEquals(nextPush.pkg, c.ui.value.chosen)
    }

    @Test
    fun aDistributorInstalledLaterIsOfferedOnTheNextStart() {
        val bus = FakeBus(emptyList())
        val c = controller(bus)
        c.enable()
        bus.installed = listOf(ntfy)
        c.start()
        assertTrue(bus.calls.isEmpty())
        assertEquals(PushStatus.CHOOSE, c.ui.value.status)
    }

    @Test
    fun theEndpointGoesToTheRelaysAndIsAcknowledgedToTheDistributor() {
        val bus = FakeBus(listOf(ntfy))
        val sink = FakeSink()
        val store = MemStore()
        val c = controller(bus, store, sink)
        c.enableNtfy()
        c.onNewEndpoint("token1", endpointA, "id7", sender = null)
        assertEquals(listOf<String?>(endpointA), sink.wishes)
        assertTrue("ack sent", bus.calls.contains("ack io.heckel.ntfy token1 id7"))
        assertEquals(PushStatus.ACTIVE, c.ui.value.status)
        assertEquals(endpointA, store.state.endpoint)
        // The same endpoint again changes nothing.
        c.onNewEndpoint("token1", endpointA, null, sender = null)
        assertEquals(1, sink.wishes.size)
    }

    @Test
    fun aChangedEndpointIsRegisteredAgain() {
        val sink = FakeSink()
        val c = controller(FakeBus(listOf(ntfy)), sink = sink)
        c.enableNtfy()
        c.onNewEndpoint("token1", endpointA, null, null)
        c.onNewEndpoint("token1", endpointB, null, null)
        assertEquals(listOf<String?>(endpointA, endpointB), sink.wishes)
        assertEquals(endpointB, c.endpoint)
    }

    @Test
    fun messagesWithAWrongTokenOrFromAnotherPackageAreIgnored() {
        val bus = FakeBus(listOf(ntfy))
        val sink = FakeSink()
        val c = controller(bus, sink = sink)
        c.enableNtfy()
        c.onNewEndpoint("guess", endpointA, "x", null)
        c.onNewEndpoint(null, endpointA, null, null)
        c.onNewEndpoint("token1", endpointA, "x", sender = "com.evil.app")
        assertTrue(sink.wishes.isEmpty())
        assertNull(c.endpoint)
        assertFalse(bus.calls.any { it.startsWith("ack") })
        c.onNewEndpoint("token1", endpointA, null, null)
        assertFalse(c.onMessage("guess", null, null))
        assertFalse(c.onMessage("token1", null, sender = "com.evil.app"))
        c.onUnregistered("guess", null)
        assertEquals(endpointA, c.endpoint)
        assertTrue(c.onMessage("token1", "m1", sender = "io.heckel.ntfy"))
    }

    @Test
    fun anEndpointTheRelayWouldRefuseIsNotForwarded() {
        val sink = FakeSink()
        val c = controller(FakeBus(listOf(ntfy)), sink = sink)
        c.enableNtfy()
        c.onNewEndpoint("token1", "http://ntfy.example.org/up", null, null)
        c.onNewEndpoint("token1", "https://a b/c", null, null)
        c.onNewEndpoint("token1", "https://x.example/" + "a".repeat(600), null, null)
        assertTrue(sink.wishes.isEmpty())
    }

    @Test
    fun aWakeUpWithoutAnEndpointOrAfterOptOutStartsNothing() {
        val c = controller(FakeBus(listOf(ntfy)))
        c.enableNtfy()
        assertFalse(c.onMessage("token1", null, null))
        c.onNewEndpoint("token1", endpointA, null, null)
        assertTrue(c.onMessage("token1", null, null))
        c.disable()
        assertFalse(c.onMessage("token1", null, null))
    }

    @Test
    fun optOutUnregistersAtTheDistributorAndTellsTheRelaysToForget() {
        val bus = FakeBus(listOf(ntfy))
        val sink = FakeSink()
        val store = MemStore()
        val c = controller(bus, store, sink)
        c.enableNtfy()
        c.onNewEndpoint("token1", endpointA, null, null)
        c.disable()
        assertTrue(bus.calls.contains("unregister io.heckel.ntfy token1"))
        assertEquals(listOf<String?>(endpointA, null), sink.wishes)
        assertEquals(PushStatus.OFF, c.ui.value.status)
        assertNull(store.state.endpoint)
        assertNull(store.state.token)
        assertTrue("the relays still have to be told, and that survives a restart", store.state.pendingDeregister)
        c.relaysForgot()
        assertFalse(store.state.pendingDeregister)
    }

    @Test
    fun aPendingDeregisterIsRepeatedAtTheNextStart() {
        val store = MemStore(PushState(pendingDeregister = true))
        val sink = FakeSink()
        controller(FakeBus(listOf(ntfy)), store, sink).start()
        assertEquals(listOf<String?>(null), sink.wishes)
    }

    @Test
    fun whenTheDistributorUnregistersUsTheRelaysForgetToo() {
        val sink = FakeSink()
        val store = MemStore()
        val c = controller(FakeBus(listOf(ntfy)), store, sink)
        c.enableNtfy()
        c.onNewEndpoint("token1", endpointA, null, null)
        c.onUnregistered("token1", null)
        assertEquals(listOf<String?>(endpointA, null), sink.wishes)
        assertEquals(PushStatus.REMOVED, c.ui.value.status)
        assertNull(c.endpoint)
        assertTrue(store.state.pendingDeregister)
    }

    @Test
    fun aFailedRegistrationShowsTheFailureAndTheRetryUsesANewToken() {
        val bus = FakeBus(listOf(ntfy))
        val c = controller(bus)
        c.enableNtfy()
        c.onRegistrationFailed("token1", null)
        assertEquals(PushStatus.FAILED, c.ui.value.status)
        c.retry()
        assertEquals("register io.heckel.ntfy token2", bus.calls.last())
        assertEquals(PushStatus.WAITING, c.ui.value.status)
    }

    @Test
    fun aLateFailureForATokenThatAlreadyHasAnEndpointIsIgnored() {
        val c = controller(FakeBus(listOf(ntfy)))
        c.enableNtfy()
        c.onNewEndpoint("token1", endpointA, null, null)
        c.onRegistrationFailed("token1", null)
        assertEquals(PushStatus.ACTIVE, c.ui.value.status)
    }

    @Test
    fun switchingDistributorUnregistersTheOldOneAndRegistersTheNewOneUnderANewToken() {
        val bus = FakeBus(listOf(ntfy, nextPush))
        val sink = FakeSink()
        val c = controller(bus, sink = sink)
        c.enable()
        c.choose(ntfy.pkg)
        c.onNewEndpoint("token1", endpointA, null, null)
        c.choose(nextPush.pkg)
        assertEquals(
            listOf("register io.heckel.ntfy token1", "unregister io.heckel.ntfy token1", "register org.nextpush token2"),
            bus.calls,
        )
        // The old token no longer proves anything.
        c.onNewEndpoint("token1", endpointB, null, null)
        assertNull(c.endpoint)
        c.onNewEndpoint("token2", endpointB, null, null)
        assertEquals(endpointB, c.endpoint)
        assertEquals(listOf<String?>(endpointA, null, endpointB), sink.wishes)
    }

    @Test
    fun anUninstalledDistributorIsTreatedAsRemovedAtStart() {
        val bus = FakeBus(listOf(ntfy))
        val sink = FakeSink()
        val c = controller(bus, sink = sink)
        c.enableNtfy()
        c.onNewEndpoint("token1", endpointA, null, null)
        bus.installed = emptyList()
        c.start()
        assertEquals(listOf<String?>(endpointA, null), sink.wishes)
        assertEquals(PushStatus.NO_DISTRIBUTOR, c.ui.value.status)
    }

    @Test
    fun aRestartRegistersAgainWithTheSameTokenAndReusesTheStoredEndpoint() {
        val bus = FakeBus(listOf(ntfy))
        val store = MemStore()
        val first = controller(bus, store)
        first.enableNtfy()
        first.onNewEndpoint("token1", endpointA, null, null)
        val sink = FakeSink()
        val second = controller(bus, store, sink)
        second.start()
        assertEquals("register io.heckel.ntfy token1", bus.calls.last())
        assertEquals(listOf<String?>(endpointA), sink.wishes)
        assertEquals(PushStatus.ACTIVE, second.ui.value.status)
    }

    @Test
    fun theStateNeverPrintsTheEndpointOrTheToken() {
        val s = PushState(true, "io.heckel.ntfy", "secrettoken", "https://ntfy.example.org/secretpath")
        val text = s.toString()
        assertFalse(text.contains("secrettoken"))
        assertFalse(text.contains("secretpath"))
        assertEquals(s, PushState.decode(s.encode()))
        assertEquals(PushState(), PushState.decode(byteArrayOf(9, 9)))
    }

    @Test
    fun tokensAreLongAndDifferent() {
        val a = PushController.randomToken()
        val b = PushController.randomToken()
        assertEquals(32, a.length)
        assertTrue(a != b)
    }
}
