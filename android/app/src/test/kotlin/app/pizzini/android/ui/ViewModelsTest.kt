package app.pizzini.android.ui

import app.pizzini.android.engine.AddResult
import app.pizzini.android.engine.ChatRow
import app.pizzini.android.engine.ConnectionState
import app.pizzini.android.engine.ContactInfo
import app.pizzini.android.engine.MessageState
import app.pizzini.android.engine.Messaging
import app.pizzini.android.engine.RelayRef
import app.pizzini.android.engine.RelayReport
import app.pizzini.android.engine.SendResultUi
import app.pizzini.android.security.KeyProtection
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

private class FakeMessaging : Messaging {
    override val connection = MutableStateFlow(ConnectionState(running = true, torReady = true, torPercent = 100, relaysOnline = 0, relaysTotal = 3))
    override val contacts = MutableStateFlow(listOf(ContactInfo("05aa", "Alice", null, 0, 0, true)))
    override val relayReports = MutableStateFlow<List<RelayReport>>(emptyList())
    override val relays = listOf(RelayRef("Relay Germany 1", "a.onion"), RelayRef("Relay Germany 2", "b.onion"), RelayRef("Relay Germany 3", "c.onion"))
    override val keyProtection = KeyProtection.SOFTWARE
    override val transparencyEntries = 6
    override val incoming: SharedFlow<String> = MutableSharedFlow()
    val rows = MutableStateFlow<List<ChatRow>>(emptyList())
    var sendResult: SendResultUi = SendResultUi.Sent
    var addResult: AddResult = AddResult.Added("05aa")
    val sent = mutableListOf<String>()
    val added = mutableListOf<Pair<String, String>>()
    var read = 0
    override fun chat(peerHex: String): StateFlow<List<ChatRow>> = rows
    override fun ownCardText() = "pizzini1://x"
    override suspend fun addContact(cardText: String, name: String): AddResult {
        added += cardText to name
        return addResult
    }

    override suspend fun sendText(peerHex: String, text: String): SendResultUi {
        sent += text
        return sendResult
    }

    override fun rename(peerHex: String, name: String) = Unit
    override fun markRead(peerHex: String) {
        read++
    }

    override fun safetyNumber(peerHex: String) = "12345 67890"
    override fun requestRelayStatus() = Unit
    override fun reconnect() = Unit
}

@OptIn(ExperimentalCoroutinesApi::class)
class ViewModelsTest {
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun before() = Dispatchers.setMain(dispatcher)

    @After
    fun after() = Dispatchers.resetMain()

    @Test
    fun sendClearsTheDraftOnlyWhenTheTextWasAccepted() = runTest(dispatcher) {
        val m = FakeMessaging()
        val vm = ChatViewModel(m, "05aa")
        var cleared = 0
        vm.send("hello") { cleared++ }
        advanceUntilIdle()
        assertEquals(listOf("hello"), m.sent)
        assertEquals(1, cleared)
        assertNull(vm.problem.value)

        m.sendResult = SendResultUi.Queued
        vm.send("queued") { cleared++ }
        advanceUntilIdle()
        assertEquals(2, cleared)

        m.sendResult = SendResultUi.NoSession
        vm.send("too early") { cleared++ }
        advanceUntilIdle()
        assertEquals(2, cleared)
        assertEquals(SendProblem.NO_SESSION, vm.problem.value)

        m.sendResult = SendResultUi.NoRelay
        vm.send("offline") { cleared++ }
        advanceUntilIdle()
        assertEquals(SendProblem.NO_RELAY, vm.problem.value)

        m.sendResult = SendResultUi.QueueFull
        vm.send("flood") { cleared++ }
        advanceUntilIdle()
        assertEquals(SendProblem.QUEUE_FULL, vm.problem.value)

        m.sendResult = SendResultUi.Sent
        vm.send("fine again") { cleared++ }
        advanceUntilIdle()
        assertNull("a good send clears the old problem", vm.problem.value)
        assertEquals(3, cleared)
    }

    @Test
    fun theChatViewModelFollowsTheContactAndTheRows() = runTest(dispatcher) {
        val m = FakeMessaging()
        val vm = ChatViewModel(m, "05aa")
        assertEquals("Alice", vm.contact.value?.name)
        m.rows.value = listOf(ChatRow.Message("01", true, "hi", 1L, MessageState.DELIVERED))
        assertEquals(1, vm.rows.value.size)
        vm.opened()
        assertEquals(1, m.read)
        assertEquals("12345 67890", vm.safetyNumber())
    }

    @Test
    fun theCardPathMapsEveryOutcome() = runTest(dispatcher) {
        val m = FakeMessaging()
        val vm = AddContactViewModel(m)
        assertEquals(AddState.Idle, vm.state.value)

        vm.submit("pizzini1://scan", "Bob")
        assertEquals(AddState.Working, vm.state.value)
        advanceUntilIdle()
        assertEquals(AddState.Done("05aa"), vm.state.value)
        assertEquals(listOf("pizzini1://scan" to "Bob"), m.added)

        m.addResult = AddResult.NotACard
        vm.reset()
        vm.submit("hello", "")
        advanceUntilIdle()
        assertEquals(AddState.NotACard, vm.state.value)

        m.addResult = AddResult.OwnCard
        vm.reset()
        vm.submit("mine", "")
        advanceUntilIdle()
        assertEquals(AddState.OwnCard, vm.state.value)

        m.addResult = AddResult.Failed("boom")
        vm.reset()
        vm.submit("x", "")
        advanceUntilIdle()
        assertEquals(AddState.Failed("boom"), vm.state.value)
    }

    @Test
    fun aSecondScanWhileWorkingIsIgnored() = runTest(dispatcher) {
        val m = FakeMessaging()
        val vm = AddContactViewModel(m)
        vm.submit("a", "")
        vm.submit("a", "") // the camera delivers the same code for every frame
        advanceUntilIdle()
        assertEquals(1, m.added.size)
    }

    @Test
    fun relayRowsShowEachStageOfTheCheck() = runTest(dispatcher) {
        val m = FakeMessaging()
        m.connection.value = ConnectionState(running = false, relaysTotal = 3)
        assertEquals(listOf(RelayLinkState.OFFLINE), RelayStatusViewModel.buildRows(m, m.connection.value, emptyList()).map { it.state }.distinct())

        m.connection.value = ConnectionState(running = true, torReady = true, relaysOnline = 0, relaysTotal = 3)
        assertEquals(RelayLinkState.CONNECTING, RelayStatusViewModel.buildRows(m, m.connection.value, emptyList())[0].state)

        m.connection.value = ConnectionState(running = true, torReady = true, relaysOnline = 2, relaysTotal = 3)
        val good = RelayReport("a.onion", 3, 0, "1.0.0", "abc", "aa".repeat(32), true)
        val bad = RelayReport("b.onion", 3, 0, "1.0.0", "abc", "bb".repeat(32), false)
        val rows = RelayStatusViewModel.buildRows(m, m.connection.value, listOf(good, bad))
        assertEquals(RelayLinkState.VERIFIED, rows[0].state)
        assertEquals(RelayLinkState.NOT_IN_LOG, rows[1].state)
        assertEquals(RelayLinkState.REQUESTING, rows[2].state)
        assertTrue(rows[0].report === good)

        val vm = RelayStatusViewModel(m)
        assertEquals(3, vm.rows.value.size)
        assertEquals(6, vm.entries)
    }
}
