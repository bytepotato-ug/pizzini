package app.pizzini.android.engine

import app.pizzini.android.LoopbackRelay
import app.pizzini.android.PlainKeyWrapper
import app.pizzini.android.await
import app.pizzini.android.security.KeyProtection
import app.pizzini.android.storage.ChatRecord
import app.pizzini.android.storage.SealedFileStorage
import app.pizzini.android.storage.StoredMessage
import app.pizzini.android.storage.StoredStatus
import app.pizzini.android.tempDir
import app.pizzini.android.trust.TransparencyLog
import app.pizzini.ffi.ClientTransport
import app.pizzini.ffi.RelayDescriptorRecord
import app.pizzini.ffi.defaultClientTiming
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The engine against a real `pizzini-relay` on loopback: first contact through cards, text both ways, the ACK that follows
 * the write to disk, and a restart of one side that must keep the session, the chain and the history without a new bundle
 * exchange (the interim persistence of docs/ANDROID-APP.md).
 */
class PizziniEngineTest {
    private val cleanup = mutableListOf<() -> Unit>()

    @After
    fun tearDown() {
        cleanup.asReversed().forEach { runCatching { it() } }
    }

    private class Node(val dir: File, val wrapper: PlainKeyWrapper, val storage: SealedFileStorage, val engine: PizziniEngine) {
        val id: String get() = engine.ownCardText().removePrefix("pizzini1://").substringBefore('@')
    }

    private fun options(port: Int) = EngineOptions(
        transport = ClientTransport.LOOPBACK,
        relays = listOf(RelayDescriptorRecord("local", "127.0.0.1", port.toUShort())),
        timing = defaultClientTiming().copy(coverIntervalMs = 500UL, dialRetries = 0u, backoffFloorMs = 100UL, backoffCeilingMs = 500UL),
    )

    private fun node(port: Int, dir: File = tempDir(), wrapper: PlainKeyWrapper = PlainKeyWrapper(), fresh: Boolean = true): Node {
        val storage = SealedFileStorage(dir, wrapper)
        val store = if (fresh) PizziniEngine.createIdentity(storage) else PizziniEngine.restoreIdentity(storage)
        val engine = PizziniEngine(store, storage, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, options(port))
        cleanup += { engine.close() }
        engine.start()
        await("relay link") { engine.connection.value.takeIf { it.relaysOnline >= 1 } }
        // The relay's answer proves it registered this connection before the other side asks for a bundle.
        await("relay status") { engine.relayReports.value.takeIf { it.isNotEmpty() } }
        return Node(dir, wrapper, storage, engine)
    }

    private fun texts(e: PizziniEngine, peer: String) = e.chat(peer).value.filterIsInstance<ChatRow.Message>()

    @Test
    fun cardsTextAckAndARestartThatKeepsEverything() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            val aliceId = alice.id
            val bobId = bob.id

            // Cards go both ways: the first scan gets a decoy, the second one finds a contact (PROTOCOL 4.3).
            assertEquals(AddResult.Added(aliceId), runBlocking { bob.engine.addContact(alice.engine.ownCardText(), "Alice") })
            assertEquals(AddResult.Added(bobId), runBlocking { alice.engine.addContact(bob.engine.ownCardText(), "Bob") })
            await("Alice session") { alice.engine.contacts.value.singleOrNull { it.sessionReady } }
            await("Bob session") { bob.engine.contacts.value.singleOrNull { it.sessionReady } }
            assertEquals("Bob", alice.engine.contacts.value.single().name)

            // Text, with the ACK only after the message is on disk at Bob.
            // The chain of delivery tokens may still be on its way: then the text is queued behind it and goes out by itself.
            assertTrue(runBlocking { alice.engine.sendText(bobId, "hello bob") } in listOf(SendResultUi.Sent, SendResultUi.Queued))
            await("Bob got the text") { texts(bob.engine, aliceId).singleOrNull { it.text == "hello bob" } }
            val delivered = await("Alice sees DELIVERED") { texts(alice.engine, bobId).singleOrNull { it.state == MessageState.DELIVERED } }
            assertEquals("hello bob", delivered.text)
            val onDiskAtBob = bob.storage.loadChat(unhex(aliceId)).filterIsInstance<ChatRecord.Message>().map { it.message.text }
            assertEquals(listOf("hello bob"), onDiskAtBob)
            assertTrue(bob.engine.contacts.value.single().unread == 1)
            bob.engine.markRead(aliceId)
            assertEquals(0, bob.engine.contacts.value.single().unread)

            // Reverse direction.
            assertTrue(runBlocking { bob.engine.sendText(aliceId, "hello alice") } in listOf(SendResultUi.Sent, SendResultUi.Queued))
            await("Alice got the text") { texts(alice.engine, bobId).singleOrNull { !it.outgoing && it.text == "hello alice" } }
            await("Bob sees DELIVERED") { texts(bob.engine, aliceId).singleOrNull { it.outgoing && it.state == MessageState.DELIVERED } }

            // Alice restarts: new process state, same disk.
            alice.engine.close()
            val alice2 = node(relay.port, alice.dir, alice.wrapper, fresh = false)
            val contact = alice2.engine.contacts.value.single()
            assertTrue("session restored from disk, no new bundle exchange", contact.sessionReady)
            assertEquals("Bob", contact.name)
            val history = texts(alice2.engine, bobId).map { it.text to it.state }
            assertEquals(listOf("hello bob" to MessageState.DELIVERED, "hello alice" to MessageState.RECEIVED), history)

            // And it can send, and be heard, with the restored chain.
            // The chain was restored from disk: no refresh is needed, the text goes out at once.
            assertEquals(SendResultUi.Sent, runBlocking { alice2.engine.sendText(bobId, "after the restart") })
            await("Bob got the text after the restart") { texts(bob.engine, aliceId).singleOrNull { it.text == "after the restart" } }
            await("Alice sees the second DELIVERED") { texts(alice2.engine, bobId).singleOrNull { it.text == "after the restart" && it.state == MessageState.DELIVERED } }
            assertTrue(alice2.engine.connection.value.relaysOnline >= 1)
        }
    }

    @Test
    fun sendingBeforeASessionExistsIsRefusedAndLeavesNoMessage() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            runBlocking { alice.engine.addContact(bob.engine.ownCardText(), "Bob") }
            // Bob has not scanned Alice: Alice only got a decoy bundle, there is no session.
            assertEquals(SendResultUi.NoSession, runBlocking { alice.engine.sendText(bob.id, "too early") })
            assertTrue(texts(alice.engine, bob.id).isEmpty())
            assertEquals(SendResultUi.Empty, runBlocking { alice.engine.sendText(bob.id, "   ") })
        }
    }

    @Test
    fun cardsThatAreNotCardsAreRefused() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            assertEquals(AddResult.NotACard, runBlocking { alice.engine.addContact("hello", "x") })
            assertEquals(AddResult.NotACard, runBlocking { alice.engine.addContact("https://example.com", "x") })
            assertEquals(AddResult.OwnCard, runBlocking { alice.engine.addContact(alice.engine.ownCardText(), "me") })
            assertTrue(alice.engine.contacts.value.isEmpty())
        }
    }

    @Test
    fun aMessageThatNeverLeftBeforeARestartIsShownAsFailedNotAsPending() {
        val dir = tempDir()
        val wrapper = PlainKeyWrapper()
        val storage = SealedFileStorage(dir, wrapper)
        val store = PizziniEngine.createIdentity(storage)
        val peer = ByteArray(33) { if (it == 0) 5 else 0x42 }
        storage.saveContacts(
            listOf(app.pizzini.android.storage.StoredContact(peer, "Bob", 1L, 0L, false, true, ByteArray(0), ByteArray(0), null, null, 604800)),
        )
        storage.appendMessage(peer, StoredMessage(ByteArray(16) { 1 }, true, 5L, StoredStatus.SENDING, "was waiting"))
        storage.appendMessage(peer, StoredMessage(ByteArray(16) { 2 }, true, 6L, StoredStatus.RELAYED, "was relayed"))
        val engine = PizziniEngine(store, storage, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, options(1))
        cleanup += { engine.close() }
        val rows = texts(engine, PizziniEngine.hex(peer))
        assertEquals(MessageState.FAILED, rows[0].state)
        assertEquals(MessageState.RELAYED, rows[1].state)
        // The correction is written down, not only shown.
        val stored = SealedFileStorage(dir, wrapper).loadChat(peer).filterIsInstance<ChatRecord.Message>()
        assertEquals(StoredStatus.FAILED, stored[0].message.status)
    }

    private fun unhex(s: String) = PizziniEngine.unhex(s)
}
