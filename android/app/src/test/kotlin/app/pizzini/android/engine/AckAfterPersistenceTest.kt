package app.pizzini.android.engine

import app.pizzini.android.LoopbackRelay
import app.pizzini.android.await
import app.pizzini.android.storage.Nodes
import app.pizzini.android.storage.StorageOpener
import app.pizzini.android.storage.TestNode
import app.pizzini.ffi.PizziniStorage
import app.pizzini.android.storage.SealedFileStorage
import kotlinx.coroutines.CompletableDeferred
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test
import java.io.File

/**
 * "ACK after persistence" and "ratchet before send" at the level of the app, on the database: a message is written to the
 * database before its ACK may leave, so a kill between the two loses nothing; the sender, who never got the ACK, is told
 * after the restart; and what was sent before the kill is still decryptable by the other side after it.
 */
class AckAfterPersistenceTest {
    private val cleanup = mutableListOf<() -> Unit>()

    @After
    fun tearDown() {
        cleanup.asReversed().forEach { runCatching { it() } }
    }

    private fun onDisk(n: TestNode): app.pizzini.ffi.StoredCounts {
        val key = SealedFileStorage(n.dir, n.wrapper).databaseKey()
        return PizziniStorage.open(File(n.dir, StorageOpener.DB_NAME).path, key).use { it.storedCounts() }
    }

    @Test
    fun aKillBetweenReceiveAndAckKeepsTheMessageAndTheAckFollowsAfterTheRestart() {
        LoopbackRelay().use { relay ->
            val gate = CompletableDeferred<Unit>()
            val alice = Nodes.open(relay.port, ackGate = { gate.await() }, cleanup = cleanup)
            val bob = Nodes.open(relay.port, cleanup = cleanup)
            Nodes.pair(alice, bob, "Bob", "Alice")
            val a = alice.id
            val b = bob.id

            Nodes.send(bob, a, "before the kill")
            // The message is at Alice and in her chat: the core announced it, so it was committed first.
            await("Alice shows the text") { Nodes.msg(alice, b, "before the kill") }
            // Committed means on the disk: a second connection to the file counts it, while the ACK is still held back.
            assertEquals(1u, onDisk(alice).messages)
            Thread.sleep(1500)
            assertNotEquals("no ACK left yet, so Bob must not see it delivered", MessageState.DELIVERED, Nodes.msg(bob, a, "before the kill")!!.state)

            // Kill: no flush, no clean shutdown, the held ACK never leaves.
            alice.engine.killForTest()

            // The restart finds the message, and does not show it twice.
            val alice2 = Nodes.open(relay.port, alice.dir, alice.wrapper, fresh = false, cleanup = cleanup)
            assertEquals(listOf("before the kill"), Nodes.msgs(alice2, b).map { it.text })
            // The relay still holds it (no ACK): it is offered again, recognised as the one already kept, and ACKed now.
            await("the ACK reaches Bob after the restart", seconds = 90) { Nodes.msg(bob, a, "before the kill")?.takeIf { it.state == MessageState.DELIVERED } }
            assertEquals("still once", listOf("before the kill"), Nodes.msgs(alice2, b).map { it.text })

            // The ratchet moved on with the commit: both directions keep working with the restored state.
            Nodes.send(bob, a, "after the kill")
            await("Alice got the next one") { Nodes.msg(alice2, b, "after the kill") }
            Nodes.send(alice2, b, "alice answers")
            await("Bob got the answer") { Nodes.msg(bob, a, "alice answers") }
        }
    }

    @Test
    fun aKillRightAfterASendKeepsTheRatchetAndTheSentRowWhereTheCiphertextLeft() {
        LoopbackRelay().use { relay ->
            val alice = Nodes.open(relay.port, cleanup = cleanup)
            val bob = Nodes.open(relay.port, cleanup = cleanup)
            Nodes.pair(alice, bob, "Bob", "Alice")
            val a = alice.id
            val b = bob.id
            Nodes.send(alice, b, "sent before the kill")
            // Bob has it: the ciphertext left, so the ratchet that made it was committed first.
            await("Bob got it") { Nodes.msg(bob, a, "sent before the kill") }
            alice.engine.killForTest()
            val alice2 = Nodes.open(relay.port, alice.dir, alice.wrapper, fresh = false, cleanup = cleanup)
            // The restored ratchet is the one after that message: the next text is decryptable at Bob (a restored OLD ratchet would not be).
            Nodes.send(alice2, b, "sent after the restart")
            await("Bob got the next one", seconds = 60) { Nodes.msg(bob, a, "sent after the restart") }
            Nodes.send(bob, a, "bob replies")
            await("Alice got the reply") { Nodes.msg(alice2, b, "bob replies") }
        }
    }

    @Test
    fun aReactionThatWaitsAtTheRelayWhileTheOwnerIsStoppedIsAppliedAfterHisRestart() {
        LoopbackRelay().use { relay ->
            val alice = Nodes.open(relay.port, cleanup = cleanup)
            val bob = Nodes.open(relay.port, cleanup = cleanup)
            Nodes.pair(alice, bob, "Bob", "Alice")
            val a = alice.id
            val b = bob.id
            Nodes.send(bob, a, "bob's own message")
            val atAlice = await("Alice got it") { Nodes.msg(alice, b, "bob's own message") }
            await("Bob's own row exists") { Nodes.msg(bob, a, "bob's own message") }
            await("delivered") { Nodes.msg(bob, a, "bob's own message")?.takeIf { it.state == MessageState.DELIVERED } }
            // Bob stops (closed, so a restart builds a new engine from the disk). The reaction goes to the relay and waits there.
            bob.engine.close()
            assertEquals(app.pizzini.android.engine.ActionResultUi.Done, kotlinx.coroutines.runBlocking { alice.engine.react(b, atAlice.rowId, "\uD83D\uDC4D") })
            Thread.sleep(500)
            // Bob starts: the state is loaded before the first link is up, so the frame finds its target row.
            val bob2 = Nodes.open(relay.port, bob.dir, bob.wrapper, fresh = false, cleanup = cleanup)
            await("the reaction is applied at Bob") { Nodes.msg(bob2, a, "bob's own message")?.reactions?.singleOrNull { it.emoji == "\uD83D\uDC4D" } }
        }
    }
}
