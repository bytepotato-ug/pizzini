package app.pizzini.core

import app.pizzini.ffi.ClientOptions
import app.pizzini.ffi.ClientTransport
import app.pizzini.ffi.MessageStatus
import app.pizzini.ffi.MessengerEventRecord
import app.pizzini.ffi.MessengerListener
import app.pizzini.ffi.PizziniException
import app.pizzini.ffi.PizziniMessenger
import app.pizzini.ffi.PizziniStore
import app.pizzini.ffi.RelayDescriptorRecord
import app.pizzini.ffi.StatePersister
import app.pizzini.ffi.contactCardEncode
import app.pizzini.ffi.contactCardEncodePq
import app.pizzini.ffi.contactCardParse
import app.pizzini.ffi.defaultClientTiming
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.ServerSocket
import java.nio.file.Files
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * The one to one messaging path of the shared Rust client core through UniFFI, against a real `pizzini-relay` on a
 * loopback port: first contact (PQXDH bundle request with hashcash, sealed sender), text both ways, the ACK that
 * leaves only after the host confirmed it persisted the message, and the contact card codec.
 */
class PizziniMessengerTest {
    private val cleanup = mutableListOf<() -> Unit>()

    @After
    fun tearDown() {
        cleanup.asReversed().forEach { runCatching { it() } }
    }

    // ── the relay process (same pattern as PizziniClientTest) ────────

    private fun startRelay(): Int {
        val bin = File(System.getProperty("pizzini.relay.bin") ?: error("pizzini.relay.bin not set"))
        assertTrue("relay binary missing: $bin (build-rust.sh builds it)", bin.exists())
        val state = Files.createTempDirectory("pizzini-relay-state").toFile()
        cleanup += { state.deleteRecursively() }
        repeat(5) {
            val port = ServerSocket(0).use { it.localPort }
            val pb = java.lang.ProcessBuilder(listOf(bin.absolutePath))
            pb.redirectError(File("/dev/null"))
            pb.environment().put("PIZZINI_RELAY_BIND", "127.0.0.1:$port")
            pb.environment().put("PIZZINI_RELAY_HEALTH_BIND", "off")
            pb.environment().put("PIZZINI_RELAY_STATE_DIR", state.absolutePath)
            val p = pb.start()
            val lines = LinkedBlockingQueue<String>()
            Thread {
                p.inputStream.bufferedReader().forEachLine { lines.add(it) }
                lines.add("<eof>")
            }.apply { isDaemon = true }.start()
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
            while (System.nanoTime() < deadline) {
                val l = lines.poll(200, TimeUnit.MILLISECONDS) ?: continue
                if (l.contains(" listening on ")) {
                    cleanup += { p.destroyForcibly().waitFor() }
                    return port
                }
                if (l == "<eof>") break
            }
            p.destroyForcibly().waitFor()
        }
        error("relay did not start listening")
    }

    // ── a messenger with a collector ─────────────────────────────────

    private class Events : MessengerListener {
        val queue = LinkedBlockingQueue<MessengerEventRecord>()
        override fun onEvent(event: MessengerEventRecord) {
            queue.add(event)
        }

        fun <T : Any> next(what: String, seconds: Long = 60, pick: (MessengerEventRecord) -> T?): T {
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds)
            while (true) {
                val left = deadline - System.nanoTime()
                if (left <= 0) error("timed out waiting for $what")
                val ev = queue.poll(left, TimeUnit.NANOSECONDS) ?: error("timed out waiting for $what")
                pick(ev)?.let { return it }
            }
        }

        fun quiet(millis: Long, matches: (MessengerEventRecord) -> Boolean): Boolean {
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis)
            while (true) {
                val left = deadline - System.nanoTime()
                if (left <= 0) return true
                val ev = queue.poll(left, TimeUnit.NANOSECONDS) ?: return true
                if (matches(ev)) return false
            }
        }
    }

    private class Saved : StatePersister {
        val count = AtomicInteger()

        @Volatile
        var last: ByteArray = ByteArray(0)
        override fun saveSnapshot(snapshot: ByteArray): Boolean {
            last = snapshot
            count.incrementAndGet()
            return true
        }
    }

    private class Peer(val store: PizziniStore, val messenger: PizziniMessenger, val events: Events, val saved: Saved) {
        val id: ByteArray = store.identityPublic()
    }

    private fun peer(port: Int, helloVersion: UByte = 3u): Peer {
        val store = PizziniStore.create()
        cleanup += { store.close() }
        val events = Events()
        val saved = Saved()
        val timing = defaultClientTiming().copy(coverIntervalMs = 500UL, dialRetries = 0u, backoffFloorMs = 100UL, backoffCeilingMs = 500UL)
        val m = PizziniMessenger(
            store,
            ClientOptions(
                relays = listOf(RelayDescriptorRecord("local", "127.0.0.1", port.toUShort())),
                deviceId = 1u,
                helloVersion = helloVersion,
                transport = ClientTransport.LOOPBACK,
                timing = timing,
            ),
            saved,
            events,
        )
        cleanup += { m.shutdown(); m.close() }
        m.connect()
        val t = System.nanoTime() + TimeUnit.SECONDS.toNanos(20)
        while (m.connectedRelays() < 1u) {
            assertTrue("relay did not connect", System.nanoTime() < t)
            Thread.sleep(20)
        }
        // Connected only means the HELLO is written; a relay status answer proves the relay registered the route,
        // so a bundle request from the other peer cannot fall into that window and be dropped.
        runBlocking { m.requestRelayStatus() }
        events.next("relay status") { it as? MessengerEventRecord.RelayStatus }
        return Peer(store, m, events, saved)
    }

    private fun card(p: Peer): String = contactCardEncode(p.id, p.store.ownListFingerprint() ?: ByteArray(0), false)

    // ── tests ────────────────────────────────────────────────────────

    @Test
    fun firstContactTextBothWaysAndAckAfterPersistence() {
        val port = startRelay()
        val alice = peer(port)
        val bob = peer(port)

        // Cards go both ways (PROTOCOL 4.3): Bob adds Alice first, so Alice's bundle request finds a contact.
        runBlocking {
            bob.messenger.addContactCard(card(alice), false)
            alice.messenger.addContactCard(card(bob), false)
        }
        alice.events.next("Alice: chain from Bob") { (it as? MessengerEventRecord.ChainInstalled)?.takeIf { e -> e.peer.contentEquals(bob.id) } }
        bob.events.next("Bob: chain from Alice") { (it as? MessengerEventRecord.ChainInstalled)?.takeIf { e -> e.peer.contentEquals(alice.id) } }
        assertTrue(alice.messenger.contacts().single().sessionEstablished)
        assertTrue(bob.messenger.contacts().single().sessionEstablished)

        // Alice to Bob.
        val sent = runBlocking { alice.messenger.sendText(bob.id, "hello bob") }
        assertFalse(sent.queued)
        assertTrue(sent.relayed)
        assertEquals(16, sent.messageId.size)
        val got = bob.events.next("Bob: the text") {
            (it as? MessengerEventRecord.Received)?.takeIf { r -> r.text == "hello bob" }
        }
        assertArrayEquals(alice.id, got.from)
        assertArrayEquals(sent.messageId, got.messageId)
        assertTrue(got.needsAck)
        // The ratchet state that came with it was saved before the event reached us.
        assertTrue(bob.saved.count.get() > 0 && bob.saved.last.isNotEmpty())

        // No ACK until the host says it persisted the message.
        assertTrue(alice.events.quiet(500) { it is MessengerEventRecord.Delivered })
        assertEquals(MessageStatus.RELAYED, alice.messenger.messageStatus(sent.messageId))
        runBlocking { bob.messenger.confirmReceived(got.receipt) }
        alice.events.next("Alice: ACK") { (it as? MessengerEventRecord.Delivered)?.takeIf { d -> d.messageId.contentEquals(sent.messageId) } }
        assertEquals(MessageStatus.DELIVERED, alice.messenger.messageStatus(sent.messageId))
        // A receipt can be confirmed once.
        assertThrows(PizziniException::class.java) { runBlocking { bob.messenger.confirmReceived(got.receipt) } }

        // Bob to Alice.
        val back = runBlocking { bob.messenger.sendText(alice.id, "hello alice") }
        val gotBack = alice.events.next("Alice: the reply") { (it as? MessengerEventRecord.Received)?.takeIf { r -> r.text == "hello alice" } }
        assertArrayEquals(back.messageId, gotBack.messageId)
        runBlocking { alice.messenger.confirmReceived(gotBack.receipt) }
        bob.events.next("Bob: ACK") { (it as? MessengerEventRecord.Delivered)?.takeIf { d -> d.messageId.contentEquals(back.messageId) } }

        // Empty text and an unknown contact are refused.
        assertThrows(PizziniException::class.java) { runBlocking { alice.messenger.sendText(bob.id, "   ") } }
        assertThrows(PizziniException::class.java) { runBlocking { alice.messenger.sendText(ByteArray(33) { 5 }, "x") } }
    }

    /**
     * The first contact between two accounts that both carry a post-quantum identity and a device list, then the
     * biggest attachment chunk as the first message of the session (the PreKey envelope with its Kyber ciphertext and
     * proofs, in the 64 KiB bucket) and a reply, all against a real relay with its per frame type read limits. The
     * relay ends a connection that sends a frame above the limit of its type, so a frame the core builds that is too
     * big shows here as a link that drops and a message that never arrives. The sizes themselves are measured by
     * client-core/tests/frame_sizes.rs; the bindings do not expose a frame length.
     */
    @Test
    fun theBiggestEnvelopesOfAFirstContactReachTheRelayWithoutEndingTheLink() {
        val port = startRelay()
        val alice = peer(port, 4u)
        val bob = peer(port, 4u)
        runBlocking {
            alice.messenger.ensureOwnDeviceList()
            bob.messenger.ensureOwnDeviceList()
        }
        fun pqCard(p: Peer): String =
            contactCardEncodePq(p.id, p.store.ownListFingerprint() ?: ByteArray(0), p.store.ownPqFingerprint() ?: ByteArray(0), false)
        assertNotNull("the account has a post-quantum identity", alice.store.ownPqFingerprint())
        runBlocking {
            bob.messenger.addContactCard(pqCard(alice), false)
            alice.messenger.addContactCard(pqCard(bob), false)
        }
        // The chain seeds travel as CHAIN_SEED_DELIVERY frames; a refused seed would leave the chain missing.
        alice.events.next("Alice: chain from Bob") { (it as? MessengerEventRecord.ChainInstalled)?.takeIf { e -> e.peer.contentEquals(bob.id) } }
        bob.events.next("Bob: chain from Alice") { (it as? MessengerEventRecord.ChainInstalled)?.takeIf { e -> e.peer.contentEquals(alice.id) } }

        // The longest file name and media type the core accepts, in a 64 KiB chunk, as the first message of the session.
        val name = "n".repeat(1024 - 4) + ".bin"
        val mime = "application/" + "m".repeat(256 - "application/".length)
        val chunk = ByteArray(65_536) { (it % 251).toByte() }
        val sent = runBlocking { alice.messenger.sendFile(bob.id, name, mime, chunk, "caption") }
        assertEquals(1u, sent.chunks)
        val done = bob.events.next("Bob: the chunk") { it as? MessengerEventRecord.AttachmentComplete }
        assertArrayEquals(chunk, done.data)

        // The link survived every frame: both stay connected and a message still goes through afterwards.
        assertEquals(1u, alice.messenger.connectedRelays())
        assertEquals(1u, bob.messenger.connectedRelays())
        runBlocking { bob.messenger.sendText(alice.id, "after the biggest frames") }
        alice.events.next("Alice: the reply") { (it as? MessengerEventRecord.Received)?.takeIf { r -> r.text == "after the biggest frames" } }
    }

    @Test
    fun contactCardCodecThroughTheBindings() {
        val id = ByteArray(33) { if (it == 0) 5 else 0xAB.toByte() }
        val fp = ByteArray(16) { 7 }
        val text = contactCardEncode(id, fp, false)
        assertEquals("pizzini1://05" + "ab".repeat(32) + "@:7777?l=" + "07".repeat(16), text)
        val parsed = contactCardParse(text)
        assertArrayEquals(id, parsed.peerId)
        assertArrayEquals(fp, parsed.listFingerprint)
        assertEquals(7777.toUShort(), parsed.port)
        // The card for older apps carries no list key and still parses.
        val old = contactCardEncode(id, fp, true)
        assertFalse(old.contains("?l="))
        assertEquals(0, contactCardParse(old).listFingerprint.size)
        // Surrounding whitespace is trimmed, a look-alike or a plus sign pair is refused.
        assertNotNull(contactCardParse("  \n$text\n"))
        assertThrows(PizziniException::class.java) { contactCardParse("pizzini1://05+a" + "cd".repeat(31) + "@:7777") }
        assertThrows(PizziniException::class.java) { contactCardParse(text.replace("pizzini1", "pizzini2")) }
        assertThrows(PizziniException::class.java) { contactCardParse(text.replace("@:7777", "@:0")) }
    }
}
