package app.pizzini.core

import app.pizzini.ffi.ClientOptions
import app.pizzini.ffi.ClientTransport
import app.pizzini.ffi.MessengerEventRecord
import app.pizzini.ffi.MessengerListener
import app.pizzini.ffi.PizziniMessenger
import app.pizzini.ffi.PizziniStore
import app.pizzini.ffi.RelayDescriptorRecord
import app.pizzini.ffi.StatePersister
import app.pizzini.ffi.contactCardEncode
import app.pizzini.ffi.defaultClientTiming
import app.pizzini.ffi.newDeviceKeyPair
import app.pizzini.ffi.restoreAssess
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.ServerSocket
import java.nio.file.Files
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Linked devices (docs/ANDROID.md stage 4) through UniFFI against a real `pizzini-relay`: one account with two devices, a
 * contact with one. The account's main device links a second device (`prepareLinking`, `completeLinking`, the steps the app
 * takes), a message from the contact reaches both devices, a message from either device shows on the other as a message this
 * account sent, read state syncs, and removing the second device makes it report `DeviceRemovedSelf`.
 */
class LinkedDevicesTest {
    private val cleanup = mutableListOf<() -> Unit>()

    @After
    fun tearDown() {
        cleanup.asReversed().forEach { runCatching { it() } }
    }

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

    private class Events : MessengerListener {
        val log = java.util.concurrent.CopyOnWriteArrayList<MessengerEventRecord>()
        override fun onEvent(event: MessengerEventRecord) {
            log.add(event)
        }

        /** The first event `pick` accepts; it is removed, the others stay for a later wait. */
        fun <T : Any> next(what: String, seconds: Long = 60, pick: (MessengerEventRecord) -> T?): T {
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds)
            while (true) {
                for (e in log) {
                    val t = pick(e)
                    if (t != null) {
                        log.remove(e)
                        return t
                    }
                }
                if (System.nanoTime() > deadline) {
                    val diag = log.mapNotNull { (it as? MessengerEventRecord.Diag)?.line }.takeLast(20)
                    error("timed out waiting for $what; last diag lines: $diag")
                }
                Thread.sleep(25)
            }
        }

        fun quiet(millis: Long, matches: (MessengerEventRecord) -> Boolean): Boolean {
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis)
            while (System.nanoTime() < deadline) {
                if (log.any(matches)) return false
                Thread.sleep(25)
            }
            return true
        }
    }

    private class Saved : StatePersister {
        override fun saveSnapshot(snapshot: ByteArray): Boolean = true
    }

    private class Peer(val store: PizziniStore, val messenger: PizziniMessenger, val events: Events) {
        val id: ByteArray = store.identityPublic()
    }

    private fun peer(port: Int, store: PizziniStore = PizziniStore.create(), deviceId: UByte = 1u): Peer {
        cleanup += { store.close() }
        val events = Events()
        val timing = defaultClientTiming().copy(coverIntervalMs = 500UL, dialRetries = 0u, backoffFloorMs = 100UL, backoffCeilingMs = 500UL)
        val m = PizziniMessenger(
            store,
            ClientOptions(
                relays = listOf(RelayDescriptorRecord("local", "127.0.0.1", port.toUShort())),
                deviceId = deviceId,
                helloVersion = if (deviceId == 1.toUByte()) 3u else 4u,
                transport = ClientTransport.LOOPBACK,
                timing = timing,
            ),
            Saved(),
            events,
        )
        cleanup += { m.shutdown(); m.close() }
        m.connect()
        val t = System.nanoTime() + TimeUnit.SECONDS.toNanos(20)
        while (m.connectedRelays() < 1u) {
            assertTrue("relay did not connect", System.nanoTime() < t)
            Thread.sleep(20)
        }
        // A relay status answer proves the relay registered the route (see PizziniMessengerTest).
        runBlocking { m.requestRelayStatus() }
        events.next("relay status") { it as? MessengerEventRecord.RelayStatus }
        return Peer(store, m, events)
    }

    private fun card(p: Peer): String = contactCardEncode(p.id, p.store.ownListFingerprint() ?: ByteArray(0), false)

    private fun eventually(what: String, seconds: Long = 60, cond: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds)
        while (!cond()) {
            assertTrue("timed out waiting for $what", System.nanoTime() < deadline)
            Thread.sleep(25)
        }
    }

    private fun text(p: Peer, from: ByteArray, text: String) =
        p.events.next("${p.id.take(2)}: $text") { (it as? MessengerEventRecord.Received)?.takeIf { r -> r.text == text && r.from.contentEquals(from) } }

    private fun ownRows(p: Peer, scope: ByteArray): List<String> = p.messenger.rows(scope).filter { it.fromMe && it.kind == "text" }.map { it.text }

    @Test
    fun aSecondDeviceReceivesSyncsAndIsRemoved() {
        val port = startRelay()
        val alice = peer(port)
        val bob1 = peer(port)
        runBlocking {
            alice.messenger.ensureOwnDeviceList()
            bob1.messenger.ensureOwnDeviceList()
            bob1.messenger.addContactCard(card(alice), false)
            alice.messenger.addContactCard(card(bob1), false)
        }
        alice.events.next("Alice: chain from Bob") { (it as? MessengerEventRecord.ChainInstalled)?.takeIf { e -> e.peer.contentEquals(bob1.id) } }
        bob1.events.next("Bob: chain from Alice") { (it as? MessengerEventRecord.ChainInstalled)?.takeIf { e -> e.peer.contentEquals(alice.id) } }
        // A short message carries the sender's one device list inside its padding: that is how a contact learns that device
        // keys are understood.
        for ((from, to, t) in listOf(Triple(alice, bob1, "hi"), Triple(bob1, alice, "hi back"))) {
            runBlocking { from.messenger.sendText(to.id, t) }
            val r = text(to, from.id, t)
            runBlocking { to.messenger.confirmReceived(r.receipt) }
        }
        eventually("both sides hold the other's list") { alice.messenger.deviceListWire(bob1.id) != null && bob1.messenger.deviceListWire(alice.id) != null }

        // Link the second device: its own key, the main device prepares, the new device starts from the provisioned store.
        val keys = newDeviceKeyPair()
        assertEquals(33, keys.public.size)
        val prep = bob1.messenger.prepareLinking("Tablet", keys.public)
        assertNotNull(prep)
        assertEquals(2.toUByte(), prep!!.newDeviceId)
        val store2 = PizziniStore.fromSnapshot(prep.deviceStoreBlob)
        store2.setDevicePrivate(keys.private)
        assertEquals(2.toUByte(), store2.localDevice())
        val bob2 = peer(port, store2, deviceId = 2u)
        assertArrayEquals(bob1.id, bob2.id)
        bob2.messenger.restoreContact(alice.id)
        runBlocking { bob2.messenger.adoptImportedLists(prep.ownDevices) }
        bob2.messenger.beginLinkPending()
        assertNotNull(bob2.messenger.linkPendingSince())
        assertTrue(runBlocking { bob1.messenger.completeLinking(prep) })
        assertEquals(listOf<Byte>(1, 2), bob1.messenger.devicesOf(bob1.id).toList())
        assertEquals(listOf<Byte>(1), bob2.messenger.siblingDevices().toList())

        // The contact learns the list and sets up a channel to the new device; the new device hears from device 1.
        eventually("Alice learns Bob's list") { alice.messenger.devicesOf(bob1.id).toList() == listOf<Byte>(1, 2) }
        alice.events.next("Alice: channel to Bob's second device") { (it as? MessengerEventRecord.DeviceChannelReady)?.takeIf { e -> e.peer.contentEquals(bob1.id) && e.device == 2.toUByte() } }
        eventually("the link is confirmed") { bob2.messenger.linkPendingSince() == null }

        // 1. Alice writes: both devices receive it.
        val sent = runBlocking { alice.messenger.sendText(bob1.id, "hello both") }
        val g1 = text(bob1, alice.id, "hello both")
        val g2 = text(bob2, alice.id, "hello both")
        assertArrayEquals(sent.messageId, g1.messageId)
        assertArrayEquals(sent.messageId, g2.messageId)
        runBlocking {
            bob1.messenger.confirmReceived(g1.receipt)
            bob2.messenger.confirmReceived(g2.receipt)
        }
        alice.events.next("Alice: ACK") { (it as? MessengerEventRecord.Delivered)?.takeIf { d -> d.messageId.contentEquals(sent.messageId) } }

        // 2. Bob's main device writes: Alice receives it, the second device shows it as a message this account sent.
        runBlocking { bob1.messenger.sendText(alice.id, "from b1") }
        val ra = text(alice, bob1.id, "from b1")
        runBlocking { alice.messenger.confirmReceived(ra.receipt) }
        eventually("the second device shows it") { "from b1" in ownRows(bob2, alice.id) }

        // 3. The second device writes: Alice receives it from Bob, the main device shows the transcript.
        runBlocking { bob2.messenger.sendText(alice.id, "from b2") }
        val rb = text(alice, bob1.id, "from b2")
        runBlocking { alice.messenger.confirmReceived(rb.receipt) }
        eventually("the main device shows it") { "from b2" in ownRows(bob1, alice.id) }

        // 4. Read sync.
        runBlocking { bob1.messenger.markRead(alice.id) }
        bob2.events.next("read sync") { (it as? MessengerEventRecord.ReadSynced)?.takeIf { e -> e.scope.contentEquals(alice.id) } }
        assertNotNull(bob2.messenger.lastSeen(alice.id))

        // 5. Account sync: a block on the main device reaches the second.
        runBlocking { bob1.messenger.syncBlockChanged(alice.id, true) }
        bob2.events.next("account sync") { (it as? MessengerEventRecord.AccountSynced)?.takeIf { e -> e.kind == "blockChanged" } }
        assertTrue(bob2.messenger.contacts().single { it.identity.contentEquals(alice.id) }.blocked)
        runBlocking { bob1.messenger.syncBlockChanged(alice.id, false) }
        // (the stamps are milliseconds here, so the unblock is newer than the block)
        bob2.events.next("unblock") { (it as? MessengerEventRecord.AccountSynced)?.takeIf { e -> e.kind == "blockChanged" } }
        assertFalse(bob2.messenger.contacts().single { it.identity.contentEquals(alice.id) }.blocked)

        // 6. Removal.
        assertTrue(runBlocking { bob1.messenger.removeLinkedDevice(2u) })
        val reason = bob2.events.next("the removed device erases itself") { (it as? MessengerEventRecord.DeviceRemovedSelf)?.reason }
        assertEquals("list", reason)
        assertTrue(bob2.messenger.isRemovedFromAccount())
        eventually("Alice learns the removal") { alice.messenger.devicesOf(bob1.id).toList() == listOf<Byte>(1) }
        runBlocking { alice.messenger.sendText(bob1.id, "only b1 now") }
        val last = text(bob1, alice.id, "only b1 now")
        runBlocking { bob1.messenger.confirmReceived(last.receipt) }
        assertTrue(bob2.events.quiet(1500) { it is MessengerEventRecord.Received })
        assertEquals(1, bob1.messenger.ownDevices().size)
    }

    @Test
    fun restoreDecisionAndDeviceKeys() {
        // A backup older than device keys has no list key: the restore stops before it writes and offers three choices.
        val old = byteArrayOf(4, 0, 0, 0)
        assertEquals("needs_choice", restoreAssess(old, ""))
        assertEquals("proceed", restoreAssess(old, "restore_anyway"))
        assertEquals("declined:newer_backup", restoreAssess(old, "newer_backup"))
        assertEquals("declined:new_identity", restoreAssess(old, "new_identity"))
        // A current store has its list key.
        val store = PizziniStore.create()
        cleanup += { store.close() }
        assertEquals("proceed", restoreAssess(store.snapshot(), ""))
        val k = newDeviceKeyPair()
        assertEquals(33, k.public.size)
        assertEquals(32, k.private.size)
        assertNull(null)
    }
}
