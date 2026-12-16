package app.pizzini.core

import app.pizzini.ffi.ClientOptions
import app.pizzini.ffi.ClientTransport
import app.pizzini.ffi.LegacyRows
import app.pizzini.ffi.LegacyState
import app.pizzini.ffi.MessageStatus
import app.pizzini.ffi.MessengerEventRecord
import app.pizzini.ffi.MessengerListener
import app.pizzini.ffi.PizziniException
import app.pizzini.ffi.PizziniMessenger
import app.pizzini.ffi.PizziniStorage
import app.pizzini.ffi.PizziniStore
import app.pizzini.ffi.RelayDescriptorRecord
import app.pizzini.ffi.StatePersister
import app.pizzini.ffi.contactCardEncode
import app.pizzini.ffi.defaultClientTiming
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.ServerSocket
import java.nio.file.Files
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * The SQLCipher store of stage 3 through UniFFI: open, migrate, wrong key, damaged file, the messenger running on it
 * (state survives a restart, the ratchet carries on), and the one time import of the interim persistence.
 * The relay is a real `pizzini-relay` process on a loopback port, as in `PizziniMessengerTest`.
 */
class PizziniStorageTest {
    private val cleanup = mutableListOf<() -> Unit>()
    private val key = ByteArray(32) { (it * 3 + 1).toByte() }

    @After
    fun tearDown() {
        cleanup.asReversed().forEach { runCatching { it() } }
    }

    private fun tempDir(): File = Files.createTempDirectory("pizzini-storage-test").toFile().also { d -> cleanup += { d.deleteRecursively() } }

    // ── plain storage ────────────────────────────────────────────────

    @Test
    fun openMigratesAndReopens() {
        val db = File(tempDir(), "pizzini.db")
        PizziniStorage.open(db.absolutePath, key).use { s ->
            assertEquals(7, s.schemaVersion())
            assertTrue(s.integrityOk())
            assertNull(s.loadDeviceStore())
            s.saveDeviceStore(byteArrayOf(1, 2, 3))
            s.metaPut("hello", byteArrayOf(9))
        }
        // The file is encrypted from byte 0 (no SQLite header).
        assertFalse(String(db.readBytes().copyOfRange(0, 15), Charsets.ISO_8859_1).startsWith("SQLite format"))
        PizziniStorage.open(db.absolutePath, key).use { s ->
            assertEquals(7, s.schemaVersion())
            assertArrayEquals(byteArrayOf(1, 2, 3), s.loadDeviceStore())
            assertArrayEquals(byteArrayOf(9), s.metaGet("hello"))
        }
    }

    @Test
    fun wrongKeyAndBadKeyLengthAreRefused() {
        val db = File(tempDir(), "pizzini.db")
        PizziniStorage.open(db.absolutePath, key).close()
        val wrong = key.copyOf().also { it[0] = (it[0] + 1).toByte() }
        assertThrows(PizziniException.StorageWrongKey::class.java) { PizziniStorage.open(db.absolutePath, wrong) }
        assertThrows(PizziniException.InvalidArgument::class.java) { PizziniStorage.open(db.absolutePath, key.copyOf(31)) }
        // The right key still opens it: a refused open changed nothing.
        PizziniStorage.open(db.absolutePath, key).use { assertEquals(7, it.schemaVersion()) }
    }

    @Test
    fun aDamagedFileIsDetected() {
        val dir = tempDir()
        val db = File(dir, "pizzini.db")
        PizziniStorage.open(db.absolutePath, key).use { s ->
            // Enough data to have pages beyond the first few.
            repeat(200) { s.metaPut("k$it", ByteArray(500) { b -> b.toByte() }) }
        }
        val bytes = db.readBytes()
        assertTrue(bytes.size > 4096 * 12)
        // A later page: the database opens, the integrity check says no.
        val later = File(dir, "later.db").also { it.writeBytes(bytes.copyOf().also { b -> b[4096 * 9 + 100] = (b[4096 * 9 + 100].toInt() xor 0x55).toByte() }) }
        PizziniStorage.open(later.absolutePath, key).use { assertFalse("a damaged page must be reported", it.integrityOk()) }
        // The first page: it is not a database any more (the same answer as a wrong key).
        val first = File(dir, "first.db").also { it.writeBytes(bytes.copyOf().also { b -> b[900] = (b[900].toInt() xor 0x55).toByte() }) }
        assertThrows(PizziniException.StorageWrongKey::class.java) { PizziniStorage.open(first.absolutePath, key) }
    }

    @Test
    fun rekeyKeepsTheDataAndRetiresTheOldKey() {
        val db = File(tempDir(), "pizzini.db")
        val next = ByteArray(32) { 0x77 }
        PizziniStorage.open(db.absolutePath, key).use { s ->
            s.metaPut("x", byteArrayOf(5))
            s.rekey(next)
        }
        assertThrows(PizziniException.StorageWrongKey::class.java) { PizziniStorage.open(db.absolutePath, key) }
        PizziniStorage.open(db.absolutePath, next).use { assertArrayEquals(byteArrayOf(5), it.metaGet("x")) }
    }

    // ── the messenger on the store ───────────────────────────────────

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
    }

    private class NoSave : StatePersister {
        override fun saveSnapshot(snapshot: ByteArray): Boolean = true
    }

    private class Peer(val store: PizziniStore, val messenger: PizziniMessenger, val events: Events) {
        val id: ByteArray = store.identityPublic()
    }

    private fun options(port: Int) = ClientOptions(
        relays = listOf(RelayDescriptorRecord("local", "127.0.0.1", port.toUShort())),
        deviceId = 1u,
        helloVersion = 3u,
        transport = ClientTransport.LOOPBACK,
        timing = defaultClientTiming().copy(coverIntervalMs = 500UL, dialRetries = 0u, backoffFloorMs = 100UL, backoffCeilingMs = 500UL),
    )

    private fun connected(m: PizziniMessenger, events: Events) {
        m.connect()
        val t = System.nanoTime() + TimeUnit.SECONDS.toNanos(20)
        while (m.connectedRelays() < 1u) {
            assertTrue("relay did not connect", System.nanoTime() < t)
            Thread.sleep(20)
        }
        runBlocking { m.requestRelayStatus() }
        events.next("relay status") { it as? MessengerEventRecord.RelayStatus }
    }

    /** A messenger of the interim kind (host files), for Bob and for the legacy import. */
    private fun plainPeer(port: Int, store: PizziniStore = PizziniStore.create()): Peer {
        cleanup += { store.close() }
        val events = Events()
        val m = PizziniMessenger(store, options(port), NoSave(), events)
        cleanup += { m.shutdown(); m.close() }
        connected(m, events)
        return Peer(store, m, events)
    }

    private fun storagePeer(port: Int, storage: PizziniStorage, store: PizziniStore): Peer {
        val events = Events()
        val m = PizziniMessenger.withStorage(store, storage, options(port), events)
        cleanup += { m.shutdown(); m.close() }
        connected(m, events)
        return Peer(store, m, events)
    }

    private fun card(p: Peer): String = contactCardEncode(p.id, p.store.ownListFingerprint() ?: ByteArray(0), false)

    private fun sendAndConfirm(from: Peer, to: Peer, text: String): ByteArray {
        val sent = runBlocking { from.messenger.sendText(to.id, text) }
        assertFalse(sent.queued)
        val got = to.events.next("the text '$text'") { (it as? MessengerEventRecord.Received)?.takeIf { r -> r.text == text } }
        runBlocking { to.messenger.confirmReceived(got.receipt) }
        from.events.next("ACK for '$text'") { (it as? MessengerEventRecord.Delivered)?.takeIf { d -> d.messageId.contentEquals(sent.messageId) } }
        return sent.messageId
    }

    @Test
    fun messengerStateSurvivesARestartAndTheRatchetCarriesOn() {
        val port = startRelay()
        val dir = tempDir()
        val db = File(dir, "pizzini.db")
        val bob = plainPeer(port)

        var storage = PizziniStorage.open(db.absolutePath, key)
        var aliceStore = PizziniStore.create()
        var alice = storagePeer(port, storage, aliceStore)
        // The identity is durable from the first start.
        assertNotNull(storage.loadDeviceStore())

        runBlocking {
            bob.messenger.addContactCard(card(alice), false)
            alice.messenger.addContactCard(card(bob), false)
        }
        alice.events.next("Alice: chain from Bob") { (it as? MessengerEventRecord.ChainInstalled)?.takeIf { e -> e.peer.contentEquals(bob.id) } }
        bob.events.next("Bob: chain from Alice") { (it as? MessengerEventRecord.ChainInstalled)?.takeIf { e -> e.peer.contentEquals(alice.id) } }

        val first = sendAndConfirm(alice, bob, "hello bob")
        sendAndConfirm(bob, alice, "hello alice")
        assertTrue(alice.messenger.flush())
        val rowsBefore = alice.messenger.rows(bob.id)
        assertEquals(2, rowsBefore.size)
        assertEquals(MessageStatus.DELIVERED, alice.messenger.messageStatus(first))
        val chainBefore = alice.messenger.contacts().single().tokensRemaining

        // ── the app is killed and started again ──
        alice.messenger.shutdown()
        alice.messenger.close()
        alice.store.close()
        storage.close()

        storage = PizziniStorage.open(db.absolutePath, key)
        aliceStore = PizziniStore.fromSnapshot(storage.loadDeviceStore()!!)
        alice = storagePeer(port, storage, aliceStore)
        assertArrayEquals(bob.id, alice.messenger.contacts().single().identity)
        assertTrue(alice.messenger.contacts().single().sessionEstablished)
        assertEquals(chainBefore, alice.messenger.contacts().single().tokensRemaining)
        val rowsAfter = alice.messenger.rows(bob.id)
        assertEquals(rowsBefore.map { it.id to it.text }, rowsAfter.map { it.id to it.text })
        assertEquals(MessageStatus.DELIVERED, alice.messenger.messageStatus(first))

        // Same ratchet, same chain: no new first contact is needed, in either direction.
        sendAndConfirm(alice, bob, "after the restart")
        sendAndConfirm(bob, alice, "and back")
        assertTrue(alice.messenger.flush())
        assertEquals(4, alice.messenger.rows(bob.id).size)
    }

    @Test
    fun theInterimPersistenceMovesIntoTheDatabaseOnce() {
        val port = startRelay()
        val db = File(tempDir(), "pizzini.db")
        val bob = plainPeer(port)
        // Alice runs the OLD way: host files, `export_*` blobs.
        val oldStore = PizziniStore.create()
        val alice = plainPeer(port, oldStore)
        runBlocking {
            bob.messenger.addContactCard(card(alice), false)
            alice.messenger.addContactCard(card(bob), false)
        }
        alice.events.next("chain") { (it as? MessengerEventRecord.ChainInstalled)?.takeIf { e -> e.peer.contentEquals(bob.id) } }
        bob.events.next("chain") { (it as? MessengerEventRecord.ChainInstalled)?.takeIf { e -> e.peer.contentEquals(alice.id) } }
        sendAndConfirm(alice, bob, "from the old days")
        sendAndConfirm(bob, alice, "old reply")

        val legacy = LegacyState(
            snapshot = oldStore.snapshot(),
            contacts = alice.messenger.contactStates(),
            rows = listOf(LegacyRows(bob.id, alice.messenger.exportRows(bob.id))),
            groups = emptyList(),
            ledger = alice.messenger.exportLedger(),
        )
        val oldRows = alice.messenger.rows(bob.id)
        assertEquals(2, oldRows.size)
        alice.messenger.shutdown()

        PizziniStorage.open(db.absolutePath, key).use { s ->
            val report = s.importLegacy(legacy)
            assertTrue(report.imported)
            assertEquals(1u, report.contacts)
            assertEquals(2u, report.rows)
            // Once: the second call writes nothing.
            assertFalse(s.importLegacy(legacy).imported)
        }

        // The messenger now starts from the database and finds everything.
        val storage = PizziniStorage.open(db.absolutePath, key)
        val store = PizziniStore.fromSnapshot(storage.loadDeviceStore()!!)
        val migrated = storagePeer(port, storage, store)
        assertArrayEquals(alice.id, migrated.id)
        assertEquals(1, migrated.messenger.contacts().size)
        assertEquals(oldRows.map { it.text }, migrated.messenger.rows(bob.id).map { it.text })
        // A row id of the interim persistence (24 hex digits) became 16 bytes: four zero bytes were added.
        assertTrue(migrated.messenger.rows(bob.id).all { it.id.length == 32 })
        // And it talks: the session and the chain came along.
        sendAndConfirm(migrated, bob, "from the new store")
        sendAndConfirm(bob, migrated, "welcome back")
    }
}
