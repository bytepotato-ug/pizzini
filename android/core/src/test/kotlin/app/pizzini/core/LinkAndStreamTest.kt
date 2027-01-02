package app.pizzini.core

import app.pizzini.ffi.BackupSink
import app.pizzini.ffi.BackupSource
import app.pizzini.ffi.ClientOptions
import app.pizzini.ffi.ClientTransport
import app.pizzini.ffi.HostException
import app.pizzini.ffi.LinkHost
import app.pizzini.ffi.LinkPhaseRecord
import app.pizzini.ffi.MessengerEventRecord
import app.pizzini.ffi.MessengerListener
import app.pizzini.ffi.NewPhaseRecord
import app.pizzini.ffi.NewPhoneHost
import app.pizzini.ffi.PizziniBackupReader
import app.pizzini.ffi.PizziniLinkSend
import app.pizzini.ffi.PizziniMessenger
import app.pizzini.ffi.PizziniNewPhoneTransfer
import app.pizzini.ffi.PizziniRecoveryKey
import app.pizzini.ffi.PizziniStorage
import app.pizzini.ffi.PizziniStore
import app.pizzini.ffi.RelayDescriptorRecord
import app.pizzini.ffi.SnapshotKindRecord
import app.pizzini.ffi.StatePersister
import app.pizzini.ffi.TransferTransport
import app.pizzini.ffi.backupMinimumParams
import app.pizzini.ffi.backupNewSetSalt
import app.pizzini.ffi.backupWriteToSink
import app.pizzini.ffi.contactCardEncode
import app.pizzini.ffi.defaultClientTiming
import app.pizzini.ffi.defaultTransferTiming
import app.pizzini.ffi.newDeviceKeyPair
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.ServerSocket
import java.nio.file.Files
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Stage 4, the parts that were still missing in Kotlin: linking a device end to end through `PizziniLinkSend` and the receiving
 * `PizziniNewPhoneTransfer` over an in memory transport against a real `pizzini-relay`, and a backup written to and read from a
 * stream (`BackupSink`, `BackupSource`) with no file of ours in between, as the Storage Access Framework needs.
 */
class LinkAndStreamTest {
    private val cleanup = mutableListOf<() -> Unit>()
    private val key = ByteArray(32) { (it * 5 + 2).toByte() }
    private val keyNew = ByteArray(32) { (it * 7 + 3).toByte() }

    @After
    fun tearDown() {
        cleanup.asReversed().forEach { runCatching { it() } }
    }

    private fun tempDir(): File = Files.createTempDirectory("pizzini-link-test").toFile().also { d -> cleanup += { d.deleteRecursively() } }

    private fun waitFor(what: String, seconds: Long = 60, check: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds)
        while (!check()) {
            assertTrue("timed out waiting for $what", System.nanoTime() < deadline)
            Thread.sleep(10)
        }
    }

    // ── the relay and the peers (the same harness as BackupTest) ────────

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

        fun <T : Any> next(what: String, seconds: Long = 90, pick: (MessengerEventRecord) -> T?): T {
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

    private fun options(port: Int, device: UByte = 1u) = ClientOptions(
        relays = listOf(RelayDescriptorRecord("local", "127.0.0.1", port.toUShort())),
        deviceId = device,
        helloVersion = if (device == 1.toUByte()) 3u else 4u,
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

    private fun plainPeer(port: Int): Peer {
        val store = PizziniStore.create()
        cleanup += { store.close() }
        val events = Events()
        val m = PizziniMessenger(store, options(port), NoSave(), events)
        cleanup += { m.shutdown(); m.close() }
        connected(m, events)
        return Peer(store, m, events)
    }

    private fun storagePeer(port: Int, storage: PizziniStorage, store: PizziniStore, device: UByte = 1u): Peer {
        val events = Events()
        val m = PizziniMessenger.withStorage(store, storage, options(port, device), events)
        cleanup += { m.shutdown(); m.close() }
        connected(m, events)
        return Peer(store, m, events)
    }

    private fun card(p: Peer): String = contactCardEncode(p.id, p.store.ownListFingerprint() ?: ByteArray(0), false)

    private fun sendAndConfirm(from: Peer, to: Peer, text: String) {
        val sent = runBlocking { from.messenger.sendText(to.id, text) }
        assertFalse(sent.queued)
        val got = to.events.next("the text '$text'") { (it as? MessengerEventRecord.Received)?.takeIf { r -> r.text == text } }
        runBlocking { to.messenger.confirmReceived(got.receipt) }
        from.events.next("ACK for '$text'") { (it as? MessengerEventRecord.Delivered)?.takeIf { d -> d.messageId.contentEquals(sent.messageId) } }
    }

    // ── an in memory transport ──────────────────────────────────────────

    private class Pipe(private val inbox: LinkedBlockingQueue<ByteArray>, private val outbox: LinkedBlockingQueue<ByteArray>) : TransferTransport {
        private var pending = ByteArray(0)

        @Volatile
        private var closed = false

        override fun send(data: ByteArray) {
            if (closed) throw HostException.Closed()
            outbox.add(data)
        }

        override fun receiveExact(count: UInt): ByteArray {
            val need = count.toInt()
            while (pending.size < need) {
                if (closed) throw HostException.Closed()
                val chunk = inbox.poll(25, TimeUnit.MILLISECONDS) ?: continue
                if (chunk.isEmpty()) throw HostException.Closed()
                pending += chunk
            }
            val out = pending.copyOf(need)
            pending = pending.copyOfRange(need, pending.size)
            return out
        }

        override fun hangUp() {
            closed = true
            outbox.add(ByteArray(0))
        }

        override fun remoteLabel(): String? = null
    }

    private fun pipePair(): Pair<Pipe, Pipe> {
        val a = LinkedBlockingQueue<ByteArray>()
        val b = LinkedBlockingQueue<ByteArray>()
        return Pipe(a, b) to Pipe(b, a)
    }

    private class MainHost(val transport: Pipe) : LinkHost {
        val phases = ConcurrentLinkedQueue<LinkPhaseRecord>()
        override fun connect(serviceName: String, timeoutMs: ULong): TransferTransport = transport
        override fun onPhase(phase: LinkPhaseRecord) {
            phases.add(phase)
        }
    }

    private class NewHost : NewPhoneHost {
        val phases = ConcurrentLinkedQueue<NewPhaseRecord>()
        val log = ConcurrentLinkedQueue<String>()
        override fun holdRelays() { log.add("hold") }
        override fun releaseRelaysAfterFailure() { log.add("release") }
        override fun goOnline() { log.add("online") }
        override fun startListening(serviceName: String) { log.add("listen") }
        override fun stopListening() { log.add("stop_listening") }
        override fun availableSpace(): ULong? = null
        override fun committing(kind: SnapshotKindRecord) {}
        override fun commitFailed() {}
        override fun committed(kind: SnapshotKindRecord, snapshotHash: ByteArray) { log.add("committed:$kind") }
        override fun eraseThisPhone() { log.add("erase") }
        override fun abandonUnconfirmedLink() { log.add("abandon") }
        override fun onPhase(phase: NewPhaseRecord) { phases.add(phase) }
    }

    private fun fastTiming() = defaultTransferTiming().copy(connectTimeoutMs = 2_000uL, lateCheckIntervalMs = 600_000uL)

    // ── linking a device end to end ─────────────────────────────────────

    @Test
    fun aDeviceIsLinkedThroughTheFlowAndThenReceivesWhatTheContactSends() {
        val port = startRelay()
        val dir = tempDir()
        val mainStorage = PizziniStorage.open(File(dir, "main.db").absolutePath, key).also { cleanup += { it.close() } }
        val main = storagePeer(port, mainStorage, PizziniStore.create().also { mainStorage.saveDeviceStore(it.snapshot()) })
        val bob = plainPeer(port)
        // Both publish their first list before anything else: it rides inside the padding of the first short envelopes, which is
        // how a contact learns that device keys are understood.
        runBlocking {
            main.messenger.ensureOwnDeviceList()
            bob.messenger.ensureOwnDeviceList()
            bob.messenger.addContactCard(card(main), false)
            main.messenger.addContactCard(card(bob), false)
        }
        main.events.next("main: chain from Bob") { (it as? MessengerEventRecord.ChainInstalled)?.takeIf { e -> e.peer.contentEquals(bob.id) } }
        bob.events.next("Bob: chain from main") { (it as? MessengerEventRecord.ChainInstalled)?.takeIf { e -> e.peer.contentEquals(main.id) } }
        sendAndConfirm(main, bob, "hello bob")
        sendAndConfirm(bob, main, "hello alice")
        waitFor("both sides hold the other's list") { main.messenger.deviceListWire(bob.id) != null && bob.messenger.deviceListWire(main.id) != null }
        assertArrayEquals(byteArrayOf(1), main.messenger.devicesOf(main.id))
        assertTrue(main.messenger.flush())

        // The new device: its own key (in the QR code), an empty storage, the receiving flow.
        val keys = newDeviceKeyPair()
        val newStorage = PizziniStorage.open(File(dir, "new.db").absolutePath, keyNew).also { cleanup += { it.close() } }
        val newHost = NewHost()
        val receiving = PizziniNewPhoneTransfer(
            newHost, newStorage, File(dir, "new-att").absolutePath, File(dir, "new-staging").absolutePath, File(dir, "new-spool").absolutePath, fastTiming(),
        )
        receiving.start(SnapshotKindRecord.LINKED_DEVICE, keys.public)
        val qr = receiving.qrText()!!

        // The main device: the same transport, in memory.
        val (toNew, toMain) = pipePair()
        val mainHost = MainHost(toNew)
        val linking = PizziniLinkSend(mainHost, main.messenger, mainStorage, File(dir, "main-att").absolutePath, fastTiming())
        receiving.handleConnection(toMain)
        linking.start(qr, "Tablet", null)
        var mainNumber: String? = null
        var newNumber: String? = null
        waitFor("both devices to show the check number") {
            (linking.phase() as? LinkPhaseRecord.Checking)?.let { mainNumber = it.number }
            (receiving.phase() as? NewPhaseRecord.Checking)?.let { newNumber = it.number }
            mainNumber != null && newNumber != null
        }
        assertEquals("the same six digits on both devices", mainNumber, newNumber)
        assertEquals(6, mainNumber!!.length)
        // Nothing is published before both people confirmed and the new device committed.
        assertArrayEquals(byteArrayOf(1), main.messenger.devicesOf(main.id))
        receiving.confirmCheckNumber()
        linking.confirmCheckNumber()
        waitFor("the main device to finish") { linking.phase() == LinkPhaseRecord.Finished }
        waitFor("the new device to finish") { newHost.phases.any { it == NewPhaseRecord.Finished } }
        assertTrue(newHost.log.toList().contains("committed:${SnapshotKindRecord.LINKED_DEVICE}"))
        assertArrayEquals("the list naming the new device is published", byteArrayOf(1, 2), main.messenger.devicesOf(main.id))

        // The new device goes online with its own device key and device id 2.
        val blob = newStorage.loadDeviceStore()!!
        val store2 = PizziniStore.fromSnapshot(blob)
        store2.setDevicePrivate(keys.private)
        newStorage.saveDeviceStore(store2.snapshot())
        val second = storagePeer(port, newStorage, store2, device = 2u)
        assertEquals(2.toUByte(), second.messenger.localDevice())
        assertArrayEquals(main.id, second.id)
        runBlocking {
            second.messenger.afterImport("linked_device")
            second.messenger.establishSessionsAfterLinking()
        }

        // Bob learns the list and writes: both devices of the account receive it.
        waitFor("Bob to learn the two devices") { bob.messenger.devicesOf(main.id).size == 2 }
        // Bob dials its relays again with version 4 once a device other than 1 exists, and builds a channel to the new device.
        bob.events.next("Bob: channel to the second device") { (it as? MessengerEventRecord.DeviceChannelReady)?.takeIf { e -> e.peer.contentEquals(main.id) && e.device == 2.toUByte() } }
        waitFor("Bob's relay to be connected again") { bob.messenger.connectedRelays() >= 1u }
        val sent = runBlocking { bob.messenger.sendText(main.id, "to both devices") }
        assertFalse(sent.queued)
        val a = main.events.next("main: the text") { (it as? MessengerEventRecord.Received)?.takeIf { r -> r.text == "to both devices" } }
        val b = second.events.next("second device: the text") { (it as? MessengerEventRecord.Received)?.takeIf { r -> r.text == "to both devices" } }
        runBlocking {
            main.messenger.confirmReceived(a.receipt)
            second.messenger.confirmReceived(b.receipt)
        }
    }

    // ── a backup as a stream ────────────────────────────────────────────

    private class MemorySink(val failAfter: Int = Int.MAX_VALUE) : BackupSink {
        val bytes = ByteArrayOutputStream()
        var writes = 0
        var finished = false
        override fun write(data: ByteArray) {
            if (writes++ >= failAfter) throw HostException.Closed()
            bytes.write(data)
        }

        override fun finish() {
            finished = true
        }
    }

    private class MemorySource(private val data: ByteArray) : BackupSource {
        var reads = 0
        var biggest = 0
        override fun length(): ULong = data.size.toULong()
        override fun readAt(offset: ULong, count: UInt): ByteArray {
            reads++
            val from = offset.toInt()
            val to = minOf(data.size, from + count.toInt())
            if (from >= data.size) throw HostException.Closed()
            biggest = maxOf(biggest, to - from)
            return data.copyOfRange(from, to)
        }
    }

    @Test
    fun aBackupWrittenToAStreamIsReadBackFromAStreamWithoutAFileInBetween() {
        val dir = tempDir()
        val storage = PizziniStorage.open(File(dir, "source.db").absolutePath, key).also { cleanup += { it.close() } }
        val store = PizziniStore.create()
        storage.saveDeviceStore(store.snapshot())
        val recovery = PizziniRecoveryKey.generate()
        val salt = backupNewSetSalt()
        val params = backupMinimumParams()
        val setKey = recovery.deriveSetKey(salt, params)
        val attachments = File(dir, "attachments").also { it.mkdirs() }

        val sink = MemorySink()
        val info = backupWriteToSink(storage, attachments.absolutePath, sink, setKey, salt, params, 1_700_000_000_000uL)
        assertTrue(sink.finished)
        assertEquals("the record carries the real length of the stream", sink.bytes.size().toULong(), info.fileLength)
        assertTrue("the header arrives first, on its own", sink.writes >= 2)
        assertEquals("PIZZBKUP", String(sink.bytes.toByteArray().copyOf(8), Charsets.ISO_8859_1))
        assertFalse("no temporary file next to the attachments", dir.walkTopDown().any { it.name.endsWith(".part") })

        val source = MemorySource(sink.bytes.toByteArray())
        val reader = PizziniBackupReader.openSource(source)
        assertEquals(info.chunkCount, reader.header().chunkCount)
        reader.unlockWithRecoveryKey(recovery)
        assertEquals(info.snapshotHash.size, 32)
        reader.verify()
        assertTrue("a block is at most 64 KiB", source.biggest <= 64 * 1024 && source.reads > 1)
        val target = PizziniStorage.open(File(dir, "restored.db").absolutePath, keyNew).also { cleanup += { it.close() } }
        reader.restore(target, File(dir, "r-att").absolutePath, File(dir, "r-stage").absolutePath, false, 1_700_000_001_000uL)
        val restored = PizziniStore.fromSnapshot(target.loadDeviceStore()!!)
        assertArrayEquals("the identity came back through the stream", store.identityPublic(), restored.identityPublic())
    }

    @Test
    fun aSinkThatFailsAbortsTheBackupAndASourceThatLiesIsRefused() {
        val dir = tempDir()
        val storage = PizziniStorage.open(File(dir, "source.db").absolutePath, key).also { cleanup += { it.close() } }
        storage.saveDeviceStore(PizziniStore.create().snapshot())
        val recovery = PizziniRecoveryKey.generate()
        val salt = backupNewSetSalt()
        val params = backupMinimumParams()
        val setKey = recovery.deriveSetKey(salt, params)
        val attachments = File(dir, "attachments").also { it.mkdirs() }
        assertThrows(Exception::class.java) {
            backupWriteToSink(storage, attachments.absolutePath, MemorySink(failAfter = 1), setKey, salt, params, 1_700_000_000_000uL)
        }
        // A good stream with one flipped byte in the middle is refused at verification, not read as a backup.
        val sink = MemorySink()
        backupWriteToSink(storage, attachments.absolutePath, sink, setKey, salt, params, 1_700_000_000_000uL)
        val damaged = sink.bytes.toByteArray()
        damaged[damaged.size - 20] = (damaged[damaged.size - 20].toInt() xor 1).toByte()
        val reader = PizziniBackupReader.openSource(MemorySource(damaged))
        reader.unlockWithRecoveryKey(recovery)
        assertThrows(Exception::class.java) { reader.verify() }
    }
}
