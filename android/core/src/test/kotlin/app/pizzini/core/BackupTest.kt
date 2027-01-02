package app.pizzini.core

import app.pizzini.ffi.BackupParamsRecord
import app.pizzini.ffi.ClientOptions
import app.pizzini.ffi.ClientTransport
import app.pizzini.ffi.HostException
import app.pizzini.ffi.MessengerEventRecord
import app.pizzini.ffi.MessengerListener
import app.pizzini.ffi.NewPhaseRecord
import app.pizzini.ffi.NewPhoneHost
import app.pizzini.ffi.OldPhaseRecord
import app.pizzini.ffi.OldPhoneHost
import app.pizzini.ffi.PizziniBackupException
import app.pizzini.ffi.PizziniBackupReader
import app.pizzini.ffi.PizziniMessenger
import app.pizzini.ffi.PizziniNewPhoneTransfer
import app.pizzini.ffi.PizziniOldPhoneTransfer
import app.pizzini.ffi.PizziniRecoveryKey
import app.pizzini.ffi.PizziniSnapshotImporter
import app.pizzini.ffi.PizziniStorage
import app.pizzini.ffi.PizziniStore
import app.pizzini.ffi.PostImportTaskRecord
import app.pizzini.ffi.RelayDescriptorRecord
import app.pizzini.ffi.SnapshotKindRecord
import app.pizzini.ffi.StatePersister
import app.pizzini.ffi.TransferFailureRecord
import app.pizzini.ffi.TransferTransport
import app.pizzini.ffi.backupMinimumParams
import app.pizzini.ffi.backupNewSetSalt
import app.pizzini.ffi.backupProductionParams
import app.pizzini.ffi.backupWrite
import app.pizzini.ffi.contactCardEncode
import app.pizzini.ffi.defaultClientTiming
import app.pizzini.ffi.defaultTransferTiming
import app.pizzini.ffi.postImportRun
import app.pizzini.ffi.recoveryConfirmationPositions
import app.pizzini.ffi.snapshotExportPlan
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.ServerSocket
import java.nio.file.Files
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Stage 4 through UniFFI: the recovery key, the encrypted backup file written from and restored into a SQLCipher store, the snapshot
 * stream carried chunk by chunk, and both sides of a phone to phone transfer over an in memory transport. The relay is a real
 * `pizzini-relay` process on a loopback port, as in `PizziniStorageTest`.
 */
class BackupTest {
    private val cleanup = mutableListOf<() -> Unit>()
    private val key = ByteArray(32) { (it * 5 + 2).toByte() }
    private val keyNew = ByteArray(32) { (it * 7 + 3).toByte() }

    @After
    fun tearDown() {
        cleanup.asReversed().forEach { runCatching { it() } }
    }

    private fun tempDir(): File = Files.createTempDirectory("pizzini-backup-test").toFile().also { d -> cleanup += { d.deleteRecursively() } }

    private fun waitFor(what: String, seconds: Long = 30, check: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds)
        while (!check()) {
            assertTrue("timed out waiting for $what", System.nanoTime() < deadline)
            Thread.sleep(10)
        }
    }

    /** A storage with an identity in it: the one table every account has. */
    private fun storageWithIdentity(dir: File, name: String, k: ByteArray = key): Pair<PizziniStorage, PizziniStore> {
        val storage = PizziniStorage.open(File(dir, "$name.db").absolutePath, k)
        val store = PizziniStore.create()
        storage.saveDeviceStore(store.snapshot())
        cleanup += { storage.close() }
        return storage to store
    }

    // ── the recovery key ─────────────────────────────────────────────

    @Test
    fun recoveryKeyShapeParsingAndConfirmation() {
        val k = PizziniRecoveryKey.generate()
        val groups = k.groups()
        assertEquals(8, groups.size)
        assertTrue(groups.all { it.length == 4 })
        assertEquals(groups.joinToString(" "), k.displayString())
        // Typed by hand: lower case, hyphens.
        val typed = PizziniRecoveryKey.parse(k.displayString().lowercase().replace(' ', '-'))
        assertEquals(k.displayString(), typed.displayString())
        // The groups the user is asked for.
        val positions = recoveryConfirmationPositions(3u)
        assertEquals(3, positions.size)
        assertTrue(positions.zipWithNext().all { (a, b) -> a < b } && positions.all { it < 8u })
        positions.forEach { assertTrue(k.confirmsGroup(it, groups[it.toInt()].lowercase())) }
        assertFalse(k.confirmsGroup(0u, groups[1]))
        // A typo is caught by the check value before any key derivation.
        val bad = k.displayString().replace(" ", "").let { s -> (if (s[3] == 'A') "B" else "A").let { c -> s.substring(0, 3) + c + s.substring(4) } }
        assertThrows(PizziniBackupException.InvalidArgument::class.java) { PizziniRecoveryKey.parse(bad) }
        assertThrows(PizziniBackupException.InvalidArgument::class.java) { PizziniRecoveryKey.parse("short") }
        // The set key: deterministic for the same key and salt, another for another key.
        val salt = backupNewSetSalt()
        assertEquals(32, salt.size)
        val params = backupMinimumParams()
        val a = k.deriveSetKey(salt, params)
        assertArrayEquals(a, typed.deriveSetKey(salt, params))
        assertFalse(a.contentEquals(PizziniRecoveryKey.generate().deriveSetKey(salt, params)))
        assertEquals(BackupParamsRecord(131072u, 4u, 1u), backupProductionParams())
    }

    // ── the backup file ──────────────────────────────────────────────

    @Test
    fun aBackupFileRestoresTheIdentityAndRefusesWrongKeysAndDamage() {
        val dir = tempDir()
        val (storage, store) = storageWithIdentity(dir, "source")
        val recovery = PizziniRecoveryKey.generate()
        val salt = backupNewSetSalt()
        val params = backupMinimumParams()
        val setKey = recovery.deriveSetKey(salt, params)
        val attachments = File(dir, "attachments").also { it.mkdirs() }
        val target = File(dir, "pizzini.pzbk")
        val info = backupWrite(storage, attachments.absolutePath, target.absolutePath, setKey, salt, params, 1_700_000_000_000uL)
        assertTrue(target.exists() && !File(target.path + ".part").exists())
        assertEquals(target.length().toULong(), info.fileLength)
        assertEquals(32, info.snapshotHash.size)
        assertEquals(String(target.readBytes().copyOf(8), Charsets.ISO_8859_1), "PIZZBKUP")

        val reader = PizziniBackupReader.open(target.absolutePath)
        val h = reader.header()
        assertEquals(params, h.params)
        assertArrayEquals(salt, h.setSalt)
        assertEquals(1_700_000_000_000uL, h.createdAtMs)

        // The wrong recovery key is refused at chunk 0.
        PizziniBackupReader.open(target.absolutePath).let { wrong ->
            wrong.unlockWithRecoveryKey(PizziniRecoveryKey.generate())
            assertThrows(PizziniBackupException.WrongKeyOrDamaged::class.java) { wrong.verify() }
        }

        // The typed key restores into a fresh phone, with the set key too; the identity is the same one.
        reader.unlockWithRecoveryKey(PizziniRecoveryKey.parse(recovery.displayString().lowercase().replace(' ', '-')))
        val summary = reader.verify()
        assertEquals(SnapshotKindRecord.BACKUP, summary.kind)
        assertArrayEquals(info.snapshotHash, summary.hash)
        val fresh = PizziniStorage.open(File(dir, "fresh.db").absolutePath, keyNew).also { cleanup += { it.close() } }
        reader.restore(fresh, File(dir, "restored").absolutePath, File(dir, "staging").absolutePath, false, 1_700_000_100_000uL)
        val restored = PizziniStore.fromSnapshot(fresh.loadDeviceStore()!!)
        assertArrayEquals(store.identityPublic(), restored.identityPublic())

        val viaSetKey = PizziniBackupReader.open(target.absolutePath)
        viaSetKey.unlockWithSetKey(setKey)
        assertArrayEquals(info.snapshotHash, viaSetKey.verify().hash)

        // A byte flipped inside the file is caught by verification; nothing is imported.
        val bytes = target.readBytes()
        val damaged = File(dir, "damaged.pzbk").also { it.writeBytes(bytes.copyOf().also { b -> b[b.size - 40] = (b[b.size - 40].toInt() xor 1).toByte() }) }
        PizziniBackupReader.open(damaged.absolutePath).let { r ->
            r.unlockWithSetKey(setKey)
            assertThrows(PizziniBackupException::class.java) { r.verify() }
        }
        // Not a backup at all, and a header with weak key derivation parameters.
        val garbage = File(dir, "garbage.pzbk").also { it.writeBytes(ByteArray(300) { 7 }) }
        assertThrows(PizziniBackupException.NotABackup::class.java) { PizziniBackupReader.open(garbage.absolutePath) }
        val weak = File(dir, "weak.pzbk").also { it.writeBytes(bytes.copyOf().also { b -> b[13] = 0 }) } // memory 0 KiB
        assertThrows(PizziniBackupException.UnacceptableKdfParameters::class.java) { PizziniBackupReader.open(weak.absolutePath) }
        // Bad lengths of keys are refused up front.
        assertThrows(PizziniBackupException.InvalidArgument::class.java) {
            backupWrite(storage, attachments.absolutePath, File(dir, "x.pzbk").absolutePath, ByteArray(31), salt, params, 1uL)
        }
    }

    // ── the snapshot stream, carried by the host ─────────────────────

    @Test
    fun theSnapshotStreamCanBeCarriedChunkByChunk() {
        val dir = tempDir()
        val (storage, store) = storageWithIdentity(dir, "old")
        val attachments = File(dir, "att").also { File(it, "incoming/abc123").mkdirs() }
        val payload = ByteArray(150_000) { (it * 31 + (it shr 8) + 7).toByte() }
        File(attachments, "incoming/abc123/photo.jpg").writeBytes(payload)
        val plan = snapshotExportPlan(storage, attachments.absolutePath, SnapshotKindRecord.TRANSFER, 1_700_000_000_000uL)
        assertEquals(SnapshotKindRecord.TRANSFER, plan.kind())
        val newStorage = PizziniStorage.open(File(dir, "new.db").absolutePath, keyNew).also { cleanup += { it.close() } }
        val importer = PizziniSnapshotImporter(File(dir, "spool").absolutePath)
        var n = 0
        while (true) {
            val chunk = plan.nextChunk() ?: break
            assertTrue(chunk.size <= 65536 && (n == plan.chunkCount().toInt() - 1 || chunk.size == 65536))
            importer.pushChunk(chunk)
            n++
        }
        assertEquals(plan.chunkCount().toInt(), n)
        val summary = importer.verify()
        assertArrayEquals(plan.hash(), summary.hash)
        assertEquals(plan.totalLength(), summary.totalLength)
        importer.apply(newStorage, File(dir, "new-att").absolutePath, File(dir, "new-staging").absolutePath, false, 1_700_000_100_000uL)
        importer.discard()
        assertArrayEquals(store.identityPublic(), PizziniStore.fromSnapshot(newStorage.loadDeviceStore()!!).identityPublic())
        // No attachment is referenced by a message row here, so no file travels.
        assertFalse(File(dir, "new-att/incoming/abc123/photo.jpg").exists())
        // A second import into the same phone is not an empty install any more only if it has data: the first had none, so it works.
        // A stream with a changed byte does not verify.
        val plan2 = snapshotExportPlan(storage, attachments.absolutePath, SnapshotKindRecord.BACKUP, 1_700_000_000_000uL)
        val bad = PizziniSnapshotImporter(File(dir, "spool2").absolutePath)
        val first = plan2.nextChunk()!!
        first[first.size / 2] = (first[first.size / 2].toInt() xor 1).toByte()
        bad.pushChunk(first)
        while (true) { bad.pushChunk(plan2.nextChunk() ?: break) }
        assertThrows(PizziniBackupException.HashMismatch::class.java) { bad.verify() }
    }

    // ── a conversation, a backup, a restore ──────────────────────────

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

    private fun plainPeer(port: Int): Peer {
        val store = PizziniStore.create()
        cleanup += { store.close() }
        val events = Events()
        val m = PizziniMessenger(store, options(port), NoSave(), events)
        cleanup += { m.shutdown(); m.close() }
        connected(m, events)
        return Peer(store, m, events)
    }

    private fun storagePeer(port: Int, storage: PizziniStorage, store: PizziniStore, wait: Boolean = true): Peer {
        val events = Events()
        val m = PizziniMessenger.withStorage(store, storage, options(port), events)
        cleanup += { m.shutdown(); m.close() }
        if (wait) connected(m, events) else m.connect()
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

    /** Alice on a store, talking with Bob. */
    private fun conversation(port: Int, storage: PizziniStorage, store: PizziniStore): Pair<Peer, Peer> {
        val bob = plainPeer(port)
        val alice = storagePeer(port, storage, store)
        runBlocking {
            bob.messenger.addContactCard(card(alice), false)
            alice.messenger.addContactCard(card(bob), false)
        }
        alice.events.next("Alice: chain from Bob") { (it as? MessengerEventRecord.ChainInstalled)?.takeIf { e -> e.peer.contentEquals(bob.id) } }
        bob.events.next("Bob: chain from Alice") { (it as? MessengerEventRecord.ChainInstalled)?.takeIf { e -> e.peer.contentEquals(alice.id) } }
        sendAndConfirm(alice, bob, "hello bob")
        sendAndConfirm(bob, alice, "hello alice")
        assertTrue(alice.messenger.flush())
        return alice to bob
    }

    @Test
    fun aRestoredAccountDropsItsSessionsRefreshesThemAndHearsFromItsContactAgain() {
        val port = startRelay()
        val dir = tempDir()
        val storage = PizziniStorage.open(File(dir, "alice.db").absolutePath, key)
        val (alice, bob) = conversation(port, storage, PizziniStore.create())
        val rowsBefore = alice.messenger.rows(bob.id).map { it.text }
        assertEquals(listOf("hello bob", "hello alice"), rowsBefore)

        // The backup, with the key the user wrote down.
        val recovery = PizziniRecoveryKey.generate()
        val salt = backupNewSetSalt()
        val params = backupMinimumParams()
        val file = File(dir, "alice.pzbk")
        backupWrite(storage, File(dir, "att").absolutePath, file.absolutePath, recovery.deriveSetKey(salt, params), salt, params, System.currentTimeMillis().toULong())

        // The phone is lost.
        alice.messenger.shutdown()
        alice.messenger.close()
        alice.store.close()
        storage.close()

        // A fresh phone: restore with the typed key, the sessions are dropped, the conversation is back.
        val fresh = PizziniStorage.open(File(dir, "fresh.db").absolutePath, keyNew)
        val reader = PizziniBackupReader.open(file.absolutePath)
        reader.unlockWithRecoveryKey(PizziniRecoveryKey.parse(recovery.displayString().lowercase()))
        reader.restore(fresh, File(dir, "att-new").absolutePath, File(dir, "staging").absolutePath, false, System.currentTimeMillis().toULong())
        val store2 = PizziniStore.fromSnapshot(fresh.loadDeviceStore()!!)
        val alice2 = storagePeer(port, fresh, store2)
        assertArrayEquals(alice.id, alice2.id)
        assertEquals(rowsBefore, alice2.messenger.rows(bob.id).map { it.text })
        val contact = alice2.messenger.contacts().single()
        assertFalse("a restored session is never used", contact.sessionEstablished)
        assertFalse("the chain cursor is not part of a backup", contact.hasChain)

        // The follow up work towards the contacts runs (a session refresh for each). Bob answers a refresh only when his 6 hour
        // bundle cooldown for Alice is over (PROTOCOL 11.8), which a test cannot wait for; client-core/tests/backup_e2e.rs moves
        // Bob's clock and shows the refresh completing and the conversation working again in both directions.
        val done = runBlocking { postImportRun(alice2.messenger, PostImportTaskRecord.RESTORE, 10uL) }
        assertTrue(done)
        // Nothing was sent with the restored ratchet: Bob's session with Alice is the one from before the backup, untouched.
        assertTrue(bob.messenger.contacts().single().sessionEstablished)
    }

    // ── a transfer ───────────────────────────────────────────────────

    /** One end of an in memory byte pipe. */
    private class Pipe(private val inbox: LinkedBlockingQueue<ByteArray>, private val outbox: LinkedBlockingQueue<ByteArray>) : TransferTransport {
        private var pending = ByteArray(0)

        @Volatile
        private var closed = false
        val sent = ConcurrentLinkedQueue<ByteArray>()

        override fun send(data: ByteArray) {
            if (closed) throw HostException.Closed()
            sent.add(data)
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

    private class OldHost(val log: ConcurrentLinkedQueue<String>) : OldPhoneHost {
        val transports = LinkedBlockingQueue<TransferTransport>()
        val phases = ConcurrentLinkedQueue<OldPhaseRecord>()
        var onOffline: () -> Unit = {}
        var onWipe: () -> Unit = {}

        override fun connect(serviceName: String, timeoutMs: ULong): TransferTransport {
            log.add("old:connect")
            return transports.poll(200, TimeUnit.MILLISECONDS) ?: throw HostException.Closed()
        }

        override fun goOffline() { log.add("old:offline"); onOffline() }
        override fun markInDoubt(qrText: String, snapshotHash: ByteArray) { log.add("old:in_doubt") }
        override fun resumeAfterFailedTransfer() { log.add("old:resume") }
        override fun wipe() { log.add("old:wipe"); onWipe() }
        override fun resetIdentityAndKeepPhone() { log.add("old:reset") }
        override fun onPhase(phase: OldPhaseRecord) { phases.add(phase) }
    }

    private class NewHost(val log: ConcurrentLinkedQueue<String>) : NewPhoneHost {
        val phases = ConcurrentLinkedQueue<NewPhaseRecord>()
        @Volatile var committedHash: ByteArray? = null

        override fun holdRelays() { log.add("new:hold") }
        override fun releaseRelaysAfterFailure() { log.add("new:release") }
        override fun goOnline() { log.add("new:online") }
        override fun startListening(serviceName: String) { log.add("new:listen") }
        override fun stopListening() { log.add("new:stop_listening") }
        override fun availableSpace(): ULong? = null
        override fun committing(kind: SnapshotKindRecord) {}
        override fun commitFailed() {}
        override fun committed(kind: SnapshotKindRecord, snapshotHash: ByteArray) { log.add("new:committed"); committedHash = snapshotHash }
        override fun eraseThisPhone() { log.add("new:erase") }
        override fun abandonUnconfirmedLink() { log.add("new:abandon") }
        override fun onPhase(phase: NewPhaseRecord) { phases.add(phase) }
    }

    private fun fastTiming() = defaultTransferTiming().copy(
        graceSeconds = 2u, graceTickMs = 30uL, lateCheckIntervalMs = 600_000uL, connectTimeoutMs = 1_000uL, lateWindowNewMs = 5_000uL,
    )

    private class Transfer(
        val log: ConcurrentLinkedQueue<String>,
        val oldHost: OldHost,
        val newHost: NewHost,
        val old: PizziniOldPhoneTransfer,
        val new: PizziniNewPhoneTransfer,
        val oldSide: Pipe,
        val newSide: Pipe,
    )

    private fun transferRig(oldStorage: PizziniStorage, newStorage: PizziniStorage, dir: File): Transfer {
        val log = ConcurrentLinkedQueue<String>()
        val oldHost = OldHost(log)
        val newHost = NewHost(log)
        val timing = fastTiming()
        val old = PizziniOldPhoneTransfer(oldHost, oldStorage, File(dir, "old-att").absolutePath, timing)
        val new = PizziniNewPhoneTransfer(newHost, newStorage, File(dir, "new-att").absolutePath, File(dir, "new-staging").absolutePath, File(dir, "new-spool").absolutePath, timing)
        new.start(SnapshotKindRecord.TRANSFER, null)
        val (a, b) = pipePair()
        oldHost.transports.add(a)
        return Transfer(log, oldHost, newHost, old, new, a, b)
    }

    private fun Transfer.begin(): String {
        val qr = new.qrText()!!
        new.handleConnection(newSide)
        old.start(qr)
        var oldNumber: String? = null
        var newNumber: String? = null
        waitFor("both phones to show the check number") {
            (old.phase() as? OldPhaseRecord.Checking)?.let { oldNumber = it.number }
            (new.phase() as? NewPhaseRecord.Checking)?.let { newNumber = it.number }
            oldNumber != null && newNumber != null
        }
        assertEquals("the same six digits on both phones", oldNumber, newNumber)
        assertEquals(6, oldNumber!!.length)
        return oldNumber!!
    }

    @Test
    fun aTransferMovesTheLiveAccountAndErasesTheOldPhoneLast() {
        val port = startRelay()
        val dir = tempDir()
        val oldStorage = PizziniStorage.open(File(dir, "old.db").absolutePath, key)
        val (alice, bob) = conversation(port, oldStorage, PizziniStore.create())
        val rowsBefore = alice.messenger.rows(bob.id).map { it.text }
        val newStorage = PizziniStorage.open(File(dir, "new.db").absolutePath, keyNew).also { cleanup += { it.close() } }
        val t = transferRig(oldStorage, newStorage, dir)
        // The real old phone tears its relays down and commits what it has when the flow takes it offline.
        t.oldHost.onOffline = {
            assertTrue(alice.messenger.flush())
            alice.messenger.shutdown()
        }
        t.begin()
        t.new.confirmCheckNumber()
        t.old.confirmCheckNumber()
        waitFor("the old phone to erase itself") { t.oldHost.phases.any { it == OldPhaseRecord.Finished } }
        waitFor("the new phone to go online") { t.newHost.phases.any { it == NewPhaseRecord.Finished } }
        val order = t.log.toList()
        listOf("old:connect", "old:offline", "old:in_doubt", "new:committed", "new:online", "old:wipe").zipWithNext().forEach { (x, y) ->
            assertTrue("$x before $y in $order", order.indexOf(x) in 0 until order.indexOf(y))
        }
        assertTrue(t.oldHost.phases.any { it is OldPhaseRecord.Grace })
        assertEquals(1, order.count { it == "old:wipe" })

        // While the old phone was offline Bob wrote; the new phone gets it.
        val sent = runBlocking { bob.messenger.sendText(alice.id, "while you moved") }
        assertFalse(sent.queued)
        alice.messenger.close()
        alice.store.close()
        oldStorage.close()
        val store2 = PizziniStore.fromSnapshot(newStorage.loadDeviceStore()!!)
        val alice2 = storagePeer(port, newStorage, store2, wait = false)
        assertArrayEquals(alice.id, alice2.id)
        assertEquals(rowsBefore, alice2.messenger.rows(bob.id).map { it.text })
        assertTrue("a transfer keeps the sessions", alice2.messenger.contacts().single().sessionEstablished)
        val got = alice2.events.next("the text sent during the move") { (it as? MessengerEventRecord.Received)?.takeIf { r -> r.text == "while you moved" } }
        runBlocking { alice2.messenger.confirmReceived(got.receipt) }
        assertTrue(runBlocking { postImportRun(alice2.messenger, PostImportTaskRecord.TRANSFER, 10uL) })
        // Bob learns the new chain of the moved account and can keep writing.
        bob.events.next("Bob: a fresh chain from the new phone") { (it as? MessengerEventRecord.ChainInstalled)?.takeIf { e -> e.peer.contentEquals(alice.id) } }
        val again = runBlocking { bob.messenger.sendText(alice.id, "and again") }
        assertFalse(again.queued)
        alice2.events.next("the second text") { (it as? MessengerEventRecord.Received)?.takeIf { r -> r.text == "and again" } }
    }

    @Test
    fun cancellingBeforeTheNumbersAreConfirmedChangesNothingOnEitherPhone() {
        val dir = tempDir()
        val (oldStorage, _) = storageWithIdentity(dir, "old")
        val newStorage = PizziniStorage.open(File(dir, "new.db").absolutePath, keyNew).also { cleanup += { it.close() } }
        val t = transferRig(oldStorage, newStorage, dir)
        t.begin()
        t.old.cancel()
        t.new.cancel()
        assertEquals(OldPhaseRecord.Idle, t.old.phase())
        assertEquals(NewPhaseRecord.Idle, t.new.phase())
        assertFalse(t.log.contains("old:offline"))
        assertFalse(t.log.contains("old:wipe"))
        assertTrue(t.log.contains("new:release"))
        assertNull(newStorage.loadDeviceStore())
    }

    @Test
    fun theNumbersThatDifferStopTheTransferAndAMissingServiceIsAFailure() {
        val dir = tempDir()
        val (oldStorage, _) = storageWithIdentity(dir, "old")
        val newStorage = PizziniStorage.open(File(dir, "new.db").absolutePath, keyNew).also { cleanup += { it.close() } }
        val t = transferRig(oldStorage, newStorage, dir)
        t.begin()
        t.old.rejectCheckNumber()
        assertEquals(OldPhaseRecord.Failed(TransferFailureRecord.NUMBERS_DIFFER), t.old.phase())
        t.new.cancel()
        assertFalse(t.log.contains("old:offline"))
        assertNull(t.newHost.committedHash)

        // Nobody listens: the old phone does not find the service.
        val t2 = transferRig(oldStorage, newStorage, dir)
        t2.oldHost.transports.clear()
        t2.old.start(t2.new.qrText()!!)
        waitFor("the failure") { t2.old.phase() is OldPhaseRecord.Failed }
        assertEquals(OldPhaseRecord.Failed(TransferFailureRecord.NOT_FOUND), t2.old.phase())
        assertFalse(t2.log.contains("old:offline"))
        // A code that is not a transfer code is refused at once.
        assertThrows(PizziniBackupException.InvalidArgument::class.java) { t2.old.start("https://example.org") }
    }
}
