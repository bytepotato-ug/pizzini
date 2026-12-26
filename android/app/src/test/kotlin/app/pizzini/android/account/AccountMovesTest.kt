package app.pizzini.android.account

import app.pizzini.android.LoopbackRelay
import app.pizzini.android.PlainKeyWrapper
import app.pizzini.android.await
import app.pizzini.android.backup.BackupService
import app.pizzini.android.backup.BackupSettings
import app.pizzini.android.backup.BackupReminder
import app.pizzini.android.backup.ChannelSource
import app.pizzini.android.backup.RestoreFailure
import app.pizzini.android.backup.RestoreOutcome
import app.pizzini.android.backup.SealedAttachmentFiles
import app.pizzini.android.backup.StreamSink
import app.pizzini.android.engine.AddResult
import app.pizzini.android.engine.ChatRow
import app.pizzini.android.engine.PqIdentityAuthentication
import app.pizzini.android.engine.EngineOptions
import app.pizzini.android.engine.NoTor
import app.pizzini.android.engine.PizziniEngine
import app.pizzini.android.security.KeyProtection
import app.pizzini.android.storage.AppStorage
import app.pizzini.android.storage.StorageOpener
import app.pizzini.android.tempDir
import app.pizzini.android.transfer.Discovery
import app.pizzini.android.transfer.LinkSendFlow
import app.pizzini.android.transfer.NetworkPolicy
import app.pizzini.android.transfer.NewPhoneFlow
import app.pizzini.android.transfer.DoubtMark
import app.pizzini.android.transfer.NewPhoneOps
import app.pizzini.android.transfer.OldPhoneFlow
import app.pizzini.android.transfer.OldPhoneOps
import app.pizzini.android.transfer.TcpTransferNet
import app.pizzini.android.transfer.TransferDoubt
import app.pizzini.android.transfer.isLocalAddress
import app.pizzini.android.trust.TransparencyLog
import app.pizzini.ffi.ClientTransport
import app.pizzini.ffi.HostException
import app.pizzini.ffi.LinkPhaseRecord
import app.pizzini.ffi.NewPhaseRecord
import app.pizzini.ffi.OldPhaseRecord
import app.pizzini.ffi.PizziniRecoveryKey
import app.pizzini.ffi.PizziniStore
import app.pizzini.ffi.RelayDescriptorRecord
import app.pizzini.ffi.SnapshotKindRecord
import app.pizzini.ffi.defaultClientTiming
import app.pizzini.ffi.defaultTransferTiming
import app.pizzini.ffi.newDeviceKeyPair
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
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * The account moves of the Android app against the real core: linking a device, a device transfer and a backup with its restore, each
 * through the same classes the screens use ([LinkSendFlow], [OldPhoneFlow], [NewPhoneFlow], [BackupService]) and over a real TCP
 * connection on loopback. The relay is the real `pizzini-relay`; only the name service (NSD) is replaced by a table.
 */
class AccountMovesTest {
    private val cleanup = mutableListOf<() -> Unit>()

    @After
    fun tearDown() {
        cleanup.asReversed().forEach { runCatching { it() } }
    }

    // ───── harness ────────────────────────────────────────────────────

    private class Node(val dir: File, val wrapper: PlainKeyWrapper, val storage: AppStorage, val engine: PizziniEngine) {
        val id: String get() = engine.ownCardText().removePrefix("pizzini1://").substringBefore('@')
        val card: String get() = engine.ownCardText()
    }

    private fun options(port: Int) = EngineOptions(
                transport = ClientTransport.LOOPBACK,
        relays = listOf(RelayDescriptorRecord("local", "127.0.0.1", port.toUShort())),
        timing = defaultClientTiming().copy(coverIntervalMs = 500UL, dialRetries = 0u, backoffFloorMs = 100UL, backoffCeilingMs = 500UL),
        groupFanoutJitterMs = 20UL,
    )

    private fun node(port: Int): Node {
        val dir = tempDir()
        val wrapper = PlainKeyWrapper()
        val storage = StorageOpener.open(dir, wrapper).storage
        val store = PizziniEngine.createIdentity(storage)
        val engine = PizziniEngine(store, storage, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, options(port))
        cleanup += { engine.close() }
        engine.start()
        await("relay link") { engine.connection.value.takeIf { it.relaysOnline >= 1 } }
        await("relay status") { engine.relayReports.value.takeIf { it.isNotEmpty() } }
        return Node(dir, wrapper, storage, engine)
    }

    private class MemoryDiscovery : Discovery {
        private val table = ConcurrentHashMap<String, Int>()
        override fun publish(name: String, port: Int): Discovery.Withdrawal {
            table[name] = port
            return Discovery.Withdrawal { table.remove(name) }
        }

        fun names(): Set<String> = table.keys.toSet()

        override fun find(name: String, timeoutMs: Long): Discovery.Endpoint? {
            val end = System.nanoTime() + timeoutMs * 1_000_000L
            while (System.nanoTime() < end) {
                table[name]?.let { return Discovery.Endpoint("127.0.0.1", it) }
                Thread.sleep(20)
            }
            return null
        }
    }

    private fun net(local: Boolean = true) = TcpTransferNet(MemoryDiscovery(), NetworkPolicy { local })

    private fun fast() = defaultTransferTiming().copy(connectTimeoutMs = 5_000uL, lateCheckIntervalMs = 600_000uL, graceSeconds = 1u, graceTickMs = 100uL)

    private class NewOps : NewPhoneOps {
        val log = java.util.concurrent.ConcurrentLinkedQueue<String>()
        override fun holdRelays() { log += "hold" }
        override fun releaseAfterFailure() { log += "release" }
        override fun goOnline() { log += "online" }
        @Volatile var resume: app.pizzini.ffi.ResumeMaterialRecord? = null
        @Volatile var hash: ByteArray? = null
        override fun committing(kind: SnapshotKindRecord) { log += "committing:$kind" }
        override fun commitFailed() { log += "commitFailed" }
        override fun committed(kind: SnapshotKindRecord, snapshotHash: ByteArray, resume: app.pizzini.ffi.ResumeMaterialRecord?) {
            log += "committed:$kind"
            this.resume = resume
            hash = snapshotHash
        }
        override fun eraseThisPhone() { log += "erase" }
    }

    private class OldOps(val engine: PizziniEngine?) : OldPhoneOps {
        val log = java.util.concurrent.ConcurrentLinkedQueue<String>()
        var doubtQr: String? = null
        override fun goOffline() { log += "offline"; engine?.setOfflineHold(true); engine?.flushNow() }
        override fun markInDoubt(qrText: String, snapshotHash: ByteArray) { log += "doubt"; doubtQr = qrText }
        override fun resumeOnline() { log += "resume" }
        override fun wipe() { log += "wipe" }
        override fun resetIdentityAndKeepPhone() { log += "reset" }
    }

    private val NOTE_BYTES = "hello file".toByteArray()

    /** Alice sends a small file to Bob; returns the id of her row. */
    private fun sendNote(alice: Node, bob: Node): String {
        val r = runBlocking {
            alice.engine.sendFile(bob.id, app.pizzini.android.engine.PreparedFile("note.txt", "text/plain", NOTE_BYTES, false, app.pizzini.android.engine.FileWarning.NONE), "")
        }
        assertTrue("file: $r", r == app.pizzini.android.engine.FileResultUi.Sent || r == app.pizzini.android.engine.FileResultUi.Refreshing)
        val row = await("the file row") { alice.engine.chat(bob.id).value.filterIsInstance<ChatRow.Message>().firstOrNull { it.attachment != null } }
        assertTrue(alice.engine.flushNow())
        return row.rowId
    }

    private fun freshDatabase(): Triple<File, AppStorage, app.pizzini.ffi.PizziniStorage> {
        val dir = tempDir()
        val s = StorageOpener.open(dir, PlainKeyWrapper()).storage
        cleanup += { s.close() }
        return Triple(dir, s, s.database!!)
    }

    // ───── linking ────────────────────────────────────────────────────

    @Test
    fun aDeviceIsLinkedOverTheLocalNetworkAndRemovedAgain() {
        LoopbackRelay().use { relay ->
            val main = node(relay.port)
            // The main device made the signed list of its devices when it first connected.
            await("the first list of devices") { main.engine.ownDevices.value.takeIf { it.isNotEmpty() } }
            assertEquals(1, main.engine.localDevice)
            assertTrue(main.engine.canLinkAnotherDevice)
            assertEquals("Device 2", main.engine.suggestedDeviceName())

            val n = net()
            val (dirB, storageB, dbB) = freshDatabase()
            val keys = newDeviceKeyPair()
            val newOps = NewOps()
            val receiving = NewPhoneFlow(SnapshotKindRecord.LINKED_DEVICE, n, dbB, SealedAttachmentFiles(storageB), File(dirB, "spool"), newOps, keys.public, fast())
            cleanup += { receiving.close() }
            assertTrue(receiving.start())
            val qr = receiving.qrText!!
            assertTrue("a link code carries the device key", qr.isNotEmpty())

            val linking = LinkSendFlow(n, main.engine.core, main.engine.database!!, File(dirB, "none"), fast())
            cleanup += { linking.close() }
            // A code that is not a link code is refused at once, whatever else it is.
            assertFalse(linking.start("https://example.org/", "Tablet", null))
            assertTrue(linking.start(qr, "Tablet", null))
            val mainNumber = await("the number on the main device") { (linking.phase.value as? LinkPhaseRecord.Checking)?.number }
            val newNumber = await("the number on the new device") { (receiving.phase.value as? NewPhaseRecord.Checking)?.number }
            assertEquals("the same six digits on both devices", mainNumber, newNumber)
            assertEquals(6, mainNumber.length)
            // Nothing is published before both people said the numbers match.
            assertEquals(1, main.engine.ownDevices.value.size)
            receiving.confirmCheckNumber()
            linking.confirmCheckNumber()
            await("the main device to finish") { linking.phase.value.takeIf { it == LinkPhaseRecord.Finished } }
            await("the new device to finish") { receiving.phase.value.takeIf { it == NewPhaseRecord.Finished } }
            assertTrue(newOps.log.contains("committed:${SnapshotKindRecord.LINKED_DEVICE}"))
            main.engine.devicesChanged()
            assertEquals(listOf(1, 2), main.engine.ownDevices.value.map { it.id })
            assertEquals("Tablet", main.engine.ownDevices.value.first { it.id == 2 }.name)

            // The new device puts its own key into the store it received and opens as device 2.
            val st = PizziniEngine.restoreIdentity(storageB)
            st.setDevicePrivate(keys.private)
            assertTrue(storageB.saveSnapshot(st.snapshot()))
            val second = PizziniEngine(st, storageB, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, options(relay.port))
            cleanup += { second.close() }
            assertEquals(2, second.localDevice)
            assertFalse("a linked device cannot link others", second.canLinkAnotherDevice)
            assertEquals(main.id, second.ownCardText().removePrefix("pizzini1://").substringBefore('@'))
            assertEquals(listOf(1, 2), second.ownDevices.value.map { it.id })
            assertTrue(second.ownDevices.value.first { it.id == 2 }.isLocal)
            // A linked device removes nobody.
            assertFalse(runBlocking { second.removeLinkedDevice(1) })

            // The main device removes it again; the list names one device and the number 2 is never used twice.
            assertTrue(runBlocking { main.engine.removeLinkedDevice(2) })
            assertEquals(listOf(1), main.engine.ownDevices.value.map { it.id })
            assertFalse(runBlocking { main.engine.removeLinkedDevice(1) })
            assertEquals("Device 3", main.engine.suggestedDeviceName())
        }
    }

    @Test
    fun aLinkThatFindsNobodyFailsCalmly() {
        LoopbackRelay().use { relay ->
            val main = node(relay.port)
            await("the first list of devices") { main.engine.ownDevices.value.takeIf { it.isNotEmpty() } }
            val (dirB, storageB, dbB) = freshDatabase()
            val keys = newDeviceKeyPair()
            val receiving = NewPhoneFlow(SnapshotKindRecord.LINKED_DEVICE, net(), dbB, SealedAttachmentFiles(storageB), File(dirB, "spool"), NewOps(), keys.public, fast())
            cleanup += { receiving.close() }
            assertTrue(receiving.start())
            val qr = receiving.qrText!!
            receiving.close()
            // Nobody listens any more: the service is gone.
            val linking = LinkSendFlow(net(), main.engine.core, main.engine.database!!, File(dirB, "none"), fast().copy(connectTimeoutMs = 600uL))
            cleanup += { linking.close() }
            assertTrue(linking.start(qr, "Tablet", null))
            val failed = await("the failure") { linking.phase.value as? LinkPhaseRecord.Failed }
            assertEquals(app.pizzini.ffi.TransferFailureRecord.NOT_FOUND, failed.failure)
            assertEquals("nothing was published", 1, main.engine.ownDevices.value.size)
        }
    }

    // ───── a device transfer ──────────────────────────────────────────

    @Test
    fun aTransferMovesTheIdentityAndTheOldPhoneErasesItself() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            assertEquals(AddResult.Added(alice.id), runBlocking { bob.engine.addContact(alice.card, "Alice") })
            assertEquals(AddResult.Added(bob.id), runBlocking { alice.engine.addContact(bob.card, "Bob") })
            await("the session") { alice.engine.contacts.value.firstOrNull { it.idHex == bob.id && it.sessionReady } }
            val fileRow = sendNote(alice, bob)

            val n = net()
            val (dirB, storageB, dbB) = freshDatabase()
            val newOps = NewOps()
            val receiving = NewPhoneFlow(SnapshotKindRecord.TRANSFER, n, dbB, SealedAttachmentFiles(storageB), File(dirB, "spool"), newOps, null, fast())
            cleanup += { receiving.close() }
            assertTrue(receiving.start())
            val oldOps = OldOps(alice.engine)
            val sending = OldPhoneFlow(n, alice.engine.database!!, SealedAttachmentFiles(alice.storage), oldOps, fast())
            cleanup += { sending.close() }
            assertTrue(sending.start(receiving.qrText!!))
            val a = await("number on the old phone") { (sending.phase.value as? OldPhaseRecord.Checking)?.number }
            val b = await("number on the new phone") { (receiving.phase.value as? NewPhaseRecord.Checking)?.number }
            assertEquals(a, b)
            sending.confirmCheckNumber()
            receiving.confirmCheckNumber()
            await("the old phone to be offline") { oldOps.log.takeIf { "offline" in it } }
            assertTrue("the relays are torn down and cannot come back", alice.engine.offlineHold)
            await("the new phone to finish") { receiving.phase.value.takeIf { it == NewPhaseRecord.Finished } }
            await("the old phone to erase itself") { oldOps.log.takeIf { "wipe" in it } }
            assertTrue(newOps.log.contains("committed:${SnapshotKindRecord.TRANSFER}"))
            assertEquals(
                "the mark is asked for before the import and never taken back after a good one",
                listOf("hold", "committing:${SnapshotKindRecord.TRANSFER}", "committed:${SnapshotKindRecord.TRANSFER}"),
                newOps.log.toList().filter { it.startsWith("commit") || it == "hold" },
            )
            assertTrue(newOps.log.contains("online"))
            assertFalse("a transfer that worked was never in doubt on the old phone", "resume" in oldOps.log)

            // The new phone holds the same identity and the contact.
            val st = PizziniEngine.restoreIdentity(storageB)
            assertArrayEquals(PizziniStore.fromSnapshot(alice.storage.loadSnapshot()!!).identityPublic(), st.identityPublic())
            val moved = PizziniEngine(st, storageB, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, options(relay.port))
            cleanup += { moved.close() }
            assertEquals(1, moved.localDevice)
            assertEquals(listOf(bob.id), moved.contacts.value.map { it.idHex })
            assertEquals("Bob", moved.contacts.value.single().name)
            // The file came with it, sealed under the new phone's key, and the row shows it.
            assertArrayEquals(NOTE_BYTES, moved.attachmentBytes(fileRow))
            val movedRow = moved.chat(bob.id).value.filterIsInstance<ChatRow.Message>().first { it.rowId == fileRow }
            assertEquals("note.txt", movedRow.attachment!!.filename)
            assertTrue(movedRow.attachment!!.available)

            // Rule 5 of PROTOCOL 21.3: the new phone is relaunched after it committed and could not confirm. With the material it kept it
            // listens again, and the old phone's late question ("did you commit this?") is answered, which releases both.
            val resumeMaterial = newOps.resume!!
            val lateOps = NewOps()
            val late = NewPhoneFlow(SnapshotKindRecord.TRANSFER, n, dbB, SealedAttachmentFiles(storageB), File(dirB, "spool2"), lateOps, null, fast())
            cleanup += { late.close() }
            assertTrue(late.resumeCommitted(resumeMaterial.qrText, resumeMaterial.privateKey, newOps.hash!!))
            assertEquals(NewPhaseRecord.CommittedUnconfirmed, late.phase.value)
            val askOps = OldOps(null)
            val asking = OldPhoneFlow(n, alice.engine.database!!, SealedAttachmentFiles(alice.storage), askOps, fast())
            cleanup += { asking.close() }
            assertTrue(asking.resumeInDoubt(receiving.qrText!!, newOps.hash!!))
            asking.checkAgain()
            await("the late answer") { late.phase.value.takeIf { it == NewPhaseRecord.Finished } }
            assertTrue("the new phone went online on the late answer", lateOps.log.contains("online"))
            await("the old phone to erase itself after the late answer") { askOps.log.takeIf { "wipe" in it } }
        }
    }

    @Test
    fun aPhoneThatIsNotOnWifiNeitherListensNorConnects() {
        val (dirB, storageB, dbB) = freshDatabase()
        val flow = NewPhoneFlow(SnapshotKindRecord.TRANSFER, net(local = false), dbB, SealedAttachmentFiles(storageB), File(dirB, "spool"), NewOps(), null, fast())
        cleanup += { flow.close() }
        flow.start()
        val failed = await("the failure") { flow.phase.value as? NewPhaseRecord.Failed }
        assertEquals("the core calls it a plain failure", app.pizzini.ffi.TransferFailureRecord.OTHER, failed.failure)
        assertTrue("the flow knows why, so the screen can say it", flow.listenFailed)
        assertThrows(HostException::class.java) { net(local = false).connect("pz-0123456789abcdef", 100) }
        assertThrows(HostException::class.java) { net(local = false).listen("pz-0123456789abcdef") {} }
    }

    // ───── backup and restore ─────────────────────────────────────────

    @Test
    fun aBackupIsWrittenToAStreamReadBackAndRestoredWithTheRecoveryKey() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            assertEquals(AddResult.Added(alice.id), runBlocking { bob.engine.addContact(alice.card, "Alice") })
            assertEquals(AddResult.Added(bob.id), runBlocking { alice.engine.addContact(bob.card, "Bob") })
            await("the session") { alice.engine.contacts.value.firstOrNull { it.idHex == bob.id && it.sessionReady } }
            runBlocking { alice.engine.sendText(bob.id, "before the backup") }
            // The row of the core, which has a reference: a text that still waits for a delivery token shows at once as well,
            // but only what was sent is in the backup.
            await("the text") {
                alice.engine.chat(bob.id).value.filterIsInstance<app.pizzini.android.engine.ChatRow.Message>()
                    .firstOrNull { it.text == "before the backup" && it.referenceHex.isNotEmpty() }
            }
            val fileRow = sendNote(alice, bob)
            assertTrue(alice.engine.flushNow())

            val key = PizziniRecoveryKey.generate()
            val settings = BackupService.newSettings(key, 1_700_000_000_000L)
            val file = File(tempDir(), "backup.pzbackup")
            FileOutputStream(file).use { BackupService.write(alice.engine.database!!, settings, StreamSink.of(it), SealedAttachmentFiles(alice.storage), 1_700_000_000_000L) }
            FileInputStream(file).use { BackupService.verify(ChannelSource.of(it), settings) }
            assertFalse("no plaintext file next to the backup", file.parentFile.listFiles()!!.any { it.name != "backup.pzbackup" })

            // A wrong key, a short key and a file that is no backup are refused with their own reasons; nothing is restored.
            fun restore(text: String, source: File, into: AppStorage): RestoreOutcome =
                FileInputStream(source).use { BackupService.restore(ChannelSource.of(it), text, into.database!!, SealedAttachmentFiles(into), false, 1_700_000_100_000L) }
            val (_, storageA, emptyA0) = freshDatabase()
            val emptyA = storageA
            assertEquals(RestoreOutcome.Failed(RestoreFailure.RECOVERY_KEY_INCOMPLETE), restore("ABCD", file, emptyA))
            assertEquals(RestoreOutcome.Failed(RestoreFailure.WRONG_KEY_OR_DAMAGED), restore(PizziniRecoveryKey.generate().displayString(), file, emptyA))
            val junk = File(file.parentFile, "junk").also { it.writeBytes(ByteArray(4096) { b -> b.toByte() }) }
            assertEquals(RestoreOutcome.Failed(RestoreFailure.NOT_A_BACKUP), restore(key.displayString(), junk, emptyA))
            assertNull("nothing was restored by a failed attempt", emptyA.database!!.loadDeviceStore())
            val damaged = file.readBytes().also { it[it.size - 20] = (it[it.size - 20].toInt() xor 1).toByte() }
            val damagedFile = File(file.parentFile, "damaged").also { it.writeBytes(damaged) }
            val bad = restore(key.displayString(), damagedFile, emptyA)
            assertTrue("a damaged file is refused: $bad", bad is RestoreOutcome.Failed)
            assertNull(emptyA.database!!.loadDeviceStore())

            // The right key restores everything into an empty install; the restored sessions are dropped.
            val (_, storageB, _) = freshDatabase()
            val done = restore(key.displayString(), file, storageB)
            assertEquals(1_700_000_000_000L, (done as RestoreOutcome.Done).backupMillis)
            // A second restore into the same install is refused: a backup goes into an empty install only.
            assertEquals(RestoreOutcome.Failed(RestoreFailure.NOT_EMPTY), restore(key.displayString(), file, storageB))
            val st = PizziniEngine.restoreIdentity(storageB)
            val restored = PizziniEngine(st, storageB, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, options(relay.port))
            cleanup += { restored.close() }
            assertEquals(alice.id, restored.ownCardText().removePrefix("pizzini1://").substringBefore('@'))
            val contact = restored.contacts.value.single()
            assertEquals(bob.id, contact.idHex)
            assertFalse("a restored ratchet is never used: the session is made again", contact.sessionReady)
            val rows = restored.chat(bob.id).value.filterIsInstance<app.pizzini.android.engine.ChatRow.Message>()
            assertEquals("before the backup", rows.first { it.text == "before the backup" }.text)
            val back = rows.first { it.rowId == fileRow }
            assertEquals("note.txt", back.attachment!!.filename)
            assertTrue(back.attachment!!.available)
            assertArrayEquals("the file came back, sealed under the new key", NOTE_BYTES, restored.attachmentBytes(fileRow))

            // The same backup read the way the iOS app reads one (a folder of plain files, PROTOCOL 21.1 paths): the stream carries the file
            // at a valid path `outgoing/<row>/<name>` with the exact bytes, and no other file.
            val (_, _, dbC) = freshDatabase()
            val folder = File(tempDir(), "ios-layout")
            FileInputStream(file).use { fis ->
                val reader = app.pizzini.ffi.PizziniBackupReader.openSource(ChannelSource.of(fis))
                reader.unlockWithRecoveryKey(key)
                reader.restore(dbC, folder.absolutePath, File(folder.parentFile, "stage").absolutePath, false, 1_700_000_100_000UL)
            }
            val plain = folder.walkTopDown().filter { it.isFile }.toList()
            assertEquals(1, plain.size)
            assertEquals("outgoing/$fileRow/a-note.txt", plain.single().relativeTo(folder).invariantSeparatorsPath)
            assertArrayEquals(NOTE_BYTES, plain.single().readBytes())

        }
    }

    // ───── what the settings and the doubt record keep ────────────────

    @Test
    fun backupSettingsRoundTripAndTheReminderFollowsTheLastBackup() {
        val s = BackupSettings(app.pizzini.ffi.backupMinimumParams(), ByteArray(32) { 1 }, ByteArray(32) { 2 }, 1_000L, null, BackupReminder.DAILY)
        val back = BackupSettings.decode(s.encode())!!
        assertArrayEquals(s.setKey, back.setKey)
        assertArrayEquals(s.setSalt, back.setSalt)
        assertEquals(s.params, back.params)
        assertEquals(BackupReminder.DAILY, back.reminder)
        assertNull(back.lastBackupMillis)
        val day = 24L * 3600 * 1000
        assertFalse("not due right after turning backups on", s.reminderDue(1_000L + day - 1))
        assertTrue("due a day after turning them on, with no backup yet", s.reminderDue(1_000L + day))
        val done = s.copy(lastBackupMillis = 5_000L)
        assertFalse(done.reminderDue(5_000L + day - 1))
        assertTrue(done.reminderDue(5_000L + day))
        assertFalse("off never reminds", done.copy(reminder = BackupReminder.OFF).reminderDue(Long.MAX_VALUE))
        assertNull("garbage is no settings", BackupSettings.decode(ByteArray(7)))
        assertNull(BackupSettings.decode(null))
        assertNull(BackupSettings.decode(ByteArray(0)))
    }

    @Test
    fun anImportThatRollsBackTakesTheDoubtMarkBack() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            assertEquals(AddResult.Added(alice.id), runBlocking { bob.engine.addContact(alice.card, "Alice") })
            val n = net()
            // The target already holds an account, so the core refuses the import after it asked the app for the mark.
            val newOps = NewOps()
            val receiving = NewPhoneFlow(SnapshotKindRecord.TRANSFER, n, bob.engine.database!!, SealedAttachmentFiles(bob.storage), File(tempDir(), "spool"), newOps, null, fast())
            cleanup += { receiving.close() }
            assertTrue(receiving.start())
            val sending = OldPhoneFlow(n, alice.engine.database!!, SealedAttachmentFiles(alice.storage), OldOps(alice.engine), fast())
            cleanup += { sending.close() }
            assertTrue(sending.start(receiving.qrText!!))
            await("number on the old phone") { (sending.phase.value as? OldPhaseRecord.Checking)?.number }
            await("number on the new phone") { (receiving.phase.value as? NewPhaseRecord.Checking)?.number }
            sending.confirmCheckNumber()
            receiving.confirmCheckNumber()
            await("the failed import") { newOps.log.takeIf { "commitFailed" in it } }
            val steps = newOps.log.toList().filter { it.startsWith("commit") }
            assertEquals(listOf("committing:${SnapshotKindRecord.TRANSFER}", "commitFailed"), steps)
        }
    }

    @Test
    fun theDoubtMarkIsSetOnlyForATransferAndTakenBackAndLeftoversGo() {
        val (_, storage, _) = freshDatabase()
        DoubtMark.set(storage, SnapshotKindRecord.LINKED_DEVICE, 10L)
        assertNull("linking keeps the main device: no mark", storage.loadState(TransferDoubt.NAME))
        DoubtMark.set(storage, SnapshotKindRecord.TRANSFER, 10L)
        val mark = TransferDoubt.decode(storage.loadState(TransferDoubt.NAME))!!
        assertEquals(TransferDoubt.Role.NEW, mark.role)
        assertNull(mark.snapshotHash)
        assertFalse("without the hash there is nothing to answer a late question with", mark.canListenAgain(11L))
        DoubtMark.clear(storage)
        assertNull(storage.loadState(TransferDoubt.NAME))
        assertFalse(DoubtMark.clearLeftover(storage))
        DoubtMark.set(storage, SnapshotKindRecord.TRANSFER, 10L)
        assertTrue("a mark without an identity is a leftover", DoubtMark.clearLeftover(storage))
        assertNull(storage.loadState(TransferDoubt.NAME))
        // The old phone's record is never a leftover.
        storage.saveState(TransferDoubt.NAME, TransferDoubt(TransferDoubt.Role.OLD, "x", ByteArray(32), 1L).encode())
        assertFalse(DoubtMark.clearLeftover(storage))
    }

    @Test
    fun theCodeIsRenewedAfterItsLifetimeAndTheOldServiceIsWithdrawn() {
        val discovery = MemoryDiscovery()
        val n = TcpTransferNet(discovery, NetworkPolicy { true })
        val (dirB, storageB, dbB) = freshDatabase()
        val flow = NewPhoneFlow(SnapshotKindRecord.TRANSFER, n, dbB, SealedAttachmentFiles(storageB), File(dirB, "spool"), NewOps(), null, fast().copy(qrLifetimeMs = 400uL))
        cleanup += { flow.close() }
        assertTrue(flow.start())
        val first = flow.qrText!!
        val second = await("a new code") { flow.qr.value?.takeIf { it != first } }
        assertEquals("the phase stays the same, the code is what changes", NewPhaseRecord.Waiting, flow.phase.value)
        assertNotEquals(first, second)
        assertEquals("only the service of the current code is published", 1, discovery.names().size)
    }

    @Test
    fun theTransportNamesTheAddressOfThePeerWithoutThePort() {
        val seen = java.util.concurrent.LinkedBlockingQueue<String?>()
        val d = MemoryDiscovery()
        val listening = TcpTransferNet(d, NetworkPolicy { true }).listen("pz-label") { t -> seen.add(t.remoteLabel()); t.hangUp() }
        cleanup += { listening.stop() }
        TcpTransferNet(d, NetworkPolicy { true }).connect("pz-label", 2_000).hangUp()
        assertEquals("127.0.0.1", seen.poll(5, java.util.concurrent.TimeUnit.SECONDS))
    }

    @Test
    fun theTransferDoubtRecordRoundTripsAndTheOldPhoneMayAskAgainForTenMinutes() {
        val hash = ByteArray(32) { it.toByte() }
        val old = TransferDoubt(TransferDoubt.Role.OLD, "pizzini-transfer:1:abc", hash, 1_000L)
        val back = TransferDoubt.decode(old.encode())!!
        assertEquals(TransferDoubt.Role.OLD, back.role)
        assertEquals("pizzini-transfer:1:abc", back.qrText)
        assertArrayEquals(hash, back.snapshotHash)
        assertTrue(back.canAskAgain(1_000L + 9 * 60_000L))
        assertFalse("after ten minutes only the manual choices remain", back.canAskAgain(1_000L + 10 * 60_000L))
        val new = TransferDoubt.decode(TransferDoubt(TransferDoubt.Role.NEW, null, hash, 5L).encode())!!
        assertEquals(TransferDoubt.Role.NEW, new.role)
        assertNull(new.qrText)
        assertFalse("the new phone does not ask", new.canAskAgain(6L))
        assertNull(TransferDoubt.decode(null))
        assertNull(TransferDoubt.decode(ByteArray(0)))
        assertNull(TransferDoubt.decode(byteArrayOf(9, 9, 9)))
    }

    // ───── the network rules ──────────────────────────────────────────

    @Test
    fun onlyLoopbackLinkLocalAndPrivateAddressesAreLocal() {
        fun v4(a: Int, b: Int, c: Int, d: Int) = byteArrayOf(a.toByte(), b.toByte(), c.toByte(), d.toByte())
        assertTrue(isLocalAddress(v4(10, 1, 2, 3)))
        assertTrue(isLocalAddress(v4(127, 0, 0, 1)))
        assertTrue(isLocalAddress(v4(169, 254, 3, 4)))
        assertTrue(isLocalAddress(v4(172, 16, 0, 1)))
        assertTrue(isLocalAddress(v4(172, 31, 255, 1)))
        assertTrue(isLocalAddress(v4(192, 168, 178, 20)))
        assertFalse(isLocalAddress(v4(172, 15, 0, 1)))
        assertFalse(isLocalAddress(v4(172, 32, 0, 1)))
        assertFalse(isLocalAddress(v4(8, 8, 8, 8)))
        assertFalse(isLocalAddress(v4(192, 169, 0, 1)))
        val loop6 = ByteArray(16).also { it[15] = 1 }
        assertTrue(isLocalAddress(loop6))
        assertTrue("link local fe80::", isLocalAddress(ByteArray(16).also { it[0] = 0xFE.toByte(); it[1] = 0x80.toByte() }))
        assertTrue("unique local fd00::", isLocalAddress(ByteArray(16).also { it[0] = 0xFD.toByte() }))
        assertFalse("a global address", isLocalAddress(ByteArray(16).also { it[0] = 0x20; it[1] = 0x01 }))
        val mapped = ByteArray(16).also { it[10] = 0xFF.toByte(); it[11] = 0xFF.toByte(); it[12] = 8; it[13] = 8; it[14] = 8; it[15] = 8 }
        assertFalse("an IPv4 address in IPv6 clothes keeps its rules", isLocalAddress(mapped))
        assertFalse(isLocalAddress(ByteArray(5)))
    }

    @Test
    fun anEngineThatIsHeldOfflineStaysOfflineWhateverAsksForTheLink() {
        LoopbackRelay().use { relay ->
            val n = node(relay.port)
            assertTrue(n.engine.connection.value.running)
            n.engine.setOfflineHold(true)
            assertFalse("stopping took the links down", n.engine.connection.value.running)
            assertEquals(0, n.engine.connection.value.relaysOnline)
            n.engine.start()
            n.engine.reconnect()
            Thread.sleep(700)
            assertFalse("start and reconnect do nothing while the hold is set", n.engine.connection.value.running)
            n.engine.setOfflineHold(false)
            n.engine.start()
            await("online again") { n.engine.connection.value.takeIf { it.relaysOnline >= 1 } }
        }
    }

    @Test
    fun theSafetyNumberScreenKnowsTheTwoExtraLines() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            assertEquals(AddResult.Added(alice.id), runBlocking { bob.engine.addContact(alice.card, "Alice") })
            assertEquals(AddResult.Added(bob.id), runBlocking { alice.engine.addContact(bob.card, "Bob") })
            await("the session") { alice.engine.contacts.value.firstOrNull { it.idHex == bob.id && it.sessionReady } }
            val lines = await("the lines about Bob") { alice.engine.identityLines(bob.id)?.takeIf { it.pqFingerprint != null } }
            assertEquals("four groups of eight hex digits", 4, lines.pqFingerprint!!.split(" ").size)
            assertTrue(lines.pqFingerprint!!.all { it == ' ' || it in "0123456789ABCDEF" })
            assertFalse("a pasted card is not shown as a scanned one", lines.pqFromCard)
            alice.engine.noteAddedHow(bob.id, inPerson = true)
            assertTrue("the post-quantum line came from the QR code that was scanned", alice.engine.identityLines(bob.id)!!.pqFromCard)
            assertNotNull(alice.engine.safetyNumber(bob.id))
        }
    }

    @Test
    fun theVerifiedStateAndTheSafetyNumberUpgradeLineSurviveARestart() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            assertEquals(AddResult.Added(alice.id), runBlocking { bob.engine.addContact(alice.card, "Alice") })
            assertEquals(AddResult.Added(bob.id), runBlocking { alice.engine.addContact(bob.card, "Bob") })
            await("the session") { alice.engine.contacts.value.firstOrNull { it.idHex == bob.id && it.sessionReady } }
            assertEquals(app.pizzini.android.engine.Verification.UNKNOWN, alice.engine.contacts.value.single().verification)
            alice.engine.noteAddedHow(bob.id, inPerson = true)
            assertEquals(app.pizzini.android.engine.Verification.SCANNED, alice.engine.contacts.value.single().verification)
            // A fresh pair knew both post-quantum fingerprints from the first scan: its safety number was never version 1, so no line.
            Thread.sleep(1500)
            assertTrue(alice.engine.chat(bob.id).value.filterIsInstance<ChatRow.Session>().none { it.kind != 0 })
            alice.engine.setVerified(bob.id, true)
            val ver = alice.engine.contacts.value.single()
            assertEquals(app.pizzini.android.engine.Verification.VERIFIED, ver.verification)
            assertTrue(ver.verifiedAtMillis > 0)
            assertTrue(alice.engine.flushNow())
            alice.engine.close()
            val storage = StorageOpener.open(alice.dir, alice.wrapper).storage
            val again = PizziniEngine(PizziniEngine.restoreIdentity(storage), storage, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, options(relay.port))
            cleanup += { again.close() }
            assertEquals(app.pizzini.android.engine.Verification.VERIFIED, again.contacts.value.single().verification)
            again.setVerified(bob.id, false)
            assertEquals(app.pizzini.android.engine.Verification.SCANNED, again.contacts.value.single().verification)
        }
    }

    @Test
    fun aContactAddedWithAnOldCardGetsTheOneTimeLineWhenTheSafetyNumberBecomesVersion2() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            // Bob scanned a card without the post-quantum fingerprint (an older app): his safety number with Alice is version 1.
            val oldCard = app.pizzini.ffi.contactCardEncode(PizziniEngine.unhex(alice.id), ByteArray(0), false)
            assertEquals(AddResult.Added(alice.id), runBlocking { bob.engine.addContact(oldCard, "Alice") })
            assertEquals(AddResult.Added(bob.id), runBlocking { alice.engine.addContact(bob.card, "Bob") })
            await("the session") { bob.engine.contacts.value.firstOrNull { it.idHex == alice.id && it.sessionReady } }
            await("Alice's session") { alice.engine.contacts.value.firstOrNull { it.idHex == bob.id && it.sessionReady } }
            runBlocking { alice.engine.sendText(bob.id, "hello") }
            runBlocking { bob.engine.sendText(alice.id, "hi") }
            // Alice's certificate arrives inside the session and is pinned on first use: from now on the number is version 2.
            val line = await("the line about the changed safety number") { bob.engine.chat(alice.id).value.filterIsInstance<ChatRow.Session>().firstOrNull { it.kind != 0 } }
            assertEquals(1, line.kind)
            Thread.sleep(500)
            assertEquals("said once", 1, bob.engine.chat(alice.id).value.filterIsInstance<ChatRow.Session>().count { it.kind != 0 })
        }
    }

    @Test
    fun aVerifiedContactLosesTheMarkWhenTheSafetyNumberBecomesVersion2() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            val oldCard = app.pizzini.ffi.contactCardEncode(PizziniEngine.unhex(alice.id), ByteArray(0), false)
            assertEquals(AddResult.Added(alice.id), runBlocking { bob.engine.addContact(oldCard, "Alice") })
            // Verified before the session exists, so the line cannot have been written for an unverified contact.
            bob.engine.setVerified(alice.id, true)
            assertEquals(AddResult.Added(bob.id), runBlocking { alice.engine.addContact(bob.card, "Bob") })
            await("the session") { bob.engine.contacts.value.firstOrNull { it.idHex == alice.id && it.sessionReady } }
            await("Alice's session") { alice.engine.contacts.value.firstOrNull { it.idHex == bob.id && it.sessionReady } }
            runBlocking { alice.engine.sendText(bob.id, "hello") }
            runBlocking { bob.engine.sendText(alice.id, "hi") }
            val line = await("the line about the changed safety number") { bob.engine.chat(alice.id).value.filterIsInstance<ChatRow.Session>().firstOrNull { it.kind != 0 } }
            assertEquals("the line for a contact that was verified", 2, line.kind)
            assertTrue("the mark of the number that no longer exists is gone", bob.engine.contacts.value.single().verification != app.pizzini.android.engine.Verification.VERIFIED)
            assertEquals(0L, bob.engine.contacts.value.single().verifiedAtMillis)
        }
    }

    /** A card of [of] that carries a post-quantum fingerprint the contact never had: what someone could hand the user as text. */
    private fun forgedCard(of: Node, fill: Byte) =
        app.pizzini.ffi.contactCardEncodePq(PizziniEngine.unhex(of.id), ByteArray(0), ByteArray(32) { fill }, false)

    @Test
    fun aPastedCardOfAKnownContactChangesNothingAndAScanReplacesThePinAndDropsTheMark() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            assertEquals(AddResult.Added(alice.id), runBlocking { bob.engine.addContact(alice.card, "Alice") })
            assertEquals(AddResult.Added(bob.id), runBlocking { alice.engine.addContact(bob.card, "Bob") })
            await("the session") { alice.engine.contacts.value.firstOrNull { it.idHex == bob.id && it.sessionReady } }
            alice.engine.noteAddedHow(bob.id, inPerson = true)
            alice.engine.setVerified(bob.id, true)
            val numberBefore = alice.engine.safetyNumber(bob.id)
            val pinBefore = alice.engine.identityLines(bob.id)!!.pqFingerprint

            val pasted = runBlocking { alice.engine.addContact(forgedCard(bob, 0x11), "Mallory", inPerson = false) }
            assertEquals(AddResult.AlreadyPaired("Bob", bob.id), pasted)
            assertEquals("the name is not overwritten", "Bob", alice.engine.contacts.value.single().name)
            assertEquals("the pin is not replaced", pinBefore, alice.engine.identityLines(bob.id)!!.pqFingerprint)
            assertEquals(numberBefore, alice.engine.safetyNumber(bob.id))
            assertEquals(app.pizzini.android.engine.Verification.VERIFIED, alice.engine.contacts.value.single().verification)
            assertTrue(alice.engine.chat(bob.id).value.filterIsInstance<ChatRow.Session>().none { it.kind == 3 })

            val scanned = runBlocking { alice.engine.addContact(forgedCard(bob, 0x11), "", inPerson = true) }
            assertEquals(AddResult.Added(bob.id), scanned)
            assertTrue("the scan replaced the pin", pinBefore != alice.engine.identityLines(bob.id)!!.pqFingerprint)
            assertTrue(numberBefore != alice.engine.safetyNumber(bob.id))
            assertTrue("the old comparison no longer counts", alice.engine.contacts.value.single().verification != app.pizzini.android.engine.Verification.VERIFIED)
            assertEquals("the contact keeps its name when the scan came without one", "Bob", alice.engine.contacts.value.single().name)
            assertEquals(1, alice.engine.chat(bob.id).value.filterIsInstance<ChatRow.Session>().count { it.kind == 3 })
        }
    }

    @Test
    fun aPastedCardIsNeverShownAsScanned() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            assertEquals(AddResult.Added(alice.id), runBlocking { bob.engine.addContact(alice.card, "Alice") })
            assertEquals(AddResult.Added(bob.id), runBlocking { alice.engine.addContact(bob.card, "Bob") })
            alice.engine.noteAddedHow(bob.id, inPerson = false)
            val pasted = alice.engine.pqIdentityAuthentication(bob.id)
            assertTrue("pasted: $pasted", pasted != PqIdentityAuthentication.SCANNED_AND_PROVEN && pasted != PqIdentityAuthentication.SCANNED_AWAITING_PROOF)
            alice.engine.noteAddedHow(bob.id, inPerson = true)
            val scanned = alice.engine.pqIdentityAuthentication(bob.id)
            assertTrue("scanned: $scanned", scanned == PqIdentityAuthentication.SCANNED_AND_PROVEN || scanned == PqIdentityAuthentication.SCANNED_AWAITING_PROOF)
        }
    }

    @Test
    fun aTcpTransportMovesBytesBothWaysAndAHangUpEndsABlockedRead() {
        val disc = MemoryDiscovery()
        val n = TcpTransferNet(disc, NetworkPolicy { true })
        val accepted = java.util.concurrent.LinkedBlockingQueue<app.pizzini.ffi.TransferTransport>()
        val listening = n.listen("pz-00112233445566aa") { accepted.add(it) }
        cleanup += { listening.stop() }
        val client = n.connect("pz-00112233445566aa", 2_000)
        val server = accepted.poll(2, java.util.concurrent.TimeUnit.SECONDS)!!
        client.send(byteArrayOf(1, 2, 3, 4, 5))
        assertArrayEquals(byteArrayOf(1, 2, 3), server.receiveExact(3u))
        assertArrayEquals(byteArrayOf(4, 5), server.receiveExact(2u))
        server.send(ByteArray(200_000) { (it % 251).toByte() })
        assertEquals(200_000, client.receiveExact(200_000u).size)
        val blocked = AtomicInteger()
        val t = Thread {
            try {
                server.receiveExact(1u)
            } catch (e: HostException) {
                blocked.set(1)
            }
        }.also { it.start() }
        Thread.sleep(150)
        server.hangUp()
        t.join(2_000)
        assertEquals("a blocked read ended with Closed", 1, blocked.get())
        assertThrows(HostException::class.java) { client.receiveExact(1u) }
        listening.stop()
    }
}
