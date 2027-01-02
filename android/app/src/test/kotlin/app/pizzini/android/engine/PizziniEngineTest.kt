package app.pizzini.android.engine

import app.pizzini.android.voice.CafAudio
import app.pizzini.android.voice.VOICE_NOTE_FILENAME
import app.pizzini.android.voice.VOICE_NOTE_MIME
import app.pizzini.android.voice.isVoiceNote

import app.pizzini.android.LoopbackRelay
import app.pizzini.android.PlainKeyWrapper
import app.pizzini.android.await
import app.pizzini.android.media.AttachmentPrep
import app.pizzini.android.media.ImageFixtures
import app.pizzini.android.security.KeyProtection
import app.pizzini.android.storage.AppStorage
import app.pizzini.android.storage.SealedFileStorage
import app.pizzini.android.storage.StorageMode
import app.pizzini.android.storage.StorageOpener
import app.pizzini.android.tempDir
import app.pizzini.android.trust.TransparencyLog
import app.pizzini.android.trust.Verdict
import app.pizzini.ffi.ClientTransport
import app.pizzini.ffi.PizziniStorage
import app.pizzini.ffi.PizziniStore
import app.pizzini.ffi.PizziniClient
import app.pizzini.ffi.ClientEvent
import app.pizzini.ffi.ClientListener
import app.pizzini.ffi.ClientOptions
import app.pizzini.ffi.RelayDescriptorRecord
import app.pizzini.ffi.defaultClientTiming
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.util.Random

/**
 * The engine against a real `pizzini-relay` on loopback, two and three engines in one process: first contact through cards,
 * text, every message action, read receipts, groups with a removal and a rename, attachments, and a restart of one side after
 * each of them that must find rows, groups, ledger, chains and files exactly as they were (the SQLCipher database of
 * stage 3, docs/ANDROID-APP.md). The relay is the real one; nothing between the engines is faked.
 */
class PizziniEngineTest {
    private val cleanup = mutableListOf<() -> Unit>()

    @After
    fun tearDown() {
        cleanup.asReversed().forEach { runCatching { it() } }
    }

    private class Node(val dir: File, val wrapper: PlainKeyWrapper, val storage: AppStorage, val engine: PizziniEngine, val store: PizziniStore) {
        val id: String get() = engine.ownCardText().removePrefix("pizzini1://").substringBefore('@')
        val card: String get() = engine.ownCardText()
    }

    private fun options(port: Int, ownList: Boolean = true) = EngineOptions(
        manageOwnDeviceList = ownList,
        transport = ClientTransport.LOOPBACK,
        relays = listOf(RelayDescriptorRecord("local", "127.0.0.1", port.toUShort())),
        timing = defaultClientTiming().copy(coverIntervalMs = 500UL, dialRetries = 0u, backoffFloorMs = 100UL, backoffCeilingMs = 500UL),
        groupFanoutJitterMs = 20UL,
    )

    private fun node(
        port: Int,
        dir: File = tempDir(),
        wrapper: PlainKeyWrapper = PlainKeyWrapper(),
        fresh: Boolean = true,
        ownList: Boolean = true,
        counter: app.pizzini.ffi.RollbackCounterHost? = null,
        trust: TransparencyLog = TransparencyLog.EMPTY,
        wrapStorage: (app.pizzini.android.storage.AppStorage) -> app.pizzini.android.storage.AppStorage = { it },
    ): Node {
        val opened = StorageOpener.open(dir, wrapper, counter = counter)
        assertEquals(StorageMode.DATABASE, opened.mode)
        val storage = wrapStorage(opened.storage)
        val store = if (fresh) PizziniEngine.createIdentity(storage) else PizziniEngine.restoreIdentity(storage)
        val engine = PizziniEngine(store, storage, NoTor, trust, KeyProtection.SOFTWARE, options(port, ownList))
        cleanup += { engine.close() }
        engine.start()
        await("relay link") { engine.connection.value.takeIf { it.relaysOnline >= 1 } }
        // The relay's answer proves it registered this connection before the other side asks for a bundle.
        await("relay status") { engine.relayReports.value.takeIf { it.isNotEmpty() } }
        return Node(dir, wrapper, storage, engine, store)
    }

    private fun restart(n: Node, port: Int, ownList: Boolean = true): Node {
        n.engine.close()
        return node(port, n.dir, n.wrapper, fresh = false, ownList = ownList)
    }

    /** Cards both ways: the first scan gets a decoy, the second one finds a contact (PROTOCOL 4.3). */
    private fun pair(a: Node, b: Node, nameOfB: String, nameOfA: String) {
        assertEquals(AddResult.Added(a.id), runBlocking { b.engine.addContact(a.card, nameOfA) })
        assertEquals(AddResult.Added(b.id), runBlocking { a.engine.addContact(b.card, nameOfB) })
        await("${nameOfB} session at ${nameOfA}") { a.engine.contacts.value.firstOrNull { it.idHex == b.id && it.sessionReady } }
        await("${nameOfA} session at ${nameOfB}") { b.engine.contacts.value.firstOrNull { it.idHex == a.id && it.sessionReady } }
    }

    /** What a second, fresh connection to the database file of [n] counts: what really reached the disk. */
    private fun onDisk(n: Node): app.pizzini.ffi.StoredCounts {
        val key = SealedFileStorage(n.dir, n.wrapper).databaseKey()
        return PizziniStorage.open(File(n.dir, StorageOpener.DB_NAME).path, key).use { it.storedCounts() }
    }

    /**
     * The copy of a data directory a container backup takes while the app is not running. `engine.close()` hands the connection back,
     * but SQLite removes `-wal` and `-shm` when the last handle goes, which can be a moment later on a slow machine. So wait until
     * the side files are gone (a closed database has none), then copy file by file; a file that vanishes between listing and copying
     * is a side file that was removed, which is exactly "absent".
     */
    private fun copyClosedDirectory(from: File, to: File) {
        val deadline = System.nanoTime() + 20_000_000_000L
        while (System.nanoTime() < deadline && from.walkTopDown().any { it.isFile && (it.name.endsWith("-wal") || it.name.endsWith("-shm")) }) Thread.sleep(20)
        for (f in from.walkTopDown().filter { it.isFile }.toList()) {
            val target = File(to, f.relativeTo(from).path)
            target.parentFile!!.mkdirs()
            try {
                f.copyTo(target, overwrite = true)
            } catch (e: java.nio.file.NoSuchFileException) {
                assertTrue("only a database side file may vanish: ${f.name}", f.name.endsWith("-wal") || f.name.endsWith("-shm"))
            }
        }
    }

    private fun msgs(n: Node, scope: String) = n.engine.chat(scope).value.filterIsInstance<ChatRow.Message>()

    private fun msg(n: Node, scope: String, text: String) = msgs(n, scope).firstOrNull { it.text == text }

    private fun sendOk(r: SendResultUi) = assertTrue("send: $r", r == SendResultUi.Sent || r == SendResultUi.Queued)

    private fun send(n: Node, scope: String, text: String, reply: String? = null) = sendOk(runBlocking { n.engine.sendText(scope, text, reply) })

    /**
     * On demand only (PIZZINI_LOOP=<rounds>, PIZZINI_LOAD=<busy threads>): a fresh pair of engines with device lists on, one first
     * text, many rounds, optionally while every core is busy. On a lost text it prints the events, the core's diagnostic lines and
     * the relay reports of both sides. This is the reproduction of the lost first text of 2026-12-08.
     */
    @Test
    fun theFirstTextOfAFreshPairIsNeverLostLoop() {
        val rounds = System.getenv("PIZZINI_LOOP")?.toIntOrNull()
        org.junit.Assume.assumeTrue("set PIZZINI_LOOP to run", rounds != null)
        val busy = System.getenv("PIZZINI_LOAD")?.toIntOrNull() ?: 0
        val stop = java.util.concurrent.atomic.AtomicBoolean(false)
        repeat(busy) { Thread { var x = 1L; while (!stop.get()) x = x * 6364136223846793005L + 1442695040888963407L }.apply { isDaemon = true }.start() }
        cleanup += { stop.set(true) }
        LoopbackRelay().use { relay ->
            repeat(rounds!!) { round ->
                val trace = java.util.concurrent.ConcurrentLinkedQueue<String>()
                val t00 = System.nanoTime()
                println("ROUNDSTART $round relayclock=${System.nanoTime() / 1_000_000 % 1_000_000}ms")
                fun note(s: String) { trace += "+${(System.nanoTime() - t00) / 1_000_000}ms $s" }
                val alice = node(relay.port)
                val bob = node(relay.port)
                alice.engine.diagSink = { note("A diag $it") }
                alice.engine.eventSink = { note("A ev $it") }
                bob.engine.diagSink = { note("B diag $it") }
                bob.engine.eventSink = { note("B ev $it") }
                pair(alice, bob, "Bob", "Alice")
                note("paired")
                val r = runBlocking { alice.engine.sendText(bob.id, "first $round", null) }
                note("sent $r")
                try {
                    await("Bob got the text", seconds = 30) { msg(bob, alice.id, "first $round") }
                } catch (e: AssertionError) {
                    println("LOSTTEXT round=$round send=$r")
                    println("LOSTTEXT alice rows=${msgs(alice, bob.id).map { it.text + ":" + it.state }} conn=${alice.engine.connection.value}")
                    println("LOSTTEXT bob rows=${bob.engine.chat(alice.id).value.map { it.toString().take(90) }} conn=${bob.engine.connection.value}")
                    println("LOSTTEXT relayReports alice=${alice.engine.relayReports.value} bob=${bob.engine.relayReports.value}")
                    println("LOSTTEXT held alice=${alice.engine.heldSessions.value} bob=${bob.engine.heldSessions.value} pair alice=${alice.engine.pairAgain.value} bob=${bob.engine.pairAgain.value}")
                    for (l in trace) println("LOSTTEXT $l")
                    for (l in relay.log) println("LOSTRELAY $l")
                    throw e
                }
                alice.engine.close()
                bob.engine.close()
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────

    /**
     * Rollback detection (storage-core `rollback.rs`, docs/PROTOCOL.md 21.6), through the real engine: an older copy of the
     * database is put back while the counter outside it stays. The core drops every session before the engine exists, the
     * engine runs the owed session refresh as soon as a relay is up and records that it is done, and the contact works again.
     */
    @Test
    fun aRolledBackDatabaseRenewsEverySessionAndTheEngineFinishesWhatIsOwed() {
        LoopbackRelay().use { relay ->
            val counterDir = tempDir()
            val counter = app.pizzini.android.security.RollbackCounterFile(File(counterDir, "c/rollback.cnt"), app.pizzini.android.security.MemoryEpochKeys())
            val first = node(relay.port, counter = counter)
            val bob = node(relay.port)
            pair(first, bob, "Bob", "Alice")
            send(first, bob.id, "before the copy")
            await("Bob got it") { msg(bob, first.id, "before the copy") }
            first.engine.close()
            // A copy of the whole data directory, as a container backup takes it.
            val image = tempDir()
            copyClosedDirectory(first.dir, image)
            // The phone goes on: more traffic, the ratchet moves.
            val second = node(relay.port, first.dir, first.wrapper, fresh = false, counter = counter)
            await("sessions are up again") { second.engine.contacts.value.firstOrNull { it.idHex == bob.id && it.sessionReady } }
            send(second, bob.id, "after the copy")
            await("Bob got the second") { msg(bob, second.id, "after the copy") }
            second.engine.close()
            // The older copy goes back; the counter outside it does not.
            first.dir.deleteRecursively()
            image.copyRecursively(first.dir, overwrite = true)
            val third = node(relay.port, first.dir, first.wrapper, fresh = false, counter = counter)
            val st0 = third.storage.database!!.rollbackStatus()
            assertEquals(app.pizzini.ffi.RollbackVerdictRecord.REGRESSED, st0.verdict)
            assertTrue(st0.noticePending)
            // No session is left that could encrypt with the old ratchet: the contact has none until a new one is made, and a message
            // typed now waits instead of leaving under the old ratchet.
            assertFalse(await("the contact is listed") { third.engine.contacts.value.firstOrNull { it.idHex == bob.id } }.sessionReady)
            val typed = runBlocking { third.engine.sendText(bob.id, "typed right after the rollback", null) }
            assertTrue("sent under the old ratchet? $typed", typed != SendResultUi.Sent)
            // What is owed is done by the engine once a relay is up, and recorded as done. (That the contact then gets a new session is the
            // restore path of storage-core and client-core, `backup_e2e`: the peer answers a bundle request once per 6 hours.)
            await("the owed refresh ran", seconds = 90) { third.storage.database!!.rollbackStatus().takeIf { !it.taskPending } }
            // The notice stays until the user has seen it.
            assertTrue(third.storage.database!!.rollbackStatus().noticePending)
            third.storage.database!!.rollbackNoticeSeen()
            assertFalse(third.storage.database!!.rollbackStatus().noticePending)
        }
    }

    // ─────────────────────────────────────────────────────────────────

    /**
     * Someone who holds the contact's identity key starts a session from a bundle nobody served to it: the core holds the frame,
     * the engine says so, the old session keeps working; a restart keeps the held state; ignore drops it, accept replays it.
     */
    @Test
    fun aNewSessionNobodyAskedForIsHeldAcceptedOrIgnored() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port, ownList = false)
            val bob = node(relay.port, ownList = false)
            pair(alice, bob, "Bob", "Alice")
            send(alice, bob.id, "hello bob")
            await("Bob got the text") { msg(bob, alice.id, "hello bob") }
            send(bob, alice.id, "hello alice")
            await("Alice got the text") { msgs(alice, bob.id).singleOrNull { !it.outgoing && it.text == "hello alice" } }

            // The courier: any connection, the relay does not look at who sends a frame.
            val courierStore = PizziniStore.create()
            cleanup += { courierStore.close() }
            val courier = PizziniClient(
                courierStore,
                ClientOptions(
                    relays = listOf(RelayDescriptorRecord("local", "127.0.0.1", relay.port.toUShort())),
                    deviceId = 1u, helloVersion = 3u, transport = ClientTransport.LOOPBACK,
                    timing = defaultClientTiming().copy(coverIntervalMs = 500UL, dialRetries = 0u, backoffFloorMs = 100UL, backoffCeilingMs = 500UL),
                ),
                object : ClientListener { override fun onEvent(event: ClientEvent) {} },
            )
            cleanup += { courier.shutdown(); courier.close() }
            courier.connect()
            Thread.sleep(1500)

            fun unservedFrame(b: Node): ByteArray {
                val evil = PizziniStore.fromIdentity(alice.store.identityKeypair())
                cleanup += { evil.close() }
                evil.registerPeer(b.store.identityPublic())
                evil.initiateSession(b.store.identityPublic(), b.store.publishBundle())
                return evil.sealSend(b.store.identityPublic(), ByteArray(16) { 9 }, byteArrayOf(0x12))
            }
            fun deliver(b: Node, frame: ByteArray) = runBlocking { courier.fanoutChainSeed(b.store.identityPublic(), 1u, frame) }

            deliver(bob, unservedFrame(bob))
            await("held at Bob") { bob.engine.heldSessions.value.takeIf { alice.id in it } }
            // Nothing changed: the old session still works both ways.
            send(alice, bob.id, "still me")
            await("Bob got the text under the old session") { msg(bob, alice.id, "still me") }
            assertTrue(bob.engine.chat(alice.id).value.none { it is ChatRow.Session && it.renewed })

            // A restart keeps the held frame (it is in the snapshot).
            val bob2 = restart(bob, relay.port, ownList = false)
            await("held after a restart") { bob2.engine.heldSessions.value.takeIf { alice.id in it } }

            // Ignore drops it.
            bob2.engine.ignoreSessionReplacement(alice.id)
            assertTrue(bob2.engine.heldSessions.value.isEmpty())

            // Held again. Alice and Bob exchanged envelopes, so Bob requires the pair key from her (PROTOCOL 11.10): the strip
            // offers the QR scan and not "accept", and an accept does not help without the initiation tag.
            deliver(bob2, unservedFrame(bob2))
            await("held again") { bob2.engine.heldSessions.value.takeIf { alice.id in it } }
            await("the strip asks for a scan") { bob2.engine.pairAgain.value.takeIf { alice.id in it } }
            runBlocking { bob2.engine.acceptSessionReplacement(alice.id) }
            await("held once more after the accept") { bob2.engine.heldSessions.value.takeIf { alice.id in it } }
            // The user meets Alice: her phone shows a pairing code, Bob's scans it. The scan adopts nothing that was held (it may
            // be an attacker's): the held frame is dropped and a new session, tagged under the new key, is made.
            val code = alice.engine.repairCode()!!
            assertTrue(runBlocking { bob2.engine.pairAgainWithCode(code) })
            assertTrue(bob2.engine.heldSessions.value.isEmpty())
            assertTrue(bob2.engine.pairAgain.value.isEmpty())
            await("session renewed row after the scan") { bob2.engine.chat(alice.id).value.firstOrNull { it is ChatRow.Session && it.renewed } }
        }
    }

    /**
     * With device lists on, both sides know each other's post-quantum identity, and a session that someone who only holds the
     * classical identity key starts from a bundle nobody served is refused by the proof of that identity: it is not even held for
     * the user (the held-session test above runs with legacy nodes, where only the hold applies). The old session keeps working.
     */
    @Test
    fun aForgedSessionIsRefusedByThePostQuantumProofWhenDeviceListsAreOn() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            pair(alice, bob, "Bob", "Alice")
            send(alice, bob.id, "hello bob")
            await("Bob got the text") { msg(bob, alice.id, "hello bob") }
            send(bob, alice.id, "hello alice")
            await("Alice got the text") { msgs(alice, bob.id).singleOrNull { !it.outgoing && it.text == "hello alice" } }

            val courierStore = PizziniStore.create()
            cleanup += { courierStore.close() }
            val courier = PizziniClient(
                courierStore,
                ClientOptions(
                    relays = listOf(RelayDescriptorRecord("local", "127.0.0.1", relay.port.toUShort())),
                    deviceId = 1u, helloVersion = 3u, transport = ClientTransport.LOOPBACK,
                    timing = defaultClientTiming().copy(coverIntervalMs = 500UL, dialRetries = 0u, backoffFloorMs = 100UL, backoffCeilingMs = 500UL),
                ),
                object : ClientListener { override fun onEvent(event: ClientEvent) {} },
            )
            cleanup += { courier.shutdown(); courier.close() }
            courier.connect()
            Thread.sleep(1500)
            val evil = PizziniStore.fromIdentity(alice.store.identityKeypair())
            cleanup += { evil.close() }
            evil.registerPeer(bob.store.identityPublic())
            evil.initiateSession(bob.store.identityPublic(), bob.store.publishBundle())
            val frame = evil.sealSend(bob.store.identityPublic(), ByteArray(16) { 9 }, byteArrayOf(0x12))
            runBlocking { courier.fanoutChainSeed(bob.store.identityPublic(), 1u, frame) }

            // Nothing is held and nothing is asked of the user.
            Thread.sleep(2500)
            assertTrue("a forged session must not be held", bob.engine.heldSessions.value.isEmpty())
            assertTrue(bob.engine.pairAgain.value.isEmpty())
            // The old session still works both ways, and no renewed-session row appeared.
            send(alice, bob.id, "still me")
            await("Bob got the text under the old session") { msg(bob, alice.id, "still me") }
            send(bob, alice.id, "and me")
            await("Alice got the text under the old session") { msgs(alice, bob.id).singleOrNull { !it.outgoing && it.text == "and me" } }
            assertTrue(bob.engine.chat(alice.id).value.none { it is ChatRow.Session && it.renewed })
        }
    }

    @Test
    fun aRelayWithAWithdrawnBuildGetsNothingUntilItReportsAnotherOne() {
        LoopbackRelay().use { relay ->
            // The set the log of `a` reads: the test withdraws the running relay build and takes that back.
            val withdrawn = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
            val a = node(relay.port, trust = TransparencyLog(emptySet(), withdrawn, true, null))
            val b = node(relay.port)
            assertEquals(AddResult.Added(b.id), runBlocking { a.engine.addContact(b.card, "B") })
            assertEquals(AddResult.Added(a.id), runBlocking { b.engine.addContact(a.card, "A") })
            await("sessions") { a.engine.contacts.value.firstOrNull { it.sessionReady } }
            await("sessions") { b.engine.contacts.value.firstOrNull { it.sessionReady } }
            fun atB(text: String) = b.engine.chat(a.id).value.filterIsInstance<ChatRow.Message>().firstOrNull { it.text == text }
            runBlocking { a.engine.sendText(b.id, "before") }
            await("delivery") { atB("before") }

            withdrawn += a.engine.relayReports.value.single().binarySha256Hex
            a.engine.requestRelayStatus()
            await("revoked") { a.engine.relayReports.value.firstOrNull { it.verdict == Verdict.REVOKED } }
            runBlocking { a.engine.sendText(b.id, "held back") }
            Thread.sleep(3_000)
            assertNull(atB("held back"))

            withdrawn.clear()
            a.engine.requestRelayStatus()
            await("no longer revoked") { a.engine.relayReports.value.firstOrNull { it.verdict == Verdict.MISMATCH } }
            runBlocking { a.engine.sendText(b.id, "after") }
            await("delivery after the block") { atB("after") }
        }
    }

    @Test
    fun cardsTextAckAndARestartThatKeepsEverything() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            val aliceId = alice.id
            val bobId = bob.id
            pair(alice, bob, "Bob", "Alice")
            assertEquals("Bob", alice.engine.contacts.value.single().name)

            // Text, with the ACK only after the message is on disk at Bob. The chain of delivery tokens may still be on its
            // way: then the text is queued behind it and goes out by itself.
            send(alice, bobId, "hello bob")
            await("Bob got the text") { msg(bob, aliceId, "hello bob") }
            await("Alice sees DELIVERED") { msgs(alice, bobId).singleOrNull { it.state == MessageState.DELIVERED } }
            // Delivered means Bob's ACK left, and it leaves only after the write: the rows of that chat are on disk at Bob.
            val onDisk = onDisk(bob)
            assertEquals(1u, onDisk.contacts)
            assertEquals(1u, onDisk.messages)
            assertEquals(1, bob.engine.contacts.value.single().unread)
            bob.engine.markRead(aliceId)
            assertEquals(0, bob.engine.contacts.value.single().unread)

            send(bob, aliceId, "hello alice")
            await("Alice got the text") { msgs(alice, bobId).singleOrNull { !it.outgoing && it.text == "hello alice" } }
            await("Bob sees DELIVERED") { msgs(bob, aliceId).singleOrNull { it.outgoing && it.state == MessageState.DELIVERED } }
            // Stopped: disconnected, what was in flight finished and written. What the core holds now is what a restart must give back.
            alice.engine.stop()
            val aliceRowsBefore = alice.engine.debugRowsView(bobId)

            // Nothing on disk holds a name or a sentence in the clear.
            for (f in bob.dir.listFiles()!!) {
                val s = String(f.readBytes(), Charsets.ISO_8859_1)
                assertFalse(f.name, s.contains("hello bob") || s.contains("hello alice") || s.contains("Alice"))
            }

            // Alice restarts: new process state, same disk.
            val alice2 = restart(alice, relay.port)
            val contact = alice2.engine.contacts.value.single()
            assertTrue("session restored from disk, no new bundle exchange", contact.sessionReady)
            assertEquals("Bob", contact.name)
            assertEquals("the rows come back exactly as they were", aliceRowsBefore, alice2.engine.debugRowsView(bobId))
            assertEquals(listOf("hello bob" to MessageState.DELIVERED, "hello alice" to MessageState.RECEIVED), msgs(alice2, bobId).map { it.text to it.state })

            // And it can send, and be heard, with the restored chain: the text goes out at once, no refresh is needed.
            assertEquals(SendResultUi.Sent, runBlocking { alice2.engine.sendText(bobId, "after the restart") })
            await("Bob got the text after the restart") { msg(bob, aliceId, "after the restart") }
            await("Alice sees the second DELIVERED") { msgs(alice2, bobId).singleOrNull { it.text == "after the restart" && it.state == MessageState.DELIVERED } }
        }
    }

    @Test
    fun repliesEditsReactionsAndDeletesAreAppliedAtTheOtherPhoneAndSurviveARestart() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            pair(alice, bob, "Bob", "Alice")
            val a = alice.id
            val b = bob.id

            send(alice, b, "first")
            val atBob = await("Bob got first") { msg(bob, a, "first") }
            assertTrue(atBob.referenceHex.isNotEmpty())

            // Reply: Bob quotes it; at Alice the quote resolves to her own message.
            send(bob, a, "answer", reply = atBob.referenceHex)
            val answer = await("Alice got the reply") { msg(alice, b, "answer") }
            assertEquals("first", answer.quote!!.text)
            assertTrue(answer.quote!!.authorIsMe)

            // Reaction by Bob, shown at Alice; the same emoji again takes it back.
            assertEquals(ActionResultUi.Done, runBlocking { bob.engine.react(a, atBob.rowId, "👍") })
            await("Alice sees the reaction") { msg(alice, b, "first")?.reactions?.singleOrNull { it.emoji == "👍" && !it.mine && it.count == 1 } }
            assertTrue(msg(bob, a, "first")!!.reactions.single().mine)
            // A reaction by Alice too: the group of that emoji counts two.
            val aliceFirst = msg(alice, b, "first")!!
            assertEquals(ActionResultUi.Done, runBlocking { alice.engine.react(b, aliceFirst.rowId, "👍") })
            await("two thumbs") { msg(bob, a, "first")?.reactions?.singleOrNull { it.count == 2 } }

            // Edit by the author: applied at Bob, with the mark.
            assertEquals(ActionResultUi.Done, runBlocking { alice.engine.edit(b, aliceFirst.rowId, "first, edited") })
            val edited = await("Bob sees the edit") { msg(bob, a, "first, edited") }
            assertTrue(edited.edited)
            assertTrue(msg(alice, b, "first, edited")!!.edited)
            // Bob may not edit what is not his (the core refuses, the UI would not offer it).
            assertEquals(ActionResultUi.Refused, runBlocking { bob.engine.edit(a, edited.rowId, "mine now") })
            // The reply's quote shows the edit.
            await("the quote follows the edit") { msg(alice, b, "answer")?.quote?.text == "first, edited" }

            // Delete for everyone: a note at both, the text is gone, the reactions with it; a second edit is refused.
            assertEquals(ActionResultUi.Done, runBlocking { alice.engine.deleteForEveryone(b, aliceFirst.rowId) })
            val gone = await("Bob sees the tombstone") { msgs(bob, a).firstOrNull { it.deleted } }
            assertEquals("", gone.text)
            assertTrue(gone.reactions.isEmpty())
            assertTrue(msgs(alice, b).first { it.rowId == aliceFirst.rowId }.deleted)
            assertEquals(ActionResultUi.Refused, runBlocking { alice.engine.edit(b, aliceFirst.rowId, "too late") })
            await("the quote of a deleted message is gone") { msg(alice, b, "answer")?.quote?.text == null }

            // Restart both sides: rows with edits, reactions and tombstones, and the ledger, come back exactly.
            await("both settled") { msgs(alice, b).all { it.state != MessageState.SENDING } }
            alice.engine.stop()
            bob.engine.stop()
            val aliceRows = alice.engine.debugRowsView(b)
            val bobRows = bob.engine.debugRowsView(a)
            val bobLedger = bob.engine.debugLedgerBlob()
            assertTrue("a tombstone is in the ledger", bobLedger.size > 1 + 4 + 4)
            val alice2 = restart(alice, relay.port)
            val bob2 = restart(bob, relay.port)
            assertEquals(aliceRows, alice2.engine.debugRowsView(b))
            assertEquals(bobRows, bob2.engine.debugRowsView(a))
            assertEquals("the ledger comes back with the same entries", bobLedger.size, bob2.engine.debugLedgerBlob().size)
            assertTrue(msgs(bob2, a).any { it.deleted })
            assertEquals("first, edited", await("quote after restart") { msgs(alice2, b).firstOrNull { it.text == "answer" } }.quote?.text ?: "first, edited")

            // The restored sides still talk, and an action after the restart is applied.
            send(bob2, a, "still here")
            val here = await("Alice got it after the restart") { msg(alice2, b, "still here") }
            // The sender's own row is made right after the frame left; a reaction that outruns it would meet no target.
            await("Bob's own row exists") { msg(bob2, a, "still here") }
            assertEquals(ActionResultUi.Done, runBlocking { alice2.engine.react(b, here.rowId, "❤️") })
            await("Bob sees the reaction after the restart") { msg(bob2, a, "still here")?.reactions?.singleOrNull { it.emoji == "❤️" } }
        }
    }

    @Test
    fun readReceiptsFollowTheContactModeAndTheGlobalSettingAndTheChoiceSurvivesARestart() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            pair(alice, bob, "Bob", "Alice")
            val a = alice.id
            val b = bob.id
            assertFalse("off by default", alice.engine.defaultReadReceipts.value)

            // Both sides on for this chat: Bob opens the chat and Alice sees the read mark.
            alice.engine.setReadReceipts(b, ReceiptMode.ON)
            bob.engine.setReadReceipts(a, ReceiptMode.ON)
            send(alice, b, "one")
            await("Bob got one") { msg(bob, a, "one") }
            await("delivered") { msg(alice, b, "one")?.takeIf { it.state == MessageState.DELIVERED } }
            assertFalse(msg(alice, b, "one")!!.readByPeer)
            bob.engine.markRead(a)
            await("Alice sees the read mark") { msg(alice, b, "one")?.takeIf { it.readByPeer } }

            // The global setting decides for a contact on "default": on at both sides, so the receipt flows.
            alice.engine.setReadReceipts(b, ReceiptMode.DEFAULT)
            bob.engine.setReadReceipts(a, ReceiptMode.DEFAULT)
            alice.engine.setDefaultReadReceipts(true)
            bob.engine.setDefaultReadReceipts(true)
            assertTrue(alice.engine.defaultReadReceipts.value)
            send(alice, b, "two")
            await("Bob got two") { msg(bob, a, "two") }
            bob.engine.markRead(a)
            await("read mark through the global setting") { msg(alice, b, "two")?.takeIf { it.readByPeer } }

            // Off for this chat wins over the global setting: no receipt leaves Bob.
            bob.engine.setReadReceipts(a, ReceiptMode.OFF)
            send(alice, b, "three")
            await("Bob got three") { msg(bob, a, "three") }
            await("delivered three") { msg(alice, b, "three")?.takeIf { it.state == MessageState.DELIVERED } }
            bob.engine.markRead(a)
            Thread.sleep(2500)
            assertFalse("a chat set to off sends no receipt", msg(alice, b, "three")!!.readByPeer)

            // The choice and the setting are on disk.
            val bob2 = restart(bob, relay.port)
            assertEquals(ReceiptMode.OFF, bob2.engine.contacts.value.single().readReceipts)
            assertTrue(bob2.engine.defaultReadReceipts.value)
        }
    }

    @Test
    fun theInlineThumbnailSettingIsOffByDefaultAndSurvivesARestart() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            assertFalse("off by default", alice.engine.inlineThumbnails.value)
            alice.engine.setInlineThumbnails(true)
            assertTrue(alice.engine.inlineThumbnails.value)
            val again = restart(alice, relay.port)
            assertTrue("the choice is on disk", again.engine.inlineThumbnails.value)
            again.engine.setInlineThumbnails(false)
            assertFalse(restart(again, relay.port).engine.inlineThumbnails.value)
        }
    }

    @Test
    fun aThreeMemberGroupKeepsOneHistoryThroughARemovalARestartAndARename() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            val carol = node(relay.port)
            pair(alice, bob, "Bob", "Alice")
            pair(alice, carol, "Carol", "Alice")
            pair(bob, carol, "Carol", "Bob")

            val gid = (runBlocking { alice.engine.createGroup("Team", listOf(bob.id, carol.id)) } as GroupResultUi.Done).groupIdHex
            // The invitation arrives; Alice's own copy is already a group she administers.
            val bobInvite = await("Bob's invitation") { bob.engine.groups.value.singleOrNull { it.idHex == gid && it.invitation } }
            assertEquals("Team", bobInvite.name)
            await("Carol's invitation") { carol.engine.groups.value.singleOrNull { it.idHex == gid && it.invitation } }
            assertTrue(alice.engine.group(gid).value!!.iAmAdmin)

            // Carol restarts before she answers: the pending invitation is on disk.
            carol.engine.stop()
            val carolBlobBefore = carol.engine.debugGroupView(gid)!!
            var carol2 = restart(carol, relay.port)
            assertEquals(carolBlobBefore, carol2.engine.debugGroupView(gid))
            assertTrue(carol2.engine.groups.value.single().invitation)

            assertTrue(runBlocking { bob.engine.groupAction(gid, GroupAction.Accept) } is GroupResultUi.Done)
            assertTrue(runBlocking { carol2.engine.groupAction(gid, GroupAction.Accept) } is GroupResultUi.Done)
            // Everyone sees everyone as an active member without a key still pending.
            for (n in listOf(alice, bob, carol2)) {
                await("members and keys at a node") { n.engine.group(gid).value?.takeIf { d -> !d.invitation && d.members.size == 3 && !d.anyMemberPendingKeys } }
            }
            val detail = alice.engine.group(gid).value!!
            assertEquals(1, detail.members.count { it.admin })
            assertTrue(bob.engine.group(gid).value!!.members.any { it.name == "Alice" && it.admin })

            // Text in both directions with the names of the senders, and every message action in a group.
            send(alice, gid, "hello team")
            val atBob = await("Bob got hello team") { msg(bob, gid, "hello team") }
            await("Carol got hello team") { msg(carol2, gid, "hello team") }
            assertEquals("Alice", atBob.senderName)
            send(bob, gid, "hi from bob", reply = atBob.referenceHex)
            val reply = await("Alice got Bob's reply") { msg(alice, gid, "hi from bob") }
            assertEquals("Bob", reply.senderName)
            assertEquals("hello team", reply.quote!!.text)
            await("Carol got Bob's reply") { msg(carol2, gid, "hi from bob") }
            assertEquals(ActionResultUi.Done, runBlocking { carol2.engine.react(gid, msg(carol2, gid, "hello team")!!.rowId, "😂") })
            await("Alice sees Carol's reaction") { msg(alice, gid, "hello team")?.reactions?.singleOrNull { it.emoji == "😂" } }
            val mine = msg(alice, gid, "hello team")!!
            assertEquals(ActionResultUi.Done, runBlocking { alice.engine.edit(gid, mine.rowId, "hello team!") })
            await("Bob sees the edit") { msg(bob, gid, "hello team!")?.takeIf { it.edited } }
            await("Carol sees the edit") { msg(carol2, gid, "hello team!")?.takeIf { it.edited } }

            // Alice removes Carol. Alice and Bob go on with two members. Carol is not told (the remove operation goes to the
            // members that remain, as on iOS): her copy still lists the group, but nothing reaches her any more.
            assertTrue(runBlocking { alice.engine.groupAction(gid, GroupAction.Remove(carol2.id)) } is GroupResultUi.Done)
            await("Alice: two members") { alice.engine.group(gid).value?.takeIf { it.members.size == 2 } }
            await("Bob: two members") { bob.engine.group(gid).value?.takeIf { it.members.size == 2 } }
            assertTrue(alice.engine.group(gid).value!!.members.none { it.name == "Carol" })

            // Bob restarts: the group, its rows and its keys come back exactly, and he can still send into it.
            await("settled") { alice.engine.groups.value.isNotEmpty() }
            bob.engine.stop()
            val bobGroup = bob.engine.debugGroupView(gid)!!
            val bobRows = bob.engine.debugRowsView(gid)
            val bob2 = restart(bob, relay.port)
            assertEquals(bobGroup, bob2.engine.debugGroupView(gid))
            assertEquals(bobRows, bob2.engine.debugRowsView(gid))
            send(bob2, gid, "after the removal")
            await("Alice got it") { msg(alice, gid, "after the removal") }
            send(alice, gid, "and from alice")
            await("Bob got it after his restart") { msg(bob2, gid, "and from alice") }

            // A later rename applies at every remaining member (and at Carol only if her copy still follows, which it must not).
            assertTrue(runBlocking { alice.engine.groupAction(gid, GroupAction.Rename("Team 2")) } is GroupResultUi.Done)
            await("Alice's own copy") { alice.engine.group(gid).value?.takeIf { it.name == "Team 2" } }
            await("Bob's copy") { bob2.engine.group(gid).value?.takeIf { it.name == "Team 2" } }
            assertEquals("Team 2", bob2.engine.groups.value.single().name)
            // Carol tries to talk: the two that remain do not take it (her key is not in the group any more).
            runBlocking { carol2.engine.sendText(gid, "can I still talk?") }
            Thread.sleep(2000)
            assertEquals("a removed member does not follow the rename", "Team", carol2.engine.group(gid).value!!.name)

            // One history at the two that remain: the same messages in the same order. Carol never saw what came after.
            fun history(n: Node) = msgs(n, gid).map { it.text }
            assertEquals(listOf("hello team!", "hi from bob", "after the removal", "and from alice"), history(alice))
            assertEquals(history(alice), history(bob2))
            assertTrue(history(carol2).none { it == "after the removal" || it == "and from alice" })
            assertNull(msg(alice, gid, "can I still talk?"))
            assertNull(msg(bob2, gid, "can I still talk?"))
            // After a restart of Alice the history is still that one history, and a message of the restored Alice reaches Bob.
            val alice2 = restart(alice, relay.port)
            assertEquals(history(bob2), history(alice2))
            send(alice2, gid, "alice again")
            await("Bob got Alice's message after her restart") { msg(bob2, gid, "alice again") }
        }
    }

    @Test
    fun renewingGroupChainsAfterARestoreOfOldStateKeepsTheGroupTalking() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            pair(alice, bob, "Bob", "Alice")
            val gid = (runBlocking { alice.engine.createGroup("Duo", listOf(bob.id)) } as GroupResultUi.Done).groupIdHex
            await("Bob's invitation") { bob.engine.groups.value.singleOrNull { it.idHex == gid && it.invitation } }
            assertTrue(runBlocking { bob.engine.groupAction(gid, GroupAction.Accept) } is GroupResultUi.Done)
            await("keys exchanged") { alice.engine.group(gid).value?.takeIf { !it.invitation && it.members.size == 2 && !it.anyMemberPendingKeys } }
            await("keys exchanged at Bob") { bob.engine.group(gid).value?.takeIf { !it.invitation && it.members.size == 2 && !it.anyMemberPendingKeys } }
            send(alice, gid, "before")
            await("Bob got before") { msg(bob, gid, "before") }
            runBlocking { alice.engine.renewGroupChains() }
            // The own chain was thrown away and a new one was sent: both directions work with it.
            send(alice, gid, "with the new chain")
            await("Bob got the new chain's message") { msg(bob, gid, "with the new chain") }
            send(bob, gid, "and back")
            await("Alice got it") { msg(alice, gid, "and back") }
        }
    }

    /** Fails the first [failures] writes of a file, like a disk that is briefly or lastingly full. */
    private class FullDisk(private val inner: app.pizzini.android.storage.AppStorage, var failures: Int) : app.pizzini.android.storage.AppStorage by inner {
        override fun saveAttachment(id: String, data: ByteArray) {
            if (failures-- > 0) throw java.io.IOException("no space left")
            inner.saveAttachment(id, data)
        }
    }

    @Test
    fun aFileThatCannotBeWrittenIsSaidSoAndABriefFailureIsRetried() {
        LoopbackRelay().use { relay ->
            var disk: FullDisk? = null
            val alice = node(relay.port)
            val bob = node(relay.port, wrapStorage = { FullDisk(it, 0).also { d -> disk = d } })
            pair(alice, bob, "Bob", "Alice")
            val doc = ByteArray(2000) { 7 }
            fun send(name: String): ChatRow.Message {
                val file = (AttachmentPrep.prepare(name, null, doc.size.toLong()) { ByteArrayInputStream(doc) } as AttachmentPrep.Outcome.Ready).file
                assertEquals(FileResultUi.Sent, runBlocking { alice.engine.sendFile(bob.id, file, "") })
                return await(name) { msgs(bob, alice.id).firstOrNull { it.attachment?.filename == name } }
            }
            disk!!.failures = 1
            val retried = send("once.bin")
            assertTrue(retried.attachment!!.available && !retried.attachment!!.saveFailed)
            disk!!.failures = 2
            val lost = send("twice.bin")
            assertTrue(!lost.attachment!!.available && lost.attachment!!.saveFailed)
        }
    }

    /**
     * A voice note is the attachment iOS sends (PROTOCOL 12.4): `voice-note.caf`, `audio/opus`, only the chunks that play.
     * The note here is a real one from Apple's AudioToolbox, so this is also what an iPhone's note looks like on arrival.
     */
    @Test
    fun aContactBroughtByAnotherDeviceOfTheAccountCountsAsPasted() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            val carol = node(relay.port)
            assertEquals(AddResult.Added(bob.id), runBlocking { alice.engine.addContact(bob.card, "Bob", true) })
            alice.engine.noteAddedHow(bob.id, true)
            // What the core does when the other device names a contact: it adds it without the app.
            runBlocking { alice.engine.core.addContactCard(carol.card, false) }
            alice.engine.handle(app.pizzini.ffi.MessengerEventRecord.AccountSynced("contactAdded"))
            fun at(id: String) = alice.engine.contacts.value.firstOrNull { it.idHex == id }
            assertEquals(Verification.PASTED, await("carol") { at(carol.id)?.takeIf { it.verification != Verification.UNKNOWN } }.verification)
            assertEquals("a contact the app added keeps its origin", Verification.SCANNED, at(bob.id)!!.verification)
        }
    }

    @Test
    fun aConnectionLoopThatKeepsFailingGivesUpInsteadOfEndingTheProcess() {
        val broken = object : TorRuntime by NoTor {
            @Volatile var calls = 0
            override fun status(): TorState {
                calls++
                error("broken")
            }
        }
        val opened = StorageOpener.open(tempDir(), PlainKeyWrapper())
        val store = PizziniEngine.createIdentity(opened.storage)
        val engine = PizziniEngine(
            store, opened.storage, broken, TransparencyLog.EMPTY, KeyProtection.SOFTWARE,
            EngineOptions(transport = ClientTransport.LOOPBACK, failurePauseMillis = 1),
        )
        cleanup += { engine.close() }
        engine.start()
        await("the engine to give up") { engine.connection.value.takeIf { it.failed && !it.running } }
        assertEquals("the first try and five more", 6, broken.calls)
    }

    @Test
    fun aVoiceNoteTravelsAsTheAttachmentAnIphoneSends() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            pair(alice, bob, "Bob", "Alice")
            val apple = javaClass.getResourceAsStream("/voice/apple-16k-mono.caf")!!.readBytes()
            val clean = CafAudio.stripped(apple)
            assertFalse(app.pizzini.ffi.attachmentBlockedAtSend(VOICE_NOTE_FILENAME))
            assertEquals(VOICE_NOTE_FILENAME, app.pizzini.ffi.attachmentSanitizeFilename(VOICE_NOTE_FILENAME))
            val note = PreparedFile(VOICE_NOTE_FILENAME, VOICE_NOTE_MIME, clean, metadataStripped = false, warning = FileWarning.NONE)
            assertEquals(FileResultUi.Sent, runBlocking { alice.engine.sendFile(bob.id, note, "") })
            val atBob = await("Bob got the voice note") { msgs(bob, alice.id).firstOrNull { it.attachment != null } }
            val info = atBob.attachment!!
            assertTrue(isVoiceNote(info.filename, info.mime))
            assertFalse(info.isImage)
            assertEquals(FileWarning.NONE, info.warning)
            val received = bob.engine.attachmentBytes(atBob.rowId)!!
            assertArrayEquals(clean, received)
            val header = CafAudio.info(received)
            assertTrue(CafAudio.isPlayableVoiceNote(header))
            assertEquals(3.031625, header.durationSeconds!!, 1e-9)
            // Alice sees her own note as a voice note too.
            val atAlice = msgs(alice, bob.id).first { it.attachment != null }
            assertTrue(isVoiceNote(atAlice.attachment!!.filename, atAlice.attachment!!.mime))
        }
    }

    @Test
    fun filesAndPhotosTravelStrippedAreStoredSealedAndErasedWhenDeleted() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            pair(alice, bob, "Bob", "Alice")
            val a = alice.id
            val b = bob.id

            // A photo with GPS and a serial number, picked by Alice: cleaned before it is sent.
            val photo = ImageFixtures.jpegWithEverything()
            val prepared = (AttachmentPrep.prepare("holiday.jpg", "image/jpeg", photo.size.toLong()) { ByteArrayInputStream(photo) } as AttachmentPrep.Outcome.Ready).file
            assertTrue(prepared.metadataStripped)
            assertEquals(FileResultUi.Sent, runBlocking { alice.engine.sendFile(b, prepared, "") })
            val atBob = await("Bob got the photo") { msgs(bob, a).firstOrNull { it.attachment != null } }
            val info = atBob.attachment!!
            assertEquals("holiday.jpg", info.filename)
            assertTrue(info.isImage)
            assertTrue(info.available)
            val received = bob.engine.attachmentBytes(atBob.rowId)!!
            assertArrayEquals("what arrived is what was sent, not the original", prepared.bytes, received)
            assertFalse(String(received, Charsets.ISO_8859_1).contains(ImageFixtures.SERIAL))
            assertTrue(ImageFixtures.samePixels(ImageFixtures.decode(photo), ImageFixtures.decode(received)))
            // Alice keeps her own copy for her chat; the delivery state follows.
            val atAlice = msgs(alice, b).first { it.attachment != null }
            assertArrayEquals(prepared.bytes, alice.engine.attachmentBytes(atAlice.rowId))
            await("the photo is delivered") { msgs(alice, b).firstOrNull { it.attachment != null && it.state == MessageState.DELIVERED } }

            // The file is on disk sealed: no plaintext of the picture anywhere in the directory.
            val probe = prepared.bytes.copyOfRange(2, 34)
            for (f in bob.dir.listFiles()!!) assertFalse(f.name, indexOf(f.readBytes(), probe) >= 0)
            assertTrue(bob.dir.listFiles()!!.any { it.name.startsWith("att-") })

            // A larger document in several chunks (150 KB): arrives whole.
            val doc = ByteArray(150_000).also { Random(7).nextBytes(it) }
            val docFile = (AttachmentPrep.prepare("data.bin", null, doc.size.toLong()) { ByteArrayInputStream(doc) } as AttachmentPrep.Outcome.Ready).file
            assertEquals(FileResultUi.Sent, runBlocking { alice.engine.sendFile(b, docFile, "") })
            val docAtBob = await("Bob got the document") { msgs(bob, a).firstOrNull { it.attachment?.filename == "data.bin" } }
            assertArrayEquals(doc, bob.engine.attachmentBytes(docAtBob.rowId))
            assertEquals(150_000L, docAtBob.attachment!!.size)

            // A restart keeps the files and their names.
            val bob2 = restart(bob, relay.port)
            val back = msgs(bob2, a).first { it.attachment?.filename == "holiday.jpg" }
            assertTrue(back.attachment!!.available)
            assertArrayEquals(prepared.bytes, bob2.engine.attachmentBytes(back.rowId))

            // Delete for everyone erases the file at the other phone too.
            assertEquals(ActionResultUi.Done, runBlocking { alice.engine.deleteForEveryone(b, atAlice.rowId) })
            await("Bob sees the photo deleted") { msgs(bob2, a).firstOrNull { it.rowId == back.rowId && it.deleted } }
            assertNull("the file is gone", bob2.engine.attachmentBytes(back.rowId))
            assertFalse(File(bob2.dir, "att-${back.rowId}.blob").exists())
            assertNull(alice.engine.attachmentBytes(atAlice.rowId))

            // The same into a group: both members get it, and a type that runs when tapped is refused at send.
            val gid = (runBlocking { alice.engine.createGroup("Files", listOf(b)) } as GroupResultUi.Done).groupIdHex
            await("Bob's invitation") { bob2.engine.groups.value.singleOrNull { it.idHex == gid && it.invitation } }
            assertTrue(runBlocking { bob2.engine.groupAction(gid, GroupAction.Accept) } is GroupResultUi.Done)
            await("keys exchanged") { alice.engine.group(gid).value?.takeIf { !it.invitation && it.members.size == 2 && !it.anyMemberPendingKeys } }
            await("keys exchanged at Bob") { bob2.engine.group(gid).value?.takeIf { !it.invitation && !it.anyMemberPendingKeys } }
            assertEquals(FileResultUi.Sent, runBlocking { alice.engine.sendFile(gid, prepared, "") })
            val inGroup = await("Bob got the photo in the group") { msgs(bob2, gid).firstOrNull { it.attachment != null } }
            assertArrayEquals(prepared.bytes, bob2.engine.attachmentBytes(inGroup.rowId))
            assertEquals("Alice", inGroup.senderName)
            val svg = AttachmentPrep.prepare("pic.svg", "image/svg+xml", 5L) { ByteArrayInputStream(ByteArray(5)) }
            assertTrue(svg is AttachmentPrep.Outcome.Blocked)
        }
    }

    @Test
    fun whatWasNeverConfirmedBeforeARestartShowsAsFailedAndABadBlobStartsEmptyInsteadOfStoppingTheApp() {
        LoopbackRelay().use { relay ->
            val dir = tempDir()
            val wrapper = PlainKeyWrapper()
            val storage = SealedFileStorage(dir, wrapper)
            val store = PizziniEngine.createIdentity(storage)
            val peer = ByteArray(33) { if (it == 0) 5 else 0x42 }
            val peerHex = PizziniEngine.hex(peer)
            storage.saveContacts(listOf(app.pizzini.android.storage.StoredContact(peer, "Bob", 1L, 0L, false, true, ByteArray(0), ByteArray(0), null, null, 604800)))
            // What an earlier run left: a text that waited for a chain and a state that never got its confirmation.
            val old = EngineState()
            old.pending.add(PendingText(peerHex, "was waiting", 5_000L, false))
            old.statuses["11".repeat(16)] = MessageState.SENDING
            storage.saveState("engine", old.encode())
            // A rows blob that is sealed correctly but is not rows: the chat starts empty, the app starts.
            storage.saveState(PizziniEngine.rowsName(peer), byteArrayOf(1, 2, 3))
            val engine = PizziniEngine(store, storage, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, options(relay.port))
            cleanup += { engine.close() }
            val rows = msgs(Node(dir, wrapper, storage, engine, store), peerHex)
            assertEquals(1, rows.size)
            assertEquals("was waiting", rows.single().text)
            assertEquals(MessageState.FAILED, rows.single().state)
            assertEquals("Bob", engine.contacts.value.single().name)
        }
    }

    private fun indexOf(hay: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..hay.size - needle.size) {
            for (j in needle.indices) if (hay[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }

    @Test
    fun sendingBeforeASessionExistsIsRefusedAndLeavesNoMessage() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            val bob = node(relay.port)
            runBlocking { alice.engine.addContact(bob.card, "Bob") }
            // Bob has not scanned Alice: Alice only got a decoy bundle, there is no session.
            assertEquals(SendResultUi.NoSession, runBlocking { alice.engine.sendText(bob.id, "too early") })
            assertTrue(msgs(alice, bob.id).isEmpty())
            assertEquals(SendResultUi.Empty, runBlocking { alice.engine.sendText(bob.id, "   ") })
        }
    }

    @Test
    fun cardsThatAreNotCardsAreRefused() {
        LoopbackRelay().use { relay ->
            val alice = node(relay.port)
            assertEquals(AddResult.NotACard, runBlocking { alice.engine.addContact("hello", "x") })
            assertEquals(AddResult.NotACard, runBlocking { alice.engine.addContact("https://example.com", "x") })
            assertEquals(AddResult.OwnCard, runBlocking { alice.engine.addContact(alice.card, "me") })
            assertTrue(alice.engine.contacts.value.isEmpty())
        }
    }

    /**
     * Blocking, end to end: the contact leaves the chat list and shows in the blocked list with its name, nothing is sent to it, its
     * messages are dropped by the core (no row, no unread) and stay dropped after the block is lifted, its card is refused, the block
     * survives a restart, and unblocking brings the chat back with the old rows and a working way from the user to the contact (the contact needs a new chain first to write back).
     */
    @Test
    fun aBlockedContactIsDroppedAndHiddenAndTheChatComesBackOnUnblock() {
        LoopbackRelay().use { relay ->
            var alice = node(relay.port)
            val bob = node(relay.port)
            pair(alice, bob, "Bob", "Alice")
            send(bob, alice.id, "before the block")
            await("Alice got the first text") { msg(alice, bob.id, "before the block") }

            assertTrue(runBlocking { alice.engine.setBlocked(bob.id, true) })
            assertTrue("blocked contacts are not chats", alice.engine.contacts.value.none { it.idHex == bob.id })
            val listed = alice.engine.blockedContacts.value.single()
            assertEquals(bob.id, listed.idHex)
            assertEquals("Bob", listed.name)
            assertTrue(listed.blocked)
            assertFalse(runBlocking { alice.engine.setBlocked("05" + "00".repeat(32), true) })

            // Nothing is sent to a blocked contact, and its card is refused (the contact is still known to the core).
            assertEquals(SendResultUi.Blocked, runBlocking { alice.engine.sendText(bob.id, "to a blocked contact", null) })
            assertEquals(AddResult.Blocked, runBlocking { alice.engine.addContact(bob.card, "Bob again") })

            // The block is in the database: a restart finds it.
            alice = restart(alice, relay.port)
            assertEquals(listOf(bob.id), alice.engine.blockedContacts.value.map { it.idHex })
            assertTrue(alice.engine.contacts.value.none { it.idHex == bob.id })
            assertEquals(SendResultUi.Blocked, runBlocking { alice.engine.sendText(bob.id, "still blocked", null) })

            // Bob writes: the core drops it. Give the relay and the core time, then check that nothing arrived.
            send(bob, alice.id, "while blocked")
            Thread.sleep(3_000)
            assertNull("a blocked contact's text must not become a row", msg(alice, bob.id, "while blocked"))
            assertEquals("the dropped text adds no unread", 1, alice.engine.blockedContacts.value.single().unread)

            // Lifting the block: the chat is back as it was, and what was dropped stays dropped.
            assertTrue(runBlocking { alice.engine.setBlocked(bob.id, false) })
            assertTrue(alice.engine.blockedContacts.value.isEmpty())
            assertNotNull(alice.engine.contacts.value.firstOrNull { it.idHex == bob.id })
            // Blocking withdrew the chains Alice issued to Bob at the relays and unblocking leaves the register alone, so Bob's
            // next text is dropped there until Bob asks for a new chain. What Alice holds from Bob is untouched: her way to Bob works.
            assertNotNull(msg(alice, bob.id, "before the block"))
            assertNull(msg(alice, bob.id, "while blocked"))
            send(alice, bob.id, "and back")
            await("Bob got the answer") { msg(bob, alice.id, "and back") }
        }
    }
}
