package app.pizzini.core

import app.pizzini.ffi.ClientOptions
import app.pizzini.ffi.ClientTransport
import app.pizzini.ffi.MessengerEventRecord
import app.pizzini.ffi.MessengerListener
import app.pizzini.ffi.PizziniException
import app.pizzini.ffi.PizziniMessenger
import app.pizzini.ffi.PizziniStore
import app.pizzini.ffi.RelayDescriptorRecord
import app.pizzini.ffi.RowRecord
import app.pizzini.ffi.StatePersister
import app.pizzini.ffi.contactCardEncode
import app.pizzini.ffi.defaultClientTiming
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.ServerSocket
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Stage 2 of the shared Rust client core through UniFFI, against a real `pizzini-relay` on a loopback port: a three
 * member group with a membership change, every message action in a group and one to one, and attachments. Each peer's
 * events are collected, and every receipt is confirmed by a helper thread (the role of the host app).
 */
class PizziniGroupsTest {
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
        val all = CopyOnWriteArrayList<MessengerEventRecord>()
        val inbox = LinkedBlockingQueue<MessengerEventRecord>()
        override fun onEvent(event: MessengerEventRecord) {
            all.add(event)
            inbox.add(event)
        }
    }

    private class Saved : StatePersister {
        override fun saveSnapshot(snapshot: ByteArray): Boolean = snapshot.isNotEmpty()
    }

    private class Peer(val store: PizziniStore, val m: PizziniMessenger, val events: Events) {
        val id: ByteArray = store.identityPublic()
        fun rows(scope: ByteArray): List<RowRecord> = m.rows(scope)
        fun hasText(scope: ByteArray, text: String) = rows(scope).any { it.kind == "text" && !it.deleted && it.text == text }
    }

    private fun peer(port: Int): Peer {
        val store = PizziniStore.create()
        cleanup += { store.close() }
        val events = Events()
        val timing = defaultClientTiming().copy(coverIntervalMs = 500UL, dialRetries = 0u, backoffFloorMs = 100UL, backoffCeilingMs = 500UL)
        val m = PizziniMessenger(
            store,
            ClientOptions(
                relays = listOf(RelayDescriptorRecord("local", "127.0.0.1", port.toUShort())),
                deviceId = 1u,
                helloVersion = 3u,
                transport = ClientTransport.LOOPBACK,
                timing = timing,
            ),
            Saved(),
            events,
        )
        cleanup += { m.shutdown(); m.close() }
        m.setGroupFanoutJitterMs(0UL)
        m.connect()
        val t = System.nanoTime() + TimeUnit.SECONDS.toNanos(20)
        while (m.connectedRelays() < 1u) {
            assertTrue("relay did not connect", System.nanoTime() < t)
            Thread.sleep(20)
        }
        // The registration barrier: a STATUS answer proves the relay registered this connection.
        runBlocking { m.requestRelayStatus() }
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
        while (events.all.none { it is MessengerEventRecord.RelayStatus }) {
            assertTrue("no relay status", System.nanoTime() < deadline)
            Thread.sleep(20)
        }
        // The host role: confirm every receipt that needs it.
        Thread {
            while (true) {
                val ev = events.inbox.poll(200, TimeUnit.MILLISECONDS) ?: continue
                if (ev is MessengerEventRecord.Received && ev.needsAck) {
                    runCatching { runBlocking { m.confirmReceived(ev.receipt) } }
                }
            }
        }.apply { isDaemon = true }.start()
        return Peer(store, m, events).also { peers += it }
    }

    private fun card(p: Peer): String = contactCardEncode(p.id, p.store.ownListFingerprint() ?: ByteArray(0), false)

    private fun until(seconds: Long, what: String, cond: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds)
        while (!cond()) {
            // On a timeout, say what each peer's core reported last: the CI runner is slower than a Mac and a
            // wait that never ends there is otherwise a bare "timed out" (2026-12-03, reaction in
            // oneToOneActionsAndAttachments). Event texts carry ids and kinds, no message content beyond the
            // test strings.
            if (System.nanoTime() >= deadline) {
                val dump = peers.mapIndexed { i, p ->
                    "peer $i: " + p.events.all.takeLast(15).joinToString(" | ") { it.toString().take(200) }
                }.joinToString("\n")
                throw AssertionError("timed out: $what\n$dump")
            }
            Thread.sleep(25)
        }
    }

    private val peers = CopyOnWriteArrayList<Peer>()

    private fun pair(a: Peer, b: Peer) {
        runBlocking {
            b.m.addContactCard(card(a), false)
            a.m.addContactCard(card(b), false)
        }
        until(90, "chains") {
            a.m.contacts().any { it.identity.contentEquals(b.id) && it.sessionEstablished && it.hasChain } &&
                b.m.contacts().any { it.identity.contentEquals(a.id) && it.sessionEstablished && it.hasChain }
        }
    }

    private fun trio(): Triple<Peer, Peer, Peer> {
        val port = startRelay()
        val a = peer(port)
        val b = peer(port)
        val c = peer(port)
        pair(a, b)
        pair(a, c)
        pair(b, c)
        return Triple(a, b, c)
    }

    private fun everyoneHoldsChains(gid: ByteArray, vararg ps: Peer) = ps.all { p ->
        val g = p.m.group(gid)
        g != null && g.members.filter { it.status == "active" }.size == ps.size && p.m.group(gid)!!.hasOwnChain &&
            g.members.none { it.status == "pending_keys" }
    }

    @Test
    fun threeMemberGroupMembershipChangeAndEveryAction() {
        val (a, b, c) = trio()
        val gid = runBlocking { a.m.createGroup("  Pizza club ", listOf(b.id)) }
        until(30, "B sees the invitation") { b.m.group(gid)?.pendingInvitation == true }
        assertEquals("Pizza club", b.m.group(gid)!!.displayName)
        runBlocking { b.m.acceptGroupInvitation(gid) }
        until(30, "A and B hold each other's chains") { everyoneHoldsChains(gid, a, b) }
        runBlocking { a.m.sendGroupText(gid, "hello group", ByteArray(0)) }
        until(30, "B reads") { b.hasText(gid, "hello group") }

        // Membership change: C joins later and reads nothing from before.
        runBlocking { a.m.inviteToGroup(gid, c.id) }
        until(30, "C sees the invitation") { c.m.group(gid)?.pendingInvitation == true }
        runBlocking { c.m.acceptGroupInvitation(gid) }
        until(60, "everyone holds chains") { everyoneHoldsChains(gid, a, b, c) }
        runBlocking { c.m.sendGroupText(gid, "carol here", ByteArray(0)) }
        until(30, "A and B read Carol") { a.hasText(gid, "carol here") && b.hasText(gid, "carol here") }
        assertFalse(c.hasText(gid, "hello group"))

        // Reply, edit, reaction, delete for everyone.
        val sent = runBlocking { b.m.sendGroupText(gid, "original", ByteArray(0)) }
        until(30, "A and C read it") { a.hasText(gid, "original") && c.hasText(gid, "original") }
        assertArrayEquals(sent.referenceId, a.rows(gid).first { it.text == "original" }.referenceId)
        runBlocking { a.m.sendReply(gid, sent.referenceId, "a reply") }
        until(30, "B reads the reply") { b.rows(gid).any { it.text == "a reply" && it.replyTo?.contentEquals(sent.referenceId) == true } }
        val ownRow = b.rows(gid).first { it.fromMe && it.text == "original" }.id
        runBlocking { b.m.sendEdit(gid, ownRow, "edited") }
        until(30, "edit arrives") { a.hasText(gid, "edited") && c.hasText(gid, "edited") }
        runBlocking { a.m.sendReaction(gid, a.rows(gid).first { it.text == "edited" }.id, "👍") }
        until(30, "reaction at C") { c.rows(gid).any { it.text == "edited" && it.reactions.size == 1 } }
        assertThrows(PizziniException::class.java) { runBlocking { a.m.sendEdit(gid, a.rows(gid).first { it.text == "edited" }.id, "forged") } }
        runBlocking { b.m.sendDelete(gid, ownRow) }
        until(30, "tombstones") { listOf(a, c).all { p -> p.rows(gid).any { it.deleted && it.text.isEmpty() } } }

        // Removing C: C reads nothing afterwards; an admin renames, a member may not.
        runBlocking { a.m.removeFromGroup(gid, c.id) }
        until(30, "B applied the removal") { b.m.group(gid)?.members?.count { it.status == "active" } == 2 }
        runBlocking { a.m.sendGroupText(gid, "after removal", ByteArray(0)) }
        until(30, "B reads") { b.hasText(gid, "after removal") }
        Thread.sleep(800)
        assertFalse(c.hasText(gid, "after removal"))
        runBlocking { a.m.renameGroup(gid, "Renamed") }
        until(30, "B sees the new name") { b.m.group(gid)?.displayName == "Renamed" }
        assertThrows(PizziniException::class.java) { runBlocking { b.m.renameGroup(gid, "Nope") } }
    }

    @Test
    fun oneToOneActionsAndAttachments() {
        val port = startRelay()
        val a = peer(port)
        val b = peer(port)
        pair(a, b)
        runBlocking { a.m.sendText(b.id, "first") }
        until(30, "B reads") { b.hasText(a.id, "first") }
        val mine = a.rows(b.id).first { it.text == "first" }
        runBlocking { a.m.sendEdit(b.id, mine.id, "first, edited") }
        until(30, "edit") { b.hasText(a.id, "first, edited") }
        runBlocking { b.m.sendReaction(a.id, b.rows(a.id).first { it.text == "first, edited" }.id, "❤️") }
        until(30, "reaction") { a.rows(b.id).any { it.id == mine.id && it.reactions.size == 1 } }
        runBlocking { a.m.sendDelete(b.id, mine.id) }
        until(30, "delete") { b.rows(a.id).any { it.deleted } }

        val data = ByteArray(150_000) { (it % 251).toByte() }
        val sent = runBlocking { a.m.sendFile(b.id, "../x/notes.txt", "text/plain", data, "see") }
        assertEquals(3u, sent.chunks)
        assertEquals("xnotes.txt", sent.sanitizedFilename)
        until(60, "file") { b.events.all.any { it is MessengerEventRecord.AttachmentComplete } }
        val done = b.events.all.filterIsInstance<MessengerEventRecord.AttachmentComplete>().single()
        assertArrayEquals(data, done.data)
        assertEquals("xnotes.txt", done.filename)
        assertTrue(done.rowId != null)
        assertThrows(PizziniException::class.java) { runBlocking { a.m.sendFile(b.id, "x.mobileconfig", "", ByteArray(1), "") } }
    }

    @Test
    fun groupAttachment() {
        val (a, b, c) = trio()
        val gid = runBlocking { a.m.createGroup("Files", listOf(b.id, c.id)) }
        until(30, "invitations") { b.m.group(gid) != null && c.m.group(gid) != null }
        runBlocking {
            b.m.acceptGroupInvitation(gid)
            c.m.acceptGroupInvitation(gid)
        }
        until(60, "chains") { everyoneHoldsChains(gid, a, b, c) }
        val data = ByteArray(70_000) { (it % 249).toByte() }
        runBlocking { a.m.sendFile(gid, "photo.png", "image/png", data, "") }
        until(60, "both have the file") { listOf(b, c).all { p -> p.events.all.any { it is MessengerEventRecord.AttachmentComplete } } }
        for (p in listOf(b, c)) {
            val done = p.events.all.filterIsInstance<MessengerEventRecord.AttachmentComplete>().single()
            assertArrayEquals(data, done.data)
            assertArrayEquals(a.id, done.from)
        }
    }

    /**
     * The fork rule through the FFI (docs/PROTOCOL.md 13.3): two admins rename at the same epoch, both calls started together,
     * and every member ends on one epoch and one name; then a removal against a rename (the removal outranks), and an admin
     * resync of a group that is already in line changes nothing. A main device has no pending requests.
     */
    @Test
    fun twoAdminsAtTheSameEpochEndOnOneChain() {
        val (a, b, c) = trio()
        val gid = runBlocking { a.m.createGroup("Fork", listOf(b.id, c.id)) }
        until(30, "invitations") { b.m.group(gid)?.pendingInvitation == true && c.m.group(gid)?.pendingInvitation == true }
        runBlocking {
            b.m.acceptGroupInvitation(gid)
            c.m.acceptGroupInvitation(gid)
        }
        until(60, "chains") { everyoneHoldsChains(gid, a, b, c) }
        runBlocking { a.m.promoteToAdmin(gid, b.id) }
        until(30, "B is an admin everywhere") { listOf(a, b, c).all { p -> p.m.group(gid)?.members?.any { it.peerId.contentEquals(b.id) && it.admin } == true } }
        val start = a.m.group(gid)!!.epoch

        runBlocking {
            val x = async { a.m.renameGroup(gid, "from A") }
            val y = async { b.m.renameGroup(gid, "from B") }
            x.await()
            y.await()
        }
        until(60, "one epoch and one name") {
            val gs = listOf(a, b, c).map { it.m.group(gid)!! }
            gs.map { it.epoch }.toSet().size == 1 && gs.map { it.displayName }.toSet().size == 1 && gs[0].epoch > start
        }
        Thread.sleep(1500)
        val gs = listOf(a, b, c).map { it.m.group(gid)!! }
        assertEquals("still one chain", 1, gs.map { it.epoch }.toSet().size)
        assertEquals(1, gs.map { it.displayName }.toSet().size)
        assertTrue(gs[0].displayName == "from A" || gs[0].displayName == "from B")

        runBlocking {
            val x = async { a.m.removeFromGroup(gid, c.id) }
            val y = async { b.m.renameGroup(gid, "B survives") }
            x.await()
            y.await()
        }
        until(60, "the removal stands and the rename was signed again on top") {
            listOf(a, b).all { p ->
                val g = p.m.group(gid)!!
                g.displayName == "B survives" && g.members.first { it.peerId.contentEquals(c.id) }.status == "removed"
            } && a.m.group(gid)!!.epoch == b.m.group(gid)!!.epoch
        }

        val before = b.m.group(gid)!!.epoch
        runBlocking { a.m.resyncGroup(gid) }
        Thread.sleep(1000)
        assertEquals("a resync of a group in line changes nothing", before, b.m.group(gid)!!.epoch)
        assertTrue(a.m.pendingGroupRequests().isEmpty())
    }
}
