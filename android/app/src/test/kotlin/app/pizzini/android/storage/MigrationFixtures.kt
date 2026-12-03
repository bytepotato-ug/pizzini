package app.pizzini.android.storage

import app.pizzini.android.LoopbackRelay
import app.pizzini.android.PlainKeyWrapper
import app.pizzini.android.await
import app.pizzini.android.engine.AddResult
import app.pizzini.android.engine.ChatRow
import app.pizzini.android.engine.EngineOptions
import app.pizzini.android.engine.EngineState
import app.pizzini.android.engine.GroupAction
import app.pizzini.android.engine.GroupResultUi
import app.pizzini.android.engine.MessageState
import app.pizzini.android.engine.NoTor
import app.pizzini.android.engine.PendingText
import app.pizzini.android.engine.PizziniEngine
import app.pizzini.android.engine.SendResultUi
import app.pizzini.android.media.AttachmentPrep
import app.pizzini.android.media.ImageFixtures
import app.pizzini.android.security.KeyProtection
import app.pizzini.android.tempDir
import app.pizzini.android.trust.TransparencyLog
import app.pizzini.ffi.ClientTransport
import app.pizzini.ffi.RelayDescriptorRecord
import app.pizzini.ffi.defaultClientTiming
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** A crash at a chosen point of the import: an `Error`, which no `catch (Exception)` of the app code swallows. */
class SimulatedCrash(step: MigrationStep) : Error("simulated crash at $step")

fun engineOptions(port: Int, ackGate: (suspend () -> Unit)? = null) = EngineOptions(
    transport = ClientTransport.LOOPBACK,
    relays = listOf(RelayDescriptorRecord("local", "127.0.0.1", port.toUShort())),
    timing = defaultClientTiming().copy(coverIntervalMs = 500UL, dialRetries = 0u, backoffFloorMs = 100UL, backoffCeilingMs = 500UL),
    groupFanoutJitterMs = 20UL,
    ackGate = ackGate,
)

/** A running engine of a test with the storage it was opened on. */
class TestNode(val dir: File, val wrapper: PlainKeyWrapper, val opened: OpenedStorage, val engine: PizziniEngine) {
    val id: String get() = engine.ownCardText().removePrefix("pizzini1://").substringBefore('@')
    val card: String get() = engine.ownCardText()
}

object Nodes {
    /** An engine on the storage [StorageOpener] gives (the database for a fresh dir); started and connected when [port] is given. */
    fun open(
        port: Int?,
        dir: File = tempDir(),
        wrapper: PlainKeyWrapper = PlainKeyWrapper(),
        fresh: Boolean = true,
        ackGate: (suspend () -> Unit)? = null,
        hook: MigrationHook = MigrationHook { },
        cleanup: MutableList<() -> Unit>? = null,
    ): TestNode {
        val opened = StorageOpener.open(dir, wrapper, hook)
        val store = if (fresh) PizziniEngine.createIdentity(opened.storage) else PizziniEngine.restoreIdentity(opened.storage)
        val engine = PizziniEngine(store, opened.storage, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, engineOptions(port ?: 1, ackGate))
        cleanup?.add { engine.close() }
        if (port != null) {
            engine.start()
            await("relay link") { engine.connection.value.takeIf { it.relaysOnline >= 1 } }
            await("relay status") { engine.relayReports.value.takeIf { it.isNotEmpty() } }
        }
        return TestNode(dir, wrapper, opened, engine)
    }

    /** An engine on the interim file storage (what the app ran before stage 3), never started. */
    fun legacy(dir: File, wrapper: PlainKeyWrapper, fresh: Boolean = false, cleanup: MutableList<() -> Unit>? = null, port: Int? = null): TestNode {
        val storage = SealedFileStorage(dir, wrapper)
        val store = if (fresh) PizziniEngine.createIdentity(storage) else PizziniEngine.restoreIdentity(storage)
        val engine = PizziniEngine(store, storage, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, engineOptions(port ?: 1))
        cleanup?.add { engine.close() }
        if (port != null) {
            engine.start()
            await("relay link") { engine.connection.value.takeIf { it.relaysOnline >= 1 } }
            await("relay status") { engine.relayReports.value.takeIf { it.isNotEmpty() } }
        }
        return TestNode(dir, wrapper, OpenedStorage(storage, StorageMode.INTERIM, null, null), engine)
    }

    fun pair(a: TestNode, b: TestNode, nameOfB: String, nameOfA: String) {
        assertEquals(AddResult.Added(a.id), runBlocking { b.engine.addContact(a.card, nameOfA) })
        assertEquals(AddResult.Added(b.id), runBlocking { a.engine.addContact(b.card, nameOfB) })
        await("$nameOfB session at $nameOfA") { a.engine.contacts.value.firstOrNull { it.idHex == b.id && it.sessionReady } }
        await("$nameOfA session at $nameOfB") { b.engine.contacts.value.firstOrNull { it.idHex == a.id && it.sessionReady } }
    }

    fun msgs(n: TestNode, scope: String) = n.engine.chat(scope).value.filterIsInstance<ChatRow.Message>()

    fun msg(n: TestNode, scope: String, text: String) = msgs(n, scope).firstOrNull { it.text == text }

    fun send(n: TestNode, scope: String, text: String, reply: String? = null) {
        val r = runBlocking { n.engine.sendText(scope, text, reply) }
        assertTrue("send: $r", r == SendResultUi.Sent || r == SendResultUi.Queued)
    }
}

/** A short, comparable description of what the user sees of everything in an engine. Row ids differ between formats and are left out. */
object Views {
    fun everything(e: PizziniEngine, includePending: Boolean = true): Map<String, List<String>> {
        val out = linkedMapOf<String, List<String>>()
        for (c in e.contacts.value.sortedBy { it.idHex }) {
            out["contact ${c.idHex.take(10)}"] = listOf("name=${c.name} unread=${c.unread} session=${c.sessionReady} receipts=${c.readReceipts}") +
                rows(e, c.idHex, includePending)
        }
        for (g in e.groups.value.sortedBy { it.idHex }) {
            out["group ${g.idHex.take(10)}"] = listOf("name=${g.name} unread=${g.unread} members=${g.memberCount} invitation=${g.invitation}") + rows(e, g.idHex, includePending)
        }
        return out
    }

    private fun rows(e: PizziniEngine, scope: String, includePending: Boolean): List<String> = e.chat(scope).value.mapNotNull { r ->
        when (r) {
            is ChatRow.Message -> {
                if (!includePending && r.rowId.startsWith("pending")) return@mapNotNull null
                "msg text='${r.text}' out=${r.outgoing} state=${r.state} edited=${r.edited} deleted=${r.deleted} " +
                    "reactions=${r.reactions.joinToString(",") { "${it.emoji}x${it.count}${if (it.mine) "m" else ""}" }} " +
                    "quote=${r.quote?.text} file=${r.attachment?.let { it.filename + ":" + it.size + ":" + it.available }} sender=${r.senderName}"
            }
            is ChatRow.Session -> "session renewed=${r.renewed}"
            is ChatRow.Note -> "note ${r.text}"
        }
    }
}

/**
 * An install of the app as the release before stage 3 left it: a directory of sealed files made by the interim engine, with a
 * contact, texts both ways, a reply, reactions, an edit, a deleted message, a photo, a group with messages and a reaction,
 * and one text that was waiting for a chain when the app stopped.
 */
class LegacyInstall(
    val dir: File,
    val wrapper: PlainKeyWrapper,
    val expected: Map<String, List<String>>,
    val photo: ByteArray,
    val snapshot: Map<String, ByteArray>,
    /** The other phone of the install (its own directory, on the database), to talk to the restored one. */
    val peerDir: File,
    val peerWrapper: PlainKeyWrapper,
) {
    /** A copy of the directory, to run one scenario on. */
    fun copy(): File {
        val target = tempDir("pizzini-legacy-copy")
        dir.copyRecursively(target, overwrite = true)
        return target
    }

    companion object {
        fun build(): LegacyInstall {
            val cleanup = mutableListOf<() -> Unit>()
            try {
                LoopbackRelay().use { relay ->
                    val dir = tempDir("pizzini-legacy")
                    val wrapper = PlainKeyWrapper()
                    val alice = Nodes.legacy(dir, wrapper, fresh = true, cleanup = cleanup, port = relay.port)
                    val bob = Nodes.open(relay.port, cleanup = cleanup)
                    Nodes.pair(alice, bob, "Bob", "Alice")
                    val a = alice.id
                    val b = bob.id
                    Nodes.send(alice, b, "first")
                    val atBob = await("Bob got first") { Nodes.msg(bob, a, "first") }
                    await("first delivered") { Nodes.msgs(alice, b).singleOrNull { it.state == MessageState.DELIVERED } }
                    Nodes.send(bob, a, "answer", reply = atBob.referenceHex)
                    await("Alice got the answer") { Nodes.msg(alice, b, "answer") }
                    runBlocking { bob.engine.react(a, atBob.rowId, "👍") }
                    await("Alice sees the thumb") { Nodes.msg(alice, b, "first")?.reactions?.singleOrNull() }
                    val answer = Nodes.msg(alice, b, "answer")!!
                    runBlocking { alice.engine.react(b, answer.rowId, "❤️") }
                    await("Bob sees the heart") { Nodes.msg(bob, a, "answer")?.reactions?.singleOrNull() }
                    runBlocking { alice.engine.edit(b, Nodes.msg(alice, b, "first")!!.rowId, "first, edited") }
                    await("Bob sees the edit") { Nodes.msg(bob, a, "first, edited")?.takeIf { it.edited } }
                    Nodes.send(alice, b, "doomed")
                    await("Bob got doomed") { Nodes.msg(bob, a, "doomed") }
                    await("doomed delivered") { Nodes.msg(alice, b, "doomed")?.takeIf { it.state == MessageState.DELIVERED } }
                    runBlocking { alice.engine.deleteForEveryone(b, Nodes.msg(alice, b, "doomed")!!.rowId) }
                    await("Bob sees the tombstone") { Nodes.msgs(bob, a).firstOrNull { it.deleted } }
                    val photo = ImageFixtures.jpegWithEverything()
                    val prepared = (AttachmentPrep.prepare("holiday.jpg", "image/jpeg", photo.size.toLong()) { ByteArrayInputStream(photo) } as AttachmentPrep.Outcome.Ready).file
                    runBlocking { alice.engine.sendFile(b, prepared, "") }
                    await("the photo is delivered") { Nodes.msgs(alice, b).firstOrNull { it.attachment != null && it.state == MessageState.DELIVERED } }
                    alice.engine.markRead(b)
                    Nodes.send(bob, a, "unread one")

                    val gid = (runBlocking { alice.engine.createGroup("Team", listOf(b)) } as GroupResultUi.Done).groupIdHex
                    await("Bob's invitation") { bob.engine.groups.value.singleOrNull { it.idHex == gid && it.invitation } }
                    assertTrue(runBlocking { bob.engine.groupAction(gid, GroupAction.Accept) } is GroupResultUi.Done)
                    await("keys at Alice") { alice.engine.group(gid).value?.takeIf { !it.invitation && it.members.size == 2 && !it.anyMemberPendingKeys } }
                    await("keys at Bob") { bob.engine.group(gid).value?.takeIf { !it.invitation && !it.anyMemberPendingKeys } }
                    Nodes.send(alice, gid, "hello team")
                    await("Bob got hello team") { Nodes.msg(bob, gid, "hello team") }
                    Nodes.send(bob, gid, "hi from bob")
                    val inGroup = await("Alice got hi") { Nodes.msg(alice, gid, "hi from bob") }
                    runBlocking { alice.engine.react(gid, inGroup.rowId, "😂") }
                    await("Alice's own reaction shows") { Nodes.msg(alice, gid, "hi from bob")?.reactions?.singleOrNull() }
                    await("both settled") { Nodes.msgs(alice, b).all { it.state != MessageState.SENDING } && Nodes.msg(alice, gid, "hello team") != null }
                    await("the unread text arrived") { Nodes.msg(alice, b, "unread one") }

                    alice.engine.stop()
                    // One more thing the old format could hold: a text that waited for a token chain when the app stopped.
                    val storage = alice.opened.storage
                    val state = EngineState.decode(storage.loadState("engine"))
                    state.pending.add(PendingText(b, "queued before the update", 1_700_000_000_000L, false))
                    state.statuses["ab".repeat(16)] = MessageState.SENDING
                    storage.saveState("engine", state.encode())
                    alice.engine.close()
                    bob.engine.close()
                    cleanup.clear()
                    toOldRowIds(dir, wrapper)
                    // What the user saw before the update, in a fresh engine on the same files (as the app does at its next start).
                    val shown = Nodes.legacy(dir, wrapper, cleanup = cleanup)
                    val expected = Views.everything(shown.engine)
                    shown.engine.close()
                    cleanup.clear()
                    val files = dir.listFiles()!!.filter { it.isFile }.associate { it.name to it.readBytes() }
                    return LegacyInstall(dir, wrapper, expected, prepared.bytes, files, bob.dir, bob.wrapper)
                }
            } finally {
                cleanup.asReversed().forEach { runCatching { it() } }
            }
        }

        /** What the release before stage 3 wrote: row ids of 24 hex digits, and files and file names that follow them. */
        private fun toOldRowIds(dir: File, wrapper: PlainKeyWrapper) {
            val files = SealedFileStorage(dir, wrapper)
            val scopes = files.loadContacts().map { it.identity } + LegacyNames.decodeGroups(files.loadState(LegacyNames.GROUPS_BLOB)).map { app.pizzini.ffi.legacyGroupId(it) }
            val renames = mutableMapOf<String, String>()
            for (scope in scopes) {
                val name = LegacyNames.rowsName(scope)
                val blob = files.loadState(name) ?: continue
                val (short, map) = LegacyRowIds.shorten(blob)
                files.saveState(name, short)
                renames.putAll(map)
            }
            for ((new32, old24) in renames) {
                if (new32 == old24) continue
                val bytes = files.loadAttachment(new32) ?: continue
                files.deleteAttachment(new32)
                files.saveAttachment(old24, bytes)
            }
            val state = EngineState.decode(files.loadState(LegacyNames.ENGINE_BLOB))
            val moved = state.attachments.entries.associate { (k, v) -> (renames[k] ?: k) to v }
            state.attachments.clear()
            state.attachments.putAll(moved)
            files.saveState(LegacyNames.ENGINE_BLOB, state.encode())
        }

        fun copyOf(dir: File): File = tempDir("pizzini-legacy-copy").also { dir.copyRecursively(it, overwrite = true) }
    }
}

/**
 * Rewrites the row ids of a rows blob (`ffi-uniffi/src/persist.rs`, ROWS_V1) the way the release before stage 3 wrote them: 24 hex
 * digits instead of 32. The walker follows the field order of the codec and copies everything else byte for byte.
 * Returns the new blob and the mapping from each id to its short form.
 */
object LegacyRowIds {
    fun shorten(blob: ByteArray): Pair<ByteArray, Map<String, String>> {
        val inp = java.io.DataInputStream(java.io.ByteArrayInputStream(blob))
        val bos = java.io.ByteArrayOutputStream()
        val out = java.io.DataOutputStream(bos)
        val map = linkedMapOf<String, String>()
        fun copy(n: Int) = out.write(ByteArray(n).also(inp::readFully))
        fun copyBytes() { val n = inp.readInt(); out.writeInt(n); copy(n) }
        fun copyOptBytes() { val b = inp.readUnsignedByte(); out.writeByte(b); if (b == 1) copyBytes() }
        fun copyOptF64() { val b = inp.readUnsignedByte(); out.writeByte(b); if (b == 1) copy(8) }
        val tag = inp.readUnsignedByte()
        out.writeByte(tag)
        val rows = inp.readInt()
        out.writeInt(rows)
        repeat(rows) {
            val n = inp.readInt()
            val id = String(ByteArray(n).also(inp::readFully), Charsets.US_ASCII)
            val short = if (id.length == 32) id.take(24) else id
            map[id] = short
            out.writeInt(short.length)
            out.write(short.toByteArray(Charsets.US_ASCII))
            copy(2) // side, kind
            copyBytes() // text
            copy(8) // timestamp
            copyOptBytes() // message id
            val hasAttachment = inp.readUnsignedByte()
            out.writeByte(hasAttachment)
            if (hasAttachment == 1) {
                copyBytes() // attachment id
                val sandbox = inp.readUnsignedByte()
                out.writeByte(sandbox)
                if (sandbox == 1) copyBytes()
            }
            copyOptBytes() // sender
            copyOptBytes() // group message id
            copyOptBytes() // reply to
            copyOptF64() // edited
            copyOptF64() // deleted
            val reactions = inp.readInt()
            out.writeInt(reactions)
            repeat(reactions) { copyBytes(); copyBytes(); copy(8) }
            copyOptBytes() // ref id
            copyOptF64() // read at
        }
        check(inp.read() == -1) { "trailing bytes" }
        return bos.toByteArray() to map
    }
}

/** The bytes of every regular file of a directory, by name. */
fun filesOf(dir: File): Map<String, ByteArray> = dir.listFiles()!!.filter { it.isFile }.associate { it.name to it.readBytes() }

fun sameBytes(a: Map<String, ByteArray>, b: Map<String, ByteArray>): Boolean = a.keys == b.keys && a.all { (k, v) -> v.contentEquals(b.getValue(k)) }

/** Copy [from] over [to] atomically enough for a test. */
fun replaceFile(from: File, to: File) {
    Files.copy(from.toPath(), to.toPath(), StandardCopyOption.REPLACE_EXISTING)
}
