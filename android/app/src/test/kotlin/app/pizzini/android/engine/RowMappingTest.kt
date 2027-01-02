package app.pizzini.android.engine

import app.pizzini.ffi.ReactionRecord
import app.pizzini.ffi.RowRecord
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RowMappingTest {
    private val me = ByteArray(33) { 1 }
    private val bob = ByteArray(33) { 2 }
    private val carol = ByteArray(33) { 3 }
    private val now = 1_800_000_000_000L

    private fun ref(n: Int) = ByteArray(16) { n.toByte() }

    private fun row(
        id: String,
        fromMe: Boolean,
        text: String,
        ts: Double = now / 1000.0 - 60,
        ref: ByteArray = ref(id.hashCode() and 0x7f),
        sender: ByteArray? = null,
        replyTo: ByteArray? = null,
        edited: Boolean = false,
        editedAt: Double = 0.0,
        deleted: Boolean = false,
        read: Boolean = false,
        reactions: List<ReactionRecord> = emptyList(),
        attachment: Boolean = false,
        kind: String = if (attachment) "attachment" else "text",
        messageId: ByteArray? = ByteArray(16) { id.length.toByte() },
        groupMessageId: ByteArray? = null,
    ) = RowRecord(id, fromMe, kind, text, ts, messageId, sender, replyTo, ref, edited, editedAt, deleted, read, reactions, if (attachment) ByteArray(16) else null, groupMessageId)

    private fun ctx(
        group: Boolean = false,
        receipts: Boolean = false,
        states: Map<String, MessageState> = emptyMap(),
        meta: Map<String, AttachmentMeta> = emptyMap(),
        notes: List<SessionNote> = emptyList(),
    ) = MapContext(
        peerId = if (group) ByteArray(0) else bob,
        ownId = me,
        nameOf = { p -> when { p.contentEquals(bob) -> "Bob"; p.contentEquals(carol) -> "Carol"; else -> "" } },
        stateOf = { r -> states[r.id] ?: MessageState.RELAYED },
        attachmentOf = { meta[it] },
        fileAvailable = { it in meta },
        receiptsShown = receipts,
        readByAll = { false },
        nowMillis = now,
        sessionNotes = notes,
    )

    private fun msgs(rows: List<ChatRow>) = rows.filterIsInstance<ChatRow.Message>()

    @Test
    fun aReplyQuotesItsTargetAndKnowsWhenTheTargetWasEditedAfterwards() {
        val target = row("a", false, "original text", ts = 1000.0, ref = ref(1), edited = true, editedAt = 2000.0)
        val reply = row("b", true, "my reply", ts = 1500.0, replyTo = ref(1))
        val q = msgs(RowMapping.map(listOf(target, reply), ctx()))[1].quote!!
        assertEquals("Bob", q.author)
        assertEquals("original text", q.text)
        assertTrue("edited at 2000, after the reply at 1500", q.edited)
        assertFalse(q.authorIsMe)
        // Edited before the reply: no mark.
        val early = row("a", false, "original text", ts = 1000.0, ref = ref(1), edited = true, editedAt = 1200.0)
        assertFalse(msgs(RowMapping.map(listOf(early, reply), ctx()))[1].quote!!.edited)
    }

    @Test
    fun aQuoteOfAMissingOrDeletedMessageSaysSoAndOwnMessagesAreQuotedAsYou() {
        val reply = row("b", true, "re", replyTo = ref(9))
        assertNull(msgs(RowMapping.map(listOf(reply), ctx())).single().quote!!.text)
        val gone = row("a", false, "", ref = ref(9), deleted = true)
        assertNull(msgs(RowMapping.map(listOf(gone, reply), ctx()))[1].quote!!.text)
        val mine = row("m", true, "mine", ref = ref(4))
        val r2 = row("c", false, "answer", replyTo = ref(4))
        assertTrue(msgs(RowMapping.map(listOf(mine, r2), ctx()))[1].quote!!.authorIsMe)
    }

    @Test
    fun aLongQuoteIsCutAtOneHundredSixtyCharactersAndNewlinesBecomeSpaces() {
        assertEquals("a b", RowMapping.snippet("a\nb"))
        val long = "x".repeat(200)
        val s = RowMapping.snippet(long)
        assertEquals(161, s.length)
        assertTrue(s.endsWith("…"))
        // Cut by characters, not by UTF-16 units: an emoji is not split.
        val emoji = "😀".repeat(170)
        assertEquals(160 * 2 + 1, RowMapping.snippet(emoji).length)
    }

    @Test
    fun reactionsAreGroupedInOrderWithCountsAndTheOwnOneMarked() {
        val r = row(
            "a", false, "hi",
            reactions = listOf(ReactionRecord(bob, "👍"), ReactionRecord(ByteArray(0), "❤️"), ReactionRecord(carol, "👍")),
        )
        val g = msgs(RowMapping.map(listOf(r), ctx(group = true))).single().reactions
        assertEquals(listOf(ReactionGroup("👍", 2, false), ReactionGroup("❤️", 1, true)), g)
        // A deleted message shows none.
        assertTrue(msgs(RowMapping.map(listOf(r.copy(deleted = true)), ctx())).single().reactions.isEmpty())
    }

    @Test
    fun editAndDeleteAreOfferedForOwnTextWithinFortyEightHoursOnly() {
        val fresh = row("a", true, "t", ts = now / 1000.0 - 3600)
        val old = row("b", true, "t", ts = now / 1000.0 - 49 * 3600)
        val theirs = row("c", false, "t")
        val att = row("d", true, "", attachment = true)
        val deleted = row("e", true, "", deleted = true)
        val rows = msgs(RowMapping.map(listOf(fresh, old, theirs, att, deleted), ctx(meta = mapOf("d" to AttachmentMeta("f.pdf", "application/pdf", 10, "authorLeakingDoc")))))
        val byId = rows.associateBy { it.rowId }
        assertEquals(listOf(true, false, false, false, false), listOf("a", "b", "c", "d", "e").map { byId.getValue(it).canEdit })
        assertEquals(listOf(true, false, false, true, false), listOf("a", "b", "c", "d", "e").map { byId.getValue(it).canDeleteForEveryone })
    }

    @Test
    fun deliveryStateAndReadReceiptsFollowTheContext() {
        val r = row("a", true, "t", read = true)
        val st = ctx(states = mapOf("a" to MessageState.DELIVERED))
        assertEquals(MessageState.DELIVERED, msgs(RowMapping.map(listOf(r), st)).single().state)
        assertFalse("receipts off: no read mark", msgs(RowMapping.map(listOf(r), st)).single().readByPeer)
        assertTrue(msgs(RowMapping.map(listOf(r), ctx(receipts = true))).single().readByPeer)
        assertEquals(MessageState.RECEIVED, msgs(RowMapping.map(listOf(row("b", false, "t")), st)).single().state)
    }

    @Test
    fun groupRowsCarryTheSenderAndSystemRowsBecomeNotes() {
        val rows = RowMapping.map(
            listOf(row("a", false, "hey", sender = bob), row("s", false, "something happened", kind = "system"), row("m", true, "me")),
            ctx(group = true, notes = listOf(SessionNote("x", 5L, true))),
        )
        assertEquals("Bob", (rows.first { it is ChatRow.Message && !it.outgoing } as ChatRow.Message).senderName)
        assertEquals("something happened", (rows.single { it is ChatRow.Note } as ChatRow.Note).text)
        assertTrue("session lines are merged by time, the oldest first", rows.first() is ChatRow.Session)
        assertNull((rows.first { it is ChatRow.Message && it.outgoing } as ChatRow.Message).senderIdHex)
    }

    @Test
    fun anAttachmentRowCarriesItsFileAndItsWarning() {
        val rows = msgs(
            RowMapping.map(
                listOf(row("p", false, "", attachment = true), row("e", false, "", attachment = true), row("g", false, "", attachment = true)),
                ctx(meta = mapOf("p" to AttachmentMeta("photo.jpg", "image/jpeg", 5, "mediaStripAndWarn"), "e" to AttachmentMeta("setup.exe", "application/octet-stream", 9, "codeOnTap"))),
            ),
        )
        assertTrue(rows[0].attachment!!.isImage)
        assertEquals(FileWarning.NONE, rows[0].attachment!!.warning)
        assertEquals(FileWarning.EXECUTABLE, rows[1].attachment!!.warning)
        assertNull("no file entry: no tile", rows[2].attachment)
    }

    @Test
    fun theTileCarriesOnlyASafeMimeType() {
        val rows = msgs(
            RowMapping.map(
                listOf(row("p", false, "", attachment = true), row("q", false, "", attachment = true)),
                ctx(meta = mapOf("p" to AttachmentMeta("x.bin", "text/plain; charset=x", 5, "other"), "q" to AttachmentMeta("y.bin", "Image/PNG", 5, "other"))),
            ),
        )
        assertEquals("application/octet-stream", rows[0].attachment!!.mime)
        assertEquals("image/png", rows[1].attachment!!.mime)
    }
}
