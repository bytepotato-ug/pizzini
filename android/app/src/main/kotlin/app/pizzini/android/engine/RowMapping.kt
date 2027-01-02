package app.pizzini.android.engine

import app.pizzini.ffi.RowRecord

/** What turning the rows of the core into screen rows needs to know. */
class MapContext(
    /** 33 bytes of the contact for a 1:1 chat, empty for a group. */
    val peerId: ByteArray,
    val ownId: ByteArray,
    val nameOf: (ByteArray) -> String,
    val stateOf: (RowRecord) -> MessageState,
    val attachmentOf: (String) -> AttachmentMeta?,
    val fileAvailable: (String) -> Boolean,
    /** Read receipts are on for this chat: show which own rows the contact has read. */
    val receiptsShown: Boolean,
    val readByAll: (RowRecord) -> Boolean,
    val nowMillis: Long,
    val sessionNotes: List<SessionNote>,
)

/** The pure part of showing a conversation: rows of the core in, rows for the screen out. */
object RowMapping {
    /** Edit and delete for everyone are offered for 48 hours (`MessageActionLimits`); the core enforces it, this only hides the menu. */
    const val WINDOW_MILLIS = 48L * 3600L * 1000L

    private val IMAGE_EXTENSIONS = setOf("jpg", "jpeg", "jpe", "png", "webp", "gif", "heic", "heif", "bmp")

    fun isImage(filename: String, mime: String): Boolean =
        filename.substringAfterLast('.', "").lowercase() in IMAGE_EXTENSIONS || mime.lowercase().startsWith("image/")

    fun map(rows: List<RowRecord>, ctx: MapContext): List<ChatRow> {
        val byRef = HashMap<String, RowRecord>()
        for (r in rows) if (r.referenceId.isNotEmpty()) byRef[PizziniEngine.hex(r.referenceId)] = r
        val out = ArrayList<ChatRow>(rows.size + ctx.sessionNotes.size)
        for (r in rows) {
            val millis = PizziniEngine.millis(r.timestamp)
            if (r.kind == "system") {
                out.add(ChatRow.Note(r.id, r.text, millis))
                continue
            }
            val meta = if (r.attachmentId != null) ctx.attachmentOf(r.id) else null
            val attachment = meta?.let {
                AttachmentInfo(
                    filename = it.filename,
                    mime = MimeRule.safe(it.mime),
                    size = it.size,
                    tier = it.tier,
                    isImage = isImage(it.filename, MimeRule.safe(it.mime)),
                    available = ctx.fileAvailable(r.id),
                    saveFailed = it.state == FileState.SAVE_FAILED,
                    warning = when (it.tier) {
                        "codeOnTap" -> FileWarning.EXECUTABLE
                        "authorLeakingDoc" -> FileWarning.AUTHOR_INFO
                        else -> FileWarning.NONE
                    },
                )
            }
            val quote = r.replyTo?.let { quoted(it, r, byRef, ctx) }
            val inWindow = ctx.nowMillis - millis < WINDOW_MILLIS
            out.add(
                ChatRow.Message(
                    rowId = r.id,
                    referenceHex = if (r.referenceId.isEmpty()) "" else PizziniEngine.hex(r.referenceId),
                    outgoing = r.fromMe,
                    senderIdHex = if (!r.fromMe && r.sender != null) PizziniEngine.hex(r.sender!!) else null,
                    senderName = if (!r.fromMe && r.sender != null) ctx.nameOf(r.sender!!) else "",
                    text = r.text,
                    timeMillis = millis,
                    state = if (r.fromMe) ctx.stateOf(r) else MessageState.RECEIVED,
                    edited = r.edited,
                    deleted = r.deleted,
                    readByPeer = r.fromMe && !r.deleted && ctx.receiptsShown && (if (r.groupMessageId != null) ctx.readByAll(r) else r.read),
                    quote = quote,
                    reactions = groupReactions(r),
                    attachment = attachment,
                    canEdit = r.fromMe && !r.deleted && r.kind == "text" && r.attachmentId == null && inWindow && r.referenceId.isNotEmpty(),
                    canDeleteForEveryone = r.fromMe && !r.deleted && inWindow && r.referenceId.isNotEmpty(),
                ),
            )
        }
        // Two session lines at the same millisecond would have one key in the list: keep one.
        for (n in ctx.sessionNotes.distinctBy { Triple(it.timeMillis, it.renewed, it.kind) }) out.add(ChatRow.Session(n.renewed, n.timeMillis, n.kind))
        // Rows are in log order already; session lines are merged by time, a stable sort keeps the log order of equal times.
        return out.sortedBy { it.timeMillis }
    }

    private fun quoted(ref: ByteArray, reply: RowRecord, byRef: Map<String, RowRecord>, ctx: MapContext): QuoteInfo {
        val t = byRef[PizziniEngine.hex(ref)]
        if (t == null || t.deleted || t.kind == "system") return QuoteInfo(false, "", "", null, false)
        val mine = t.fromMe
        val authorId = t.sender ?: ctx.peerId
        val author = if (mine) "" else ctx.nameOf(authorId)
        val snippet = when {
            t.attachmentId != null -> ctx.attachmentOf(t.id)?.filename ?: t.text
            else -> t.text
        }
        return QuoteInfo(mine, if (mine) "" else PizziniEngine.hex(authorId), author, snippet(snippet), t.edited && t.editedAt > reply.timestamp)
    }

    const val MAX_QUOTE_CHARACTERS = 160

    /** `ReplyQuoteResolver.snippet`: newlines to spaces, at most 160 characters. */
    fun snippet(text: String): String {
        val t = text.replace('\n', ' ')
        return if (t.codePointCount(0, t.length) > MAX_QUOTE_CHARACTERS) t.substring(0, t.offsetByCodePoints(0, MAX_QUOTE_CHARACTERS)) + "…" else t
    }

    private fun groupReactions(r: RowRecord): List<ReactionGroup> {
        if (r.reactions.isEmpty() || r.deleted) return emptyList()
        val order = ArrayList<String>()
        val counts = HashMap<String, Int>()
        val mine = HashSet<String>()
        for (x in r.reactions) {
            if (x.emoji !in counts) order.add(x.emoji)
            counts[x.emoji] = (counts[x.emoji] ?: 0) + 1
            if (x.reactor.isEmpty()) mine.add(x.emoji)
        }
        return order.map { ReactionGroup(it, counts.getValue(it), it in mine) }
    }
}
