package app.pizzini.android.search

import app.pizzini.android.engine.ChatRow
import java.text.BreakIterator
import java.text.Normalizer
import java.util.Locale

/**
 * Search over the rows the app already holds, the port of `ChatSearch.swift`. Two surfaces use it: the search on the chat list
 * ([searchAll], [searchChatNames]) and the find bar inside a chat ([findIds]).
 *
 * Not an index. Nothing is stored, nothing is cached between calls: an index of message text on the phone would be a second copy of
 * the messages outside the database the core encrypts. A linear pass over the rows in memory costs little at the volume of a phone.
 *
 * The matching rules are those of the iOS app:
 *  * the query is trimmed (white space and line breaks); empty after that finds nothing,
 *  * case and diacritics do not count ("cafe" finds "Café", "uber" finds "über", "Café" finds "cafe"),
 *  * a row is searched by its text and, for a file, by the file name; the text decides the snippet when it matches,
 *  * a row that was deleted for everyone is not searchable (an edited row is searched by its current text),
 *  * notes of the core and session rows are not content and are skipped, so are unsent rows,
 *  * the chat list search skips groups the user has not accepted yet and blocked contacts (they are not in the list),
 *  * results are newest first and at most [DEFAULT_GLOBAL_LIMIT].
 */
object ChatSearch {
    const val DEFAULT_GLOBAL_LIMIT = 200
    const val DEFAULT_SNIPPET_WIDTH = 80

    /** One conversation to search: its rows as the chat screen shows them. */
    class Source(val scopeHex: String, val name: String, val isGroup: Boolean, val rows: List<ChatRow>)

    /** One hit of the chat list search. */
    data class Result(
        val scopeHex: String,
        val isGroup: Boolean,
        val rowId: String,
        val snippet: String,
        val timeMillis: Long,
        val outgoing: Boolean,
        /** The name of the chat at search time (a rename between query and tap does not move the rows). */
        val chatName: String,
    )

    /** The hits of one chat, the chat with the newest hit first. */
    data class Bucket(val scopeHex: String, val isGroup: Boolean, val chatName: String, val results: List<Result>)

    /** A chat whose name matches, whatever its messages say. */
    data class ChatMatch(val scopeHex: String, val isGroup: Boolean, val name: String)

    /** What a chat opens with after the user tapped a hit: the query that stays in the find bar, and the row to scroll to. */
    data class Focus(val query: String, val rowId: String)

    // ───── folding ─────────────────────────────────────────────────

    /** [text] folded for comparison; [origin] maps each folded char to the index of its source char in the original (plus a last entry, the original length). */
    internal class Folded(val text: String, val origin: IntArray)

    private fun isMark(c: Char) = Character.getType(c) == Character.NON_SPACING_MARK.toInt()

    /** Case and diacritics removed, char by char so a position in the result can be traced back to the original. */
    internal fun fold(s: String): Folded {
        val out = StringBuilder(s.length)
        var origin = IntArray(s.length + 1)
        var n = 0
        var i = 0
        while (i < s.length) {
            val cp = s.codePointAt(i)
            val width = Character.charCount(cp)
            if (cp < 0x80) {
                // The common case needs no Normalizer.
                out.append(Character.toLowerCase(cp.toChar()))
                if (n == origin.size - 1) origin = origin.copyOf(origin.size * 2)
                origin[n++] = i
            } else {
                val piece = Normalizer.normalize(s.substring(i, i + width), Normalizer.Form.NFD).lowercase(Locale.ROOT)
                for (c in piece) {
                    if (isMark(c)) continue
                    out.append(c)
                    if (n == origin.size - 1) origin = origin.copyOf(origin.size * 2)
                    origin[n++] = i
                }
            }
            i += width
        }
        origin = origin.copyOf(n + 1)
        origin[n] = s.length
        return Folded(out.toString(), origin)
    }

    private fun trimmed(query: String): String = query.trim { it.isWhitespace() }

    /** The query as it is compared, or null when nothing can match. */
    private fun prepare(query: String): String? = fold(trimmed(query)).text.takeIf { it.isNotEmpty() }

    /** The range of the first match of the folded [needle] in [haystack], as a range of the ORIGINAL [haystack]; null when absent. */
    private fun findFirst(haystack: String, needle: String): IntRange? {
        val f = fold(haystack)
        val at = f.text.indexOf(needle)
        if (at < 0) return null
        val end = at + needle.length
        return f.origin[at] until f.origin[end]
    }

    private fun contains(haystack: String, needle: String): Boolean = haystack.isNotEmpty() && fold(haystack).text.contains(needle)

    // ───── what is searchable ─────────────────────────────────────

    private fun searchable(row: ChatRow): ChatRow.Message? =
        (row as? ChatRow.Message)?.takeIf { !it.deleted && !it.rowId.startsWith("pending") }

    private fun matches(m: ChatRow.Message, needle: String): Boolean =
        contains(m.text, needle) || (m.attachment?.filename?.let { contains(it, needle) } == true)

    // ───── chat list search ───────────────────────────────────────

    /** Every matching row of every source, newest first, at most [limit]. An empty query finds nothing. */
    fun searchAll(sources: List<Source>, query: String, limit: Int = DEFAULT_GLOBAL_LIMIT, snippetWidth: Int = DEFAULT_SNIPPET_WIDTH): List<Result> {
        val raw = trimmed(query)
        val needle = prepare(query) ?: return emptyList()
        val hits = ArrayList<Result>()
        for (src in sources) {
            for (row in src.rows) {
                val m = searchable(row) ?: continue
                if (!matches(m, needle)) continue
                // The text when it holds the match, else the file name: a snippet of the wrong string would show a window nobody matched.
                val filename = m.attachment?.filename
                val haystack = if (filename != null && !contains(m.text, needle) && contains(filename, needle)) filename else m.text
                hits += Result(src.scopeHex, src.isGroup, m.rowId, snippet(haystack, raw, snippetWidth), m.timeMillis, m.outgoing, src.name)
            }
        }
        val sorted = hits.sortedByDescending { it.timeMillis }
        return if (sorted.size > limit) sorted.subList(0, limit) else sorted
    }

    /** The hits grouped by chat: the chat with the most recent hit first, newest first inside each. */
    fun bucket(results: List<Result>): List<Bucket> {
        val byChat = LinkedHashMap<String, MutableList<Result>>()
        for (r in results) byChat.getOrPut(r.scopeHex) { ArrayList() } += r
        return byChat.values
            .map { hits -> Bucket(hits[0].scopeHex, hits[0].isGroup, hits[0].chatName, hits) }
            .sortedByDescending { it.results.first().timeMillis }
    }

    /** Contacts first, then groups, each in the order [sources] has them: the chats whose NAME matches. */
    fun searchChatNames(sources: List<Source>, query: String): List<ChatMatch> {
        val needle = prepare(query) ?: return emptyList()
        return (sources.filter { !it.isGroup } + sources.filter { it.isGroup })
            .filter { contains(it.name, needle) }
            .map { ChatMatch(it.scopeHex, it.isGroup, it.name) }
    }

    // ───── inside one chat ────────────────────────────────────────

    /** The ids of the matching rows of one chat, oldest first: the ring the previous and next buttons of the find bar walk. */
    fun findIds(rows: List<ChatRow>, query: String): List<String> {
        val needle = prepare(query) ?: return emptyList()
        return rows.mapNotNull { r -> searchable(r)?.takeIf { matches(it, needle) }?.rowId }
    }

    /** The ranges of [text] that match [query], for the highlight in a snippet (every occurrence, no overlaps). */
    fun highlightRanges(text: String, query: String): List<IntRange> {
        val needle = prepare(query) ?: return emptyList()
        if (text.isEmpty()) return emptyList()
        val f = fold(text)
        val out = ArrayList<IntRange>()
        var from = 0
        while (true) {
            val at = f.text.indexOf(needle, from)
            if (at < 0) break
            val end = at + needle.length
            out += f.origin[at] until f.origin[end]
            from = end
        }
        return out
    }

    // ───── snippet ─────────────────────────────────────────────────

    /** The start offset of every character (grapheme cluster) of [s], and a last entry for the end: a window is counted in characters, as on iOS. */
    private fun characterBounds(s: String): IntArray {
        val it = BreakIterator.getCharacterInstance(Locale.ROOT)
        it.setText(s)
        val list = ArrayList<Int>()
        var b = it.first()
        while (b != BreakIterator.DONE) {
            list += b
            b = it.next()
        }
        return list.toIntArray()
    }

    /**
     * A window of about [width] characters of [text] centred on the first match of [query], with an ellipsis on the side that was cut.
     * No match in [text]: the window starts at the beginning, a match position is never invented.
     */
    fun snippet(text: String, query: String, width: Int = DEFAULT_SNIPPET_WIDTH): String {
        if (text.isEmpty()) return ""
        val bounds = characterBounds(text)
        val count = bounds.size - 1
        if (count <= width) return text
        val needle = prepare(query)
        val range = needle?.let { findFirst(text, it) }
        val lower = range?.let { r -> bounds.indexOfLast { it <= r.first }.coerceAtLeast(0) } ?: 0
        val upper = range?.let { r -> bounds.indexOfFirst { it >= r.last + 1 }.let { i -> if (i < 0) count else i } } ?: 0
        val mid = (lower + upper) / 2
        var start = maxOf(0, mid - width / 2)
        val end = minOf(count, start + width)
        // Against the right edge the window is pulled back so it still holds [width] characters.
        if (end == count) start = maxOf(0, end - width)
        val body = text.substring(bounds[start], bounds[end])
        return (if (start > 0) "…" else "") + body + (if (end < count) "…" else "")
    }
}
