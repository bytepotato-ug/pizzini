package app.pizzini.android.search

import app.pizzini.android.engine.AttachmentInfo
import app.pizzini.android.engine.ChatRow
import app.pizzini.android.engine.FileWarning
import app.pizzini.android.engine.MessageState
import app.pizzini.android.search.ChatSearch.Source
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.assertFalse
import org.junit.Test

/** The cases of `ChatSearchTests.swift`, on the rows of the Android app, plus what Android adds (deleted rows, notes, highlights). */
class ChatSearchTest {
    private var counter = 0

    private fun msg(
        text: String,
        time: Long = 1_000L + counter,
        attachment: AttachmentInfo? = null,
        deleted: Boolean = false,
        rowId: String = "r${counter++}",
        outgoing: Boolean = false,
    ) = ChatRow.Message(
        rowId = rowId, referenceHex = "", outgoing = outgoing, senderIdHex = null, senderName = "", text = text, timeMillis = time,
        state = MessageState.RECEIVED, deleted = deleted, attachment = attachment,
    )

    private fun file(name: String) = AttachmentInfo(name, "application/pdf", 4096, "textFamily", isImage = false, available = true, warning = FileWarning.NONE)

    private fun contact(name: String, rows: List<ChatRow>) = Source("05" + name.lowercase().padEnd(2, 'x'), name, false, rows)
    private fun group(name: String, rows: List<ChatRow>) = Source("g" + name.lowercase(), name, true, rows)

    // ───── empty and whitespace ─────

    @Test
    fun anEmptyQueryFindsNothing() {
        val s = listOf(contact("Alice", listOf(msg("hello world"))))
        assertTrue(ChatSearch.searchAll(s, "").isEmpty())
        assertTrue(ChatSearch.searchAll(s, "   ").isEmpty())
        assertTrue(ChatSearch.searchAll(s, " \n\t ").isEmpty())
        assertTrue(ChatSearch.findIds(s[0].rows, "").isEmpty())
        assertTrue(ChatSearch.searchChatNames(s, " ").isEmpty())
    }

    @Test
    fun theQueryIsTrimmedButInnerSpacesCount() {
        val s = listOf(contact("A", listOf(msg("quick brown fox"))))
        assertEquals(1, ChatSearch.searchAll(s, "  brown fox\n").size)
        assertEquals(0, ChatSearch.searchAll(s, "brownfox").size)
    }

    // ───── basic matching ─────

    @Test
    fun matchesTextInAOneToOneChat() {
        val log = listOf(msg("meet at the cafe at 3"), msg("see you there"))
        val s = listOf(contact("Alice", log))
        val hits = ChatSearch.searchAll(s, "cafe")
        assertEquals(1, hits.size)
        assertEquals((log[0] as ChatRow.Message).rowId, hits[0].rowId)
        assertEquals("Alice", hits[0].chatName)
        assertEquals(s[0].scopeHex, hits[0].scopeHex)
        assertFalse(hits[0].isGroup)
    }

    @Test
    fun matchesInAGroupToo() {
        val g = group("Operations", listOf(msg("the truck arrives at dawn")))
        val hits = ChatSearch.searchAll(listOf(g), "truck")
        assertEquals(1, hits.size)
        assertEquals("Operations", hits[0].chatName)
        assertTrue(hits[0].isGroup)
        assertEquals(g.scopeHex, hits[0].scopeHex)
    }

    @Test
    fun mergesHitsOfBothKindsNewestFirst() {
        val a = msg("alpha bravo", time = 100)
        val b = msg("alpha gamma", time = 150)
        val hits = ChatSearch.searchAll(listOf(contact("Alice", listOf(a)), group("G", listOf(b))), "alpha")
        assertEquals(listOf(b.rowId, a.rowId), hits.map { it.rowId })
    }

    // ───── insensitivity ─────

    @Test
    fun caseInsensitive() {
        val s = listOf(contact("A", listOf(msg("Quick Brown Fox"))))
        assertEquals(1, ChatSearch.searchAll(s, "quick").size)
        assertEquals(1, ChatSearch.searchAll(s, "FOX").size)
        assertEquals(1, ChatSearch.searchAll(s, "BrOwN").size)
    }

    @Test
    fun diacriticInsensitive() {
        val s = listOf(contact("A", listOf(msg("meet at the café before the über ride"))))
        assertEquals(1, ChatSearch.searchAll(s, "cafe").size)
        assertEquals(1, ChatSearch.searchAll(s, "uber").size)
        assertEquals(1, ChatSearch.searchAll(s, "café").size)
        assertEquals(1, ChatSearch.searchAll(s, "ÜBER").size)
    }

    @Test
    fun diacriticsAlsoWorkWithTheMarkAsASeparateCharacter() {
        // "e" followed by U+0301 (decomposed) is the same letter as "é".
        val s = listOf(contact("A", listOf(msg("café au lait"))))
        assertEquals(1, ChatSearch.searchAll(s, "cafe").size)
        assertEquals(1, ChatSearch.searchAll(s, "café").size)
    }

    // ───── attachment file names ─────

    @Test
    fun aFileRowMatchesOnItsNameEvenWithoutACaption() {
        val m = msg("", attachment = file("evidence_summary.pdf"))
        val hits = ChatSearch.searchAll(listOf(contact("A", listOf(m))), "summary")
        assertEquals(1, hits.size)
        assertTrue(hits[0].snippet.contains("evidence_summary.pdf"))
    }

    @Test
    fun aFileRowPrefersTheCaptionWhenTheCaptionMatches() {
        val m = msg("here's the evidence I mentioned", attachment = file("evidence.pdf"))
        val hits = ChatSearch.searchAll(listOf(contact("A", listOf(m))), "evidence")
        assertEquals(1, hits.size)
        assertTrue(hits[0].snippet.contains("evidence I mentioned"))
    }

    // ───── exclusions ─────

    @Test
    fun sessionRowsAndNotesAreNotContent() {
        val rows = listOf(
            ChatRow.Note("n1", "session not established yet", 5),
            ChatRow.Session(renewed = false, timeMillis = 6),
            msg("hi there"),
        )
        assertTrue(ChatSearch.searchAll(listOf(contact("A", rows)), "session").isEmpty())
        assertTrue(ChatSearch.findIds(rows, "established").isEmpty())
    }

    @Test
    fun aRowDeletedForEveryoneIsNotSearchable() {
        val live = msg("needle live")
        val gone = msg("needle gone", deleted = true)
        val s = listOf(contact("A", listOf(live, gone)))
        assertEquals(listOf(live.rowId), ChatSearch.searchAll(s, "needle").map { it.rowId })
        assertEquals(listOf(live.rowId), ChatSearch.findIds(s[0].rows, "needle"))
    }

    @Test
    fun anUnsentRowIsNotSearchable() {
        val s = listOf(contact("A", listOf(msg("needle", rowId = "pending01000"))))
        assertTrue(ChatSearch.searchAll(s, "needle").isEmpty())
    }

    // ───── limit and ordering ─────

    @Test
    fun resultsAreNewestFirst() {
        val log = (0..2).map { msg("needle $it", time = 100L * it) }
        val hits = ChatSearch.searchAll(listOf(contact("A", log)), "needle")
        assertEquals(listOf(log[2].rowId, log[1].rowId, log[0].rowId), hits.map { it.rowId })
    }

    @Test
    fun theLimitCutsAfterTheNewestFirstSort() {
        val log = (0 until 10).map { msg("needle $it", time = it.toLong()) }
        val hits = ChatSearch.searchAll(listOf(contact("A", log)), "needle", limit = 3)
        assertEquals(listOf(log[9].rowId, log[8].rowId, log[7].rowId), hits.map { it.rowId })
    }

    @Test
    fun theDefaultLimitIs200() {
        val log = (0 until 250).map { msg("needle $it", time = it.toLong()) }
        assertEquals(200, ChatSearch.searchAll(listOf(contact("A", log)), "needle").size)
    }

    // ───── buckets ─────

    @Test
    fun bucketsGroupByChatAndKeepNewestFirstInside() {
        val a1 = msg("needle A1", time = 0)
        val a2 = msg("needle A2", time = 100)
        val b1 = msg("needle B1", time = 50)
        val s = listOf(contact("Alice", listOf(a1, a2)), contact("Bob", listOf(b1)))
        val buckets = ChatSearch.bucket(ChatSearch.searchAll(s, "needle"))
        assertEquals(2, buckets.size)
        assertEquals("Alice", buckets[0].chatName)
        assertEquals(listOf(a2.rowId, a1.rowId), buckets[0].results.map { it.rowId })
        assertEquals("Bob", buckets[1].chatName)
        assertEquals(1, buckets[1].results.size)
    }

    // ───── snippet ─────

    @Test
    fun shortTextStaysAsItIs() {
        assertEquals("hello world", ChatSearch.snippet("hello world", "world", 80))
        assertEquals("", ChatSearch.snippet("", "x", 80))
    }

    @Test
    fun theSnippetIsCentredOnTheFirstMatchWithEllipsesOnBothSides() {
        val text = "a".repeat(80) + " NEEDLE " + "b".repeat(80)
        val s = ChatSearch.snippet(text, "NEEDLE", 40)
        assertTrue(s.contains("NEEDLE"))
        assertTrue(s.startsWith("…"))
        assertTrue(s.endsWith("…"))
        assertTrue(s.drop(1).dropLast(1).length <= 40)
    }

    @Test
    fun aMatchAtTheStartHasNoLeadingEllipsis() {
        val s = ChatSearch.snippet("NEEDLE " + "x".repeat(200), "NEEDLE", 40)
        assertTrue(s.startsWith("NEEDLE"))
        assertTrue(s.endsWith("…"))
    }

    @Test
    fun aMatchNearTheEndPullsTheWindowLeftWithoutATrailingEllipsis() {
        val s = ChatSearch.snippet("x".repeat(200) + " NEEDLE", "NEEDLE", 40)
        assertTrue(s.startsWith("…"))
        assertTrue(s.endsWith("NEEDLE"))
        assertEquals(40, s.drop(1).length)
    }

    @Test
    fun noMatchInTheTextDoesNotInventAPosition() {
        val s = ChatSearch.snippet("abcdefgh".repeat(20), "needle", 20)
        assertTrue(s.length <= 20 + 2)
        assertTrue(s.startsWith("abcdefgh"))
    }

    @Test
    fun theSnippetCountsCharactersNotCodeUnits() {
        // 100 emoji, each two UTF-16 units: a window of 40 characters must hold 40 emoji and never cut one in half.
        val text = "😀".repeat(100) + "needle" + "😀".repeat(100)
        val s = ChatSearch.snippet(text, "needle", 40)
        assertTrue(s.contains("needle"))
        val body = s.drop(1).dropLast(1)
        // 40 characters: "needle" is 6 of them, the rest are emoji, every one whole (no lone surrogate at either end).
        assertEquals(40, body.codePointCount(0, body.length) - 0)
        assertFalse(Character.isLowSurrogate(body.first()))
        assertFalse(Character.isHighSurrogate(body.last()))
    }

    // ───── chat names ─────

    @Test
    fun namesOfContactsAndGroupsMatchContactsFirst() {
        val s = listOf(
            group("Alpha Team", emptyList()),
            contact("Alice", emptyList()),
            contact("Bob", emptyList()),
            group("Beta Crew", emptyList()),
        )
        val hits = ChatSearch.searchChatNames(s, "al")
        assertEquals(listOf("Alice", "Alpha Team"), hits.map { it.name })
    }

    @Test
    fun namesAreDiacriticInsensitive() {
        val s = listOf(contact("André", emptyList()), group("Café Club", emptyList()))
        assertEquals(listOf("Café Club"), ChatSearch.searchChatNames(s, "cafe").map { it.name })
        assertEquals(listOf("André"), ChatSearch.searchChatNames(s, "andre").map { it.name })
    }

    // ───── in a chat ─────

    @Test
    fun findIdsAreInChronologicalOrder() {
        val rows = listOf(msg("needle one", time = 0), msg("no match", time = 50), msg("needle two", time = 100), msg("needle three", time = 150))
        assertEquals(listOf("r${counter - 4}", "r${counter - 2}", "r${counter - 1}"), ChatSearch.findIds(rows, "needle"))
    }

    // ───── highlight ─────

    @Test
    fun highlightMarksEveryOccurrenceInTheOriginalText() {
        val text = "Café, cafe, CAFÉ"
        val r = ChatSearch.highlightRanges(text, "cafe")
        assertEquals(listOf(0..3, 6..9, 12..15), r)
        assertEquals("Café", text.substring(r[0].first, r[0].last + 1))
        assertTrue(ChatSearch.highlightRanges(text, " ").isEmpty())
    }

    @Test
    fun highlightIncludesATrailingCombiningMark() {
        val text = "café!"
        val r = ChatSearch.highlightRanges(text, "cafe")
        assertEquals(listOf(0..4), r)
    }
}
