package app.pizzini.android.engine

import app.pizzini.android.storage.sweepLeftovers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class AttachmentBudgetTest {
    private fun file(from: String, size: Long, at: Long, state: FileState = FileState.STORED) = AttachmentMeta("f", "image/png", size, "t", state, from, at)

    private fun evictions(vararg files: Pair<String, AttachmentMeta>) = AttachmentBudget.evictions(mapOf(*files), "me", perSender = 100, total = 150)

    @Test
    fun oneSenderOverItsShareLosesTheOldestFirst() {
        assertEquals(listOf("a1"), evictions("a1" to file("a", 60, 1), "a2" to file("a", 40, 2), "a3" to file("a", 60, 3)))
        assertEquals(emptyList<String>(), evictions("a1" to file("a", 40, 1), "a2" to file("a", 60, 2)))
    }

    @Test
    fun allSendersTogetherStayUnderTheTotal() {
        assertEquals(listOf("a", "b"), evictions("a" to file("a", 70, 1), "b" to file("b", 70, 2), "c" to file("c", 70, 3), "d" to file("d", 70, 4)))
    }

    @Test
    fun ownOlderAndAlreadyGoneFilesAreNotCounted() {
        val kept = evictions(
            "mine" to file("me", 1000, 9),
            "old" to file("", 1000, 0),
            "failed" to file("a", 1000, 8, FileState.SAVE_FAILED),
            "gone" to file("a", 1000, 7, FileState.EVICTED),
            "new" to file("a", 90, 10),
        )
        assertEquals(emptyList<String>(), kept)
    }

    @Test
    fun aWriteIsTriedTwice() {
        var calls = 0
        assertTrue(saveWithRetry(0) { if (++calls == 1) error("disk") })
        assertEquals(2, calls)
        calls = 0
        assertFalse(saveWithRetry(0) { calls++; error("disk") })
        assertEquals(2, calls)
    }

    @Test
    fun theSpoolOfAnEarlierRunIsRemovedAndNothingElse() {
        val dir = Files.createTempDirectory("pz").toFile()
        try {
            val spool = File(dir, "transfer/spool/part").apply { parentFile!!.mkdirs(); writeText("x") }
            val other = File(dir, "transfer/other").apply { writeText("x") }
            val data = File(dir, "pizzini/db").apply { parentFile!!.mkdirs(); writeText("x") }
            sweepLeftovers(dir)
            assertFalse(spool.exists())
            assertTrue(other.exists() && data.exists())
        } finally {
            dir.deleteRecursively()
        }
    }
}
