package app.pizzini.android.engine

import org.junit.Assert.assertEquals
import org.junit.Test

class MimeRuleTest {
    private val fallback = "application/octet-stream"

    @Test
    fun plainTypesPassAndAreLowercased() {
        assertEquals("image/png", MimeRule.safe("image/png"))
        assertEquals("image/png", MimeRule.safe("IMAGE/PNG"))
        assertEquals("x/y", MimeRule.safe("x/y"))
        assertEquals("audio/x-m4a", MimeRule.safe("audio/x-m4a"))
        assertEquals("application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            MimeRule.safe("application/vnd.openxmlformats-officedocument.wordprocessingml.document"))
    }

    @Test
    fun anythingThatIsNotTypeSlashSubtypeBecomesOctetStream() {
        for (bad in listOf("a", "x", "m", "", " ", "image/png ", " image/png", "image /png", "image/png; charset=utf-8",
            "image/", "/png", "image/png/x", "image/p\u0000ng", "image/png\\n", "ima\\tge/png", "image/p\u00e4ng", "-a/b", "a/.b")) {
            assertEquals("for '$bad'", fallback, MimeRule.safe(bad))
        }
        assertEquals(fallback, MimeRule.safe(null))
    }

    @Test
    fun lengthIsBounded() {
        val ok = "a".repeat(127) + "/" + "b".repeat(127)
        assertEquals(ok, MimeRule.safe(ok))
        assertEquals(fallback, MimeRule.safe("a".repeat(128) + "/b"))
        assertEquals(fallback, MimeRule.safe("a/" + "b".repeat(128)))
        assertEquals(fallback, MimeRule.safe("a/" + "b".repeat(300)))
    }

    @Test
    fun theMetaKeepsOnlyTheSafeType() {
        assertEquals(fallback, AttachmentMeta("f", "text/plain; x=y", 1L, "t").mime)
        assertEquals("text/plain", AttachmentMeta("f", "text/plain", 1L, "t").mime)
    }
}
