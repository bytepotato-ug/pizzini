package app.pizzini.android.media

import app.pizzini.android.TestJson
import app.pizzini.android.engine.MimeRule
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The media rules every platform keeps alike, replayed from the vectors next to the core
 * (`client-core/tests/vectors`). The same files run in Rust and on iOS: a format is sent from every phone or from none.
 */
class AttachmentMediaVectorTest {
    private fun load(name: String): Map<String, Any?> {
        val root = System.getProperty("pizzini.repo.root") ?: error("pizzini.repo.root not set")
        return TestJson.obj(TestJson.parse(File(root, "client-core/tests/vectors/$name").readText()))
    }

    private fun entries(file: Map<String, Any?>, key: String) =
        (file.getValue(key) as List<*>).map { TestJson.obj(it) }.also { assertTrue("$key is empty", it.isNotEmpty()) }

    private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    /** What differs, all of it at once: one run names every vector that is off. */
    private fun assertNone(off: List<String>) = assertEquals(emptyList<String>(), off)

    @Test
    fun thePolicyByNameTheContentCheckAndTheSafeTypeMatchTheVectors() {
        val file = load("attachment_media_vectors.json")
        assertNone(
            entries(file, "media_policy").mapNotNull { v ->
                val got = MetadataStripper.mediaPolicy(v["filename"] as String).name.lowercase()
                "policy ${v["filename"]}: $got".takeIf { got != v["expected"] }
            } + entries(file, "sniff_refused").mapNotNull { v ->
                val got = MetadataStripper.sniffRefused(unhex(v["head"] as String))
                "sniff ${v["head"]}: $got".takeIf { got != v["expected"] }
            } + entries(file, "safe_mime").mapNotNull { v ->
                val got = MimeRule.safe(v["input"] as String)
                "mime ${v["input"]}: $got".takeIf { got != v["expected"] }
            },
        )
    }

    @Test
    fun theByteRulesMatchTheVectors() {
        assertNone(
            entries(load("media_strip_vectors.json"), "vectors").mapNotNull { v ->
                val name = when (val rule = v["rule"]) {
                    "id3_ape" -> "a.mp3"
                    "wav" -> "a.wav"
                    "iso" -> "a.mp4"
                    "heif" -> "a.heic"
                    else -> error("unknown rule $rule")
                }
                val got = try {
                    hex(MetadataStripper.strip(unhex(v["input"] as String), name).bytes)
                } catch (e: MetadataStripper.StripException) {
                    "refused"
                }
                val want = if (v["refused"] == true) "refused" else v["output"] as String
                "${v["name"]}: $got".takeIf { got != want }
            },
        )
    }
}
