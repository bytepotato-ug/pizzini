package app.pizzini.android.trust

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** The log and the keys the APK bundles are the files at the repository root; these are the same checks the app runs at start. */
class TransparencyLogTest {
    private val root = File(System.getProperty("pizzini.repo.root") ?: error("pizzini.repo.root not set"))
    private val ndjson = File(root, "transparency-log.ndjson").readText()
    private val ed = File(root, "operator-key.pub.pem").readText()
    private val slh = File(root, "operator-key-slh-dsa.pub.pem").readText()
    private val lines get() = ndjson.lines().filter { it.isNotBlank() }

    private fun shaOf(line: String): String = Regex("\"binary_sha256\":\"([0-9a-f]{64})\"").find(line)!!.groupValues[1]

    private fun unhex(s: String) = ByteArray(32) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    @Test
    fun everyRealEntryVerifiesWithBothSignatures() {
        val log = TransparencyLog.build(ndjson, ed, slh)
        assertEquals(lines.size, log.verifiedCount)
        assertEquals(0, log.rejectedCount)
        assertTrue(log.verifiedCount > 0)
    }

    @Test
    fun aKnownRelayBinaryIsFoundAndAnUnknownOneIsNot() {
        val log = TransparencyLog.build(ndjson, ed, slh)
        assertTrue(log.contains(unhex(shaOf(lines.last()))))
        assertFalse(log.contains(ByteArray(32) { 1 }))
    }

    @Test
    fun anEntryWithAChangedDigestIsRejected() {
        val line = lines.last()
        val sha = shaOf(line)
        val forged = line.replace(sha, sha.replaceRange(0, 1, if (sha[0] == '0') "1" else "0"))
        val log = TransparencyLog.build(forged, ed, slh)
        assertEquals(0, log.verifiedCount)
        assertEquals(1, log.rejectedCount)
        assertFalse(log.contains(unhex(sha)))
    }

    @Test
    fun anEntryWithoutTheSecondSignatureIsRejected() {
        val line = lines.last().replace(Regex("\"sig_slh_dsa_b64\":\"[^\"]*\""), "\"sig_slh_dsa_b64\":\"\"")
        assertEquals(0, TransparencyLog.build(line, ed, slh).verifiedCount)
    }

    @Test
    fun theWrongOperatorKeyTrustsNothing() {
        // Both keys swapped: neither signature verifies.
        assertEquals(0, TransparencyLog.build(ndjson, slh, ed).let { it.verifiedCount })
    }

    @Test
    fun anEmptyLogTrustsNothing() {
        assertFalse(TransparencyLog.EMPTY.contains(ByteArray(32)))
    }
}
