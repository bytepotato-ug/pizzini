package app.pizzini.android.trust

import app.pizzini.android.TestJson
import app.pizzini.android.engine.RelayReport
import app.pizzini.android.ui.relayWarning
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.Base64

/** The real log the APK bundles, and the vector file every implementation of the log rules is held to. */
class TransparencyLogTest {
    private val root = File(System.getProperty("pizzini.repo.root") ?: error("pizzini.repo.root not set"))
    private val ndjson = File(root, "transparency-log.ndjson").readText()
    private val lines = ndjson.lines().filter { it.isNotBlank() }

    private val vectors = TestJson.obj(TestJson.parse(File(root, "scripts/testvectors/transparency-log-v2.json").readText()))
    private val vectorLines = TestJson.obj(vectors["lines"])
    private val vectorCases = (vectors["cases"] as List<*>).map { TestJson.obj(it) }

    private fun vectorKey(name: String) = Base64.getDecoder().decode(TestJson.obj(vectors["keys"])[name] as String)

    private fun evaluateCase(name: String, recovery: Boolean = true): TransparencyLog {
        val case = vectorCases.single { it["name"] == name }
        val bytes = (case["log"] as List<*>).joinToString("") { vectorLines[it as String] as String + "\n" }.toByteArray()
        return if (recovery) {
            TransparencyLog.evaluate(bytes, vectorKey("primary_ed"), vectorKey("primary_slh"), vectorKey("recovery_ed"), vectorKey("recovery_slh"))
        } else {
            TransparencyLog.evaluate(bytes, vectorKey("primary_ed"), vectorKey("primary_slh"))
        }
    }

    private fun shaOf(line: String): String = Regex("\"binary_sha256\":\"([0-9a-f]{64})\"").find(line)!!.groupValues[1]

    private fun unhex(s: String) = ByteArray(32) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun evaluate(text: String) = TransparencyLog.evaluate(text.toByteArray())

    @Test
    fun theRealLogIsValidUnderThePinnedKeys() {
        val log = evaluate(ndjson)
        assertNull(log.failure)
        assertTrue(log.verifiedCount > 0)
        assertEquals(Verdict.VERIFIED, log.verdict(unhex(shaOf(lines.last()))))
        assertEquals(Verdict.MISMATCH, log.verdict(ByteArray(32) { 1 }))
    }

    @Test
    fun oneForgedLineDiscardsTheWholeLog() {
        val line = lines.last()
        val sha = shaOf(line)
        val forged = line.replace(sha, sha.replaceRange(0, 1, if (sha[0] == '0') "1" else "0"))
        val log = evaluate(ndjson.replace(line, forged))
        assertEquals("bad_signature:${lines.size}", log.failure)
        assertEquals(0, log.verifiedCount)
        assertEquals(Verdict.UNVERIFIABLE, log.verdict(unhex(shaOf(lines.first()))))
    }

    @Test
    fun aMissingSecondSignatureIsRefused() {
        val line = lines.last().replace(Regex("\"sig_slh_dsa_b64\":\"[^\"]*\""), "\"sig_slh_dsa_b64\":\"\"")
        assertEquals(0, evaluate(ndjson.replace(lines.last(), line)).verifiedCount)
    }

    @Test
    fun noLogMeansUnverifiable() {
        assertEquals(Verdict.UNVERIFIABLE, TransparencyLog.EMPTY.verdict(ByteArray(32)))
        assertEquals(Verdict.UNVERIFIABLE, evaluate("").verdict(ByteArray(32)))
    }

    @Test
    fun everyVectorCaseEndsAsTheFileSays() {
        for (case in vectorCases) {
            val name = case["name"] as String
            val log = evaluateCase(name)
            val expect = TestJson.obj(case["expect"])
            if ("ok" in expect) {
                val ok = TestJson.obj(expect["ok"])
                assertNull(name, log.failure)
                assertEquals(name, (ok["active_relay"] as List<*>).size, log.verifiedCount)
            } else {
                assertEquals(name, "${expect["error"]}:${expect["line"]}", log.failure)
            }
        }
    }

    @Test
    fun theVerdictsOfTheVectorFile() {
        val expected = (vectors["verdicts"] as List<*>).map { TestJson.obj(it) }.filter { it["case"] != null }
        assertTrue(expected.size > 10)
        for (v in expected) {
            val verdict = evaluateCase(v["case"] as String).verdict(unhex(v["hash"] as String))
            assertEquals("$v", v["expect"], verdict.name.lowercase())
        }
    }

    @Test
    fun aRecoveryLineIsRefusedWhileNoRecoveryKeyIsPinned() {
        assertNull(evaluateCase("ok_retire_cut").failure)
        assertTrue(evaluateCase("ok_retire_cut", recovery = false).failure!!.startsWith("bad_signature:"))
    }

    private fun report(verdict: Verdict) = RelayReport("r", 5, 0, "1", "2", "3", verdict)

    @Test
    fun theChatListWarnsForAWithdrawnOrUnknownBuildOnly() {
        assertNull(relayWarning(emptyList()))
        assertNull(relayWarning(listOf(report(Verdict.VERIFIED), report(Verdict.UNVERIFIABLE))))
        assertEquals(Verdict.MISMATCH, relayWarning(listOf(report(Verdict.VERIFIED), report(Verdict.MISMATCH))))
        assertEquals(Verdict.REVOKED, relayWarning(listOf(report(Verdict.MISMATCH), report(Verdict.REVOKED))))
    }
}
