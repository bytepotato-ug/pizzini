package app.pizzini.android.lock

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PasscodeVerifierTest {
    private val kdf = FakeKdf()
    private val v = PasscodeVerifier(kdf)

    @Test
    fun aSlotIsSaltAndHashAndNeverThePasscode() {
        val slot = v.makeSlot("correct horse")
        assertEquals(64, slot.size)
        val text = String(slot, Charsets.ISO_8859_1)
        assertFalse(text.contains("correct horse"))
        assertTrue(v.verify("correct horse", slot))
        assertFalse(v.verify("correct horsf", slot))
        assertFalse(v.verify("", slot))
    }

    @Test
    fun twoSlotsOfTheSamePasscodeDiffer() {
        val a = v.makeSlot("same passcode")
        val b = v.makeSlot("same passcode")
        assertNotEquals(a.toList(), b.toList())
        assertTrue(v.verify("same passcode", a) && v.verify("same passcode", b))
    }

    @Test
    fun checkClassifiesRealDuressAndNeither() {
        val real = v.makeSlot("real-pass-1")
        val duress = v.makeSlot("duress-pass-2")
        assertEquals(Match.REAL, v.check("real-pass-1", real, duress))
        assertEquals(Match.DURESS, v.check("duress-pass-2", real, duress))
        assertEquals(Match.NEITHER, v.check("something else", real, duress))
        assertEquals(Match.NEITHER, v.check("", real, duress))
    }

    @Test
    fun duressWinsWhenBothSlotsHoldTheSamePasscode() {
        val slotA = v.makeSlot("identical")
        val slotB = v.makeSlot("identical")
        assertEquals(Match.DURESS, v.check("identical", slotA, slotB))
    }

    /** Every check costs two derivations, whichever slots exist and whatever was typed: latency does not tell the three results apart. */
    @Test
    fun checkAlwaysRunsExactlyTwoDerivations() {
        val real = v.makeSlot("real-pass-1")
        val duress = v.makeSlot("duress-pass-2")
        val cases = listOf(
            Triple("real-pass-1", real, duress),
            Triple("duress-pass-2", real, duress),
            Triple("wrong entry", real, duress),
            Triple("real-pass-1", real, null),
            Triple("wrong entry", real, null),
            Triple("anything", null, null),
            Triple("", real, duress),
        )
        for ((entry, r, d) in cases) {
            val before = kdf.calls.get()
            v.check(entry, r, d)
            assertEquals("entry=$entry real=${r != null} duress=${d != null}", 2, kdf.calls.get() - before)
        }
    }

    @Test
    fun anUnsetSlotNeverMatches() {
        // Whatever is typed, the all zero dummy slot is no match, and a missing duress slot gives no duress.
        val real = v.makeSlot("real-pass-1")
        assertEquals(Match.REAL, v.check("real-pass-1", real, null))
        assertEquals(Match.NEITHER, v.check("duress-pass-2", real, null))
        assertEquals(Match.NEITHER, v.check("real-pass-1", null, null))
    }

    @Test
    fun aMalformedSlotCountsAsUnset() {
        assertFalse(v.verify("x".repeat(8), ByteArray(10)))
        assertEquals(Match.NEITHER, v.check("x".repeat(8), ByteArray(10), ByteArray(65)))
    }

    @Test
    fun constantTimeEqualsComparesEveryByte() {
        val a = ByteArray(32) { it.toByte() }
        assertTrue(PasscodeVerifier.constantTimeEquals(a, a.copyOf()))
        for (i in a.indices) {
            val b = a.copyOf().also { it[i] = (it[i] + 1).toByte() }
            assertFalse("differs at $i", PasscodeVerifier.constantTimeEquals(a, b))
        }
        assertFalse(PasscodeVerifier.constantTimeEquals(a, a.copyOf(31)))
    }

    // ───── the real Argon2id of the core ─────

    @Test
    fun theRealKdfUsesTheIosParametersAndVerifies() {
        assertEquals(65_536u, FfiKdf.MEMORY_KIB) // 64 MiB
        assertEquals(3u, FfiKdf.TIME_COST)
        assertEquals(1u, FfiKdf.PARALLELISM)
        val real = PasscodeVerifier(FfiKdf)
        val t0 = System.nanoTime()
        val slot = real.makeSlot("a real passcode")
        val one = (System.nanoTime() - t0) / 1_000_000
        assertEquals(64, slot.size)
        assertTrue(real.verify("a real passcode", slot))
        assertFalse(real.verify("a real passcodf", slot))
        // The same input gives the same output, and another salt another output.
        val salt = ByteArray(32) { 7 }
        val pass = "p".repeat(8).toByteArray()
        assertArrayEquals(FfiKdf.derive(pass, salt), FfiKdf.derive(pass, salt))
        assertNotEquals(FfiKdf.derive(pass, salt).toList(), FfiKdf.derive(pass, ByteArray(32) { 8 }).toList())
        println("argon2id 64 MiB x3 on this JVM: one derivation took about $one ms (includes first load of the native library)")
    }

    @Test
    fun theRealKdfAnswersTheDuressCheckInTwoRuns() {
        val real = PasscodeVerifier(FfiKdf)
        val r = real.makeSlot("real-pass-1")
        val d = real.makeSlot("duress-pass-2")
        assertEquals(Match.REAL, real.check("real-pass-1", r, d))
        assertEquals(Match.DURESS, real.check("duress-pass-2", r, d))
        assertEquals(Match.NEITHER, real.check("neither-pass", r, d))
    }
}
