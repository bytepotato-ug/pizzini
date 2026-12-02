package app.pizzini.android.security

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

class SealerTest {
    private val aad = "place".toByteArray()

    @Test
    fun roundTrip() {
        val s = Sealer(Sealer.randomKey())
        val plain = "Hallo Welt, 你好".toByteArray()
        val sealed = s.seal(plain, aad)
        assertEquals(1 + 12 + plain.size + 16, sealed.size)
        assertArrayEquals(plain, s.open(sealed, aad))
        // The empty record works too.
        assertArrayEquals(ByteArray(0), s.open(s.seal(ByteArray(0), aad), aad))
    }

    @Test
    fun theSamePlaintextSealsDifferentlyEachTime() {
        val s = Sealer(Sealer.randomKey())
        assertFalse(s.seal("x".toByteArray(), aad).contentEquals(s.seal("x".toByteArray(), aad)))
    }

    @Test
    fun wrongKeyFails() {
        val sealed = Sealer(Sealer.randomKey()).seal("secret".toByteArray(), aad)
        assertThrows(SealException::class.java) { Sealer(Sealer.randomKey()).open(sealed, aad) }
    }

    @Test
    fun wrongPlaceFails() {
        val s = Sealer(Sealer.randomKey())
        val sealed = s.seal("secret".toByteArray(), aad)
        assertThrows(SealException::class.java) { s.open(sealed, "other place".toByteArray()) }
    }

    @Test
    fun everyChangedByteFails() {
        val s = Sealer(Sealer.randomKey())
        val sealed = s.seal("secret message".toByteArray(), aad)
        for (i in sealed.indices) {
            val t = sealed.copyOf()
            t[i] = (t[i].toInt() xor 1).toByte()
            assertThrows("byte $i", SealException::class.java) { s.open(t, aad) }
        }
        assertThrows(SealException::class.java) { s.open(sealed.copyOf(sealed.size - 1), aad) }
        assertThrows(SealException::class.java) { s.open(ByteArray(3), aad) }
    }

    @Test
    fun keySizeIsChecked() {
        assertThrows(IllegalArgumentException::class.java) { Sealer(ByteArray(16)) }
    }
}
