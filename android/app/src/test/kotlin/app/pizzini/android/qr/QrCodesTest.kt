package app.pizzini.android.qr

import app.pizzini.ffi.PizziniStore
import app.pizzini.ffi.contactCardEncode
import app.pizzini.ffi.contactCardParse
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The card path: identity, card text, QR matrix, rendered camera frame, decoded text, parsed card. */
class QrCodesTest {
    private fun ownCard(): Pair<ByteArray, String> {
        PizziniStore.create().use { store ->
            val id = store.identityPublic()
            return id to contactCardEncode(id, store.ownListFingerprint() ?: ByteArray(0), false)
        }
    }

    @Test
    fun theCardSurvivesEncodeRenderDecodeParse() {
        val (id, text) = ownCard()
        val matrix = QrCodes.encode(text)
        assertTrue("a card is a small version", matrix.size in 21..80)
        val (pixels, w, h) = QrCodes.render(matrix, scale = 6)
        val decoded = QrCodes.decode(pixels, w, h)
        assertEquals(text, decoded)
        assertArrayEquals(id, contactCardParse(decoded!!).peerId)
    }

    @Test
    fun aFrameWithRowPaddingDecodesToo() {
        // Camera planes are often wider than the image: rowStride > width.
        // A fixed card: with a random one this test was a coin toss (see manyRandomCardsAllDecode).
        val text = "pizzini1://05" + "ab".repeat(32) + "@:7777"
        val (pixels, w, h) = QrCodes.render(QrCodes.encode(text), scale = 5)
        val stride = w + 24
        val padded = ByteArray(stride * h) { 0x77 }
        for (row in 0 until h) System.arraycopy(pixels, row * w, padded, row * stride, w)
        assertEquals(text, QrCodes.decode(padded, w, h, stride))
    }

    @Test
    fun manyRandomCardsAllDecode() {
        // Pure Kotlin, no native library. Before the rotated retry in QrCodes.decode about 3 % of these failed.
        val rnd = java.util.Random(20261209)
        val failed = mutableListOf<String>()
        repeat(3000) { i ->
            val key = ByteArray(if (rnd.nextBoolean()) 32 else 64).also { rnd.nextBytes(it) }.joinToString("") { "%02x".format(it) }
            val text = "pizzini1://05" + key + if (rnd.nextBoolean()) "@:7777" else ""
            val scale = 4 + i % 3
            val (pixels, w, h) = QrCodes.render(QrCodes.encode(text), scale)
            val stride = if (i % 2 == 0) w else w + 24
            val frame = if (stride == w) pixels else ByteArray(stride * h) { 0x77 }.also { f ->
                for (row in 0 until h) System.arraycopy(pixels, row * w, f, row * stride, w)
            }
            if (QrCodes.decode(frame, w, h, stride) != text) failed += "scale=$scale stride=$stride $text"
        }
        // ZXing still misses about 1 in 30,000 in both orientations; a regression to the single orientation gives ~90 of 3000.
        assertTrue("${failed.size} of 3000 failed, first: ${failed.take(3)}", failed.size <= 3)
    }

    @Test
    fun aFrameWithoutACodeGivesNull() {
        val blank = ByteArray(320 * 240) { 0x80.toByte() }
        assertNull(QrCodes.decode(blank, 320, 240))
        val noise = ByteArray(320 * 240) { ((it * 31 + it / 7) % 251).toByte() }
        assertNull(QrCodes.decode(noise, 320, 240))
    }

    @Test
    fun aQrCodeThatIsNotACardDecodesButTheCardParserRefusesIt() {
        val (pixels, w, h) = QrCodes.render(QrCodes.encode("https://example.com/not-a-card"), scale = 6)
        val text = QrCodes.decode(pixels, w, h)
        assertNotNull(text)
        val refused = runCatching { contactCardParse(text!!) }.isFailure
        assertTrue(refused)
    }

    @Test
    fun theMatrixIsSquareAndHasFinderPatterns() {
        val m = QrCodes.encode("pizzini1://05" + "ab".repeat(32) + "@:7777")
        // Top left finder pattern: a dark 7x7 ring with a dark 3x3 centre.
        for (i in 0 until 7) {
            assertTrue(m[i, 0]); assertTrue(m[0, i]); assertTrue(m[i, 6]); assertTrue(m[6, i])
        }
        assertTrue(m[3, 3])
        assertTrue(!m[1, 1])
    }
}
