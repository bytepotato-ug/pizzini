package app.pizzini.android.qr

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

/** A QR code as a square grid of modules, `true` = dark. */
class QrMatrix(val size: Int, private val bits: BooleanArray) {
    operator fun get(x: Int, y: Int): Boolean = bits[y * size + x]
}

/**
 * QR encoding and decoding with ZXing core (Apache-2.0, pure Java, no Google Play Services and no ML Kit, so the app runs on
 * F-Droid and on phones without Google). The contact card is short text (`pizzini1://...`, about 80 characters).
 */
object QrCodes {
    /** The modules of [text], without the quiet zone (the UI draws that). Throws `WriterException` when it does not fit. */
    fun encode(text: String): QrMatrix {
        val hints = mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M, EncodeHintType.MARGIN to 0, EncodeHintType.CHARACTER_SET to "UTF-8")
        val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, hints)
        val size = m.width
        val bits = BooleanArray(size * size)
        for (y in 0 until size) for (x in 0 until size) bits[y * size + x] = m.get(x, y)
        return QrMatrix(size, bits)
    }

    /**
     * Read a QR code out of the Y (luminance) plane of a camera frame. [rowStride] is the distance between rows in [yPlane],
     * which can be larger than [width]. Returns null when there is no readable QR code in this frame (the normal case: the
     * analyzer calls this for every frame).
     */
    fun decode(yPlane: ByteArray, width: Int, height: Int, rowStride: Int = width): String? {
        val packed = if (rowStride == width) yPlane else ByteArray(width * height).also { out ->
            for (row in 0 until height) System.arraycopy(yPlane, row * rowStride, out, row * width, width)
        }
        // ZXing's detector fails on roughly 3 % of crisp, perfectly aligned codes in one orientation (a Checksum, Format or NotFound
        // error) while the same code, turned by 90 degrees, reads every time (measured on 20,000 random cards). So try both.
        return decodeOnce(packed, width, height) ?: decodeOnce(rotate90(packed, width, height), height, width)
    }

    private fun decodeOnce(luma: ByteArray, width: Int, height: Int): String? {
        val source = PlanarYUVLuminanceSource(luma, width, height, 0, 0, width, height, false)
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        return try {
            QRCodeReader().decode(bitmap, mapOf(DecodeHintType.TRY_HARDER to true, DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE))).text
        } catch (e: NotFoundException) {
            null
        } catch (e: com.google.zxing.ChecksumException) {
            null
        } catch (e: com.google.zxing.FormatException) {
            null
        }
    }

    /** [src] (width x height, tightly packed) turned a quarter circle; the result is height x width. */
    private fun rotate90(src: ByteArray, width: Int, height: Int): ByteArray {
        val out = ByteArray(src.size)
        for (y in 0 until height) for (x in 0 until width) out[(width - 1 - x) * height + y] = src[y * width + x]
        return out
    }

    /** Render [m] as a luminance image with a quiet zone, for tests and for the decoder round trip. */
    fun render(m: QrMatrix, scale: Int, quiet: Int = 4): Triple<ByteArray, Int, Int> {
        val side = (m.size + 2 * quiet) * scale
        val out = ByteArray(side * side) { 0xFF.toByte() }
        for (y in 0 until m.size) for (x in 0 until m.size) {
            if (!m[x, y]) continue
            for (dy in 0 until scale) for (dx in 0 until scale) {
                out[((y + quiet) * scale + dy) * side + (x + quiet) * scale + dx] = 0
            }
        }
        return Triple(out, side, side)
    }
}
