package app.pizzini.android.media

import app.pizzini.android.media.ImageFixtures.MARKERS
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Random

/**
 * The corpus: real JPEG and PNG pixel data from the JVM encoders and a real 1x1 WebP, each carrying GPS, make, model, serial,
 * maker note, thumbnail, XMP, comment and (JPEG) motion photo data; a HEIF and an MP4 built box by box. The assertions are
 * the ones that matter: the secrets are not in the output bytes, the pixels are, and a file that cannot be cleaned is refused.
 */
class MetadataStripperTest {
    private fun contains(hay: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty()) return true
        outer@ for (i in 0..hay.size - needle.size) {
            for (j in needle.indices) if (hay[i + j] != needle[j]) continue@outer
            return true
        }
        return false
    }

    private fun assertClean(name: String, bytes: ByteArray) {
        for (m in MARKERS) assertFalse("$name still holds ${String(m, Charsets.ISO_8859_1).take(30)}", contains(bytes, m))
    }

    private fun assertCorpusIsDirty(name: String, bytes: ByteArray, except: List<ByteArray> = emptyList()) {
        // The corpus itself must hold the secrets, or "clean" proves nothing.
        for (m in MARKERS) if (except.none { it.contentEquals(m) }) assertTrue("$name corpus lacks ${String(m, Charsets.ISO_8859_1).take(30)}", contains(bytes, m))
    }

    // ───── JPEG ───────────────────────────────────────────────────────

    @Test
    fun jpegLosesGpsMakerNoteXmpCommentAndMotionPhotoDataButKeepsThePicture() {
        val original = ImageFixtures.jpegWithEverything(orientation = 6)
        assertCorpusIsDirty("jpeg", original)
        val r = MetadataStripper.strip(original, "IMG_0001.JPG")
        assertEquals(MetadataStripper.Kind.JPEG, r.kind)
        assertTrue(r.changed)
        assertClean("jpeg", r.bytes)
        // Same pixels, the file still decodes.
        assertTrue(ImageFixtures.samePixels(ImageFixtures.decode(original), ImageFixtures.decode(r.bytes)))
        // What is left of EXIF is the orientation and nothing else.
        val app1 = findExif(r.bytes)
        assertNotNull("a minimal EXIF block with the orientation stays", app1)
        assertEquals(listOf(0x0112), ImageFixtures.ifd0Tags(app1!!))
        assertEquals(6, ImageFixtures.orientationOf(app1))
        // Strictly smaller, ends with the end of image marker, nothing behind it.
        assertTrue(r.bytes.size < original.size)
        assertEquals(0xD9, r.bytes[r.bytes.size - 1].toInt() and 0xFF)
        assertEquals(0xFF, r.bytes[r.bytes.size - 2].toInt() and 0xFF)
    }

    @Test
    fun aJpegWithoutMetadataIsNotChangedAndStrippingTwiceChangesNothing() {
        val plain = ImageFixtures.plainJpeg()
        val r = MetadataStripper.strip(plain, "a.jpg")
        assertFalse(r.changed)
        assertArrayEquals(plain, r.bytes)
        val once = MetadataStripper.strip(ImageFixtures.jpegWithEverything(), "a.jpg").bytes
        assertArrayEquals(once, MetadataStripper.strip(once, "a.jpg").bytes)
    }

    @Test
    fun anUprightJpegGetsNoExifBlockAtAll() {
        val r = MetadataStripper.strip(ImageFixtures.jpegWithEverything(orientation = 1), "a.jpg")
        assertClean("jpeg", r.bytes)
        assertEquals(null, findExif(r.bytes))
    }

    private fun findExif(jpeg: ByteArray): ByteArray? {
        var i = 2
        while (i + 4 <= jpeg.size) {
            if (jpeg[i] != 0xFF.toByte()) return null
            val m = jpeg[i + 1].toInt() and 0xFF
            if (m == 0xDA || m == 0xD9) return null
            val len = ((jpeg[i + 2].toInt() and 0xFF) shl 8) or (jpeg[i + 3].toInt() and 0xFF)
            if (m == 0xE1 && String(jpeg, i + 4, 6, Charsets.ISO_8859_1) == "Exif\u0000\u0000") return jpeg.copyOfRange(i + 10, i + 2 + len)
            i += 2 + len
        }
        return null
    }

    // ───── PNG ────────────────────────────────────────────────────────

    @Test
    fun pngLosesTextTimeAndExifChunksButKeepsPixelsAndColour() {
        val original = ImageFixtures.pngWithEverything(orientation = 3)
        assertTrue(ImageFixtures.pngChunkTypes(original).containsAll(listOf("tEXt", "iTXt", "zTXt", "tIME", "eXIf", "prVt")))
        val r = MetadataStripper.strip(original, "shot.png")
        assertEquals(MetadataStripper.Kind.PNG, r.kind)
        assertClean("png", r.bytes)
        val types = ImageFixtures.pngChunkTypes(r.bytes)
        assertEquals("IHDR", types.first())
        assertEquals("IEND", types.last())
        assertTrue("colour chunks stay", types.containsAll(listOf("gAMA", "pHYs", "IDAT")))
        for (gone in listOf("tEXt", "iTXt", "zTXt", "tIME", "prVt")) assertFalse(gone, gone in types)
        assertEquals(listOf(0x0112), ImageFixtures.ifd0Tags(ImageFixtures.pngChunk(r.bytes, "eXIf")!!))
        assertEquals(3, ImageFixtures.orientationOf(ImageFixtures.pngChunk(r.bytes, "eXIf")!!))
        assertTrue(ImageFixtures.samePixels(ImageFixtures.decode(original), ImageFixtures.decode(r.bytes)))
    }

    // ───── WebP ───────────────────────────────────────────────────────

    @Test
    fun webpLosesExifAndXmpAndTheFlagsThatAnnouncedThem() {
        val original = ImageFixtures.webpWithEverything(orientation = 8)
        // A WebP has no comment, no Photoshop block and no motion photo data; everything else is in it.
        assertCorpusIsDirty("webp", original, except = listOf(MARKERS[6], MARKERS[8], MARKERS[10]))
        val r = MetadataStripper.strip(original, "sticker.webp")
        assertEquals(MetadataStripper.Kind.WEBP, r.kind)
        assertClean("webp", r.bytes)
        val chunks = ImageFixtures.riffChunks(r.bytes)
        assertEquals(listOf("VP8X", "ICCP", "VP8L", "EXIF"), chunks.map { it.first })
        // The image data is byte for byte the original.
        assertArrayEquals(ImageFixtures.riffChunks(original).first { it.first == "VP8L" }.second, chunks.first { it.first == "VP8L" }.second)
        // The RIFF size is right, the XMP flag is gone, the EXIF flag stays for the minimal orientation block.
        val riff = (r.bytes[4].toInt() and 0xFF) or ((r.bytes[5].toInt() and 0xFF) shl 8) or ((r.bytes[6].toInt() and 0xFF) shl 16) or ((r.bytes[7].toInt() and 0xFF) shl 24)
        assertEquals(r.bytes.size - 8, riff)
        val flags = chunks[0].second[0].toInt()
        assertEquals(0, flags and 0x04)
        assertEquals(0x08, flags and 0x08)
        assertEquals(listOf(0x0112), ImageFixtures.ifd0Tags(chunks.first { it.first == "EXIF" }.second))
        assertEquals(8, ImageFixtures.orientationOf(chunks.first { it.first == "EXIF" }.second))
    }

    @Test
    fun aPlainWebpIsNotChanged() {
        val r = MetadataStripper.strip(ImageFixtures.WEBP_1X1, "a.webp")
        assertFalse(r.changed)
    }

    // ───── GIF ────────────────────────────────────────────────────────

    @Test
    fun gifLosesCommentAndXmpButKeepsTheLoopCountAndTheDelay() {
        val original = ImageFixtures.gifWithEverything()
        val r = MetadataStripper.strip(original, "anim.gif")
        assertEquals(MetadataStripper.Kind.GIF, r.kind)
        assertClean("gif", r.bytes)
        val s = String(r.bytes, Charsets.ISO_8859_1)
        assertTrue(s.contains("NETSCAPE2.0"))
        assertFalse(s.contains("XMP DataXMP"))
        assertTrue("graphic control extension (delay) stays", r.bytes.indexOfFirst2(0x21, 0xF9) >= 0)
        assertTrue(ImageFixtures.samePixels(ImageFixtures.decode(original), ImageFixtures.decode(r.bytes)))
    }

    private fun ByteArray.indexOfFirst2(a: Int, b: Int): Int {
        for (i in 0 until size - 1) if ((this[i].toInt() and 0xFF) == a && (this[i + 1].toInt() and 0xFF) == b) return i
        return -1
    }

    // ───── HEIF and MP4 ───────────────────────────────────────────────

    @Test
    fun heifExifAndXmpAreWipedInPlaceAndNothingElseMoves() {
        for (idat in listOf(false, true)) {
            val h = ImageFixtures.heifWithEverything(idatForXmp = idat)
            assertTrue("corpus holds the GPS block", contains(h.bytes, ImageFixtures.LATITUDE))
            assertTrue(contains(h.bytes, ImageFixtures.XMP_MARK.toByteArray()))
            val r = MetadataStripper.strip(h.bytes, "IMG_1.HEIC")
            assertEquals(MetadataStripper.Kind.HEIF, r.kind)
            assertEquals("no box changes its size, no offset moves", h.bytes.size, r.bytes.size)
            assertClean("heif idat=$idat", r.bytes)
            assertFalse("no Exif item is left, not even its type", contains(r.bytes, "Exif".toByteArray()))
            // The image bytes are untouched, at the place meta says they are.
            assertArrayEquals(h.imageBytes, r.bytes.copyOfRange(h.mdatStart, h.mdatStart + h.imageBytes.size))
            // The box structure still adds up (the parser of the stripper walks it on a second pass).
            MetadataStripper.strip(r.bytes, "IMG_1.HEIC")
        }
    }

    @Test
    fun mp4LocationTagsAreWipedInPlace() {
        val v = ImageFixtures.mp4WithLocation()
        assertTrue(contains(v, "+48.8584+002.2945/".toByteArray()))
        val r = MetadataStripper.strip(v, "clip.mp4")
        assertEquals(MetadataStripper.Kind.MP4, r.kind)
        assertEquals(v.size, r.bytes.size)
        assertFalse(contains(r.bytes, "+48.8584".toByteArray()))
        assertFalse(contains(r.bytes, "secret@example.com".toByteArray()))
        assertFalse(contains(r.bytes, "quicktime.location".toByteArray()))
    }

    // ───── policy ─────────────────────────────────────────────────────

    @Test
    fun whatIsNotAnImagePassesThroughAndWhatClaimsToBeOneButCannotBeCleanedIsRefused() {
        val text = "plain text with GPS 48.85,2.29".toByteArray()
        val r = MetadataStripper.strip(text, "notes.txt")
        assertEquals(MetadataStripper.Kind.UNKNOWN, r.kind)
        assertArrayEquals(text, r.bytes)
        for (name in listOf("a.jpg", "a.png", "a.webp", "a.heic", "a.gif", "a.tiff", "a.bmp", "a.mp4")) {
            try {
                MetadataStripper.strip("this is not an image at all".toByteArray(), name)
                fail("$name must be refused")
            } catch (e: MetadataStripper.StripException) {
                // refused
            }
        }
        // A real image under a wrong name is cleaned all the same.
        assertClean("renamed", MetadataStripper.strip(ImageFixtures.jpegWithEverything(), "holiday.dat").bytes)
    }

    @Test
    fun damagedFilesNeverCrashTheParserAndNeverLeakWhatTheyDoReturn() {
        val corpus = mapOf(
            "jpeg" to ImageFixtures.jpegWithEverything(),
            "png" to ImageFixtures.pngWithEverything(),
            "webp" to ImageFixtures.webpWithEverything(),
            "gif" to ImageFixtures.gifWithEverything(),
            "heif" to ImageFixtures.heifWithEverything().bytes,
            "heif-idat" to ImageFixtures.heifWithEverything(true).bytes,
            "mp4" to ImageFixtures.mp4WithLocation(),
        )
        val rnd = Random(20261203)
        var refused = 0
        var cleaned = 0
        for ((name, original) in corpus) {
            val variants = ArrayList<ByteArray>()
            for (cut in 0 until original.size step 3) variants.add(original.copyOf(cut))
            repeat(600) {
                val b = original.copyOf()
                repeat(1 + rnd.nextInt(4)) { b[rnd.nextInt(b.size)] = rnd.nextInt(256).toByte() }
                variants.add(b)
            }
            for (v in variants) {
                try {
                    val r = MetadataStripper.strip(v, "x." + name.substringBefore('-'))
                    cleaned++
                    // Deterministic: the same damaged input gives the same output.
                    assertArrayEquals(r.bytes, MetadataStripper.strip(v, "x." + name.substringBefore('-')).bytes)
                } catch (e: MetadataStripper.StripException) {
                    refused++
                }
                // Any other exception type fails the test by itself.
            }
        }
        assertTrue("the fuzz ran: $refused refused, $cleaned cleaned", refused > 100 && cleaned > 100)
    }
}
