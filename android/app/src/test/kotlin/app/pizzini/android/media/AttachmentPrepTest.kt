package app.pizzini.android.media

import app.pizzini.android.engine.FileWarning
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream

/** The step between the file picker and `send_file`, with the real limits and name rules of the Rust core. */
class AttachmentPrepTest {
    private fun prep(name: String, bytes: ByteArray, mime: String? = null, declared: Long? = bytes.size.toLong()) =
        AttachmentPrep.prepare(name, mime, declared) { ByteArrayInputStream(bytes) }

    private fun ready(o: AttachmentPrep.Outcome) = (o as? AttachmentPrep.Outcome.Ready ?: error("not ready: $o")).file

    @Test
    fun aPhotoLeavesWithoutGpsAndTheUserIsTold() {
        val photo = ImageFixtures.jpegWithEverything()
        val f = ready(prep("IMG_0001.JPG", photo, "image/jpeg"))
        assertTrue(f.metadataStripped)
        assertEquals("image/jpeg", f.mime)
        assertEquals(FileWarning.NONE, f.warning)
        assertFalse(String(f.bytes, Charsets.ISO_8859_1).contains(ImageFixtures.MAKE))
        assertFalse(String(f.bytes, Charsets.ISO_8859_1).contains(ImageFixtures.SERIAL))
        assertTrue(f.bytes.size < photo.size)
    }

    @Test
    fun aMimeTypeIsGuessedFromTheBytesWhenThePickerGivesNone() {
        assertEquals("image/png", ready(prep("x.bin", ImageFixtures.pngWithEverything(), null)).mime)
        assertEquals("image/webp", ready(prep("x.bin", ImageFixtures.webpWithEverything(), "application/octet-stream")).mime)
    }

    @Test
    fun otherFilesPassThroughUnchangedAndDocumentsCarryTheirWarning() {
        val text = "hello".toByteArray()
        val t = ready(prep("notes.txt", text, "text/plain"))
        assertArrayEquals(text, t.bytes)
        assertFalse(t.metadataStripped)
        assertEquals(FileWarning.NONE, t.warning)
        assertEquals(FileWarning.AUTHOR_INFO, ready(prep("report.pdf", "%PDF-1.4".toByteArray(), "application/pdf")).warning)
        assertEquals(FileWarning.EXECUTABLE, ready(prep("setup.exe", byteArrayOf(1, 2, 3))).warning)
    }

    @Test
    fun theSizeLimitOfTheProtocolIsEnforcedByTheDeclaredSizeAndByTheBytes() {
        val max = 1024L * 64 * 1024
        val a = prep("big.bin", byteArrayOf(1), declared = max + 1)
        assertTrue(a is AttachmentPrep.Outcome.TooLarge)
        assertEquals(max, (a as AttachmentPrep.Outcome.TooLarge).max)
        // A provider that reports no size, or a wrong one, is stopped by the read itself.
        val endless = object : InputStream() {
            var left = max + 10
            override fun read(): Int = if (left-- > 0) 0 else -1
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (left <= 0) return -1
                val n = minOf(len.toLong(), left).toInt()
                left -= n
                return n
            }
        }
        assertTrue(AttachmentPrep.prepare("lies.bin", null, 10L) { endless } is AttachmentPrep.Outcome.TooLarge)
        // Exactly at the limit is fine.
        assertTrue(prep("edge.bin", ByteArray(1000), declared = 1000) is AttachmentPrep.Outcome.Ready)
    }

    @Test
    fun typesThatRunWhenTappedAreRefusedBeforeAnythingIsRead() {
        var opened = false
        val o = AttachmentPrep.prepare("picture.svg", "image/svg+xml", 10L) { opened = true; ByteArrayInputStream(ByteArray(10)) }
        assertTrue(o is AttachmentPrep.Outcome.Blocked)
        assertFalse("the file was not even opened", opened)
        assertTrue(prep("evil.mobileconfig", ByteArray(5)) is AttachmentPrep.Outcome.Blocked)
    }

    @Test
    fun aFileThatCannotBeReadOrCleanedIsNeverSentAsItIs() {
        assertTrue(prep("empty.txt", ByteArray(0)) is AttachmentPrep.Outcome.CouldNotProcess)
        assertTrue(prep("fake.jpg", "not a picture, but it may hold a secret".toByteArray()) is AttachmentPrep.Outcome.CouldNotProcess)
        val broken = object : InputStream() {
            override fun read(): Int = throw IOException("provider died")
        }
        assertTrue(AttachmentPrep.prepare("a.txt", null, null) { broken } is AttachmentPrep.Outcome.CouldNotProcess)
        assertTrue(AttachmentPrep.prepare("a.txt", null, null) { null } is AttachmentPrep.Outcome.CouldNotProcess)
        assertTrue(AttachmentPrep.prepare("a.txt", null, null) { throw SecurityException("permission revoked") } is AttachmentPrep.Outcome.CouldNotProcess)
    }

    @Test
    fun aFormatThatCannotBeCleanedIsReportedAsSuchAndNeverSent() {
        val tiffHead = byteArrayOf(0x49, 0x49, 0x2A, 0x00, 8, 0, 0, 0)
        for (n in listOf("shot.dng", "movie.mkv", "song.flac", "clip.3gp", "photo.avif", "raw.dat", "photo.jpg")) {
            val o = prep(n, tiffHead)
            assertTrue("$n: $o", o is AttachmentPrep.Outcome.UnsupportedMedia)
        }
        assertEquals("shot.dng", (prep("shot.dng", tiffHead) as AttachmentPrep.Outcome.UnsupportedMedia).filename)
    }

    @Test
    fun aPdfStillGoesOutWithItsWarning() {
        val f = ready(prep("report.pdf", "%PDF-1.4 Author".toByteArray(), "application/pdf"))
        assertFalse(f.metadataStripped)
        assertEquals(FileWarning.AUTHOR_INFO, f.warning)
    }

    @Test
    fun aFileProviderThatFailsAtAnyStepGivesAnOutcomeInsteadOfEndingTheApp() {
        for (e in listOf<Exception>(SecurityException("grant revoked"), IllegalArgumentException("bad column"), IllegalStateException("closed"))) {
            val o = AttachmentPrep.guarded({ "a.pdf" }) { throw e }
            assertTrue(o is AttachmentPrep.Outcome.CouldNotProcess)
            assertEquals("a.pdf", (o as AttachmentPrep.Outcome.CouldNotProcess).filename)
        }
        val ok = AttachmentPrep.guarded({ "x" }) { prep("n.txt", "hi".toByteArray()) }
        assertTrue(ok is AttachmentPrep.Outcome.Ready)
    }

    @Test
    fun theNameThatGoesOutIsTheNameOfTheCoreSanitizer() {
        val f = ready(prep("../../etc/pass‮wd.txt", "x".toByteArray()))
        assertFalse(f.filename.contains('/'))
        assertFalse(f.filename.contains('‮'))
        assertTrue(f.filename.isNotEmpty())
    }
}
