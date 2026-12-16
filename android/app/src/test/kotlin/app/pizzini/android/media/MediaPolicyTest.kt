package app.pizzini.android.media

import app.pizzini.android.media.MetadataStripper.MediaPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Which photo, video and audio formats may be sent: the list by name and the formats recognised by their first bytes. */
class MediaPolicyTest {
    private fun hex(s: String): ByteArray = s.filterNot { it == ' ' }.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private val clean = "jpg jpeg jpe jfif png webp gif heic heif mp4 m4v mov m4a wav mp3 aac caf".split(' ')
    private val refuse = ("heics avif tif tiff bmp jp2 j2k jpx jxl psd dng cr2 cr3 nef nrw arw orf rw2 raf srw pef raw " +
        "3gp 3g2 mkv webm avi wmv flv mpg mpeg mts m2ts qt ogv flac ogg oga opus wma aiff aif aifc amr mid midi").split(' ')

    @Test
    fun everyExtensionOfTheListHasItsPolicyInAnyCase() {
        for (e in clean) {
            assertEquals(e, MediaPolicy.CLEAN, MetadataStripper.mediaPolicy("a.$e"))
            assertEquals(e, MediaPolicy.CLEAN, MetadataStripper.mediaPolicy("A.${e.uppercase()}"))
        }
        for (e in refuse) {
            assertEquals(e, MediaPolicy.REFUSE, MetadataStripper.mediaPolicy("a.$e"))
            assertEquals(e, MediaPolicy.REFUSE, MetadataStripper.mediaPolicy("A.${e.uppercase()}"))
        }
    }

    @Test
    fun otherNamesAreOtherAndOnlyTheTextAfterTheLastDotCounts() {
        for (n in listOf("a.pdf", "a.zip", "a.txt", "photo", "a.tar.gz", "photo.jpg.zip", "mkv")) {
            assertEquals(n, MediaPolicy.OTHER, MetadataStripper.mediaPolicy(n))
        }
        assertEquals(MediaPolicy.CLEAN, MetadataStripper.mediaPolicy(".jpg"))
        assertEquals(MediaPolicy.REFUSE, MetadataStripper.mediaPolicy("holiday.jpg.dng"))
    }

    @Test
    fun theFormatsThatCannotBeCleanedAreRecognisedByTheirFirstBytes() {
        val yes = listOf(
            "49492A00", "4D4D002A", "4F676753", "664C6143", "1A45DFA3", "3026B2758E66CF11",
            "52494646 00000000 41564920", "464F524D 00000000 41494646", "464F524D 00000000 41494643",
            "4D546864", "0000000C6A502020", "FF0A", "0000000C4A584C20",
        )
        for (h in yes) assertTrue(h, MetadataStripper.sniffRefused(hex(h)))
        val no = listOf(
            "FFD8FF", "89504E470D0A1A0A", "52494646 00000000 57415645", "52494646 00000000 57454250",
            "00000018667479706D703432", "", "49492A", "FFFB9000",
        )
        for (h in no) assertFalse(h, MetadataStripper.sniffRefused(hex(h)))
    }

    private fun assertUnsupported(d: ByteArray, name: String) {
        try {
            MetadataStripper.strip(d, name)
            fail("$name must not be sent")
        } catch (_: MetadataStripper.UnsupportedMediaException) {
        }
    }

    @Test
    fun aRefusedFormatIsNeverSentWhateverItIsCalledOrContains() {
        // By name, even when the bytes are a picture the container parsers would clean.
        assertUnsupported(ImageFixtures.jpegWithEverything(), "photo.dng")
        assertUnsupported(ImageFixtures.pngWithEverything(), "photo.avif")
        assertUnsupported(hex("00000018667479703367703400000000"), "clip.3gp")
        assertUnsupported("x".toByteArray(), "song.flac")
        // By content, under a harmless or a missing name.
        assertUnsupported(hex("49492A00 08000000 0000"), "raw.dat")
        assertUnsupported(hex("49492A00 08000000 0000"), "photo.jpg")
        assertUnsupported(hex("4F676753 00020000"), "song.mp3")
        assertUnsupported(hex("1A45DFA3 9F42"), "movie")
        assertUnsupported(hex("52494646 24000000 41564920 4C495354"), "clip.mp4")
        assertUnsupported(hex("FF0A 00"), "x.png")
    }

    @Test
    fun aCleanableFormatUnderAWrongNameIsStillCleaned() {
        val r = MetadataStripper.strip(ImageFixtures.jpegWithEverything(), "holiday.dat")
        assertEquals(MetadataStripper.Kind.JPEG, r.kind)
        assertTrue(r.changed)
    }

    @Test
    fun aCleanableNameOverBytesThatAreNotThatFormatIsRefusedAsDamagedNotAsUnsupported() {
        for (n in listOf("a.mp4", "a.jpg", "a.m4a", "a.heic", "a.wav")) {
            try {
                MetadataStripper.strip("random bytes".toByteArray(), n)
                fail("$n must be refused")
            } catch (e: MetadataStripper.UnsupportedMediaException) {
                fail("$n is a supported format, only this file is damaged")
            } catch (_: MetadataStripper.StripException) {
            }
        }
    }

    @Test
    fun aPdfAndOtherFilesPassUnchanged() {
        val pdf = "%PDF-1.4 Author (Someone)".toByteArray()
        val r = MetadataStripper.strip(pdf, "report.pdf")
        assertEquals(MetadataStripper.Kind.UNKNOWN, r.kind)
        assertFalse(r.changed)
    }
}
