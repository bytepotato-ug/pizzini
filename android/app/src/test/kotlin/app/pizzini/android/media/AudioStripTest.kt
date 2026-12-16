package app.pizzini.android.media

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Tag removal for MP3, AAC and WAV, and the CAF filter reached through a chosen file: the byte rules of the audio formats. */
class AudioStripTest {
    private fun hex(s: String): ByteArray = s.filterNot { it == ' ' }.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private val frames = hex("FFFB9000AABBCCDD")

    private fun strip(d: ByteArray, name: String) = MetadataStripper.strip(d, name)

    private fun assertRefused(d: ByteArray, name: String) {
        try {
            strip(d, name)
            fail("$name must be refused")
        } catch (_: MetadataStripper.StripException) {
        }
    }

    private fun id3(version: Int, flags: Int, body: ByteArray, footer: Boolean = false): ByteArray {
        val size = ByteArray(4) { ((body.size ushr (7 * (3 - it))) and 0x7F).toByte() }
        val head = "ID3".toByteArray() + byteArrayOf(version.toByte(), 0, flags.toByte()) + size + body
        return if (footer) head + "3DI".toByteArray() + byteArrayOf(version.toByte(), 0, flags.toByte()) + size else head
    }

    @Test
    fun anId3v2AndAnId3v1TagAreCutAndTheFramesStay() {
        val file = id3(3, 0, "ABCDE".toByteArray()) + frames + "TAG".toByteArray() + ByteArray(125)
        assertEquals(151, file.size)
        val r = strip(file, "song.mp3")
        assertArrayEquals(frames, r.bytes)
        assertTrue(r.changed)
        assertEquals(MetadataStripper.Kind.AUDIO, r.kind)
    }

    @Test
    fun anId3v2TagWithAFooterIsCutWhole() {
        val file = id3(4, 0x10, "ABCDE".toByteArray(), footer = true) + frames
        assertArrayEquals(frames, strip(file, "song.mp3").bytes)
    }

    @Test
    fun severalId3v2TagsInARowAreAllCut() {
        val file = id3(3, 0, "ABCDE".toByteArray()) + id3(3, 0, "VWXYZ".toByteArray()) + id3(4, 0, ByteArray(0)) + frames
        assertArrayEquals(frames, strip(file, "a.aac").bytes)
    }

    @Test
    fun aFileWithoutATagIsNotChanged() {
        val r = strip(frames, "song.mp3")
        assertArrayEquals(frames, r.bytes)
        assertFalse(r.changed)
    }

    @Test
    fun id3v1ThenTagPlusThenApeAtTheEndAreCutInThatOrder() {
        val ape = ByteArray(16) + "APETAGEX".toByteArray() + hex("D0070000 30000000 01000000 00000000") + ByteArray(8)
        assertEquals(48, ape.size)
        val v1 = "TAG".toByteArray() + ByteArray(125)
        val plus = "TAG+".toByteArray() + ByteArray(223)
        assertArrayEquals(frames, strip(frames + ape, "x.mp3").bytes)
        assertArrayEquals(frames, strip(frames + ape + plus + v1, "x.mp3").bytes)
        assertArrayEquals(frames, strip(id3(3, 0, "ABCDE".toByteArray()) + frames + ape + v1, "x.aac").bytes)
    }

    @Test
    fun anApeTagWithAHeaderIsCutWithItsHeader() {
        val footer = "APETAGEX".toByteArray() + hex("D0070000 30000000 01000000 00000080") + ByteArray(8)
        val header = "APETAGEX".toByteArray() + hex("D0070000 30000000 01000000 00000080") + ByteArray(8)
        val file = frames + header + ByteArray(16) + footer
        assertArrayEquals(frames, strip(file, "x.mp3").bytes)
    }

    @Test
    fun id3AndApeSizesThatDoNotAddUpAreRefused() {
        assertRefused(hex("494433 0300 00 0000007F") + "AB".toByteArray() + frames, "x.mp3")
        assertRefused(hex("494433 0300 00 80000005") + "ABCDE".toByteArray() + frames, "x.mp3")
        assertRefused("ID3".toByteArray() + byteArrayOf(3, 0), "x.mp3")
        val tooBig = "APETAGEX".toByteArray() + hex("D0070000 FFFFFFFF 01000000 00000000") + ByteArray(8)
        assertRefused(frames + tooBig, "x.mp3")
        val tooSmall = "APETAGEX".toByteArray() + hex("D0070000 10000000 01000000 00000000") + ByteArray(8)
        assertRefused(frames + tooSmall, "x.mp3")
        // 0xFFFFFFFF plus a header must not wrap around into a size that fits.
        val wraps = "APETAGEX".toByteArray() + hex("D0070000 FFFFFFFF 01000000 00000080") + ByteArray(8)
        assertRefused(frames + wraps, "x.mp3")
    }

    @Test
    fun aPlainTextFileThatStartsWithId3IsNotTreatedAsAudio() {
        val text = "ID3 is a tag format".toByteArray()
        val r = strip(text, "notes.txt")
        assertEquals(MetadataStripper.Kind.UNKNOWN, r.kind)
        assertArrayEquals(text, r.bytes)
    }

    // ───── WAV ────────────────────────────────────────────────────────

    private fun le32(v: Int) = byteArrayOf(v.toByte(), (v ushr 8).toByte(), (v ushr 16).toByte(), (v ushr 24).toByte())

    private fun chunk(id: String, body: ByteArray) = id.toByteArray() + le32(body.size) + body

    private fun riff(vararg chunks: ByteArray): ByteArray {
        val body = chunks.fold(ByteArray(0)) { a, c -> a + c }
        return "RIFF".toByteArray() + le32(4 + body.size) + "WAVE".toByteArray() + body
    }

    private val fmt = chunk("fmt ", hex("0100 0100 401F0000 803E0000 0200 1000"))
    private val data = chunk("data", hex("01020304"))

    @Test
    fun aWavKeepsOnlyFmtDataAndFactAndRewritesTheSize() {
        val dirty = riff(
            fmt, chunk("LIST", "INFOIART".toByteArray() + le32(2) + "A\u0000".toByteArray()), data,
            chunk("id3 ", hex("4944330300")) + byteArrayOf(0), // odd length with its pad byte
            chunk("bext", ByteArray(8) { 7 }), chunk("iXML", "<x/>".toByteArray()), chunk("JUNK", ByteArray(6)),
        )
        val r = strip(dirty, "voice.wav")
        assertArrayEquals(hex("52494646 28000000 57415645 666D7420 10000000 0100 0100 401F0000 803E0000 0200 1000 64617461 04000000 01020304"), r.bytes)
        assertEquals(r.bytes.size - 8, 0x28)
        assertTrue(r.changed)
        for (gone in listOf("LIST", "IART", "id3 ", "bext", "iXML", "JUNK")) assertFalse(gone, String(r.bytes, Charsets.ISO_8859_1).contains(gone))
    }

    @Test
    fun aWavKeepsFactAndAnOddDataChunkWithItsPad() {
        val fact = chunk("fact", le32(4))
        val odd = chunk("data", hex("010203")) + byteArrayOf(0)
        val clean = riff(fmt, fact, odd)
        val r = strip(riff(chunk("JUNK", ByteArray(4)), fmt, fact, odd), "a.wav")
        assertArrayEquals(clean, r.bytes)
        // A last odd chunk without its pad byte is tolerated and gets one.
        val noPad = riff(fmt, chunk("data", hex("010203")))
        assertArrayEquals(riff(fmt, odd), strip(noPad, "a.wav").bytes)
    }

    @Test
    fun aWavWithMissingChunksOrBrokenLengthsIsRefused() {
        assertRefused(riff(fmt), "a.wav")
        assertRefused(riff(data), "a.wav")
        val longer = riff(fmt, data).also { it[12 + 24 + 4] = 0x40 } // the data chunk claims 64 bytes
        assertRefused(longer, "a.wav")
        assertRefused(riff(fmt, data).copyOf(30), "a.wav")
        assertRefused("not a wave file at all".toByteArray(), "a.wav")
        // A length near 2^32 must not wrap into a small positive number.
        val huge = riff(fmt, data).also { it[12 + 24 + 4] = 0xFF.toByte(); it[12 + 24 + 5] = 0xFF.toByte(); it[12 + 24 + 6] = 0xFF.toByte(); it[12 + 24 + 7] = 0xFF.toByte() }
        assertRefused(huge, "a.wav")
    }

    @Test
    fun aWaveFileIsCleanedWhateverItIsCalled() {
        val dirty = riff(fmt, chunk("LIST", ByteArray(8)), data)
        assertArrayEquals(riff(fmt, data), strip(dirty, "voice.dat").bytes)
    }

    // ───── CAF ────────────────────────────────────────────────────────

    @Test
    fun aChosenCafGoesThroughTheCafFilter() {
        val apple = javaClass.getResourceAsStream("/voice/apple-16k-mono.caf")!!.readBytes()
        val r = strip(apple, "memo.caf")
        assertArrayEquals(app.pizzini.android.voice.CafAudio.stripped(apple), r.bytes)
        assertTrue("the free and info chunks are gone", r.changed)
        assertRefused("caff but not really".toByteArray(), "memo.caf")
    }
}
