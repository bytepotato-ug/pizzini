package app.pizzini.android.voice

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.nio.ByteBuffer
import kotlin.random.Random

/**
 * The CAF reader, filter and writer against a real file of Apple's AudioToolbox: `apple-16k-mono.caf` was made on macOS
 * 27 with `say` and `afconvert -f caff -d opus@16000 -b 24000 -c 1` (the framework the iPhone recorder uses). It carries
 * an `info` chunk (with the "approximate duration" and "source bit depth" Apple writes) and a `free` chunk, which the
 * filter must drop.
 */
class CafAudioTest {
    private val apple: ByteArray = javaClass.getResourceAsStream("/voice/apple-16k-mono.caf")!!.readBytes()

    private fun chunkTypes(caf: ByteArray): List<String> {
        val out = ArrayList<String>()
        var p = 8
        while (p < caf.size) {
            out.add(String(caf, p, 4, Charsets.ISO_8859_1))
            p += 12 + ByteBuffer.wrap(caf, p + 4, 8).long.toInt()
        }
        return out
    }

    @Test
    fun readsTheHeaderOfAnAppleVoiceNote() {
        val i = CafAudio.info(apple)
        assertEquals(16_000.0, i.sampleRate, 0.0)
        assertEquals("opus", i.formatId)
        assertEquals(1, i.channels)
        assertEquals(320, i.framesPerPacket)
        assertEquals(48_506L, i.validFrames)
        assertEquals(104, i.primingFrames)
        assertEquals(3.031625, i.durationSeconds!!, 1e-9)
        assertTrue(CafAudio.isPlayableVoiceNote(i))
    }

    @Test
    fun theFilterKeepsOnlyWhatPlaysAndChangesNoAudioByte() {
        assertEquals(listOf("desc", "kuki", "chan", "info", "pakt", "free", "data"), chunkTypes(apple))
        val s = CafAudio.stripped(apple)
        assertEquals(listOf("desc", "kuki", "chan", "pakt", "data"), chunkTypes(s))
        assertFalse(String(s, Charsets.ISO_8859_1).contains("approximate duration"))
        assertEquals(CafAudio.info(apple).copy(), CafAudio.info(s))
        assertArrayEquals(CafAudio.stripped(s), s) // twice changes nothing
        val a = CafAudio.packets(apple).packets
        val b = CafAudio.packets(s).packets
        assertEquals(a.size, b.size)
        for (k in a.indices) assertArrayEquals(a[k], b[k])
    }

    @Test
    fun applesPacketsAre20msEach() {
        val p = CafAudio.packets(apple)
        assertEquals(152, p.packets.size)
        assertTrue(p.packets.all { CafAudio.opusSamples48k(it) == 960 })
        assertEquals(9026, p.packets.sumOf { it.size })
    }

    /**
     * The strongest check this side of an iPhone: Apple's own packets put through our writer give, byte for byte, the file
     * Apple wrote once its `info` and `free` chunks are dropped. So every header field and the cookie are what
     * AudioToolbox expects.
     */
    @Test
    fun theWriterProducesApplesLayoutByteForByte() {
        val p = CafAudio.packets(apple)
        val i = p.info
        val ours = CafAudio.write(p.packets, 16_000, 1, 320, i.primingFrames, i.validFrames!!)
        assertArrayEquals(CafAudio.stripped(apple), ours)
    }

    @Test
    fun aRecordingIsBuiltFromEncoderPacketsAndReadBack() {
        // 2 s of encoder output: 100 packets of 20 ms (SILK wideband, TOC 0x48), 312 samples of pre-skip at 48 kHz.
        val packets = List(101) { byteArrayOf(0x48, 1, 2, 3) }
        val r = OpusCodec.build(packets, 32_000, 312)!!
        val i = CafAudio.info(r.caf)
        assertEquals(104, i.primingFrames)
        assertEquals(32_000L, i.validFrames)
        assertEquals(2.0, r.seconds, 1e-9)
        assertTrue(CafAudio.isPlayableVoiceNote(i))
        assertEquals(101, CafAudio.packets(r.caf).packets.size)
        // A packet that is not 20 ms is refused: the CAF would lie about its timing.
        assertNull(OpusCodec.build(packets + byteArrayOf(0x40, 1), 32_000, 312))
    }

    @Test
    fun theRecorderClampsTheValidFramesToWhatThePacketsHold() {
        val packets = List(10) { byteArrayOf(0x48, 9) }
        val r = OpusCodec.build(packets, 99_999, 312)!!
        assertEquals(10L * 320 - 104, CafAudio.info(r.caf).validFrames)
    }

    @Test
    fun aShortHeaderInFrontOfAHugePayloadIsNotPlayable() {
        val p = CafAudio.packets(apple)
        // Claims 0.1 s but carries 3 s of audio plus padding: data far above 64 kbit/s for 0.1 s.
        val big = List(2000) { p.packets[it % p.packets.size] }
        val caf = CafAudio.write(big, 16_000, 1, 320, 104, 1600)
        assertFalse(CafAudio.isPlayableVoiceNote(CafAudio.info(caf)))
        // Not Opus, three channels, too long: not playable either.
        assertFalse(CafAudio.isPlayableVoiceNote(CafAudio.info(apple).copy(formatId = "aac ")))
        assertFalse(CafAudio.isPlayableVoiceNote(CafAudio.info(apple).copy(channels = 3)))
        assertFalse(CafAudio.isPlayableVoiceNote(CafAudio.info(apple).copy(validFrames = 16_000L * 400)))
    }

    @Test
    fun everyDamagedVariantEndsInACafExceptionOrAResult() {
        val rnd = Random(7)
        var refused = 0
        val inputs = ArrayList<ByteArray>()
        for (cut in 0 until apple.size step 3) inputs.add(apple.copyOf(cut))
        repeat(1500) {
            val b = apple.copyOf()
            repeat(1 + rnd.nextInt(4)) { b[rnd.nextInt(b.size)] = rnd.nextInt(256).toByte() }
            inputs.add(b)
        }
        for (b in inputs) {
            try {
                val i = CafAudio.info(b)
                CafAudio.stripped(b)
                if (CafAudio.isPlayableVoiceNote(i)) CafAudio.packets(b)
            } catch (e: CafAudio.CafException) {
                refused++
            } catch (e: Throwable) {
                fail("unexpected ${e::class.simpleName} for a ${b.size} byte input: ${e.message}")
            }
        }
        assertTrue(refused > 0)
    }

    @Test
    fun anythingThatIsNotACafIsRefused() {
        for (b in listOf(ByteArray(0), "caff".toByteArray(), "RIFF\u0000\u0000\u0000\u0000WAVE".toByteArray(), ByteArray(CafAudio.MAX_FILE_BYTES + 1))) {
            try { CafAudio.info(b); fail("accepted") } catch (_: CafAudio.CafException) {}
        }
    }

    @Test
    fun opusHeadIsTheRfc7845Header() {
        val h = CafAudio.opusHead(1, 312, 16_000)
        assertEquals(19, h.size)
        assertEquals("OpusHead", String(h, 0, 8, Charsets.ISO_8859_1))
        assertEquals(312, CafAudio.preSkipFromOpusHead(byteArrayOf(9, 9) + h))
        assertNull(CafAudio.preSkipFromOpusHead(ByteArray(30)))
    }
}
