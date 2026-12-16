package app.pizzini.android.voice

import org.junit.Assert.assertEquals
import org.junit.Test

class OpusCodecSizeTest {
    @Test
    fun aHugeClaimWithFewPacketsDoesNotAskForAHugeBuffer() {
        // 305 s of stereo at 48 kHz claimed, but only 10 packets of 960 frames in the file.
        val n = OpusCodec.outputSamples(validFrames = 305L * 48_000, rate = 48_000, channels = 2, packetCount = 10, framesPerPacket = 960)
        assertEquals(10 * 960 * 2, n)
    }

    @Test
    fun anHonestNoteKeepsItsLength() {
        // 3 s mono at 16 kHz, 150 packets of 320 frames (20 ms), the last one padded: header says 47_900 frames.
        val n = OpusCodec.outputSamples(validFrames = 47_900, rate = 16_000, channels = 1, packetCount = 150, framesPerPacket = 320)
        assertEquals(47_900L * 3, n.toLong())
    }

    @Test
    fun nonsenseGivesAnEmptyBuffer() {
        assertEquals(0, OpusCodec.outputSamples(null, 48_000, 1, 10, 960))
        assertEquals(0, OpusCodec.outputSamples(0, 48_000, 1, 10, 960))
        assertEquals(0, OpusCodec.outputSamples(-5, 48_000, 1, 10, 960))
        assertEquals(0, OpusCodec.outputSamples(100, 0, 1, 10, 960))
        assertEquals(0, OpusCodec.outputSamples(100, 48_000, 2, 0, 960))
        assertEquals(0, OpusCodec.outputSamples(100, 48_000, 2, 10, 0))
        assertEquals(0, OpusCodec.outputSamples(Long.MAX_VALUE / 2, 1, 2, Int.MAX_VALUE, Int.MAX_VALUE))
    }
}
