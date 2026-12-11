package app.pizzini.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.pizzini.android.voice.CafAudio
import app.pizzini.android.voice.OpusCodec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.sin
import kotlin.math.sqrt

/** The platform Opus codec on a device: Apple's voice note decodes, ours encodes, and ours decodes again. */
@RunWith(AndroidJUnit4::class)
class VoiceNoteCodecTest {
    private val inst = InstrumentationRegistry.getInstrumentation()

    private fun rms(s: ShortArray, from: Int = 0, to: Int = s.size): Double {
        var acc = 0.0
        for (k in from until to) acc += s[k].toDouble() * s[k]
        return sqrt(acc / maxOf(1, to - from))
    }

    @Test
    fun anAppleVoiceNoteDecodes() {
        val caf = inst.context.assets.open("voice/apple-16k-mono.caf").use { it.readBytes() }
        val d = OpusCodec.decode(caf)
        assertEquals(48_000, d.sampleRate)
        assertEquals(1, d.channels)
        // 48,506 valid frames at 16 kHz are 145,518 at 48 kHz.
        assertTrue("got ${d.pcm.size}", abs(d.pcm.size - 145_518) <= 960)
        assertTrue("silent: ${rms(d.pcm)}", rms(d.pcm) > 300)
    }

    @Test
    fun ourVoiceNoteRoundTripsAndIsLeftForTheMac() {
        // 2.5 s: a 440 Hz tone that glides to 880 Hz, half scale.
        val n = 40_000
        val pcm = ShortArray(n) { k ->
            val t = k / 16_000.0
            (16_000 * sin(2 * PI * (440 * t + 88 * t * t))).toInt().toShort()
        }
        val r = OpusCodec.encodePcm(pcm)!!
        val info = CafAudio.info(r.caf)
        assertEquals("opus", info.formatId)
        assertEquals(320, info.framesPerPacket)
        assertEquals(n.toLong(), info.validFrames)
        assertTrue(CafAudio.isPlayableVoiceNote(info))
        assertEquals(2.5, r.seconds, 1e-9)
        val d = OpusCodec.decode(r.caf)
        assertTrue("got ${d.pcm.size}", abs(d.pcm.size - n * 3) <= 960)
        val level = rms(d.pcm, 4_800, d.pcm.size - 4_800)
        assertTrue("decoded level $level", level > 5_000 && level < 16_000)
        // For the check with Apple's decoder: adb pull this file and run afconvert on a Mac.
        val out = File(inst.targetContext.getExternalFilesDir(null), "android-voice-note.caf")
        out.writeBytes(r.caf)
        println("PIZZINI_VOICE_FILE ${out.absolutePath} ${r.caf.size} bytes")
    }
}
