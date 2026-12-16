package app.pizzini.android.voice

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Before
import org.junit.Assert.assertFalse
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class VoicePlaybackTest {
    private val apple: ByteArray = javaClass.getResourceAsStream("/voice/apple-16k-mono.caf")!!.readBytes()
    private lateinit var original: (ByteArray) -> OpusCodec.Decoded

    @Before
    fun setUp() {
        // VoicePlayback builds its scope on the main dispatcher, which a plain JVM test does not have.
        Dispatchers.setMain(Dispatchers.Unconfined)
        original = VoicePlayback.decoder
    }

    @After
    fun restore() {
        VoicePlayback.decoder = original
        Dispatchers.resetMain()
    }

    @Test
    fun aDecoderThatRunsOutOfMemoryEndsInFalseNotACrash() {
        VoicePlayback.decoder = { throw OutOfMemoryError("test") }
        assertFalse(runBlocking { VoicePlayback.play("k", apple) })
    }

    @Test
    fun anyOtherDecoderErrorEndsInFalseToo() {
        VoicePlayback.decoder = { throw IllegalStateException("test") }
        assertFalse(runBlocking { VoicePlayback.play("k", apple) })
    }
}
