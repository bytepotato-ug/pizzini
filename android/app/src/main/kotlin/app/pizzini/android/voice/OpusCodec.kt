package app.pizzini.android.voice

import android.annotation.SuppressLint
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaFormat
import android.media.MediaRecorder
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Voice notes on the platform Opus codec (Android's software `c2.android.opus.encoder` and `.decoder`, part of every
 * Android 10+ device; minSdk is 29). No library, no native code of our own: PCM from [AudioRecord] goes into
 * [MediaCodec], the packets come out raw and are put into a CAF by [CafAudio.write].
 *
 * Settings of the iPhone recorder (`VoiceNoteRecorder.recorderSettings`): Opus, 16 kHz, mono, 24 kbit/s, 20 ms packets
 * (320 frames). The recording stays in memory (five minutes are about 0.9 MB); nothing is written to disk before the user
 * sends, and nothing is ever written outside the app.
 */
object OpusCodec {
    const val SAMPLE_RATE = 16_000
    const val CHANNELS = 1
    const val BIT_RATE = 24_000
    const val FRAMES_PER_PACKET = 320
    /** Opus' standard encoder delay, 6.5 ms (312 samples at 48 kHz), when the encoder does not say. */
    const val DEFAULT_PRE_SKIP_48K = 312
    private const val TIMEOUT_US = 10_000L

    /** A finished recording: the CAF bytes and how long it is. */
    class Recording(val caf: ByteArray, val seconds: Double)

    /** Records from the microphone into Opus packets. One instance per recording; not reusable. */
    class Recorder {
        private val running = AtomicBoolean(false)
        private var thread: Thread? = null
        @Volatile private var samples = 0L
        @Volatile private var failure: Throwable? = null
        private val packets = ArrayList<ByteArray>()
        private var preSkip48k = DEFAULT_PRE_SKIP_48K

        /** Seconds recorded so far. */
        val elapsedSeconds: Double get() = samples / SAMPLE_RATE.toDouble()

        /** The microphone permission must be granted. Returns false when the microphone or the encoder could not start. */
        @SuppressLint("MissingPermission")
        fun start(): Boolean {
            val minBuf = AudioRecord.getMinBufferSize(SAMPLE_RATE, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT)
            if (minBuf <= 0) return false
            val record = try {
                AudioRecord(MediaRecorder.AudioSource.VOICE_COMMUNICATION, SAMPLE_RATE, AudioFormat.CHANNEL_IN_MONO,
                    AudioFormat.ENCODING_PCM_16BIT, maxOf(minBuf, FRAMES_PER_PACKET * 2 * 8))
            } catch (e: Exception) {
                return false
            }
            if (record.state != AudioRecord.STATE_INITIALIZED) { record.release(); return false }
            val codec = try {
                MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS).apply {
                    configure(MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_OPUS, SAMPLE_RATE, CHANNELS).apply {
                        setInteger(MediaFormat.KEY_BIT_RATE, BIT_RATE)
                        setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, FRAMES_PER_PACKET * 2 * 4)
                    }, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
                    start()
                }
            } catch (e: Exception) {
                record.release()
                return false
            }
            try {
                record.startRecording()
            } catch (e: Exception) {
                codec.release(); record.release(); return false
            }
            running.set(true)
            thread = Thread({ loop(record, codec) }, "pizzini-voice-rec").apply { start() }
            return true
        }

        private fun loop(record: AudioRecord, codec: MediaCodec) {
            val pcm = ByteArray(FRAMES_PER_PACKET * 2)
            val info = MediaCodec.BufferInfo()
            try {
                while (running.get()) {
                    val n = record.read(pcm, 0, pcm.size)
                    if (n < 0) throw IllegalStateException("AudioRecord read $n")
                    if (n > 0) feed(codec, pcm, n, false)
                    drain(codec, info, false)
                }
                feed(codec, ByteArray(0), 0, true)
                drain(codec, info, true)
            } catch (e: Throwable) {
                failure = e
            } finally {
                try { record.stop() } catch (_: Exception) {}
                record.release()
                try { codec.stop() } catch (_: Exception) {}
                codec.release()
            }
        }

        private fun feed(codec: MediaCodec, pcm: ByteArray, n: Int, eos: Boolean) {
            var off = 0
            do {
                val idx = codec.dequeueInputBuffer(TIMEOUT_US)
                if (idx < 0) { drain(codec, MediaCodec.BufferInfo(), false); continue }
                val buf = codec.getInputBuffer(idx)!!
                buf.clear()
                val len = minOf(buf.remaining(), n - off)
                buf.put(pcm, off, len)
                val pts = samples * 1_000_000L / SAMPLE_RATE
                off += len
                samples += len / 2
                codec.queueInputBuffer(idx, 0, len, pts, if (eos) MediaCodec.BUFFER_FLAG_END_OF_STREAM else 0)
            } while (off < n)
        }

        private fun drain(codec: MediaCodec, info: MediaCodec.BufferInfo, untilEos: Boolean) {
            while (true) {
                val idx = codec.dequeueOutputBuffer(info, if (untilEos) TIMEOUT_US else 0)
                if (idx == MediaCodec.INFO_TRY_AGAIN_LATER) { if (untilEos) continue else return }
                if (idx < 0) continue // format or buffers changed
                val out = codec.getOutputBuffer(idx)!!
                val bytes = ByteArray(info.size)
                out.position(info.offset); out.get(bytes)
                if (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG != 0) {
                    CafAudio.preSkipFromOpusHead(bytes)?.let { preSkip48k = it }
                } else if (bytes.isNotEmpty()) {
                    packets.add(bytes)
                }
                val eos = info.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM != 0
                codec.releaseOutputBuffer(idx, false)
                if (eos) return
            }
        }

        /** Stops and returns the recording, or null when the encoder failed or produced packets of another length. */
        fun stop(): Recording? {
            if (!running.getAndSet(false)) return null
            thread?.join(5_000)
            if (failure != null || packets.isEmpty()) return null
            return build(packets, samples, preSkip48k)
        }

        /** Stops and throws the recording away. */
        fun cancel() {
            running.set(false)
            thread?.join(5_000)
            packets.clear()
        }
    }

    /** Encodes 16 kHz mono PCM with the same settings as the recorder (tests and the interop check with iOS). */
    fun encodePcm(pcm: ShortArray): Recording? {
        val codec = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS)
        val packets = ArrayList<ByteArray>()
        var preSkip = DEFAULT_PRE_SKIP_48K
        try {
            codec.configure(MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_OPUS, SAMPLE_RATE, CHANNELS).apply {
                setInteger(MediaFormat.KEY_BIT_RATE, BIT_RATE)
            }, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            codec.start()
            val bytes = ByteBuffer.allocate(pcm.size * 2).order(java.nio.ByteOrder.LITTLE_ENDIAN)
            bytes.asShortBuffer().put(pcm)
            val all = bytes.array()
            var off = 0
            var done = false
            val bi = MediaCodec.BufferInfo()
            while (true) {
                if (!done) {
                    val idx = codec.dequeueInputBuffer(TIMEOUT_US)
                    if (idx >= 0) {
                        val buf = codec.getInputBuffer(idx)!!
                        buf.clear()
                        val len = minOf(buf.remaining(), FRAMES_PER_PACKET * 2, all.size - off)
                        val pts = (off / 2).toLong() * 1_000_000L / SAMPLE_RATE
                        if (len > 0) {
                            buf.put(all, off, len); off += len
                            codec.queueInputBuffer(idx, 0, len, pts, 0)
                        } else {
                            codec.queueInputBuffer(idx, 0, 0, pts, MediaCodec.BUFFER_FLAG_END_OF_STREAM); done = true
                        }
                    }
                }
                val o = codec.dequeueOutputBuffer(bi, TIMEOUT_US)
                if (o >= 0) {
                    val b = ByteArray(bi.size)
                    codec.getOutputBuffer(o)!!.apply { position(bi.offset); get(b) }
                    if (bi.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG != 0) CafAudio.preSkipFromOpusHead(b)?.let { preSkip = it }
                    else if (b.isNotEmpty()) packets.add(b)
                    val eos = bi.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM != 0
                    codec.releaseOutputBuffer(o, false)
                    if (eos) break
                }
            }
        } finally {
            try { codec.stop() } catch (_: Exception) {}
            codec.release()
        }
        return build(packets, pcm.size.toLong(), preSkip)
    }

    /** Packets of an encoder run into a CAF; null when a packet is not exactly 20 ms (the CAF says so for every packet). */
    fun build(packets: List<ByteArray>, recordedSamples: Long, preSkip48k: Int): Recording? {
        val per48k = FRAMES_PER_PACKET * (48_000 / SAMPLE_RATE)
        if (packets.any { CafAudio.opusSamples48k(it) != per48k }) return null
        val priming = preSkip48k / (48_000 / SAMPLE_RATE)
        val capacity = packets.size.toLong() * FRAMES_PER_PACKET - priming
        val valid = minOf(recordedSamples, capacity).coerceAtLeast(0)
        val caf = CafAudio.write(packets, SAMPLE_RATE, CHANNELS, FRAMES_PER_PACKET, priming, valid)
        return Recording(caf, valid / SAMPLE_RATE.toDouble())
    }

    /** Decodes a CAF voice note to 16 bit PCM at 48 kHz. Call only for files that passed [CafAudio.isPlayableVoiceNote]. */
    class Decoded(val pcm: ShortArray, val channels: Int, val sampleRate: Int)

    /**
     * The size of the PCM buffer for a note: what the header claims, but never more than the packets can hold. A header
     * is the sender's word, so a tiny file that claims minutes of audio must not make the receiver allocate for them.
     * Both products are computed in Long and anything that does not add up gives 0 (an empty buffer, nothing to play).
     */
    internal fun outputSamples(validFrames: Long?, rate: Int, channels: Int, packetCount: Int, framesPerPacket: Int): Int {
        if (rate <= 0 || channels <= 0 || packetCount <= 0 || framesPerPacket <= 0) return 0
        val claimed = (validFrames ?: 0L)
        if (claimed <= 0L) return 0
        val wanted = try {
            minOf(
                Math.multiplyExact(Math.multiplyExact(claimed, 48_000L) / rate, channels.toLong()),
                Math.multiplyExact(Math.multiplyExact(Math.multiplyExact(packetCount.toLong(), framesPerPacket.toLong()), 48_000L) / rate, channels.toLong()),
            )
        } catch (_: ArithmeticException) {
            return 0
        }
        return if (wanted <= 0L || wanted > Int.MAX_VALUE) 0 else wanted.toInt()
    }

    fun decode(caf: ByteArray): Decoded {
        val p = CafAudio.packets(caf)
        val info = p.info
        require(CafAudio.isPlayableVoiceNote(info)) { "not a playable voice note" }
        val rate = info.sampleRate.toInt()
        val preSkip48k = (info.primingFrames.toLong() * 48_000 / rate).toInt()
        val codec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS)
        try {
            codec.configure(MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_OPUS, 48_000, info.channels).apply {
                setByteBuffer("csd-0", ByteBuffer.wrap(CafAudio.opusHead(info.channels, preSkip48k, rate)))
                setByteBuffer("csd-1", ByteBuffer.wrap(CafAudio.nanosLE(preSkip48k * 1_000_000_000L / 48_000)))
                setByteBuffer("csd-2", ByteBuffer.wrap(CafAudio.nanosLE(80_000_000L)))
            }, null, null, 0)
            codec.start()
            val out = ShortArray(outputSamples(info.validFrames, rate, info.channels, p.packets.size, info.framesPerPacket))
            var written = 0
            var next = 0
            var inputDone = false
            val bi = MediaCodec.BufferInfo()
            while (true) {
                if (!inputDone) {
                    val idx = codec.dequeueInputBuffer(TIMEOUT_US)
                    if (idx >= 0) {
                        val buf = codec.getInputBuffer(idx)!!
                        buf.clear()
                        if (next < p.packets.size) {
                            val pkt = p.packets[next]
                            buf.put(pkt)
                            val pts = next.toLong() * info.framesPerPacket * 1_000_000L / rate
                            codec.queueInputBuffer(idx, 0, pkt.size, pts, 0)
                            next++
                        } else {
                            codec.queueInputBuffer(idx, 0, 0, 0, MediaCodec.BUFFER_FLAG_END_OF_STREAM)
                            inputDone = true
                        }
                    }
                }
                val o = codec.dequeueOutputBuffer(bi, TIMEOUT_US)
                if (o >= 0) {
                    val sb = codec.getOutputBuffer(o)!!.order(java.nio.ByteOrder.nativeOrder()).asShortBuffer()
                    sb.position(bi.offset / 2)
                    val n = minOf(bi.size / 2, out.size - written)
                    sb.get(out, written, n)
                    written += n
                    val eos = bi.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM != 0
                    codec.releaseOutputBuffer(o, false)
                    if (eos) break
                }
            }
            return Decoded(if (written == out.size) out else out.copyOf(written), info.channels, 48_000)
        } finally {
            try { codec.stop() } catch (_: Exception) {}
            codec.release()
        }
    }

    /** Plays decoded PCM. One at a time; [stop] ends it. */
    class Player(private val decoded: Decoded, private val onProgress: (Double) -> Unit, private val onEnd: () -> Unit) {
        private val running = AtomicBoolean(false)
        private var thread: Thread? = null

        fun start() {
            if (!running.compareAndSet(false, true)) return
            thread = Thread({ run() }, "pizzini-voice-play").apply { start() }
        }

        private fun run() {
            val chMask = if (decoded.channels == 1) AudioFormat.CHANNEL_OUT_MONO else AudioFormat.CHANNEL_OUT_STEREO
            val track = AudioTrack.Builder()
                .setAudioAttributes(AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_MEDIA)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH).build())
                .setAudioFormat(AudioFormat.Builder().setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setSampleRate(decoded.sampleRate).setChannelMask(chMask).build())
                .setTransferMode(AudioTrack.MODE_STREAM)
                .build()
            try {
                track.play()
                val step = decoded.sampleRate / 10 * decoded.channels
                var pos = 0
                while (running.get() && pos < decoded.pcm.size) {
                    val n = track.write(decoded.pcm, pos, minOf(step, decoded.pcm.size - pos))
                    if (n < 0) break
                    pos += n
                    onProgress(pos.toDouble() / decoded.pcm.size)
                }
                if (running.get()) {
                    // Let the buffered tail play out.
                    val frames = decoded.pcm.size / decoded.channels
                    while (running.get() && track.playbackHeadPosition < frames) Thread.sleep(20)
                }
            } catch (_: Exception) {
            } finally {
                try { track.stop() } catch (_: Exception) {}
                track.release()
                running.set(false)
                onEnd()
            }
        }

        fun stop() {
            running.set(false)
            thread?.join(1_000)
        }
    }
}
