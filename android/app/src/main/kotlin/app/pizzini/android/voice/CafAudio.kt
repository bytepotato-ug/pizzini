package app.pizzini.android.voice

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.ceil

/**
 * Bounds-checked reader, metadata filter and writer for Core Audio Format (CAF) files, the container of voice notes
 * (docs/PROTOCOL.md 12.4). The reader and the filter follow `pizzini/pizzini/VoiceNotes/CAFAudio.swift` rule for rule:
 * the duration is read from the `desc` and `pakt` chunks without any decoder, and only `desc`, `chan`, `kuki`, `pakt` and
 * `data` survive the filter.
 *
 * The writer produces the layout Apple's AudioToolbox writes for `kAudioFormatOpus` at 16 kHz mono (measured with
 * `afconvert -d opus@16000 -b 24000` on macOS 27, the same framework iOS records with): `desc` (16000 Hz, `opus`,
 * 320 frames per packet), Apple's 28 byte `kuki`, a mono `chan`, `pakt` with variable length packet sizes and priming
 * frames, and `data` (edit count 1, then the raw Opus packets). A file written here plays on an iPhone and a file
 * recorded on an iPhone plays here.
 */
object CafAudio {
    data class Info(
        val sampleRate: Double,
        val formatId: String,
        val channels: Int,
        val framesPerPacket: Int,
        val validFrames: Long?,
        val primingFrames: Int,
        /** Bytes in the audio data chunk (everything a decoder would read), including the 4 byte edit count. */
        val dataBytes: Int,
    ) {
        /** Seconds, when the packet table says how many frames are valid. */
        val durationSeconds: Double?
            get() = if (validFrames != null && sampleRate > 0) validFrames / sampleRate else null
    }

    class CafException(val reason: Reason) : Exception(reason.name) {
        enum class Reason { NOT_CAF, TRUNCATED, TOO_LARGE, NO_DESCRIPTION, NO_AUDIO, TOO_MANY_CHUNKS, BAD_PACKET_TABLE }
    }

    /** Largest file the reader or filter looks at (CAFAudio.swift `maxFileBytes`). */
    const val MAX_FILE_BYTES = 8 * 1024 * 1024
    private const val MAX_CHUNKS = 64
    val KEPT_CHUNK_TYPES = setOf("desc", "chan", "kuki", "pakt", "data")

    /** Recording limit (VoiceNoteMachine.swift `maxDuration`). */
    const val MAX_DURATION_SECONDS = 5 * 60.0
    /** 64 kbit/s, more than twice what the recorder produces. */
    const val MAX_VOICE_BYTES_PER_SECOND = 64_000 / 8
    const val VOICE_DATA_SLACK_BYTES = 16 * 1024

    private class Chunk(val type: String, val bodyStart: Int, val bodyLength: Int)

    private fun be32(d: ByteArray, o: Int): Long =
        ((d[o].toLong() and 0xFF) shl 24) or ((d[o + 1].toLong() and 0xFF) shl 16) or
            ((d[o + 2].toLong() and 0xFF) shl 8) or (d[o + 3].toLong() and 0xFF)

    private fun be64(d: ByteArray, o: Int): Long = (be32(d, o) shl 32) or be32(d, o + 4)

    private fun chunks(data: ByteArray): List<Chunk> {
        if (data.size > MAX_FILE_BYTES) throw CafException(CafException.Reason.TOO_LARGE)
        if (data.size < 8 || String(data, 0, 4, Charsets.ISO_8859_1) != "caff") throw CafException(CafException.Reason.NOT_CAF)
        val out = ArrayList<Chunk>()
        var pos = 8
        while (pos < data.size) {
            if (out.size >= MAX_CHUNKS) throw CafException(CafException.Reason.TOO_MANY_CHUNKS)
            if (pos + 12 > data.size) throw CafException(CafException.Reason.TRUNCATED)
            val type = String(data, pos, 4, Charsets.ISO_8859_1)
            val raw = be64(data, pos + 4)
            val bodyStart = pos + 12
            val length = if (raw == -1L) {
                // Only the data chunk may run to the end of the file.
                if (type != "data") throw CafException(CafException.Reason.TRUNCATED)
                data.size - bodyStart
            } else {
                if (raw < 0 || raw > (data.size - bodyStart).toLong()) throw CafException(CafException.Reason.TRUNCATED)
                raw.toInt()
            }
            out.add(Chunk(type, bodyStart, length))
            pos = bodyStart + length
        }
        return out
    }

    /** Header fields. Never decodes audio. */
    fun info(data: ByteArray): Info {
        val all = chunks(data)
        val desc = all.firstOrNull { it.type == "desc" }
        if (desc == null || desc.bodyLength < 32) throw CafException(CafException.Reason.NO_DESCRIPTION)
        val audio = all.firstOrNull { it.type == "data" } ?: throw CafException(CafException.Reason.NO_AUDIO)
        val o = desc.bodyStart
        val rate = java.lang.Double.longBitsToDouble(be64(data, o))
        val fmt = String(data, o + 8, 4, Charsets.ISO_8859_1)
        val framesPerPacket = be32(data, o + 20)
        val channels = be32(data, o + 24)
        var frames: Long? = null
        var priming = 0
        all.firstOrNull { it.type == "pakt" }?.takeIf { it.bodyLength >= 24 }?.let { p ->
            val valid = be64(data, p.bodyStart + 8)
            if (valid >= 0) frames = valid
            priming = be32(data, p.bodyStart + 16).toInt()
        }
        if (!rate.isFinite() || rate <= 0 || rate > 384_000) throw CafException(CafException.Reason.NO_DESCRIPTION)
        return Info(
            sampleRate = rate,
            formatId = fmt,
            channels = channels.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
            framesPerPacket = framesPerPacket.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
            validFrames = frames,
            primingFrames = priming,
            dataBytes = audio.bodyLength,
        )
    }

    /** Copy holding only the chunks in [KEPT_CHUNK_TYPES], every size rewritten to the real length. */
    fun stripped(data: ByteArray): ByteArray {
        val all = chunks(data)
        if (all.none { it.type == "desc" }) throw CafException(CafException.Reason.NO_DESCRIPTION)
        if (all.none { it.type == "data" }) throw CafException(CafException.Reason.NO_AUDIO)
        val out = ByteArrayOutputStream(data.size)
        out.write(data, 0, 8)
        for (c in all) {
            if (c.type !in KEPT_CHUNK_TYPES) continue
            out.write(c.type.toByteArray(Charsets.ISO_8859_1))
            out.write(ByteBuffer.allocate(8).putLong(c.bodyLength.toLong()).array())
            out.write(data, c.bodyStart, c.bodyLength)
        }
        return out.toByteArray()
    }

    /** Largest data chunk a voice note of [seconds] may carry. */
    fun maxDataBytes(seconds: Double): Int = ceil(seconds).toInt() * MAX_VOICE_BYTES_PER_SECOND + VOICE_DATA_SLACK_BYTES

    /**
     * True when [info] describes a voice note this app plays: Opus, mono or stereo, a plausible duration, and an audio chunk
     * not far larger than that duration allows (a short header in front of a huge payload never reaches the decoder).
     */
    fun isPlayableVoiceNote(info: Info): Boolean {
        if (info.formatId != "opus" || info.channels !in 1..2) return false
        val d = info.durationSeconds ?: return false
        if (d <= 0 || d > MAX_DURATION_SECONDS + 5) return false
        return info.dataBytes <= maxDataBytes(d)
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Packets
    // ---------------------------------------------------------------------------------------------------------------

    /** The audio of a CAF: header fields and every Opus packet, cut along the packet table. */
    class Packets(val info: Info, val packets: List<ByteArray>)

    /** Splits the data chunk along the `pakt` sizes. Bounds-checked; for playback only after [isPlayableVoiceNote]. */
    fun packets(data: ByteArray): Packets {
        val info = info(data)
        val all = chunks(data)
        val pakt = all.firstOrNull { it.type == "pakt" } ?: throw CafException(CafException.Reason.BAD_PACKET_TABLE)
        val audio = all.first { it.type == "data" }
        if (pakt.bodyLength < 24 || audio.bodyLength < 4) throw CafException(CafException.Reason.BAD_PACKET_TABLE)
        val count = be64(data, pakt.bodyStart)
        if (count < 0 || count > 100_000) throw CafException(CafException.Reason.BAD_PACKET_TABLE)
        var p = pakt.bodyStart + 24
        val end = pakt.bodyStart + pakt.bodyLength
        var q = audio.bodyStart + 4 // edit count
        val audioEnd = audio.bodyStart + audio.bodyLength
        val out = ArrayList<ByteArray>(count.toInt())
        repeat(count.toInt()) {
            var size = 0L
            var n = 0
            while (true) {
                if (p >= end || n >= 5) throw CafException(CafException.Reason.BAD_PACKET_TABLE)
                val b = data[p++].toInt() and 0xFF
                size = (size shl 7) or (b and 0x7F).toLong()
                n++
                if (b and 0x80 == 0) break
            }
            if (size <= 0 || size > 1275 * 3 || q + size > audioEnd) throw CafException(CafException.Reason.BAD_PACKET_TABLE)
            out.add(data.copyOfRange(q, q + size.toInt()))
            q += size.toInt()
        }
        return Packets(info, out)
    }

    /** Samples (at 48 kHz) an Opus packet holds, from its TOC byte (RFC 6716 3.1); null when the packet is malformed. */
    fun opusSamples48k(packet: ByteArray): Int? {
        if (packet.isEmpty()) return null
        val toc = packet[0].toInt() and 0xFF
        val config = toc shr 3
        val frame = when {
            config < 12 -> intArrayOf(480, 960, 1920, 2880)[config % 4]
            config < 16 -> intArrayOf(480, 960)[config % 2]
            else -> intArrayOf(120, 240, 480, 960)[config % 4]
        }
        val count = when (toc and 3) {
            0 -> 1
            1, 2 -> 2
            else -> if (packet.size < 2) return null else packet[1].toInt() and 0x3F
        }
        return if (count == 0) null else frame * count
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Writer
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * A CAF in Apple's layout. [packets] are raw Opus packets of [framesPerPacket] frames each at [sampleRate];
     * [primingFrames] the encoder delay at the front, [validFrames] the samples that were recorded.
     */
    fun write(
        packets: List<ByteArray>,
        sampleRate: Int,
        channels: Int,
        framesPerPacket: Int,
        primingFrames: Int,
        validFrames: Long,
    ): ByteArray {
        require(channels in 1..2 && framesPerPacket > 0 && primingFrames >= 0 && validFrames >= 0)
        val total = packets.size.toLong() * framesPerPacket
        val remainder = total - primingFrames - validFrames
        require(remainder >= 0) { "packets hold fewer frames than priming plus valid" }
        val out = ByteArrayOutputStream()
        out.write("caff".toByteArray(Charsets.ISO_8859_1))
        out.write(byteArrayOf(0, 1, 0, 0)) // version 1, flags 0

        fun chunk(type: String, body: ByteArray) {
            out.write(type.toByteArray(Charsets.ISO_8859_1))
            out.write(ByteBuffer.allocate(8).putLong(body.size.toLong()).array())
            out.write(body)
        }

        chunk("desc", ByteBuffer.allocate(32).putDouble(sampleRate.toDouble()).put("opus".toByteArray(Charsets.ISO_8859_1))
            .putInt(0).putInt(0).putInt(framesPerPacket).putInt(channels).putInt(0).array())
        // Apple's Opus magic cookie, field by field as AudioToolbox writes it (constant 0x800, rate, frames per packet,
        // OPUS_AUTO bitrate -1000, channels, two zero words).
        chunk("kuki", ByteBuffer.allocate(28).putInt(0x800).putInt(sampleRate).putInt(framesPerPacket).putInt(-1000)
            .putInt(channels).putInt(0).putInt(0).array())
        // kAudioChannelLayoutTag_Mono (100 << 16 | 1) or _Stereo (101 << 16 | 2), no bitmap, no descriptions.
        chunk("chan", ByteBuffer.allocate(12).putInt(if (channels == 1) 0x00640001 else 0x00650002).putInt(0).putInt(0).array())
        val table = ByteArrayOutputStream()
        table.write(ByteBuffer.allocate(24).putLong(packets.size.toLong()).putLong(validFrames).putInt(primingFrames)
            .putInt(remainder.toInt()).array())
        for (p in packets) table.write(varint(p.size))
        chunk("pakt", table.toByteArray())
        val audio = ByteArrayOutputStream()
        audio.write(byteArrayOf(0, 0, 0, 1)) // edit count
        for (p in packets) audio.write(p)
        chunk("data", audio.toByteArray())
        return out.toByteArray()
    }

    private fun varint(v: Int): ByteArray {
        require(v > 0)
        val groups = ArrayList<Int>()
        var x = v
        while (true) {
            groups.add(x and 0x7F)
            x = x ushr 7
            if (x == 0) break
        }
        groups.reverse()
        return ByteArray(groups.size) { i -> (groups[i] or if (i < groups.size - 1) 0x80 else 0).toByte() }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // What the Android Opus decoder needs
    // ---------------------------------------------------------------------------------------------------------------

    /** RFC 7845 identification header ("OpusHead"), the `csd-0` of Android's Opus decoder. */
    fun opusHead(channels: Int, preSkip48k: Int, inputRate: Int): ByteArray =
        ByteBuffer.allocate(19).order(ByteOrder.LITTLE_ENDIAN)
            .put("OpusHead".toByteArray(Charsets.ISO_8859_1)).put(1).put(channels.toByte())
            .putShort(preSkip48k.toShort()).putInt(inputRate).putShort(0).put(0).array()

    /** Nanoseconds as the 8 byte little endian value of `csd-1` (codec delay) and `csd-2` (seek pre-roll). */
    fun nanosLE(nanos: Long): ByteArray = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(nanos).array()

    /** The pre-skip (48 kHz samples) in an `OpusHead` found anywhere in [config]; null when there is none. */
    fun preSkipFromOpusHead(config: ByteArray): Int? {
        val magic = "OpusHead".toByteArray(Charsets.ISO_8859_1)
        outer@ for (i in 0..config.size - 19) {
            for (j in magic.indices) if (config[i + j] != magic[j]) continue@outer
            return (config[i + 10].toInt() and 0xFF) or ((config[i + 11].toInt() and 0xFF) shl 8)
        }
        return null
    }
}

/** A voice note is an ordinary attachment with this name and type (docs/PROTOCOL.md 12.4, `client-core/src/attachment.rs`). */
const val VOICE_NOTE_FILENAME = "voice-note.caf"
const val VOICE_NOTE_MIME = "audio/opus"

/** True when an attachment row is a voice note. */
fun isVoiceNote(filename: String, mime: String): Boolean = filename == VOICE_NOTE_FILENAME && mime.startsWith(VOICE_NOTE_MIME)
