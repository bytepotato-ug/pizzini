package app.pizzini.android.media

import app.pizzini.android.voice.CafAudio
import java.io.ByteArrayOutputStream
import java.util.zip.CRC32

/**
 * Removes identifying metadata from an image or a video container BEFORE it leaves the phone: the same job as
 * `MetadataStripper.swift` on iOS, done on the bytes, without decoding or re-encoding a single pixel. Nothing but a
 * parser of the container stands between the file and the wire, so every parser here checks each length against the
 * bytes that are left and refuses a file that does not add up ([StripException]) instead of guessing.
 *
 * What goes (per format): EXIF with GPS, camera make, model and serial numbers, maker notes and the embedded thumbnail,
 * XMP, IPTC and Photoshop blocks, comments, text chunks, timestamps chunks, multi picture and motion photo data after the
 * end of the image. What stays: everything needed to draw the same picture, that is the pixel data, the colour profile
 * and, as a MINIMAL new EXIF block that holds nothing but the orientation, the way the picture is turned (iOS keeps the
 * orientation too, otherwise a portrait photo would arrive on its side).
 *
 * Not removable by any container work: the sensor noise pattern in the pixels. The app says so, as iOS does.
 *
 * HEIF and AVIF keep their offsets: an EXIF or XMP item is overwritten with zeros in place and its type renamed, so no
 * box changes its size. MP4 and MOV get the same treatment for `udta`, `meta` and `uuid` boxes (where location tags
 * such as the QuickTime `©xyz` atom live).
 */
object MetadataStripper {
    open class StripException(message: String) : Exception(message)

    /**
     * A file of a kind whose hidden data this class cannot remove (a RAW photo, MKV, FLAC and so on). It is a
     * [StripException] too, so a caller that does not care about the reason still refuses it, but a caller that does can
     * tell the user to pick another format.
     */
    class UnsupportedMediaException(message: String) : StripException(message)

    /** What the send policy says about a file name: [CLEAN] formats are cleaned, [REFUSE] formats never leave, the rest pass. */
    enum class MediaPolicy { CLEAN, REFUSE, OTHER }

    enum class Kind { JPEG, PNG, WEBP, GIF, HEIF, MP4, AUDIO, UNKNOWN }

    class Result(val bytes: ByteArray, val kind: Kind, val changed: Boolean)

    /** Which container the bytes are, by their first bytes only (a renamed file is still what it is). */
    fun sniff(d: ByteArray): Kind = when {
        d.size >= 3 && d[0] == 0xFF.toByte() && d[1] == 0xD8.toByte() && d[2] == 0xFF.toByte() -> Kind.JPEG
        d.size >= 8 && d.copyOfRange(0, 8).contentEquals(PNG_SIG) -> Kind.PNG
        d.size >= 12 && tag(d, 0) == "RIFF" && tag(d, 8) == "WEBP" -> Kind.WEBP
        d.size >= 6 && (tag(d, 0) == "GIF8") && (d[4] == '7'.code.toByte() || d[4] == '9'.code.toByte()) && d[5] == 'a'.code.toByte() -> Kind.GIF
        d.size >= 12 && tag(d, 4) == "ftyp" -> if (isHeifBrand(d)) Kind.HEIF else Kind.MP4
        d.size >= 12 && tag(d, 0) == "RIFF" && tag(d, 8) == "WAVE" -> Kind.AUDIO
        isId3Head(d) -> Kind.AUDIO
        else -> Kind.UNKNOWN
    }

    /** `ID3`, a version 2.2 to 2.4 and four synchsafe size bytes: a plain text file that starts with "ID3" is not one. */
    private fun isId3Head(d: ByteArray): Boolean =
        d.size >= 10 && tag3(d, 0) == "ID3" && d[3].toInt() in 2..4 && d[4] != 0xFF.toByte() && (6..9).all { d[it].toInt() and 0x80 == 0 }

    // The send policy by file name. Keep both lists equal to the ones on the other platforms and in the core: a format is
    // sent only if every platform can clean it, otherwise the same file would be sent from one phone and refused on another.
    private val CLEAN_EXTENSIONS = setOf(
        "jpg", "jpeg", "jpe", "jfif", "png", "webp", "gif", "heic", "heif",
        "mp4", "m4v", "mov", "m4a",
        "wav", "mp3", "aac", "caf",
    )
    private val REFUSED_EXTENSIONS = setOf(
        "heics", "avif", "tif", "tiff", "bmp", "jp2", "j2k", "jpx", "jxl", "psd",
        "dng", "cr2", "cr3", "nef", "nrw", "arw", "orf", "rw2", "raf", "srw", "pef", "raw",
        "3gp", "3g2", "mkv", "webm", "avi", "wmv", "flv", "mpg", "mpeg", "mts", "m2ts", "qt", "ogv",
        "flac", "ogg", "oga", "opus", "wma", "aiff", "aif", "aifc", "amr", "mid", "midi",
    )

    /** The policy for [filename]: the lower-cased text after the last dot decides, a name without a dot is [MediaPolicy.OTHER]. */
    fun mediaPolicy(filename: String): MediaPolicy {
        val ext = filename.substringAfterLast('.', "").lowercase()
        return when (ext) {
            in CLEAN_EXTENSIONS -> MediaPolicy.CLEAN
            in REFUSED_EXTENSIONS -> MediaPolicy.REFUSE
            else -> MediaPolicy.OTHER
        }
    }

    /**
     * True when the first bytes are a format whose metadata cannot be removed here, whatever the file is called: a renamed
     * RAW photo or FLAC file must not slip through under a harmless name.
     */
    fun sniffRefused(d: ByteArray): Boolean {
        fun at(off: Int, vararg v: Int): Boolean = d.size >= off + v.size && v.indices.all { d[off + it] == v[it].toByte() }
        return at(0, 0x49, 0x49, 0x2A, 0x00) || at(0, 0x4D, 0x4D, 0x00, 0x2A) || // TIFF and TIFF based RAW
            at(0, 0x4F, 0x67, 0x67, 0x53) || // Ogg
            at(0, 0x66, 0x4C, 0x61, 0x43) || // FLAC
            at(0, 0x1A, 0x45, 0xDF, 0xA3) || // Matroska and WebM
            at(0, 0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11) || // ASF
            (at(0, 0x52, 0x49, 0x46, 0x46) && at(8, 0x41, 0x56, 0x49, 0x20)) || // AVI
            (at(0, 0x46, 0x4F, 0x52, 0x4D) && (at(8, 0x41, 0x49, 0x46, 0x46) || at(8, 0x41, 0x49, 0x46, 0x43))) || // AIFF, AIFC
            at(0, 0x4D, 0x54, 0x68, 0x64) || // MIDI
            at(0, 0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20) || // JPEG 2000
            at(0, 0xFF, 0x0A) || at(0, 0x00, 0x00, 0x00, 0x0C, 0x4A, 0x58, 0x4C, 0x20) // JPEG XL
    }

    private val TAGGED_AUDIO_EXTENSIONS = setOf("mp3", "aac")

    /**
     * The bytes to put on the wire for [data] named [filename]. A recognised container is always cleaned, whatever its name.
     * A file whose name says "image" but whose bytes this class cannot clean (TIFF, BMP, a damaged file) is REFUSED: it
     * cannot be shown to be free of metadata, so it must not leave. Anything else (text, archives, documents) passes
     * through unchanged; the app warns for the tiers that may carry hidden data. MP3 and AAC lose their ID3 and APE tags, WAV keeps
     * only its format, data and fact chunks, and a chosen CAF goes through the voice note filter.
     */
    fun strip(data: ByteArray, filename: String): Result {
        val ext = filename.substringAfterLast('.', "").lowercase()
        // What cannot be cleaned never leaves, whether the bytes or only the name give it away.
        if (sniffRefused(data) || mediaPolicy(filename) == MediaPolicy.REFUSE) {
            throw UnsupportedMediaException("a format whose hidden data cannot be removed: .$ext")
        }
        val kind = sniff(data)
        val cleaned = try {
            when (kind) {
                Kind.JPEG -> stripJpeg(data)
                Kind.PNG -> stripPng(data)
                Kind.WEBP -> stripWebp(data)
                Kind.GIF -> stripGif(data)
                Kind.HEIF -> stripIsoBmff(data, heif = true)
                Kind.MP4 -> stripIsoBmff(data, heif = false)
                Kind.AUDIO -> if (tag(data, 0) == "RIFF") stripWav(data) else stripId3(data)
                Kind.UNKNOWN -> when {
                    ext in TAGGED_AUDIO_EXTENSIONS -> {
                        // Raw MPEG or ADTS frames carry no magic number, so the name decides; tags are cut from both ends.
                        return stripped(Kind.AUDIO, data, stripId3(data))
                    }
                    ext == "wav" -> throw StripException("not a WAVE file: .$ext")
                    ext == "caf" -> {
                        val out = try {
                            CafAudio.stripped(data)
                        } catch (e: CafAudio.CafException) {
                            throw StripException("CAF: ${e.reason}")
                        }
                        return stripped(Kind.AUDIO, data, out)
                    }
                    // A name that promises a cleanable format over bytes that are not that format cannot be shown to be clean.
                    mediaPolicy(filename) == MediaPolicy.CLEAN -> throw StripException("not a format that can be cleaned: .$ext")
                    else -> return Result(data, Kind.UNKNOWN, false)
                }
            }
        } catch (e: StripException) {
            throw e
        } catch (e: RuntimeException) {
            // IndexOutOfBounds, NegativeArraySize, IllegalArgument and Arithmetic (an overflowing length) all mean a field
            // that a check did not cover: the file does not add up, so it is refused like any other damaged file.
            throw StripException("$kind: a field is out of range")
        }
        return Result(cleaned, kind, !cleaned.contentEquals(data))
    }

    private fun stripped(kind: Kind, original: ByteArray, cleaned: ByteArray) = Result(cleaned, kind, !cleaned.contentEquals(original))

    // ───── MP3 and AAC (ID3, APE), WAV ───────────────────────────────

    /**
     * Cuts every tag block from an MPEG or ADTS audio file and keeps the frames: all ID3v2 tags at the start (a file can
     * carry several, and a tag can have a footer), then at the end, in this order and each at most once, ID3v1, the
     * extended `TAG+` block in front of it and an APEv2 tag in front of that. A size that does not add up is refused,
     * because a tag that cannot be measured cannot be proven gone.
     */
    private fun stripId3(d: ByteArray): ByteArray {
        var start = 0
        while (d.size - start >= 3 && d[start] == 'I'.code.toByte() && d[start + 1] == 'D'.code.toByte() && d[start + 2] == '3'.code.toByte()) {
            if (d.size - start < 10) throw StripException("ID3: cut inside the tag header")
            var size = 0L
            for (k in 6..9) {
                val b = d[start + k].toInt() and 0xFF
                if (b and 0x80 != 0) throw StripException("ID3: size byte with the high bit set")
                size = (size shl 7) or b.toLong()
            }
            val footer = if (d[start + 5].toInt() and 0x10 != 0) 10L else 0L
            val total = Math.addExact(Math.addExact(10L, size), footer)
            if (total > (d.size - start).toLong()) throw StripException("ID3: tag longer than the file")
            start += total.toInt()
        }
        var end = d.size
        if (end - start >= 128 && tag3(d, end - 128) == "TAG") end -= 128
        if (end - start >= 227 && tag(d, end - 227) == "TAG+") end -= 227
        if (end - start >= 32 && String(d, end - 32, 8, Charsets.ISO_8859_1) == "APETAGEX") {
            // The size counts the items and the footer; the 32 byte header (flag bit 31) comes on top.
            val size = le32(d, end - 32 + 12)
            val hasHeader = le32(d, end - 32 + 20) and 0x80000000L != 0L
            val total = Math.addExact(size, if (hasHeader) 32L else 0L)
            if (total < 32 || total > (end - start).toLong()) throw StripException("APE: tag size out of range")
            end -= total.toInt()
        }
        return d.copyOfRange(start, end)
    }

    private fun tag3(d: ByteArray, at: Int): String = String(d, at, 3, Charsets.ISO_8859_1)

    /**
     * Keeps `fmt `, `data` and `fact` of a WAVE file, in their order, and nothing else: LIST, id3, bext, iXML, JUNK and
     * every other chunk can hold names, places or a recorder serial. Chunks are padded to even length; the RIFF size is
     * written again for what is left.
     */
    private fun stripWav(d: ByteArray): ByteArray {
        if (d.size < 12 || tag(d, 0) != "RIFF" || tag(d, 8) != "WAVE") throw StripException("WAV: no RIFF/WAVE header")
        // Bytes behind the size the header declares are not part of the file; a size that is too big is judged by the chunks.
        val end = minOf(d.size.toLong(), le32(d, 4) + 8L).toInt()
        if (end < 12) throw StripException("WAV: size smaller than the header")
        val body = ByteArrayOutputStream(d.size)
        var hasFmt = false
        var hasData = false
        var pos = 12
        while (pos + 8 <= end) {
            val id = tag(d, pos)
            val len = le32(d, pos + 4)
            val dataAt = pos + 8
            if (len > (end - dataAt).toLong()) throw StripException("WAV: chunk $id longer than the file")
            val n = len.toInt()
            if (id == "fmt " || id == "data" || id == "fact") {
                if (id == "fmt ") hasFmt = true
                if (id == "data") hasData = true
                body.write(d, pos, 8 + n)
                if (n and 1 != 0) body.write(0)
            }
            pos = Math.addExact(dataAt, n + (n and 1))
        }
        if (!hasFmt || !hasData) throw StripException("WAV: fmt or data chunk missing")
        val out = ByteArrayOutputStream(body.size() + 12)
        out.write("RIFF".toByteArray(Charsets.ISO_8859_1))
        out.write(le32b(Math.addExact(4, body.size())))
        out.write("WAVE".toByteArray(Charsets.ISO_8859_1))
        body.writeTo(out)
        return out.toByteArray()
    }

    // ───── JPEG ───────────────────────────────────────────────────────

    private fun stripJpeg(d: ByteArray): ByteArray {
        var i = 2
        var orientation = 1
        val head = ArrayList<ByteArray>() // segments before the scan, kept ones
        var jfif: ByteArray? = null
        val body = ByteArrayOutputStream(d.size)
        var seenScan = false
        loop@ while (true) {
            // Marker: FF xx, fill bytes (FF FF) allowed.
            if (i >= d.size) break
            if (d[i] != 0xFF.toByte()) throw StripException("JPEG: bytes between segments")
            while (i < d.size && d[i] == 0xFF.toByte()) i++
            if (i >= d.size) throw StripException("JPEG: cut inside a marker")
            val m = d[i].toInt() and 0xFF
            i++
            when {
                m == 0xD9 -> {
                    if (!seenScan) throw StripException("JPEG: end before any image data")
                    body.write(0xFF); body.write(0xD9)
                    return assemble(jfif, orientation, head, body)
                }
                m == 0x00 || m == 0x01 || m in 0xD0..0xD8 -> {
                    if (seenScan) { body.write(0xFF); body.write(m) } else head.add(byteArrayOf(0xFF.toByte(), m.toByte()))
                }
                else -> {
                    if (i + 2 > d.size) throw StripException("JPEG: cut inside a segment length")
                    val len = u16(d, i)
                    if (len < 2 || i + len > d.size) throw StripException("JPEG: segment length out of range")
                    val seg = d.copyOfRange(i - 2, i + len) // FF xx len data
                    val payload = i + 2
                    val plen = len - 2
                    val keep: Boolean = when (m) {
                        0xE0 -> startsWith(d, payload, plen, "JFIF\u0000")
                        0xE1 -> {
                            if (startsWith(d, payload, plen, "Exif\u0000\u0000") && orientation == 1) orientation = tiffOrientation(d, payload + 6, plen - 6)
                            false
                        }
                        0xE2 -> startsWith(d, payload, plen, "ICC_PROFILE\u0000")
                        0xEE -> startsWith(d, payload, plen, "Adobe")
                        in 0xE3..0xED, 0xEF, 0xFE -> false
                        else -> true
                    }
                    if (keep) {
                        when {
                            m == 0xE0 && !seenScan && jfif == null -> jfif = seg
                            seenScan -> body.write(seg)
                            else -> head.add(seg)
                        }
                    }
                    i += len
                    if (m == 0xDA) {
                        seenScan = true
                        // Entropy coded data: copy until the next real marker (FF followed by neither 00 nor RSTn nor FF).
                        val start = i
                        var j = i
                        while (j < d.size) {
                            if (d[j] == 0xFF.toByte() && j + 1 < d.size) {
                                val n = d[j + 1].toInt() and 0xFF
                                if (n == 0x00 || n in 0xD0..0xD7) { j += 2; continue }
                                if (n == 0xFF) { j++; continue }
                                break
                            }
                            j++
                        }
                        body.write(d, start, j - start)
                        i = j
                    }
                }
            }
        }
        if (!seenScan) throw StripException("JPEG: no image data")
        // No end of image marker: the data ran to the end of the file. Close it properly.
        body.write(0xFF); body.write(0xD9)
        return assemble(jfif, orientation, head, body)
    }

    private fun assemble(jfif: ByteArray?, orientation: Int, head: List<ByteArray>, body: ByteArrayOutputStream): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0xFF); out.write(0xD8)
        if (jfif != null) out.write(jfif)
        if (orientation in 2..8) {
            val tiff = minimalTiff(orientation)
            val len = 2 + 6 + tiff.size
            out.write(0xFF); out.write(0xE1); out.write(len ushr 8); out.write(len and 0xFF)
            out.write("Exif\u0000\u0000".toByteArray(Charsets.ISO_8859_1))
            out.write(tiff)
        }
        for (s in head) out.write(s)
        out.write(body.toByteArray())
        return out.toByteArray()
    }

    /** A TIFF structure with one tag in IFD0: the orientation. 26 bytes, no GPS, no make, no thumbnail. */
    private fun minimalTiff(orientation: Int): ByteArray = byteArrayOf(
        'M'.code.toByte(), 'M'.code.toByte(), 0, 0x2A, 0, 0, 0, 8, // header, IFD0 at 8
        0, 1, // one entry
        0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, orientation.toByte(), 0, 0, // tag 0x0112, SHORT, count 1, value
        0, 0, 0, 0, // no next IFD
    )

    /** The orientation (1 to 8) of a TIFF structure at [at], 1 when absent or unreadable. Reads, never trusts a length. */
    internal fun tiffOrientation(d: ByteArray, at: Int, len: Int): Int {
        if (len < 14 || at < 0 || at + len > d.size) return 1
        val le = when {
            d[at] == 'I'.code.toByte() && d[at + 1] == 'I'.code.toByte() -> true
            d[at] == 'M'.code.toByte() && d[at + 1] == 'M'.code.toByte() -> false
            else -> return 1
        }
        fun u16(o: Int): Int = if (le) (d[at + o].toInt() and 0xFF) or ((d[at + o + 1].toInt() and 0xFF) shl 8) else ((d[at + o].toInt() and 0xFF) shl 8) or (d[at + o + 1].toInt() and 0xFF)
        fun u32(o: Int): Long = if (le) (u16(o).toLong() or (u16(o + 2).toLong() shl 16)) else ((u16(o).toLong() shl 16) or u16(o + 2).toLong())
        if (u16(2) != 42) return 1
        val ifd = u32(4)
        if (ifd < 8 || ifd + 2 > len) return 1
        val n = u16(ifd.toInt())
        for (k in 0 until n) {
            val e = ifd.toInt() + 2 + 12 * k
            if (e + 12 > len) return 1
            if (u16(e) == 0x0112 && u16(e + 2) == 3 && u32(e + 4) == 1L) {
                val v = u16(e + 8)
                return if (v in 1..8) v else 1
            }
        }
        return 1
    }

    // ───── PNG ────────────────────────────────────────────────────────

    private val PNG_SIG = byteArrayOf(0x89.toByte(), 'P'.code.toByte(), 'N'.code.toByte(), 'G'.code.toByte(), 0x0D, 0x0A, 0x1A, 0x0A)
    private val PNG_KEEP = setOf(
        "IHDR", "PLTE", "IDAT", "IEND", "tRNS", "gAMA", "cHRM", "sRGB", "iCCP", "sBIT", "bKGD", "hIST", "pHYs", "acTL", "fcTL", "fdAT",
        "cICP", "mDCV", "cLLI",
    )

    private fun stripPng(d: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(d.size)
        out.write(PNG_SIG)
        var i = 8
        var orientation = 1
        var sawIhdr = false
        var sawIend = false
        val chunks = ArrayList<Pair<String, ByteArray>>()
        while (i < d.size && !sawIend) {
            if (i + 12 > d.size) throw StripException("PNG: cut inside a chunk header")
            val len = u32(d, i)
            if (len < 0 || len > d.size - i - 12L) throw StripException("PNG: chunk length out of range")
            val type = tag(d, i + 4)
            val end = i + 12 + len.toInt()
            if (!sawIhdr && type != "IHDR") throw StripException("PNG: first chunk is not IHDR")
            if (type == "IHDR") sawIhdr = true
            if (type == "eXIf" && orientation == 1) orientation = tiffOrientation(d, i + 8, len.toInt())
            if (type in PNG_KEEP) chunks.add(type to d.copyOfRange(i, end))
            if (type == "IEND") sawIend = true
            i = end
        }
        if (!sawIhdr || !sawIend) throw StripException("PNG: missing IHDR or IEND")
        for ((idx, c) in chunks.withIndex()) {
            out.write(c.second)
            if (idx == 0 && orientation in 2..8) out.write(pngChunk("eXIf", minimalTiff(orientation)))
        }
        return out.toByteArray()
    }

    private fun pngChunk(type: String, data: ByteArray): ByteArray {
        val o = ByteArrayOutputStream()
        o.write(be32(data.size))
        val body = type.toByteArray(Charsets.ISO_8859_1) + data
        o.write(body)
        o.write(be32(CRC32().also { it.update(body) }.value.toInt()))
        return o.toByteArray()
    }

    // ───── WebP ───────────────────────────────────────────────────────

    private val WEBP_KEEP = setOf("VP8 ", "VP8L", "VP8X", "ALPH", "ANIM", "ANMF", "ICCP")

    private fun stripWebp(d: ByteArray): ByteArray {
        val riffSize = le32(d, 4)
        if (riffSize < 4 || riffSize + 8L > d.size) throw StripException("WebP: RIFF size out of range")
        val end = (riffSize + 8L).toInt()
        var i = 12
        var orientation = 1
        val kept = ByteArrayOutputStream()
        var hasVp8x = false
        var sawImage = false
        while (i < end) {
            if (i + 8 > end) throw StripException("WebP: cut inside a chunk header")
            val type = tag(d, i)
            val size = le32(d, i + 4)
            val padded = size + (size and 1)
            if (size < 0 || i + 8L + padded > end) throw StripException("WebP: chunk length out of range")
            val payload = i + 8
            if (type == "EXIF" && orientation == 1) {
                // A leading "Exif\0\0" is allowed by some writers.
                val off = if (size >= 6 && startsWith(d, payload, size.toInt(), "Exif\u0000\u0000")) 6 else 0
                orientation = tiffOrientation(d, payload + off, size.toInt() - off)
            }
            if (type in WEBP_KEEP) {
                val chunk = d.copyOfRange(i, (i + 8 + padded).toInt())
                if (type == "VP8X") {
                    if (size < 10) throw StripException("WebP: short VP8X")
                    hasVp8x = true
                    chunk[8] = (chunk[8].toInt() and 0x0C.inv()).toByte() // clear the EXIF and XMP flags
                }
                if (type == "VP8 " || type == "VP8L" || type == "ANMF") sawImage = true
                kept.write(chunk)
            }
            i += (8 + padded).toInt()
        }
        if (!sawImage) throw StripException("WebP: no image data")
        if (orientation in 2..8 && hasVp8x) {
            val tiff = minimalTiff(orientation)
            kept.write("EXIF".toByteArray(Charsets.ISO_8859_1))
            kept.write(le32b(tiff.size))
            kept.write(tiff)
            if (tiff.size and 1 == 1) kept.write(0)
        }
        val body = kept.toByteArray()
        if (orientation in 2..8 && hasVp8x) body[findVp8xFlags(body)] = (body[findVp8xFlags(body)].toInt() or 0x08).toByte()
        val out = ByteArrayOutputStream()
        out.write("RIFF".toByteArray(Charsets.ISO_8859_1))
        out.write(le32b(body.size + 4))
        out.write("WEBP".toByteArray(Charsets.ISO_8859_1))
        out.write(body)
        return out.toByteArray()
    }

    private fun findVp8xFlags(body: ByteArray): Int {
        var i = 0
        while (i + 8 <= body.size) {
            val size = le32(body, i + 4)
            if (tag(body, i) == "VP8X") return i + 8
            i += (8 + size + (size and 1)).toInt()
        }
        throw StripException("WebP: VP8X vanished")
    }

    // ───── GIF ────────────────────────────────────────────────────────

    private fun stripGif(d: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(d.size)
        if (d.size < 13) throw StripException("GIF: short header")
        var i = 13
        val gct = if (d[10].toInt() and 0x80 != 0) 3 * (1 shl ((d[10].toInt() and 7) + 1)) else 0
        if (i + gct > d.size) throw StripException("GIF: cut inside the colour table")
        i += gct
        out.write(d, 0, i)
        while (true) {
            if (i >= d.size) throw StripException("GIF: no trailer")
            when (d[i].toInt() and 0xFF) {
                0x3B -> { out.write(0x3B); return out.toByteArray() }
                0x21 -> {
                    if (i + 2 > d.size) throw StripException("GIF: cut inside an extension")
                    val label = d[i + 1].toInt() and 0xFF
                    val start = i
                    i += 2
                    val firstBlock = i
                    i = skipSubBlocks(d, i)
                    val keep = when (label) {
                        0xF9 -> true
                        0xFF -> {
                            val n = d[firstBlock].toInt() and 0xFF
                            n == 11 && firstBlock + 12 <= d.size && (startsWith(d, firstBlock + 1, 11, "NETSCAPE2.0") || startsWith(d, firstBlock + 1, 11, "ANIMEXTS1.0"))
                        }
                        else -> false // comment (FE), plain text (01), every other application block (XMP)
                    }
                    if (keep) out.write(d, start, i - start)
                }
                0x2C -> {
                    if (i + 10 > d.size) throw StripException("GIF: cut inside an image descriptor")
                    val lct = if (d[i + 9].toInt() and 0x80 != 0) 3 * (1 shl ((d[i + 9].toInt() and 7) + 1)) else 0
                    val start = i
                    i += 10 + lct + 1 // descriptor, local colour table, LZW minimum code size
                    if (i > d.size) throw StripException("GIF: cut inside an image")
                    i = skipSubBlocks(d, i)
                    out.write(d, start, i - start)
                }
                else -> throw StripException("GIF: unknown block")
            }
        }
    }

    private fun skipSubBlocks(d: ByteArray, from: Int): Int {
        var i = from
        while (true) {
            if (i >= d.size) throw StripException("GIF: cut inside data")
            val n = d[i].toInt() and 0xFF
            i += 1 + n
            if (n == 0) return i
            if (i > d.size) throw StripException("GIF: cut inside data")
        }
    }

    // ───── ISO base media: HEIF, AVIF, MP4, MOV ───────────────────────

    private val HEIF_BRANDS = setOf("heic", "heix", "hevc", "hevx", "heim", "heis", "mif1", "msf1", "avif", "avis", "mif2")

    private fun isHeifBrand(d: ByteArray): Boolean {
        val size = u32(d, 0).let { if (it < 16 || it > d.size) d.size.toLong() else it }.toInt()
        if (tag(d, 8) in HEIF_BRANDS) return true
        var i = 16
        while (i + 4 <= size) {
            if (tag(d, i) in HEIF_BRANDS) return true
            i += 4
        }
        return false
    }

    private class Box(val start: Int, val headerLen: Int, val end: Int, val type: String) {
        val payload: Int get() = start + headerLen
    }

    private fun boxes(d: ByteArray, from: Int, to: Int): List<Box> {
        val out = ArrayList<Box>()
        var i = from
        while (i + 8 <= to) {
            var size = u32(d, i)
            var header = 8
            if (size == 1L) {
                if (i + 16 > to) throw StripException("ISO: cut inside a box header")
                val big = u64(d, i + 8)
                if (big < 16 || big > to - i) throw StripException("ISO: box size out of range")
                size = big
                header = 16
            } else if (size == 0L) {
                size = (to - i).toLong()
            }
            if (size < header || size > to - i) throw StripException("ISO: box size out of range")
            out.add(Box(i, header, i + size.toInt(), tag(d, i + 4)))
            i += size.toInt()
        }
        if (i != to) throw StripException("ISO: bytes after the last box")
        return out
    }

    private fun stripIsoBmff(src: ByteArray, heif: Boolean): ByteArray {
        val d = src.copyOf()
        val top = boxes(d, 0, d.size)
        if (top.none { it.type == "ftyp" }) throw StripException("ISO: no ftyp")
        if (heif) {
            val meta = top.firstOrNull { it.type == "meta" } ?: throw StripException("HEIF: no meta box")
            stripHeifMeta(d, meta)
            for (b in top) if (b.type == "uuid" || b.type == "xml " || b.type == "udta") blank(d, b)
        } else {
            walkAv(d, top, 0)
        }
        return d
    }

    private fun blank(d: ByteArray, b: Box) {
        if (b.end - b.payload < 0) return
        d.fill(0, b.payload, b.end)
        val t = "free".toByteArray(Charsets.ISO_8859_1)
        t.copyInto(d, b.start + 4)
    }

    /**
     * Zeroes creation and modification time of a movie, track or media header. The capture time of a clip is
     * personal data and sits in these fields; only values are overwritten, so box sizes and chunk offsets stay valid.
     * Layout (ISO 14496-12): version (1 byte), flags (3 bytes), then two 4-byte times (version 0) or two 8-byte
     * times (version 1). Later versions are refused instead of guessed at.
     */
    private fun zeroTimes(d: ByteArray, b: Box) {
        if (b.end - b.payload < 4) throw StripException("ISO: short ${b.type}")
        val timesLen = when (val version = d[b.payload].toInt() and 0xFF) {
            0 -> 8
            1 -> 16
            else -> throw StripException("ISO: unknown ${b.type} version $version")
        }
        if (b.end - b.payload < 4 + timesLen) throw StripException("ISO: short ${b.type}")
        d.fill(0, b.payload + 4, b.payload + 4 + timesLen)
    }

    private fun walkAv(d: ByteArray, level: List<Box>, depth: Int) {
        for (b in level) {
            when (b.type) {
                "udta", "meta", "uuid", "xml " -> blank(d, b)
                "mvhd", "tkhd", "mdhd" -> zeroTimes(d, b)
                "moov", "trak", "mdia", "edts" -> if (depth < 8) walkAv(d, boxes(d, b.payload, b.end), depth + 1)
            }
        }
    }

    private fun stripHeifMeta(d: ByteArray, meta: Box) {
        val inner = boxes(d, meta.payload + 4, meta.end)
        val iinf = inner.firstOrNull { it.type == "iinf" }
        val iloc = inner.firstOrNull { it.type == "iloc" }
        val idat = inner.firstOrNull { it.type == "idat" }
        for (b in inner) if (b.type == "xml " || b.type == "bxml") blank(d, b)
        if (iinf == null || iloc == null) return
        // Items to wipe: Exif, mime (XMP and friends), uri.
        val victims = HashSet<Long>()
        val ver = d[iinf.payload].toInt() and 0xFF
        val p = iinf.payload + 4 + (if (ver == 0) 2 else 4)
        for (infe in boxes(d, p, iinf.end)) {
            if (infe.type != "infe") continue
            val v = d[infe.payload].toInt() and 0xFF
            if (v < 2) continue
            var q = infe.payload + 4
            val id: Long
            if (v == 2) { id = u16(d, q).toLong(); q += 2 } else { id = u32(d, q); q += 4 }
            q += 2 // protection index
            if (q + 4 > infe.end) throw StripException("HEIF: short infe")
            val type = tag(d, q)
            if (type == "Exif" || type == "mime" || type == "uri ") {
                victims.add(id)
                "free".toByteArray(Charsets.ISO_8859_1).copyInto(d, q)
            }
        }
        if (victims.isEmpty()) return
        // Where the bytes of those items are.
        val lv = d[iloc.payload].toInt() and 0xFF
        var r = iloc.payload + 4
        val sizes1 = d[r].toInt() and 0xFF
        val sizes2 = d[r + 1].toInt() and 0xFF
        r += 2
        val offsetSize = sizes1 ushr 4
        val lengthSize = sizes1 and 0xF
        val baseSize = sizes2 ushr 4
        val indexSize = if (lv == 1 || lv == 2) sizes2 and 0xF else 0
        val count: Long
        if (lv < 2) { count = u16(d, r).toLong(); r += 2 } else { count = u32(d, r); r += 4 }
        if (count < 0 || count > (iloc.end - r).toLong()) throw StripException("HEIF: iloc count out of range")
        for (n in 0 until count) {
            if (r + (if (lv < 2) 2 else 4) > iloc.end) throw StripException("HEIF: cut inside iloc")
            val id: Long
            if (lv < 2) { id = u16(d, r).toLong(); r += 2 } else { id = u32(d, r); r += 4 }
            var method = 0
            if (lv == 1 || lv == 2) { method = u16(d, r) and 0xF; r += 2 }
            r += 2 // data reference index
            val base = uint(d, r, baseSize, iloc.end); r += baseSize
            val extents = u16(d, r); r += 2
            for (e in 0 until extents) {
                r += indexSize
                val off = uint(d, r, offsetSize, iloc.end); r += offsetSize
                val len = uint(d, r, lengthSize, iloc.end); r += lengthSize
                if (id !in victims) continue
                // A built item (method 2) has no bytes of its own that can be wiped, so it cannot be proven gone: refuse.
                if (method == 2) throw StripException("HEIF: a metadata item is built by construction")
                val from: Long = when (method) {
                    0 -> Math.addExact(base, off)
                    1 -> if (idat == null) -1L else Math.addExact(Math.addExact(idat.payload.toLong(), base), off)
                    else -> -1L
                }
                if (from < 0 || len < 0 || len > d.size - from) {
                    throw StripException("HEIF: a metadata item points outside the file")
                }
                d.fill(0, from.toInt(), Math.addExact(from, len).toInt())
            }
        }
    }

    private fun uint(d: ByteArray, at: Int, size: Int, limit: Int): Long {
        if (size !in 0..8 || at + size > limit) throw StripException("ISO: field out of range")
        var v = 0L
        for (k in 0 until size) v = (v shl 8) or (d[at + k].toLong() and 0xFF)
        if (v < 0) throw StripException("ISO: field out of range")
        return v
    }

    // ───── byte helpers ───────────────────────────────────────────────

    private fun tag(d: ByteArray, at: Int): String = String(d, at, 4, Charsets.ISO_8859_1)

    private fun u16(d: ByteArray, at: Int): Int = ((d[at].toInt() and 0xFF) shl 8) or (d[at + 1].toInt() and 0xFF)

    private fun u32(d: ByteArray, at: Int): Long = ((d[at].toLong() and 0xFF) shl 24) or ((d[at + 1].toLong() and 0xFF) shl 16) or ((d[at + 2].toLong() and 0xFF) shl 8) or (d[at + 3].toLong() and 0xFF)

    private fun u64(d: ByteArray, at: Int): Long {
        var v = 0L
        for (k in 0 until 8) v = (v shl 8) or (d[at + k].toLong() and 0xFF)
        return if (v < 0) Long.MAX_VALUE else v
    }

    private fun le32(d: ByteArray, at: Int): Long = (d[at].toLong() and 0xFF) or ((d[at + 1].toLong() and 0xFF) shl 8) or ((d[at + 2].toLong() and 0xFF) shl 16) or ((d[at + 3].toLong() and 0xFF) shl 24)

    private fun le32b(v: Int): ByteArray = byteArrayOf(v.toByte(), (v ushr 8).toByte(), (v ushr 16).toByte(), (v ushr 24).toByte())

    private fun be32(v: Int): ByteArray = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

    private fun startsWith(d: ByteArray, at: Int, avail: Int, s: String): Boolean {
        if (avail < s.length || at + s.length > d.size) return false
        for (k in s.indices) if (d[at + k] != s[k].code.toByte()) return false
        return true
    }
}
