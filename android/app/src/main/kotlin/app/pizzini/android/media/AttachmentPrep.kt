package app.pizzini.android.media

import app.pizzini.android.engine.FileWarning
import app.pizzini.android.engine.PreparedFile
import app.pizzini.ffi.attachmentBlockedAtSend
import app.pizzini.ffi.attachmentMaxBytes
import app.pizzini.ffi.attachmentSanitizeFilename
import app.pizzini.ffi.attachmentTier
import java.io.IOException
import java.io.InputStream

/**
 * Everything between "the user picked a file" and "bytes for `send_file`": the size limit and the file name rules of the
 * Rust core (`attachment_max_bytes`, `attachment_blocked_at_send`, `attachment_sanitize_filename`), the metadata strip
 * ([MetadataStripper]) and the notes the user gets. The bytes of a file the user picked through the system file picker are
 * read from a stream; no storage permission is involved.
 */
object AttachmentPrep {
    sealed interface Outcome {
        class Ready(val file: PreparedFile) : Outcome

        /** Bigger than the protocol carries ([max] bytes). */
        class TooLarge(val filename: String, val size: Long, val max: Long) : Outcome

        /** A type that is refused at send. */
        class Blocked(val filename: String) : Outcome

        /** The file could not be read or cleaned; it is NOT sent unchanged. */
        class CouldNotProcess(val filename: String) : Outcome

        /** A photo, video or audio format whose hidden data cannot be removed, so it is not sent. */
        class UnsupportedMedia(val filename: String) : Outcome
    }

    /**
     * @param declaredSize the size the file provider reports, or null when unknown; the stream is read with a hard limit anyway.
     * @param open opens the stream of the file; called once.
     */
    fun prepare(name: String, mime: String?, declaredSize: Long?, open: () -> InputStream?): Outcome {
        val safe = attachmentSanitizeFilename(name)
        val max = attachmentMaxBytes().toLong()
        if (attachmentBlockedAtSend(safe)) return Outcome.Blocked(safe)
        if (declaredSize != null && declaredSize > max) return Outcome.TooLarge(safe, declaredSize, max)
        val raw = try {
            open()?.use { readLimited(it, max) } ?: return Outcome.CouldNotProcess(safe)
        } catch (e: IOException) {
            return Outcome.CouldNotProcess(safe)
        } catch (e: SecurityException) {
            return Outcome.CouldNotProcess(safe)
        }
        if (raw.size.toLong() > max) return Outcome.TooLarge(safe, raw.size.toLong(), max)
        if (raw.isEmpty()) return Outcome.CouldNotProcess(safe)
        val cleaned = try {
            MetadataStripper.strip(raw, safe)
        } catch (e: MetadataStripper.UnsupportedMediaException) {
            return Outcome.UnsupportedMedia(safe)
        } catch (e: MetadataStripper.StripException) {
            return Outcome.CouldNotProcess(safe)
        } catch (e: RuntimeException) {
            // A parser bug must not end the app, and the file must not go out unchanged either.
            return Outcome.CouldNotProcess(safe)
        }
        val tier = attachmentTier(safe)
        val warning = when (tier) {
            "codeOnTap" -> FileWarning.EXECUTABLE
            "authorLeakingDoc" -> FileWarning.AUTHOR_INFO
            else -> FileWarning.NONE
        }
        val kind = cleaned.kind
        val wireMime = when {
            !mime.isNullOrBlank() && mime != "application/octet-stream" -> mime
            kind == MetadataStripper.Kind.JPEG -> "image/jpeg"
            kind == MetadataStripper.Kind.PNG -> "image/png"
            kind == MetadataStripper.Kind.WEBP -> "image/webp"
            kind == MetadataStripper.Kind.GIF -> "image/gif"
            kind == MetadataStripper.Kind.HEIF -> "image/heif"
            kind == MetadataStripper.Kind.MP4 -> "video/mp4"
            else -> "application/octet-stream"
        }
        val stripped = kind != MetadataStripper.Kind.UNKNOWN
        return Outcome.Ready(PreparedFile(safe, wireMime, cleaned.bytes, stripped, warning))
    }

    /**
     * Runs the whole pick step ([work]: ask the provider for name and size, then [prepare]) so that no failure of the
     * provider ends the app. A query that throws (revoked grant, a provider that rejects the columns) is the same case as a
     * stream that cannot be read: the file is not sent. [currentName] is read only after a failure, so it can already hold
     * the display name when the provider answered the query and failed later.
     */
    fun guarded(currentName: () -> String, work: () -> Outcome): Outcome =
        try {
            work()
        } catch (e: Exception) {
            Outcome.CouldNotProcess(attachmentSanitizeFilename(currentName()))
        }

    /** Reads at most [limit] + 1 bytes, so an oversized file is noticed without reading all of it into memory. */
    private fun readLimited(input: InputStream, limit: Long): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            total += n
            if (total > limit) {
                out.write(buf, 0, n)
                break
            }
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }
}
