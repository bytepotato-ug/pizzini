package app.pizzini.android.backup

import app.pizzini.android.engine.AttachmentMeta
import app.pizzini.android.engine.EngineState
import app.pizzini.android.storage.AppStorage
import app.pizzini.ffi.AttachmentFiles
import app.pizzini.ffi.HostException
import java.io.ByteArrayOutputStream
import java.security.MessageDigest

/**
 * The attachment files of this phone for a backup or a transfer (PROTOCOL 21.1), straight from and into the sealed files of
 * [AppStorage]. The snapshot format is the one of the iOS app (`incoming|outgoing/<dir>/<file>`); the core gives each row of this app
 * the virtual path `<in|out>/<row id in hex>/a-<file name>`, so the row id is the middle part of every path asked for here.
 *
 *  * Export: a file is opened sealed, decrypted in memory and handed to the stream one block at a time. No plaintext file is written
 *    anywhere. One file is held in memory at a time (at most the protocol's file size limit).
 *  * Import: the blocks of a file are collected in memory and written sealed under a temporary name as soon as the file is complete;
 *    after the commit [link] gives the file to its row (sealed under this phone's key, as every attachment of this app), and
 *    [doneLinking] removes whatever was not claimed and writes the file names, types and sizes into the engine's state blob, which
 *    the engine reads when it opens.
 */
class SealedAttachmentFiles(private val storage: AppStorage) : AttachmentFiles {
    private var cachedRow: String? = null
    private var cachedBytes: ByteArray? = null

    private val collecting = HashMap<String, ByteArrayOutputStream>()
    private val staged = HashMap<String, String>()
    private val linked = LinkedHashMap<String, AttachmentMeta>()

    private fun rowOf(rel: String): String? {
        val parts = rel.split('/')
        if (parts.size != 3 || !ROW_ID.matches(parts[1])) return null
        return parts[1]
    }

    private fun bytesOf(rel: String): ByteArray? {
        val row = rowOf(rel) ?: return null
        if (row == cachedRow) return cachedBytes
        val b = try {
            storage.loadAttachment(row)
        } catch (e: Exception) {
            null
        }
        cachedRow = row
        cachedBytes = b
        return b
    }

    override fun fileSize(rel: String): ULong? = bytesOf(rel)?.size?.toULong()

    override fun read(rel: String, offset: ULong, count: UInt): ByteArray {
        val b = bytesOf(rel) ?: throw HostException.Closed()
        val from = offset.toInt()
        if (from >= b.size) throw HostException.Closed()
        return b.copyOfRange(from, minOf(b.size, from + count.toInt()))
    }

    override fun freeSpace(): ULong? = null

    override fun beginImport() {
        cachedRow = null
        cachedBytes = null
        collecting.clear()
        staged.clear()
        linked.clear()
    }

    override fun stageChunk(rel: String, offset: ULong, total: ULong, chunk: ByteArray) {
        val out = collecting.getOrPut(rel) { ByteArrayOutputStream() }
        if (out.size().toULong() != offset) throw HostException.Failed()
        out.write(chunk)
        if (out.size().toULong() == total) {
            val tmp = TEMP_PREFIX + MessageDigest.getInstance("SHA-256").digest(rel.toByteArray()).joinToString("") { "%02x".format(it) }.take(28)
            try {
                storage.saveAttachment(tmp, out.toByteArray())
            } catch (e: Exception) {
                throw HostException.Failed()
            }
            staged[rel] = tmp
            collecting.remove(rel)
        }
    }

    override fun placeStaged() {}

    override fun link(rel: String, rowIdHex: String, filename: String, mime: String, tier: String, size: ULong) {
        val tmp = staged[rel] ?: return
        if (!ROW_ID.matches(rowIdHex)) return
        val bytes = storage.loadAttachment(tmp) ?: return
        storage.saveAttachment(rowIdHex, bytes)
        linked[rowIdHex] = AttachmentMeta(filename, mime, bytes.size.toLong(), tier)
    }

    override fun abortImport() {
        dropStaged()
    }

    override fun doneLinking() {
        dropStaged()
        if (linked.isEmpty()) return
        // The engine keeps what it knows about each file (name, type, size) beside the sealed bytes; a restored or transferred file has the same.
        val state = try {
            EngineState.decode(storage.loadState(ENGINE_BLOB))
        } catch (e: IllegalStateException) {
            EngineState()
        }
        state.attachments.putAll(linked)
        storage.saveState(ENGINE_BLOB, state.encode())
        linked.clear()
    }

    private fun dropStaged() {
        for (tmp in staged.values) runCatching { storage.deleteAttachment(tmp) }
        staged.clear()
        collecting.clear()
        cachedRow = null
        cachedBytes = null
    }

    private companion object {
        val ROW_ID = Regex("[0-9a-f]{2,64}")
        const val TEMP_PREFIX = "imp"
        const val ENGINE_BLOB = "engine"
    }
}
