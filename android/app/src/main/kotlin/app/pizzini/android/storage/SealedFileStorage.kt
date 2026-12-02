package app.pizzini.android.storage

import app.pizzini.android.security.KeyWrapper
import app.pizzini.android.security.SealException
import app.pizzini.android.security.Sealer
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.MessageDigest

/**
 * The interim storage (docs/ANDROID.md stage 3 replaces it): AES-GCM sealed records in an app private directory.
 *
 * ```
 * <dir>/dbkey.wrap          the random 32 byte database key, wrapped by the KeyWrapper (Android Keystore)
 * <dir>/snapshot.blob       sealed libsignal state, replaced atomically
 * <dir>/contacts.blob       sealed contact list, replaced atomically
 * <dir>/chat-<id>.log       one append only log per contact: [length | sealed record] frames
 * ```
 *
 * Every sealed unit carries its place in the associated data (blob name, or log name and frame number). A record moved
 * between files, reordered, or changed fails to open and raises [StorageCorruptException]. A log whose last frame is cut
 * (a crash mid write) loses only that frame. What this design does not stop: an attacker with write access to the directory
 * who deletes whole frames from the END of a log, or restores an older copy of a file (rollback). Stage 3 (a database with
 * a monotonic counter) is where that is addressed; the Android Keystore offers no rollback protected counter on the target
 * API levels without user authentication (docs/ANDROID.md 4.1 item 6).
 *
 * Writes are synced (`FileDescriptor.sync`) before the call returns. The directory entry sync after a rename is best effort.
 */
class SealedFileStorage(private val dir: File, wrapper: KeyWrapper) : AppStorage {
    private val sealer: Sealer
    private val lock = Any()

    /** Frame counter per log file, so an append knows its position without reading the log. */
    private val frames = HashMap<String, Long>()

    init {
        dir.mkdirs()
        val keyFile = File(dir, KEY_FILE)
        sealer = if (keyFile.exists()) {
            val key = try {
                wrapper.unwrap(keyFile.readBytes())
            } catch (e: SealException) {
                throw StorageCorruptException("the database key does not open", e)
            }
            try {
                Sealer(key)
            } finally {
                key.fill(0)
            }
        } else {
            val key = Sealer.randomKey()
            try {
                writeAtomic(keyFile, wrapper.wrap(key))
                Sealer(key)
            } finally {
                key.fill(0)
            }
        }
    }

    // ───── identity ───────────────────────────────────────────────────

    override fun hasIdentity(): Boolean = File(dir, SNAPSHOT).exists()

    override fun loadSnapshot(): ByteArray? = synchronized(lock) { readBlob(SNAPSHOT) }

    override fun saveSnapshot(snapshot: ByteArray): Boolean = synchronized(lock) {
        try {
            writeBlob(SNAPSHOT, snapshot)
            true
        } catch (e: java.io.IOException) {
            false
        }
    }

    // ───── contacts ───────────────────────────────────────────────────

    override fun loadContacts(): List<StoredContact> = synchronized(lock) {
        val raw = readBlob(CONTACTS) ?: return emptyList()
        try {
            DataInputStream(ByteArrayInputStream(raw)).use { inp ->
                if (inp.readUnsignedByte() != 1) throw StorageCorruptException("unknown contact list version")
                val n = inp.readInt()
                if (n < 0 || n > MAX_CONTACTS) throw StorageCorruptException("contact list size")
                List(n) {
                    StoredContact(
                        identity = inp.bytes(),
                        name = String(inp.bytes(), Charsets.UTF_8),
                        addedMillis = inp.readLong(),
                        readUpToMillis = inp.readLong(),
                        blocked = inp.readBoolean(),
                        sessionEstablished = inp.readBoolean(),
                        outboundChain = inp.bytes(),
                        peerVerifyKey = inp.bytes(),
                        lastBundleServedAt = inp.optDouble(),
                        lastChainServedAt = inp.optDouble(),
                        ttlSeconds = inp.readInt(),
                    )
                }
            }
        } catch (e: EOFException) {
            throw StorageCorruptException("contact list is cut", e)
        }
    }

    override fun saveContacts(contacts: List<StoredContact>) = synchronized(lock) {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { o ->
            o.writeByte(1)
            o.writeInt(contacts.size)
            for (c in contacts) {
                o.bytes(c.identity)
                o.bytes(c.name.toByteArray(Charsets.UTF_8))
                o.writeLong(c.addedMillis)
                o.writeLong(c.readUpToMillis)
                o.writeBoolean(c.blocked)
                o.writeBoolean(c.sessionEstablished)
                o.bytes(c.outboundChain)
                o.bytes(c.peerVerifyKey)
                o.optDouble(c.lastBundleServedAt)
                o.optDouble(c.lastChainServedAt)
                o.writeInt(c.ttlSeconds)
            }
        }
        writeBlob(CONTACTS, out.toByteArray())
    }

    // ───── chats ──────────────────────────────────────────────────────

    override fun loadChat(peer: ByteArray): List<ChatRecord> = synchronized(lock) {
        val name = chatName(peer)
        val file = File(dir, name)
        val items = ArrayList<MutableEntry>()
        val byId = HashMap<String, MutableEntry>()
        val n = readLog(name, file) { rec ->
            when (rec) {
                is Rec.Msg -> MutableEntry.Message(rec.message).also {
                    items.add(it)
                    byId[hex(rec.message.id)] = it
                }
                is Rec.Status -> (byId[hex(rec.id)] as? MutableEntry.Message)?.let { it.status = mergeStatus(it.status, rec.status) }
                is Rec.Sys -> items.add(MutableEntry.Sys(rec.time, rec.kind))
                is Rec.Rekey -> byId.remove(hex(rec.old))?.let { e ->
                    (e as MutableEntry.Message).id = rec.new
                    byId[hex(rec.new)] = e
                }
            }
        }
        frames[name] = n
        items.map {
            when (it) {
                is MutableEntry.Message -> ChatRecord.Message(StoredMessage(it.id, it.base.outgoing, it.base.timeMillis, it.status, it.base.text))
                is MutableEntry.Sys -> ChatRecord.System(it.time, it.kind)
            }
        }
    }

    override fun appendMessage(peer: ByteArray, message: StoredMessage) = append(peer) { o ->
        o.writeByte(TAG_MSG)
        o.write(message.id.also { require(it.size == 16) })
        o.writeBoolean(message.outgoing)
        o.writeLong(message.timeMillis)
        o.writeByte(message.status.code)
        o.bytes(message.text.toByteArray(Charsets.UTF_8))
    }

    override fun updateStatus(peer: ByteArray, id: ByteArray, status: StoredStatus) = append(peer) { o ->
        o.writeByte(TAG_STATUS)
        o.write(id.also { require(it.size == 16) })
        o.writeByte(status.code)
    }

    override fun rekey(peer: ByteArray, oldId: ByteArray, newId: ByteArray) = append(peer) { o ->
        o.writeByte(TAG_REKEY)
        o.write(oldId.also { require(it.size == 16) })
        o.write(newId.also { require(it.size == 16) })
    }

    override fun appendSystem(peer: ByteArray, timeMillis: Long, kind: SystemKind) = append(peer) { o ->
        o.writeByte(TAG_SYSTEM)
        o.writeLong(timeMillis)
        o.writeByte(kind.code)
    }

    override fun deleteChat(peer: ByteArray) = synchronized(lock) {
        val name = chatName(peer)
        frames.remove(name)
        File(dir, name).delete()
        Unit
    }

    override fun wipe() = synchronized(lock) {
        frames.clear()
        dir.listFiles()?.forEach { it.deleteRecursively() }
        Unit
    }

    // ───── sealed blobs ───────────────────────────────────────────────

    private fun readBlob(name: String): ByteArray? {
        val f = File(dir, name)
        if (!f.exists()) return null
        try {
            return sealer.open(f.readBytes(), blobAad(name))
        } catch (e: SealException) {
            throw StorageCorruptException("$name does not open", e)
        }
    }

    private fun writeBlob(name: String, plain: ByteArray) = writeAtomic(File(dir, name), sealer.seal(plain, blobAad(name)))

    private fun blobAad(name: String) = "pizzini-blob-v1:$name".toByteArray()

    // ───── sealed logs ────────────────────────────────────────────────

    private fun logAad(name: String, frame: Long): ByteArray {
        val head = "pizzini-log-v1:$name:".toByteArray()
        val out = ByteArray(head.size + 8)
        head.copyInto(out)
        for (i in 0 until 8) out[head.size + i] = (frame ushr (56 - 8 * i)).toByte()
        return out
    }

    private fun append(peer: ByteArray, write: (DataOutputStream) -> Unit) = synchronized(lock) {
        val name = chatName(peer)
        val file = File(dir, name)
        if (name !in frames) frames[name] = readLog(name, file) { }
        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use(write)
        val frame = frames.getValue(name)
        val sealed = sealer.seal(bos.toByteArray(), logAad(name, frame))
        val head = ByteArray(4)
        for (i in 0 until 4) head[i] = (sealed.size ushr (24 - 8 * i)).toByte()
        FileOutputStream(file, true).use {
            it.write(head)
            it.write(sealed)
            it.fd.sync()
        }
        frames[name] = frame + 1
        Unit
    }

    /** Read every valid frame, hand each record to [each], cut a torn tail off the file, return the frame count. */
    private fun readLog(name: String, file: File, each: (Rec) -> Unit): Long {
        if (!file.exists()) return 0
        val bytes = file.readBytes()
        var pos = 0
        var frame = 0L
        while (pos + 4 <= bytes.size) {
            val len = ((bytes[pos].toInt() and 0xFF) shl 24) or ((bytes[pos + 1].toInt() and 0xFF) shl 16) or
                ((bytes[pos + 2].toInt() and 0xFF) shl 8) or (bytes[pos + 3].toInt() and 0xFF)
            if (len < 0 || len > MAX_FRAME) throw StorageCorruptException("$name: frame $frame has an impossible length")
            if (pos + 4 + len > bytes.size) break // torn tail: a write that did not finish
            val plain = try {
                sealer.open(bytes.copyOfRange(pos + 4, pos + 4 + len), logAad(name, frame))
            } catch (e: SealException) {
                throw StorageCorruptException("$name: frame $frame does not open", e)
            }
            each(parseRecord(plain, name, frame))
            pos += 4 + len
            frame++
        }
        if (pos < bytes.size) RandomAccessFile(file, "rw").use { it.setLength(pos.toLong()) }
        return frame
    }

    private fun parseRecord(plain: ByteArray, name: String, frame: Long): Rec {
        try {
            DataInputStream(ByteArrayInputStream(plain)).use { i ->
                return when (val tag = i.readUnsignedByte()) {
                    TAG_MSG -> {
                        val id = ByteArray(16).also(i::readFully)
                        val outgoing = i.readBoolean()
                        val time = i.readLong()
                        val status = StoredStatus.of(i.readUnsignedByte())
                        Rec.Msg(StoredMessage(id, outgoing, time, status, String(i.bytes(), Charsets.UTF_8)))
                    }
                    TAG_STATUS -> Rec.Status(ByteArray(16).also(i::readFully), StoredStatus.of(i.readUnsignedByte()))
                    TAG_SYSTEM -> {
                        val time = i.readLong()
                        Rec.Sys(time, SystemKind.of(i.readUnsignedByte()) ?: SystemKind.SESSION_RENEWED)
                    }
                    TAG_REKEY -> Rec.Rekey(ByteArray(16).also(i::readFully), ByteArray(16).also(i::readFully))
                    else -> throw StorageCorruptException("$name: frame $frame has unknown record type $tag")
                }
            }
        } catch (e: EOFException) {
            throw StorageCorruptException("$name: frame $frame is cut", e)
        }
    }

    private sealed interface Rec {
        class Msg(val message: StoredMessage) : Rec
        class Status(val id: ByteArray, val status: StoredStatus) : Rec
        class Sys(val time: Long, val kind: SystemKind) : Rec
        class Rekey(val old: ByteArray, val new: ByteArray) : Rec
    }

    private sealed interface MutableEntry {
        class Message(val base: StoredMessage) : MutableEntry {
            var id: ByteArray = base.id
            var status: StoredStatus = base.status
        }

        class Sys(val time: Long, val kind: SystemKind) : MutableEntry
    }

    // ───── files ──────────────────────────────────────────────────────

    private fun writeAtomic(file: File, data: ByteArray) {
        val tmp = File(file.parentFile, file.name + ".tmp")
        FileOutputStream(tmp).use {
            it.write(data)
            it.fd.sync()
        }
        Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        try {
            FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
        } catch (e: Exception) {
            // Not every file system lets a directory be opened; the file itself is synced.
        }
    }

    private fun chatName(peer: ByteArray): String {
        val h = MessageDigest.getInstance("SHA-256").digest(peer)
        return "chat-${hex(h).take(32)}.log"
    }

    companion object {
        private const val KEY_FILE = "dbkey.wrap"
        private const val SNAPSHOT = "snapshot.blob"
        private const val CONTACTS = "contacts.blob"
        private const val TAG_MSG = 1
        private const val TAG_STATUS = 2
        private const val TAG_SYSTEM = 3
        private const val TAG_REKEY = 4
        private const val MAX_FRAME = 1 shl 20
        private const val MAX_CONTACTS = 100_000

        fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

        /** A status never goes backwards: a delivered message stays delivered, a late "relayed" changes nothing. */
        fun mergeStatus(old: StoredStatus, new: StoredStatus): StoredStatus = when {
            old == StoredStatus.RECEIVED -> old
            old == StoredStatus.DELIVERED -> old
            new == StoredStatus.DELIVERED -> new
            old == StoredStatus.FAILED -> old
            new == StoredStatus.FAILED -> new
            new.code > old.code -> new
            else -> old
        }

        private fun DataOutputStream.bytes(b: ByteArray) {
            writeInt(b.size)
            write(b)
        }

        private fun DataInputStream.bytes(): ByteArray {
            val n = readInt()
            if (n < 0 || n > MAX_FRAME) throw StorageCorruptException("length field out of range")
            return ByteArray(n).also(::readFully)
        }

        private fun DataOutputStream.optDouble(v: Double?) {
            writeBoolean(v != null)
            if (v != null) writeDouble(v)
        }

        private fun DataInputStream.optDouble(): Double? = if (readBoolean()) readDouble() else null
    }
}
