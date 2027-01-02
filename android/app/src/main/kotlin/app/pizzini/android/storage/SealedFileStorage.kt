package app.pizzini.android.storage

import app.pizzini.android.security.DatabaseKey
import app.pizzini.android.security.KeyUnavailableException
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
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

/**
 * The interim storage (docs/ANDROID.md stage 3 replaces it): AES-GCM sealed records in an app private directory.
 *
 * ```
 * <dir>/dbkey.wrap          the random 32 byte database key, wrapped by the KeyWrapper (Android Keystore)
 * <dir>/snapshot.blob       sealed libsignal state, replaced atomically
 * <dir>/contacts.blob       sealed contact list, replaced atomically
 * <dir>/state-<name>.blob   sealed app state: rows per conversation, groups, ledger, bookkeeping (replaced atomically)
 * <dir>/att-<id>.blob       one sealed file per attachment (received or sent)
 * ```
 *
 * Every sealed unit carries its file name in the associated data. A blob moved to another name or changed fails to open and
 * raises [StorageCorruptException]. A crash in the middle of a write leaves the previous file (atomic replace). What this
 * design does not stop: an attacker with write access to the directory who deletes a file or restores an older copy of one
 * (rollback). (Older versions of the app kept one append only log per chat, `chat-*.log`; they are not read any more.) Stage 3 (a database with
 * a monotonic counter) is where that is addressed; the Android Keystore offers no rollback protected counter on the target
 * API levels without user authentication (docs/ANDROID.md 4.1 item 6).
 *
 * Writes are synced (`FileDescriptor.sync`) before the call returns. The directory entry sync after a rename is best effort.
 */
class SealedFileStorage(private val dir: File, private val wrapper: KeyWrapper) : AppStorage {
    private val sealer: Sealer
    private val lock = Any()

    init {
        dir.mkdirs()
        val keyFile = File(dir, KEY_FILE)
        // notExists is false when the answer is unknown (an I/O or permission error), so only a definitely missing key file
        // creates a new master key; anything else is read, and a failed read stops here without touching dbkey.wrap.
        sealer = if (!Files.notExists(keyFile.toPath())) {
            val key = try {
                wrapper.unwrap(readKeyFile(keyFile))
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

    private fun readKeyFile(f: File): ByteArray = try {
        Files.readAllBytes(f.toPath())
    } catch (e: java.io.IOException) {
        throw KeyUnavailableException("the database key file cannot be read now", e)
    }

    /**
     * The SQLCipher key (docs/ANDROID.md 3.6): HKDF of the master key this storage seals its files with. The master key
     * is unwrapped for the moment of the derivation and wiped; the caller wipes the result after opening the database.
     * Throws [app.pizzini.android.security.KeyUnavailableException] when the Keystore cannot be used now (locked device).
     */
    fun databaseKey(): ByteArray {
        val master = try {
            wrapper.unwrap(readKeyFile(File(dir, KEY_FILE)))
        } catch (e: SealException) {
            throw StorageCorruptException("the database key does not open", e)
        }
        try {
            return DatabaseKey.derive(master)
        } finally {
            master.fill(0)
        }
    }

    /** The files of the interim persistence that the database replaces (`snapshot`, `contacts`, every `state-*`). */
    fun legacyFiles(): List<File> =
        dir.listFiles { f -> f.isFile && (f.name == SNAPSHOT || f.name == CONTACTS || (f.name.startsWith("state-") && f.name.endsWith(".blob"))) }
            .orEmpty().sortedBy { it.name }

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
                val version = inp.readUnsignedByte()
                if (version != 1 && version != 2) throw StorageCorruptException("unknown contact list version")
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
                        readReceipts = if (version >= 2) String(inp.bytes(), Charsets.UTF_8) else "default",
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
            o.writeByte(2)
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
                o.bytes(c.readReceipts.toByteArray(Charsets.UTF_8))
            }
        }
        writeBlob(CONTACTS, out.toByteArray())
    }

    // ───── state blobs and attachments ────────────────────────────────

    override fun loadState(name: String): ByteArray? = synchronized(lock) { readBlob(stateFile(name)) }

    override fun saveState(name: String, data: ByteArray) = synchronized(lock) { writeBlob(stateFile(name), data) }

    override fun deleteState(name: String) = synchronized(lock) {
        File(dir, stateFile(name)).delete()
        Unit
    }

    override fun saveAttachment(id: String, data: ByteArray) = synchronized(lock) { writeBlob(attachmentFile(id), data) }

    /**
     * A row id of the interim persistence has 24 hex digits, the database keeps 16 bytes and the core appends four zero bytes
     * to it (32 digits). The sealed file of such an attachment keeps its old name (its name is part of what authenticates
     * it), so a 32 digit id that ends in eight zeros also looks under the 24 digit name.
     */
    private fun oldAttachmentFile(id: String): String? =
        if (id.length == 32 && id.endsWith("00000000")) attachmentFile(id.dropLast(8)) else null

    override fun loadAttachment(id: String): ByteArray? = synchronized(lock) {
        readBlob(attachmentFile(id)) ?: oldAttachmentFile(id)?.let { readBlob(it) }
    }

    override fun deleteAttachment(id: String) = synchronized(lock) {
        File(dir, attachmentFile(id)).delete()
        oldAttachmentFile(id)?.let { File(dir, it).delete() }
        Unit
    }

    private fun stateFile(name: String): String {
        require(NAME.matches(name)) { "bad state name" }
        return "state-$name.blob"
    }

    private fun attachmentFile(id: String): String {
        require(NAME.matches(id)) { "bad attachment id" }
        return "att-$id.blob"
    }

    override fun wipe() = synchronized(lock) {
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

    companion object {
        const val KEY_FILE = "dbkey.wrap"
        private const val SNAPSHOT = "snapshot.blob"
        private const val CONTACTS = "contacts.blob"
        private const val MAX_FIELD = 1 shl 20
        private val NAME = Regex("[a-z0-9-]{1,80}")
        private const val MAX_CONTACTS = 100_000

        fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

        private fun DataOutputStream.bytes(b: ByteArray) {
            writeInt(b.size)
            write(b)
        }

        private fun DataInputStream.bytes(): ByteArray {
            val n = readInt()
            if (n < 0 || n > MAX_FIELD) throw StorageCorruptException("length field out of range")
            return ByteArray(n).also(::readFully)
        }

        private fun DataOutputStream.optDouble(v: Double?) {
            writeBoolean(v != null)
            if (v != null) writeDouble(v)
        }

        private fun DataInputStream.optDouble(): Double? = if (readBoolean()) readDouble() else null
    }
}
