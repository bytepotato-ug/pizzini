package app.pizzini.android.storage

import app.pizzini.ffi.PizziniStorage
import java.io.File

/**
 * The stage 3 storage: the SQLCipher database of the Rust core plus the sealed files of attachments.
 *
 *  * The core owns the tables of the messenger (contacts, messages, groups, ledger, outbox, ratchet in `device_store`). It
 *    reaches them through `PizziniMessenger.withStorage`; this class only hands out the database and the identity row.
 *  * What the app owns and the schema has no column for (delivery states of own messages, file names, session lines, texts
 *    waiting behind a chain refresh, read marks, the push registration) is a handful of small blobs in the `meta` table, key
 *    `app.state.<name>`. They sit in the same encrypted file, so they cost no extra key and no extra file.
 *  * Attachments stay sealed files (`att-<row id>.blob`, AES-GCM with the file key): the database holds the metadata, as on
 *    iOS, never the bytes.
 */
class DatabaseAppStorage(
    private val db: PizziniStorage,
    private val files: SealedFileStorage,
    private val dbFile: File,
) : AppStorage {
    private val lock = Any()

    @Volatile
    private var closed = false

    override val database: PizziniStorage get() = db

    override fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            runCatching { db.close() }
        }
    }

    override fun hasIdentity(): Boolean = db.loadDeviceStore() != null

    override fun loadSnapshot(): ByteArray? = db.loadDeviceStore()

    override fun saveSnapshot(snapshot: ByteArray): Boolean = try {
        db.saveDeviceStore(snapshot)
        true
    } catch (e: Exception) {
        false
    }

    override fun loadContacts(): List<StoredContact> = throw UnsupportedOperationException("the core keeps the contacts")

    override fun saveContacts(contacts: List<StoredContact>) = throw UnsupportedOperationException("the core keeps the contacts")

    override fun loadState(name: String): ByteArray? = db.metaGet(metaKey(name))?.takeIf { it.isNotEmpty() }

    override fun saveState(name: String, data: ByteArray) = db.metaPut(metaKey(name), data)

    override fun deleteState(name: String) {
        // The meta table has no delete in the FFI; an empty value is how a blob is retired.
        db.metaPut(metaKey(name), ByteArray(0))
    }

    override fun saveAttachment(id: String, data: ByteArray) = files.saveAttachment(id, data)

    override fun loadAttachment(id: String): ByteArray? = files.loadAttachment(id)

    override fun deleteAttachment(id: String) = files.deleteAttachment(id)

    /** Close the database, delete its files (with the write-ahead log) and every sealed file. The caller destroys the wrapping key. */
    override fun wipe() {
        close()
        files.wipe()
        DatabaseFiles.delete(dbFile)
    }

    private fun metaKey(name: String): String {
        require(NAME.matches(name)) { "bad state name" }
        return "app.state.$name"
    }

    private companion object {
        val NAME = Regex("[a-z0-9-]{1,80}")
    }
}

/** The files SQLite keeps for one database. */
object DatabaseFiles {
    fun all(db: File): List<File> = listOf(db, File(db.path + "-wal"), File(db.path + "-shm"), File(db.path + "-journal"))

    fun delete(db: File) {
        for (f in all(db)) f.delete()
    }
}
