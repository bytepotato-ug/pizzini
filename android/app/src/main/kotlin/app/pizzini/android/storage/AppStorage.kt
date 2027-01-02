package app.pizzini.android.storage

/**
 * Everything the app keeps on the phone, behind one interface. Two implementations (docs/ANDROID-APP.md, persistence):
 *
 *  * [DatabaseAppStorage]: the stage 3 store. The Rust core owns the SQLCipher database (contacts, rows, groups, ledger,
 *    outbox, ratchet) and the app keeps only its small blobs (`loadState`) in the `meta` table of it; the files of
 *    attachments stay sealed files. [database] is not null.
 *  * [SealedFileStorage]: the interim storage of earlier versions, kept for one release as the fallback when the one time
 *    import into the database did not complete ([database] is null, the engine then persists as it did before).
 *
 * All methods are safe to call from any thread. A method that returns normally has made its data durable (written, synced,
 * renamed into place); `saveSnapshot` returning true is what lets the Rust messenger put a ciphertext on the wire.
 */
interface AppStorage {
    /** The open SQLCipher database, or null for the interim file storage. Decides how the engine persists. */
    val database: app.pizzini.ffi.PizziniStorage? get() = null

    /** Release what is open (the database). Idempotent. */
    fun close() {}

    /** A snapshot exists: this install has an identity. */
    fun hasIdentity(): Boolean

    /** The libsignal state of the Rust store (`PizziniStore.snapshot()`), or null on a fresh install. In the database it is the `device_store` row. */
    fun loadSnapshot(): ByteArray?

    fun saveSnapshot(snapshot: ByteArray): Boolean

    /** Interim storage only: with a database the core keeps the contacts and this is never called. */
    fun loadContacts(): List<StoredContact>

    fun saveContacts(contacts: List<StoredContact>)

    /**
     * A named sealed blob of app state (the rows of a conversation, the groups, the ledger, the engine's own bookkeeping).
     * The bytes are opaque to the storage. With the database these are the app's own blobs (`engine`, `push`); in the
     * interim storage also the `export_*` blobs of the core. [name] is lowercase letters, digits and dashes, at most 80.
     */
    fun loadState(name: String): ByteArray?

    fun saveState(name: String, data: ByteArray)

    fun deleteState(name: String)

    /** The bytes of one received or sent file, sealed like everything else. [id] is the row id of the message. */
    fun saveAttachment(id: String, data: ByteArray)

    fun loadAttachment(id: String): ByteArray?

    fun deleteAttachment(id: String)

    /** Remove everything this app stored. The caller also destroys the wrapping key. */
    fun wipe()
}

/** A contact as the app stores it: what the user chose plus the state the Rust messenger exports for a restart. */
class StoredContact(
    /** 33 bytes. */
    val identity: ByteArray,
    val name: String,
    val addedMillis: Long,
    /** Everything up to this time counts as read. */
    val readUpToMillis: Long,
    val blocked: Boolean,
    val sessionEstablished: Boolean,
    /** 88 bytes (version 0) or 89 bytes (version 1) or empty; opaque here, the core reads it. */
    val outboundChain: ByteArray,
    /** Empty when unknown. */
    val peerVerifyKey: ByteArray,
    val lastBundleServedAt: Double?,
    val lastChainServedAt: Double?,
    val ttlSeconds: Int,
    /** "default", "on" or "off": the per contact choice for read receipts. */
    val readReceipts: String = "default",
)

/** The stored data could not be read: wrong key, or damaged. The app shows an error, it never starts a new identity over it. */
class StorageCorruptException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)
