package app.pizzini.android.storage

/**
 * Everything the app keeps on the phone, behind one interface (docs/ANDROID.md stage 3 moves storage into the Rust core:
 * that stage replaces the implementation, not the callers). Interim implementation: [SealedFileStorage].
 *
 * All methods are safe to call from any thread. A method that returns normally has made its data durable (written, synced,
 * renamed into place); `saveSnapshot` returning true is what lets the Rust messenger put a ciphertext on the wire.
 */
interface AppStorage {
    /** A snapshot exists: this install has an identity. */
    fun hasIdentity(): Boolean

    /** The libsignal state of the Rust store (`PizziniStore.snapshot()`), or null on a fresh install. */
    fun loadSnapshot(): ByteArray?

    fun saveSnapshot(snapshot: ByteArray): Boolean

    fun loadContacts(): List<StoredContact>

    fun saveContacts(contacts: List<StoredContact>)

    /**
     * A named sealed blob of app state (the rows of a conversation, the groups, the ledger, the engine's own bookkeeping).
     * The bytes are opaque to the storage; most of them come from the Rust core's `export_*` calls and go back through its
     * `import_*` calls (docs/ANDROID-APP.md, persistence). [name] is lowercase letters, digits and dashes, at most 80.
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
    /** 88 bytes or empty. */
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
