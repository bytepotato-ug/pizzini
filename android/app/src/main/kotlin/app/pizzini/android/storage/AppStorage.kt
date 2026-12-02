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

    /** The log of one chat, in order, with later records (status changes, re-keys) already applied. */
    fun loadChat(peer: ByteArray): List<ChatRecord>

    fun appendMessage(peer: ByteArray, message: StoredMessage)

    fun updateStatus(peer: ByteArray, id: ByteArray, status: StoredStatus)

    /** A queued message got its real message id from the relay layer. */
    fun rekey(peer: ByteArray, oldId: ByteArray, newId: ByteArray)

    fun appendSystem(peer: ByteArray, timeMillis: Long, kind: SystemKind)

    fun deleteChat(peer: ByteArray)

    /** Remove everything this app stored. The caller also destroys the wrapping key. */
    fun wipe()
}

enum class StoredStatus(val code: Int) {
    /** Outgoing, no relay took it yet. */
    SENDING(0),

    /** Outgoing, at least one relay took the bytes. */
    RELAYED(1),

    /** Outgoing, the contact's phone confirmed it. */
    DELIVERED(2),

    /** Outgoing, expired or could not be sent. */
    FAILED(3),

    /** Incoming. */
    RECEIVED(4),
    ;

    companion object {
        fun of(code: Int): StoredStatus = entries.firstOrNull { it.code == code } ?: FAILED
    }
}

enum class SystemKind(val code: Int) {
    SESSION_ESTABLISHED(1),
    SESSION_RENEWED(2),
    ;

    companion object {
        fun of(code: Int): SystemKind? = entries.firstOrNull { it.code == code }
    }
}

class StoredMessage(
    /** 16 bytes: the message id, or a local random id until the relay layer assigned one. */
    val id: ByteArray,
    val outgoing: Boolean,
    val timeMillis: Long,
    val status: StoredStatus,
    val text: String,
)

sealed interface ChatRecord {
    class Message(val message: StoredMessage) : ChatRecord
    class System(val timeMillis: Long, val kind: SystemKind) : ChatRecord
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
)

/** The stored data could not be read: wrong key, or damaged. The app shows an error, it never starts a new identity over it. */
class StorageCorruptException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)
