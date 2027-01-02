package app.pizzini.android.engine

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException

/** The file of an attachment row as the engine keeps it next to the bytes (which sit in their own sealed file). */
/** What became of the bytes of a file. */
enum class FileState {
    STORED,

    /** Writing it to the phone failed: the row says so, the sender has to send it again. */
    SAVE_FAILED,

    /** Removed to stay within the space the app gives received files ([AttachmentBudget]). */
    EVICTED,
}

/**
 * [fromHex] and [storedAtMillis] are what the space budget goes by; a file saved before they were recorded has "" and 0.
 */
class AttachmentMeta(
    val filename: String,
    mime: String,
    val size: Long,
    val tier: String,
    val state: FileState = FileState.STORED,
    val fromHex: String = "",
    val storedAtMillis: Long = 0,
) {
    /** The sender's type, reduced to a plain `type/subtype` or `application/octet-stream` (older saved states pass through here too). */
    val mime: String = MimeRule.safe(mime)

    fun inState(state: FileState) = AttachmentMeta(filename, mime, size, tier, state, fromHex, storedAtMillis)
}

/** A text that is waiting for a chain of delivery tokens (the core holds it in memory). After a restart it is [failed]. */
class PendingText(val scopeHex: String, val text: String, val timeMillis: Long, var failed: Boolean)

/** "Secure session established / renewed" lines, which the core reports as events and does not keep as rows. */
class SessionNote(val scopeHex: String, val timeMillis: Long, val renewed: Boolean, val kind: Int = 0) {
    companion object {
        /** The safety number changed because it now includes the post-quantum identities (PROTOCOL 14). */
        const val UPGRADED = 1

        /** The same, for a contact that had been verified: compare again to verify. */
        const val UPGRADED_VERIFIED = 2

        /** A scanned card replaced the pinned post-quantum identity, so the safety number changed and the mark was removed. */
        const val PIN_REPLACED = 3
    }
}

/**
 * What the app knows about a contact beside the core's `contacts` row: the name the user gave (a second copy: the core takes the
 * name only once the contact exists in it, and the app must not lose a name in that window), when it was added and what was read.
 */
class ContactMeta(var name: String, val added: Long, var readUpTo: Long, var source: Int = 0, var verifiedAt: Long = 0L)

/**
 * What the engine keeps beside the rows, groups and ledger of the core (which are exported by the core itself): delivery
 * states of own messages, the files of attachment rows, session lines, texts waiting for a chain, when each group was last
 * read and the global read receipt switch. One blob (`engine`: a sealed file of the interim storage, a `meta` row of the database); the engine rewrites it when
 * anything changed. Version 2 adds [contactMeta], which only the database mode uses (the interim storage keeps it in
 * `contacts.blob`).
 *
 * Delivery states are kept by message id and bounded: the oldest are forgotten first, a row without a state counts as sent.
 */
class EngineState {
    val statuses = object : LinkedHashMap<String, MessageState>() {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, MessageState>?): Boolean = size > MAX_STATUSES
    }
    val attachments = HashMap<String, AttachmentMeta>()
    val notes = ArrayList<SessionNote>()
    val pending = ArrayList<PendingText>()
    val groupRead = HashMap<String, Long>()
    var defaultReceipts = false

    /** Decode small previews of received pictures in the chat. Off by default: nothing received is opened without a tap. */
    var inlineThumbnails = false

    /** By contact identity (hex). */
    val contactMeta = HashMap<String, ContactMeta>()

    fun encode(): ByteArray {
        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use { o ->
            o.writeByte(VERSION)
            o.writeBoolean(defaultReceipts)
            o.writeBoolean(inlineThumbnails)
            o.writeInt(statuses.size)
            for ((k, v) in statuses) {
                o.str(k)
                o.writeByte(v.ordinal)
            }
            o.writeInt(attachments.size)
            for ((k, a) in attachments) {
                o.str(k); o.str(a.filename); o.str(a.mime); o.writeLong(a.size); o.str(a.tier)
                o.writeByte(a.state.ordinal); o.str(a.fromHex); o.writeLong(a.storedAtMillis)
            }
            o.writeInt(notes.size)
            for (n in notes) {
                o.str(n.scopeHex); o.writeLong(n.timeMillis); o.writeBoolean(n.renewed); o.writeByte(n.kind)
            }
            o.writeInt(pending.size)
            for (p in pending) {
                o.str(p.scopeHex); o.str(p.text); o.writeLong(p.timeMillis); o.writeBoolean(p.failed)
            }
            o.writeInt(groupRead.size)
            for ((k, v) in groupRead) {
                o.str(k); o.writeLong(v)
            }
            o.writeInt(contactMeta.size)
            for ((k, v) in contactMeta) {
                o.str(k); o.str(v.name); o.writeLong(v.added); o.writeLong(v.readUpTo); o.writeByte(v.source); o.writeLong(v.verifiedAt)
            }
        }
        return bos.toByteArray()
    }

    companion object {
        private const val VERSION = 5
        private const val MAX_STATUSES = 4000
        private const val MAX_ITEMS = 100_000

        /** @throws IllegalStateException when the blob is damaged: the caller starts without it and keeps the engine usable. */
        fun decode(b: ByteArray?): EngineState {
            val st = EngineState()
            if (b == null) return st
            try {
                DataInputStream(ByteArrayInputStream(b)).use { i ->
                    val version = i.readUnsignedByte()
                    check(version in 1..VERSION) { "unknown engine state version" }
                    st.defaultReceipts = i.readBoolean()
                    // Blobs older than version 4 have no such field: the setting reads as off.
                    if (version >= 4) st.inlineThumbnails = i.readBoolean()
                    repeat(i.count()) {
                        val k = i.str()
                        val state = MessageState.entries.getOrNull(i.readUnsignedByte()) ?: MessageState.FAILED
                        st.statuses[k] = state
                    }
                    repeat(i.count()) {
                        val key = i.str()
                        val file = AttachmentMeta(i.str(), i.str(), i.readLong(), i.str())
                        st.attachments[key] = if (version < 5) file else AttachmentMeta(
                            file.filename, file.mime, file.size, file.tier,
                            FileState.entries.getOrNull(i.readUnsignedByte()) ?: FileState.SAVE_FAILED, i.str(), i.readLong(),
                        )
                    }
                    repeat(i.count()) { st.notes.add(SessionNote(i.str(), i.readLong(), i.readBoolean(), if (version >= 3) i.readUnsignedByte() else 0)) }
                    repeat(i.count()) { st.pending.add(PendingText(i.str(), i.str(), i.readLong(), i.readBoolean())) }
                    repeat(i.count()) { st.groupRead[i.str()] = i.readLong() }
                    if (version >= 2) repeat(i.count()) {
                        val key = i.str()
                        val m = ContactMeta(i.str(), i.readLong(), i.readLong())
                        if (version >= 3) {
                            m.source = i.readUnsignedByte()
                            m.verifiedAt = i.readLong()
                        }
                        st.contactMeta[key] = m
                    }
                }
            } catch (e: EOFException) {
                throw IllegalStateException("engine state is cut", e)
            }
            return st
        }

        private fun DataOutputStream.str(s: String) {
            val b = s.toByteArray(Charsets.UTF_8)
            writeInt(b.size)
            write(b)
        }

        private fun DataInputStream.str(): String {
            val n = readInt()
            check(n in 0..(1 shl 20)) { "string length out of range" }
            return String(ByteArray(n).also(::readFully), Charsets.UTF_8)
        }

        private fun DataInputStream.count(): Int {
            val n = readInt()
            check(n in 0..MAX_ITEMS) { "count out of range" }
            return n
        }
    }
}
