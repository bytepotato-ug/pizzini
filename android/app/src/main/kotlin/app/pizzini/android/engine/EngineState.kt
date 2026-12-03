package app.pizzini.android.engine

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException

/** The file of an attachment row as the engine keeps it next to the bytes (which sit in their own sealed file). */
class AttachmentMeta(val filename: String, val mime: String, val size: Long, val tier: String)

/** A text that is waiting for a chain of delivery tokens (the core holds it in memory). After a restart it is [failed]. */
class PendingText(val scopeHex: String, val text: String, val timeMillis: Long, var failed: Boolean)

/** "Secure session established / renewed" lines, which the core reports as events and does not keep as rows. */
class SessionNote(val scopeHex: String, val timeMillis: Long, val renewed: Boolean)

/**
 * What the engine keeps beside the rows, groups and ledger of the core (which are exported by the core itself): delivery
 * states of own messages, the files of attachment rows, session lines, texts waiting for a chain, when each group was last
 * read and the global read receipt switch. One sealed blob (`engine`); the engine rewrites it when anything changed.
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

    fun encode(): ByteArray {
        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use { o ->
            o.writeByte(VERSION)
            o.writeBoolean(defaultReceipts)
            o.writeInt(statuses.size)
            for ((k, v) in statuses) {
                o.str(k)
                o.writeByte(v.ordinal)
            }
            o.writeInt(attachments.size)
            for ((k, a) in attachments) {
                o.str(k); o.str(a.filename); o.str(a.mime); o.writeLong(a.size); o.str(a.tier)
            }
            o.writeInt(notes.size)
            for (n in notes) {
                o.str(n.scopeHex); o.writeLong(n.timeMillis); o.writeBoolean(n.renewed)
            }
            o.writeInt(pending.size)
            for (p in pending) {
                o.str(p.scopeHex); o.str(p.text); o.writeLong(p.timeMillis); o.writeBoolean(p.failed)
            }
            o.writeInt(groupRead.size)
            for ((k, v) in groupRead) {
                o.str(k); o.writeLong(v)
            }
        }
        return bos.toByteArray()
    }

    companion object {
        private const val VERSION = 1
        private const val MAX_STATUSES = 4000
        private const val MAX_ITEMS = 100_000

        /** @throws IllegalStateException when the blob is damaged: the caller starts without it and keeps the engine usable. */
        fun decode(b: ByteArray?): EngineState {
            val st = EngineState()
            if (b == null) return st
            try {
                DataInputStream(ByteArrayInputStream(b)).use { i ->
                    check(i.readUnsignedByte() == VERSION) { "unknown engine state version" }
                    st.defaultReceipts = i.readBoolean()
                    repeat(i.count()) {
                        val k = i.str()
                        val state = MessageState.entries.getOrNull(i.readUnsignedByte()) ?: MessageState.FAILED
                        st.statuses[k] = state
                    }
                    repeat(i.count()) { st.attachments[i.str()] = AttachmentMeta(i.str(), i.str(), i.readLong(), i.str()) }
                    repeat(i.count()) { st.notes.add(SessionNote(i.str(), i.readLong(), i.readBoolean())) }
                    repeat(i.count()) { st.pending.add(PendingText(i.str(), i.str(), i.readLong(), i.readBoolean())) }
                    repeat(i.count()) { st.groupRead[i.str()] = i.readLong() }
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
