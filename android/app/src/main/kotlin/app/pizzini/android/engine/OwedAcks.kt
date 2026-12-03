package app.pizzini.android.engine

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException

/** A message that is stored but whose ACK has not left yet. */
class OwedAck(val peerHex: String, val idHex: String, val atMillis: Long) {
    val key: String get() = "$peerHex:$idHex"
}

/**
 * The ACKs the app owes to senders (database mode). A received message is committed first, then its ACK is written down here
 * (a blob of its own, small, so it can be rewritten for every message), and only then may the ACK leave. The entry goes when a
 * relay took the ACK. After a kill the entries that are left are sent at the next connection (docs/ANDROID-APP.md).
 */
class OwedAcks {
    private val map = LinkedHashMap<String, OwedAck>()

    val size: Int get() = map.size

    fun isEmpty(): Boolean = map.isEmpty()

    fun add(a: OwedAck) {
        if (map.size >= MAX) map.remove(map.keys.first())
        map[a.key] = a
    }

    fun remove(key: String) {
        map.remove(key)
    }

    fun all(): List<OwedAck> = map.values.toList()

    fun encode(): ByteArray {
        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use { o ->
            o.writeByte(VERSION)
            o.writeInt(map.size)
            for (v in map.values) {
                o.writeUTF(v.peerHex); o.writeUTF(v.idHex); o.writeLong(v.atMillis)
            }
        }
        return bos.toByteArray()
    }

    companion object {
        private const val VERSION = 1
        private const val MAX = 2000

        /** A damaged blob gives an empty list: an ACK that is not sent costs the sender a "delivered" mark, nothing else. */
        fun decode(b: ByteArray?): OwedAcks {
            val out = OwedAcks()
            if (b == null) return out
            try {
                DataInputStream(ByteArrayInputStream(b)).use { i ->
                    if (i.readUnsignedByte() != VERSION) return out
                    val n = i.readInt()
                    if (n !in 0..MAX) return out
                    repeat(n) { out.add(OwedAck(i.readUTF(), i.readUTF(), i.readLong())) }
                }
            } catch (e: EOFException) {
                return OwedAcks()
            } catch (e: java.io.UTFDataFormatException) {
                return OwedAcks()
            }
            return out
        }
    }
}
