package app.pizzini.android.engine

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException

/** A message that is stored but whose ACK has not left yet. [device] is the sender's device it came from: the ACK goes back there. */
class OwedAck(val peerHex: String, val idHex: String, val atMillis: Long, val device: Int = 1) {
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
                o.writeUTF(v.peerHex); o.writeUTF(v.idHex); o.writeLong(v.atMillis); o.writeByte(v.device)
            }
        }
        return bos.toByteArray()
    }

    companion object {
        /** 2 adds the sender's device. 1 (no device: always the first device) is still read. */
        private const val VERSION = 2
        private const val MAX = 2000

        /** A damaged blob gives an empty list: an ACK that is not sent costs the sender a "delivered" mark, nothing else. */
        fun decode(b: ByteArray?): OwedAcks {
            val out = OwedAcks()
            if (b == null) return out
            try {
                DataInputStream(ByteArrayInputStream(b)).use { i ->
                    val version = i.readUnsignedByte()
                    if (version != 1 && version != VERSION) return out
                    val n = i.readInt()
                    if (n !in 0..MAX) return out
                    repeat(n) {
                        val peer = i.readUTF(); val id = i.readUTF(); val at = i.readLong()
                        val device = if (version >= 2) i.readUnsignedByte() else 1
                        out.add(OwedAck(peer, id, at, if (device in 1..255) device else 1))
                    }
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
