package app.pizzini.android.transfer

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

/**
 * "Transfer in doubt" (PROTOCOL 21.3, offline rule 4): after the last byte before END the old phone cannot know whether the new phone
 * committed, and a new phone that committed but could not tell the old one holds the identity too. Both persist this record, stay
 * OFFLINE and show the decision screen first after every relaunch, until the user decides. It is kept in the sealed database, so
 * the QR material and the snapshot hash of the old phone (which let it ask the new phone again for ten minutes) are as protected as
 * everything else the app keeps; a wipe takes it along.
 */
class TransferDoubt(val role: Role, val qrText: String?, val snapshotHash: ByteArray?, val atMillis: Long, val privateKey: ByteArray? = null) {
    enum class Role(val wire: Int) { OLD(1), NEW(2) }

    /** The old phone may ask again with the kept material for ten minutes after the flag was set. */
    fun canAskAgain(now: Long): Boolean = role == Role.OLD && qrText != null && snapshotHash != null && now - atMillis < ASK_AGAIN_MILLIS

    /** The new phone may listen again for the old phone's late question for ten minutes after it committed (PROTOCOL 21.3, rule 5). */
    fun canListenAgain(now: Long): Boolean =
        role == Role.NEW && qrText != null && snapshotHash != null && privateKey != null && now - atMillis < ASK_AGAIN_MILLIS

    fun encode(): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { d ->
            d.writeByte(1)
            d.writeByte(role.wire)
            d.writeLong(atMillis)
            val q = qrText?.toByteArray(Charsets.UTF_8) ?: ByteArray(0)
            d.writeShort(q.size)
            d.write(q)
            val h = snapshotHash ?: ByteArray(0)
            d.writeByte(h.size)
            d.write(h)
            val k = privateKey ?: ByteArray(0)
            d.writeByte(k.size)
            d.write(k)
        }
        return out.toByteArray()
    }

    companion object {
        const val ASK_AGAIN_MILLIS = 10L * 60 * 1000

        fun decode(b: ByteArray?): TransferDoubt? {
            if (b == null || b.isEmpty()) return null
            return try {
                DataInputStream(ByteArrayInputStream(b)).use { d ->
                    if (d.readUnsignedByte() != 1) return null
                    val wire = d.readUnsignedByte()
                    val role = Role.entries.firstOrNull { it.wire == wire } ?: return null
                    val at = d.readLong()
                    val q = ByteArray(d.readUnsignedShort()).also { d.readFully(it) }
                    val h = ByteArray(d.readUnsignedByte()).also { d.readFully(it) }
                    // Records written before the key was kept end here.
                    val k = if (d.available() > 0) ByteArray(d.readUnsignedByte()).also { d.readFully(it) } else ByteArray(0)
                    TransferDoubt(role, q.takeIf { it.isNotEmpty() }?.toString(Charsets.UTF_8), h.takeIf { it.isNotEmpty() }, at, k.takeIf { it.isNotEmpty() })
                }
            } catch (e: Exception) {
                null
            }
        }

        const val NAME = "transfer-doubt"
    }
}
