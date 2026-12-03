package app.pizzini.android.storage

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.security.MessageDigest

/**
 * The names and layouts of the interim persistence (sealed files, one release of them is still read): where the one time
 * import into the database finds what the engine wrote before, and where the fallback engine writes it.
 */
object LegacyNames {
    const val ENGINE_BLOB = "engine"
    const val PUSH_BLOB = "push"
    const val GROUPS_BLOB = "groups"
    const val LEDGER_BLOB = "ledger"

    /** The name of the state blob that holds the rows of a conversation ([scope]: contact identity or group id). */
    fun rowsName(scope: ByteArray): String = "rows-" + hex(MessageDigest.getInstance("SHA-256").digest(scope)).take(32)

    fun encodeGroups(blobs: List<ByteArray>): ByteArray {
        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use { o ->
            o.writeInt(blobs.size)
            for (b in blobs) {
                o.writeInt(b.size)
                o.write(b)
            }
        }
        return bos.toByteArray()
    }

    fun decodeGroups(b: ByteArray?): List<ByteArray> {
        if (b == null) return emptyList()
        return DataInputStream(ByteArrayInputStream(b)).use { i ->
            val n = i.readInt()
            check(n in 0..10_000) { "group count out of range" }
            List(n) {
                val len = i.readInt()
                check(len in 0..(64 shl 20)) { "group size out of range" }
                ByteArray(len).also(i::readFully)
            }
        }
    }

    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
}
