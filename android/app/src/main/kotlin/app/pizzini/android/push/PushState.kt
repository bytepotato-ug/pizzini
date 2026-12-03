package app.pizzini.android.push

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

/**
 * What the app remembers about push. Sealed with everything else (the blob `push` of [app.pizzini.android.storage.AppStorage]).
 * The [endpoint] is a capability: whoever holds it can make the distributor ring this phone, and the relay is the only party
 * it is ever sent to (REGISTER_PUSH over Tor). It is never logged and never shown whole.
 */
data class PushState(
    /** The user switched push on. */
    val enabled: Boolean = false,
    /** Package name of the chosen distributor app. */
    val distributor: String? = null,
    /** Our secret for this registration with [distributor]; every distributor message is checked against it. */
    val token: String? = null,
    val endpoint: String? = null,
    /** The relays still have to be told to forget the endpoint (DEREGISTER_PUSH did not get out yet). */
    val pendingDeregister: Boolean = false,
) {
    fun encode(): ByteArray {
        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use { o ->
            o.writeByte(VERSION)
            o.writeBoolean(enabled)
            o.writeBoolean(pendingDeregister)
            for (s in listOf(distributor, token, endpoint)) {
                o.writeBoolean(s != null)
                if (s != null) {
                    val b = s.toByteArray(Charsets.UTF_8)
                    o.writeInt(b.size)
                    o.write(b)
                }
            }
        }
        return bos.toByteArray()
    }

    /** Never prints the token or the endpoint (they are capabilities, and a stack trace must not carry them). */
    override fun toString(): String = "PushState(enabled=$enabled, distributor=$distributor, registered=${endpoint != null})"

    companion object {
        private const val VERSION = 1

        /** A missing or damaged blob gives the default (push off): the user switches it on again. */
        fun decode(b: ByteArray?): PushState {
            if (b == null) return PushState()
            return try {
                DataInputStream(ByteArrayInputStream(b)).use { i ->
                    check(i.readUnsignedByte() == VERSION)
                    val enabled = i.readBoolean()
                    val pending = i.readBoolean()
                    fun str(): String? {
                        if (!i.readBoolean()) return null
                        val n = i.readInt()
                        check(n in 0..4096)
                        return String(ByteArray(n).also(i::readFully), Charsets.UTF_8)
                    }
                    PushState(enabled, str(), str(), str(), pending)
                }
            } catch (e: Exception) {
                PushState()
            }
        }
    }
}
