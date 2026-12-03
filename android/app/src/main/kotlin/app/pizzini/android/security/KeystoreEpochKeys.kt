package app.pizzini.android.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

/**
 * The epoch keys of [RollbackCounterFile] in the Android Keystore: HMAC-SHA-256 keys, alias `pizzini.rollback.epoch.<id>`.
 *
 * No user authentication and no "unlocked device required": a push wake-up commits while the phone is locked, and the counter
 * has to follow that commit. The TEE is used, not StrongBox: a StrongBox operation takes tens of milliseconds and this runs at every
 * commit. The key never leaves the Keystore, so a copy of the app's data cannot sign anything, and a deleted key is gone for such a copy.
 */
class KeystoreEpochKeys(private val prefix: String = PREFIX) : EpochKeys {
    private val store: KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    private fun ids(): List<Long> =
        store.aliases().toList().filter { it.startsWith(prefix) }.mapNotNull { it.removePrefix(prefix).toLongOrNull() }

    @Synchronized
    override fun rotate(): Long {
        val id = (ids().maxOrNull() ?: 0L) + 1
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, PROVIDER)
        gen.init(KeyGenParameterSpec.Builder(prefix + id, KeyProperties.PURPOSE_SIGN).setDigests(KeyProperties.DIGEST_SHA256).build())
        gen.generateKey()
        return id
    }

    @Synchronized
    override fun mac(epoch: Long, data: ByteArray): ByteArray? {
        val key = store.getKey(prefix + epoch, null) as? SecretKey ?: return null
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(key)
        return mac.doFinal(data)
    }

    @Synchronized
    override fun deleteEpochsBefore(epoch: Long) {
        for (id in ids()) if (id < epoch) store.deleteEntry(prefix + id)
    }

    companion object {
        const val PREFIX = "pizzini.rollback.epoch."
        private const val PROVIDER = "AndroidKeyStore"
    }
}
