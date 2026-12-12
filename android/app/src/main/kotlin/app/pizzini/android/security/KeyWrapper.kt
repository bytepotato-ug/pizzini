package app.pizzini.android.security

import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/** Where the key that wraps the database key lives. The user sees this in Settings. */
enum class KeyProtection { STRONGBOX, TRUSTED_ENVIRONMENT, SOFTWARE }

/**
 * Wraps the random 32 byte database key with a key that never leaves secure storage (docs/ANDROID.md 4.1). One interface so
 * the unit tests run with a plain AES key and the app runs with the Android Keystore.
 */
interface KeyWrapper {
    fun wrap(key: ByteArray): ByteArray
    fun unwrap(wrapped: ByteArray): ByteArray
    fun protection(): KeyProtection

    /** Delete the wrapping key: the wrapped database key can never be opened again (the reset path). */
    fun destroy()

    /** True while the wrapping key still exists. A duress wipe checks this after [destroy]: a key that is still there is not erased. */
    fun keyExists(): Boolean = false
}

/** Why a wrapping key could not be used right now. */
enum class KeyUnavailableReason {
    /** The device is locked, or the cause is unknown: try again after the next unlock. */
    GENERIC,

    /**
     * The device is unlocked, but the key still refuses: this phone does not release `setUnlockedDeviceRequired` keys after a
     * face or fingerprint unlock (measured on a Galaxy S10, Android 12). Only an unlock with PIN, pattern or password does.
     */
    UNLOCK_WITH_CREDENTIAL,
}

/** The wrapping key could not be used right now, for example because the device is locked. Try again later. */
class KeyUnavailableException(
    message: String,
    cause: Throwable? = null,
    val reason: KeyUnavailableReason = KeyUnavailableReason.GENERIC,
) : GeneralSecurityException(message, cause)

/**
 * AES-256-GCM key in the Android Keystore (alias fixed), StrongBox when the phone has it, else the TEE.
 *
 * `setUnlockedDeviceRequired(true)` is set where the platform accepts it ([unlockedRequired], the strict key): the key cannot
 * be used while the device is locked. The app opens its storage once, while the user has the phone unlocked, and keeps the
 * unwrapped key in memory for the life of the process; a "stay reachable" process that was killed and restarted while locked
 * waits for the next unlock (`KeyUnavailableException`). The key needs no user authentication (no biometric prompt): an app
 * lock is a separate layer.
 *
 * Measured 2026-12-12 on a Samsung Galaxy S10 (Android 12, API 31, no StrongBox, secure PIN lock screen): after the phone was
 * locked and then unlocked with face or fingerprint, a freshly started process gets `InvalidKeyException` from a strict key
 * for as long as the phone stays unlocked; only an unlock with PIN, pattern or password releases it. Android 12 keystore2
 * without KeyMint biometric unlock support does not release `UnlockedDeviceRequired` keys on a biometric unlock. The strict key
 * therefore stays only where it works: [AdaptiveKeyWrapper] detects the case (InvalidKeyException while the device is not
 * locked), asks for one unlock with the credential and then moves the database key to a relaxed key (`unlockedRequired =
 * false`, blob [RELAXED_VERSION]). Trade-off: the relaxed key is still hardware backed and never leaves the Keystore, but it is
 * usable while the phone is locked, so code running as this app on a locked phone could use it; only on phones that need it.
 */
class KeystoreKeyWrapper(
    private val packageManager: PackageManager,
    private val alias: String = ALIAS,
    private val unlockedRequired: Boolean = true,
) : KeyWrapper {
    private val version: Byte = if (unlockedRequired) VERSION else RELAXED_VERSION

    private val store: KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    @Synchronized
    private fun existingKey(): SecretKey? = store.getKey(alias, null) as? SecretKey

    @Synchronized
    private fun key(): SecretKey = existingKey() ?: generate()

    private fun spec(strongBox: Boolean, unlockedRequired: Boolean): KeyGenParameterSpec {
        val b = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) b.setIsStrongBoxBacked(true)
        if (unlockedRequired && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) b.setUnlockedDeviceRequired(true)
        return b.build()
    }

    private fun generate(): SecretKey {
        val strongBoxPresent = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        // Most protective first; each step down only on a refusal of the platform.
        val attempts = buildList {
            if (unlockedRequired) {
                if (strongBoxPresent) add(true to true)
                add(false to true)
            }
            if (strongBoxPresent) add(true to false)
            add(false to false)
        }
        var last: Exception? = null
        for ((strongBox, unlocked) in attempts) {
            try {
                val gen = javax.crypto.KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
                gen.init(spec(strongBox, unlocked))
                return gen.generateKey()
            } catch (e: StrongBoxUnavailableException) {
                last = e
            } catch (e: GeneralSecurityException) {
                last = e
            } catch (e: RuntimeException) {
                last = e
            }
        }
        throw KeyUnavailableException("could not create the wrapping key", last)
    }

    override fun wrap(key: ByteArray): ByteArray {
        try {
            val cipher = Cipher.getInstance(TRANSFORM)
            cipher.init(Cipher.ENCRYPT_MODE, key())
            cipher.updateAAD(AAD)
            val iv = cipher.iv
            val ct = cipher.doFinal(key)
            return byteArrayOf(version, iv.size.toByte()) + iv + ct
        } catch (e: GeneralSecurityException) {
            throw KeyUnavailableException("could not wrap the key", e)
        }
    }

    override fun unwrap(wrapped: ByteArray): ByteArray {
        if (wrapped.size < 2 || wrapped[0] != version) throw SealException("not a wrapped key")
        val ivLen = wrapped[1].toInt() and 0xFF
        if (wrapped.size < 2 + ivLen + 16) throw SealException("wrapped key too short")
        try {
            val cipher = Cipher.getInstance(TRANSFORM)
            // Never create a key here: a missing key means the data cannot be opened, not that a new one should be made.
            val existing = existingKey() ?: throw SealException("the wrapping key is gone")
            cipher.init(Cipher.DECRYPT_MODE, existing, GCMParameterSpec(128, wrapped, 2, ivLen))
            cipher.updateAAD(AAD)
            return cipher.doFinal(wrapped, 2 + ivLen, wrapped.size - 2 - ivLen)
        } catch (e: java.security.InvalidKeyException) {
            // The device is locked (key needs an unlocked device), or the key was invalidated.
            throw KeyUnavailableException("the wrapping key cannot be used now", e)
        } catch (e: GeneralSecurityException) {
            throw SealException("wrapped key does not open", e)
        }
    }

    override fun protection(): KeyProtection {
        return try {
            val k = key()
            val info = SecretKeyFactory.getInstance(k.algorithm, PROVIDER).getKeySpec(k, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> KeyProtection.STRONGBOX
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> KeyProtection.TRUSTED_ENVIRONMENT
                    else -> KeyProtection.SOFTWARE
                }
            } else if (info.isInsideSecureHardware) {
                KeyProtection.TRUSTED_ENVIRONMENT
            } else {
                KeyProtection.SOFTWARE
            }
        } catch (e: Exception) {
            KeyProtection.SOFTWARE
        }
    }

    @Synchronized
    override fun destroy() {
        if (store.containsAlias(alias)) store.deleteEntry(alias)
    }

    @Synchronized
    override fun keyExists(): Boolean = store.containsAlias(alias)

    companion object {
        const val ALIAS = "pizzini.dbkey.v1"

        /** The relaxed key (no `setUnlockedDeviceRequired`) of a phone that does not release the strict one after a biometric unlock. */
        const val RELAXED_ALIAS = "pizzini.dbkey.v2"

        /** The key that wraps the key of the lock state (`lock/LockState.kt`), separate so a duress wipe can destroy each on its own. */
        const val LOCK_ALIAS = "pizzini.lock.v1"
        const val LOCK_RELAXED_ALIAS = "pizzini.lock.v2"
        private const val PROVIDER = "AndroidKeyStore"
        private const val TRANSFORM = "AES/GCM/NoPadding"
        private const val VERSION: Byte = 1

        /** First byte of a blob wrapped by the relaxed key. */
        const val RELAXED_VERSION: Byte = 2
        private val AAD = "pizzini-dbkey-v1".toByteArray()
    }
}
