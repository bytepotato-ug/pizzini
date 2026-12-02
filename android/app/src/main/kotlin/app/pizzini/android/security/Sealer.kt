package app.pizzini.android.security

import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** A sealed record did not open: wrong key, wrong place (associated data), or changed bytes. */
class SealException(message: String, cause: Throwable? = null) : GeneralSecurityException(message, cause)

/**
 * AES-256-GCM over small records, with `javax.crypto` only (no prebuilt crypto library, docs/ANDROID.md 3.3 point 1).
 *
 * Layout of a sealed record: `version (1 byte, 0x01) | nonce (12 bytes, random) | ciphertext | tag (16 bytes)`.
 *
 * The associated data names the place of the record (file name and position, built by the caller), so a record cannot be
 * moved to another file or another position without failing to open. Random 96 bit nonces under one key are safe for up to
 * 2^32 records; a chat app writing a record per message stays orders of magnitude below that.
 */
class Sealer(key: ByteArray) {
    private val keySpec: SecretKeySpec

    init {
        require(key.size == KEY_SIZE) { "key must be $KEY_SIZE bytes" }
        keySpec = SecretKeySpec(key.copyOf(), "AES")
    }

    fun seal(plain: ByteArray, aad: ByteArray): ByteArray {
        val nonce = ByteArray(NONCE_SIZE).also(random::nextBytes)
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad)
        val ct = cipher.doFinal(plain)
        val out = ByteArray(1 + NONCE_SIZE + ct.size)
        out[0] = VERSION
        nonce.copyInto(out, 1)
        ct.copyInto(out, 1 + NONCE_SIZE)
        return out
    }

    fun open(sealed: ByteArray, aad: ByteArray): ByteArray {
        if (sealed.size < 1 + NONCE_SIZE + TAG_BITS / 8 || sealed[0] != VERSION) throw SealException("not a sealed record")
        try {
            val cipher = Cipher.getInstance(TRANSFORM)
            cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(TAG_BITS, sealed, 1, NONCE_SIZE))
            cipher.updateAAD(aad)
            return cipher.doFinal(sealed, 1 + NONCE_SIZE, sealed.size - 1 - NONCE_SIZE)
        } catch (e: GeneralSecurityException) {
            throw SealException("record does not open", e)
        }
    }

    companion object {
        const val KEY_SIZE = 32
        private const val NONCE_SIZE = 12
        private const val TAG_BITS = 128
        private const val VERSION: Byte = 1
        private const val TRANSFORM = "AES/GCM/NoPadding"
        private val random = SecureRandom()

        fun randomKey(): ByteArray = ByteArray(KEY_SIZE).also(random::nextBytes)
    }
}
