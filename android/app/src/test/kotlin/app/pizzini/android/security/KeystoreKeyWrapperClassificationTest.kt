package app.pizzini.android.security

import android.security.keystore.KeyPermanentlyInvalidatedException
import java.security.InvalidKeyException
import java.security.KeyStoreException
import java.security.ProviderException
import java.security.SecureRandom
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** How a Keystore failure is sorted: only a key that is really gone, or data that does not authenticate, is final. */
class KeystoreKeyWrapperClassificationTest {
    private val aes: SecretKey = SecretKeySpec(ByteArray(32) { (it + 3).toByte() }, "AES")
    private val secret = ByteArray(32) { (it * 5).toByte() }

    private fun blob(key: SecretKey = aes): ByteArray {
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        c.updateAAD(KeystoreKeyWrapper.AAD)
        return byteArrayOf(1, iv.size.toByte()) + iv + c.doFinal(secret)
    }

    private inline fun <reified T : Throwable> thrownBy(noinline lookup: () -> SecretKey?, wrapped: ByteArray = blob()): T {
        try {
            KeystoreErrors.unwrapWith(lookup, 1, wrapped)
        } catch (e: Throwable) {
            if (e is T) return e
            fail("expected ${T::class.java.simpleName} but got $e")
        }
        fail("expected ${T::class.java.simpleName}")
        throw AssertionError()
    }

    @Test
    fun theRightKeyOpensTheBlob() {
        assertArrayEquals(secret, KeystoreErrors.unwrapWith({ aes }, 1, blob()))
    }

    @Test
    fun unrecoverableKeyIsNotFinal() {
        thrownBy<KeyUnavailableException>({ throw UnrecoverableKeyException("Failed to obtain information about key") })
    }

    @Test
    fun keyStoreErrorIsNotFinal() {
        thrownBy<KeyUnavailableException>({ throw KeyStoreException("keystore died") })
    }

    @Test
    fun providerExceptionIsNotFinal() {
        thrownBy<KeyUnavailableException>({ throw ProviderException("keystore busy") })
    }

    @Test
    fun anyRuntimeExceptionIsNotFinal() {
        thrownBy<KeyUnavailableException>({ throw IllegalStateException("odd") })
    }

    @Test
    fun anInvalidKeyStaysUnavailable() {
        // A locked device makes the Keystore refuse the key: nothing is lost.
        val e = thrownBy<KeyUnavailableException>({ throw InvalidKeyException("locked") })
        assertTrue(e.reason == KeyUnavailableReason.GENERIC)
    }

    @Test
    fun aMissingKeyIsFinal() {
        thrownBy<SealException>({ null })
    }

    @Test
    fun aBlobThatDoesNotAuthenticateIsFinal() {
        val tampered = blob().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        thrownBy<SealException>({ aes }, tampered)
    }

    @Test
    fun aKeyThatIsInvalidatedIsFinal() {
        thrownBy<SealException>({ throw KeyPermanentlyInvalidatedException() })
    }

    @Test
    fun aBlobOfAnotherLayoutIsFinal() {
        thrownBy<SealException>({ aes }, byteArrayOf(9, 12))
    }
}
