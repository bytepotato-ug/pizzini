package app.pizzini.android.trust

import app.pizzini.ffi.publicKeyFromPem
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import java.io.File
import java.util.Base64

/** The compiled in operator keys are the keys of the PEM files in the repository root. */
class TrustAnchorsTest {
    private val root = File(System.getProperty("pizzini.repo.root") ?: error("pizzini.repo.root not set"))

    private fun pinned(b64: String) = Base64.getDecoder().decode(b64).also { assertEquals(32, it.size) }

    private fun pem(name: String) = publicKeyFromPem(File(root, name).readText())

    @Test
    fun theEd25519KeyIsTheOneInThePemFile() = assertArrayEquals(pem("operator-key.pub.pem"), pinned(TrustAnchors.OPERATOR_ED25519_B64))

    @Test
    fun theSlhDsaKeyIsTheOneInThePemFile() = assertArrayEquals(pem("operator-key-slh-dsa.pub.pem"), pinned(TrustAnchors.OPERATOR_SLH_DSA_B64))

    @Test
    fun noRecoveryPairIsPinnedWhileTheRepositoryHasNone() {
        // The day the PEM files arrive this test fails, and the constants have to be added with them.
        assertFalse(File(root, "operator-key-recovery.pub.pem").exists())
        assertFalse(File(root, "operator-key-recovery-slh-dsa.pub.pem").exists())
    }
}
