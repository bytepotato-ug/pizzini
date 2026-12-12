package app.pizzini.android.security

import app.pizzini.android.tempDir
import java.io.File
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** A Keystore key in memory: blobs carry the version byte like the real wrapper, [usable] false throws as a refusing key does. */
private class FakeSlot(private val version: Byte, private val tag: Byte) : KeyWrapper {
    var exists = false
    var usable = true

    override fun wrap(key: ByteArray): ByteArray {
        exists = true
        return byteArrayOf(version, tag) + key.map { (it.toInt() xor tag.toInt()).toByte() }
    }

    override fun unwrap(wrapped: ByteArray): ByteArray {
        if (wrapped[0] != version) throw SealException("wrong version")
        if (!exists) throw SealException("the wrapping key is gone")
        if (!usable) throw KeyUnavailableException("cannot be used now", java.security.InvalidKeyException())
        return wrapped.drop(2).map { (it.toInt() xor tag.toInt()).toByte() }.toByteArray()
    }

    override fun protection() = KeyProtection.TRUSTED_ENVIRONMENT
    override fun destroy() {
        exists = false
    }

    override fun keyExists() = exists
}

private class Crash(val step: RelaxStep) : Error("crash at $step")

class AdaptiveKeyWrapperTest {
    private val dir = tempDir()
    private val blobFile = File(dir, "dbkey.wrap")
    private val key = ByteArray(32) { (it * 7 + 1).toByte() }

    private class Rig(val dir: File) {
        val strict = FakeSlot(1, 0x5A)
        val relaxed = FakeSlot(2, 0x3C)
        var locked = false
        val compat = KeystoreCompat(File(dir, KeystoreCompat.NAME))
        val wrapper = AdaptiveKeyWrapper(strict, relaxed, compat, { locked })
    }

    private val rig = Rig(dir)

    private fun freshStrictBlob(): ByteArray = rig.wrapper.wrap(key).also { blobFile.writeBytes(it) }

    // ───── decision ───────────────────────────────────────────────────

    @Test
    fun healthyPhoneNeverGetsAMarker() {
        val blob = freshStrictBlob()
        assertEquals(1, blob[0].toInt())
        assertArrayEquals(key, rig.wrapper.unwrap(blob))
        assertEquals(CompatState.NONE, rig.compat.state())
        assertEquals(RelaxOutcome.NOT_NEEDED, rig.wrapper.relax(blobFile, true))
        assertArrayEquals(blob, blobFile.readBytes())
        assertTrue(rig.strict.exists)
    }

    @Test
    fun lockedDeviceIsTheGenericCaseAndLeavesNoMarker() {
        val blob = freshStrictBlob()
        rig.strict.usable = false
        rig.locked = true
        val e = runCatching { rig.wrapper.unwrap(blob) }.exceptionOrNull() as KeyUnavailableException
        assertEquals(KeyUnavailableReason.GENERIC, e.reason)
        assertEquals(CompatState.NONE, rig.compat.state())
    }

    @Test
    fun unlockedDeviceThatRefusesIsTheCredentialCaseAndWritesTheMarker() {
        val blob = freshStrictBlob()
        rig.strict.usable = false
        rig.locked = false
        val e = runCatching { rig.wrapper.unwrap(blob) }.exceptionOrNull() as KeyUnavailableException
        assertEquals(KeyUnavailableReason.UNLOCK_WITH_CREDENTIAL, e.reason)
        assertEquals(CompatState.NEEDED, rig.compat.state())
        // The next start (still face unlocked) says the same, and the blob is untouched.
        val again = runCatching { rig.wrapper.unwrap(blob) }.exceptionOrNull() as KeyUnavailableException
        assertEquals(KeyUnavailableReason.UNLOCK_WITH_CREDENTIAL, again.reason)
        assertEquals(RelaxOutcome.STILL_UNAVAILABLE, rig.wrapper.relax(blobFile, true))
        assertArrayEquals(blob, blobFile.readBytes())
        assertTrue(rig.strict.exists)
    }

    @Test
    fun markerOnlyMakesNewBlobsRelaxed() {
        rig.compat.markNeeded()
        val blob = rig.wrapper.wrap(key)
        assertEquals(2, blob[0].toInt())
        assertTrue(rig.relaxed.exists)
        assertFalse(rig.strict.exists)
        assertArrayEquals(key, rig.wrapper.unwrap(blob))
    }

    @Test
    fun otherUnwrapFailuresAreNotRewritten() {
        val blob = freshStrictBlob()
        rig.strict.destroy()
        try {
            rig.wrapper.unwrap(blob)
            fail("expected SealException")
        } catch (e: SealException) {
            assertEquals(CompatState.NONE, rig.compat.state())
        }
    }

    // ───── migration ──────────────────────────────────────────────────

    private fun needCredentialThenUnlock() {
        val blob = freshStrictBlob()
        rig.strict.usable = false
        runCatching { rig.wrapper.unwrap(blob) }
        assertEquals(CompatState.NEEDED, rig.compat.state())
        rig.strict.usable = true // the user unlocked with the PIN
    }

    @Test
    fun migrationMovesTheKeyAndRemovesTheStrictKeyLast() {
        needCredentialThenUnlock()
        assertEquals(RelaxOutcome.MIGRATED, rig.wrapper.relax(blobFile, true))
        val blob = blobFile.readBytes()
        assertEquals(2, blob[0].toInt())
        assertArrayEquals(key, rig.wrapper.unwrap(blob))
        assertFalse(rig.strict.exists)
        assertTrue(rig.relaxed.exists)
        assertEquals(CompatState.DB_RELAXED, rig.compat.state())
        assertFalse(rig.wrapper.boundToUnlockedDevice())
        assertEquals(RelaxOutcome.ALREADY_RELAXED, rig.wrapper.relax(blobFile, true))
        // Face unlock now makes no difference: the strict key is not needed any more.
        assertArrayEquals(key, rig.wrapper.unwrap(blobFile.readBytes()))
    }

    @Test
    fun crashAtEveryStepStillOpensAndAFurtherRunFinishes() {
        for (crashAt in RelaxStep.entries) {
            val d = tempDir()
            val r = Rig(d)
            val f = File(d, "dbkey.wrap")
            r.wrapper.wrap(key).also { f.writeBytes(it) }
            r.compat.markNeeded()
            try {
                r.wrapper.relax(f, true) { if (it == crashAt) throw Crash(it) }
                if (crashAt != RelaxStep.STRICT_DESTROYED) fail("no crash at $crashAt") // the last hook comes after the last step
            } catch (e: Crash) {
                // the process is gone
            }
            // The next start opens the file whatever happened: old blob with the strict key, new blob with the relaxed one.
            val now = f.readBytes()
            assertArrayEquals("opens after crash at $crashAt", key, r.wrapper.unwrap(now))
            val oldBlob = now[0].toInt() == 1
            assertEquals("blob state after crash at $crashAt", crashAt < RelaxStep.BLOB_WRITTEN, oldBlob)
            // The strict key is never gone while the old blob is the file.
            if (oldBlob) assertTrue(r.strict.exists)
            // The run after the crash finishes the job, and a second one has nothing to do.
            r.wrapper.relax(f, true)
            val done = f.readBytes()
            assertEquals(2, done[0].toInt())
            assertArrayEquals(key, r.wrapper.unwrap(done))
            assertFalse("strict key removed after $crashAt", r.strict.exists)
            assertEquals(CompatState.DB_RELAXED, r.compat.state())
            assertEquals(RelaxOutcome.ALREADY_RELAXED, r.wrapper.relax(f, true))
            assertFalse(File(d, "dbkey.wrap.tmp").exists())
        }
    }

    @Test
    fun aKeyThatCannotBeUsedYetKeepsEverythingAsItWas() {
        needCredentialThenUnlock()
        rig.strict.usable = false
        assertEquals(RelaxOutcome.STILL_UNAVAILABLE, rig.wrapper.relax(blobFile, true))
        assertEquals(1, blobFile.readBytes()[0].toInt())
        assertTrue(rig.strict.exists)
        assertFalse(rig.relaxed.exists)
    }

    @Test
    fun aRelaxedBlobThatDoesNotRoundTripIsNotWritten() {
        needCredentialThenUnlock()
        val broken = object : KeyWrapper by rig.relaxed {
            override fun unwrap(wrapped: ByteArray) = ByteArray(32)
        }
        val w = AdaptiveKeyWrapper(rig.strict, broken, rig.compat, { false })
        val before = blobFile.readBytes()
        assertEquals(RelaxOutcome.FAILED, w.relax(blobFile, true))
        assertArrayEquals(before, blobFile.readBytes())
        assertTrue(rig.strict.exists)
        assertEquals(CompatState.NEEDED, rig.compat.state())
    }

    @Test
    fun theLockKeyMovesWithoutTouchingTheDatabaseMarker() {
        needCredentialThenUnlock()
        assertEquals(RelaxOutcome.MIGRATED, rig.wrapper.relax(blobFile, false))
        assertEquals(CompatState.NEEDED, rig.compat.state())
        assertEquals(2, blobFile.readBytes()[0].toInt())
    }

    @Test
    fun destroyRemovesBothKeysAndTheMarkerCanBeCleared() {
        needCredentialThenUnlock()
        rig.wrapper.relax(blobFile, true)
        rig.wrapper.destroy()
        assertFalse(rig.wrapper.keyExists())
        rig.compat.clear()
        assertEquals(CompatState.NONE, rig.compat.state())
        assertFalse(File(dir, KeystoreCompat.NAME).exists())
    }
}
