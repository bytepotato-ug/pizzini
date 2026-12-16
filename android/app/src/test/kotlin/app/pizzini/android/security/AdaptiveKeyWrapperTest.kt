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

    /** The next this many unwraps refuse, then the key works again (a refusal that passes while the phone finishes unlocking). */
    var refuseNext = 0
    var unwrapCalls = 0
    var achieved = true

    /** When set, a refusal carries this cause instead of the plain refusal of a key that needs an unlocked device. */
    var refusalCause: Throwable = java.security.InvalidKeyException()

    override fun achievedUnlockedRequired() = achieved

    override fun wrap(key: ByteArray): ByteArray {
        exists = true
        return byteArrayOf(version, tag) + key.map { (it.toInt() xor tag.toInt()).toByte() }
    }

    override fun unwrap(wrapped: ByteArray): ByteArray {
        if (wrapped[0] != version) throw SealException("wrong version")
        if (!exists) throw SealException("the wrapping key is gone")
        unwrapCalls++
        if (refuseNext > 0) {
            refuseNext--
            throw KeyUnavailableException("cannot be used now", refusalCause)
        }
        if (!usable) throw KeyUnavailableException("cannot be used now", refusalCause)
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
        val pauses = mutableListOf<Long>()
        val wrapper = AdaptiveKeyWrapper(strict, relaxed, compat, { locked }, pause = { pauses.add(it) })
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
    fun raceDoesNotMark() {
        val blob = freshStrictBlob()
        // The first look fails while the phone finishes unlocking, the second one works.
        rig.strict.refuseNext = 1
        rig.locked = false
        assertArrayEquals(key, rig.wrapper.unwrap(blob))
        assertEquals(CompatState.NONE, rig.compat.state())
        assertEquals(listOf(AdaptiveKeyWrapper.RETRY_PAUSE_MS), rig.pauses)
        assertTrue(rig.wrapper.boundToUnlockedDevice())
    }

    @Test
    fun twoFailuresMark() {
        val blob = freshStrictBlob()
        rig.strict.refuseNext = 2
        val e = runCatching { rig.wrapper.unwrap(blob) }.exceptionOrNull() as KeyUnavailableException
        assertEquals(KeyUnavailableReason.UNLOCK_WITH_CREDENTIAL, e.reason)
        assertEquals(CompatState.NEEDED, rig.compat.state())
        assertEquals(2, rig.strict.unwrapCalls)
    }

    @Test
    fun aKeystoreErrorOnAnUnlockedPhoneLeavesNoMarkerAndDoesNotWait() {
        val blob = freshStrictBlob()
        rig.strict.usable = false
        rig.strict.refusalCause = java.security.ProviderException("keystore daemon not answering")
        try {
            rig.wrapper.unwrap(blob)
            fail("expected an exception")
        } catch (e: KeyUnavailableException) {
            assertEquals(KeyUnavailableReason.GENERIC, e.reason)
        }
        assertEquals(CompatState.NONE, rig.compat.state())
        assertTrue(rig.pauses.isEmpty())
    }

    @Test
    fun aKeyThatIsInvalidatedIsNotTheBiometricCase() {
        val blob = freshStrictBlob()
        rig.strict.usable = false
        rig.strict.refusalCause = android.security.keystore.KeyPermanentlyInvalidatedException()
        try {
            rig.wrapper.unwrap(blob)
            fail("expected an exception")
        } catch (e: KeyUnavailableException) {
            assertEquals(KeyUnavailableReason.GENERIC, e.reason)
        }
        assertEquals(CompatState.NONE, rig.compat.state())
    }

    @Test
    fun aPhoneThatLocksAgainDuringTheRetryLeavesNoMarker() {
        val blob = freshStrictBlob()
        rig.strict.usable = false
        val locking = AdaptiveKeyWrapper(rig.strict, rig.relaxed, rig.compat, { rig.pauses.isNotEmpty() }, pause = { rig.pauses.add(it) })
        val e = runCatching { locking.unwrap(blob) }.exceptionOrNull() as KeyUnavailableException
        assertEquals(KeyUnavailableReason.GENERIC, e.reason)
        assertEquals(CompatState.NONE, rig.compat.state())
    }

    @Test
    fun anUnknownLockStateCountsAsLockedAndWritesNoMarker() {
        val blob = freshStrictBlob()
        rig.strict.usable = false
        rig.locked = true // what forAndroid reports when there is no KeyguardManager
        assertTrue(runCatching { rig.wrapper.unwrap(blob) }.exceptionOrNull() is KeyUnavailableException)
        assertEquals(CompatState.NONE, rig.compat.state())
        assertTrue(rig.pauses.isEmpty())
    }

    /** The screen that asks for the credential unlock was shown. */
    private fun userIsAsked(compat: KeystoreCompat = rig.compat) {
        compat.markAsked()
        assertEquals(CompatState.ASKED, compat.state())
    }

    @Test
    fun markerNobodyWasToldAboutIsAFalseAlarmOnceTheKeyWorks() {
        val blob = freshStrictBlob()
        blobFile.writeBytes(blob)
        rig.strict.usable = false
        runCatching { rig.wrapper.unwrap(blob) }
        assertEquals(CompatState.NEEDED, rig.compat.state())
        // The refusal went away without any unlock step and nobody saw the request: nothing is owed.
        rig.strict.usable = true
        assertArrayEquals(key, rig.wrapper.unwrap(blob))
        assertEquals(CompatState.NONE, rig.compat.state())
        assertEquals(RelaxOutcome.NOT_NEEDED, rig.wrapper.relax(blobFile, true))
        assertArrayEquals(blob, blobFile.readBytes())
        assertTrue(rig.strict.exists)
    }

    @Test
    fun aFalseAlarmIsAlsoDroppedWhenRelaxIsTheFirstToLookAtTheKey() {
        val blob = freshStrictBlob()
        rig.compat.markNeeded()
        assertEquals(RelaxOutcome.NOT_NEEDED, rig.wrapper.relax(blobFile, true))
        assertEquals(CompatState.NONE, rig.compat.state())
        assertArrayEquals(blob, blobFile.readBytes())
        assertTrue(rig.strict.exists)
        assertFalse(rig.relaxed.exists)
    }

    @Test
    fun theMarkerBecomesAskedOnlyFromNeeded() {
        rig.compat.markAsked()
        assertEquals(CompatState.NONE, rig.compat.state())
        rig.compat.markUnbound()
        rig.compat.markAsked()
        assertEquals(CompatState.UNBOUND, rig.compat.state())
        rig.compat.clear()
        rig.compat.markDbRelaxed()
        rig.compat.markAsked()
        assertEquals(CompatState.DB_RELAXED, rig.compat.state())
        // Wrapping goes to the relaxed key in the asked state too.
        rig.compat.clear()
        rig.compat.markNeeded()
        rig.compat.markAsked()
        assertEquals(2, rig.wrapper.wrap(key)[0].toInt())
    }

    @Test
    fun aMarkerThatIsOlderThanADayStillMovesTheKeyAtTheFirstStartAfterTheLateUnlock() {
        val blob = freshStrictBlob()
        blobFile.writeBytes(blob)
        rig.strict.usable = false
        runCatching { rig.wrapper.unwrap(blob) }
        userIsAsked()
        // The user comes back after three days and unlocks with the credential; the first start opens the storage, then relaxes.
        File(dir, KeystoreCompat.NAME).setLastModified(System.currentTimeMillis() - 3L * 24 * 60 * 60 * 1000)
        rig.strict.usable = true
        assertArrayEquals(key, rig.wrapper.unwrap(blob))
        assertEquals(CompatState.ASKED, rig.compat.state())
        assertEquals(RelaxOutcome.MIGRATED, rig.wrapper.relax(blobFile, true))
        assertEquals(CompatState.DB_RELAXED, rig.compat.state())
        assertFalse(rig.strict.exists)
    }

    /** The database wrapper and the lock wrapper on one marker, the credential unlock done: the same result in either order. */
    private fun twoInstancesAfterTheCredentialUnlock(databaseFirst: Boolean) {
        val dbBlob = freshStrictBlob()
        blobFile.writeBytes(dbBlob)
        val lockFile = File(dir, "lock.key")
        val lockStrict = FakeSlot(1, 0x5A).also { it.exists = true }
        val lockBlob = byteArrayOf(1, 0x5A) + key.map { (it.toInt() xor 0x5A).toByte() }
        lockFile.writeBytes(lockBlob)
        val other = AdaptiveKeyWrapper(lockStrict, FakeSlot(2, 0x3C), rig.compat, { rig.locked }, pause = { })
        rig.strict.usable = false
        runCatching { rig.wrapper.unwrap(dbBlob) }
        userIsAsked()
        rig.strict.usable = true
        if (databaseFirst) {
            assertArrayEquals(key, rig.wrapper.unwrap(dbBlob))
            assertArrayEquals(key, other.unwrap(lockBlob))
        } else {
            assertArrayEquals(key, other.unwrap(lockBlob))
            assertArrayEquals(key, rig.wrapper.unwrap(dbBlob))
        }
        assertEquals(CompatState.ASKED, rig.compat.state())
        val moves = if (databaseFirst) listOf(rig.wrapper to blobFile, other to lockFile) else listOf(other to lockFile, rig.wrapper to blobFile)
        for ((w, f) in moves) assertEquals(RelaxOutcome.MIGRATED, w.relax(f, f == blobFile))
        assertEquals(CompatState.DB_RELAXED, rig.compat.state())
        assertFalse(rig.strict.exists)
        assertFalse(lockStrict.exists)
    }

    @Test
    fun twoInstancesOnOneMarkerBothMoveWhenTheDatabaseKeyOpensFirst() = twoInstancesAfterTheCredentialUnlock(databaseFirst = true)

    @Test
    fun twoInstancesOnOneMarkerBothMoveWhenTheLockKeyOpensFirst() = twoInstancesAfterTheCredentialUnlock(databaseFirst = false)

    @Test
    fun theOtherInstanceCannotEraseWhatTheUserWasAskedBefore() {
        val blob = freshStrictBlob()
        blobFile.writeBytes(blob)
        val other = AdaptiveKeyWrapper(FakeSlot(1, 0x5A).also { it.exists = true }, FakeSlot(2, 0x3C), rig.compat, { false }, pause = { })
        val otherBlob = byteArrayOf(1, 0x5A) + key.map { (it.toInt() xor 0x5A).toByte() }
        rig.strict.usable = false
        runCatching { rig.wrapper.unwrap(blob) }
        userIsAsked()
        assertEquals(RelaxOutcome.NOT_NEEDED, other.relax(File(dir, "missing"), false))
        assertArrayEquals(key, other.unwrap(otherBlob))
        assertEquals(CompatState.ASKED, rig.compat.state())
    }

    @Test
    fun markerStaysWhenTheCredentialUnlockOfThisProcessMakesTheKeyWork() {
        val blob = freshStrictBlob()
        rig.strict.usable = false
        runCatching { rig.wrapper.unwrap(blob) }
        userIsAsked()
        rig.strict.usable = true
        assertArrayEquals(key, rig.wrapper.unwrap(blob))
        assertEquals(CompatState.ASKED, rig.compat.state())
        assertEquals(RelaxOutcome.MIGRATED, rig.wrapper.relax(blobFile.also { it.writeBytes(blob) }, true))
    }

    @Test
    fun generateFallbackSetsUnbound() {
        rig.strict.achieved = false
        val blob = rig.wrapper.wrap(key)
        assertEquals(1, blob[0].toInt())
        assertEquals(CompatState.UNBOUND, rig.compat.state())
        assertFalse(rig.wrapper.boundToUnlockedDevice())
        // Later blobs stay with the same key, and nothing is moved or destroyed.
        assertEquals(1, rig.wrapper.wrap(key)[0].toInt())
        blobFile.writeBytes(blob)
        assertEquals(RelaxOutcome.NOT_NEEDED, rig.wrapper.relax(blobFile, true))
        assertArrayEquals(key, rig.wrapper.unwrap(blob))
        assertTrue(rig.strict.exists)
    }

    @Test
    fun aKeyMadeAsWantedStaysBound() {
        rig.wrapper.wrap(key)
        assertEquals(CompatState.NONE, rig.compat.state())
        assertTrue(rig.wrapper.boundToUnlockedDevice())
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
        userIsAsked()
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
            r.compat.markAsked()
            try {
                r.wrapper.relax(f, true) { if (it == crashAt) throw Crash(it) }
                if (crashAt != RelaxStep.STRICT_DESTROYED) fail("no crash at $crashAt") // the last hook comes after the last step
            } catch (e: Crash) {
                // the process is gone
            }
            // The next start opens the file whatever happened: old blob with the strict key, new blob with the relaxed one.
            val now = f.readBytes()
            val oldBlob = now[0].toInt() == 1
            // Read through the slots: a wrapper that opens a strict blob at the first try would rightly drop the marker.
            assertArrayEquals("opens after crash at $crashAt", key, (if (oldBlob) r.strict else r.relaxed).unwrap(now))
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
        assertEquals(CompatState.ASKED, rig.compat.state())
    }

    @Test
    fun theLockKeyMovesWithoutTouchingTheDatabaseMarker() {
        needCredentialThenUnlock()
        assertEquals(RelaxOutcome.MIGRATED, rig.wrapper.relax(blobFile, false))
        assertEquals(CompatState.ASKED, rig.compat.state())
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
