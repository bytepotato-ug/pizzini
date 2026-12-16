package app.pizzini.android.lock

import app.pizzini.android.PlainKeyWrapper
import app.pizzini.android.security.KeyUnavailableException
import app.pizzini.android.security.KeyProtection
import app.pizzini.android.security.KeyWrapper
import app.pizzini.android.tempDir
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class SealedLockStoreTest {
    private val v = PasscodeVerifier(FakeKdf())

    private fun state(real: Boolean, duress: Boolean, attempts: Int = 0) = LockState(
        if (real) v.makeSlot("real-pass-1") else null,
        if (duress) v.makeSlot("duress-pass-2") else null,
        LockoutState(attempts, if (attempts > 0) 1_700_000_000_000 else null, if (attempts > 0) 55_000 else -1, if (attempts > 0) 9 else -1),
        AutoLock.FIVE_MINUTES,
    )

    @Test
    fun theRecordHasOneSizeWhateverIsSet() {
        val sizes = listOf(state(false, false), state(true, false), state(true, true), state(false, true), state(true, true, 49)).map { it.encode().size }
        assertEquals(setOf(LockState.SIZE), sizes.toSet())
        assertEquals(160, LockState.SIZE)
    }

    @Test
    fun theRecordRoundTrips() {
        val s = state(true, true, 7)
        val back = LockState.decode(s.encode())!!
        assertArrayEquals(s.real, back.real)
        assertArrayEquals(s.duress, back.duress)
        assertEquals(s.lockout, back.lockout)
        assertEquals(AutoLock.FIVE_MINUTES, back.autoLock)
        val none = LockState.decode(LockState.EMPTY.encode())!!
        assertNull(none.real)
        assertNull(none.duress)
        assertEquals(LockoutState.EMPTY, none.lockout)
    }

    @Test
    fun v1RecordStillDecodes() {
        // The layout of the first version: no monotonic stamp, no boot id, 144 bytes.
        val v1 = java.nio.ByteBuffer.allocate(144)
        v1.put(1).put(AutoLock.FIVE_MINUTES.code.toByte()).put(1).put(0)
        v1.putInt(7).putLong(1_700_000_000_000)
        v1.put(v.makeSlot("real-pass-1")).put(ByteArray(PasscodeVerifier.SLOT_LEN))
        val back = LockState.decode(v1.array())!!
        assertEquals(7, back.lockout.attempts)
        assertEquals(1_700_000_000_000, back.lockout.lastFailedAtMillis)
        assertEquals(-1L, back.lockout.lastFailedMonoMillis)
        assertEquals(-1L, back.lockout.bootId)
        assertNotNull(back.real)
        assertEquals(AutoLock.FIVE_MINUTES, back.autoLock)
        // Written back it is always the new layout.
        assertEquals(LockState.SIZE, back.encode().size)
        assertEquals(2, back.encode()[0].toInt())
        // A first version tag on a new size (or the reverse) is damage, not a record.
        assertNull(LockState.decode(back.encode().copyOf().also { it[0] = 1 }))
        assertNull(LockState.decode(v1.array().copyOf().also { it[0] = 2 }))
    }

    @Test
    fun damagedRecordsDoNotDecode() {
        val ok = state(true, false).encode()
        assertNull(LockState.decode(ok.copyOf(10)))
        assertNull(LockState.decode(ok.copyOf().also { it[0] = 3 }))
        assertNull(LockState.decode(ok.copyOf().also { it[2] = 5 }))
    }

    @Test
    fun nothingIsCreatedBeforeThePasscodeIsSet() {
        val dir = File(tempDir(), "lock")
        val wrapper = PlainKeyWrapper()
        val store = SealedLockStore(dir, wrapper)
        assertEquals(LockState.EMPTY.gateActive, store.load().gateActive)
        assertFalse(dir.exists())
    }

    @Test
    fun savedStateSurvivesANewStoreObjectAsAProcessRestartWould() {
        val dir = File(tempDir(), "lock")
        val wrapper = PlainKeyWrapper()
        assertTrue(SealedLockStore(dir, wrapper).save(state(true, true, 4)))
        val back = SealedLockStore(dir, wrapper).load()
        assertTrue(back.gateActive)
        assertEquals(4, back.lockout.attempts)
        assertNotNull(back.duress)
    }

    @Test
    fun theFilesHoldNoSlotInTheClear() {
        val dir = File(tempDir(), "lock")
        val s = state(true, true)
        SealedLockStore(dir, PlainKeyWrapper()).save(s)
        val bytes = File(dir, "lock.state").readBytes()
        // Neither slot (salt and hash) appears in the file, and the sealed size is the same for every content.
        for (slot in listOfNotNull(s.real, s.duress)) assertEquals(-1, indexOf(bytes, slot.copyOf(16)))
        val dir2 = File(tempDir(), "lock")
        SealedLockStore(dir2, PlainKeyWrapper()).save(state(false, false))
        assertEquals(File(dir2, "lock.state").length(), File(dir, "lock.state").length())
    }

    @Test
    fun withoutTheKeystoreKeyTheStateReadsAsEmpty() {
        val dir = File(tempDir(), "lock")
        SealedLockStore(dir, PlainKeyWrapper()).save(state(true, false))
        // Another wrapping key (the Keystore key was destroyed): the sealed key does not open, the state starts clean.
        val fresh = SealedLockStore(dir, PlainKeyWrapper())
        assertFalse(fresh.load().gateActive)
        assertTrue(fresh.wasReset)
    }

    /** A wrapper whose answer to unwrap is [failure], over a real one that made the files. */
    private fun failing(inner: PlainKeyWrapper, failure: () -> Throwable) = object : KeyWrapper {
        override fun wrap(key: ByteArray) = inner.wrap(key)
        override fun unwrap(wrapped: ByteArray): ByteArray = throw failure()
        override fun protection() = KeyProtection.SOFTWARE
        override fun destroy() {}
    }

    @Test
    fun transientErrorKeepsState() {
        val dir = File(tempDir(), "lock")
        val inner = PlainKeyWrapper()
        SealedLockStore(dir, inner).save(state(true, true, 3))
        val keyBefore = File(dir, "lock.key").readBytes()
        val stateBefore = File(dir, "lock.state").readBytes()
        for (failure in listOf<() -> Throwable>(
            { KeyUnavailableException("keystore busy") },
            { java.security.ProviderException("keystore died") },
        )) {
            val store = SealedLockStore(dir, failing(inner, failure))
            assertThrows(Exception::class.java) { store.load() }
            // A save in the same state writes nothing and says so; the files stay byte for byte.
            assertFalse(store.save(state(false, false)))
            assertFalse(store.wasReset)
            assertArrayEquals(keyBefore, File(dir, "lock.key").readBytes())
            assertArrayEquals(stateBefore, File(dir, "lock.state").readBytes())
        }
        // And once the Keystore answers again, the passcodes are all still there.
        val back = SealedLockStore(dir, inner).load()
        assertTrue(back.gateActive)
        assertNotNull(back.duress)
        assertEquals(3, back.lockout.attempts)
    }

    @Test
    fun goneKeyResetsWithNotice() {
        val dir = File(tempDir(), "lock")
        val inner = PlainKeyWrapper()
        SealedLockStore(dir, inner).save(state(true, true))
        val store = SealedLockStore(dir, failing(inner) { app.pizzini.android.security.SealException("the wrapping key is gone") })
        assertFalse(store.load().gateActive)
        assertTrue(store.wasReset)
        assertFalse(File(dir, "lock.key").exists())
        assertFalse(File(dir, "lock.state").exists())
        // The notice belongs to this start only: the next process finds an ordinary empty lock.
        val next = SealedLockStore(dir, inner)
        assertFalse(next.load().gateActive)
        assertFalse(next.wasReset)
    }

    @Test
    fun aDamagedStateFileResetsWithNotice() {
        val dir = File(tempDir(), "lock")
        val wrapper = PlainKeyWrapper()
        SealedLockStore(dir, wrapper).save(state(true, false))
        val st = File(dir, "lock.state")
        st.writeBytes(st.readBytes().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() })
        val store = SealedLockStore(dir, wrapper)
        assertFalse(store.load().gateActive)
        assertTrue(store.wasReset)
    }

    @Test
    fun aMissingStateIsNoReset() {
        val store = SealedLockStore(File(tempDir(), "lock"), PlainKeyWrapper())
        assertFalse(store.load().gateActive)
        assertFalse(store.wasReset)
    }

    @Test
    fun eraseClearsTheNotice() {
        val dir = File(tempDir(), "lock")
        SealedLockStore(dir, PlainKeyWrapper()).save(state(true, false))
        val store = SealedLockStore(dir, PlainKeyWrapper())
        store.load()
        assertTrue(store.wasReset)
        store.erase()
        assertFalse(store.wasReset)
    }

    @Test
    fun aLockedDeviceIsNeverReadAsNoPasscode() {
        val dir = File(tempDir(), "lock")
        val inner = PlainKeyWrapper()
        SealedLockStore(dir, inner).save(state(true, false))
        val locked = failing(inner) { KeyUnavailableException("device locked") }
        assertThrows(KeyUnavailableException::class.java) { SealedLockStore(dir, locked).load() }
        // And the files are still there for the next unlock.
        assertTrue(File(dir, "lock.state").exists())
    }

    @Test
    fun readErrorDoesNotOverwrite() {
        val dir = File(tempDir(), "lock")
        val wrapper = PlainKeyWrapper()
        SealedLockStore(dir, wrapper).save(state(true, false))
        val keyBefore = File(dir, "lock.key").readBytes()
        // A directory in place of a file exists but cannot be read: an I/O error, not a missing file.
        val moved = File(dir, "lock.key.real")
        assertTrue(File(dir, "lock.key").renameTo(moved))
        File(dir, "lock.key").mkdir()
        File(File(dir, "lock.key"), "x").writeBytes(byteArrayOf(1))
        assertThrows(KeyUnavailableException::class.java) { SealedLockStore(dir, wrapper).load() }
        // Saving must not start a new key either.
        assertFalse(SealedLockStore(dir, wrapper).save(state(false, true)))
        assertTrue(File(dir, "lock.key").isDirectory)
        assertTrue(File(File(dir, "lock.key"), "x").exists())
        // Once the file is readable again the old state is still there.
        File(File(dir, "lock.key"), "x").delete()
        File(dir, "lock.key").delete()
        assertTrue(moved.renameTo(File(dir, "lock.key")))
        assertArrayEquals(keyBefore, File(dir, "lock.key").readBytes())
        assertTrue(SealedLockStore(dir, wrapper).load().gateActive)
    }

    @Test
    fun anUnreadableStateFileIsNotAnEmptyState() {
        val dir = File(tempDir(), "lock")
        val wrapper = PlainKeyWrapper()
        SealedLockStore(dir, wrapper).save(state(true, false))
        val st = File(dir, "lock.state")
        val moved = File(dir, "lock.state.real")
        assertTrue(st.renameTo(moved))
        st.mkdir()
        assertThrows(KeyUnavailableException::class.java) { SealedLockStore(dir, wrapper).load() }
        st.delete()
        assertTrue(moved.renameTo(st))
        assertTrue(SealedLockStore(dir, wrapper).load().gateActive)
    }

    @Test
    fun aMissingKeyFileStillCreatesANewKey() {
        val dir = File(tempDir(), "lock")
        val wrapper = PlainKeyWrapper()
        assertTrue(SealedLockStore(dir, wrapper).save(state(true, false)))
        assertTrue(File(dir, "lock.key").isFile)
        assertTrue(SealedLockStore(dir, wrapper).load().gateActive)
    }

    @Test
    fun eraseDeletesTheFilesAndDestroysTheKey() {
        val dir = File(tempDir(), "lock")
        val wrapper = PlainKeyWrapper()
        val store = SealedLockStore(dir, wrapper)
        store.save(state(true, true))
        store.erase()
        assertFalse(File(dir, "lock.state").exists())
        assertFalse(File(dir, "lock.key").exists())
        assertTrue(wrapper.destroyed)
        assertFalse(store.load().gateActive)
    }

    private fun indexOf(hay: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..hay.size - needle.size) {
            for (j in needle.indices) if (hay[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }
}
