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
        LockoutState(attempts, if (attempts > 0) 1_700_000_000_000 else null),
        AutoLock.FIVE_MINUTES,
    )

    @Test
    fun theRecordHasOneSizeWhateverIsSet() {
        val sizes = listOf(state(false, false), state(true, false), state(true, true), state(false, true), state(true, true, 49)).map { it.encode().size }
        assertEquals(setOf(LockState.SIZE), sizes.toSet())
        assertEquals(144, LockState.SIZE)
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
    fun damagedRecordsDoNotDecode() {
        val ok = state(true, false).encode()
        assertNull(LockState.decode(ok.copyOf(10)))
        assertNull(LockState.decode(ok.copyOf().also { it[0] = 2 }))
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
        assertFalse(SealedLockStore(dir, PlainKeyWrapper()).load().gateActive)
    }

    @Test
    fun aLockedDeviceIsNeverReadAsNoPasscode() {
        val dir = File(tempDir(), "lock")
        val inner = PlainKeyWrapper()
        SealedLockStore(dir, inner).save(state(true, false))
        val locked = object : KeyWrapper {
            override fun wrap(key: ByteArray) = inner.wrap(key)
            override fun unwrap(wrapped: ByteArray): ByteArray = throw KeyUnavailableException("device locked")
            override fun protection() = KeyProtection.SOFTWARE
            override fun destroy() {}
        }
        assertThrows(KeyUnavailableException::class.java) { SealedLockStore(dir, locked).load() }
        // And the files are still there for the next unlock.
        assertTrue(File(dir, "lock.state").exists())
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
