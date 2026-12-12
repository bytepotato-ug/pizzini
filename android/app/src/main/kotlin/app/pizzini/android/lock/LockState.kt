package app.pizzini.android.lock

import app.pizzini.android.security.KeyUnavailableException
import app.pizzini.android.security.KeyWrapper
import app.pizzini.android.security.SealException
import app.pizzini.android.security.Sealer
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.SecureRandom

/**
 * Everything the lock keeps, as one fixed size record: both passcode slots, the failed attempt counter and the auto lock time.
 * One record, always the same size, written in one piece after every attempt, so what is on the disk shows neither which passcode
 * matched nor whether a duress passcode exists (an unset slot is zeros inside the sealed bytes).
 *
 * Layout (144 bytes): version 1 | auto lock code 1 | real set 1 | duress set 1 | attempts u32 | last failure i64 (-1 = none) |
 * real slot 64 | duress slot 64.
 */
class LockState(
    val real: ByteArray?,
    val duress: ByteArray?,
    val lockout: LockoutState,
    val autoLock: AutoLock,
) {
    /** The lock gate is on when any passcode is set (the duress passcode alone counts, as on iOS). */
    val gateActive: Boolean get() = real != null || duress != null

    fun copy(
        real: ByteArray? = this.real,
        duress: ByteArray? = this.duress,
        lockout: LockoutState = this.lockout,
        autoLock: AutoLock = this.autoLock,
    ) = LockState(real, duress, lockout, autoLock)

    fun encode(): ByteArray {
        val b = ByteBuffer.allocate(SIZE)
        b.put(VERSION).put(autoLock.code.toByte()).put(if (real != null) 1 else 0).put(if (duress != null) 1 else 0)
        b.putInt(lockout.attempts.coerceAtLeast(0))
        b.putLong(lockout.lastFailedAtMillis ?: -1L)
        b.put(real ?: ByteArray(PasscodeVerifier.SLOT_LEN))
        b.put(duress ?: ByteArray(PasscodeVerifier.SLOT_LEN))
        return b.array()
    }

    companion object {
        const val SIZE = 4 + 4 + 8 + 2 * PasscodeVerifier.SLOT_LEN
        private const val VERSION: Byte = 1
        val EMPTY = LockState(null, null, LockoutState.EMPTY, AutoLock.IMMEDIATELY)

        /** Null when [bytes] is not a record of this version. */
        fun decode(bytes: ByteArray): LockState? {
            if (bytes.size != SIZE) return null
            val b = ByteBuffer.wrap(bytes)
            if (b.get() != VERSION) return null
            val auto = AutoLock.fromCode(b.get().toInt())
            val realSet = b.get().toInt()
            val duressSet = b.get().toInt()
            if (realSet !in 0..1 || duressSet !in 0..1) return null
            val attempts = b.getInt()
            val last = b.getLong()
            val real = ByteArray(PasscodeVerifier.SLOT_LEN).also(b::get)
            val duress = ByteArray(PasscodeVerifier.SLOT_LEN).also(b::get)
            return LockState(
                if (realSet == 1) real else null,
                if (duressSet == 1) duress else null,
                LockoutState(attempts.coerceAtLeast(0), if (last < 0) null else last),
                auto,
            )
        }
    }
}

/** Where the lock state is kept. The app uses [SealedLockStore]; the tests use a memory store. */
interface LockStateStore {
    /** The saved state, or [LockState.EMPTY] when there is none. @throws KeyUnavailableException when the Keystore cannot be used now. */
    fun load(): LockState

    /** Write [state] durably. False when it could not be written (the caller goes on, as iOS does: the lockout is then session local). */
    fun save(state: LockState): Boolean

    /** Overwrite and delete the state and destroy the key that sealed it. */
    fun erase()
}

/**
 * The lock state sealed with [Sealer] under a random 32 byte key of its own (`lock.key`), which the Android Keystore wraps
 * ([wrapper], an alias of its own, so destroying the key of the database and this one are separate steps). A copy of the app's
 * files therefore holds no slot that can be guessed against offline: the Keystore has to open the key first.
 *
 * Nothing is created before the first passcode is set: no file, no Keystore key.
 *
 * Failure rules: a wrapping key that cannot be used now (device locked) is [KeyUnavailableException], never "no passcode". A record
 * that does not open or does not parse (the Keystore key was destroyed, a damaged file) reads as an empty state, like a missing
 * Keychain row on iOS: starting fresh is better than a phone that can never be opened, and the next save writes it clean.
 */
class SealedLockStore(private val dir: File, private val wrapper: KeyWrapper) : LockStateStore {
    private val keyFile get() = File(dir, "lock.key")
    private val stateFile get() = File(dir, "lock.state")
    private var sealer: Sealer? = null

    @Synchronized
    override fun load(): LockState {
        val s = sealer() ?: return LockState.EMPTY
        val sealed = runCatching { stateFile.readBytes() }.getOrNull() ?: return LockState.EMPTY
        return try {
            LockState.decode(s.open(sealed, AAD)) ?: LockState.EMPTY
        } catch (e: SealException) {
            LockState.EMPTY
        }
    }

    @Synchronized
    override fun save(state: LockState): Boolean = try {
        val s = sealer(create = true) ?: return false
        writeAtomically(stateFile, s.seal(state.encode(), AAD))
        true
    } catch (e: KeyUnavailableException) {
        false
    } catch (e: java.io.IOException) {
        false
    }

    @Synchronized
    override fun erase() {
        sealer = null
        // Overwrite with noise first (best effort on a flash disk), then delete; the sealing key goes with the Keystore key.
        for (f in listOf(stateFile, keyFile)) overwriteAndDelete(f)
        dir.delete()
        wrapper.destroy()
    }

    private fun sealer(create: Boolean = false): Sealer? {
        sealer?.let { return it }
        val wrapped = runCatching { keyFile.readBytes() }.getOrNull()
        if (wrapped == null) {
            if (!create) return null
            val key = Sealer.randomKey()
            try {
                writeAtomically(keyFile, wrapper.wrap(key))
                return Sealer(key).also { sealer = it }
            } finally {
                key.fill(0)
            }
        }
        val key = try {
            wrapper.unwrap(wrapped)
        } catch (e: SealException) {
            // The Keystore key is gone: what it sealed cannot be opened. Start clean.
            keyFile.delete()
            stateFile.delete()
            return if (create) sealer(create = true) else null
        }
        try {
            return Sealer(key).also { sealer = it }
        } finally {
            key.fill(0)
        }
    }

    private fun writeAtomically(target: File, bytes: ByteArray) {
        target.parentFile?.mkdirs()
        val tmp = File(target.path + ".tmp")
        FileOutputStream(tmp).use {
            it.write(bytes)
            it.fd.sync()
        }
        Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    }

    private fun overwriteAndDelete(f: File) {
        if (f.exists()) {
            runCatching {
                val noise = ByteArray(f.length().toInt().coerceAtLeast(1)).also(SecureRandom()::nextBytes)
                FileOutputStream(f).use {
                    it.write(noise)
                    it.fd.sync()
                }
            }
        }
        f.delete()
        File(f.path + ".tmp").delete()
    }

    private companion object {
        val AAD = "pizzini-lock-state-v1".toByteArray()
    }
}
