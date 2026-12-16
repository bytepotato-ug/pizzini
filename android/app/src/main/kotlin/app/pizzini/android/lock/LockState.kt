package app.pizzini.android.lock

import app.pizzini.android.security.KeyUnavailableException
import app.pizzini.android.security.KeyWrapper
import app.pizzini.android.security.SealException
import app.pizzini.android.security.Sealer
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.StandardCopyOption
import java.security.SecureRandom

/**
 * Everything the lock keeps, as one fixed size record: both passcode slots, the failed attempt counter and the auto lock time.
 * One record, always the same size, written in one piece after every attempt, so what is on the disk shows neither which passcode
 * matched nor whether a duress passcode exists (an unset slot is zeros inside the sealed bytes).
 *
 * Layout (160 bytes, version 2): version 1 | auto lock code 1 | real set 1 | duress set 1 | attempts u32 | last failure wall clock
 * i64 (-1 = none) | last failure monotonic i64 (-1 = none) | boot id i64 (-1 = none) | real slot 64 | duress slot 64.
 * Version 1 (144 bytes, without the monotonic stamp and the boot id) is still read; it is only ever written as version 2.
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
        b.putLong(lockout.lastFailedMonoMillis)
        b.putLong(lockout.bootId)
        b.put(real ?: ByteArray(PasscodeVerifier.SLOT_LEN))
        b.put(duress ?: ByteArray(PasscodeVerifier.SLOT_LEN))
        return b.array()
    }

    companion object {
        const val SIZE = 4 + 4 + 8 + 8 + 8 + 2 * PasscodeVerifier.SLOT_LEN
        private const val SIZE_V1 = 4 + 4 + 8 + 2 * PasscodeVerifier.SLOT_LEN
        private const val VERSION: Byte = 2
        private const val VERSION_1: Byte = 1
        val EMPTY = LockState(null, null, LockoutState.EMPTY, AutoLock.IMMEDIATELY)

        /** Null when [bytes] is not a record of a known version. */
        fun decode(bytes: ByteArray): LockState? {
            val b = ByteBuffer.wrap(bytes)
            val version = if (bytes.isNotEmpty()) b.get() else return null
            if (!(version == VERSION && bytes.size == SIZE) && !(version == VERSION_1 && bytes.size == SIZE_V1)) return null
            val auto = AutoLock.fromCode(b.get().toInt())
            val realSet = b.get().toInt()
            val duressSet = b.get().toInt()
            if (realSet !in 0..1 || duressSet !in 0..1) return null
            val attempts = b.getInt()
            val last = b.getLong()
            // A record of the first layout has no stamp of the monotonic clock and no boot id: the wait then restarts at the next attempt.
            val mono = if (version == VERSION) b.getLong().coerceAtLeast(LockoutState.NONE) else LockoutState.NONE
            val boot = if (version == VERSION) b.getLong().coerceAtLeast(LockoutState.NONE) else LockoutState.NONE
            val real = ByteArray(PasscodeVerifier.SLOT_LEN).also(b::get)
            val duress = ByteArray(PasscodeVerifier.SLOT_LEN).also(b::get)
            return LockState(
                if (realSet == 1) real else null,
                if (duressSet == 1) duress else null,
                LockoutState(attempts.coerceAtLeast(0), if (last < 0) null else last, mono, boot),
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

    /**
     * True once this process started the lock afresh because what held it could never be opened again (the Keystore key that
     * sealed it is gone, or the file is damaged). Never persisted: it is a notice for this run only.
     */
    val wasReset: Boolean get() = false
}

/**
 * The lock state sealed with [Sealer] under a random 32 byte key of its own (`lock.key`), which the Android Keystore wraps
 * ([wrapper], an alias of its own, so destroying the key of the database and this one are separate steps). A copy of the app's
 * files therefore holds no slot that can be guessed against offline: the Keystore has to open the key first.
 *
 * Nothing is created before the first passcode is set: no file, no Keystore key.
 *
 * Failure rules: a Keystore key that cannot be used now (device locked, a service error, anything that may pass) is
 * [KeyUnavailableException], never "no passcode", and nothing on the disk is touched. So is a file that exists but cannot be read
 * (only a definitely missing file counts as missing; nothing is created or overwritten then). Only what can never open again reads
 * as an empty state, like a missing Keychain row on iOS: the Keystore key that seals `lock.key` is gone or permanently invalid, or
 * the record is damaged or not of a known layout. A closed door with no way out would need a reinstall, so the lock starts afresh
 * then, and [wasReset] tells the app to say so once.
 */
class SealedLockStore(private val dir: File, private val wrapper: KeyWrapper) : LockStateStore {
    private val keyFile get() = File(dir, "lock.key")
    private val stateFile get() = File(dir, "lock.state")
    private var sealer: Sealer? = null

    @Volatile
    override var wasReset: Boolean = false
        private set

    @Synchronized
    override fun load(): LockState {
        val s = sealer() ?: return LockState.EMPTY
        val sealed = readIfPresent(stateFile) ?: return LockState.EMPTY
        return try {
            LockState.decode(s.open(sealed, AAD)) ?: startedAfresh()
        } catch (e: SealException) {
            startedAfresh()
        }
    }

    private fun startedAfresh(): LockState {
        wasReset = true
        return LockState.EMPTY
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
    } catch (e: RuntimeException) {
        // A provider error that is neither: the state is not written, the caller reports it. It must not end the app.
        false
    }

    @Synchronized
    override fun erase() {
        sealer = null
        wasReset = false
        // Overwrite with noise first (best effort on a flash disk), then delete; the sealing key goes with the Keystore key.
        for (f in listOf(stateFile, keyFile)) overwriteAndDelete(f)
        dir.delete()
        wrapper.destroy()
    }

    private fun sealer(create: Boolean = false): Sealer? {
        sealer?.let { return it }
        val wrapped = readIfPresent(keyFile)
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
            // Only a final answer gets here (the Keystore key is gone or permanently invalid, or lock.key is damaged): a passing
            // Keystore error is a KeyUnavailableException and leaves both files alone. What the key sealed cannot be opened. Start clean.
            keyFile.delete()
            stateFile.delete()
            wasReset = true
            return if (create) sealer(create = true) else null
        }
        try {
            return Sealer(key).also { sealer = it }
        } finally {
            key.fill(0)
        }
    }

    /**
     * The bytes of [f], or null when the file is definitely not there. Any other read error is not "missing": treating it so
     * would let [sealer] write a new key over the one that still seals the state, so it is [KeyUnavailableException] instead
     * and nothing is changed or created.
     */
    private fun readIfPresent(f: File): ByteArray? = try {
        Files.readAllBytes(f.toPath())
    } catch (e: NoSuchFileException) {
        null
    } catch (e: java.io.IOException) {
        throw KeyUnavailableException("the lock file cannot be read now", e)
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
