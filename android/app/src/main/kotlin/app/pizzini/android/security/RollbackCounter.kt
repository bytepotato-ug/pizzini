package app.pizzini.android.security

import app.pizzini.ffi.HostException
import app.pizzini.ffi.RollbackCounterHost
import com.sun.jna.Native
import app.pizzini.ffi.RollbackCounterRead
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest

/**
 * The counter outside the database (docs/ANDROID-APP.md "Rollback of the local state"; the comparison is in the Rust core,
 * `storage-core/src/rollback.rs`). The core calls [store] after every commit that changed something and [load] once at open.
 *
 * What it holds: the generation of the database and the id of an EPOCH, in a small file, authenticated with an HMAC under the
 * epoch's Keystore key. The file alone would be restored together with the database when somebody puts back a copy of the whole data
 * directory (the point of the exercise), so the key does the work: **a new epoch key is made at every start and every time the app goes
 * to the background, and the keys of all earlier epochs are deleted.** A file of an earlier epoch can then no longer be verified, whatever
 * the directory looks like: [load] says `Invalid`, and the core treats that like a regression.
 *
 * What is left, said plainly:
 *  * Within one epoch (since the app was last started or sent to the background) an older copy of directory AND counter file verifies.
 *    The window is the time the app has been in the foreground without a pause.
 *  * Android has no public API to ask for a rollback resistant key (checked in the API 36 `android.jar`: neither `KeyGenParameterSpec`
 *    nor `KeyInfo` has such an attribute). Deleting a Keystore key is durable against anything that only restores the app's own data (a
 *    backup, a forensic copy of the container, a careless `adb push`). An attacker who can also restore the Keystore database itself (root,
 *    plus a copy of `/data/misc/keystore`) can bring a deleted key back unless the device's KeyMint enforces rollback resistance for it,
 *    which this code can neither request nor see.
 *  * A counter that cannot be written (disk full, Keystore error) does not stop the app; the core reports `counterFailing`.
 *
 * Cost per commit: one HMAC under a Keystore key (a call into the TEE) and one small file write with `sync`.
 */
class RollbackCounterFile(private val file: File, private val keys: EpochKeys) : RollbackCounterHost {
    private var epoch: Long? = null
    private var last: ULong? = null

    /** The last write or renewal did not work: until one does, a restored older copy may go unnoticed. */
    @Volatile
    var failing = false
        private set

    @Synchronized
    override fun load(): RollbackCounterRead {
        keepThreadAttached()
        val bytes = try {
            if (!file.exists()) return RollbackCounterRead.Missing
            file.readBytes()
        } catch (e: Exception) {
            return RollbackCounterRead.Invalid
        }
        if (bytes.size != SIZE || !bytes.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) return RollbackCounterRead.Invalid
        val buf = ByteBuffer.wrap(bytes, MAGIC.size, 16)
        val e = buf.long
        val g = buf.long
        val mac = try {
            keys.mac(e, bytes.copyOfRange(0, SIZE - MAC_SIZE))
        } catch (x: Exception) {
            null
        } ?: return RollbackCounterRead.Invalid // the epoch key is gone: a file of an earlier epoch
        if (!MessageDigest.isEqual(mac, bytes.copyOfRange(SIZE - MAC_SIZE, SIZE))) return RollbackCounterRead.Invalid
        if (g < 0) return RollbackCounterRead.Invalid
        epoch = e
        last = g.toULong()
        return RollbackCounterRead.Value(g.toULong())
    }

    @Synchronized
    override fun store(generation: ULong) {
        keepThreadAttached()
        try {
            val e = epoch ?: keys.rotate().also { epoch = it }
            write(e, generation)
            failing = false
        } catch (x: Exception) {
            failing = true
            throw HostException.Failed()
        }
    }

    /**
     * The core calls `load` and `store` from inside a commit, and a commit often runs inside another callback of the core (a
     * messenger event, a snapshot save) on a Rust thread that JNA attached to the JVM for that outer callback. JNA detaches such a
     * thread when ANY callback on it returns, so the return of this inner callback detached the thread while the outer one was still
     * running Java code, and ART aborted the process ("attempting to detach while still running code", measured on the emulator
     * 2026-12-08 at the first "Get started"). Telling JNA to keep the thread attached prevents that; JNA still detaches it when the
     * native thread ends. On a thread the JVM started itself this changes nothing.
     */
    private fun keepThreadAttached() {
        Native.detach(false)
    }

    /**
     * Start a new epoch: make its key, write the current value under it, delete the keys of every earlier epoch. Call it once the
     * database is open (the value is the one the core just stored) and whenever the app goes to the background. Returns false when
     * there is nothing to protect yet or the Keystore refused; the old epoch stays then.
     */
    @Synchronized
    fun rotate(): Boolean {
        val g = last ?: return false
        return try {
            val e = keys.rotate()
            write(e, g)
            epoch = e
            keys.deleteEpochsBefore(e)
            failing = false
            true
        } catch (x: Exception) {
            failing = true
            false
        }
    }

    /** Forget everything (the reset path): the file and every epoch key. */
    @Synchronized
    fun erase() {
        file.delete()
        epoch = null
        last = null
        keys.deleteEpochsBefore(Long.MAX_VALUE)
    }

    private fun write(e: Long, generation: ULong) {
        val body = ByteBuffer.allocate(SIZE - MAC_SIZE).put(MAGIC).putLong(e).putLong(generation.toLong()).array()
        val mac = keys.mac(e, body) ?: throw IllegalStateException("the epoch key is gone")
        file.parentFile?.mkdirs()
        val tmp = File(file.path + ".tmp")
        FileOutputStream(tmp).use {
            it.write(body)
            it.write(mac)
            it.fd.sync()
        }
        if (!tmp.renameTo(file)) throw IllegalStateException("could not replace the counter file")
        last = generation
    }

    private companion object {
        val MAGIC = "PZRC1".toByteArray(Charsets.US_ASCII)
        const val MAC_SIZE = 32
        val SIZE = MAGIC.size + 16 + MAC_SIZE
    }
}

/** The keys of the epochs. One interface so the JVM tests run with plain keys and the app with the Android Keystore. */
interface EpochKeys {
    /** Make a new epoch key (an id greater than every earlier one) and return the id. The earlier keys stay until [deleteEpochsBefore]. */
    fun rotate(): Long

    /** HMAC-SHA-256 of [data] under the key of [epoch], or null when that key does not exist (any more). */
    fun mac(epoch: Long, data: ByteArray): ByteArray?

    /** Delete the keys of every epoch below [epoch]. Idempotent. */
    fun deleteEpochsBefore(epoch: Long)
}
