package app.pizzini.android.security

import android.app.KeyguardManager
import android.content.Context
import java.io.File
import java.io.FileOutputStream
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

/** What the device marker says. */
enum class CompatState {
    /** Nothing seen: the strict key (`setUnlockedDeviceRequired`) is used. */
    NONE,

    /** This phone did not release the strict key after a biometric unlock: new keys are relaxed, old ones move after a credential unlock. */
    NEEDED,

    /** The database key already sits under the relaxed key: it is no longer tied to the unlocked state of the phone. */
    DB_RELAXED,
}

/** The small marker file in `noBackupFilesDir` (`pizzini-keystore-compat`): content "1" is [CompatState.NEEDED], "2" is [CompatState.DB_RELAXED]. */
class KeystoreCompat(private val file: File) {
    fun state(): CompatState = when (runCatching { file.readText().trim() }.getOrNull()) {
        "1" -> CompatState.NEEDED
        "2" -> CompatState.DB_RELAXED
        else -> CompatState.NONE
    }

    fun markNeeded() {
        if (state() == CompatState.NONE) DurableFile.writeAtomic(file, "1".toByteArray())
    }

    fun markDbRelaxed() = DurableFile.writeAtomic(file, "2".toByteArray())

    fun clear() {
        file.delete()
        File(file.parentFile, file.name + ".tmp").delete()
    }

    companion object {
        const val NAME = "pizzini-keystore-compat"
        fun of(noBackupDir: File) = KeystoreCompat(File(noBackupDir, NAME))
    }
}

/** Durable atomic replace of a small file: write to `.tmp`, sync, rename over the target, sync the directory (best effort). */
object DurableFile {
    fun writeAtomic(file: File, data: ByteArray) {
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, file.name + ".tmp")
        FileOutputStream(tmp).use {
            it.write(data)
            it.fd.sync()
        }
        Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        try {
            FileChannel.open(file.parentFile!!.toPath(), StandardOpenOption.READ).use { it.force(true) }
        } catch (e: Exception) {
            // Not every file system lets a directory be opened; the file itself is synced.
        }
    }
}

/** The points of [AdaptiveKeyWrapper.relax] at which a test stops it the way a crash would (an `Error`, which nothing here catches). */
enum class RelaxStep { RELAXED_WRAPPED, VERIFIED, BLOB_WRITTEN, MARKER_WRITTEN, STRICT_DESTROYED }

/** What [AdaptiveKeyWrapper.relax] did. */
enum class RelaxOutcome { NOT_NEEDED, ALREADY_RELAXED, STILL_UNAVAILABLE, FAILED, MIGRATED }

/**
 * A wrapper with two keys: the strict one (`setUnlockedDeviceRequired`) and the relaxed one. Which one wraps a blob is written in
 * the blob itself (`isRelaxedBlob`, the first byte in the app), so a crash cannot leave a blob that the app does not know how to open.
 *
 *  * [unwrap] of a strict blob that fails with [KeyUnavailableException] while the device is not locked ([deviceLocked] false) is
 *    the case measured on the Galaxy S10: the phone does not release the key after a biometric unlock. It is remembered in the
 *    marker ([KeystoreCompat]) and thrown again with [KeyUnavailableReason.UNLOCK_WITH_CREDENTIAL], so the screen can say what to do.
 *  * [wrap] uses the relaxed key as soon as the marker says so; before that the strict one.
 *  * [relax] moves one wrapped blob file from the strict to the relaxed key, crash safe (see there).
 */
class AdaptiveKeyWrapper(
    private val strict: KeyWrapper,
    private val relaxed: KeyWrapper,
    private val compat: KeystoreCompat,
    private val deviceLocked: () -> Boolean,
    private val isRelaxedBlob: (ByteArray) -> Boolean = { it.isNotEmpty() && it[0] == KeystoreKeyWrapper.RELAXED_VERSION },
) : KeyWrapper {
    override fun wrap(key: ByteArray): ByteArray =
        if (compat.state() == CompatState.NONE) strict.wrap(key) else relaxed.wrap(key)

    override fun unwrap(wrapped: ByteArray): ByteArray {
        if (isRelaxedBlob(wrapped)) return relaxed.unwrap(wrapped)
        try {
            return strict.unwrap(wrapped)
        } catch (e: KeyUnavailableException) {
            if (e.reason == KeyUnavailableReason.UNLOCK_WITH_CREDENTIAL) throw e
            // A locked phone is a locked phone: wait for the unlock. An unlocked phone that still refuses is the biometric case.
            if (deviceLocked()) throw e
            runCatching { compat.markNeeded() }
            throw KeyUnavailableException(e.message ?: "the wrapping key cannot be used now", e, KeyUnavailableReason.UNLOCK_WITH_CREDENTIAL)
        }
    }

    override fun protection(): KeyProtection =
        if (compat.state() == CompatState.DB_RELAXED) relaxed.protection() else strict.protection()

    /** False once the database key sits under the relaxed key (Settings says so). */
    fun boundToUnlockedDevice(): Boolean = compat.state() != CompatState.DB_RELAXED

    /** Deletes both keys. The marker is left to the caller (the lock key and the database key share it). */
    override fun destroy() {
        strict.destroy()
        relaxed.destroy()
    }

    override fun keyExists(): Boolean = strict.keyExists() || relaxed.keyExists()

    /**
     * Move the key in [blobFile] from the strict to the relaxed wrapping key. Call it after the app has opened its storage and
     * after every later start; it does nothing when the marker is missing.
     *
     * Order, with the state a crash after each step leaves:
     *  1. unwrap with the strict key (needs the credential unlock: [KeyUnavailableException] means "later", the blob is untouched);
     *  2. wrap with the relaxed key (creates it if missing; a leftover of an earlier attempt is reused);   file: old blob
     *  3. unwrap that again and compare (a round trip proves the new blob opens);                           file: old blob
     *  4. atomic replace of [blobFile] (write `.tmp`, sync, rename);                                       file: old or new, never half
     *  5. marker "database relaxed" (only when [markDbRelaxed]);                                           file: new blob
     *  6. destroy the strict key.                                                                           file: new blob
     * A start after a crash reads the blob: an old blob still opens with the strict key (the steps repeat), a new blob opens with the
     * relaxed key and [relax] finishes 5 and 6 (idempotent). The strict key is never deleted before the new blob is on disk.
     */
    fun relax(blobFile: File, markDbRelaxed: Boolean, hook: (RelaxStep) -> Unit = {}): RelaxOutcome {
        val blob = runCatching { blobFile.readBytes() }.getOrNull() ?: return RelaxOutcome.NOT_NEEDED
        if (isRelaxedBlob(blob)) {
            // Finish what a crash interrupted.
            if (markDbRelaxed && compat.state() != CompatState.DB_RELAXED) compat.markDbRelaxed()
            if (strict.keyExists()) strict.destroy()
            return RelaxOutcome.ALREADY_RELAXED
        }
        if (compat.state() == CompatState.NONE) return RelaxOutcome.NOT_NEEDED
        val key = try {
            strict.unwrap(blob)
        } catch (e: KeyUnavailableException) {
            return RelaxOutcome.STILL_UNAVAILABLE
        } catch (e: SealException) {
            return RelaxOutcome.FAILED
        }
        try {
            val fresh = try {
                relaxed.wrap(key)
            } catch (e: KeyUnavailableException) {
                return RelaxOutcome.FAILED
            }
            hook(RelaxStep.RELAXED_WRAPPED)
            val back = try {
                relaxed.unwrap(fresh)
            } catch (e: java.security.GeneralSecurityException) {
                return RelaxOutcome.FAILED
            }
            val same = back.contentEquals(key)
            back.fill(0)
            if (!same || !isRelaxedBlob(fresh)) return RelaxOutcome.FAILED
            hook(RelaxStep.VERIFIED)
            DurableFile.writeAtomic(blobFile, fresh)
            hook(RelaxStep.BLOB_WRITTEN)
            if (markDbRelaxed) compat.markDbRelaxed()
            hook(RelaxStep.MARKER_WRITTEN)
            strict.destroy()
            hook(RelaxStep.STRICT_DESTROYED)
            return RelaxOutcome.MIGRATED
        } finally {
            key.fill(0)
        }
    }

    companion object {
        /** The wrapper of the app: the strict and the relaxed Keystore key of one pair of aliases, the marker in [noBackupDir]. */
        fun forAndroid(context: Context, strictAlias: String, relaxedAlias: String, noBackupDir: File): AdaptiveKeyWrapper {
            val km = context.getSystemService(KeyguardManager::class.java)
            return AdaptiveKeyWrapper(
                strict = KeystoreKeyWrapper(context.packageManager, strictAlias, unlockedRequired = true),
                relaxed = KeystoreKeyWrapper(context.packageManager, relaxedAlias, unlockedRequired = false),
                compat = KeystoreCompat.of(noBackupDir),
                deviceLocked = { km?.isDeviceLocked ?: false },
            )
        }
    }
}
