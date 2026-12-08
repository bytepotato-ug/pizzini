package app.pizzini.android.backup

import app.pizzini.ffi.AttachmentFiles
import app.pizzini.ffi.BackupSink
import app.pizzini.ffi.BackupSource
import app.pizzini.ffi.HostException
import app.pizzini.ffi.PizziniBackupException
import app.pizzini.ffi.PizziniBackupReader
import app.pizzini.ffi.PizziniRecoveryKey
import app.pizzini.ffi.PizziniStorage
import app.pizzini.ffi.backupNewSetSalt
import app.pizzini.ffi.backupProductionParams
import app.pizzini.ffi.backupWriteToSinkWithFiles
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel

/** Where the core writes a backup: a stream the user's file provider gave (the Storage Access Framework). No file of ours in between. */
class StreamSink(private val out: OutputStream, private val makeDurable: () -> Unit = {}) : BackupSink {
    override fun write(data: ByteArray) {
        try {
            out.write(data)
        } catch (e: IOException) {
            throw HostException.Closed()
        }
    }

    override fun finish() {
        try {
            out.flush()
            makeDurable()
        } catch (e: IOException) {
            throw HostException.Failed()
        }
    }

    companion object {
        /** A sink on an opened file descriptor of a document (`openFileDescriptor(uri, "wt")`); `finish` syncs it. */
        fun of(fos: FileOutputStream): StreamSink = StreamSink(java.io.BufferedOutputStream(fos, 64 * 1024)) { fos.fd.sync() }
    }
}

/** A backup the core reads with random access: the header first, then the records in order. The provider must allow seeking. */
class ChannelSource(private val channel: FileChannel) : BackupSource {
    override fun length(): ULong = try {
        channel.size().toULong()
    } catch (e: IOException) {
        throw HostException.Failed()
    }

    override fun readAt(offset: ULong, count: UInt): ByteArray {
        val buf = ByteBuffer.allocate(count.toInt())
        var pos = offset.toLong()
        try {
            while (buf.hasRemaining()) {
                val n = channel.read(buf, pos)
                if (n < 0) break
                pos += n
            }
        } catch (e: IOException) {
            throw HostException.Failed()
        }
        if (buf.hasRemaining()) throw HostException.Closed()
        return buf.array()
    }

    companion object {
        fun of(fis: FileInputStream): ChannelSource = ChannelSource(fis.channel)
    }
}

/** Why a backup could not be restored; each one has its own text (the ones of the iOS `RestoreFlow.Failure`). */
enum class RestoreFailure { RECOVERY_KEY_INCOMPLETE, RECOVERY_KEY_INVALID, WRONG_KEY_OR_DAMAGED, DAMAGED, NOT_A_BACKUP, NEWER_THAN_APP, NOT_EMPTY, LIST_KEY_WOULD_BE_RENEWED, OTHER }

sealed interface RestoreOutcome {
    /** [backupMillis] is when the backup was made. */
    data class Done(val backupMillis: Long) : RestoreOutcome
    data class Failed(val failure: RestoreFailure) : RestoreOutcome
}

object BackupService {
    /** The recovery key and what follows from it: a fresh salt, the production Argon2id parameters, the set key. Slow (one to two seconds, 128 MiB). */
    fun newSettings(key: PizziniRecoveryKey, nowMillis: Long, reminder: BackupReminder = BackupReminder.WEEKLY): BackupSettings {
        val salt = backupNewSetSalt()
        val params = backupProductionParams()
        return BackupSettings(params, salt, key.deriveSetKey(salt, params), nowMillis, null, reminder)
    }

    /**
     * Write a backup of [db] to [sink], with the attachment files of [files] (read sealed and decrypted into the stream one block at a
     * time: no plaintext file is written). Returns the size of the file. Throws on any failure; the caller deletes the document it created. Read it back with [verify] once the stream is closed.
     */
    fun write(db: PizziniStorage, settings: BackupSettings, sink: BackupSink, files: AttachmentFiles, nowMillis: Long): Long {
        val info = backupWriteToSinkWithFiles(db, files, sink, settings.setKey, settings.setSalt, settings.params, nowMillis.toULong())
        return info.fileLength.toLong()
    }

    /** Read a backup back with the key of this phone and check every chunk (a backup nobody can open is worse than none). Throws when it fails. */
    fun verify(source: BackupSource, settings: BackupSettings) {
        val reader = PizziniBackupReader.openSource(source)
        try {
            reader.unlockWithSetKey(settings.setKey)
            reader.verify()
        } finally {
            reader.close()
        }
    }

    /**
     * Restore [source] into the EMPTY [db] (a fresh install). Attachment files go sealed into [files], never as plaintext. Everything
     * else is the core's: verify, import in one transaction, then every restored session is dropped.
     */
    fun restore(source: BackupSource, keyText: String, db: PizziniStorage, files: AttachmentFiles, acceptNewListKey: Boolean, nowMillis: Long): RestoreOutcome {
        val key = try {
            PizziniRecoveryKey.parse(keyText)
        } catch (e: PizziniBackupException.InvalidArgument) {
            return RestoreOutcome.Failed(if (e.reason == "wrongLength") RestoreFailure.RECOVERY_KEY_INCOMPLETE else RestoreFailure.RECOVERY_KEY_INVALID)
        } catch (e: Exception) {
            return RestoreOutcome.Failed(RestoreFailure.OTHER)
        }
        try {
            val reader = PizziniBackupReader.openSource(source)
            try {
                val created = reader.header().createdAtMs.toLong()
                reader.unlockWithRecoveryKey(key)
                reader.verify()
                reader.restoreWithFiles(db, files, acceptNewListKey, nowMillis.toULong())
                return RestoreOutcome.Done(created)
            } finally {
                reader.close()
            }
        } catch (e: PizziniBackupException) {
            return RestoreOutcome.Failed(failureOf(e))
        } catch (e: Exception) {
            return RestoreOutcome.Failed(RestoreFailure.OTHER)
        }
    }

    fun failureOf(e: PizziniBackupException): RestoreFailure = when (e) {
        is PizziniBackupException.NotABackup, is PizziniBackupException.UnsupportedVersion, is PizziniBackupException.MalformedHeader,
        is PizziniBackupException.UnacceptableKdfParameters, is PizziniBackupException.NotASnapshot,
        -> RestoreFailure.NOT_A_BACKUP
        is PizziniBackupException.WrongKeyOrDamaged -> RestoreFailure.WRONG_KEY_OR_DAMAGED
        is PizziniBackupException.NewerThanApp -> RestoreFailure.NEWER_THAN_APP
        is PizziniBackupException.NotEmptyInstall -> RestoreFailure.NOT_EMPTY
        is PizziniBackupException.ListKeyWouldBeRenewed -> RestoreFailure.LIST_KEY_WOULD_BE_RENEWED
        is PizziniBackupException.Io, is PizziniBackupException.Storage, is PizziniBackupException.Internal, is PizziniBackupException.InvalidArgument -> RestoreFailure.OTHER
        else -> RestoreFailure.DAMAGED
    }
}
