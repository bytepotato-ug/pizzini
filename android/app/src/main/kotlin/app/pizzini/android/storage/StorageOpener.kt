package app.pizzini.android.storage

import app.pizzini.android.engine.ContactMeta
import app.pizzini.android.engine.EngineState
import app.pizzini.android.security.KeyUnavailableException
import app.pizzini.android.security.KeyWrapper
import app.pizzini.ffi.ContactStateRecord
import app.pizzini.ffi.LegacyRows
import app.pizzini.ffi.LegacyState
import app.pizzini.ffi.PizziniException
import app.pizzini.ffi.PizziniStorage
import app.pizzini.ffi.RollbackCounterHost
import app.pizzini.ffi.legacyGroupId
import java.io.File
import java.io.FileOutputStream

/** The points of the one time import at which a test stops it the way a crash would (an `Error`, which nothing here catches). */
enum class MigrationStep { OPENED, READ, IMPORTED, BLOBS_COPIED, VERIFIED, MARKED, CLEANUP_STARTED, FILE_DELETED }

fun interface MigrationHook {
    fun reached(step: MigrationStep)
}

/** Which storage the app runs on after [StorageOpener.open]. */
enum class StorageMode {
    /** The SQLCipher database (fresh install, finished import, or an install that was imported earlier). */
    DATABASE,

    /** The sealed files of the earlier versions: the import did not complete and the old files are untouched. */
    INTERIM,
}

/**
 * What [StorageOpener.open] gives back. In [StorageMode.INTERIM] [importError] says (without any content) why the import did
 * not complete; the next start tries again.
 */
class OpenedStorage(
    val storage: AppStorage,
    val mode: StorageMode,
    val importError: String?,
    private val cleanup: (() -> Unit)?,
) {
    /** The database is the only copy that counts, but sealed files of the old format are still on disk. */
    val cleanupPending: Boolean get() = cleanup != null

    /**
     * Delete the sealed files of the old format. Call it only after the engine on the database has run its first commit:
     * that is the point from which the old files are no longer needed. Idempotent, and a crash in the middle leaves a
     * database that is already the only copy that counts (the next start finishes the job).
     */
    fun finishMigration() {
        cleanup?.invoke()
    }
}

/**
 * Opens the storage of the app and, on the first start after the update that brings the database, moves the sealed files
 * of the earlier versions into it (docs/ANDROID.md 3.6). The rules, in the order they are applied:
 *
 *  1. The Keystore key is used first. A locked device (`KeyUnavailableException`) stops everything here, before any file is
 *     touched, exactly as before.
 *  2. No old files (no `snapshot.blob`): the database, fresh or already migrated.
 *  3. Old files and a database that carries the `app.migrated.v1` mark (or the sidecar file `migrated.v1`): the import was
 *     done and verified, only the deletion is left. The database is the only copy that counts.
 *  4. Old files and no mark: the old files are the only copy that counts. A database found here is a leftover of an
 *     attempt that did not finish and is deleted. The import then runs in this order: open, read the old files (read only),
 *     import in one transaction, copy the app blobs, close, open again, verify (counts, integrity, every row, the snapshot
 *     byte for byte, the blobs), write the mark, write the sidecar. Any exception before the mark deletes the new database and
 *     returns the old files as the storage ([StorageMode.INTERIM]); they were never written to.
 *  5. The old files are deleted by [OpenedStorage.finishMigration], after the first commit of the engine, the snapshot file
 *     last (it is what says "old files are here").
 */
object StorageOpener {
    const val DB_NAME = "pizzini.db"
    const val MIGRATED_KEY = "app.migrated.v1"
    private const val SIDECAR = "migrated.v1"
    private const val SNAPSHOT = "snapshot.blob"

    fun open(dir: File, wrapper: KeyWrapper, hook: MigrationHook = MigrationHook { }, counter: RollbackCounterHost? = null): OpenedStorage {
        // Step 1: the key. Corrupt or locked ends here.
        val files = SealedFileStorage(dir, wrapper)
        val dbFile = File(dir, DB_NAME)
        val oldFilesPresent = File(dir, SNAPSHOT).exists()
        if (!oldFilesPresent) {
            val db = openDatabase(files, dbFile, counter)
            return OpenedStorage(DatabaseAppStorage(db, files, dbFile), StorageMode.DATABASE, null, null)
        }
        val sidecar = File(dir, SIDECAR).exists()
        if (dbFile.exists()) {
            val existing = try {
                openDatabase(files, dbFile, counter)
            } catch (e: StorageCorruptException) {
                if (sidecar) throw e // the import was finished: never start over from half deleted files
                null
            }
            if (existing != null) {
                if (existing.metaGet(MIGRATED_KEY) != null) return databaseWithCleanup(files, dbFile, existing, hook)
                existing.close()
                // A file that opens but has lost its mark after the import was finished: not something to start over from.
                if (sidecar) throw StorageCorruptException("the database lost its mark although the import had finished")
            }
            // A leftover of an attempt that did not reach the mark: not a copy that counts.
            DatabaseFiles.delete(dbFile)
        } else if (sidecar) {
            throw StorageCorruptException("the database is gone although the import had finished")
        }
        return try {
            databaseWithCleanup(files, dbFile, migrate(files, dbFile, hook, counter), hook)
        } catch (e: KeyUnavailableException) {
            DatabaseFiles.delete(dbFile)
            throw e
        } catch (e: Exception) {
            DatabaseFiles.delete(dbFile)
            OpenedStorage(files, StorageMode.INTERIM, e.javaClass.simpleName + (e.message?.let { ": " + it.take(120) } ?: ""), null)
        }
    }

    /**
     * Tests only: sees every database this object opens. A test that simulates a crash closes what the "crashed" run left open
     * (a real crash ends the process and with it every connection), so that a leftover connection cannot touch the files of
     * the next attempt.
     */
    @Volatile
    internal var track: ((PizziniStorage) -> Unit)? = null

    /**
     * With a [counter] the database is opened guarded: its generation is compared with the counter kept outside the data directory, and
     * when it is older than what this phone committed every session is dropped before this returns (`PizziniStorage.rollbackStatus`
     * says what is owed). Without one (the tests of the storage itself) it is opened as before.
     */
    private fun openDatabase(files: SealedFileStorage, dbFile: File, counter: RollbackCounterHost? = null): PizziniStorage {
        val key = files.databaseKey()
        try {
            val db = if (counter != null) PizziniStorage.openGuarded(dbFile.path, key, counter) else PizziniStorage.open(dbFile.path, key)
            return db.also { track?.invoke(it) }
        } catch (e: PizziniException.StorageWrongKey) {
            throw StorageCorruptException("the database does not open", e)
        } catch (e: PizziniException.StorageCorrupt) {
            throw StorageCorruptException("the database is damaged", e)
        } finally {
            key.fill(0)
        }
    }

    private fun databaseWithCleanup(files: SealedFileStorage, dbFile: File, db: PizziniStorage, hook: MigrationHook): OpenedStorage =
        OpenedStorage(
            DatabaseAppStorage(db, files, dbFile),
            StorageMode.DATABASE,
            null,
        ) { deleteOldFiles(files, hook) }

    private fun deleteOldFiles(files: SealedFileStorage, hook: MigrationHook) {
        hook.reached(MigrationStep.CLEANUP_STARTED)
        val old = files.legacyFiles()
        // The snapshot file is what says "old files are here": it goes last.
        for (f in old.filter { it.name != SNAPSHOT } + old.filter { it.name == SNAPSHOT }) {
            f.delete()
            hook.reached(MigrationStep.FILE_DELETED)
        }
    }

    // ───── the import ─────────────────────────────────────────────────

    private class LegacyData(val state: LegacyState, val engineBlob: ByteArray?, val pushBlob: ByteArray?)

    private fun migrate(files: SealedFileStorage, dbFile: File, hook: MigrationHook, counter: RollbackCounterHost?): PizziniStorage {
        var db: PizziniStorage? = null
        try {
            db = openDatabase(files, dbFile, counter)
            hook.reached(MigrationStep.OPENED)
            val legacy = readLegacy(files)
            hook.reached(MigrationStep.READ)
            val report = db.importLegacy(legacy.state)
            check(report.imported) { "the new database was not empty" }
            hook.reached(MigrationStep.IMPORTED)
            legacy.engineBlob?.let { db.metaPut(ENGINE_KEY, it) }
            legacy.pushBlob?.let { db.metaPut(PUSH_KEY, it) }
            hook.reached(MigrationStep.BLOBS_COPIED)

            // Verify on a fresh connection: what is on the disk, not what this connection remembers.
            db.close()
            db = openDatabase(files, dbFile, counter)
            check(db.integrityOk()) { "the database fails its integrity check" }
            val counts = db.storedCounts()
            check(counts.contacts == report.contacts && counts.groups == report.groups && counts.messages == report.rows) {
                "counts differ: ${counts.contacts}/${counts.groups}/${counts.messages} stored, " +
                    "${report.contacts}/${report.groups}/${report.rows} read"
            }
            val bad = db.verifyLegacy(legacy.state)
            check(bad.isEmpty()) { "the import differs from the old files: " + bad.take(3).joinToString("; ") }
            check(legacy.engineBlob == null || legacy.engineBlob.contentEquals(db.metaGet(ENGINE_KEY))) { "the engine state did not arrive" }
            check(legacy.pushBlob == null || legacy.pushBlob.contentEquals(db.metaGet(PUSH_KEY))) { "the push state did not arrive" }
            hook.reached(MigrationStep.VERIFIED)

            db.metaPut(MIGRATED_KEY, byteArrayOf(1))
            writeSidecar(File(dbFile.parentFile, SIDECAR))
            hook.reached(MigrationStep.MARKED)
            return db
        } catch (e: Exception) {
            runCatching { db?.close() }
            throw e
        }
    }

    private fun writeSidecar(f: File) {
        FileOutputStream(f).use {
            it.write(byteArrayOf(1))
            it.fd.sync()
        }
    }

    private fun readLegacy(files: SealedFileStorage): LegacyData {
        val snapshot = files.loadSnapshot() ?: throw StorageCorruptException("the old files have no identity")
        val contacts = files.loadContacts()
        val groups = LegacyNames.decodeGroups(files.loadState(LegacyNames.GROUPS_BLOB))
        val scopes = contacts.map { it.identity } + groups.map { legacyGroupId(it) }
        val rows = scopes.mapNotNull { scope -> files.loadState(LegacyNames.rowsName(scope))?.let { LegacyRows(scope, it) } }
        val ledger = files.loadState(LegacyNames.LEDGER_BLOB) ?: ByteArray(0)
        val records = contacts.map { c ->
            ContactStateRecord(
                c.identity, c.blocked, c.sessionEstablished, c.outboundChain, c.peerVerifyKey,
                c.lastBundleServedAt, c.lastChainServedAt, c.ttlSeconds.toUInt(), c.name, c.readReceipts,
            )
        }
        // The bookkeeping of the engine: what the schema has no column for. A damaged blob starts empty, as it always did.
        val engine = try {
            EngineState.decode(files.loadState(LegacyNames.ENGINE_BLOB))
        } catch (e: IllegalStateException) {
            EngineState()
        }
        // A row id of the old format has 24 hex digits, the core appends four zero bytes: the file names of attachments and
        // the engine's own index follow.
        val renamed = engine.attachments.entries.associate { (k, v) -> (if (k.length == 24) k + "00000000" else k) to v }
        engine.attachments.clear()
        engine.attachments.putAll(renamed)
        // "Read up to" marks were cut to the millisecond, the database rounds row times to it: one millisecond more keeps a row
        // that was read from showing as unread because of the rounding.
        fun bumped(readUpTo: Long) = if (readUpTo > 0) readUpTo + 1 else readUpTo
        for (c in contacts) engine.contactMeta[LegacyNames.hex(c.identity)] = ContactMeta(c.name, c.addedMillis, bumped(c.readUpToMillis))
        for (k in engine.groupRead.keys.toList()) engine.groupRead[k] = bumped(engine.groupRead.getValue(k))
        val engineBlob = engine.encode()
        return LegacyData(LegacyState(snapshot, records, rows, groups, ledger), engineBlob, files.loadState(LegacyNames.PUSH_BLOB))
    }

    internal const val ENGINE_KEY = "app.state.engine"
    internal const val PUSH_KEY = "app.state.push"
}
