package app.pizzini.android.storage

import app.pizzini.android.PlainKeyWrapper
import app.pizzini.android.tempDir
import app.pizzini.android.engine.ChatRow
import app.pizzini.android.engine.NoTor
import app.pizzini.android.engine.PizziniEngine
import app.pizzini.android.security.KeyProtection
import app.pizzini.android.security.KeyUnavailableException
import app.pizzini.android.security.KeyWrapper
import app.pizzini.android.security.Sealer
import app.pizzini.android.trust.TransparencyLog
import app.pizzini.ffi.PizziniStorage
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The one time move from the sealed files of the earlier releases into the SQLCipher database (docs/ANDROID.md 3.6): an
 * install with real data (made by the interim engine against a real relay) keeps every chat, group, reaction, file and
 * waiting text; and wherever the move is stopped, by a crash or by an error, what is on the disk is the old state or the new
 * one, never a mix.
 */
class StorageMigrationTest {
    private val cleanup = mutableListOf<() -> Unit>()

    @After
    fun tearDown() {
        cleanup.asReversed().forEach { runCatching { it() } }
    }

    private fun db(dir: File, wrapper: PlainKeyWrapper): PizziniStorage {
        val key = SealedFileStorage(dir, wrapper).databaseKey()
        return PizziniStorage.open(File(dir, StorageOpener.DB_NAME).path, key)
    }

    private fun mark(dir: File, wrapper: PlainKeyWrapper): Boolean =
        File(dir, StorageOpener.DB_NAME).exists() && db(dir, wrapper).use { it.metaGet(StorageOpener.MIGRATED_KEY) != null }

    private fun runOnDatabase(dir: File, wrapper: PlainKeyWrapper): Map<String, List<String>> {
        val opened = StorageOpener.open(dir, wrapper)
        assertEquals(opened.importError, StorageMode.DATABASE, opened.mode)
        val engine = PizziniEngine(PizziniEngine.restoreIdentity(opened.storage), opened.storage, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, app.pizzini.android.storage.engineOptions(1))
        cleanup += { engine.close() }
        if (opened.cleanupPending) {
            assertTrue(engine.flushNow())
            opened.finishMigration()
        }
        return Views.everything(engine)
    }

    // ───── a whole install ─────────────────────────────────────────────

    @Test
    fun anInstallWithDataUpgradesAndKeepsEveryChatGroupReactionFileAndWaitingText() {
        val install = installOnce
        // The fixture really holds what the test claims.
        val expected = install.expected
        assertEquals(2, expected.size)
        val text = expected.values.flatten().joinToString("\n")
        for (needle in listOf("first, edited", "answer", "deleted=true", "reactions=👍x1", "reactions=❤️x1m", "file=holiday.jpg", "hello team", "hi from bob", "queued before the update", "unread=1")) {
            assertTrue("fixture lacks '$needle':\n$text", text.contains(needle))
        }
        assertTrue(text.contains("quote=first") || text.contains("quote=first, edited"))

        val dir = install.copy()
        val opened = StorageOpener.open(dir, install.wrapper)
        assertEquals(opened.importError, StorageMode.DATABASE, opened.mode)
        assertNull(opened.importError)
        assertTrue(opened.cleanupPending)
        // Until the first commit the old files are all still there.
        assertTrue(sameBytes(install.snapshot.filterKeys { it != StorageOpener.DB_NAME }, filesOf(dir).filterKeys { it in install.snapshot }))
        val engine = PizziniEngine(PizziniEngine.restoreIdentity(opened.storage), opened.storage, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, engineOptions(1))
        cleanup += { engine.close() }

        // The user sees exactly what the old files showed.
        assertEquals(expected, Views.everything(engine))
        // The photo and its name came across: the sealed file kept its old name, the new row id finds it.
        val photoRow = engine.chat(engine.contacts.value.single().idHex).value.filterIsInstance<ChatRow.Message>().single { it.attachment != null }
        assertEquals(24 + 8, photoRow.rowId.length)
        assertTrue(photoRow.rowId.endsWith("00000000"))
        assertArrayEquals(install.photo, engine.attachmentBytes(photoRow.rowId))
        // What reached the disk: the counts of a fresh connection (file) equal what the user saw.
        val counts = db(dir, install.wrapper).use { it.storedCounts() }
        assertEquals(1u, counts.contacts)
        assertEquals(1u, counts.groups)

        // Only after the first commit do the old files go; the sealed attachment files and the key stay.
        assertTrue(engine.flushNow())
        opened.finishMigration()
        val left = dir.listFiles()!!.map { it.name }.sorted()
        assertFalse(left.toString(), left.any { it == "snapshot.blob" || it == "contacts.blob" || it.startsWith("state-") })
        assertTrue(left.toString(), left.contains("dbkey.wrap") && left.contains(StorageOpener.DB_NAME) && left.any { it.startsWith("att-") })
        // A restart on the new files only: same everything, the photo still opens, nothing left to clean.
        engine.close()
        val again = StorageOpener.open(dir, install.wrapper)
        assertEquals(StorageMode.DATABASE, again.mode)
        assertFalse(again.cleanupPending)
        val engine2 = PizziniEngine(PizziniEngine.restoreIdentity(again.storage), again.storage, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, engineOptions(1))
        cleanup += { engine2.close() }
        assertEquals(expected, Views.everything(engine2))
        assertArrayEquals(install.photo, engine2.attachmentBytes(photoRow.rowId))
        // The identity is the same one (the libsignal snapshot came across byte for byte).
        assertEquals(engine2.ownCardText().substringBefore('@'), PizziniEngine.restoreIdentity(again.storage).let { s -> app.pizzini.ffi.contactCardEncode(s.identityPublic(), ByteArray(0), false).substringBefore('@') })
    }

    @Test
    fun theAppBlobsMoveIntoTheDatabaseAndAreNotLeftAsFiles() {
        val install = installOnce
        val dir = install.copy()
        val push = app.pizzini.android.push.PushState(enabled = true, distributor = "org.unifiedpush.distributor.ntfy", token = "t", endpoint = "https://push.example/x", pendingDeregister = false)
        SealedFileStorage(dir, install.wrapper).saveState("push", push.encode())
        runOnDatabase(dir, install.wrapper)
        db(dir, install.wrapper).use { d ->
            val pushBack = app.pizzini.android.push.PushState.decode(d.metaGet(StorageOpener.PUSH_KEY))
            assertEquals(push, pushBack)
        }
        val s = DatabaseAppStorage(db(dir, install.wrapper), SealedFileStorage(dir, install.wrapper), File(dir, StorageOpener.DB_NAME))
        assertEquals(push, app.pizzini.android.push.PushState.decode(s.loadState("push")))
        s.close()
        assertTrue(dir.listFiles()!!.none { it.name.startsWith("state-") })
    }

    // ───── a crash at every step ───────────────────────────────────────

    /** Runs [block], which may end in a simulated crash; after a crash whatever it left open is closed, as the end of a process would. */
    private fun <T> crashing(block: () -> T): T {
        val open = java.util.concurrent.CopyOnWriteArrayList<app.pizzini.ffi.PizziniStorage>()
        StorageOpener.track = { open.add(it) }
        try {
            return block()
        } catch (t: Throwable) {
            open.forEach { runCatching { it.close() } }
            throw t
        } finally {
            StorageOpener.track = null
        }
    }

    private fun crashAt(step: MigrationStep, nth: Int = 1): MigrationHook {
        var seen = 0
        return MigrationHook { if (it == step && ++seen == nth) throw SimulatedCrash(step) }
    }

    @Test
    fun aCrashAtAnyStepLeavesTheOldStateOrTheNewOneNeverAMix() {
        val install = installOnce
        val plan = listOf(
            MigrationStep.OPENED to 1, MigrationStep.READ to 1, MigrationStep.IMPORTED to 1, MigrationStep.BLOBS_COPIED to 1,
            MigrationStep.VERIFIED to 1, MigrationStep.MARKED to 1,
            MigrationStep.CLEANUP_STARTED to 1, MigrationStep.FILE_DELETED to 1, MigrationStep.FILE_DELETED to 3, MigrationStep.FILE_DELETED to 99,
        )
        val oldFiles = install.snapshot.filterKeys { it != StorageOpener.DB_NAME }
        for ((step, nth) in plan) {
            val label = "$step#$nth"
            val dir = install.copy()
            val crashed = try {
                val o = crashing { StorageOpener.open(dir, install.wrapper, crashAt(step, nth)) }
                if (o.cleanupPending) {
                    assertTrue(label, PizziniEngine(PizziniEngine.restoreIdentity(o.storage), o.storage, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, engineOptions(1)).also { e -> cleanup += { e.close() } }.flushNow())
                    o.finishMigration()
                }
                false
            } catch (e: SimulatedCrash) {
                true
            }
            // FILE_DELETED #99 never happens (there are fewer files): the run simply finishes.
            assertEquals(label, nth != 99, crashed)

            // What is on the disk now is the old state or the new one:
            val marked = mark(dir, install.wrapper)
            val oldIntact = sameBytes(oldFiles, filesOf(dir).filterKeys { it in oldFiles })
            if (!marked) {
                assertTrue("$label: not marked, so the old files must be intact", oldIntact)
                // And they still run: the earlier release on them shows what it always showed (on a copy, it rewrites files).
                val onOld = File(dir.path + "-oldrun").also { c -> dir.copyRecursively(c, overwrite = true) }
                cleanup += { onOld.deleteRecursively() }
                val engine = Nodes.legacy(onOld, install.wrapper, cleanup = cleanup).engine
                assertEquals(label, install.expected, Views.everything(engine))
            } else {
                // Marked: the database is complete and verified; leftovers of the old files are only to be deleted.
                assertTrue("$label: marked, so the sidecar must be there", File(dir, "migrated.v1").exists())
            }

            // The next start finishes the job from wherever it stopped, and the result is the same as without a crash.
            val shown = runOnDatabase(dir, install.wrapper)
            assertEquals(label, install.expected, shown)
            val left = dir.listFiles()!!.map { it.name }
            assertFalse("$label: old files left $left", left.any { it == "snapshot.blob" || it == "contacts.blob" || it.startsWith("state-") })
            assertTrue(label, mark(dir, install.wrapper))
        }
    }

    // ───── errors: the old files stay, the app runs on them ────────────

    @Test
    fun anErrorAtAnyStepKeepsTheOldFilesUntouchedAndTheNextStartTriesAgain() {
        val install = installOnce
        val oldFiles = install.snapshot.filterKeys { it != StorageOpener.DB_NAME }
        for (step in listOf(MigrationStep.OPENED, MigrationStep.READ, MigrationStep.IMPORTED, MigrationStep.BLOBS_COPIED, MigrationStep.VERIFIED)) {
            val dir = install.copy()
            val failing = MigrationHook { if (it == step) throw IllegalStateException("boom at $step") }
            val o = StorageOpener.open(dir, install.wrapper, failing)
            assertEquals("$step", StorageMode.INTERIM, o.mode)
            assertNotNull("$step", o.importError)
            assertTrue("$step: ${o.importError}", o.importError!!.contains("boom"))
            assertNull(o.storage.database)
            assertFalse("$step: the new database is gone", File(dir, StorageOpener.DB_NAME).exists())
            assertFalse(File(dir, "migrated.v1").exists())
            assertTrue("$step: the old files were never written to", sameBytes(oldFiles, filesOf(dir)))
            // The app runs on the old files as before.
            val engine = PizziniEngine(PizziniEngine.restoreIdentity(o.storage), o.storage, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, engineOptions(1))
            assertEquals("$step", install.expected, Views.everything(engine))
            // Not closed through `close()`: that would rewrite the old files; the next start must find them as they were. But it must not
            // stay alive either: its persist loop runs in the background and, on a slow machine, could rewrite the old files while the next
            // start reads them. A hard kill (no flush) ends every background writer, like the process ending in a real crash.
            engine.killForTest()
            // The next start (no failure now) does the move.
            assertEquals("$step", install.expected, runOnDatabase(dir, install.wrapper))
        }
    }

    /**
     * With the rollback counter outside the data directory (it only ever grows): a failed attempt commits to the new database, so the
     * counter moves, and the attempt then deletes that database. The retry starts a database without identity, which the core takes
     * as a first start, not as a rollback: no verdict of regression, no session dropped, nothing owed.
     */
    @Test
    fun aFailedAttemptNeverMakesTheRetryLookLikeARollback() {
        val install = installOnce
        for (step in listOf(MigrationStep.IMPORTED, MigrationStep.BLOBS_COPIED, MigrationStep.VERIFIED)) {
            val dir = install.copy()
            val counter = app.pizzini.android.security.RollbackCounterFile(File(tempDir("pizzini-counter"), "c/rollback.cnt"), app.pizzini.android.security.MemoryEpochKeys())
            val failing = MigrationHook { if (it == step) throw IllegalStateException("boom at $step") }
            val failed = StorageOpener.open(dir, install.wrapper, failing, counter)
            assertEquals("$step", StorageMode.INTERIM, failed.mode)
            assertTrue("$step: the failed attempt moved the outside counter", counter.load() is app.pizzini.ffi.RollbackCounterRead.Value)
            val retry = StorageOpener.open(dir, install.wrapper, counter = counter)
            assertEquals("$step: ${retry.importError}", StorageMode.DATABASE, retry.mode)
            val status = retry.storage.database!!.rollbackStatus()
            assertFalse("$step: a retry is not a rollback", status.verdict == app.pizzini.ffi.RollbackVerdictRecord.REGRESSED)
            assertFalse("$step", status.noticePending)
            assertFalse("$step", status.taskPending)
            retry.storage.close()
            assertEquals("$step", install.expected, runOnDatabase(dir, install.wrapper))
        }
    }

    @Test
    fun aConversationThatDoesNotDecodeKeepsTheAppOnTheOldFilesUntilItDoes() {
        val install = installOnce
        val dir = install.copy()
        val peerHex = install.expected.keys.first { it.startsWith("contact") }
        val files = SealedFileStorage(dir, install.wrapper)
        // Find the rows blob of the contact: its name is derived from the identity, which the contacts blob holds.
        val identity = files.loadContacts().single().identity
        val name = LegacyNames.rowsName(identity)
        val good = files.loadState(name)!!
        files.saveState(name, byteArrayOf(1, 2, 3))
        val before = filesOf(dir)
        val o = StorageOpener.open(dir, install.wrapper)
        assertEquals(StorageMode.INTERIM, o.mode)
        assertNotNull(o.importError)
        assertFalse(o.importError!!.contains("first")) // no message text in the notice
        assertTrue(sameBytes(before, filesOf(dir)))
        // Another start: the same answer (the old files are the copy that counts). Then the blob is repaired and it works.
        assertEquals(StorageMode.INTERIM, StorageOpener.open(dir, install.wrapper).mode)
        files.saveState(name, good)
        assertEquals(install.expected, runOnDatabase(dir, install.wrapper).also { assertTrue(peerHex.isNotEmpty()) })
    }

    @Test
    fun aDatabaseLeftByAnEarlierAttemptThatNeverGotItsMarkIsThrownAway() {
        val install = installOnce
        val dir = install.copy()
        // A crash after the import, before the mark: a database with imported data and no mark.
        assertThrows(SimulatedCrash::class.java) { crashing { StorageOpener.open(dir, install.wrapper, crashAt(MigrationStep.BLOBS_COPIED)) } }
        assertTrue(File(dir, StorageOpener.DB_NAME).exists())
        assertFalse(mark(dir, install.wrapper))
        // The old release runs on, a message arrives meanwhile (the old files change)...
        val engine = Nodes.legacy(dir, install.wrapper, cleanup = cleanup).engine
        val scope = engine.contacts.value.single().idHex
        engine.markRead(scope)
        engine.stop()
        engine.close()
        // ...and the next attempt does not trust the stale database: it imports the files as they are NOW (nothing unread).
        assertEquals(0, runOnDatabase(dir, install.wrapper).getValue("contact " + scope.take(10)).first().let { Regex("unread=(\\d+)").find(it)!!.groupValues[1].toInt() })
        assertTrue(mark(dir, install.wrapper))
    }

    @Test
    fun aMarkedDatabaseThatDoesNotOpenIsAnErrorNeverAFreshStartFromHalfDeletedFiles() {
        val install = installOnce
        val dir = install.copy()
        assertThrows(SimulatedCrash::class.java) { crashing { StorageOpener.open(dir, install.wrapper, crashAt(MigrationStep.MARKED)) } }
        // The database is damaged after the mark.
        val dbFile = File(dir, StorageOpener.DB_NAME)
        File(dir, StorageOpener.DB_NAME + "-wal").delete()
        File(dir, StorageOpener.DB_NAME + "-shm").delete()
        dbFile.writeBytes(ByteArray(8192) { 0x11 })
        assertThrows(StorageCorruptException::class.java) { StorageOpener.open(dir, install.wrapper) }
        dbFile.delete()
        assertThrows(StorageCorruptException::class.java) { StorageOpener.open(dir, install.wrapper) }
        // The old files were not touched by any of this.
        assertTrue(File(dir, "snapshot.blob").exists())
    }

    // ───── the locked device ───────────────────────────────────────────

    private class Lockable(private val inner: PlainKeyWrapper) : KeyWrapper {
        @Volatile var locked = false
        override fun wrap(key: ByteArray): ByteArray = if (locked) throw KeyUnavailableException("locked") else inner.wrap(key)
        override fun unwrap(wrapped: ByteArray): ByteArray = if (locked) throw KeyUnavailableException("locked") else inner.unwrap(wrapped)
        override fun protection() = inner.protection()
        override fun destroy() = inner.destroy()
    }

    @Test
    fun aLockedDeviceStopsBeforeAnyFileIsTouchedAndTheNextTryAfterUnlockWorks() {
        val install = installOnce
        val dir = install.copy()
        val before = filesOf(dir)
        val w = Lockable(install.wrapper)
        w.locked = true
        // Before the first unlock after a restart the Keystore refuses: a wake-up cannot open the storage and fails safe.
        assertThrows(KeyUnavailableException::class.java) { StorageOpener.open(dir, w) }
        assertTrue("nothing was written", sameBytes(before, filesOf(dir)))
        w.locked = false
        assertEquals(StorageMode.DATABASE, StorageOpener.open(dir, w).mode)

        // The same for an install that is on the database already, and for a fresh one.
        val fresh = app.pizzini.android.tempDir()
        val wf = Lockable(PlainKeyWrapper())
        wf.locked = true
        assertThrows(KeyUnavailableException::class.java) { StorageOpener.open(fresh, wf) }
        assertEquals(0, fresh.listFiles()!!.size)
        wf.locked = false
        val o = StorageOpener.open(fresh, wf)
        assertFalse(o.storage.hasIdentity())
        o.storage.close()
        wf.locked = true
        assertThrows(KeyUnavailableException::class.java) { StorageOpener.open(fresh, wf) }
    }

    // ───── the pieces ──────────────────────────────────────────────────

    @Test
    fun theDatabaseKeyIsDerivedNotTheMasterKeyAndStillBelongsToThatMaster() {
        val w = PlainKeyWrapper()
        val dir = app.pizzini.android.tempDir()
        val files = SealedFileStorage(dir, w)
        val k1 = files.databaseKey()
        val k2 = SealedFileStorage(dir, w).databaseKey()
        assertArrayEquals(k1, k2)
        assertEquals(32, k1.size)
        val master = w.unwrap(File(dir, "dbkey.wrap").readBytes())
        assertFalse(master.contentEquals(k1))
        k1.fill(0)
        master.fill(0)
        assertTrue(Sealer.KEY_SIZE == 32)
    }

    @Test
    fun aFreshInstallStartsOnTheDatabaseWithoutAnyOldFile() {
        val dir = app.pizzini.android.tempDir()
        val o = StorageOpener.open(dir, PlainKeyWrapper())
        assertEquals(StorageMode.DATABASE, o.mode)
        assertFalse(o.cleanupPending)
        assertFalse(o.storage.hasIdentity())
        val store = PizziniEngine.createIdentity(o.storage)
        assertTrue(o.storage.hasIdentity())
        store.close()
        assertTrue(File(dir, StorageOpener.DB_NAME).exists())
        assertFalse(File(dir, "snapshot.blob").exists())
        o.storage.close()
    }

    companion object {
        /** One install made by the interim engine against a real relay; each test works on a copy. */
        val installOnce: LegacyInstall by lazy { LegacyInstall.build() }
    }
}
