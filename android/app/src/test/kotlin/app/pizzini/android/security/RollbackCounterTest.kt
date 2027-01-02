package app.pizzini.android.security

import app.pizzini.android.PlainKeyWrapper
import app.pizzini.android.storage.StorageOpener
import app.pizzini.android.tempDir
import app.pizzini.ffi.RollbackCounterRead
import app.pizzini.ffi.RollbackVerdictRecord
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Epoch keys held in memory. Like the Keystore, a key that was deleted stays deleted, whatever is copied back into the data directory. */
class MemoryEpochKeys : EpochKeys {
    private val keys = sortedMapOf<Long, ByteArray>()
    var next = 1L

    override fun rotate(): Long {
        val id = next++
        keys[id] = ByteArray(32) { (id * 31 + it).toByte() }
        return id
    }

    override fun mac(epoch: Long, data: ByteArray): ByteArray? {
        val k = keys[epoch] ?: return null
        return Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(k, "HmacSHA256")) }.doFinal(data)
    }

    override fun deleteEpochsBefore(epoch: Long) {
        keys.keys.filter { it < epoch }.forEach(keys::remove)
    }

    fun alive() = keys.keys.toList()
}

class RollbackCounterTest {
    private fun counter(dir: File, keys: EpochKeys = MemoryEpochKeys()) = RollbackCounterFile(File(dir, "counter/rollback.cnt"), keys)

    @Test
    fun aFileThatIsNotThereIsMissingAndWhatWasStoredComesBack() {
        val dir = tempDir()
        val c = counter(dir)
        assertEquals(RollbackCounterRead.Missing, c.load())
        c.store(7uL)
        assertEquals(RollbackCounterRead.Value(7uL), c.load())
        c.store(3uL) // the core lowers it after a detected rollback
        assertEquals(RollbackCounterRead.Value(3uL), c.load())
    }

    @Test
    fun aWriteThatFailsIsNotedUntilOneWorksAgain() {
        var broken = false
        val inner = MemoryEpochKeys()
        val keys = object : EpochKeys by inner {
            override fun mac(epoch: Long, data: ByteArray) = if (broken) null else inner.mac(epoch, data)
        }
        val c = counter(tempDir(), keys)
        c.store(1uL)
        assertFalse(c.failing)
        broken = true
        assertThrows(app.pizzini.ffi.HostException::class.java) { c.store(2uL) }
        assertTrue(c.failing)
        assertFalse(c.rotate())
        assertTrue(c.failing)
        broken = false
        assertTrue(c.rotate())
        assertFalse(c.failing)
    }

    @Test
    fun aChangedOrCutFileIsInvalid() {
        val dir = tempDir()
        val c = counter(dir)
        c.store(9uL)
        val f = File(dir, "counter/rollback.cnt")
        val good = f.readBytes()
        // Lowering the generation by hand cannot be signed.
        val forged = good.copyOf().also { it[5 + 8 + 7] = 1 }
        f.writeBytes(forged)
        assertEquals(RollbackCounterRead.Invalid, c.load())
        f.writeBytes(good.copyOf(good.size - 1))
        assertEquals(RollbackCounterRead.Invalid, c.load())
        f.writeBytes(ByteArray(good.size))
        assertEquals(RollbackCounterRead.Invalid, c.load())
        f.writeBytes(good)
        assertEquals(RollbackCounterRead.Value(9uL), c.load())
    }

    @Test
    fun aNewEpochMakesEveryFileOfAnEarlierEpochUnverifiable() {
        val dir = tempDir()
        val keys = MemoryEpochKeys()
        val c = counter(dir, keys)
        c.store(5uL)
        val f = File(dir, "counter/rollback.cnt")
        val oldEpochFile = f.readBytes()
        assertTrue(c.rotate())
        assertEquals("the earlier key is deleted", 1, keys.alive().size)
        assertEquals(RollbackCounterRead.Value(5uL), c.load())
        c.store(8uL)
        // A copy of the whole data directory from before the rotation is put back, counter file included:
        f.writeBytes(oldEpochFile)
        assertEquals(RollbackCounterRead.Invalid, c.load())
    }

    @Test
    fun aCrashDuringTheRotationLeavesAFileThatStillVerifies() {
        val dir = tempDir()
        val keys = MemoryEpochKeys()
        val c = counter(dir, keys)
        c.store(5uL)
        // The new key was made but the process died before the file was written: the old epoch is intact.
        keys.rotate()
        assertEquals(2, keys.alive().size)
        assertEquals(RollbackCounterRead.Value(5uL), c.load())
        // The next rotation cleans up every older key.
        assertTrue(c.rotate())
        assertEquals(1, keys.alive().size)
    }

    @Test
    fun nothingToRotateBeforeTheFirstValue() {
        val c = counter(tempDir())
        assertFalse(c.rotate())
    }

    @Test
    fun eraseForgetsTheFileAndEveryKey() {
        val dir = tempDir()
        val keys = MemoryEpochKeys()
        val c = counter(dir, keys)
        c.store(4uL)
        c.erase()
        assertEquals(RollbackCounterRead.Missing, c.load())
        assertTrue(keys.alive().isEmpty())
    }

    // ───── with the real Rust core and a real database file ───────────────

    private class Phone(val dir: File, val keys: MemoryEpochKeys, val wrapper: PlainKeyWrapper) {
        val counter = RollbackCounterFile(File(dir, "counter/rollback.cnt"), keys)
        fun open() = StorageOpener.open(File(dir, "pizzini"), wrapper, counter = counter).also { counter.rotate() }
    }

    /** Everything in the data directory, as a copy of the container would take it. */
    private fun copyAll(from: File, to: File) {
        from.copyRecursively(to, overwrite = true)
    }

    @Test
    fun aRestoreOfOnlyTheDatabaseFileIsDetectedAndTheSessionsAreDropped() {
        val phone = Phone(tempDir(), MemoryEpochKeys(), PlainKeyWrapper())
        val first = phone.open().storage
        val db = first.database!!
        assertEquals(RollbackVerdictRecord.INITIALIZED, db.rollbackStatus().verdict)
        db.metaPut("k", byteArrayOf(1))
        first.close()
        // The device goes on...
        val image = tempDir()
        copyAll(File(phone.dir, "pizzini"), File(image, "pizzini"))
        val again = phone.open().storage
        again.database!!.metaPut("k", byteArrayOf(2))
        again.database!!.metaPut("k", byteArrayOf(3))
        again.close()
        // ...and the older database comes back, but not the counter (it lives elsewhere).
        File(phone.dir, "pizzini").deleteRecursively()
        copyAll(File(image, "pizzini"), File(phone.dir, "pizzini"))
        val back = phone.open().storage
        val st = back.database!!.rollbackStatus()
        assertEquals(RollbackVerdictRecord.REGRESSED, st.verdict)
        assertTrue(st.noticePending)
        assertTrue(st.taskPending)
        assertTrue(st.databaseGeneration!! < st.seenGeneration!!)
        back.close()
    }

    @Test
    fun aRestoreOfTheWholeDirectoryIncludingTheCounterFileIsDetectedThroughTheEpoch() {
        val phone = Phone(tempDir(), MemoryEpochKeys(), PlainKeyWrapper())
        val a = phone.open().storage
        a.database!!.metaPut("k", byteArrayOf(1))
        a.close()
        val image = tempDir()
        copyAll(phone.dir, image) // the whole data directory, counter file and database together
        val b = phone.open().storage // a new start: a new epoch, the earlier key is deleted
        b.database!!.metaPut("k", byteArrayOf(2))
        b.close()
        phone.counter.rotate() // sent to the background
        phone.dir.deleteRecursively()
        phone.dir.mkdirs()
        copyAll(image, phone.dir)
        val back = phone.open().storage
        val st = back.database!!.rollbackStatus()
        assertEquals(RollbackVerdictRecord.REGRESSED, st.verdict)
        assertTrue(st.taskPending)
        back.close()
    }

    @Test
    fun aNormalRestartAfterManyCommitsIsQuiet() {
        val phone = Phone(tempDir(), MemoryEpochKeys(), PlainKeyWrapper())
        for (round in 0 until 4) {
            val s = phone.open().storage
            val st = s.database!!.rollbackStatus()
            assertNotEquals("round $round", RollbackVerdictRecord.REGRESSED, st.verdict)
            assertFalse(st.noticePending)
            repeat(5) { s.database!!.metaPut("k", byteArrayOf(round.toByte(), it.toByte())) }
            s.close()
        }
    }
}
