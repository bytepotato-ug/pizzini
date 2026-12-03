package app.pizzini.android.storage

import app.pizzini.android.PlainKeyWrapper
import app.pizzini.android.security.DatabaseKey
import app.pizzini.android.tempDir
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class DatabaseStorageTest {
    private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    // ───── the key ─────────────────────────────────────────────────────

    @Test
    fun hkdfMatchesTheRfc5869TestVectors() {
        // Test case 1 (the first 32 of its 42 output bytes) and test case 3 (no salt, no info).
        val okm1 = DatabaseKey.hkdfSha256(ByteArray(22) { 0x0b }, unhex("000102030405060708090a0b0c"), unhex("f0f1f2f3f4f5f6f7f8f9"), 42)
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", hex(okm1))
        val okm3 = DatabaseKey.hkdfSha256(ByteArray(22) { 0x0b }, ByteArray(0), ByteArray(0), 42)
        assertEquals("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8", hex(okm3))
        assertThrows(IllegalArgumentException::class.java) { DatabaseKey.hkdfSha256(ByteArray(32), ByteArray(0), ByteArray(0), 0) }
    }

    @Test
    fun theDatabaseKeyIsDeterministic32BytesAndNotTheMaster() {
        val master = ByteArray(32) { it.toByte() }
        val k = DatabaseKey.derive(master)
        assertEquals(32, k.size)
        assertArrayEquals(k, DatabaseKey.derive(master))
        assertFalse(k.contentEquals(master))
        assertFalse(k.contentEquals(DatabaseKey.derive(ByteArray(32) { (it + 1).toByte() })))
        assertThrows(IllegalArgumentException::class.java) { DatabaseKey.derive(ByteArray(31)) }
    }

    // ───── the storage ─────────────────────────────────────────────────

    private fun open(dir: File, w: PlainKeyWrapper): OpenedStorage = StorageOpener.open(dir, w)

    @Test
    fun appBlobsLiveInTheEncryptedDatabaseAndSurviveARestart() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val a = open(dir, w).storage
        assertNull(a.loadState("push"))
        a.saveState("push", byteArrayOf(1, 2, 3))
        a.saveState("engine", "a recognisable sentence".toByteArray())
        a.close()
        // Nothing of it in the clear on the disk.
        for (f in dir.listFiles()!!) assertFalse(f.name, String(f.readBytes(), Charsets.ISO_8859_1).contains("recognisable"))
        val b = open(dir, w).storage
        assertArrayEquals(byteArrayOf(1, 2, 3), b.loadState("push"))
        b.deleteState("push")
        assertNull(b.loadState("push"))
        assertThrows(IllegalArgumentException::class.java) { b.saveState("Bad Name", byteArrayOf(1)) }
        b.close()
        b.close() // idempotent
    }

    @Test
    fun anAttachmentIsASealedFileNotARowOfTheDatabase() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val a = open(dir, w).storage
        val id = "0123456789abcdef0123456789abcdef"
        a.saveAttachment(id, "photo bytes that must not be readable".toByteArray())
        assertTrue(File(dir, "att-$id.blob").exists())
        for (f in dir.listFiles()!!) assertFalse(f.name, String(f.readBytes(), Charsets.ISO_8859_1).contains("photo bytes"))
        assertArrayEquals("photo bytes that must not be readable".toByteArray(), a.loadAttachment(id))
        a.deleteAttachment(id)
        assertNull(a.loadAttachment(id))
        a.close()
    }

    @Test
    fun anAttachmentOfTheOldFormatIsFoundUnderItsNewRowId() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val old = SealedFileStorage(dir, w)
        val oldId = "0123456789abcdef01234567"
        old.saveAttachment(oldId, byteArrayOf(7, 7, 7))
        val newId = oldId + "00000000"
        assertArrayEquals(byteArrayOf(7, 7, 7), old.loadAttachment(newId))
        old.deleteAttachment(newId)
        assertFalse(File(dir, "att-$oldId.blob").exists())
        assertNull(old.loadAttachment(newId))
    }

    @Test
    fun wipeRemovesTheDatabaseItsLogAndEverySealedFile() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val a = open(dir, w).storage
        a.saveState("engine", byteArrayOf(1))
        a.saveAttachment("aa", byteArrayOf(2))
        a.wipe()
        assertEquals(emptyList<String>(), dir.listFiles()!!.map { it.name })
    }

    @Test
    fun theIdentityIsDurableFromTheFirstStartAndSurvivesARestart() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val a = open(dir, w).storage
        val store = app.pizzini.android.engine.PizziniEngine.createIdentity(a)
        val id = store.identityPublic()
        store.close()
        a.close()
        val b = open(dir, w).storage
        assertTrue(b.hasIdentity())
        val back = app.pizzini.android.engine.PizziniEngine.restoreIdentity(b)
        assertArrayEquals(id, back.identityPublic())
        back.close()
        b.close()
        assertThrows(UnsupportedOperationException::class.java) { open(dir, w).storage.loadContacts() }
    }
}
