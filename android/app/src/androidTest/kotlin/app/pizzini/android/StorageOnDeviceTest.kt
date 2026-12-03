package app.pizzini.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.pizzini.android.engine.EngineOptions
import app.pizzini.android.engine.NoTor
import app.pizzini.android.engine.PizziniEngine
import app.pizzini.android.security.KeyProtection
import app.pizzini.android.security.KeystoreKeyWrapper
import app.pizzini.android.storage.SealedFileStorage
import app.pizzini.android.storage.StorageMode
import app.pizzini.android.storage.StorageOpener
import app.pizzini.android.storage.StoredContact
import app.pizzini.android.trust.TransparencyLog
import app.pizzini.ffi.PizziniException
import app.pizzini.ffi.PizziniStorage
import app.pizzini.ffi.PizziniStore
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File

/**
 * Stage 3 on a device: SQLCipher built from the iOS amalgamation with the CommonCrypto stand-in (docs/ANDROID.md 3.6) opens,
 * encrypts and migrates here, with the key wrapped by the Android Keystore of this device or emulator.
 */
@RunWith(AndroidJUnit4::class)
class StorageOnDeviceTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val cleanup = mutableListOf<() -> Unit>()

    @After
    fun tearDown() {
        cleanup.asReversed().forEach { runCatching { it() } }
    }

    private fun testDir(): File = File(context.cacheDir, "storage-test-" + System.nanoTime()).also {
        it.mkdirs()
        cleanup += { it.deleteRecursively() }
    }

    private fun keystore(): KeystoreKeyWrapper {
        val alias = "pizzini.test.storage." + System.nanoTime()
        return KeystoreKeyWrapper(context.packageManager, alias).also { cleanup += { it.destroy() } }
    }

    @Test
    fun theDatabaseOpensEncryptedAndKeepsItsDataThroughTheKeystoreKey() {
        val dir = testDir()
        val w = keystore()
        val o = StorageOpener.open(dir, w)
        assertEquals(StorageMode.DATABASE, o.mode)
        assertFalse(o.storage.hasIdentity())
        val store = PizziniEngine.createIdentity(o.storage)
        val db = o.storage.database!!
        assertEquals(6, db.schemaVersion())
        assertTrue(db.integrityOk())
        o.storage.saveState("push", byteArrayOf(1, 2, 3))
        store.close()
        o.storage.close()
        note("TIMING database file ${File(dir, StorageOpener.DB_NAME).length()} bytes, protection ${w.protection()}")

        // Encrypted from the first byte: no SQLite header, the plain text of a sentence is nowhere in the file.
        val head = File(dir, StorageOpener.DB_NAME).readBytes().copyOf(16)
        assertFalse(String(head, Charsets.ISO_8859_1).startsWith("SQLite format 3"))

        val again = StorageOpener.open(dir, w)
        assertEquals(StorageMode.DATABASE, again.mode)
        assertTrue(again.storage.hasIdentity())
        assertArrayEquals(byteArrayOf(1, 2, 3), again.storage.loadState("push"))
        assertTrue(again.storage.database!!.integrityOk())
        again.storage.close()
        // Another key does not open it.
        assertThrows(PizziniException.StorageWrongKey::class.java) { PizziniStorage.open(File(dir, StorageOpener.DB_NAME).path, ByteArray(32) { 9 }) }
    }

    private fun rowsBlob(n: Int): ByteArray {
        val bos = ByteArrayOutputStream()
        val o = DataOutputStream(bos)
        fun bytes(b: ByteArray) {
            o.writeInt(b.size)
            o.write(b)
        }
        o.writeByte(0x31)
        o.writeInt(n)
        for (i in 0 until n) {
            bytes(("%024x".format(i + 1)).toByteArray()) // an id of the old format: 24 hex digits
            o.writeByte(if (i % 2 == 0) 1 else 0)
            o.writeByte(0)
            bytes("old message $i".toByteArray())
            o.writeLong(java.lang.Double.doubleToLongBits(1_700_000_000.0 + i))
            o.writeByte(1); bytes(ByteArray(16) { (i + 1).toByte() })
            o.writeByte(0)
            o.writeByte(0); o.writeByte(0); o.writeByte(0)
            o.writeByte(0); o.writeByte(0)
            o.writeInt(0)
            o.writeByte(0)
            o.writeByte(0)
        }
        return bos.toByteArray()
    }

    @Test
    fun anInstallInTheOldFormatMovesIntoTheDatabaseOnTheDevice() {
        val dir = testDir()
        val w = keystore()
        // What the release before stage 3 left on the phone: sealed files, an identity, one contact with a chat of 20 rows.
        val old = SealedFileStorage(dir, w)
        val store = PizziniStore.create()
        assertTrue(old.saveSnapshot(store.snapshot()))
        val peer = ByteArray(33) { if (it == 0) 5 else 0x21 }
        old.saveContacts(listOf(StoredContact(peer, "Old friend", 1_700_000_000_000L, 1_700_000_005_001L, false, false, ByteArray(0), ByteArray(0), null, null, 604800)))
        old.saveState(PizziniEngine.rowsName(peer), rowsBlob(20))
        old.saveAttachment("000000000000000000000001", byteArrayOf(4, 5, 6))
        val before = dir.listFiles()!!.map { it.name }.sorted()
        assertTrue(before.contains("snapshot.blob") && before.contains("contacts.blob"))

        val o = StorageOpener.open(dir, w)
        assertEquals(o.importError, StorageMode.DATABASE, o.mode)
        assertTrue(o.cleanupPending)
        val engine = PizziniEngine(PizziniEngine.restoreIdentity(o.storage), o.storage, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, EngineOptions())
        cleanup += { engine.close() }
        val contact = engine.contacts.value.single()
        assertEquals("Old friend", contact.name)
        assertEquals(20, engine.chat(contact.idHex).value.size)
        // Read up to 5 s after the first row: rows 6, 8, ... 18 of the peer are unread.
        assertEquals(7, contact.unread)
        // The old attachment file is found under the new row id (24 digits + 8 zeros).
        assertArrayEquals(byteArrayOf(4, 5, 6), engine.attachmentBytes("000000000000000000000001" + "00000000"))
        assertTrue(engine.flushNow())
        o.finishMigration()
        val after = dir.listFiles()!!.map { it.name }.sorted()
        assertFalse(after.any { it == "snapshot.blob" || it == "contacts.blob" || it.startsWith("state-") })
        assertTrue(after.contains(StorageOpener.DB_NAME) && after.contains("att-000000000000000000000001.blob"))
        assertNull(o.storage.loadState("engine-does-not-exist"))
        note("TIMING migration on device done, files now: $after")
    }
}
