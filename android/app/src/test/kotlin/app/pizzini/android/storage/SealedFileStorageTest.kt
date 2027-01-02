package app.pizzini.android.storage

import app.pizzini.android.PlainKeyWrapper
import app.pizzini.android.security.SealException
import app.pizzini.android.security.Sealer
import app.pizzini.android.tempDir
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class SealedFileStorageTest {
    private val peer = ByteArray(33) { (it + 5).toByte() }

    private fun contact(name: String = "Alice") = StoredContact(
        peer, name, 1000L, 2000L, false, true, ByteArray(88) { 3 }, ByteArray(32) { 4 }, 12.5, null, 604800,
    )

    @Test
    fun snapshotAndContactsSurviveARestart() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val a = SealedFileStorage(dir, w)
        assertFalse(a.hasIdentity())
        assertNull(a.loadSnapshot())
        assertTrue(a.saveSnapshot(byteArrayOf(1, 2, 3)))
        a.saveContacts(listOf(contact()))

        val b = SealedFileStorage(dir, w)
        assertTrue(b.hasIdentity())
        assertArrayEquals(byteArrayOf(1, 2, 3), b.loadSnapshot())
        val c = b.loadContacts().single()
        assertArrayEquals(peer, c.identity)
        assertEquals("Alice", c.name)
        assertEquals(1000L, c.addedMillis)
        assertEquals(2000L, c.readUpToMillis)
        assertTrue(c.sessionEstablished)
        assertArrayEquals(ByteArray(88) { 3 }, c.outboundChain)
        assertArrayEquals(ByteArray(32) { 4 }, c.peerVerifyKey)
        assertEquals(12.5, c.lastBundleServedAt)
        assertNull(c.lastChainServedAt)
        assertEquals(604800, c.ttlSeconds)
    }

    @Test
    fun aChainOfEitherVersionIsKeptAsAnOpaqueBlob() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val chains = listOf(ByteArray(0), ByteArray(88) { 3 }, ByteArray(89) { (it + 1).toByte() })
        SealedFileStorage(dir, w).saveContacts(
            chains.mapIndexed { i, chain ->
                StoredContact(
                    ByteArray(33) { (it + i).toByte() }, "C$i", 1000L, 2000L, false, true, chain, ByteArray(32) { 4 }, null, null, 604800,
                )
            },
        )
        val back = SealedFileStorage(dir, w).loadContacts()
        // The version byte of a version 1 chain is part of the 89 bytes and must come back untouched.
        assertEquals(chains.size, back.size)
        chains.forEachIndexed { i, chain -> assertArrayEquals(chain, back[i].outboundChain) }
    }

    @Test
    fun notExistsOnly() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        SealedFileStorage(dir, w).saveSnapshot(byteArrayOf(7))
        val key = File(dir, "dbkey.wrap")
        val before = key.readBytes()
        val moved = File(dir, "dbkey.wrap.real")
        assertTrue(key.renameTo(moved))
        // A directory where the key file belongs exists but cannot be read: not "missing", so no new master key.
        key.mkdir()
        File(key, "x").writeBytes(byteArrayOf(1))
        assertThrows(app.pizzini.android.security.KeyUnavailableException::class.java) { SealedFileStorage(dir, w) }
        assertTrue(key.isDirectory)
        assertTrue(File(key, "x").exists())
        File(key, "x").delete()
        key.delete()
        assertTrue(moved.renameTo(key))
        assertArrayEquals(before, key.readBytes())
        assertArrayEquals(byteArrayOf(7), SealedFileStorage(dir, w).loadSnapshot())
    }

    @Test
    fun aMissingKeyFileStillCreatesAMasterKey() {
        val dir = tempDir()
        SealedFileStorage(dir, PlainKeyWrapper())
        assertTrue(File(dir, "dbkey.wrap").isFile)
    }

    @Test
    fun aWrongWrappingKeyDoesNotOpenTheDatabase() {
        val dir = tempDir()
        SealedFileStorage(dir, PlainKeyWrapper()).saveSnapshot(byteArrayOf(9))
        assertThrows(StorageCorruptException::class.java) { SealedFileStorage(dir, PlainKeyWrapper()) }
    }

    @Test
    fun nothingOnDiskContainsThePlaintext() {
        val dir = tempDir()
        val s = SealedFileStorage(dir, PlainKeyWrapper())
        val secret = "a very recognisable sentence 12345"
        s.saveSnapshot(secret.toByteArray())
        s.saveContacts(listOf(contact("RecognisableName")))
        s.saveState("rows-aa", secret.toByteArray())
        for (f in dir.listFiles()!!) {
            val bytes = f.readBytes()
            assertFalse(f.name, String(bytes, Charsets.ISO_8859_1).contains("recognisable"))
            assertFalse(f.name, String(bytes, Charsets.ISO_8859_1).contains("Recognisable"))
        }
    }

    @Test
    fun aChangedBlobIsRefusedNotIgnored() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val s = SealedFileStorage(dir, w)
        s.saveSnapshot(byteArrayOf(1, 2, 3))
        val f = File(dir, "snapshot.blob")
        val b = f.readBytes()
        b[b.size - 1] = (b[b.size - 1].toInt() xor 1).toByte()
        f.writeBytes(b)
        assertThrows(StorageCorruptException::class.java) { SealedFileStorage(dir, w).loadSnapshot() }
    }

    @Test
    fun aBlobCannotBeMovedToAnotherName() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val s = SealedFileStorage(dir, w)
        s.saveSnapshot(byteArrayOf(1, 2, 3))
        s.saveContacts(emptyList())
        File(dir, "snapshot.blob").copyTo(File(dir, "contacts.blob"), overwrite = true)
        assertThrows(StorageCorruptException::class.java) { SealedFileStorage(dir, w).loadContacts() }
    }

    @Test
    fun stateBlobsSurviveARestartAndAreSeparate() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val s = SealedFileStorage(dir, w)
        assertNull(s.loadState("rows-aa"))
        s.saveState("rows-aa", byteArrayOf(1, 2, 3))
        s.saveState("rows-bb", byteArrayOf(4))
        s.saveState("rows-aa", byteArrayOf(5, 6)) // replaced, not appended
        val s2 = SealedFileStorage(dir, w)
        assertArrayEquals(byteArrayOf(5, 6), s2.loadState("rows-aa"))
        assertArrayEquals(byteArrayOf(4), s2.loadState("rows-bb"))
        s2.deleteState("rows-aa")
        assertNull(SealedFileStorage(dir, w).loadState("rows-aa"))
        assertArrayEquals(byteArrayOf(4), SealedFileStorage(dir, w).loadState("rows-bb"))
    }

    @Test
    fun stateNamesCannotEscapeTheDirectory() {
        val s = SealedFileStorage(tempDir(), PlainKeyWrapper())
        for (bad in listOf("", "../x", "a/b", "A", "x.y", "a".repeat(81))) {
            assertThrows(bad, IllegalArgumentException::class.java) { s.saveState(bad, byteArrayOf(1)) }
            assertThrows(bad, IllegalArgumentException::class.java) { s.saveAttachment(bad, byteArrayOf(1)) }
        }
    }

    @Test
    fun aStateBlobCannotBeMovedToAnotherName() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val s = SealedFileStorage(dir, w)
        s.saveState("rows-aa", byteArrayOf(1, 2, 3))
        s.saveState("rows-bb", byteArrayOf(9))
        File(dir, "state-rows-aa.blob").copyTo(File(dir, "state-rows-bb.blob"), overwrite = true)
        assertThrows(StorageCorruptException::class.java) { SealedFileStorage(dir, w).loadState("rows-bb") }
        // An attachment cannot be passed off as a state blob either.
        s.saveAttachment("abc", byteArrayOf(7))
        File(dir, "att-abc.blob").copyTo(File(dir, "state-rows-bb.blob"), overwrite = true)
        assertThrows(StorageCorruptException::class.java) { SealedFileStorage(dir, w).loadState("rows-bb") }
    }

    @Test
    fun attachmentsAreSealedFilesOfTheirOwn() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val s = SealedFileStorage(dir, w)
        val secret = ("the contents of a received file ".repeat(100)).toByteArray()
        s.saveAttachment("0a0b0c", secret)
        s.saveAttachment("0d0e0f", byteArrayOf(1))
        val f = File(dir, "att-0a0b0c.blob")
        assertFalse(String(f.readBytes(), Charsets.ISO_8859_1).contains("received file"))
        assertArrayEquals(secret, SealedFileStorage(dir, w).loadAttachment("0a0b0c"))
        s.deleteAttachment("0a0b0c")
        assertNull(s.loadAttachment("0a0b0c"))
        assertArrayEquals(byteArrayOf(1), s.loadAttachment("0d0e0f"))
        // A flipped byte is refused, not shown.
        val g = File(dir, "att-0d0e0f.blob")
        val b = g.readBytes()
        b[b.size - 1] = (b[b.size - 1].toInt() xor 1).toByte()
        g.writeBytes(b)
        assertThrows(StorageCorruptException::class.java) { SealedFileStorage(dir, w).loadAttachment("0d0e0f") }
    }

    @Test
    fun contactsKeepTheReadReceiptChoice() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val s = SealedFileStorage(dir, w)
        s.saveContacts(listOf(StoredContact(peer, "A", 1, 2, false, true, ByteArray(0), ByteArray(0), null, null, 1, readReceipts = "on")))
        assertEquals("on", SealedFileStorage(dir, w).loadContacts().single().readReceipts)
    }

    @Test
    fun wipeRemovesEverything() {
        val dir = tempDir()
        val s = SealedFileStorage(dir, PlainKeyWrapper())
        s.saveSnapshot(byteArrayOf(1))
        s.saveState("rows-aa", byteArrayOf(1))
        s.saveAttachment("abc", byteArrayOf(1))
        s.wipe()
        assertEquals(0, dir.listFiles()!!.size)
    }

    @Test
    fun theKeyFileHoldsOnlyAWrappedKey() {
        val dir = tempDir()
        SealedFileStorage(dir, PlainKeyWrapper())
        val wrapped = File(dir, "dbkey.wrap").readBytes()
        // version + nonce + 32 byte key + tag
        assertEquals(1 + 12 + Sealer.KEY_SIZE + 16, wrapped.size)
        assertThrows(SealException::class.java) { PlainKeyWrapper().unwrap(wrapped) }
    }
}
