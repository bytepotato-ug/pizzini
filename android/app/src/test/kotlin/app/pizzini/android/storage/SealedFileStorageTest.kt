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
    private fun id(n: Int) = ByteArray(16) { n.toByte() }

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
        s.appendMessage(peer, StoredMessage(id(1), true, 5L, StoredStatus.SENDING, secret))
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
    fun chatLogAppliesStatusAndRekeyInOrder() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val s = SealedFileStorage(dir, w)
        s.appendMessage(peer, StoredMessage(id(1), true, 10L, StoredStatus.SENDING, "queued one"))
        s.appendSystem(peer, 11L, SystemKind.SESSION_ESTABLISHED)
        s.appendMessage(peer, StoredMessage(id(2), false, 12L, StoredStatus.RECEIVED, "grüße"))
        s.rekey(peer, id(1), id(9))
        s.updateStatus(peer, id(9), StoredStatus.RELAYED)
        s.updateStatus(peer, id(9), StoredStatus.DELIVERED)
        s.updateStatus(peer, id(9), StoredStatus.RELAYED) // late, must not go back

        val rows = SealedFileStorage(dir, w).loadChat(peer)
        assertEquals(3, rows.size)
        val m0 = (rows[0] as ChatRecord.Message).message
        assertArrayEquals(id(9), m0.id)
        assertEquals(StoredStatus.DELIVERED, m0.status)
        assertEquals("queued one", m0.text)
        assertEquals(SystemKind.SESSION_ESTABLISHED, (rows[1] as ChatRecord.System).kind)
        assertEquals("grüße", (rows[2] as ChatRecord.Message).message.text)
    }

    @Test
    fun appendsAfterAReloadContinueTheSameLog() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        SealedFileStorage(dir, w).appendMessage(peer, StoredMessage(id(1), true, 1L, StoredStatus.RELAYED, "one"))
        val s2 = SealedFileStorage(dir, w)
        s2.appendMessage(peer, StoredMessage(id(2), true, 2L, StoredStatus.RELAYED, "two"))
        s2.appendMessage(peer, StoredMessage(id(3), true, 3L, StoredStatus.RELAYED, "three"))
        val rows = SealedFileStorage(dir, w).loadChat(peer)
        assertEquals(listOf("one", "two", "three"), rows.map { (it as ChatRecord.Message).message.text })
    }

    @Test
    fun aTornLastFrameIsDroppedAndTheLogKeepsWorking() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val s = SealedFileStorage(dir, w)
        s.appendMessage(peer, StoredMessage(id(1), true, 1L, StoredStatus.RELAYED, "kept"))
        s.appendMessage(peer, StoredMessage(id(2), true, 2L, StoredStatus.RELAYED, "torn"))
        val log = dir.listFiles()!!.single { it.name.startsWith("chat-") }
        log.writeBytes(log.readBytes().copyOf(log.length().toInt() - 7)) // power cut in the middle of the second frame

        val s2 = SealedFileStorage(dir, w)
        assertEquals(listOf("kept"), s2.loadChat(peer).map { (it as ChatRecord.Message).message.text })
        s2.appendMessage(peer, StoredMessage(id(3), true, 3L, StoredStatus.RELAYED, "after"))
        assertEquals(listOf("kept", "after"), SealedFileStorage(dir, w).loadChat(peer).map { (it as ChatRecord.Message).message.text })
    }

    @Test
    fun aFlippedByteInTheMiddleOfALogIsRefused() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val s = SealedFileStorage(dir, w)
        s.appendMessage(peer, StoredMessage(id(1), true, 1L, StoredStatus.RELAYED, "first"))
        s.appendMessage(peer, StoredMessage(id(2), true, 2L, StoredStatus.RELAYED, "second"))
        val log = dir.listFiles()!!.single { it.name.startsWith("chat-") }
        val b = log.readBytes()
        b[20] = (b[20].toInt() xor 0x40).toByte()
        log.writeBytes(b)
        assertThrows(StorageCorruptException::class.java) { SealedFileStorage(dir, w).loadChat(peer) }
    }

    @Test
    fun framesCannotBeReordered() {
        val dir = tempDir()
        val w = PlainKeyWrapper()
        val s = SealedFileStorage(dir, w)
        s.appendMessage(peer, StoredMessage(id(1), true, 1L, StoredStatus.RELAYED, "A"))
        s.appendMessage(peer, StoredMessage(id(2), true, 2L, StoredStatus.RELAYED, "B"))
        val log = dir.listFiles()!!.single { it.name.startsWith("chat-") }
        val b = log.readBytes()
        val len = ((b[0].toInt() and 0xFF) shl 24) or ((b[1].toInt() and 0xFF) shl 16) or ((b[2].toInt() and 0xFF) shl 8) or (b[3].toInt() and 0xFF)
        val first = b.copyOfRange(0, 4 + len)
        val second = b.copyOfRange(4 + len, b.size)
        log.writeBytes(second + first)
        assertThrows(StorageCorruptException::class.java) { SealedFileStorage(dir, w).loadChat(peer) }
    }

    @Test
    fun chatsOfDifferentContactsAreSeparateFiles() {
        val dir = tempDir()
        val s = SealedFileStorage(dir, PlainKeyWrapper())
        val other = ByteArray(33) { 77 }
        s.appendMessage(peer, StoredMessage(id(1), true, 1L, StoredStatus.RELAYED, "to alice"))
        s.appendMessage(other, StoredMessage(id(2), true, 2L, StoredStatus.RELAYED, "to bob"))
        assertEquals(2, dir.listFiles()!!.count { it.name.startsWith("chat-") })
        assertEquals(1, s.loadChat(peer).size)
        s.deleteChat(peer)
        assertEquals(0, s.loadChat(peer).size)
        assertEquals(1, s.loadChat(other).size)
    }

    @Test
    fun wipeRemovesEverything() {
        val dir = tempDir()
        val s = SealedFileStorage(dir, PlainKeyWrapper())
        s.saveSnapshot(byteArrayOf(1))
        s.appendMessage(peer, StoredMessage(id(1), true, 1L, StoredStatus.RELAYED, "x"))
        s.wipe()
        assertEquals(0, dir.listFiles()!!.size)
    }

    @Test
    fun mergeStatusNeverGoesBackwards() {
        val m = SealedFileStorage.Companion::mergeStatus
        assertEquals(StoredStatus.DELIVERED, m(StoredStatus.DELIVERED, StoredStatus.RELAYED))
        assertEquals(StoredStatus.DELIVERED, m(StoredStatus.FAILED, StoredStatus.DELIVERED))
        assertEquals(StoredStatus.RELAYED, m(StoredStatus.SENDING, StoredStatus.RELAYED))
        assertEquals(StoredStatus.RELAYED, m(StoredStatus.RELAYED, StoredStatus.SENDING))
        assertEquals(StoredStatus.FAILED, m(StoredStatus.RELAYED, StoredStatus.FAILED))
        assertEquals(StoredStatus.FAILED, m(StoredStatus.FAILED, StoredStatus.RELAYED))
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
