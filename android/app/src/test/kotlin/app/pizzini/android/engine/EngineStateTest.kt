package app.pizzini.android.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class EngineStateTest {
    @Test
    fun everythingTheEngineKeepsSurvivesTheCodec() {
        val s = EngineState()
        s.defaultReceipts = true
        s.statuses["aa".repeat(16)] = MessageState.DELIVERED
        s.statuses["bb".repeat(16)] = MessageState.FAILED
        s.attachments["row1"] = AttachmentMeta("photo ü.jpg", "image/jpeg", 12345L, "mediaStripAndWarn")
        s.notes.add(SessionNote("05" + "cc".repeat(32), 77L, true))
        s.pending.add(PendingText("05" + "cc".repeat(32), "waiting text 😀", 88L, true))
        s.groupRead["dd".repeat(16)] = 99L
        val back = EngineState.decode(s.encode())
        assertTrue(back.defaultReceipts)
        assertEquals(s.statuses.toMap(), back.statuses.toMap())
        val a = back.attachments.getValue("row1")
        assertEquals(listOf("photo ü.jpg", "image/jpeg", 12345L, "mediaStripAndWarn"), listOf(a.filename, a.mime, a.size, a.tier))
        assertEquals(77L, back.notes.single().timeMillis)
        assertTrue(back.notes.single().renewed)
        assertEquals("waiting text 😀", back.pending.single().text)
        assertTrue(back.pending.single().failed)
        assertEquals(99L, back.groupRead["dd".repeat(16)])
    }

    @Test
    fun noBlobMeansAnEmptyStateAndADamagedOneIsReportedNotTrusted() {
        assertFalse(EngineState.decode(null).defaultReceipts)
        val good = EngineState().also { it.statuses["x"] = MessageState.RELAYED }.encode()
        for (n in 0 until good.size) assertThrows("cut at $n", Exception::class.java) { EngineState.decode(good.copyOf(n)) }
        assertThrows(IllegalStateException::class.java) { EngineState.decode(byteArrayOf(99)) }
        // A count that promises more than the blob holds is refused before anything is allocated for it.
        assertThrows(Exception::class.java) { EngineState.decode(byteArrayOf(1, 0, 0x7F, 0x7F, 0x7F, 0x7F)) }
    }

    @Test
    fun theStatusTableIsBoundedAndForgetsTheOldestFirst() {
        val s = EngineState()
        for (i in 0 until 4100) s.statuses["id$i"] = MessageState.RELAYED
        assertEquals(4000, s.statuses.size)
        assertNull(s.statuses["id0"])
        assertEquals(MessageState.RELAYED, s.statuses["id4099"])
    }

    @Test
    fun aDeliveryStateNeverGoesBackwards() {
        val m = PizziniEngine.Companion::mergeState
        assertEquals(MessageState.DELIVERED, m(MessageState.DELIVERED, MessageState.RELAYED))
        assertEquals(MessageState.DELIVERED, m(MessageState.FAILED, MessageState.DELIVERED))
        assertEquals(MessageState.RELAYED, m(MessageState.SENDING, MessageState.RELAYED))
        assertEquals(MessageState.RELAYED, m(MessageState.RELAYED, MessageState.SENDING))
        assertEquals(MessageState.FAILED, m(MessageState.RELAYED, MessageState.FAILED))
        assertEquals(MessageState.FAILED, m(MessageState.FAILED, MessageState.RELAYED))
        assertEquals(MessageState.SENDING, m(null, MessageState.SENDING))
    }

    @Test
    fun theGroupContainerKeepsEachBlobWholeAndRefusesNonsense() {
        val blobs = listOf(ByteArray(0), byteArrayOf(1, 2, 3), ByteArray(1000) { it.toByte() })
        val back = PizziniEngine.decodeGroups(PizziniEngine.encodeGroups(blobs))
        assertEquals(3, back.size)
        for (i in blobs.indices) assertTrue(blobs[i].contentEquals(back[i]))
        assertTrue(PizziniEngine.decodeGroups(null).isEmpty())
        assertThrows(Exception::class.java) { PizziniEngine.decodeGroups(byteArrayOf(0x7F, 0x7F, 0x7F, 0x7F)) }
    }

    @Test
    fun theStateOfAFileSurvivesARoundTrip() {
        val s = EngineState()
        s.attachments["r"] = AttachmentMeta("f", "image/png", 5, "t", FileState.SAVE_FAILED, "ab", 77)
        val read = EngineState.decode(s.encode()).attachments.getValue("r")
        assertEquals(FileState.SAVE_FAILED, read.state)
        assertEquals("ab", read.fromHex)
        assertEquals(77L, read.storedAtMillis)
    }

    @Test
    fun aVersion4StateReadsItsFilesAsStored() {
        val bytes = java.io.ByteArrayOutputStream()
        java.io.DataOutputStream(bytes).use { o ->
            fun str(v: String) { o.writeInt(v.length); o.writeBytes(v) }
            o.writeByte(4)
            o.writeBoolean(false)
            o.writeBoolean(false)
            o.writeInt(0)
            o.writeInt(1)
            str("r"); str("f"); str("image/png"); o.writeLong(5); str("t")
            repeat(4) { o.writeInt(0) }
        }
        val read = EngineState.decode(bytes.toByteArray()).attachments.getValue("r")
        assertEquals(FileState.STORED, read.state)
        assertEquals(0L, read.storedAtMillis)
    }
}
