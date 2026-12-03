package app.pizzini.android.engine

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class OwedAcksTest {
    @Test
    fun roundTripKeepsTheSenderDevice() {
        val list = OwedAcks()
        list.add(OwedAck("aa", "01", 5L, 1))
        list.add(OwedAck("bb", "02", 6L, 3))
        val back = OwedAcks.decode(list.encode()).all()
        assertEquals(listOf("aa:01" to 1, "bb:02" to 3), back.map { it.key to it.device })
        assertEquals(listOf(5L, 6L), back.map { it.atMillis })
    }

    @Test
    fun versionOneEntriesGoToTheFirstDevice() {
        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use { o ->
            o.writeByte(1); o.writeInt(1); o.writeUTF("cc"); o.writeUTF("03"); o.writeLong(7L)
        }
        val back = OwedAcks.decode(bos.toByteArray()).all()
        assertEquals(1, back.size)
        assertEquals("cc:03", back[0].key)
        assertEquals(1, back[0].device)
    }

    @Test
    fun damagedOrUnknownBlobsGiveAnEmptyList() {
        assertTrue(OwedAcks.decode(byteArrayOf(9, 0, 0, 0, 1)).isEmpty())
        assertTrue(OwedAcks.decode(byteArrayOf(2, 0, 0, 0, 1)).isEmpty())
        assertTrue(OwedAcks.decode(null).isEmpty())
    }
}
