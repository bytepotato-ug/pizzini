package app.pizzini.android

import app.pizzini.android.transfer.CandidatePicker
import app.pizzini.android.transfer.Discovery
import app.pizzini.android.transfer.LinkPrefix
import app.pizzini.android.transfer.NetworkPolicy
import app.pizzini.android.transfer.TcpTransferNet
import app.pizzini.android.transfer.requireRegistered
import app.pizzini.android.transfer.sameSubnet
import app.pizzini.ffi.HostException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.Socket

class TransferAddressTest {
    private fun at(host: String) = object : Discovery {
        override fun publish(name: String, port: Int) = Discovery.Withdrawal {}
        override fun find(name: String, timeoutMs: Long) = Discovery.Endpoint(host, 9)
    }

    @Test
    fun aPublicAddressOrANameIsRefusedBeforeASocketExists() {
        for (host in listOf("8.8.8.8", "2001:4860:4860::8888", "cafe.de", "203.0.113.7")) {
            var sockets = 0
            val net = TcpTransferNet(at(host), NetworkPolicy { true }) { sockets++; Socket() }
            assertThrows(HostException.Failed::class.java) { net.connect("pz", 500) }
            assertEquals("no socket for $host", 0, sockets)
        }
    }

    private fun ip(vararg b: Int) = ByteArray(b.size) { b[it].toByte() }
    private fun v6(head: String, last: Int) = ByteArray(16).also { a ->
        head.chunked(2).forEachIndexed { i, h -> a[i] = h.toInt(16).toByte() }
        a[15] = last.toByte()
    }

    @Test
    fun onlyPeersOfTheSameSubnetCount() {
        val own = listOf(LinkPrefix(ip(192, 168, 1, 20), 24), LinkPrefix(v6("fe80", 1), 64), LinkPrefix(v6("fd00aaaa", 1), 64))
        assertTrue(sameSubnet(own, ip(192, 168, 1, 200)))
        assertFalse(sameSubnet(own, ip(192, 168, 2, 200)))
        assertFalse(sameSubnet(own, ip(10, 0, 0, 1)))
        assertTrue(sameSubnet(own, v6("fe80", 9)))
        assertTrue(sameSubnet(own, v6("fd00aaaa", 9)))
        assertFalse(sameSubnet(own, v6("fd00bbbb", 9)))
        assertFalse("another family", sameSubnet(listOf(LinkPrefix(ip(192, 168, 1, 20), 24)), v6("fe80", 1)))
        assertFalse("nothing known", sameSubnet(emptyList(), ip(192, 168, 1, 2)))
    }

    @Test
    fun aRegistrationWithoutAnAnswerIsAFailure() {
        requireRegistered(true, null)
        assertThrows(IllegalStateException::class.java) { requireRegistered(false, null) }
        assertThrows(IllegalStateException::class.java) { requireRegistered(true, 3) }
    }

    @Test
    fun theExactNameComesFirstAndATriedCandidateIsPassedOver() {
        val picker = CandidatePicker("pz-1")
        val seen = listOf("pz-1 (2)", "pz-12", "pz-1")
        assertEquals(null, picker.next(listOf("pz-1 (2)"), exactOnly = true))
        assertEquals("pz-1", picker.next(seen, exactOnly = true))
        assertEquals("pz-1", picker.next(seen, exactOnly = false))
        picker.tried("pz-1")
        assertEquals(null, picker.next(seen, exactOnly = true))
        assertEquals("pz-1 (2)", picker.next(seen, exactOnly = false))
        picker.tried("pz-1 (2)")
        assertEquals("pz-1", picker.next(seen, exactOnly = false))
        assertFalse(picker.matches("pz-12"))
    }
}
