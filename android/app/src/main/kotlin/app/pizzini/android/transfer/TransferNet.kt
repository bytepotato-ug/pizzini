package app.pizzini.android.transfer

import app.pizzini.ffi.HostException
import app.pizzini.ffi.TransferTransport
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The ONLY file of the app that opens a socket (docs/ANDROID-APP.md, "Local transfer", and `NoDirectNetworkTest`, which names this
 * file as the one exception). A device transfer and the linking of a device move the account straight from one phone to another over
 * the local network (PROTOCOL 21.3). Everything that goes over this connection is already encrypted by the core (Noise NKpsk0 with the
 * code of the QR, then ChaCha20-Poly1305 frames); this file only moves bytes and decides WHERE they may come from:
 *
 *  * the network must be Wi-Fi or Ethernet, never cellular and never a tunnel ([NetworkPolicy]);
 *  * the peer must have a loopback, link-local or private address ([isLocalAddress]); every other connection is closed at once;
 *  * the listener exists only while the screen is open and is stopped by the flow.
 *
 * Nothing here talks to the internet, to a relay or to Tor.
 */
interface TransferNet {
    /** Publish [serviceName] and call [onConnection] for every accepted connection that came from a local address. */
    fun listen(serviceName: String, onConnection: (TransferTransport) -> Unit): Listening

    /** Find the service by name and connect (blocking). Throws [HostException.Closed] when it was not found in time. */
    fun connect(serviceName: String, timeoutMs: Long): TransferTransport

    interface Listening {
        fun stop()
    }
}

/** What the platform says about the network the phone is on right now. */
fun interface NetworkPolicy {
    /** True only for Wi-Fi or Ethernet without a VPN. A transfer over cellular or through a tunnel must not start. */
    fun isLocalLink(): Boolean

    /** The own address on that network, as a numeric literal, that the listener binds to; null: not known. */
    fun localBindHost(): String? = null

    /** Whether [raw] (4 or 16 bytes) is on the same subnet as this phone. */
    fun isSameSubnet(raw: ByteArray): Boolean = true
}

/** An own address of the local link with the length of its network prefix. */
class LinkPrefix(val raw: ByteArray, val bits: Int)

/** True when [peer] shares the prefix of one of [own] of the same family. Nothing known means no. */
fun sameSubnet(own: List<LinkPrefix>, peer: ByteArray): Boolean = own.any { mine ->
    mine.raw.size == peer.size && mine.bits in 1..peer.size * 8 && (0 until mine.bits).all { i ->
        val mask = 0x80 shr (i % 8)
        (mine.raw[i / 8].toInt() and mask) == (peer[i / 8].toInt() and mask)
    }
}

/** Finding a peer on the local network (NSD on Android, an in memory table in tests). */
interface Discovery {
    /** Announce [name] on [port]; the returned handle withdraws it. */
    fun publish(name: String, port: Int): Withdrawal

    /** The address of [name], or null when it was not found within [timeoutMs]. */
    fun find(name: String, timeoutMs: Long): Endpoint?

    fun interface Withdrawal {
        fun withdraw()
    }

    class Endpoint(val host: String, val port: Int)
}

/** Loopback, link-local and private ranges (the Android counterpart of `TransferNetwork.isLocal`). [raw] is 4 or 16 bytes. */
fun isLocalAddress(raw: ByteArray): Boolean {
    val b = raw.map { it.toInt() and 0xFF }
    return when (b.size) {
        4 -> b[0] == 10 || b[0] == 127 || (b[0] == 169 && b[1] == 254) || (b[0] == 172 && b[1] in 16..31) || (b[0] == 192 && b[1] == 168)
        16 -> {
            val v4Mapped = b.take(10).all { it == 0 } && b[10] == 0xFF && b[11] == 0xFF
            if (v4Mapped) {
                isLocalAddress(raw.copyOfRange(12, 16))
            } else {
                val loopback = b.take(15).all { it == 0 } && b[15] == 1
                loopback || (b[0] == 0xFE && (b[1] and 0xC0) == 0x80) || (b[0] and 0xFE) == 0xFC
            }
        }
        else -> false
    }
}

/** A connected socket as the byte stream under a transfer channel. Blocking; [hangUp] makes a blocked read end. */
class TcpTransport(private val socket: Socket) : TransferTransport {
    private val input = DataInputStream(BufferedInputStream(socket.getInputStream(), 64 * 1024))
    private val output: OutputStream = socket.getOutputStream()
    private val closed = AtomicBoolean(false)

    override fun send(data: ByteArray) {
        try {
            output.write(data)
            output.flush()
        } catch (e: IOException) {
            throw HostException.Closed()
        }
    }

    override fun receiveExact(count: UInt): ByteArray {
        val out = ByteArray(count.toInt())
        try {
            input.readFully(out)
        } catch (e: IOException) {
            throw HostException.Closed()
        }
        return out
    }

    override fun hangUp() {
        if (closed.compareAndSet(false, true)) runCatching { socket.close() }
    }

    override fun remoteLabel(): String? = socket.inetAddress?.hostAddress
}

/** The transfer network over TCP: the listener of the new phone and the connection of the old one. */
class TcpTransferNet(
    private val discovery: Discovery,
    private val policy: NetworkPolicy,
    private val newSocket: () -> Socket = { Socket() },
) : TransferNet {
    override fun listen(serviceName: String, onConnection: (TransferTransport) -> Unit): TransferNet.Listening {
        if (!policy.isLocalLink()) throw HostException.Failed()
        val server = try {
            val host = policy.localBindHost()
            // Only on the local network, not on every interface of the phone.
            if (host == null) ServerSocket(0) else ServerSocket().apply { bind(InetSocketAddress(host, 0)) }
        } catch (e: IOException) {
            throw HostException.Failed()
        }
        val stopped = AtomicBoolean(false)
        val withdrawal = try {
            discovery.publish(serviceName, server.localPort)
        } catch (e: Exception) {
            runCatching { server.close() }
            throw HostException.Failed()
        }
        val thread = Thread {
            while (!stopped.get()) {
                val s = try {
                    server.accept()
                } catch (e: IOException) {
                    break
                }
                // A peer that is not on the local network never reaches the core.
                if (!isLocalAddress(s.inetAddress.address) || !policy.isLocalLink() || !policy.isSameSubnet(s.inetAddress.address)) {
                    runCatching { s.close() }
                    continue
                }
                try {
                    s.tcpNoDelay = true
                    onConnection(TcpTransport(s))
                } catch (e: Exception) {
                    runCatching { s.close() }
                }
            }
        }.apply {
            isDaemon = true
            name = "pizzini-transfer-accept"
            start()
        }
        return object : TransferNet.Listening {
            override fun stop() {
                if (!stopped.compareAndSet(false, true)) return
                runCatching { withdrawal.withdraw() }
                runCatching { server.close() }
                thread.interrupt()
            }
        }
    }

    override fun connect(serviceName: String, timeoutMs: Long): TransferTransport {
        if (!policy.isLocalLink()) throw HostException.Failed()
        val deadline = System.nanoTime() + timeoutMs * 1_000_000L
        val ep = discovery.find(serviceName, timeoutMs) ?: throw HostException.Closed()
        // An address, never a name: a name would go to a DNS server.
        if (!NUMERIC_HOST.matches(ep.host)) throw HostException.Failed()
        // Refused before anything is sent to it: a public address is never connected to.
        val target = InetSocketAddress(ep.host, ep.port)
        if (target.address?.let { isLocalAddress(it.address) } != true) throw HostException.Failed()
        val left = ((deadline - System.nanoTime()) / 1_000_000L).coerceAtLeast(1_000L).toInt()
        val socket = newSocket()
        try {
            socket.connect(target, left)
            // Whatever the name service said, the peer has to be on the local network.
            if (!isLocalAddress(socket.inetAddress.address)) {
                socket.close()
                throw HostException.Failed()
            }
            socket.tcpNoDelay = true
        } catch (e: IOException) {
            runCatching { socket.close() }
            throw HostException.Closed()
        }
        return TcpTransport(socket)
    }

    private companion object {
        /** Four decimal groups, or anything with a colon (IPv6, which is never looked up as a name). */
        val NUMERIC_HOST = Regex("""\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F.]*:[0-9a-fA-F:.]*(%[A-Za-z0-9_.-]+)?""")
    }
}
