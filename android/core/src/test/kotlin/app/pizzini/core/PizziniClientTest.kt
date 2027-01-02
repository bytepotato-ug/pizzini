package app.pizzini.core

import app.pizzini.ffi.ClientEvent
import app.pizzini.ffi.ClientListener
import app.pizzini.ffi.ClientOptions
import app.pizzini.ffi.ClientTransport
import app.pizzini.ffi.LinkStateRecord
import app.pizzini.ffi.PizziniClient
import app.pizzini.ffi.PizziniException
import app.pizzini.ffi.PizziniStore
import app.pizzini.ffi.RelayChainId
import app.pizzini.ffi.RelayDescriptorRecord
import app.pizzini.ffi.RelayOutcomeRecord
import app.pizzini.ffi.RelayToken
import app.pizzini.ffi.SendVerdictRecord
import app.pizzini.ffi.blake3Hash
import app.pizzini.ffi.canonicalOnion
import app.pizzini.ffi.defaultClientTiming
import app.pizzini.ffi.relayFanoutVerdict
import app.pizzini.ffi.trustedRelays
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.net.ServerSocket
import java.nio.file.Files
import java.security.SecureRandom
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * The shared Rust client core through the UniFFI bindings, against a real
 * `pizzini-relay` process started on a loopback port (the pattern of
 * relay/tests/linked_devices.rs). Two clients with real stores exchange a
 * sealed message, an ACK and a first contact bundle request with hashcash.
 */
class PizziniClientTest {
    private val rng = SecureRandom()
    private val cleanup = mutableListOf<() -> Unit>()

    @After
    fun tearDown() {
        cleanup.asReversed().forEach { runCatching { it() } }
    }

    // ── the relay process ────────────────────────────────────────────

    private class RunningRelay(val process: Process, val port: Int)

    private fun launchRelay(bin: File, port: Int, state: File): Process {
        val pb = java.lang.ProcessBuilder(listOf(bin.absolutePath))
        pb.redirectError(File("/dev/null"))
        val env = pb.environment()
        env.put("PIZZINI_RELAY_BIND", "127.0.0.1:$port")
        env.put("PIZZINI_RELAY_HEALTH_BIND", "off")
        env.put("PIZZINI_RELAY_STATE_DIR", state.absolutePath)
        return pb.start()
    }

    private fun startRelay(): RunningRelay {
        val bin = File(System.getProperty("pizzini.relay.bin") ?: error("pizzini.relay.bin not set"))
        assertTrue("relay binary missing: $bin (build-rust.sh builds it)", bin.exists())
        val state = Files.createTempDirectory("pizzini-relay-state").toFile()
        cleanup += { state.deleteRecursively() }
        repeat(5) {
            // A port picked by binding 0 can be taken before the relay binds: wait for the relay's OWN
            // "listening on" line, and retry on another port if it exits first.
            val port = ServerSocket(0).use { it.localPort }
            val p = launchRelay(bin, port, state)
            val lines = LinkedBlockingQueue<String>()
            Thread {
                p.inputStream.bufferedReader().forEachLine { lines.add(it) }
                lines.add("<eof>")
            }.apply { isDaemon = true }.start()
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
            while (System.nanoTime() < deadline) {
                val l = lines.poll(200, TimeUnit.MILLISECONDS) ?: continue
                if (l.contains(" listening on ")) {
                    cleanup += { p.destroyForcibly().waitFor() }
                    return RunningRelay(p, port)
                }
                if (l == "<eof>") break
            }
            p.destroyForcibly().waitFor()
        }
        error("relay did not start listening")
    }

    // ── clients ──────────────────────────────────────────────────────

    private class Collector : ClientListener {
        val events = LinkedBlockingQueue<ClientEvent>()
        override fun onEvent(event: ClientEvent) {
            events.add(event)
        }

        /** The next event the predicate maps to non-null; the others are discarded. */
        fun <T : Any> next(seconds: Long = 20, pick: (ClientEvent) -> T?): T {
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds)
            while (true) {
                val left = deadline - System.nanoTime()
                if (left <= 0) error("timed out waiting for an event")
                val ev = events.poll(left, TimeUnit.NANOSECONDS) ?: error("timed out waiting for an event")
                pick(ev)?.let { return it }
            }
        }

        fun none(millis: Long): Boolean {
            val ev = events.poll(millis, TimeUnit.MILLISECONDS)
            return ev == null || ev !is ClientEvent.Send
        }
    }

    private class Peer(val store: PizziniStore, val client: PizziniClient, val log: Collector) {
        val id: ByteArray = store.identityPublic()
    }

    private fun peer(relay: RunningRelay, helloVersion: Int = 4): Peer {
        val store = PizziniStore.create()
        cleanup += { store.close() }
        val log = Collector()
        val timing = defaultClientTiming().copy(
            coverIntervalMs = 500UL,
            dialRetries = 0u,
            backoffFloorMs = 100UL,
            backoffCeilingMs = 500UL,
        )
        val client = PizziniClient(
            store,
            ClientOptions(
                relays = listOf(RelayDescriptorRecord("local", "127.0.0.1", relay.port.toUShort())),
                deviceId = 1u,
                helloVersion = helloVersion.toUByte(),
                transport = ClientTransport.LOOPBACK,
                timing = timing,
            ),
            log,
        )
        cleanup += { client.shutdown(); client.close() }
        client.connect()
        log.next { (it as? ClientEvent.StateChanged)?.takeIf { s -> s.state == LinkStateRecord.Connected } }
        // Connected only means the HELLO is written. The relay handles one connection's frames in order and registers
        // the route before its frame loop, so a STATUS answer proves registration; without it a bundle request from
        // the other peer can arrive first and is dropped (seen once in CI, 2026-12-02).
        runBlocking { client.requestStatus("127.0.0.1") }
        log.next { it as? ClientEvent.Status }
        return Peer(store, client, log)
    }

    /** A hash chain (docs/PROTOCOL.md 8.2) the recipient mints; `token(i)` is what a sender presents. */
    private inner class Chain(val length: Int) {
        val id = ByteArray(16).also { rng.nextBytes(it) }
        private val positions = ArrayList<ByteArray>()

        init {
            positions += ByteArray(32).also { rng.nextBytes(it) }
            repeat(length) { positions += blake3Hash(positions.last()) }
        }

        val root: ByteArray get() = positions[length]

        fun token(i: Int): ByteArray {
            val idx = byteArrayOf((i ushr 24).toByte(), (i ushr 16).toByte(), (i ushr 8).toByte(), i.toByte())
            return id + idx + positions[length - i]
        }
    }

    /** Register `chain` and wait until the relay has processed it (STATUS_RESPONSE behind it). */
    private fun register(p: Peer, chain: Chain) = runBlocking {
        val host = "127.0.0.1"
        assertEquals(RelayOutcomeRecord.Ack, p.client.registerChain(host, chain.id, chain.root, chain.length.toUInt(), 0u))
        assertEquals(RelayOutcomeRecord.Ack, p.client.requestStatus(host))
        p.log.next { it as? ClientEvent.Status }
        Unit
    }

    // ── tests ────────────────────────────────────────────────────────

    @Test
    fun twoClientsExchangeSealedMessagesAndAnAck() {
        val relay = startRelay()
        val alice = peer(relay)
        val bob = peer(relay)
        // PQXDH: Alice starts a session from Bob's bundle; Bob knows Alice as a contact.
        alice.store.initiateSession(bob.id, bob.store.publishBundle())
        bob.store.registerPeer(alice.id)

        val chain = Chain(32)
        register(bob, chain)

        val msgId = ByteArray(16).also { rng.nextBytes(it) }
        val sealed = alice.store.sealSend(bob.id, msgId, "hello bob".toByteArray())
        val result = runBlocking {
            alice.client.fanoutSend(bob.id, 1u, sealed, 3600u, listOf(RelayToken("127.0.0.1", chain.token(1))))
        }
        assertEquals(SendVerdictRecord.Delivered, result.verdict)
        assertEquals(listOf("127.0.0.1"), result.outcomes.map { it.relay })
        assertEquals(RelayOutcomeRecord.Ack, result.outcomes.single().outcome)

        val got = bob.log.next { it as? ClientEvent.Send }
        assertArrayEquals(sealed, got.sealed)
        val opened = bob.store.sealReceive(got.sealed)
        assertEquals("hello bob", String(opened.plaintext))
        assertArrayEquals(msgId, opened.messageId)
        assertArrayEquals(alice.id, opened.sender)
        assertTrue(opened.wasPrekey)

        // The relay never answers a SEND. The end to end ACK is the proof, sent after Bob has the message.
        val back = Chain(32)
        register(alice, back)
        val ackId = ByteArray(16).also { rng.nextBytes(it) }
        val ackSealed = bob.store.sealSend(alice.id, ackId, byteArrayOf(0x02) + msgId)
        val ackOutcome = runBlocking { bob.client.sendAck("127.0.0.1", alice.id, 1u, ackSealed, 3600u, back.token(1)) }
        assertEquals(RelayOutcomeRecord.Ack, ackOutcome)
        val gotAck = alice.log.next { it as? ClientEvent.Ack }
        val ack = alice.store.sealReceive(gotAck.sealed)
        assertArrayEquals(byteArrayOf(0x02) + msgId, ack.plaintext)

        // A frame without a valid token is accepted by the socket and dropped by the relay: no event.
        val junk = alice.store.sealSend(bob.id, ByteArray(16).also { rng.nextBytes(it) }, "no token".toByteArray())
        val o = runBlocking { alice.client.sendSealed("127.0.0.1", bob.id, 1u, junk, 60u, ByteArray(0)) }
        assertEquals(RelayOutcomeRecord.Ack, o)
        assertTrue(bob.log.none(600))
    }

    @Test
    fun bundleRequestWithHashcashAndStatus() {
        val relay = startRelay()
        val alice = peer(relay)
        val bob = peer(relay)

        // 22 bits of hashcash, computed once for the whole fanout, relay verifies it.
        val r = runBlocking { alice.client.fanoutRequestBundle(bob.id, 1u) }
        assertEquals(SendVerdictRecord.Delivered, r.verdict)
        val req = bob.log.next(60) { it as? ClientEvent.BundleRequest }
        assertArrayEquals(alice.id, req.from)
        assertEquals(1.toUByte(), req.fromDevice)

        val bundle = bob.store.publishBundleFor(alice.id)
        val sent = runBlocking { bob.client.sendBundle("127.0.0.1", alice.id, 1u, bundle) }
        assertEquals(RelayOutcomeRecord.Ack, sent)
        val resp = alice.log.next { it as? ClientEvent.BundleResponse }
        assertArrayEquals(bob.id, resp.from)
        assertArrayEquals(bundle, resp.bundle)
        // The bundle is usable: Alice can start a session from what came through the relay.
        alice.store.initiateSession(bob.id, resp.bundle)

        // Status: the version of the asking connection.
        runBlocking { alice.client.requestStatus("127.0.0.1") }
        val st = alice.log.next { it as? ClientEvent.Status }
        assertEquals(4.toUByte(), st.status.protocolVersion)
        assertEquals(32, st.status.binarySha256.size)
        assertTrue(st.status.crateVersion.isNotEmpty())

        // A request with a wrong proof is dropped by the relay.
        runBlocking { alice.client.requestBundle("127.0.0.1", bob.id, 1u, 0UL) }
        assertTrue(bob.log.none(600))
    }

    @Test
    fun aVersion3ClientAndStatusReportsVersion3() {
        val relay = startRelay()
        val carol = peer(relay, helloVersion = 3)
        val info = carol.client.relays().single()
        assertEquals(3.toUByte(), info.wireVersion)
        runBlocking { carol.client.requestStatus("127.0.0.1") }
        val st = carol.log.next { it as? ClientEvent.Status }
        assertEquals(3.toUByte(), st.status.protocolVersion)
        // A version 3 connection reaches device 1 only.
        val o = runBlocking { carol.client.sendSealed("127.0.0.1", ByteArray(33) { 5 }, 2u, ByteArray(3), 60u, ByteArray(0)) }
        assertEquals(RelayOutcomeRecord.NotAttempted, o)
    }

    /**
     * UnifiedPush registration through the bindings (docs/PROTOCOL.md 7.10a). The relay never answers a
     * REGISTER_PUSH, so what is observable here is the binding's contract and that the link survives the frames:
     * the relay handles one connection's frames in order, so the STATUS answer behind them proves it read them
     * without closing. What the relay stores and what it POSTs is covered by relay/src/up_e2e_tests.rs (a local
     * HTTPS endpoint with a test CA; this relay binary is a normal build and trusts only public CAs, so it would
     * refuse a local endpoint, which is the point of its address guard).
     */
    @Test
    fun aUnifiedPushEndpointIsRegisteredThroughTheBindings() {
        val relay = startRelay()
        val a = peer(relay)
        val host = "127.0.0.1"
        val endpoint = "https://ntfy.example.org/upAbCdEf?up=1"

        // The codec refuses what the relay would refuse for sure; nothing is cached or sent.
        for (bad in listOf("http://ntfy.example.org/up", "ntfy.example.org/up/abc", "https://ntfy.example.org/u p", "https://")) {
            assertThrows(PizziniException::class.java) { runBlocking { a.client.registerPushUnified(host, bad) } }
        }
        assertThrows(PizziniException::class.java) {
            runBlocking { a.client.registerPushUnified(host, "https://example.org/" + "a".repeat(600)) }
        }

        assertEquals(RelayOutcomeRecord.Ack, runBlocking { a.client.registerPushUnified(host, endpoint) })
        runBlocking { a.client.requestStatus(host) }
        a.log.next { it as? ClientEvent.Status }

        // The other kind replaces it, and the plain DEREGISTER_PUSH clears whichever is registered.
        val apnsToken = ByteArray(32) { (it + 1).toByte() }
        assertEquals(RelayOutcomeRecord.Ack, runBlocking { a.client.registerPush(host, apnsToken) })
        assertEquals(RelayOutcomeRecord.Ack, runBlocking { a.client.registerPushUnified(host, endpoint) })
        assertEquals(RelayOutcomeRecord.Ack, runBlocking { a.client.deregisterPush(host) })
        runBlocking { a.client.requestStatus(host) }
        a.log.next { it as? ClientEvent.Status }
        assertEquals(LinkStateRecord.Connected, a.client.relays().single().state)
    }

    /**
     * The relay reads each frame type up to its own limit and ends the connection of a client that sends more (relay
     * `max_frame_len`). The biggest legitimate frames the core can build must stay below those limits with room to
     * grow, so this builds them and sends them to a real relay: the biggest SEND (a first PreKey message to an account
     * with a post-quantum bundle, padded into the 262,144 byte bucket) and the BUNDLE_RESPONSE of a post-quantum
     * account. The bindings give no frame length, so it is computed as the sealed length plus the routing header
     * (type byte, two length prefixes at most, device byte, TTL, token), rounded up. A frame above a limit is a reason
     * to raise the relay's limit before it is rolled out, not to change this test. Seed deliveries and the HELLO of
     * version 5 (which only travels inside the post-quantum channel) are measured by client-core/tests/frame_sizes.rs;
     * the seed is exercised end to end in PizziniMessengerTest.
     */
    @Test
    fun theBiggestFramesStayBelowTheRelayLimitsAndKeepTheLink() {
        val relay = startRelay()
        val alice = peer(relay)
        val bob = peer(relay)
        val host = "127.0.0.1"
        // Header bytes of a routed frame: type, peer id with a 2 byte prefix, device, TTL, token with a 2 byte prefix.
        val routedHeader = 1 + (2 + 33) + 1 + 4 + (2 + 52)
        // Header bytes of an addressed frame: type, two peer ids with 2 byte prefixes, two device bytes.
        val addressedHeader = 1 + 2 * (2 + 33) + 2

        // BUNDLE_RESPONSE: the bundle of a post-quantum account, asked for with hashcash as a real first contact does.
        val r = runBlocking { alice.client.fanoutRequestBundle(bob.id, 1u) }
        assertEquals(SendVerdictRecord.Delivered, r.verdict)
        bob.log.next(60) { it as? ClientEvent.BundleRequest }
        val bundle = bob.store.publishBundleFor(alice.id)
        val bundleFrame = bundle.size + addressedHeader
        println("measured BUNDLE_RESPONSE frame: $bundleFrame bytes (relay limit 16384, aim at most 12288)")
        assertTrue("BUNDLE_RESPONSE of $bundleFrame bytes leaves too little room below the relay limit", bundleFrame <= 12_288)
        assertEquals(RelayOutcomeRecord.Ack, runBlocking { bob.client.sendBundle(host, alice.id, 1u, bundle) })
        val resp = alice.log.next { it as? ClientEvent.BundleResponse }
        assertArrayEquals(bundle, resp.bundle)
        alice.store.initiateSession(bob.id, resp.bundle)
        bob.store.registerPeer(alice.id)

        // SEND: the first message of a session (PreKey message with the Kyber ciphertext) filling the biggest bucket.
        val chain = Chain(8)
        register(bob, chain)
        val biggestPlaintext = ByteArray(262_144 - 4) { 'x'.code.toByte() }
        val msgId = ByteArray(16).also { rng.nextBytes(it) }
        val sealed = alice.store.sealSend(bob.id, msgId, biggestPlaintext)
        val sendFrame = sealed.size + routedHeader
        println("measured SEND frame: $sendFrame bytes (relay limit 278528, aim at most 274432)")
        assertTrue("SEND of $sendFrame bytes leaves too little room below the relay limit", sendFrame <= 274_432)
        // One byte more does not fit the bucket: the core refuses it, so this really is the biggest text.
        assertThrows(PizziniException::class.java) { alice.store.sealSend(bob.id, ByteArray(16).also { rng.nextBytes(it) }, ByteArray(biggestPlaintext.size + 1)) }
        val result = runBlocking { alice.client.fanoutSend(bob.id, 1u, sealed, 3600u, listOf(RelayToken(host, chain.token(1)))) }
        assertEquals(SendVerdictRecord.Delivered, result.verdict)
        val got = bob.log.next(60) { it as? ClientEvent.Send }
        assertArrayEquals(sealed, got.sealed)
        assertEquals(biggestPlaintext.size, bob.store.sealReceive(got.sealed).plaintext.size)

        // The link of both is still up and the relay still answers.
        runBlocking { alice.client.requestStatus(host) }
        alice.log.next { it as? ClientEvent.Status }
        assertEquals(LinkStateRecord.Connected, alice.client.relays().single().state)
        assertEquals(LinkStateRecord.Connected, bob.client.relays().single().state)
    }

    /** The same relay ends the link of a client whose frame is above the limit of its type: the check above can fail. */
    @Test
    fun aFrameAboveTheRelayLimitEndsTheLink() {
        val relay = startRelay()
        val alice = peer(relay)
        // 278,528 is the SEND limit including the type byte and the header, so this body is over it.
        runBlocking { alice.client.sendSealed("127.0.0.1", ByteArray(33) { 5 }, 1u, ByteArray(278_528), 60u, ByteArray(52)) }
        alice.log.next(30) { (it as? ClientEvent.StateChanged)?.takeIf { s -> s.state != LinkStateRecord.Connected && s.state != LinkStateRecord.Connecting } }
    }

    @Test
    fun reconnectsAfterTheRelayIsRestarted() {
        val relay = startRelay()
        val a = peer(relay)
        relay.process.destroyForcibly().waitFor()
        a.log.next { (it as? ClientEvent.StateChanged)?.takeIf { s -> s.state != LinkStateRecord.Connected && s.state != LinkStateRecord.Connecting } }
        // The same port again (the client keeps retrying with backoff).
        val bin = File(System.getProperty("pizzini.relay.bin")!!)
        val state = Files.createTempDirectory("pizzini-relay-state2").toFile()
        cleanup += { state.deleteRecursively() }
        val p = launchRelay(bin, relay.port, state)
        cleanup += { p.destroyForcibly().waitFor() }
        a.log.next(30) { (it as? ClientEvent.StateChanged)?.takeIf { s -> s.state == LinkStateRecord.Connected } }
        assertEquals(LinkStateRecord.Connected, a.client.relays().single().state)
    }

    @Test
    fun aListenerThatThrowsLosesThatEventAndNothingElse() {
        // Measured before the fix: an exception thrown by a Kotlin listener became a panic in the UniFFI
        // callback shim and ended the whole process (SIGABRT). Now it is a ListenerException on the Rust
        // side, the event is lost, the client carries on.
        val relay = startRelay()
        val seen = LinkedBlockingQueue<String>()
        // Counted before the event is published: the test thread reads `thrown` right after it took the event from
        // `seen`, and with the old order (publish, then count) a fast reader saw 1 (CI, 2026-12-03).
        val thrown = java.util.concurrent.atomic.AtomicInteger()
        val listener = object : ClientListener {
            override fun onEvent(event: ClientEvent) {
                val n = if (thrown.get() < 2) thrown.incrementAndGet() else 0
                seen.add(event.javaClass.simpleName)
                if (n > 0) throw IllegalStateException("listener bug $n")
            }
        }
        val store = PizziniStore.create()
        cleanup += { store.close() }
        val client = PizziniClient(
            store,
            ClientOptions(
                listOf(RelayDescriptorRecord("local", "127.0.0.1", relay.port.toUShort())),
                1u, 4u, ClientTransport.LOOPBACK, defaultClientTiming(),
            ),
            listener,
        )
        cleanup += { client.shutdown(); client.close() }
        client.connect()
        // StateChanged(Connecting) and StateChanged(Connected) both threw; the link is up regardless.
        assertEquals("StateChanged", seen.poll(20, TimeUnit.SECONDS))
        assertEquals("StateChanged", seen.poll(20, TimeUnit.SECONDS))
        assertEquals(2, thrown.get())
        runBlocking { assertEquals(RelayOutcomeRecord.Ack, client.requestStatus("127.0.0.1")) }
        assertEquals("Status", seen.poll(20, TimeUnit.SECONDS))
        assertEquals(LinkStateRecord.Connected, client.relays().single().state)
    }

    @Test
    fun stateless() {
        val fleet = trustedRelays()
        assertEquals(3, fleet.size)
        assertTrue(fleet.all { it.port == 7777.toUShort() && canonicalOnion(it.host) == it.host })
        assertNull(canonicalOnion("example.com"))
        assertEquals(SendVerdictRecord.Delivered, relayFanoutVerdict(listOf(RelayOutcomeRecord.Timeout, RelayOutcomeRecord.Ack)))
        assertTrue(relayFanoutVerdict(emptyList()) is SendVerdictRecord.Failed)
        val t = defaultClientTiming()
        assertEquals(30_000UL, t.coverIntervalMs)
        assertEquals(2_000UL, t.backoffFloorMs)
    }

    @Test
    fun theTorTransportIsUnsupportedWithoutArti() {
        assumeTrue("the Arti feature is built", System.getProperty("pizzini.arti") != "true")
        PizziniStore.create().use { store ->
            assertThrows(PizziniException.Unsupported::class.java) {
                PizziniClient(
                    store,
                    ClientOptions(emptyList(), 1u, 4u, ClientTransport.TOR, defaultClientTiming()),
                    object : ClientListener {
                        override fun onEvent(event: ClientEvent) {}
                    },
                )
            }
        }
    }
}
