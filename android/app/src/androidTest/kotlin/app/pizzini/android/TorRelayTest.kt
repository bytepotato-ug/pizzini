package app.pizzini.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.pizzini.android.engine.AddResult
import app.pizzini.android.engine.ArtiRuntime
import app.pizzini.android.engine.ChatRow
import app.pizzini.android.engine.EngineOptions
import app.pizzini.android.engine.MessageState
import app.pizzini.android.engine.PizziniEngine
import app.pizzini.android.engine.SendResultUi
import app.pizzini.android.security.KeyProtection
import app.pizzini.android.storage.StorageOpener
import app.pizzini.android.trust.TransparencyLog
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.IOException
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger

/**
 * The real network: Arti bootstraps on the device or emulator, the app dials the production relay onions, asks for their
 * status, and two engines in this process talk through those relays. Needs a network that can reach Tor; each test prints
 * what it measured to logcat (tag PizziniTest).
 */
@RunWith(AndroidJUnit4::class)
class TorRelayTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val cleanup = mutableListOf<() -> Unit>()

    @After
    fun tearDown() {
        cleanup.asReversed().forEach { runCatching { it() } }
    }

    private fun trust(): TransparencyLog {
        fun asset(n: String) = context.assets.open("trust/$n").use { it.readBytes().toString(Charsets.UTF_8) }
        return TransparencyLog.build(asset("transparency-log.ndjson"), asset("operator-key.pub.pem"), asset("operator-key-slh-dsa.pub.pem"))
    }

    private fun freshTor(): SharedTor {
        val base = File(context.cacheDir, "tor-test").also { it.deleteRecursively(); it.mkdirs() }
        val tor = SharedTor(ArtiRuntime(File(base, "state"), File(base, "cache"), File(base, "s")))
        cleanup += { tor.reallyStop() }
        return tor
    }

    private fun engine(tor: SharedTor, log: TransparencyLog, name: String): PizziniEngine {
        val dir = File(context.cacheDir, "tor-test-$name").also { it.deleteRecursively() }
        cleanup += { dir.deleteRecursively() }
        // The database of stage 3 (SQLCipher on this device), as the app runs now.
        val storage = StorageOpener.open(dir, MemoryKeyWrapper()).storage
        val store = PizziniEngine.createIdentity(storage)
        val e = PizziniEngine(store, storage, tor, log, KeyProtection.SOFTWARE, EngineOptions())
        cleanup += { e.close() }
        return e
    }

    @Test
    fun torBootstrapsAndAProductionRelayAnswersWithABinaryTheLogKnows() {
        val log = trust()
        assertTrue("the bundled transparency log has verified entries", log.verifiedCount > 0)
        assertEquals(0, log.rejectedCount)
        val tor = freshTor()
        val e = engine(tor, log, "status")
        e.start()
        val (_, torSeconds) = awaitTimed("Tor 100 percent", 600) { e.connection.value.takeIf { it.torReady && it.torPercent >= 100 } }
        note("TIMING tor bootstrap to 100 percent: %.1f s".format(torSeconds))
        val (online, relaySeconds) = awaitTimed("one relay connected", 600) { e.connection.value.takeIf { it.relaysOnline >= 1 } }
        note("TIMING first production relay connected after tor ready: %.1f s (relays online ${online.relaysOnline} of ${online.relaysTotal})".format(relaySeconds))
        val (reports, statusSeconds) = awaitTimed("relay status answer", 600) { e.relayReports.value.takeIf { it.isNotEmpty() } }
        note("TIMING first STATUS answer after relay connected: %.1f s".format(statusSeconds))
        for (r in reports) note("relay ${r.host.take(12)}... crate ${r.crateVersion} git ${r.gitSha.take(8)} sha256 ${r.binarySha256Hex.take(16)}... in log: ${r.inTransparencyLog}")
        assertTrue("a production relay's binary is in the signed transparency log", reports.any { it.inTransparencyLog })
    }

    @Test
    fun twoEnginesExchangeAMessageThroughTheProductionRelaysOverTor() {
        // Count every java.net.Socket this process creates: the app's own code must open none (docs/ANDROID-APP.md).
        val sockets = AtomicInteger()
        try {
            Socket.setSocketImplFactory {
                sockets.incrementAndGet()
                throw IOException("the app must not open sockets of its own")
            }
        } catch (e: Exception) {
            note("socket factory could not be installed: $e")
        }
        val log = trust()
        val tor = freshTor()
        val a = engine(tor, log, "a")
        val b = engine(tor, log, "b")
        val t0 = System.nanoTime()
        a.start()
        b.start()
        awaitTimed("A online", 900) { a.connection.value.takeIf { it.relaysOnline >= 1 } }
        awaitTimed("B online", 900) { b.connection.value.takeIf { it.relaysOnline >= 1 } }
        awaitTimed("A relay status", 300) { a.relayReports.value.takeIf { it.isNotEmpty() } }
        awaitTimed("B relay status", 300) { b.relayReports.value.takeIf { it.isNotEmpty() } }
        note("TIMING both engines online with a status answer: %.1f s after start".format((System.nanoTime() - t0) / 1e9))

        val aId = a.ownCardText().removePrefix("pizzini1://").substringBefore('@')
        val bId = b.ownCardText().removePrefix("pizzini1://").substringBefore('@')
        val t1 = System.nanoTime()
        assertEquals(AddResult.Added(aId), runBlocking { b.addContact(a.ownCardText(), "A") })
        assertEquals(AddResult.Added(bId), runBlocking { a.addContact(b.ownCardText(), "B") })
        awaitTimed("A session", 600) { a.contacts.value.singleOrNull { it.sessionReady } }
        awaitTimed("B session", 600) { b.contacts.value.singleOrNull { it.sessionReady } }
        note("TIMING first contact (cards both ways, sessions on both sides): %.1f s".format((System.nanoTime() - t1) / 1e9))

        val t2 = System.nanoTime()
        val sent = runBlocking { a.sendText(bId, "hello over tor") }
        assertTrue(sent == SendResultUi.Sent || sent == SendResultUi.Queued)
        awaitTimed("B received", 600) { b.chat(aId).value.filterIsInstance<ChatRow.Message>().singleOrNull { it.text == "hello over tor" } }
        note("TIMING text A to B received: %.1f s (send result $sent)".format((System.nanoTime() - t2) / 1e9))
        awaitTimed("A sees delivered", 600) { a.chat(bId).value.filterIsInstance<ChatRow.Message>().singleOrNull { it.state == MessageState.DELIVERED } }
        note("TIMING delivery confirmation back at A: %.1f s after the send".format((System.nanoTime() - t2) / 1e9))

        val t3 = System.nanoTime()
        assertEquals(SendResultUi.Sent, runBlocking { b.sendText(aId, "and back") })
        awaitTimed("A received", 600) { a.chat(bId).value.filterIsInstance<ChatRow.Message>().singleOrNull { !it.outgoing && it.text == "and back" } }
        note("TIMING text B to A received: %.1f s".format((System.nanoTime() - t3) / 1e9))
        assertEquals("the app's own code opened no java.net.Socket", 0, sockets.get())
    }
}
