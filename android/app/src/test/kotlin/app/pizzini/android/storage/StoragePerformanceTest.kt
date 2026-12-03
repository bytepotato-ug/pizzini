package app.pizzini.android.storage

import app.pizzini.android.LoopbackRelay
import app.pizzini.android.await
import app.pizzini.android.engine.NoTor
import app.pizzini.android.engine.PizziniEngine
import app.pizzini.android.security.KeyProtection
import app.pizzini.android.trust.TransparencyLog
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.util.Random

/**
 * Numbers for docs/ANDROID.md 3.6 (stage 3 open risk (c)): how long the app takes to start on a database with 10,000
 * messages in 50 chats, how long the one time import takes, and what a commit costs for one received message when its
 * conversation is 100, 2,000 or 8,000 rows long. The JVM on a workstation, not a phone: compare the figures with each
 * other, not with a device. Results are printed and written to `build/perf/storage.txt`.
 */
class StoragePerformanceTest {
    private val cleanup = mutableListOf<() -> Unit>()
    private val report = StringBuilder()

    @After
    fun tearDown() {
        cleanup.asReversed().forEach { runCatching { it() } }
        val out = File(System.getProperty("pizzini.perf.out") ?: "build/perf").also { it.mkdirs() }
        File(out, "storage-${System.nanoTime()}.txt").writeText(report.toString())
    }

    private fun say(line: String) {
        println("PERF $line")
        report.appendLine(line)
    }

    /** A rows blob (ROWS_V1 of `ffi-uniffi/src/persist.rs`) of [n] plain text rows, half of them from the peer. */
    private fun rowsBlob(n: Int, seed: Long, firstSecond: Double = 1_700_000_000.0): ByteArray {
        val rnd = Random(seed)
        val bos = ByteArrayOutputStream()
        val o = DataOutputStream(bos)
        fun bytes(b: ByteArray) { o.writeInt(b.size); o.write(b) }
        o.writeByte(0x31)
        o.writeInt(n)
        for (i in 0 until n) {
            val id = ByteArray(16).also(rnd::nextBytes)
            bytes(id.joinToString("") { "%02x".format(it) }.toByteArray())
            o.writeByte(if (i % 2 == 0) 1 else 0) // side
            o.writeByte(0) // text
            bytes("message number $i, a sentence of typical length for a chat message ${rnd.nextInt()}".toByteArray())
            o.writeLong(java.lang.Double.doubleToLongBits(firstSecond + i * 7.0))
            o.writeByte(1); bytes(ByteArray(16).also(rnd::nextBytes)) // message id
            o.writeByte(0) // no attachment
            o.writeByte(0); o.writeByte(0); o.writeByte(0) // sender, group message id, reply to
            o.writeByte(0); o.writeByte(0) // edited, deleted
            o.writeInt(0) // reactions
            o.writeByte(0) // ref id
            o.writeByte(0) // read at
        }
        return bos.toByteArray()
    }

    /** The install of [LegacyInstall] with the chat of its contact grown to [bobRows] rows and [others] more chats of [perOther] rows. */
    private fun inflate(dir: File, wrapper: app.pizzini.android.PlainKeyWrapper, bobRows: Int, others: Int, perOther: Int) {
        val files = SealedFileStorage(dir, wrapper)
        val bob = files.loadContacts().single()
        files.saveState(LegacyNames.rowsName(bob.identity), rowsBlob(bobRows, 1))
        val rnd = Random(2)
        val fakes = List(others) { i ->
            StoredContact(
                ByteArray(33).also { rnd.nextBytes(it); it[0] = 5 }, "Contact $i", 1_700_000_000_000L, 0L, false, false,
                ByteArray(0), ByteArray(0), null, null, 604800,
            )
        }
        files.saveContacts(listOf(bob) + fakes)
        for ((i, f) in fakes.withIndex()) files.saveState(LegacyNames.rowsName(f.identity), rowsBlob(perOther, 10L + i))
    }

    private fun median(xs: List<Long>) = xs.sorted()[xs.size / 2]

    @Test
    fun startAndImportWithTenThousandMessagesInFiftyChats() {
        val install = StorageMigrationTest.installOnce
        // 50 chats: the real contact with 200 rows and 49 more with 200 each = 9,800, plus the 2 chats of the fixture's group and photo.
        val dir = install.copy()
        inflate(dir, install.wrapper, bobRows = 200, others = 49, perOther = 200)
        val t0 = System.nanoTime()
        val opened = StorageOpener.open(dir, install.wrapper)
        val importMs = (System.nanoTime() - t0) / 1_000_000
        assertEquals(opened.importError, StorageMode.DATABASE, opened.mode)
        val counts = opened.storage.database!!.storedCounts()
        say("import of ${counts.messages} messages in ${counts.conversations} conversations (open, read, import, copy, reopen, verify): $importMs ms")
        assertTrue(counts.messages >= 9_800u)

        val starts = mutableListOf<Long>()
        var last: PizziniEngine? = null
        repeat(5) {
            val o = if (it == 0) opened else StorageOpener.open(dir, install.wrapper)
            val s = System.nanoTime()
            val store = PizziniEngine.restoreIdentity(o.storage)
            val engine = PizziniEngine(store, o.storage, NoTor, TransparencyLog.EMPTY, KeyProtection.SOFTWARE, engineOptions(1))
            starts += (System.nanoTime() - s) / 1_000_000
            last?.close()
            last = engine
            if (o.cleanupPending) o.finishMigration()
        }
        cleanup += { last?.close() }
        say("app start (messenger loads the database, engine builds 50 chats), 5 runs after the import: ${starts.joinToString(", ")} ms, median ${median(starts)} ms")
        assertEquals(50, last!!.contacts.value.size)
    }

    @Test
    fun theCostOfOneCommitForOneReceivedMessageByConversationSize() {
        val install = StorageMigrationTest.installOnce
        for (n in listOf(100, 2_000, 8_000)) {
            LoopbackRelay().use { relay ->
                // A pair made by the interim engine (so the files are in the old format), one text each way, Alice stopped.
                val dir = app.pizzini.android.tempDir("pizzini-perf")
                val wrapper = app.pizzini.android.PlainKeyWrapper()
                val oldAlice = Nodes.legacy(dir, wrapper, fresh = true, cleanup = cleanup, port = relay.port)
                val bob = Nodes.open(relay.port, cleanup = cleanup)
                Nodes.pair(oldAlice, bob, "Bob", "Alice")
                Nodes.send(oldAlice, bob.id, "hello")
                await("hello arrives") { Nodes.msg(bob, oldAlice.id, "hello") }
                Nodes.send(bob, oldAlice.id, "hello back")
                await("hello back arrives") { Nodes.msg(oldAlice, bob.id, "hello back") }
                oldAlice.engine.stop()
                oldAlice.engine.close()
                // The chat with Bob grows to n rows in the old files, then the app is updated and starts on the database.
                inflate(dir, wrapper, bobRows = n, others = 0, perOther = 0)
                val alice = Nodes.open(relay.port, dir, wrapper, fresh = false, cleanup = cleanup)
                assertEquals(alice.opened.importError, StorageMode.DATABASE, alice.opened.mode)
                if (alice.opened.cleanupPending) alice.opened.finishMigration()
                val a = alice.id
                val b = bob.id
                await("Alice's session with Bob after the update") { alice.engine.contacts.value.firstOrNull { it.idHex == b && it.sessionReady } }
                // Warm up (the first messages also do the chain bookkeeping), then count.
                Nodes.send(bob, a, "warm up $n")
                await("warm up arrives") { Nodes.msg(alice, b, "warm up $n") }
                val stats = alice.engine.flushStats
                val rb = alice.engine.rebuildStats
                val c0 = stats.count
                val t0 = stats.totalNanos
                val rc0 = rb.count
                val rt0 = rb.totalNanos
                val messages = 12
                for (i in 1..messages) {
                    Nodes.send(bob, a, "measured $n/$i")
                    await("message $i arrives") { Nodes.msg(alice, b, "measured $n/$i") }
                }
                // Let the events of the last message settle (the flushes after it belong to it).
                Thread.sleep(500)
                val commits = stats.count - c0
                val ms = (stats.totalNanos - t0) / 1_000_000.0
                val rms = (rb.totalNanos - rt0) / 1_000_000.0
                say(
                    "conversation of $n rows, $messages received messages: the engine's flush (core commit + app blob) ${"%.1f".format(ms / messages)} ms per message " +
                        "($commits flushes), showing the conversation (rows from the core, mapped) ${"%.1f".format(rms / messages)} ms per message (${rb.count - rc0} rebuilds)",
                )
                alice.engine.close()
                bob.engine.close()
            }
        }
    }
}
