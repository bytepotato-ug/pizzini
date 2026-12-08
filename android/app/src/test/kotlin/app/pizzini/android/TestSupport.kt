package app.pizzini.android

import app.pizzini.android.security.KeyProtection
import app.pizzini.android.security.KeyWrapper
import app.pizzini.android.security.SealException
import app.pizzini.android.security.Sealer
import java.io.File
import java.net.ServerSocket
import java.nio.file.Files
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/** A key wrapper for JVM tests: AES-GCM under a key held in memory (the app uses the Android Keystore). */
class PlainKeyWrapper(private val kek: ByteArray = Sealer.randomKey()) : KeyWrapper {
    private val sealer = Sealer(kek)
    var destroyed = false
        private set

    override fun wrap(key: ByteArray): ByteArray = sealer.seal(key, "test-wrap".toByteArray())
    override fun unwrap(wrapped: ByteArray): ByteArray {
        if (destroyed) throw SealException("destroyed")
        return sealer.open(wrapped, "test-wrap".toByteArray())
    }

    override fun protection() = KeyProtection.SOFTWARE
    override fun destroy() {
        destroyed = true
    }
}

fun tempDir(prefix: String = "pizzini-app-test"): File = Files.createTempDirectory(prefix).toFile().also { it.deleteOnExit() }

fun hexOf(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

/** Poll [what] until it returns non-null, or fail with [message] after [seconds]. */
fun <T : Any> await(message: String, seconds: Long = 60, what: () -> T?): T {
    val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds)
    while (System.nanoTime() < deadline) {
        what()?.let { return it }
        Thread.sleep(25)
    }
    throw AssertionError("timed out after $seconds s: $message")
}

/** A real `pizzini-relay` process on a loopback port (built by `:core:buildRust`), killed by [close]. */
class LoopbackRelay : AutoCloseable {
    val port: Int
    private val process: Process
    /** Every line the relay printed (with PIZZINI_RELAY_DIAG=1 the routing decisions), for a test that wants to look. */
    val log = java.util.concurrent.ConcurrentLinkedQueue<String>()
    private val state = Files.createTempDirectory("pizzini-relay-state").toFile()

    init {
        val bin = File(System.getProperty("pizzini.relay.bin") ?: error("pizzini.relay.bin not set"))
        check(bin.exists()) { "relay binary missing: $bin" }
        var started: Pair<Int, Process>? = null
        repeat(5) {
            if (started != null) return@repeat
            val p = ServerSocket(0).use { it.localPort }
            val pb = ProcessBuilder(listOf(bin.absolutePath))
            pb.redirectErrorStream(true)
            pb.environment()["PIZZINI_RELAY_DIAG"] = System.getenv("PIZZINI_RELAY_DIAG") ?: "0"
            pb.environment()["PIZZINI_RELAY_BIND"] = "127.0.0.1:$p"
            pb.environment()["PIZZINI_RELAY_HEALTH_BIND"] = "off"
            pb.environment()["PIZZINI_RELAY_STATE_DIR"] = state.absolutePath
            val proc = pb.start()
            val lines = LinkedBlockingQueue<String>()
            Thread {
                proc.inputStream.bufferedReader().forEachLine { lines.add(it); if (log.size < 20_000) log.add("+" + (System.nanoTime() / 1_000_000 % 1_000_000) + "ms " + it) }
                lines.add("<eof>")
            }.apply { isDaemon = true }.start()
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
            while (System.nanoTime() < deadline && started == null) {
                val l = lines.poll(200, TimeUnit.MILLISECONDS) ?: continue
                if (l.contains(" listening on ")) started = p to proc
                if (l == "<eof>") break
            }
            if (started == null) proc.destroyForcibly().waitFor()
        }
        val s = started ?: error("relay did not start listening")
        port = s.first
        process = s.second
    }

    override fun close() {
        process.destroyForcibly().waitFor()
        state.deleteRecursively()
    }
}
