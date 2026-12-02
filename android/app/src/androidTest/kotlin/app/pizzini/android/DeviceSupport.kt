package app.pizzini.android

import android.util.Log
import app.pizzini.android.engine.TorRuntime
import app.pizzini.android.engine.TorState
import app.pizzini.android.security.KeyProtection
import app.pizzini.android.security.KeyWrapper
import app.pizzini.android.security.Sealer
import java.util.concurrent.TimeUnit

const val TAG = "PizziniTest"

fun note(message: String) {
    Log.i(TAG, message)
}

/** Poll [what] until non-null, or fail with [message] after [seconds]. Returns the value and the seconds it took. */
fun <T : Any> awaitTimed(message: String, seconds: Long, what: () -> T?): Pair<T, Double> {
    val start = System.nanoTime()
    val deadline = start + TimeUnit.SECONDS.toNanos(seconds)
    while (System.nanoTime() < deadline) {
        what()?.let { return it to (System.nanoTime() - start) / 1e9 }
        Thread.sleep(100)
    }
    throw AssertionError("timed out after $seconds s: $message")
}

/** AES-GCM wrapper with a key held in memory, for the tests that must not depend on the device Keystore. */
class MemoryKeyWrapper : KeyWrapper {
    private val sealer = Sealer(Sealer.randomKey())
    override fun wrap(key: ByteArray) = sealer.seal(key, byteArrayOf(1))
    override fun unwrap(wrapped: ByteArray) = sealer.open(wrapped, byteArrayOf(1))
    override fun protection() = KeyProtection.SOFTWARE
    override fun destroy() = Unit
}

/** One Arti shared by several engines of a test process: the first start boots it, `stop` of an engine leaves it running. */
class SharedTor(private val delegate: TorRuntime) : TorRuntime {
    private var started = false
    override fun start() = synchronized(this) {
        if (!started) delegate.start()
        started = true
    }

    override fun status(): TorState = delegate.status()
    override fun retireCircuits() = delegate.retireCircuits()
    override fun stop() = Unit
    fun reallyStop() = delegate.stop()
}
