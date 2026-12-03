package app.pizzini.android.engine

import app.pizzini.android.push.PushSink
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** The two relay calls push needs (UniFFI `PizziniMessenger.registerPushUnified` and `deregisterPush`); a fake in tests. */
interface PushRelayLink {
    /** REGISTER_PUSH kind 3 on every relay link; the core caches it and re-sends it after every reconnect. Returns links reached now. */
    suspend fun register(endpoint: String): Int

    /** DEREGISTER_PUSH on every relay link. Returns links that took it now. */
    suspend fun deregister(): Int
}

/**
 * Keeps the relays in step with the endpoint the user's distributor issued (docs/PROTOCOL.md 7.10a), the mirror of the iOS
 * `PushNotifications` registration:
 *
 *  - a desired endpoint is registered at once (the core caches it, so every later connect sends it again), and again every
 *    time the first relay comes online after none was, in case a link was rebuilt;
 *  - no endpoint (opt out, the distributor unregistered us) means DEREGISTER_PUSH, repeated until a relay link took it, because
 *    a phone that is offline when the user switches push off must still tell the relays later;
 *  - the endpoint goes to [link] and nowhere else; it is never logged and never put in an exception message.
 *
 * [onDeregistered] runs once a relay link took the DEREGISTER_PUSH.
 */
class PushRegistrar(
    private val link: PushRelayLink,
    private val scope: CoroutineScope,
    var onDeregistered: () -> Unit = {},
    private val online: () -> Int = { 0 },
) : PushSink {
    private val mutex = Mutex()

    private var want: String? = null
    private var haveWish = false
    private var needRegister = false
    private var needDeregister = false
    private var lastOnline = 0

    /** The desired state changed; applied in the background. */
    override fun desire(endpoint: String?) {
        synchronized(this) {
            want = endpoint
            haveWish = true
            needRegister = endpoint != null
            needDeregister = endpoint == null
        }
        scope.launch { sync(online()) }
    }

    /** True while a DEREGISTER_PUSH has not been taken by any relay yet. */
    val deregisterPending: Boolean get() = synchronized(this) { needDeregister }

    /** Called by the engine's loop with the number of relay links online. */
    suspend fun sync(onlineNow: Int) {
        mutex.withLock {
            val (ep, reg, dereg) = synchronized(this) {
                val risen = onlineNow > 0 && lastOnline == 0
                lastOnline = onlineNow
                if (risen && want != null) needRegister = true
                Triple(want, needRegister, needDeregister)
            }
            if (!haveWish) return
            if (reg && ep != null) {
                try {
                    link.register(ep)
                    synchronized(this) { if (want == ep) needRegister = false }
                } catch (e: Exception) {
                    // The endpoint is not in the message: the core refused it (not a valid URL) or the runtime is gone. Try later.
                }
            } else if (dereg && onlineNow > 0) {
                val n = try {
                    link.deregister()
                } catch (e: Exception) {
                    0
                }
                if (n > 0) {
                    val done = synchronized(this) {
                        if (want == null) {
                            needDeregister = false
                            true
                        } else {
                            false
                        }
                    }
                    if (done) onDeregistered()
                }
            }
        }
    }
}
