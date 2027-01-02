package app.pizzini.android.push

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** A distributor app on this phone (ntfy, NextPush, Sunup, ...). */
data class Distributor(val pkg: String, val label: String)

/** The Android side of the protocol: who is installed, and the three intents the app sends. */
interface DistributorBus {
    fun distributors(): List<Distributor>
    fun register(distributor: String, token: String)
    fun unregister(distributor: String, token: String)
    fun ack(distributor: String, token: String, id: String)
}

/** Where [PushController] keeps its state (the sealed storage in the app, memory in tests). */
interface PushStore {
    fun load(): PushState
    fun save(state: PushState)
}

/** The relay side: the engine registers (or forgets) the endpoint with every relay over Tor. */
interface PushSink {
    /** [endpoint] null: the relays must forget this device's registration. */
    fun desire(endpoint: String?)
}

enum class PushStatus {
    /** Push is off. */
    OFF,

    /** On, but no distributor app is installed. */
    NO_DISTRIBUTOR,

    /** On, at least one distributor is installed and the user has not chosen one. */
    CHOOSE,

    /** Registered with the distributor, the endpoint has not arrived yet. */
    WAITING,

    /** The relays have been given an endpoint. */
    ACTIVE,

    /** The distributor said it cannot register us. */
    FAILED,

    /** The distributor removed our registration, or was uninstalled. */
    REMOVED,
}

data class PushUi(
    val status: PushStatus = PushStatus.OFF,
    val distributors: List<Distributor> = emptyList(),
    val chosen: String? = null,
)

/**
 * The state machine of push. It knows nothing of Android classes: [bus] talks to the distributor, [sink] to the relays, [store]
 * to the sealed storage. Every method is safe to call from any thread, one at a time (a lock), and writes the new state before
 * it returns. The rules:
 *
 *  - Every message from a distributor carries our [PushState.token]; one without it, or with a wrong one, is ignored. The token
 *    is the only thing that proves the sender is the distributor we registered with.
 *  - No distributor is ever registered with on its own, not even when only one is installed: it is another app that learns when
 *    messages arrive, so the user names it ([choose]) first.
 *  - Exactly one distributor at a time. Switching sends UNREGISTER to the old one and registers with the new one under a new token.
 *  - A new endpoint is handed to [sink] (REGISTER_PUSH on every relay); losing it, or switching push off, hands null (DEREGISTER).
 *  - The endpoint and the token are never returned to the UI and never put in an exception message.
 */
class PushController(
    private val store: PushStore,
    private val bus: DistributorBus,
    private val sink: PushSink,
    private val newToken: () -> String = ::randomToken,
) {
    private val lock = Any()
    private var state: PushState = store.load()
    private var failed = false
    private var removed = false
    private var forgetLatch: CountDownLatch? = null
    private val _ui = MutableStateFlow(compute())
    val ui: StateFlow<PushUi> = _ui.asStateFlow()

    /** The endpoint the relays should hold, for the engine that starts after this controller. */
    val endpoint: String? get() = synchronized(lock) { state.endpoint }

    val pendingDeregister: Boolean get() = synchronized(lock) { state.pendingDeregister }

    /** App start (and after the engine exists): look at what is installed, ask the distributor again, tell the relays. */
    fun start() = synchronized(lock) {
        if (state.pendingDeregister && state.endpoint == null) sink.desire(null)
        if (!state.enabled) return@synchronized publish()
        val installed = bus.distributors()
        val d = state.distributor
        if (d != null && installed.none { it.pkg == d }) {
            // Uninstalled: nothing will ever answer again.
            forget(removed = true)
        } else if (d != null) {
            // Same token again: the distributor answers with the current endpoint, which also catches a changed one.
            state.token?.let { bus.register(d, it) }
            state.endpoint?.let { sink.desire(it) }
        }
        publish()
    }

    /** The user switched push on. */
    fun enable() = synchronized(lock) {
        state = state.copy(enabled = true)
        failed = false
        removed = false
        save()
        registerAgain()
        publish()
    }

    /** The user chose [pkg] (one of [PushUi.distributors]). */
    fun choose(pkg: String) = synchronized(lock) {
        if (!state.enabled) return@synchronized
        if (bus.distributors().none { it.pkg == pkg }) return@synchronized
        if (state.distributor == pkg && state.token != null) return@synchronized
        dropRegistration()
        failed = false
        removed = false
        registerWith(pkg)
        publish()
    }

    /** The user switched push off: unregister at the distributor, make the relays forget the endpoint. */
    fun disable() = synchronized(lock) {
        dropRegistration()
        state = state.copy(enabled = false, distributor = null)
        failed = false
        removed = false
        save()
        publish()
    }

    /**
     * [disable] for the duress wipe: returns once the relays acknowledged the DEREGISTER_PUSH (see [relaysForgot]), or after
     * [timeoutMillis]. The wipe must never hang on the network, so a timeout is not an error; the caller goes on either way.
     * Waiting matters because the offline hold that follows cuts the connections, and a frame still queued would never leave.
     * @return true when the relays confirmed, or when there was nothing to tell them.
     */
    fun disableAndAwaitRelays(timeoutMillis: Long): Boolean {
        // A fresh latch per call, dropped after use, so a late acknowledgement of an earlier call cannot release a later wait.
        val latch = CountDownLatch(1)
        val waiting = synchronized(lock) {
            forgetLatch = latch
            disable()
            state.pendingDeregister
        }
        try {
            return !waiting || latch.await(timeoutMillis, TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            return false
        } finally {
            synchronized(lock) { if (forgetLatch === latch) forgetLatch = null }
        }
    }

    /** The user pressed "Try again" after a failure or a removal. */
    fun retry() = synchronized(lock) {
        if (!state.enabled) return@synchronized
        val d = state.distributor
        failed = false
        removed = false
        dropRegistration()
        if (d != null && bus.distributors().any { it.pkg == d }) registerWith(d)
        publish()
    }

    /** The relays acknowledged the DEREGISTER_PUSH: nothing is left to do. */
    fun relaysForgot() = synchronized(lock) {
        forgetLatch?.countDown()
        if (state.pendingDeregister && state.endpoint == null) {
            state = state.copy(pendingDeregister = false)
            save()
        }
    }

    // ───── what the distributor sends (the receiver calls these) ─────

    /** NEW_ENDPOINT. [sender]: the package that sent the broadcast, when Android tells (14 and later). */
    fun onNewEndpoint(token: String?, endpoint: String?, id: String?, sender: String?) = synchronized(lock) {
        if (!ours(token, sender)) return@synchronized
        id?.let { bus.ack(state.distributor!!, state.token!!, it) }
        if (endpoint == null || !plausible(endpoint)) return@synchronized
        failed = false
        removed = false
        if (endpoint != state.endpoint) {
            state = state.copy(endpoint = endpoint, pendingDeregister = false)
            save()
            sink.desire(endpoint)
        }
        publish()
    }

    fun onRegistrationFailed(token: String?, sender: String?) = synchronized(lock) {
        if (!ours(token, sender)) return@synchronized
        // A failure for a token that already has an endpoint is late news about an older attempt (spec).
        if (state.endpoint != null) return@synchronized
        failed = true
        // The next attempt uses a new token (spec).
        state = state.copy(token = null)
        save()
        publish()
    }

    /** UNREGISTERED: the distributor dropped us (connection deleted, user switched distributor, ...). */
    fun onUnregistered(token: String?, sender: String?) = synchronized(lock) {
        if (!ours(token, sender)) return@synchronized
        forget(removed = true)
        publish()
    }

    /**
     * MESSAGE: the relay sent a wake-up. Returns true when a wake-up sync should run. The body is never read (it is the
     * constant `wake` from the relay, and anything else must not matter).
     */
    fun onMessage(token: String?, id: String?, sender: String?): Boolean = synchronized(lock) {
        if (!ours(token, sender)) return@synchronized false
        id?.let { bus.ack(state.distributor!!, state.token!!, it) }
        // A wake-up while we hold no endpoint is stale (we switched push off); there is nothing to fetch for it.
        state.enabled && state.endpoint != null
    }

    // ───── internals ─────

    private fun ours(token: String?, sender: String?): Boolean {
        val t = state.token ?: return false
        val d = state.distributor ?: return false
        if (!state.enabled || token == null || !constantTimeEquals(t, token)) return false
        // On Android 14 and later the system names the sender of a broadcast: it must be the distributor we registered with.
        if (sender != null && sender != d) return false
        return true
    }

    /** Register with the distributor the user chose earlier, if that has not happened yet. Never picks one. */
    private fun registerAgain() {
        val d = state.distributor ?: return
        if (state.enabled && state.token == null && bus.distributors().any { it.pkg == d }) registerWith(d)
    }

    private fun registerWith(pkg: String) {
        val token = newToken()
        state = state.copy(enabled = true, distributor = pkg, token = token, endpoint = null)
        save()
        bus.register(pkg, token)
    }

    /** Unregister at the distributor and tell the relays; the registration is gone from our state afterwards. */
    private fun dropRegistration() {
        val d = state.distributor
        val t = state.token
        if (d != null && t != null) bus.unregister(d, t)
        val had = state.endpoint != null
        state = state.copy(token = null, endpoint = null, pendingDeregister = state.pendingDeregister || had)
        save()
        if (had || state.pendingDeregister) sink.desire(null)
    }

    private fun forget(removed: Boolean) {
        val had = state.endpoint != null
        state = state.copy(token = null, endpoint = null, distributor = if (removed) null else state.distributor, pendingDeregister = state.pendingDeregister || had)
        this.removed = removed
        save()
        if (had || state.pendingDeregister) sink.desire(null)
    }

    private fun save() = store.save(state)

    private fun publish() {
        _ui.value = compute()
    }

    private fun compute(): PushUi {
        val installed = bus.distributors()
        val s = state
        val status = when {
            !s.enabled -> PushStatus.OFF
            installed.isEmpty() -> PushStatus.NO_DISTRIBUTOR
            failed -> PushStatus.FAILED
            removed && s.distributor == null -> PushStatus.REMOVED
            s.distributor == null -> PushStatus.CHOOSE
            s.endpoint != null -> PushStatus.ACTIVE
            s.token == null -> PushStatus.FAILED
            else -> PushStatus.WAITING
        }
        return PushUi(status, installed, s.distributor)
    }

    companion object {
        private val random = SecureRandom()

        fun randomToken(): String {
            val b = ByteArray(UnifiedPushProtocol.TOKEN_BYTES)
            random.nextBytes(b)
            return b.joinToString("") { "%02x".format(it) }
        }

        /** What the relay will accept at most (docs/PROTOCOL.md 7.10a); the relay checks the rest, and so does the Rust core. */
        fun plausible(endpoint: String): Boolean =
            endpoint.length in 12..UnifiedPushProtocol.MAX_ENDPOINT_BYTES &&
                endpoint.startsWith("https://") &&
                endpoint.all { it.code in 0x21..0x7e }

        private fun constantTimeEquals(a: String, b: String): Boolean {
            val x = a.toByteArray()
            val y = b.toByteArray()
            var r = x.size xor y.size
            for (i in 0 until minOf(x.size, y.size)) r = r or (x[i].toInt() xor y[i].toInt())
            return r == 0
        }
    }
}
