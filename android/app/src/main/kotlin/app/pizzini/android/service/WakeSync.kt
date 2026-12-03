package app.pizzini.android.service

import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** What a wake-up sync needs from the engine; the app's adapter is in [app.pizzini.android.AppGraph], tests use a fake. */
interface SyncPort {
    /** Relay links online (0 while Tor or the links are still coming up). */
    val relaysOnline: StateFlow<Int>

    /** A message arrived (conversation id, never shown to the user). */
    val incoming: SharedFlow<String>

    /** Start Tor and the links and keep them up until [release]. */
    fun acquire()

    /** Wait until every received message is persisted and acknowledged to its relay (at most [maxMillis]). */
    suspend fun settle(maxMillis: Long)

    /** Let the engine stop again when nothing else needs it. */
    fun release()
}

/** Posts the content free notification. No parameter can carry a sender, a text or a conversation. */
fun interface WakeNotifier {
    fun newMessage()
}

/** The bounds of one sync. A high priority push gives the app only a short time in the background, so everything has a ceiling. */
data class WakeLimits(
    /** Longest wait for the first relay link (Tor bootstrap included). */
    val connectMillis: Long = 75_000,
    /** After a link is up, this long without a new message ends the sync. */
    val quietMillis: Long = 8_000,
    /** Ceiling for the whole sync, connecting included. */
    val totalMillis: Long = 110_000,
    /** Longest wait for the ACKs at the end. */
    val settleMillis: Long = 10_000,
)

enum class WakeResult {
    /** At least one message arrived and was persisted and acknowledged. */
    FETCHED,

    /** Connected, and nothing was waiting any more. */
    NOTHING,

    /** No relay link came up in time; the message waits at the relay, the notification says so. */
    UNREACHABLE,
}

/**
 * The wake-up path (docs/PROTOCOL.md 10.1): connect over Tor, fetch, disconnect. The relay's wake-up carries no data, so there is
 * nothing to read from it; this function only decides how long to stay connected.
 *
 *  - Everything is bounded by [WakeLimits]; the engine is always released, also on cancellation.
 *  - The engine persists a message before it acknowledges it; before releasing, [SyncPort.settle] waits for the ACKs, so a message
 *    is never left unacknowledged by the sync's own disconnect.
 *  - The notification is the generic one: "New message", no sender, no text. It is posted when a message arrived, and also when no
 *    relay could be reached (the wake-up itself says a message is waiting). It is not posted when we connected and found nothing.
 */
suspend fun wakeSync(port: SyncPort, notifier: WakeNotifier, limits: WakeLimits = WakeLimits()): WakeResult {
    var received = 0
    var connected = false
    port.acquire()
    try {
        withTimeoutOrNull(limits.totalMillis) {
            coroutineScope {
                val collector = launch(start = CoroutineStart.UNDISPATCHED) { port.incoming.collect { received++ } }
                connected = withTimeoutOrNull(limits.connectMillis) { port.relaysOnline.first { it > 0 } } != null
                if (connected) {
                    // Quiet means: no message for quietMillis since the link came up or since the last message. A message
                    // that arrives is acknowledged by the engine; the loop only has to give the relays time to hand over
                    // what they hold.
                    var lastSeen = received
                    var quietFor = 0L
                    while (quietFor < limits.quietMillis) {
                        delay(POLL)
                        if (received != lastSeen) {
                            lastSeen = received
                            quietFor = 0
                        } else {
                            quietFor += POLL
                        }
                    }
                }
                collector.cancel()
            }
        }
    } finally {
        withContext(NonCancellable) {
            try {
                port.settle(limits.settleMillis)
            } finally {
                port.release()
            }
        }
    }
    val result = when {
        received > 0 -> WakeResult.FETCHED
        connected -> WakeResult.NOTHING
        else -> WakeResult.UNREACHABLE
    }
    if (result != WakeResult.NOTHING) notifier.newMessage()
    return result
}

private const val POLL = 250L
