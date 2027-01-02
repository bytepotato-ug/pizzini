package app.pizzini.android.push

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import app.pizzini.android.PizziniApplication
import app.pizzini.android.service.Notifications
import app.pizzini.android.service.WakeSyncService

/**
 * What the distributor app sends us (UnifiedPush spec AND_3, Messaging Receiver). It is exported because another app sends to it,
 * so every intent is untrusted until it proves itself:
 *
 *  1. it must carry the token of our current registration (an unguessable 128 bit value only we and the chosen distributor know),
 *  2. on Android 14 and later, a sender that shares its identity is also named by the system, and must then be the chosen
 *     distributor. A sender that does not share it is not named, so this check is an extra and the token is what counts,
 *  3. the body of a MESSAGE is never read at all: the relay's wake-up is a constant, and nothing a sender could put there changes
 *     what the app does (it connects over Tor and asks the relays). The worst a forged wake-up could do, which needs the token
 *     anyway, is one bounded sync.
 *
 * Reading an intent of another app can throw (a broken or hostile extras bundle): such an intent is dropped without a word.
 *
 * Nothing here logs an endpoint or a token.
 */
class PushReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val app = context.applicationContext as? PizziniApplication ?: return
        val message = PushMessage.read({ intent.action }, { intent.getStringExtra(it) }) ?: return
        val action = message.action
        val token = message.token
        val endpoint = message.endpoint
        val id = message.id
        val sender: String? = if (Build.VERSION.SDK_INT >= 34) sentFromPackage else null
        val pending = goAsync()
        app.graph.launchBackground {
            try {
                // A cold start: the process was created for this broadcast. Wait (briefly: goAsync allows about ten seconds)
                // for the sealed storage and the engine; if the phone is still locked after a restart, the Keystore is closed
                // and the intent is dropped (the next wake-up, after unlock, works). Dropping is
                // deliberate: without the open storage the token can not be checked, and acting on an unchecked message would let
                // any app on the phone make this one notify.
                val c = app.graph.awaitPush(8_000) ?: return@launchBackground
                when (action) {
                    UnifiedPushProtocol.ACTION_NEW_ENDPOINT -> c.onNewEndpoint(token, endpoint, id, sender)
                    UnifiedPushProtocol.ACTION_REGISTRATION_FAILED -> c.onRegistrationFailed(token, sender)
                    UnifiedPushProtocol.ACTION_UNREGISTERED -> c.onUnregistered(token, sender)
                    UnifiedPushProtocol.ACTION_MESSAGE -> if (c.onMessage(token, id, sender)) wake(context)
                }
            } finally {
                pending.finish()
            }
        }
    }

    /** The distributor just raised our priority, which is what allows a foreground service to start from the background. */
    private fun wake(context: Context) {
        if ((context.applicationContext as PizziniApplication).graph.activityVisible) return
        try {
            WakeSyncService.start(context)
        } catch (e: IllegalStateException) {
            // Android refused the foreground service (restricted background start). The wake-up says a message waits: say so.
            Notifications.newMessage(context)
        }
    }
}

/** The parts of a distributor's broadcast that are used. [read] gives null for anything that is not one of ours or can not be read. */
internal class PushMessage(val action: String, val token: String?, val endpoint: String?, val id: String?) {
    companion object {
        private const val MAX_ID_CHARS = 100

        private val HANDLED = setOf(
            UnifiedPushProtocol.ACTION_NEW_ENDPOINT,
            UnifiedPushProtocol.ACTION_REGISTRATION_FAILED,
            UnifiedPushProtocol.ACTION_UNREGISTERED,
            UnifiedPushProtocol.ACTION_MESSAGE,
        )

        fun read(action: () -> String?, extra: (String) -> String?): PushMessage? = try {
            action()?.takeIf { it in HANDLED }?.let { a ->
                PushMessage(
                    a,
                    extra(UnifiedPushProtocol.EXTRA_TOKEN),
                    extra(UnifiedPushProtocol.EXTRA_ENDPOINT),
                    extra(UnifiedPushProtocol.EXTRA_ID)?.takeIf { it.length <= MAX_ID_CHARS },
                )
            }
        } catch (e: Throwable) {
            // Whatever unparcelling another app's data throws, errors included: the broadcast is not worth a crash.
            null
        }
    }
}
