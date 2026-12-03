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
 *  2. on Android 14 and later the system also names the sending package, which must be the chosen distributor,
 *  3. the body of a MESSAGE is never read at all: the relay's wake-up is a constant, and nothing a sender could put there changes
 *     what the app does (it connects over Tor and asks the relays). The worst a forged wake-up could do, which needs the token
 *     anyway, is one bounded sync.
 *
 * Nothing here logs an endpoint or a token.
 */
class PushReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val app = context.applicationContext as? PizziniApplication ?: return
        val action = intent.action ?: return
        if (action !in HANDLED) return
        val token = intent.getStringExtra(UnifiedPushProtocol.EXTRA_TOKEN)
        val endpoint = intent.getStringExtra(UnifiedPushProtocol.EXTRA_ENDPOINT)
        val id = intent.getStringExtra(UnifiedPushProtocol.EXTRA_ID)?.takeIf { it.length <= 100 }
        val sender: String? = if (Build.VERSION.SDK_INT >= 34) sentFromPackage else null
        val pending = goAsync()
        app.graph.launchBackground {
            try {
                // A cold start: the process was created for this broadcast. Wait (briefly: goAsync allows about ten seconds)
                // for the sealed storage and the engine; if the phone is still locked after a restart, the Keystore is closed
                // and the intent is dropped (the next wake-up, after unlock, works).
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

    private companion object {
        val HANDLED = setOf(
            UnifiedPushProtocol.ACTION_NEW_ENDPOINT,
            UnifiedPushProtocol.ACTION_REGISTRATION_FAILED,
            UnifiedPushProtocol.ACTION_UNREGISTERED,
            UnifiedPushProtocol.ACTION_MESSAGE,
        )
    }
}
