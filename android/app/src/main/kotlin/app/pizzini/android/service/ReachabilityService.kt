package app.pizzini.android.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.IBinder
import androidx.core.app.ServiceCompat
import app.pizzini.android.MainActivity
import app.pizzini.android.PizziniApplication
import app.pizzini.android.R
import app.pizzini.android.engine.PizziniEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch

/**
 * "Stay reachable" (docs/ANDROID.md 4.3, mode "no push"): a foreground service keeps the engine, and with it Tor and the relay
 * links, running while the app is closed. The user turns it on in Settings; it is never started by itself. The notification
 * is permanent (Android requires it) and carries no message content. A message that arrives while the app is not visible
 * raises a second, content free notification ("New message", visibility secret: nothing on the lock screen).
 */
class ReachabilityService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var watcher: Job? = null
    private var unlockReceiver: BroadcastReceiver? = null

    private val graph get() = (application as PizziniApplication).graph

    override fun onCreate() {
        super.onCreate()
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL_SERVICE, getString(R.string.stay_reachable_c22550), NotificationManager.IMPORTANCE_LOW))
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_MESSAGES, getString(R.string.new_message_78f597), NotificationManager.IMPORTANCE_DEFAULT).apply {
                lockscreenVisibility = Notification.VISIBILITY_SECRET
                setShowBadge(false)
            },
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val n = Notification.Builder(this, CHANNEL_SERVICE)
            .setSmallIcon(android.R.drawable.stat_notify_sync_noanim)
            .setContentTitle(getString(R.string.pizzini_is_connected_a729db))
            .setContentText(getString(R.string.waiting_for_messages_through_tor_a29d4b))
            .setVisibility(Notification.VISIBILITY_SECRET)
            .setOngoing(true)
            .setContentIntent(open)
            .build()
        ServiceCompat.startForeground(this, NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        graph.ensureLoaded()
        attach()
        return START_STICKY
    }

    /** Wait for the engine (it may still be loading, or the phone locked after a restart), then follow incoming messages. */
    private fun attach() {
        if (watcher?.isActive == true) return
        watcher = scope.launch {
            graph.phase.collect { phase ->
                val engine = (phase as? app.pizzini.android.Phase.Ready)?.engine ?: return@collect
                graph.onVisibilityOrStayChanged()
                launch { watchIncoming(engine) }
            }
        }
        // Retry the Keystore after a restart while the phone is locked.
        if (unlockReceiver == null) {
            unlockReceiver = object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) = graph.ensureLoaded()
            }
            registerReceiver(unlockReceiver, IntentFilter(Intent.ACTION_USER_PRESENT), RECEIVER_NOT_EXPORTED)
        }
    }

    private suspend fun watchIncoming(engine: PizziniEngine) {
        engine.incoming.collect {
            if (graph.activityVisible) return@collect
            val open = PendingIntent.getActivity(this, 1, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
            // No sender, no text, no chat id: the same promise as the iOS push (docs/PROTOCOL.md 10).
            val n = Notification.Builder(this, CHANNEL_MESSAGES)
                .setSmallIcon(android.R.drawable.stat_notify_chat)
                .setContentTitle(getString(R.string.new_message_78f597))
                .setVisibility(Notification.VISIBILITY_SECRET)
                .setAutoCancel(true)
                .setContentIntent(open)
                .build()
            getSystemService(NotificationManager::class.java).notify(NOTIFICATION_MESSAGE, n)
        }
    }

    override fun onDestroy() {
        unlockReceiver?.let { unregisterReceiver(it) }
        unlockReceiver = null
        scope.cancel()
        graph.onVisibilityOrStayChanged()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        private const val CHANNEL_SERVICE = "service"
        private const val CHANNEL_MESSAGES = "messages"
        private const val NOTIFICATION_ID = 1
        private const val NOTIFICATION_MESSAGE = 2

        fun start(context: Context) {
            context.startForegroundService(Intent(context, ReachabilityService::class.java))
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, ReachabilityService::class.java))
        }
    }
}
