package app.pizzini.android.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import app.pizzini.android.MainActivity
import app.pizzini.android.R

/**
 * The notifications of the app, in one place so the promise is kept in one place: no sender, no text, no conversation, nothing on
 * the lock screen (the same promise as the iOS push, docs/PROTOCOL.md 10). Message data never reaches this file.
 */
object Notifications {
    const val CHANNEL_SERVICE = "service"
    const val CHANNEL_MESSAGES = "messages"
    const val ID_FOREGROUND = 1
    const val ID_MESSAGE = 2
    const val ID_SYNC = 3

    fun ensureChannels(context: Context) {
        val nm = context.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL_SERVICE, context.getString(R.string.stay_reachable_c22550), NotificationManager.IMPORTANCE_LOW))
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_MESSAGES, context.getString(R.string.new_message_78f597), NotificationManager.IMPORTANCE_DEFAULT).apply {
                lockscreenVisibility = Notification.VISIBILITY_SECRET
                setShowBadge(false)
            },
        )
    }

    /** "New message": the whole content. The user can silence it with the channel settings of Android; posting needs POST_NOTIFICATIONS. */
    fun newMessage(context: Context) {
        ensureChannels(context)
        val open = PendingIntent.getActivity(context, 1, Intent(context, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val n = Notification.Builder(context, CHANNEL_MESSAGES)
            .setSmallIcon(android.R.drawable.stat_notify_chat)
            .setContentTitle(context.getString(R.string.new_message_78f597))
            .setVisibility(Notification.VISIBILITY_SECRET)
            .setAutoCancel(true)
            .setContentIntent(open)
            .build()
        val manager = context.getSystemService(NotificationManager::class.java)
        // Refused or switched off: `notify` would drop it without a word. The settings screen says so (ui/NotificationHint.kt).
        if (!manager.areNotificationsEnabled()) return
        manager.notify(ID_MESSAGE, n)
    }

    /** The short notification of the wake-up sync service (Android requires one while a foreground service runs). */
    fun syncing(context: Context): Notification {
        ensureChannels(context)
        return Notification.Builder(context, CHANNEL_SERVICE)
            .setSmallIcon(android.R.drawable.stat_notify_sync_noanim)
            .setContentTitle(context.getString(R.string.checking_for_new_messages_c7bbab))
            .setVisibility(Notification.VISIBILITY_SECRET)
            .setOngoing(true)
            .build()
    }
}
