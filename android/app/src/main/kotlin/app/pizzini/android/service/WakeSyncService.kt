package app.pizzini.android.service

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder
import androidx.core.app.ServiceCompat
import app.pizzini.android.PizziniApplication
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * A push wake-up (docs/PROTOCOL.md 10.1) starts this short foreground service: it connects over Tor, fetches, acknowledges and
 * stops, bounded by [WakeLimits] (about two minutes at most). It exists because Android lets an app in the background run
 * network work only inside a foreground service, and a high priority wake-up is one of the few moments it may start one.
 * Wake-ups that arrive while it runs make it do one more pass afterwards, never several at once.
 */
class WakeSyncService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var job: Job? = null

    @Volatile
    private var again = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ServiceCompat.startForeground(this, Notifications.ID_SYNC, Notifications.syncing(this), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        if (job?.isActive == true) {
            again = true
            return START_NOT_STICKY
        }
        val graph = (application as PizziniApplication).graph
        job = scope.launch {
            try {
                graph.failures.contained("wake") {
                    do {
                        again = false
                        graph.runWakeSync()
                    } while (again)
                }
            } finally {
                stopSelf()
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        /** @throws IllegalStateException when Android does not allow a foreground service to start now. */
        fun start(context: Context) {
            context.startForegroundService(Intent(context, WakeSyncService::class.java))
        }
    }
}
