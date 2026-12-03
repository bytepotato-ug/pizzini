package app.pizzini.android.push

import android.app.Service
import android.content.Intent
import android.os.IBinder

/**
 * The distributor binds this service for a few seconds while it delivers a message: a bound app counts as foreground for that time,
 * which is what lets [PushReceiver] start the sync service from the background (UnifiedPush spec, RAISE_TO_FOREGROUND). It is
 * exported because the distributor is another app, and it does nothing: it hands out no binder, so there is nothing to call.
 */
class RaiseToForegroundService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null
}
