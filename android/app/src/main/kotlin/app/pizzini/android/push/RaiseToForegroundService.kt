package app.pizzini.android.push

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.IBinder

/**
 * The distributor binds this service for a few seconds while it delivers a message: a bound app counts as foreground for that time,
 * which is what lets [PushReceiver] start the sync service from the background (UnifiedPush spec, RAISE_TO_FOREGROUND). It is
 * exported because the distributor is another app, and it does nothing: the binder it hands out has no methods to call.
 *
 * The binder must not be null. With `null` the binding counts as dead at once (`onNullBinding`/`onBindingDied` on the distributor's
 * side), and ntfy then drops the MESSAGE broadcast entirely: measured on the emulator with ntfy 1.25.2 on 2026-12-08, the wake-up
 * arrived at ntfy ("Sending MESSAGE ... onBindingDied") and no MESSAGE broadcast was ever delivered to [PushReceiver].
 */
class RaiseToForegroundService : Service() {
    private val binder = Binder()

    override fun onBind(intent: Intent?): IBinder = binder
}
