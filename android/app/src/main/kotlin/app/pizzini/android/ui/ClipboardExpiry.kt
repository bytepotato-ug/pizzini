package app.pizzini.android.ui

import android.os.SystemClock

/**
 * Takes the copied contact card off the clipboard after [LIFETIME_MILLIS], the same span as on iOS, unless something else has
 * been copied since. Android lets an app read the clipboard only while it has the focus: a check that cannot see it stays
 * pending and is repeated when the app gets the focus again.
 */
class ClipboardExpiry(private val clockMillis: () -> Long) {
    private class Copy(val label: String, val due: Long, val currentLabel: () -> String?, val clear: () -> Unit)

    private var pending: Copy? = null

    /** [currentLabel] is the label of what is on the clipboard now, null when it cannot be seen. */
    fun copied(label: String, currentLabel: () -> String?, clear: () -> Unit) {
        pending = Copy(label, clockMillis() + LIFETIME_MILLIS, currentLabel, clear)
    }

    fun check() {
        val copy = pending ?: return
        if (clockMillis() < copy.due) return
        val now = copy.currentLabel() ?: return
        if (now == copy.label) copy.clear()
        pending = null
    }

    companion object {
        const val LIFETIME_MILLIS = 60_000L
    }
}

/** The one copy the app makes (the own contact card). */
val copiedCard = ClipboardExpiry { SystemClock.elapsedRealtime() }
