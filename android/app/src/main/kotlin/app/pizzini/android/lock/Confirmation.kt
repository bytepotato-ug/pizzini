package app.pizzini.android.lock

/**
 * Proof that the person at the phone has just passed the system's confirm device credential screen. It is issued when that screen
 * returns, and a handler that starts something sensitive redeems it: once, and only while it is fresh. A token that was redeemed
 * already (a retry after a failure, a second tap) or that is older than [VALID_MILLIS] is refused, so a confirmation cannot be
 * carried from one attempt to the next. [clockMillis] must be monotonic (`SystemClock.elapsedRealtime`): moving the wall clock
 * neither extends nor revives a token, and a clock that went backwards invalidates it.
 */
class ConfirmedPresence(private val clockMillis: () -> Long) {
    private val issuedAt = clockMillis()
    private var redeemed = false

    /** True exactly once, and only within [VALID_MILLIS] of the confirmation. */
    @Synchronized
    fun redeem(): Boolean {
        if (redeemed) return false
        redeemed = true
        val age = clockMillis() - issuedAt
        return age in 0..VALID_MILLIS
    }

    companion object {
        /** One run of confirm, scan and compare the numbers; an assumption that has not been measured. */
        const val VALID_MILLIS = 120_000L
    }
}

/** What the confirm device credential screen said (see `rememberDeviceConfirm`). */
sealed interface Confirmation {
    class Confirmed(val presence: ConfirmedPresence) : Confirmation

    data object Cancelled : Confirmation

    /** The phone has no screen lock, so there is nothing to confirm with. */
    data object Unavailable : Confirmation
}

/**
 * May a settings change that moves no data off the phone go ahead? A fresh confirmation says yes (and is used up). Without a
 * screen lock there is nothing to ask, and refusing would lock the person out of the configuration, so it says yes as well.
 * Cancelled, or no confirmation at all, says no. Actions that send data away (link, backup, transfer) are stricter: they take a
 * [ConfirmedPresence] and have no answer for a phone without a screen lock.
 */
fun Confirmation?.permitsSettingChange(): Boolean = when (this) {
    is Confirmation.Confirmed -> presence.redeem()
    Confirmation.Unavailable -> true
    Confirmation.Cancelled, null -> false
}
