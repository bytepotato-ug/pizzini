package app.pizzini.android.ui

/**
 * Runs a device removal and tells the screen whether it failed. The messenger answers `false` when the device is still linked
 * (the new list could not be signed or stored), and a person who sees nothing assumes a stolen phone is cut off.
 */
internal suspend fun removeAndReport(remove: suspend () -> Boolean, showFailure: (Boolean) -> Unit) {
    showFailure(false)
    showFailure(!remove())
}
