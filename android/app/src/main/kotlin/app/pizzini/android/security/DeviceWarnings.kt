package app.pizzini.android.security

import java.io.File

/** What the phone itself lacks or shows, worth a line on screen. Neither changes what the app does. */
data class DeviceWarnings(val noScreenLock: Boolean = false, val possiblyRooted: Boolean = false) {
    companion object {
        /** Where a `su` binary usually lies. Root tools hide these when they want to, which is why this is only a hint. */
        private val SU_PATHS = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/sd/xbin/su", "/system/bin/failsafe/su",
            "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su", "/system/app/Superuser.apk",
        )

        fun of(deviceSecure: Boolean, buildTags: String?, exists: (String) -> Boolean = { File(it).exists() }) = DeviceWarnings(
            noScreenLock = !deviceSecure,
            possiblyRooted = buildTags?.contains("test-keys") == true || SU_PATHS.any(exists),
        )
    }
}
