package app.pizzini.android.security

import org.junit.Assert.assertEquals
import org.junit.Test

class DeviceWarningsTest {
    @Test
    fun aPhoneWithAScreenLockAndNoRootSignHasNothingToSay() {
        assertEquals(DeviceWarnings(), DeviceWarnings.of(deviceSecure = true, buildTags = "release-keys", exists = { false }))
        assertEquals(DeviceWarnings(), DeviceWarnings.of(deviceSecure = true, buildTags = null, exists = { false }))
    }

    @Test
    fun noScreenLockAndRootSignsAreEachReported() {
        assertEquals(DeviceWarnings(noScreenLock = true), DeviceWarnings.of(false, "release-keys") { false })
        assertEquals(DeviceWarnings(possiblyRooted = true), DeviceWarnings.of(true, "test-keys") { false })
        assertEquals(DeviceWarnings(possiblyRooted = true), DeviceWarnings.of(true, "release-keys") { it == "/system/xbin/su" })
    }
}
