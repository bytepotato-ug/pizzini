package app.pizzini.android.store

import app.pizzini.android.store.UnlockRules.Entitlement
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class UnlockRulesTest {
    private val start = 1_800_000_000_000L
    private fun after(hours: Double, owned: Boolean = false) = UnlockRules.entitlement(start, start + (hours * 3_600_000).toLong(), owned)

    @Test
    fun theTrialCountsDownAndEndsAfterExactlyThreeDays() {
        assertEquals(Entitlement.Trial(3), after(0.0))
        assertEquals(Entitlement.Trial(2), after(24.5))
        assertEquals(Entitlement.Trial(1), after(71.9))
        assertEquals(Entitlement.TrialExpired, after(72.0))
        assertEquals(Entitlement.Purchased, after(72.0, owned = true))
        assertEquals(Entitlement.Trial(3), after(-5.0))
        assertEquals(Entitlement.NotStarted, UnlockRules.entitlement(null, start, false))
    }

    @Test
    fun nothingIsLockedWithoutAStoreOrBeforeItsFirstAnswer() {
        assertTrue(UnlockRules.allowsFullUse(sells = false, loaded = false, Entitlement.TrialExpired))
        assertTrue(UnlockRules.allowsFullUse(sells = true, loaded = false, Entitlement.TrialExpired))
        assertFalse(UnlockRules.allowsFullUse(sells = true, loaded = true, Entitlement.TrialExpired))
        assertTrue(UnlockRules.allowsFullUse(sells = true, loaded = true, Entitlement.Trial(1)))
        assertTrue(UnlockRules.allowsFullUse(sells = true, loaded = true, Entitlement.Purchased))
    }

    @Test
    fun theBannerComesOnTheLastDay() {
        assertFalse(UnlockRules.showsBanner(sells = true, loaded = true, Entitlement.Trial(2)))
        assertTrue(UnlockRules.showsBanner(sells = true, loaded = true, Entitlement.Trial(1)))
        assertTrue(UnlockRules.showsBanner(sells = true, loaded = true, Entitlement.TrialExpired))
        assertFalse(UnlockRules.showsBanner(sells = true, loaded = true, Entitlement.Purchased))
        assertFalse(UnlockRules.showsBanner(sells = false, loaded = true, Entitlement.TrialExpired))
    }

    @Test
    fun billingIsOnlyInThePlayBuildAndItsReportingIsOff() {
        val app = File(System.getProperty("pizzini.app.dir")!!)
        val uses = File(app, "build.gradle.kts").readLines().filter { "libs.billing" in it }
        assertEquals(listOf("    \"playImplementation\"(libs.billing)"), uses)
        val billing = "com.android.billingclient"
        for (dir in listOf("main", "foss")) assertTrue(File(app, "src/$dir").walkTopDown().filter { it.extension == "kt" }.none { billing in it.readText() })
        val manifest = File(app, "src/play/AndroidManifest.xml").readText()
        assertTrue(Regex("TransportBackendDiscovery\"\\s+tools:node=\"remove\"").containsMatchIn(manifest))
    }
}
