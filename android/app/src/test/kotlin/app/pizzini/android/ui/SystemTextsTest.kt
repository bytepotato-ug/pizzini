package app.pizzini.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class SystemTextsTest {
    private val divergence =
        "Group integrity warning: %s sees a different version of this group than this device. An admin can resynchronise the group."

    @Test
    fun theDivergenceWarningIsRecognisedAndCarriesTheMemberName() {
        val m = SystemTexts.match(divergence.format("Alice"))
        assertNotNull("the core line must map to a resource, not be shown untranslated", m)
        assertEquals(listOf<Any>("Alice"), m!!.args)
    }

    @Test
    fun aNameWithPunctuationStaysOneArgument() {
        val m = SystemTexts.match(divergence.format("Dr. Bob (work)"))
        assertEquals(listOf<Any>("Dr. Bob (work)"), m!!.args)
    }

    @Test
    fun aTruncatedOrExtendedLineIsNotMatched() {
        assertNull(SystemTexts.match("Group integrity warning: Alice sees a different version of this group than this device."))
        assertNull(SystemTexts.match(divergence.format("Alice") + " Extra"))
    }
}
