package app.pizzini.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Typing, overlays and the clipboard: the parts that can be checked without a device. */
class InputHardeningTest {
    private val main = File(System.getProperty("pizzini.app.dir") ?: error("pizzini.app.dir not set"), "src/main/kotlin")
    private val sources = main.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
    private val common = sources.single { it.name == "Common.kt" }.readText()

    @Test
    fun noTextFieldIsBuiltOutsideThePrivateOne() {
        val field = Regex("""(?<![A-Za-z])(OutlinedTextField|TextField|BasicTextField|BasicTextField2)\(""")
        val loose = sources.filter { it.name != "Common.kt" }.filter { field.containsMatchIn(it.readText()) }.map { it.name }
        assertEquals("use PrivateTextField", emptyList<String>(), loose)
        assertEquals("one field in Common.kt", 1, field.findAll(common).count())
        assertTrue(common.substringAfter("fun PrivateTextField").substringBefore("OutlinedTextField(").contains("NoKeyboardLearning"))
    }

    @Test
    fun theActivityAndEveryDialogDropCoveredTouches() {
        assertTrue(sources.single { it.name == "MainActivity.kt" }.readText().contains("decorView.filterTouchesWhenObscured = true"))
        val dialogs = Regex("""\bAlertDialog\(\n""").findAll(common).count()
        assertTrue(dialogs > 0)
        assertEquals(dialogs, Regex("""\{ FilterObscuredTouches\(\);""").findAll(common).count())
    }

    private var now = 0L
    private var clipboard: String? = "ours"
    private var readable = true
    private var cleared = 0
    private val expiry = ClipboardExpiry { now }

    private fun copy() = expiry.copied("ours", { clipboard.takeIf { readable } }, { cleared++; clipboard = null })

    @Test
    fun theCopyIsClearedAfterAMinuteAndNotBefore() {
        copy()
        now = ClipboardExpiry.LIFETIME_MILLIS - 1
        expiry.check()
        assertEquals(0, cleared)
        now++
        expiry.check()
        expiry.check()
        assertEquals(1, cleared)
    }

    @Test
    fun somethingCopiedSinceIsLeftAlone() {
        copy()
        clipboard = "another app"
        now = ClipboardExpiry.LIFETIME_MILLIS
        expiry.check()
        clipboard = "ours"
        expiry.check()
        assertEquals("forgotten once something else was there", 0, cleared)
    }

    @Test
    fun aClipboardThatCannotBeSeenIsCheckedAgainLater() {
        copy()
        readable = false
        now = ClipboardExpiry.LIFETIME_MILLIS
        expiry.check()
        assertEquals(0, cleared)
        readable = true
        expiry.check()
        assertEquals(1, cleared)
    }
}
