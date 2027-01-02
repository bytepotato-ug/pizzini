package app.pizzini.android.ui

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test

class DeviceRemovalTest {
    private fun run(remove: suspend () -> Boolean): List<Boolean> {
        val shown = mutableListOf<Boolean>()
        runBlocking { removeAndReport(remove) { shown += it } }
        return shown
    }

    @Test
    fun aRefusedRemovalShowsTheNoticeAndItIsClearedBeforeEachAttempt() {
        assertEquals(listOf(false, true), run { false })
    }

    @Test
    fun aSuccessfulRemovalLeavesNoNotice() {
        assertEquals(listOf(false, false), run { true })
    }
}
