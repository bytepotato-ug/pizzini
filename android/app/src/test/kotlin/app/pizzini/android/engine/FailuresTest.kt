package app.pizzini.android.engine

import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class FailuresTest {
    private val lines = ArrayList<String>()
    private val failures = Failures { lines.add(it) }

    @Test
    fun aThrowingCoroutineIsCountedAndLoggedWithoutItsMessage() {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default + failures.handler)
        runBlocking { scope.launch { error("secret words") }.join() }
        assertTrue(failures.failed.value)
        assertEquals(1, failures.count)
        assertEquals(listOf("background failed: IllegalStateException"), lines)
    }

    @Test
    fun containedWorkDropsTheErrorButNotACancellation() {
        runBlocking { failures.contained("broadcast") { error("x") } }
        assertEquals(1, failures.count)
        assertThrows(CancellationException::class.java) { runBlocking { failures.contained("broadcast") { throw CancellationException() } } }
        assertEquals(1, failures.count)
    }

    @Test
    fun theLimitGivesUpAfterTheLastTryAndASuccessStartsAgain() {
        val limit = RestartLimit(max = 2, pauseMillis = 10)
        assertEquals(10L, limit.failed())
        assertEquals(20L, limit.failed())
        assertNull(limit.failed())
        limit.succeeded()
        assertEquals(10L, limit.failed())
    }
}
