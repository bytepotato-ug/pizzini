package app.pizzini.android.lock

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class IncompleteWipeTest {
    private class MemMark(var value: Boolean = false, var broken: Boolean = false) : IncompleteWipe.Mark {
        override fun isSet() = value
        override fun set(value: Boolean) {
            check(!broken) { "no storage" }
            this.value = value
        }
    }

    private var wipes = 0

    private suspend fun IncompleteWipe.retryWith(hasIdentity: Boolean?, succeeds: Boolean = true) = retry(hasIdentity) { wipes++; succeeds }

    @Test
    fun anIncompleteWipeIsFinishedAtTheNextReturnAlsoAfterARestart() = runTest {
        val mark = MemMark()
        IncompleteWipe(mark).record(complete = false)
        val afterRestart = IncompleteWipe(mark)
        afterRestart.retryWith(false)
        afterRestart.retryWith(false)
        assertEquals(1, wipes)
        assertFalse(mark.value)
    }

    @Test
    fun aCompleteWipeIsNotRepeated() = runTest {
        val wipe = IncompleteWipe(MemMark())
        wipe.record(complete = true)
        wipe.retryWith(false)
        assertEquals(0, wipes)
    }

    @Test
    fun aRetryThatFailsIsTriedAgain() = runTest {
        val wipe = IncompleteWipe(MemMark())
        wipe.record(complete = false)
        wipe.retryWith(false, succeeds = false)
        wipe.retryWith(false)
        wipe.retryWith(false)
        assertEquals(2, wipes)
    }

    @Test
    fun aNewIdentityIsNeverErased() = runTest {
        val mark = MemMark()
        val wipe = IncompleteWipe(mark)
        wipe.record(complete = false)
        wipe.retryWith(null)
        assertTrue("not known yet: kept", mark.value)
        wipe.retryWith(true)
        wipe.retryWith(false)
        assertEquals(0, wipes)
        assertFalse(mark.value)
    }

    @Test
    fun withoutAPlaceForTheMarkTheProcessRemembers() = runTest {
        val wipe = IncompleteWipe(MemMark(broken = true))
        wipe.record(complete = false)
        wipe.retryWith(false)
        assertEquals(1, wipes)
    }
}
