package app.pizzini.android.engine

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class PushRegistrarTest {
    private class FakeLink : PushRelayLink {
        val calls = ArrayList<String>()
        var deregisterTakenBy = 3
        var failRegister = false
        override suspend fun register(endpoint: String): Int {
            if (failRegister) error("core refused")
            calls += "register $endpoint"
            return 2
        }

        override suspend fun deregister(): Int {
            calls += "deregister"
            return deregisterTakenBy
        }
    }

    private val ep = "https://ntfy.example.org/upXXXXXXXXXXXX"

    @Test
    fun anEndpointIsRegisteredAtOnceEvenBeforeAnyRelayIsOnline() = runTest {
        val link = FakeLink()
        val r = PushRegistrar(link, this, online = { 0 })
        r.desire(ep)
        advanceUntilIdle()
        assertEquals(listOf("register $ep"), link.calls)
    }

    @Test
    fun itIsRegisteredAgainWhenTheFirstRelayComesOnline() = runTest {
        val link = FakeLink()
        val r = PushRegistrar(link, this)
        r.desire(ep)
        advanceUntilIdle()
        r.sync(0)
        r.sync(0)
        assertEquals(1, link.calls.size)
        r.sync(2)
        r.sync(3)
        assertEquals(listOf("register $ep", "register $ep"), link.calls)
        // A relay going away and coming back registers again.
        r.sync(0)
        r.sync(1)
        assertEquals(3, link.calls.size)
    }

    @Test
    fun aChangedEndpointReplacesTheOldOne() = runTest {
        val link = FakeLink()
        val r = PushRegistrar(link, this)
        r.desire(ep)
        r.desire("$ep-2")
        advanceUntilIdle()
        assertEquals("register $ep-2", link.calls.last())
    }

    @Test
    fun optOutDeregistersOnlyWhenARelayCanTakeItAndRepeatsUntilThen() = runTest {
        val link = FakeLink()
        var done = 0
        val r = PushRegistrar(link, this, onDeregistered = { done++ })
        r.desire(null)
        advanceUntilIdle()
        assertTrue("offline: nothing sent, still pending", link.calls.isEmpty() && r.deregisterPending)
        link.deregisterTakenBy = 0
        r.sync(2)
        assertTrue(r.deregisterPending)
        assertEquals(0, done)
        link.deregisterTakenBy = 2
        r.sync(2)
        assertFalse(r.deregisterPending)
        assertEquals(1, done)
        r.sync(2)
        assertEquals("not repeated once done", 1, done)
        assertEquals(listOf("deregister", "deregister"), link.calls)
    }

    @Test
    fun anEndpointChosenWhileADeregisterWasPendingWins() = runTest {
        val link = FakeLink()
        val r = PushRegistrar(link, this)
        r.desire(null)
        r.desire(ep)
        advanceUntilIdle()
        r.sync(2)
        assertEquals(listOf("register $ep", "register $ep"), link.calls)
        assertFalse(r.deregisterPending)
    }

    @Test
    fun aCoreThatRefusesTheEndpointDoesNotCrashAndTheMessageNeverCarriesIt() = runTest {
        val link = FakeLink().apply { failRegister = true }
        val r = PushRegistrar(link, this)
        r.desire(ep)
        advanceUntilIdle()
        assertTrue(link.calls.isEmpty())
        link.failRegister = false
        r.sync(1)
        assertEquals(listOf("register $ep"), link.calls)
    }

    @Test
    fun nothingHappensWithoutAWish() = runTest {
        val link = FakeLink()
        val r = PushRegistrar(link, this)
        r.sync(3)
        assertTrue(link.calls.isEmpty())
    }
}
