package app.pizzini.android.ui

import app.pizzini.android.search.ChatSearch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ChatRouteTest {
    @Test
    fun aPlainChatRouteRoundTrips() {
        assertEquals("chat/05ab", ChatRoute.of("05ab"))
        assertEquals("05ab" to null, ChatRoute.parse("chat/05ab"))
    }

    @Test
    fun aHitRouteSurvivesSlashesSpacesAndUnicodeInTheQuery() {
        for (q in listOf("a/b c", "café 😀 %41", "x?y&z=1", "ü")) {
            val f = ChatSearch.Focus(q, "row/1")
            val (scope, back) = ChatRoute.parse(ChatRoute.of("05ab", f))
            assertEquals("05ab", scope)
            assertEquals(f, back)
        }
        assertNull(ChatRoute.parse("chat/05ab/").second)
    }
}
