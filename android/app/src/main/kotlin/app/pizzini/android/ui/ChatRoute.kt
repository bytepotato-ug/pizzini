package app.pizzini.android.ui

import app.pizzini.android.search.ChatSearch

/**
 * The route string of a chat: `chat/<scope>` or, when the user tapped a search hit, `chat/<scope>/<row id>/<query>` (both parts
 * percent encoded, so a `/` in a query cannot split the route). [parse] reads either form back.
 */
object ChatRoute {
    fun of(scopeHex: String, focus: ChatSearch.Focus? = null): String =
        if (focus == null) "chat/$scopeHex" else "chat/$scopeHex/${enc(focus.rowId)}/${enc(focus.query)}"

    fun isChat(route: String) = route.startsWith("chat/")

    fun parse(route: String): Pair<String, ChatSearch.Focus?> {
        val parts = route.removePrefix("chat/").split('/', limit = 3)
        val focus = if (parts.size == 3 && parts[1].isNotEmpty()) ChatSearch.Focus(query = dec(parts[2]), rowId = dec(parts[1])) else null
        return parts[0] to focus
    }

    /** Percent encoding of the UTF-8 bytes; only letters and digits stay (a hand written one: the build policy keeps `java.net` URL classes out of the app). */
    private fun enc(s: String): String {
        val sb = StringBuilder()
        for (b in s.toByteArray(Charsets.UTF_8)) {
            val c = b.toInt() and 0xff
            if (c < 0x80 && c.toChar().isLetterOrDigit()) sb.append(c.toChar()) else sb.append('%').append("%02X".format(c))
        }
        return sb.toString()
    }

    private fun dec(s: String): String {
        val out = java.io.ByteArrayOutputStream()
        var i = 0
        while (i < s.length) {
            if (s[i] == '%' && i + 2 < s.length) {
                out.write(s.substring(i + 1, i + 3).toInt(16)); i += 3
            } else {
                out.write(s[i].code); i++
            }
        }
        return out.toString("UTF-8")
    }
}
