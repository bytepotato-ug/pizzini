package app.pizzini.android.engine

/**
 * The type of a received file as the app stores it and hands it to the system. The sender chooses the string, so only a
 * plain `type/subtype` survives; anything else becomes `application/octet-stream`. Same rule as on iOS and in the core.
 */
object MimeRule {
    const val FALLBACK = "application/octet-stream"
    private const val MAX_TOTAL = 255
    private val SHAPE = Regex("^[a-z0-9][a-z0-9.+_-]{0,126}/[a-z0-9][a-z0-9.+_-]{0,126}$")

    fun safe(raw: String?): String {
        if (raw == null || raw.length > MAX_TOTAL) return FALLBACK
        // ASCII only: Locale-dependent lowercasing would map some non-ASCII letters into the allowed set.
        val sb = StringBuilder(raw.length)
        for (c in raw) sb.append(if (c in 'A'..'Z') c + 32 else c)
        val lower = sb.toString()
        return if (SHAPE.matches(lower)) lower else FALLBACK
    }
}
