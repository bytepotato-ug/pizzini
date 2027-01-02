package app.pizzini.android

/**
 * A small JSON reader for the shared test vector files. The `org.json` of the Android SDK is a stub in JVM unit tests, and a
 * test dependency only to read our own files is not worth another artifact in the dependency verification.
 * Objects become [Map], arrays [List], numbers [Long] or [Double].
 */
object TestJson {
    fun parse(text: String): Any? = Reader(text).run { value().also { check(skip() == text.length) { "trailing text" } } }

    @Suppress("UNCHECKED_CAST")
    fun obj(v: Any?) = v as Map<String, Any?>

    private class Reader(val s: String) {
        var i = 0

        fun skip(): Int {
            while (i < s.length && s[i].isWhitespace()) i++
            return i
        }

        private fun expect(c: Char) {
            skip()
            check(s[i] == c) { "expected $c at $i" }
            i++
        }

        private fun more(close: Char): Boolean {
            skip()
            return if (s[i] == close) { i++; false } else { if (s[i] == ',') i++; true }
        }

        fun value(): Any? {
            skip()
            return when (s[i]) {
                '{' -> {
                    i++
                    val m = LinkedHashMap<String, Any?>()
                    while (more('}')) {
                        val k = value() as String
                        expect(':')
                        m[k] = value()
                    }
                    m
                }
                '[' -> {
                    i++
                    val l = ArrayList<Any?>()
                    while (more(']')) l.add(value())
                    l
                }
                '"' -> string()
                't' -> true.also { i += 4 }
                'f' -> false.also { i += 5 }
                'n' -> null.also { i += 4 }
                else -> {
                    val start = i
                    while (i < s.length && s[i] in "+-.eE0123456789") i++
                    val n = s.substring(start, i)
                    n.toLongOrNull() ?: n.toDouble()
                }
            }
        }

        private fun string(): String {
            i++
            val b = StringBuilder()
            while (s[i] != '"') {
                if (s[i] != '\\') {
                    b.append(s[i++])
                    continue
                }
                when (val e = s[i + 1]) {
                    'n' -> b.append('\n')
                    't' -> b.append('\t')
                    'r' -> b.append('\r')
                    'b' -> b.append('\b')
                    'f' -> b.append('\u000c')
                    'u' -> {
                        b.append(s.substring(i + 2, i + 6).toInt(16).toChar())
                        i += 4
                    }
                    else -> b.append(e)
                }
                i += 2
            }
            i++
            return b.toString()
        }
    }
}
