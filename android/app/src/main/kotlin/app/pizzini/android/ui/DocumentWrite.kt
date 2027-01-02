package app.pizzini.android.ui

import java.io.IOException
import java.io.OutputStream

/** Write [data] into a document the user just created. A failed write removes the document: a part of a file is not a copy. */
fun writeOrDiscard(open: () -> OutputStream?, data: ByteArray, discard: () -> Unit): Boolean {
    val ok = try {
        open()?.use { it.write(data) } != null
    } catch (e: IOException) {
        false
    } catch (e: SecurityException) {
        false
    }
    if (!ok) runCatching(discard)
    return ok
}
