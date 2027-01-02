package app.pizzini.android.engine

import android.util.Log
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * What background work of the app could not do. An uncaught exception of a coroutine ends the whole process, and with it every
 * other conversation; here it is counted and shown instead. The log line names the kind of the error only: the message of an
 * exception can carry content.
 */
class Failures(private val log: (String) -> Unit = { Log.w("Pizzini", it) }) {
    private val _failed = MutableStateFlow(false)
    val failed: StateFlow<Boolean> = _failed.asStateFlow()

    @Volatile
    var count = 0
        private set

    /** For the context of a scope. */
    val handler = CoroutineExceptionHandler { _, e -> report("background", e) }

    @Synchronized
    fun report(where: String, e: Throwable) {
        count++
        log("$where failed: ${e.javaClass.simpleName}")
        _failed.value = true
    }

    /** Run [block] and report what it throws. Cancellation is not a failure and goes on. */
    suspend fun contained(where: String, block: suspend () -> Unit) {
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            report(where, e)
        }
    }
}

/** How often a loop may fail in a row before it gives up, and how long it waits after each time. */
class RestartLimit(private val max: Int = 5, private val pauseMillis: Long = 5_000) {
    private var inRow = 0

    fun succeeded() {
        inRow = 0
    }

    /** The pause before the next try, growing with every failure, or null to give up. */
    fun failed(): Long? = if (++inRow > max) null else pauseMillis * inRow
}
