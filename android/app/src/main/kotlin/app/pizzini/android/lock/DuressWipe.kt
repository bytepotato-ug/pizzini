package app.pizzini.android.lock

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlin.coroutines.CoroutineContext

/**
 * The steps of a duress wipe, in the order of `ChatStore.duressWipe` and `Storage.eraseAndReinitialize` on iOS. The order is the
 * point, so it lives in [DuressWipe] and the app only supplies the steps ([AppGraph] does).
 */
interface WipeSteps {
    /**
     * Before anything is erased: stop what runs and what could show traces. The "stay reachable" and wake-up services, the push
     * registration, voice recording, notifications already posted, the offline hold on the engine.
     */
    fun quiesce()

    /**
     * The irreversible step, FIRST: destroy the Keystore keys (the key that wraps the master key of the database, the epoch keys of
     * the rollback counter, the key of the lock state). Afterwards the database and the sealed files cannot be opened by anyone,
     * whatever happens to the files. True only when every key is confirmed gone.
     */
    fun destroyKeys(): Boolean

    /** The passcodes, the lockout counter and the auto lock time. Right after the keys, so both vanish together. */
    fun eraseLockState()

    /** Close the engine and delete everything on disk: database, sealed files, Tor state, caches, preferences. Cleanup, not a boundary. */
    fun eraseData()

    /** Back to a state that looks like a fresh install: the first screen of onboarding. */
    suspend fun reinitialize()
}

/** Runs [WipeSteps] in order. */
class DuressWipe(private val steps: WipeSteps, private val keyRetries: Int = 2) {
    /**
     * @return true when the wipe is complete, false when a key could not be confirmed destroyed or a later step failed. The caller
     * does NOT show anything for false (a "wipe incomplete" notice would itself tell a coercer what happened); it is for the log of a
     * test and for a later retry.
     */
    suspend fun run(): Boolean {
        var complete = true
        step { steps.quiesce() }.let { if (!it) complete = false }
        // A key delete can fail for a moment; it is idempotent, so retry a bounded number of times before accepting a partial erase.
        var keysGone = false
        var tries = 0
        while (!keysGone && tries <= keyRetries) {
            keysGone = runCatching { steps.destroyKeys() }.getOrDefault(false)
            tries++
        }
        if (!keysGone) complete = false
        if (!step { steps.eraseLockState() }) complete = false
        if (!step { steps.eraseData() }) complete = false
        if (!step { steps.reinitialize() }) complete = false
        return complete
    }

    private suspend fun step(block: suspend () -> Unit): Boolean = try {
        block()
        true
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        // A failed step must not stop the ones after it: the later steps are what makes the data unreadable and the phone look fresh.
        false
    }
}

/**
 * The lock screen's brain: one entry, then what follows it. [LockController] decides; this runs the slow parts off the main thread
 * and keeps the timing.
 *
 * **Fixed latency.** From the moment an entry is submitted to the moment the lock drops, an app passcode and a duress passcode take
 * the same time ([LATENCY_CEILING_MILLIS], `unlockLatencyCeiling` on iOS). The duress wipe takes visibly longer than an unlock, and
 * a coercer with a stopwatch would read the difference as "that was the duress passcode". So the real unlock waits out the same
 * ceiling. The ceiling must stay above the worst wipe on the slowest supported phone; a wipe that overruns it pays no padding.
 */
class LockCoordinator(
    val controller: LockController,
    private val wipe: suspend () -> Boolean,
    private val nowMillis: () -> Long = { System.nanoTime() / 1_000_000 },
    private val context: CoroutineContext = Dispatchers.Default,
) {
    /**
     * Submit an entry. [PasscodeOutcome.Unlocked] and [PasscodeOutcome.Duress] return after the lock has dropped (and, for duress, after
     * the wipe). Anything else returns at once.
     */
    suspend fun submit(entry: String): PasscodeOutcome = withContext(context + NonCancellable) {
        // Not cancellable: a screen rotation while the wipe runs must not stop it halfway, nor leave the lock stuck in "settling".
        val start = nowMillis()
        when (val outcome = controller.submit(entry)) {
            PasscodeOutcome.Unlocked -> {
                pad(start)
                controller.unlock()
                outcome
            }
            PasscodeOutcome.Duress -> {
                // Wipe BEFORE the lock drops, so what appears under it is the state after the wipe, never a frame of the old chats.
                try {
                    wipe()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    // Nothing to show. The keys were the first step; finishDuress erases the passcodes either way.
                }
                pad(start)
                controller.finishDuress()
                outcome
            }
            else -> outcome
        }
    }

    private suspend fun pad(start: Long) {
        val remaining = LATENCY_CEILING_MILLIS - (nowMillis() - start)
        if (remaining > 0) delay(remaining)
    }

    companion object {
        const val LATENCY_CEILING_MILLIS = 3_000L
    }
}
