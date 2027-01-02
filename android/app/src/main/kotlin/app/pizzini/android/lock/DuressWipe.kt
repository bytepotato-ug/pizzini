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
 * A duress wipe that could not confirm everything gone is finished the next time the app comes to the front. The mark for that
 * lives where nobody without the keys can see it (a sealed blob of the fresh storage, which a fresh install has too), so the
 * emptied phone looks no different for it.
 */
class IncompleteWipe(private val mark: Mark) {
    interface Mark {
        fun isSet(): Boolean
        fun set(value: Boolean)
    }

    /** Also held in memory: a wipe that failed badly enough may have no storage to write into. */
    private var pending = false

    fun record(complete: Boolean) {
        pending = !complete
        // A failed write leaves the memory of this process, which is all there is then.
        runCatching { mark.set(!complete) }
    }

    /**
     * [hasIdentity]: false is the state the wipe leaves behind, where erasing again costs nothing. True means somebody has set
     * the app up anew, and that identity is never erased: the mark is dropped instead. Null: not known yet, try again later.
     */
    suspend fun retry(hasIdentity: Boolean?, wipe: suspend () -> Boolean) {
        if (!pending && !runCatching { mark.isSet() }.getOrDefault(false)) return
        when (hasIdentity) {
            null -> return
            true -> record(complete = true)
            false -> record(wipe())
        }
    }
}

/**
 * The slowest duress wipe seen in this process, kept in memory only: a stored value would itself be a trace of a wipe. Once a wipe
 * has overrun the fixed part of the ceiling, every later entry is padded past it, so the overrun cannot be told apart a second time.
 */
class WipeFloor {
    @Volatile
    private var slowestMillis = -1L

    /** Record how long a wipe took. Only ever raises the floor. */
    @Synchronized
    fun observe(wipeMillis: Long) {
        if (wipeMillis > slowestMillis) slowestMillis = wipeMillis
    }

    /** The slowest wipe seen plus [MARGIN_MILLIS], or 0 when none has run in this process. */
    fun millis(): Long = slowestMillis.let { if (it < 0) 0L else it + MARGIN_MILLIS }

    companion object {
        /** Headroom so that a wipe a little slower than the slowest one seen still fits under the ceiling. */
        const val MARGIN_MILLIS = 500L

        /** The one floor of the running app. */
        val PROCESS = WipeFloor()
    }
}

/**
 * The lock screen's brain: one entry, then what follows it. [LockController] decides; this runs the slow parts off the main thread
 * and keeps the timing.
 *
 * **Fixed latency.** From the moment an entry is submitted to the moment the lock drops, an app passcode and a duress passcode take
 * the same time ([ceilingMillis]). The duress wipe takes visibly longer than an unlock, and a coercer with a stopwatch would read
 * the difference as "that was the duress passcode". So the real unlock waits out the same ceiling. The ceiling grows with the
 * measured cost of the check (a slow phone has a slow wipe too) and with the slowest wipe seen so far ([WipeFloor]), so a wipe that
 * is slower than the fixed part cannot be told apart more than once per process. The first such wipe stays visible: that remainder
 * cannot be closed without knowing the wipe time in advance.
 */
class LockCoordinator(
    val controller: LockController,
    private val wipe: suspend () -> Boolean,
    private val nowMillis: () -> Long = { System.nanoTime() / 1_000_000 },
    private val context: CoroutineContext = Dispatchers.Default,
    private val wipeFloor: WipeFloor = WipeFloor.PROCESS,
) {
    /**
     * Submit an entry. [PasscodeOutcome.Unlocked] and [PasscodeOutcome.Duress] return after the lock has dropped (and, for duress, after
     * the wipe). Anything else returns at once.
     */
    suspend fun submit(entry: String): PasscodeOutcome = withContext(context + NonCancellable) {
        // Not cancellable: a screen rotation while the wipe runs must not stop it halfway, nor leave the lock stuck in "settling".
        val start = nowMillis()
        // Read before this entry's own wipe can raise it: the first overrunning wipe is the one that stays visible, so it must not
        // be padded by the margin it has just set.
        val floorMillis = wipeFloor.millis()
        // A lock state that cannot be read or written by any error is "not available", never a crash of the lock screen.
        val checked = try {
            controller.submit(entry)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            PasscodeOutcome.Unavailable
        }
        val checkMillis = nowMillis() - start
        when (val outcome = checked) {
            PasscodeOutcome.Unlocked -> {
                pad(start, checkMillis, floorMillis)
                controller.unlock()
                outcome
            }
            PasscodeOutcome.Duress -> {
                // Wipe BEFORE the lock drops, so what appears under it is the state after the wipe, never a frame of the old chats.
                val wipeStart = nowMillis()
                try {
                    wipe()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    // Nothing to show. The keys were the first step; finishDuress erases the passcodes either way.
                }
                wipeFloor.observe(nowMillis() - wipeStart)
                pad(start, checkMillis, floorMillis)
                controller.finishDuress()
                outcome
            }
            else -> outcome
        }
    }

    private suspend fun pad(start: Long, checkMillis: Long, floorMillis: Long) {
        val remaining = ceilingMillis(checkMillis, floorMillis) - (nowMillis() - start)
        if (remaining > 0) delay(remaining)
    }

    companion object {
        /** The least time an entry takes, whatever else is measured. */
        const val LATENCY_CEILING_MILLIS = 3_000L

        /**
         * How many times the check a wipe may take. The wipe holds about two checks of key derivation plus file work and key
         * generation, so three leaves the rest roughly the same again. Derived, not measured on a device.
         */
        const val CHECK_FACTOR = 3L

        /** The same formula as on iOS: `max(3 s, 3 * check, wipe floor)`. */
        fun ceilingMillis(checkMillis: Long, wipeFloorMillis: Long): Long =
            maxOf(LATENCY_CEILING_MILLIS, CHECK_FACTOR * checkMillis, wipeFloorMillis)
    }
}
