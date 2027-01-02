package app.pizzini.android.lock

import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** What the settings screen needs to know about the lock. No secret in it. */
data class LockConfig(val hasPasscode: Boolean, val hasDuress: Boolean, val autoLock: AutoLock) {
    companion object {
        val NONE = LockConfig(false, false, AutoLock.IMMEDIATELY)
    }
}

/** The result of typing a passcode at the lock screen (`LockManager.PasscodeOutcome`). */
sealed interface PasscodeOutcome {
    /** The app passcode. The lock stays up until [LockController.unlock]. */
    data object Unlocked : PasscodeOutcome

    /** The duress passcode. The caller MUST wipe and only then call [LockController.finishDuress]. */
    data object Duress : PasscodeOutcome

    data object Wrong : PasscodeOutcome

    /** Too many recent failures: this entry did not count and cannot unlock. */
    data class LockedOut(val retryAtMillis: Long) : PasscodeOutcome

    /** The lock state cannot be read right now (the Keystore refuses while the phone is locked). */
    data object Unavailable : PasscodeOutcome
}

/** The result of re-typing the app passcode in the settings ([LockController.confirmCurrent]). */
sealed interface ConfirmOutcome {
    data object Ok : ConfirmOutcome

    data object Wrong : ConfirmOutcome

    /** Too many recent failures: nothing was checked. */
    data class Blocked(val retryAtMillis: Long) : ConfirmOutcome

    /** The lock state cannot be read or written right now: nothing was checked. */
    data object Unavailable : ConfirmOutcome
}

enum class PasscodeError {
    EMPTY, TOO_SHORT, TOO_WEAK, SAME_AS_EXISTING, TOO_SIMILAR_TO_REAL, REAL_INCORRECT, NO_REAL_PASSCODE, SAVE_FAILED, DERIVATION_FAILED,

    /** Too many recent wrong entries: the current passcode was not checked ([PasscodeException.retryAtMillis] says until when). */
    LOCKED_OUT,

    /** The lock state cannot be read or written right now: the current passcode was not checked. */
    UNAVAILABLE,

    /** The device confirmation the change needs is missing, cancelled, used up or too old. */
    NOT_CONFIRMED,
}

class PasscodeException(val error: PasscodeError, val retryAtMillis: Long = 0L) : Exception(error.name)

/**
 * The lock: when the app is locked, what unlocks it, and the passcodes. Pure Kotlin (no Android class), so every rule is tested on
 * the JVM. The rules are those of `LockManager.swift`:
 *
 *  * A cold start is locked when a passcode (app or duress) is set. The process has no memory of an unlock.
 *  * When the app leaves the screen the monotonic time is noted ([uptimeMillis] counts through sleep and cannot be moved by changing
 *    the clock). When it comes back, it is locked if the time away reached the auto lock time. **Fail closed**: a return without
 *    a note locks.
 *  * An attempt first asks the lockout policy. The attempt is counted and written BEFORE the check (a process that dies mid-check
 *    still counted), and written again after it in EVERY case (real, duress and wrong take the same path, two writes of a fixed
 *    size record). The check runs even while blocked, so the time taken says nothing: a blocked duress passcode still wipes, a
 *    blocked real passcode only gets the waiting message and is not counted. The wait runs on the monotonic clock.
 *  * While a duress wipe is running (or an unlock is settling) every further entry is answered "wrong".
 *
 * Attempts are serialised by one lock, so guesses cannot run in parallel.
 */
class LockController(
    private val store: LockStateStore,
    private val verifier: PasscodeVerifier,
    private val wallClockMillis: () -> Long,
    private val uptimeMillis: () -> Long,
    private val bootId: () -> Long = { LockoutState.NONE },
    private val policy: LockoutPolicy = LockoutPolicy.PRODUCTION,
) {
    private val mutex = ReentrantLock()
    private var state: LockState = LockState.EMPTY
    private var loaded = false

    private val _locked = MutableStateFlow(false)

    /** True while the lock screen must cover everything. */
    val locked: StateFlow<Boolean> = _locked.asStateFlow()

    private val _config = MutableStateFlow(LockConfig.NONE)
    val config: StateFlow<LockConfig> = _config.asStateFlow()

    @Volatile
    var busy: Boolean = false
        private set

    private var resetReported = false
    private val _resetNotice = MutableStateFlow(false)

    /** True when the lock was started afresh at this start because its key was lost; the app says so once ([acknowledgeResetNotice]). */
    val resetNotice: StateFlow<Boolean> = _resetNotice.asStateFlow()

    fun acknowledgeResetNotice() {
        _resetNotice.value = false
    }

    private var backgroundedAt: Long? = null
    private var configurationChange = false

    init {
        // Cold launch. If the state cannot be read yet (the Keystore waits for the first unlock), stay locked and try again at the
        // first entry: failing open would make a restart a way around the lock.
        mutex.withLock {
            if (!ensureLoaded()) _locked.value = true else _locked.value = state.gateActive
        }
    }

    /** The lock gate is on (a passcode is set). */
    val gateActive: Boolean get() = mutex.withLock { ensureLoaded(); state.gateActive }

    // ───── scene hooks ─────

    /** The app left the screen. */
    fun onBackgrounded() = mutex.withLock {
        backgroundedAt = uptimeMillis()
    }

    /** The activity is being recreated (rotation): not a visit to the background, the lock decision is skipped once. */
    fun onConfigurationChange() = mutex.withLock {
        configurationChange = true
    }

    /** The app came back. */
    fun onForegrounded() = mutex.withLock {
        if (configurationChange) {
            configurationChange = false
            return@withLock
        }
        if (!ensureLoaded()) {
            _locked.value = true
            return@withLock
        }
        if (!state.gateActive) {
            backgroundedAt = null
            return@withLock
        }
        val since = backgroundedAt
        backgroundedAt = null
        // Fail closed when no note exists (a scene that came back without going to the background).
        if (since == null || uptimeMillis() - since >= state.autoLock.seconds * 1000) _locked.value = true
    }

    /** Lock now (for a "lock now" action). */
    fun lockNow() = mutex.withLock {
        if (ensureLoaded() && state.gateActive) _locked.value = true
    }

    // ───── entry ─────

    /**
     * Check a passcode typed at the lock screen. Slow (two Argon2id runs): call it off the main thread. On [PasscodeOutcome.Unlocked]
     * and [PasscodeOutcome.Duress] the controller is [busy] until [unlock] / [finishDuress], and refuses further entries.
     */
    fun submit(entry: String): PasscodeOutcome = mutex.withLock {
        if (busy) return PasscodeOutcome.Wrong
        if (!ensureLoaded()) return PasscodeOutcome.Unavailable
        val gate = openGate()
        if (gate is Gate.Unavailable) return PasscodeOutcome.Unavailable
        // Runs in every case, blocked or not: same cost, same time, and a duress passcode is never held back by the wait.
        val match = verifier.check(entry, state.real, state.duress)
        if (gate is Gate.Blocked) {
            if (match != Match.DURESS) return PasscodeOutcome.LockedOut(gate.retryAtMillis)
            busy = true
            return PasscodeOutcome.Duress
        }
        gate as Gate.Open
        // Second write, same shape in all three branches. A failure here keeps the counted state on disk, which only errs towards a wait.
        writeLockout(LockoutPolicy.nextState(match, gate.counted))
        when (match) {
            Match.REAL -> {
                busy = true
                PasscodeOutcome.Unlocked
            }
            Match.DURESS -> {
                busy = true
                PasscodeOutcome.Duress
            }
            Match.NEITHER -> PasscodeOutcome.Wrong
        }
    }

    /**
     * Is [entry] the app passcode? For the settings, where the person is already in. It shares the counter with [submit], so the
     * settings are no second place to guess: same steps, but the duress passcode counts as wrong and wipes nothing, and nothing is
     * checked while blocked. Slow (two Argon2id runs): call it off the main thread.
     */
    fun confirmCurrent(entry: String): ConfirmOutcome = mutex.withLock {
        if (!ensureLoaded()) return ConfirmOutcome.Unavailable
        val gate = openGate()
        if (gate is Gate.Unavailable) return ConfirmOutcome.Unavailable
        if (gate is Gate.Blocked) return ConfirmOutcome.Blocked(gate.retryAtMillis)
        gate as Gate.Open
        val real = state.real
        val match = if (real == null) Match.NEITHER else verifier.check(entry, real, state.duress)
        writeLockout(if (match == Match.REAL) LockoutState.EMPTY else gate.counted)
        if (match == Match.REAL) ConfirmOutcome.Ok else ConfirmOutcome.Wrong
    }

    private sealed interface Gate {
        data object Unavailable : Gate

        data class Blocked(val retryAtMillis: Long) : Gate

        /** [counted] is already on disk. */
        data class Open(val counted: LockoutState) : Gate
    }

    /** Steps 2 and 3 of an attempt: ask the policy and, when it allows, count the attempt on disk before anything is checked. */
    private fun openGate(): Gate {
        val wall = wallClockMillis()
        val mono = uptimeMillis()
        val boot = bootId()
        val prior = state.lockout
        return when (val d = policy.decision(prior, mono, boot, wall)) {
            is LockoutDecision.Blocked -> {
                // A wait that starts again from now is stored, so it also holds across a restart of the app. A failed write only means
                // the wait is measured again at the next attempt.
                d.restamped?.let { writeLockout(it) }
                Gate.Blocked(d.retryAtMillis)
            }
            LockoutDecision.Allow -> {
                val counted = LockoutPolicy.counted(prior, wall, mono, boot)
                // One more try, then give up without checking: an attempt that cannot be counted must not be free.
                if (writeLockout(counted) || writeLockout(counted)) Gate.Open(counted) else Gate.Unavailable
            }
        }
    }

    private fun writeLockout(lockout: LockoutState): Boolean {
        val next = state.copy(lockout = lockout)
        if (!store.save(next)) {
            // No notice on screen (as on iOS); the line is there for a bug report.
            Log.w("Pizzini", "the lock state could not be saved")
            return false
        }
        state = next
        return true
    }

    /** Drop the lock after an [PasscodeOutcome.Unlocked]. */
    fun unlock() = mutex.withLock {
        _locked.value = false
        busy = false
    }

    /**
     * Drop the lock after a duress wipe. The passcodes go too (the state after the wipe is a fresh install), whatever the wipe
     * itself reported: the user must never be left with a lock screen whose passcodes are the ones the coercer just saw.
     */
    fun finishDuress() = mutex.withLock {
        eraseAllLocked()
        _locked.value = false
        busy = false
    }

    /** Erase the lock state for good (the duress wipe, in its own step). */
    fun eraseAll() = mutex.withLock { eraseAllLocked() }

    private fun eraseAllLocked() {
        store.erase()
        _resetNotice.value = false
        resetReported = false
        state = LockState.EMPTY
        loaded = true
        publish()
    }

    // ───── settings ─────

    /**
     * Set or change the app passcode. When one is set, [current] must be it, checked like an entry at the lock screen (it counts
     * towards the same limit, so the settings are no place to guess it). The first passcode on a phone has no current one to ask
     * for; it needs a fresh [confirmation] from the device lock instead, so that a phone left open cannot be given a passcode its
     * owner does not know. The new one must be at least [PasscodeRules.MIN_LENGTH] long, not an easy guess ([PasscodeRules.isWeak]) and
     * must not be the duress passcode (that would wipe at every legitimate unlock).
     */
    fun setPasscode(new: String, current: String?, confirmation: Confirmation? = null) = mutex.withLock {
        requireLoaded()
        // The form is checked before the current passcode is, so a malformed or weak new code costs no attempt of the shared budget.
        validateNew(new)
        if (state.real != null) {
            requireCurrent(current)
        } else if (!confirmation.permitsSettingChange()) {
            throw PasscodeException(PasscodeError.NOT_CONFIRMED)
        }
        val duress = state.duress
        if (duress != null && verifier.verify(new, duress)) throw PasscodeException(PasscodeError.SAME_AS_EXISTING)
        val slot = makeSlot(new)
        commit(state.copy(real = slot))
    }

    /**
     * Set or change the duress passcode. Needs the app passcode ([currentReal]), because only its plaintext can be compared with the
     * new value by edit distance. A value within one typo of the app passcode is refused, and so is an easy guess.
     */
    fun setDuressPasscode(new: String, currentReal: String) = mutex.withLock {
        requireLoaded()
        if (state.real == null) throw PasscodeException(PasscodeError.NO_REAL_PASSCODE)
        validateNew(new)
        requireCurrent(currentReal)
        if (PasscodeRules.duressTooSimilarToReal(currentReal, new)) throw PasscodeException(PasscodeError.TOO_SIMILAR_TO_REAL)
        val slot = makeSlot(new)
        commit(state.copy(duress = slot))
    }

    /**
     * Turn the duress passcode off. Needs the app passcode ([current]): whoever holds the open phone must not be able to disarm the
     * protection quietly. Without an app passcode there is nothing to ask for.
     */
    fun removeDuressPasscode(current: String) = mutex.withLock {
        requireLoaded()
        if (state.real != null) requireCurrent(current)
        commit(state.copy(duress = null))
    }

    /** Turn the app passcode off (the duress passcode with it: it means nothing alone). [current] must be the app passcode. */
    fun removePasscode(current: String) = mutex.withLock {
        requireLoaded()
        if (state.real == null) return@withLock
        requireCurrent(current)
        commit(state.copy(real = null, duress = null))
        if (!state.gateActive) _locked.value = false
    }

    /**
     * Change how long the app stays unlocked. Making it longer ([AutoLock.loosens]) needs a fresh [confirmation] from the device
     * lock; making it shorter never does.
     */
    fun setAutoLock(value: AutoLock, confirmation: Confirmation? = null) = mutex.withLock {
        requireLoaded()
        if (state.autoLock.loosens(value) && !confirmation.permitsSettingChange()) throw PasscodeException(PasscodeError.NOT_CONFIRMED)
        commit(state.copy(autoLock = value))
    }

    // The caller holds the lock. A wrong entry, a block and an unreadable state each end the change before anything is written.
    private fun requireCurrent(current: String?) {
        if (current == null) throw PasscodeException(PasscodeError.REAL_INCORRECT)
        when (val r = confirmCurrent(current)) {
            ConfirmOutcome.Ok -> Unit
            ConfirmOutcome.Wrong -> throw PasscodeException(PasscodeError.REAL_INCORRECT)
            is ConfirmOutcome.Blocked -> throw PasscodeException(PasscodeError.LOCKED_OUT, r.retryAtMillis)
            ConfirmOutcome.Unavailable -> throw PasscodeException(PasscodeError.UNAVAILABLE)
        }
    }

    // ───── internals ─────

    /** The rules for a code that is being chosen (not for one that is typed to unlock): not empty, long enough, not an easy guess. */
    private fun validateNew(passcode: String) {
        if (passcode.isEmpty()) throw PasscodeException(PasscodeError.EMPTY)
        if (PasscodeRules.length(passcode) < PasscodeRules.MIN_LENGTH) throw PasscodeException(PasscodeError.TOO_SHORT)
        if (PasscodeRules.isWeak(passcode)) throw PasscodeException(PasscodeError.TOO_WEAK)
    }

    private fun makeSlot(passcode: String): ByteArray = try {
        verifier.makeSlot(passcode)
    } catch (e: Exception) {
        throw PasscodeException(PasscodeError.DERIVATION_FAILED)
    }

    private fun commit(next: LockState) {
        if (!store.save(next)) throw PasscodeException(PasscodeError.SAVE_FAILED)
        state = next
        publish()
    }

    private fun requireLoaded() {
        if (!ensureLoaded()) throw PasscodeException(PasscodeError.SAVE_FAILED)
    }

    private fun ensureLoaded(): Boolean {
        if (loaded) return true
        return try {
            state = store.load()
            loaded = true
            publish()
            true
        } catch (e: Exception) {
            // Not only KeyUnavailableException: a provider or file error of any kind leaves the app locked, never open and never dead.
            // Errors (out of memory and the like) are not caught on purpose.
            false
        }
    }

    private fun publish() {
        // Once per reset: a dismissed notice must not come back with the next save.
        if (store.wasReset && !resetReported) {
            resetReported = true
            _resetNotice.value = true
        }
        _config.value = LockConfig(state.real != null, state.duress != null, state.autoLock)
    }
}
