package app.pizzini.android.lock

import app.pizzini.android.security.KeyUnavailableException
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

    /** Too many recent failures: no verification ran. */
    data class LockedOut(val retryAtMillis: Long) : PasscodeOutcome

    /** The hard ceiling is passed. Recovery is to reinstall the app; nothing is wiped. */
    data object PermanentlyLocked : PasscodeOutcome

    /** The lock state cannot be read right now (the Keystore refuses while the phone is locked). */
    data object Unavailable : PasscodeOutcome
}

enum class PasscodeError { EMPTY, TOO_SHORT, SAME_AS_EXISTING, TOO_SIMILAR_TO_REAL, REAL_INCORRECT, NO_REAL_PASSCODE, SAVE_FAILED, DERIVATION_FAILED }

class PasscodeException(val error: PasscodeError) : Exception(error.name)

/**
 * The lock: when the app is locked, what unlocks it, and the passcodes. Pure Kotlin (no Android class), so every rule is tested on
 * the JVM. The rules are those of `LockManager.swift`:
 *
 *  * A cold start is locked when a passcode (app or duress) is set. The process has no memory of an unlock.
 *  * When the app leaves the screen the monotonic time is noted ([uptimeMillis] counts through sleep and cannot be moved by changing
 *    the clock). When it comes back, it is locked if the time away reached the auto lock time. **Fail closed**: a return without
 *    a note locks.
 *  * An attempt first asks the lockout policy; a blocked attempt returns at once and runs no password hash. After the check the
 *    new lockout state is written in EVERY case (real, duress and wrong take the same path, one write of a fixed size record).
 *  * While a duress wipe is running (or an unlock is settling) every further entry is answered "wrong".
 *
 * Attempts are serialised by one lock, so guesses cannot run in parallel.
 */
class LockController(
    private val store: LockStateStore,
    private val verifier: PasscodeVerifier,
    private val wallClockMillis: () -> Long,
    private val uptimeMillis: () -> Long,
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
        val now = wallClockMillis()
        val prior = state.lockout
        when (val d = policy.decision(prior.attempts, prior.lastFailedAtMillis, now)) {
            LockoutDecision.PermanentlyLocked -> return PasscodeOutcome.PermanentlyLocked
            is LockoutDecision.Blocked -> return PasscodeOutcome.LockedOut(d.retryAtMillis)
            LockoutDecision.Allow -> Unit
        }
        val match = verifier.check(entry, state.real, state.duress)
        val next = state.copy(lockout = LockoutPolicy.nextState(match, prior, now))
        store.save(next)
        state = next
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
        state = LockState.EMPTY
        loaded = true
        publish()
    }

    // ───── settings ─────

    /** Is [entry] the app passcode? Does not touch the lockout counter (this only runs in an unlocked app). */
    fun verifyReal(entry: String): Boolean = mutex.withLock {
        val real = state.real.takeIf { ensureLoaded() } ?: return false
        verifier.verify(entry, real)
    }

    /**
     * Set or change the app passcode. When one is set, [current] must be it. The new one must be at least [PasscodeRules.MIN_LENGTH]
     * long and must not be the duress passcode (that would wipe at every legitimate unlock).
     */
    fun setPasscode(new: String, current: String?) = mutex.withLock {
        requireLoaded()
        val real = state.real
        if (real != null && (current == null || !verifier.verify(current, real))) throw PasscodeException(PasscodeError.REAL_INCORRECT)
        validateLength(new)
        val duress = state.duress
        if (duress != null && verifier.verify(new, duress)) throw PasscodeException(PasscodeError.SAME_AS_EXISTING)
        val slot = makeSlot(new)
        commit(state.copy(real = slot))
    }

    /**
     * Set or change the duress passcode. Needs the app passcode ([currentReal]), because only its plaintext can be compared with the
     * new value by edit distance. A value within one typo of the app passcode is refused.
     */
    fun setDuressPasscode(new: String, currentReal: String) = mutex.withLock {
        requireLoaded()
        val real = state.real ?: throw PasscodeException(PasscodeError.NO_REAL_PASSCODE)
        if (!verifier.verify(currentReal, real)) throw PasscodeException(PasscodeError.REAL_INCORRECT)
        // The order of the iOS setter: re-authentication, then the typo neighbourhood, then the length.
        if (PasscodeRules.duressTooSimilarToReal(currentReal, new)) throw PasscodeException(PasscodeError.TOO_SIMILAR_TO_REAL)
        validateLength(new)
        val slot = makeSlot(new)
        commit(state.copy(duress = slot))
    }

    fun removeDuressPasscode() = mutex.withLock {
        requireLoaded()
        commit(state.copy(duress = null))
    }

    /** Turn the app passcode off (the duress passcode with it: it means nothing alone). [current] must be the app passcode. */
    fun removePasscode(current: String) = mutex.withLock {
        requireLoaded()
        val real = state.real ?: return@withLock
        if (!verifier.verify(current, real)) throw PasscodeException(PasscodeError.REAL_INCORRECT)
        commit(state.copy(real = null, duress = null))
        if (!state.gateActive) _locked.value = false
    }

    fun setAutoLock(value: AutoLock) = mutex.withLock {
        requireLoaded()
        commit(state.copy(autoLock = value))
    }

    // ───── internals ─────

    private fun validateLength(passcode: String) {
        if (passcode.isEmpty()) throw PasscodeException(PasscodeError.EMPTY)
        if (PasscodeRules.length(passcode) < PasscodeRules.MIN_LENGTH) throw PasscodeException(PasscodeError.TOO_SHORT)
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
        } catch (e: KeyUnavailableException) {
            false
        }
    }

    private fun publish() {
        _config.value = LockConfig(state.real != null, state.duress != null, state.autoLock)
    }
}
