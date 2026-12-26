package app.pizzini.android.store

import android.app.Activity
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** What the store said. The Play build talks to Play Billing, the FOSS build has no store at all (`StorePurchases` in src/play and src/foss). */
interface StorePort {
    /** False in the FOSS build: nothing is sold, nothing is locked, nothing about a purchase is shown. */
    val sells: Boolean

    /** Connect and report. [onPurchases] gets every answer of the store, also "nothing bought". */
    fun start(onPurchases: (owned: Boolean, pending: Boolean) -> Unit, onPrice: (String) -> Unit, onProblem: (UnlockProblem) -> Unit)

    /** Ask again: a purchase may have been refunded or approved meanwhile. */
    fun refresh()

    fun buy(activity: Activity)
}

enum class UnlockProblem { STORE_UNAVAILABLE, NOTHING_TO_RESTORE, FAILED }

/**
 * Free download, 3 days with everything, then one purchase (`Unlock.swift`, same rules as on iOS). Google Play has no trial for a
 * one-time product, so the 3 days run in the app, from the first start with an identity.
 *
 * The gate covers starting something new: sending, adding a contact, creating a group. Receiving, reading, deleting, backup,
 * transfer, the app lock and the duress wipe never ask for a purchase. The start of the trial is one number in the app's plain
 * preferences: a duress wipe removes it with everything else, so it cannot tell that the app was used before.
 */
object UnlockRules {
    const val PRODUCT_ID = "unlock"
    const val TRIAL_DAYS = 3
    private const val DAY = 86_400_000L

    sealed interface Entitlement {
        data object NotStarted : Entitlement
        data class Trial(val daysRemaining: Int) : Entitlement
        data object TrialExpired : Entitlement
        data object Purchased : Entitlement
    }

    fun entitlement(trialStart: Long?, now: Long, owned: Boolean): Entitlement {
        if (owned) return Entitlement.Purchased
        if (trialStart == null) return Entitlement.NotStarted
        val left = TRIAL_DAYS * DAY - (now - trialStart)
        if (left <= 0) return Entitlement.TrialExpired
        return Entitlement.Trial(((left + DAY - 1) / DAY).toInt().coerceAtMost(TRIAL_DAYS))
    }

    /** Until the store has answered once nothing is locked: a slow or missing connection must never keep a paying user from writing. */
    fun allowsFullUse(sells: Boolean, loaded: Boolean, e: Entitlement): Boolean =
        !sells || !loaded || e is Entitlement.Trial || e == Entitlement.Purchased

    /** The banner of the chat list: only on the last day and after the trial. */
    fun showsBanner(sells: Boolean, loaded: Boolean, e: Entitlement): Boolean =
        sells && loaded && (e == Entitlement.TrialExpired || (e is Entitlement.Trial && e.daysRemaining <= 1))
}

class Unlock(private val store: StorePort, private val prefs: SharedPreferences, private val now: () -> Long = System::currentTimeMillis) {
    data class State(
        val entitlement: UnlockRules.Entitlement,
        val loaded: Boolean = false,
        val pending: Boolean = false,
        val price: String? = null,
        val problem: UnlockProblem? = null,
        /** The unlock screen lies over the current screen, so a draft below it is kept. */
        val presented: Boolean = false,
    )

    private var owned = false
    private var restoring = false
    private var started = false
    private val _state = MutableStateFlow(State(compute()))
    val state: StateFlow<State> = _state.asStateFlow()
    val sells: Boolean get() = store.sells

    private fun compute() = UnlockRules.entitlement(prefs.getLong(KEY_TRIAL, 0L).takeIf { it > 0 }, now(), owned)

    @Synchronized
    private fun update(change: (State) -> State) {
        _state.value = change(_state.value).copy(entitlement = compute())
    }

    fun start() {
        if (!store.sells || started) return
        started = true
        store.start(
            onPurchases = { o, p ->
                owned = o
                val nothing = restoring && !o
                restoring = false
                update { it.copy(loaded = true, pending = p, presented = it.presented && !o, problem = if (nothing) UnlockProblem.NOTHING_TO_RESTORE else it.problem) }
            },
            onPrice = { price -> update { it.copy(price = price) } },
            onProblem = { problem -> restoring = false; update { it.copy(problem = problem) } },
        )
    }

    /** The user has an identity now: the 3 days begin, once. */
    fun beginTrial() {
        if (!store.sells) return
        if (prefs.getLong(KEY_TRIAL, 0L) == 0L) prefs.edit().putLong(KEY_TRIAL, now()).apply()
        update { it }
    }

    /** On every return to the app. */
    fun refresh() {
        update { it }
        if (store.sells) store.refresh()
    }

    /** Call where the user starts something new. False: do nothing, the unlock screen is shown and the draft stays. */
    fun requireFullUse(): Boolean {
        update { it }
        val s = _state.value
        if (UnlockRules.allowsFullUse(store.sells, s.loaded, s.entitlement)) return true
        present()
        return false
    }

    fun present() = update { it.copy(presented = true) }
    fun dismiss() = update { it.copy(presented = false) }
    fun clearProblem() = update { it.copy(problem = null) }
    fun buy(activity: Activity) = store.buy(activity)

    fun restore() {
        restoring = true
        store.refresh()
    }

    companion object {
        const val KEY_TRIAL = "trialStart"
    }
}
