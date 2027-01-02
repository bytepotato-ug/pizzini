package app.pizzini.android.store

import android.app.Activity
import android.content.Context

/** The build without a store (F-Droid, built from source): everything is open, no billing library is in the app. */
class StorePurchases(@Suppress("UNUSED_PARAMETER") context: Context) : StorePort {
    override val sells = false
    override fun start(onPurchases: (Boolean, Boolean) -> Unit, onPrice: (String) -> Unit, onProblem: (UnlockProblem) -> Unit) = Unit
    override fun refresh() = Unit
    override fun buy(activity: Activity) = Unit
}
