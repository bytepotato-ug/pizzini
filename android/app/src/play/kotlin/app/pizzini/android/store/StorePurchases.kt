package app.pizzini.android.store

import android.app.Activity
import android.content.Context
import com.android.billingclient.api.AcknowledgePurchaseParams
import com.android.billingclient.api.BillingClient
import com.android.billingclient.api.BillingClient.BillingResponseCode
import com.android.billingclient.api.BillingClientStateListener
import com.android.billingclient.api.BillingFlowParams
import com.android.billingclient.api.BillingResult
import com.android.billingclient.api.PendingPurchasesParams
import com.android.billingclient.api.ProductDetails
import com.android.billingclient.api.Purchase
import com.android.billingclient.api.QueryProductDetailsParams
import com.android.billingclient.api.QueryPurchasesParams

/**
 * Google Play Billing. It talks to the Play Store app on the phone; that app makes the network connection, not Pizzini. The
 * library's own usage reporting to Google is switched off in src/play/AndroidManifest.xml. Nothing about a purchase reaches a relay.
 */
class StorePurchases(private val context: Context) : StorePort {
    override val sells = true
    private var client: BillingClient? = null
    @Volatile private var product: ProductDetails? = null
    private lateinit var onPurchases: (Boolean, Boolean) -> Unit
    private lateinit var onPrice: (String) -> Unit
    private lateinit var onProblem: (UnlockProblem) -> Unit

    override fun start(onPurchases: (Boolean, Boolean) -> Unit, onPrice: (String) -> Unit, onProblem: (UnlockProblem) -> Unit) {
        this.onPurchases = onPurchases
        this.onPrice = onPrice
        this.onProblem = onProblem
        val c = BillingClient.newBuilder(context)
            .setListener { result, purchases ->
                when (result.responseCode) {
                    // Ask for the whole list: the listener only gets what changed.
                    BillingResponseCode.OK, BillingResponseCode.ITEM_ALREADY_OWNED -> refresh()
                    BillingResponseCode.USER_CANCELED -> Unit
                    else -> onProblem(UnlockProblem.FAILED)
                }
                purchases?.let(::acknowledge)
            }
            .enablePendingPurchases(PendingPurchasesParams.newBuilder().enableOneTimeProducts().build())
            .enableAutoServiceReconnection()
            .build()
        client = c
        c.startConnection(object : BillingClientStateListener {
            override fun onBillingSetupFinished(result: BillingResult) {
                if (result.responseCode != BillingResponseCode.OK) return
                refresh()
                loadProduct()
            }

            override fun onBillingServiceDisconnected() = Unit
        })
    }

    override fun refresh() {
        val c = client ?: return
        c.queryPurchasesAsync(QueryPurchasesParams.newBuilder().setProductType(BillingClient.ProductType.INAPP).build()) { result, purchases ->
            if (result.responseCode != BillingResponseCode.OK) return@queryPurchasesAsync
            val ours = purchases.filter { UnlockRules.PRODUCT_ID in it.products }
            onPurchases(ours.any { it.purchaseState == Purchase.PurchaseState.PURCHASED }, ours.any { it.purchaseState == Purchase.PurchaseState.PENDING })
            acknowledge(ours)
        }
        if (product == null) loadProduct()
    }

    /** Google refunds a purchase that is not acknowledged within three days. */
    private fun acknowledge(purchases: List<Purchase>) {
        for (p in purchases) if (p.purchaseState == Purchase.PurchaseState.PURCHASED && !p.isAcknowledged) {
            client?.acknowledgePurchase(AcknowledgePurchaseParams.newBuilder().setPurchaseToken(p.purchaseToken).build()) { }
        }
    }

    private fun loadProduct() {
        val c = client ?: return
        val wanted = QueryProductDetailsParams.Product.newBuilder().setProductId(UnlockRules.PRODUCT_ID).setProductType(BillingClient.ProductType.INAPP).build()
        c.queryProductDetailsAsync(QueryProductDetailsParams.newBuilder().setProductList(listOf(wanted)).build()) { _, answer ->
            val d = answer.productDetailsList.firstOrNull() ?: return@queryProductDetailsAsync
            product = d
            d.oneTimePurchaseOfferDetails?.formattedPrice?.let(onPrice)
        }
    }

    override fun buy(activity: Activity) {
        val c = client
        val d = product
        if (c == null || d == null) {
            loadProduct()
            onProblem(UnlockProblem.STORE_UNAVAILABLE)
            return
        }
        val item = BillingFlowParams.ProductDetailsParams.newBuilder().setProductDetails(d).build()
        c.launchBillingFlow(activity, BillingFlowParams.newBuilder().setProductDetailsParamsList(listOf(item)).build())
    }
}
