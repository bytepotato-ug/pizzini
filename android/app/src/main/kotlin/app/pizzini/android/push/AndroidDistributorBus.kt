package app.pizzini.android.push

import android.app.BroadcastOptions
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build

/**
 * [DistributorBus] over Android intents. Distributors are the apps with an exported broadcast receiver for
 * `org.unifiedpush.android.distributor.REGISTER` (the manifest declares the `queries` entry that lets us see them). Every intent
 * is explicit (addressed to one package), so no other app receives a token.
 */
class AndroidDistributorBus(private val context: Context) : DistributorBus {
    override fun distributors(): List<Distributor> {
        val pm = context.packageManager
        val probe = Intent(UnifiedPushProtocol.ACTION_REGISTER)
        val found = if (Build.VERSION.SDK_INT >= 33) {
            pm.queryBroadcastReceivers(probe, PackageManager.ResolveInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.queryBroadcastReceivers(probe, 0)
        }
        return found
            .mapNotNull { it.activityInfo }
            .filter { it.exported && it.packageName != context.packageName }
            .distinctBy { it.packageName }
            .map { Distributor(it.packageName, it.applicationInfo?.loadLabel(pm)?.toString() ?: it.packageName) }
            .sortedBy { it.label.lowercase() }
    }

    override fun register(distributor: String, token: String) {
        val i = Intent(UnifiedPushProtocol.ACTION_REGISTER).setPackage(distributor).apply {
            putExtra(UnifiedPushProtocol.EXTRA_TOKEN, token)
            // Older distributors (spec AND_2) want the package name and the feature list in the intent.
            putExtra(UnifiedPushProtocol.EXTRA_APPLICATION, context.packageName)
            putExtra(UnifiedPushProtocol.EXTRA_FEATURES, arrayOf("org.unifiedpush.android.distributor.feature.BYTES_MESSAGE"))
        }
        send(i)
    }

    override fun unregister(distributor: String, token: String) {
        send(Intent(UnifiedPushProtocol.ACTION_UNREGISTER).setPackage(distributor).putExtra(UnifiedPushProtocol.EXTRA_TOKEN, token).also {
            it.putExtra(UnifiedPushProtocol.EXTRA_APPLICATION, context.packageName)
        })
    }

    override fun ack(distributor: String, token: String, id: String) {
        context.sendBroadcast(
            Intent(UnifiedPushProtocol.ACTION_MESSAGE_ACK).setPackage(distributor)
                .putExtra(UnifiedPushProtocol.EXTRA_TOKEN, token)
                .putExtra(UnifiedPushProtocol.EXTRA_ID, id),
        )
    }

    /** How the distributor learns who sent it: the system shares our identity (Android 14), or a PendingIntent names us (before). */
    private fun send(intent: Intent) {
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                val options = BroadcastOptions.makeBasic().setShareIdentityEnabled(true)
                context.sendBroadcast(intent, null, options.toBundle())
            } else {
                val dummy = PendingIntent.getBroadcast(
                    context, 0, Intent(UnifiedPushProtocol.ACTION_DUMMY_APP).setPackage(context.packageName), PendingIntent.FLAG_IMMUTABLE,
                )
                intent.putExtra(UnifiedPushProtocol.EXTRA_PI, dummy)
                context.sendBroadcast(intent)
            }
        } catch (e: SecurityException) {
            // The distributor was removed between the query and the send; the next refresh notices.
        }
    }
}
