package app.pizzini.android.transfer

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Network service discovery for the local transfer: the second file of the app that may use `android.net.nsd`
 * (see [TransferNet] and `NoDirectNetworkTest`). Android's NSD speaks mDNS on the local link only; there is nothing here that
 * reaches the internet. The service type is the one of the iOS app (`_pizzini-xfer._tcp`, PROTOCOL 21.3).
 */
class NsdDiscovery(context: Context) : Discovery {
    private val nsd: NsdManager = context.applicationContext.getSystemService(Context.NSD_SERVICE) as NsdManager

    override fun publish(name: String, port: Int): Discovery.Withdrawal {
        val info = NsdServiceInfo().apply {
            serviceName = name
            serviceType = SERVICE_TYPE
            this.port = port
        }
        val registered = CountDownLatch(1)
        val failed = AtomicReference<Int?>(null)
        val listener = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(serviceInfo: NsdServiceInfo) {
                registered.countDown()
            }

            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                failed.set(errorCode)
                registered.countDown()
            }

            override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) {}
            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
        }
        nsd.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener)
        // The registration is asynchronous; the QR code may be shown a moment before it is complete, so wait a little but do not block for long.
        registered.await(5, TimeUnit.SECONDS)
        if (failed.get() != null) throw IllegalStateException("the service could not be registered")
        return Discovery.Withdrawal { runCatching { nsd.unregisterService(listener) } }
    }

    override fun find(name: String, timeoutMs: Long): Discovery.Endpoint? {
        val found = CountDownLatch(1)
        val result = AtomicReference<Discovery.Endpoint?>(null)
        val resolving = java.util.concurrent.atomic.AtomicBoolean(false)
        val discovery = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                found.countDown()
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onServiceLost(serviceInfo: NsdServiceInfo) {}
            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                // Android adds " (2)" to a name that is taken; the name of a transfer is fresh every time, so a prefix is enough.
                val n = serviceInfo.serviceName
                if (n != name && !n.startsWith("$name (")) return
                if (!resolving.compareAndSet(false, true)) return
                @Suppress("DEPRECATION")
                nsd.resolveService(
                    serviceInfo,
                    object : NsdManager.ResolveListener {
                        override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                            resolving.set(false)
                        }

                        override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                            @Suppress("DEPRECATION")
                            val host = serviceInfo.host?.hostAddress
                            if (host != null) {
                                result.set(Discovery.Endpoint(host.substringBefore('%'), serviceInfo.port))
                                found.countDown()
                            } else {
                                resolving.set(false)
                            }
                        }
                    },
                )
            }
        }
        nsd.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, discovery)
        try {
            found.await(timeoutMs, TimeUnit.MILLISECONDS)
        } finally {
            runCatching { nsd.stopServiceDiscovery(discovery) }
        }
        return result.get()
    }

    companion object {
        const val SERVICE_TYPE = "_pizzini-xfer._tcp."
    }
}

/** Wi-Fi or Ethernet, and not through a VPN: the Android counterpart of the path check of the iOS transfer. */
class AndroidNetworkPolicy(context: Context) : NetworkPolicy {
    private val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    override fun isLocalLink(): Boolean {
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return false
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
    }
}
