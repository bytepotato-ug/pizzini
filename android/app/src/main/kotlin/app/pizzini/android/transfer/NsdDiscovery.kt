package app.pizzini.android.transfer

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** No answer counts as a failure: a code for a service nobody can find would only run into the other phone's timeout. */
fun requireRegistered(answered: Boolean, errorCode: Int?) {
    check(answered && errorCode == null) { "the service could not be registered" }
}

/**
 * Which of the names seen on the network to try next. The exact name of the transfer comes first. Android renames a service
 * whose name is taken to "name (2)", so those count too, but only once the exact one had its chance; a candidate that was tried
 * is passed over while another one is left.
 */
class CandidatePicker(private val name: String) {
    private val attempts = HashMap<String, Int>()

    fun matches(candidate: String) = candidate == name || candidate.startsWith("$name (")

    fun next(seen: Collection<String>, exactOnly: Boolean): String? {
        if (exactOnly) return seen.firstOrNull { it == name && it !in attempts }
        return seen.filter(::matches).minWithOrNull(compareBy<String>({ attempts[it] ?: 0 }, { it != name }, { it }))
    }

    fun tried(candidate: String) {
        attempts[candidate] = (attempts[candidate] ?: 0) + 1
    }
}

/**
 * Network service discovery for the local transfer: the second file of the app that may use `android.net.nsd`
 * (see [TransferNet] and `NoDirectNetworkTest`). Android's NSD speaks mDNS on the local link only; there is nothing here that
 * reaches the internet. The service type is the one of the iOS app (`_pizzini-xfer._tcp`, PROTOCOL 21.3).
 */
class NsdDiscovery(context: Context) : Discovery {
    private val nsd: NsdManager = context.applicationContext.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val pickers = ConcurrentHashMap<String, CandidatePicker>()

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
        val answered = registered.await(5, TimeUnit.SECONDS)
        try {
            requireRegistered(answered, failed.get())
        } catch (e: IllegalStateException) {
            runCatching { nsd.unregisterService(listener) }
            throw e
        }
        return Discovery.Withdrawal { runCatching { nsd.unregisterService(listener) } }
    }

    override fun find(name: String, timeoutMs: Long): Discovery.Endpoint? {
        val picker = pickers.getOrPut(name) { CandidatePicker(name) }
        val seen = ConcurrentHashMap<String, NsdServiceInfo>()
        val startFailed = AtomicBoolean(false)
        val discovery = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                startFailed.set(true)
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onServiceLost(serviceInfo: NsdServiceInfo) {}
            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (picker.matches(serviceInfo.serviceName)) seen[serviceInfo.serviceName] = serviceInfo
            }
        }
        nsd.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, discovery)
        try {
            val start = System.nanoTime()
            fun elapsed() = (System.nanoTime() - start) / 1_000_000L
            while (elapsed() < timeoutMs && !startFailed.get()) {
                val next = picker.next(seen.keys, exactOnly = elapsed() < EXACT_NAME_FIRST_MS)
                if (next != null) {
                    picker.tried(next)
                    resolve(seen.getValue(next), (timeoutMs - elapsed()).coerceAtMost(RESOLVE_MS))?.let { return it }
                }
                Thread.sleep(100)
            }
        } finally {
            runCatching { nsd.stopServiceDiscovery(discovery) }
        }
        return null
    }

    private fun resolve(info: NsdServiceInfo, timeoutMs: Long): Discovery.Endpoint? {
        val done = CountDownLatch(1)
        val result = AtomicReference<Discovery.Endpoint?>(null)
        @Suppress("DEPRECATION")
        nsd.resolveService(
            info,
            object : NsdManager.ResolveListener {
                override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                    done.countDown()
                }

                override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                    @Suppress("DEPRECATION")
                    val host = serviceInfo.host?.hostAddress
                    if (host != null) result.set(Discovery.Endpoint(host.substringBefore('%'), serviceInfo.port))
                    done.countDown()
                }
            },
        )
        done.await(timeoutMs, TimeUnit.MILLISECONDS)
        return result.get()
    }

    companion object {
        const val SERVICE_TYPE = "_pizzini-xfer._tcp."
        private const val EXACT_NAME_FIRST_MS = 2_000L
        private const val RESOLVE_MS = 5_000L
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

    private fun linkAddresses() = cm.getLinkProperties(cm.activeNetwork)?.linkAddresses.orEmpty()

    /** The IPv4 address when there is one: it is what the name service of the other phone resolves to. */
    override fun localBindHost(): String? =
        linkAddresses().let { all -> all.firstOrNull { it.address.address.size == 4 } ?: all.firstOrNull() }?.address?.hostAddress

    override fun isSameSubnet(raw: ByteArray): Boolean = sameSubnet(linkAddresses().map { LinkPrefix(it.address.address, it.prefixLength) }, raw)
}
