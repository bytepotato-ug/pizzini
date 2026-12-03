package app.pizzini.android

import android.app.Application
import android.content.Context
import app.pizzini.android.engine.ArtiRuntime
import app.pizzini.android.engine.PizziniEngine
import app.pizzini.android.security.KeyUnavailableException
import app.pizzini.android.security.KeystoreKeyWrapper
import app.pizzini.android.storage.SealedFileStorage
import app.pizzini.android.storage.StorageCorruptException
import app.pizzini.android.trust.TransparencyLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File

/** Where the app is in its start: what the root composable shows. */
sealed interface Phase {
    data object Loading : Phase

    /** Fresh install: no identity yet. */
    data object Onboarding : Phase

    /** The Keystore key cannot be used (device locked). Retried on the next unlock. */
    data object Locked : Phase

    /** Stored data does not open. The app never replaces it with a new identity by itself. */
    data class Failed(val reason: String) : Phase

    data class Ready(val engine: PizziniEngine) : Phase
}

/**
 * The process wide object graph: storage, Tor, engine. Lives in the Application so the activity and the "stay reachable"
 * service share one engine. Plain constructor wiring, no injection framework.
 */
class AppGraph(private val app: Application) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val mutex = Mutex()

    /** Start and stop of the engine, one after the other. */
    private val serial = Dispatchers.IO.limitedParallelism(1)
    private val _phase = MutableStateFlow<Phase>(Phase.Loading)
    val phase: StateFlow<Phase> = _phase.asStateFlow()
    private val prefs = app.getSharedPreferences("pizzini.ui", Context.MODE_PRIVATE)

    private var wrapper: KeystoreKeyWrapper? = null
    private var storage: SealedFileStorage? = null
    private var trust: TransparencyLog = TransparencyLog.EMPTY

    @Volatile
    var activityVisible: Boolean = false
        private set

    /** The user switched "stay reachable" on. A per user convenience flag, not a secret. */
    var stayReachable: Boolean
        get() = prefs.getBoolean(KEY_STAY, false)
        set(v) = prefs.edit().putBoolean(KEY_STAY, v).apply()

    val engine: PizziniEngine? get() = (phase.value as? Phase.Ready)?.engine

    /** Open storage and, when an identity exists, the engine. Safe to call again after `Locked` or `Failed`. */
    fun ensureLoaded() {
        if (phase.value is Phase.Ready || phase.value is Phase.Onboarding) return
        scope.launch { load() }
    }

    private suspend fun load() {
        mutex.withLock { loadLocked() }
    }

    private fun loadLocked() {
        if (phase.value is Phase.Ready || phase.value is Phase.Onboarding) return
        try {
            val w = wrapper ?: KeystoreKeyWrapper(app.packageManager).also { wrapper = it }
            val s = storage ?: SealedFileStorage(File(app.noBackupFilesDir, "pizzini"), w).also { storage = it }
            trust = loadTrust()
            if (!s.hasIdentity()) {
                _phase.value = Phase.Onboarding
                return
            }
            _phase.value = Phase.Ready(openEngine(PizziniEngine.restoreIdentity(s), s, w))
            onVisibilityOrStayChanged()
        } catch (e: KeyUnavailableException) {
            _phase.value = Phase.Locked
        } catch (e: StorageCorruptException) {
            _phase.value = Phase.Failed(e.message ?: "storage")
        } catch (e: Exception) {
            _phase.value = Phase.Failed(e.javaClass.simpleName)
        }
    }

    private fun openEngine(store: app.pizzini.ffi.PizziniStore, s: SealedFileStorage, w: KeystoreKeyWrapper): PizziniEngine {
        val torBase = File(app.noBackupFilesDir, "tor")
        return PizziniEngine(
            store = store,
            storage = s,
            tor = ArtiRuntime(File(torBase, "state"), File(app.cacheDir, "tor"), File(torBase, "s")),
            trust = trust,
            keyProtection = w.protection(),
        )
    }

    /** Onboarding: make the identity, save it, start. */
    fun createIdentity() {
        scope.launch {
            mutex.withLock {
                val s = storage ?: return@withLock
                val w = wrapper ?: return@withLock
                try {
                    val store = PizziniEngine.createIdentity(s)
                    _phase.value = Phase.Ready(openEngine(store, s, w))
                } catch (e: Exception) {
                    _phase.value = Phase.Failed(e.javaClass.simpleName)
                }
            }
            onVisibilityOrStayChanged()
        }
    }

    /** Delete every byte this app stored and the key that protected it; back to onboarding. */
    fun resetIdentity() {
        scope.launch {
            mutex.withLock {
                (phase.value as? Phase.Ready)?.engine?.close()
                storage?.wipe()
                wrapper?.destroy()
                storage = null
                wrapper = null
                stayReachable = false
                File(app.noBackupFilesDir, "tor").deleteRecursively()
                File(app.cacheDir, "tor").deleteRecursively()
                _phase.value = Phase.Loading
            }
            load()
        }
    }

    // ───── the one place that decides when Tor and the relay links run ─────

    fun setActivityVisible(visible: Boolean) {
        activityVisible = visible
        onVisibilityOrStayChanged()
    }

    fun switchStayReachable(on: Boolean) {
        stayReachable = on
        onVisibilityOrStayChanged()
    }

    /** Run while the app is on screen or Stay reachable is on; otherwise stop Tor and the links to save the battery. */
    fun onVisibilityOrStayChanged() {
        val e = engine ?: return
        // Off the main thread (stopping waits for the core to finish what it is doing and writes everything), and one at a
        // time, so a quick on and off cannot run the other way round. The decision is made when it runs, not when it was asked.
        scope.launch(serial) { if (activityVisible || stayReachable) e.start() else e.stop() }
    }

    private fun loadTrust(): TransparencyLog = try {
        fun asset(name: String) = app.assets.open("trust/$name").use { it.readBytes().toString(Charsets.UTF_8) }
        TransparencyLog.build(asset("transparency-log.ndjson"), asset("operator-key.pub.pem"), asset("operator-key-slh-dsa.pub.pem"))
    } catch (e: Exception) {
        TransparencyLog.EMPTY
    }

    companion object {
        private const val KEY_STAY = "stay_reachable"
    }
}
