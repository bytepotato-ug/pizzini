package app.pizzini.android

import android.app.Application
import android.content.Context
import app.pizzini.android.engine.ArtiRuntime
import app.pizzini.android.engine.PizziniEngine
import app.pizzini.android.push.AndroidDistributorBus
import app.pizzini.android.push.PushController
import app.pizzini.android.push.PushState
import app.pizzini.android.push.PushStore
import app.pizzini.android.security.KeyUnavailableException
import app.pizzini.android.service.Notifications
import app.pizzini.android.service.SyncPort
import app.pizzini.android.service.WakeLimits
import app.pizzini.android.service.WakeNotifier
import app.pizzini.android.service.wakeSync
import app.pizzini.android.storage.AppStorage
import app.pizzini.android.security.KeystoreEpochKeys
import app.pizzini.android.security.KeystoreKeyWrapper
import app.pizzini.android.security.RollbackCounterFile
import app.pizzini.android.storage.OpenedStorage
import app.pizzini.android.storage.StorageMode
import app.pizzini.android.storage.StorageOpener
import app.pizzini.android.storage.StorageCorruptException
import app.pizzini.android.trust.TransparencyLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.filterIsInstance
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicInteger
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
    private var opened: OpenedStorage? = null
    private val storage: AppStorage? get() = opened?.storage

    /** The counter outside the database (rollback detection, security/RollbackCounter.kt). */
    private var rollbackCounter: RollbackCounterFile? = null
    private val _rollbackNotice = MutableStateFlow(false)

    /**
     * True until the user has seen that the local data was found older than this phone's own last commit (an old copy was put back, or
     * a restore of the app's files). The sessions were renewed already. The Home screen says so once, calmly.
     */
    val rollbackNotice: StateFlow<Boolean> = _rollbackNotice.asStateFlow()

    /** The user dismissed the notice. */
    fun acknowledgeRollbackNotice() {
        _rollbackNotice.value = false
        scope.launch { runCatching { storage?.database?.rollbackNoticeSeen() } }
    }

    private val _storageNotice = MutableStateFlow(false)

    /**
     * True when the one time move of the stored data into the database did not complete and the app runs on the old files
     * (nothing is lost; the move is tried again at the next start). The Home screen says so, calmly.
     */
    val storageNotice: StateFlow<Boolean> = _storageNotice.asStateFlow()
    private var trust: TransparencyLog = TransparencyLog.EMPTY

    @Volatile
    var activityVisible: Boolean = false
        private set

    /** The user switched "stay reachable" on. A per user convenience flag, not a secret. */
    var stayReachable: Boolean
        get() = prefs.getBoolean(KEY_STAY, false)
        set(v) = prefs.edit().putBoolean(KEY_STAY, v).apply()

    val engine: PizziniEngine? get() = (phase.value as? Phase.Ready)?.engine

    /** Short jobs (a push wake-up sync, telling the relays to forget the push endpoint) that need Tor and the links up for a while. */
    private val leases = AtomicInteger()

    private val _push = MutableStateFlow<PushController?>(null)

    /** The UnifiedPush state machine; null until the identity is open. */
    val push: StateFlow<PushController?> = _push.asStateFlow()

    /** The engine, once it is ready; null after [timeoutMillis]. Starts loading when it has not (a push wake-up can be the first thing the process does). */
    suspend fun awaitEngine(timeoutMillis: Long): PizziniEngine? {
        ensureLoaded()
        return withTimeoutOrNull(timeoutMillis) { phase.filterIsInstance<Phase.Ready>().first().engine }
    }

    /** Run [block] on the process wide scope (a broadcast receiver hands its work here and finishes when it is done). */
    fun launchBackground(block: suspend () -> Unit) {
        scope.launch { block() }
    }

    /** The push state machine once the identity is open; null after [timeoutMillis] (locked phone, no identity yet). */
    suspend fun awaitPush(timeoutMillis: Long): PushController? =
        withTimeoutOrNull(timeoutMillis) {
            ensureLoaded()
            push.filterNotNull().first()
        }

    /** A wake-up from the distributor: a bounded sync over Tor, then the generic notification (service/WakeSync.kt). */
    suspend fun runWakeSync(limits: WakeLimits = WakeLimits()) {
        val e = awaitEngine(20_000) ?: run {
            // Locked after a restart, or still loading: the wake-up says a message waits, so say that and nothing more.
            Notifications.newMessage(app)
            return
        }
        if (activityVisible) return
        wakeSync(EngineSyncPort(e), WakeNotifier { Notifications.newMessage(app) }, limits)
    }

    private inner class EngineSyncPort(private val e: PizziniEngine) : SyncPort {
        override val relaysOnline: StateFlow<Int> = e.connection.map { it.relaysOnline }.stateIn(scope, SharingStarted.Eagerly, 0)
        override val incoming: SharedFlow<String> get() = e.incoming
        override fun acquire() {
            leases.incrementAndGet()
            onVisibilityOrStayChanged()
        }

        override suspend fun settle(maxMillis: Long) {
            e.settleAcks(maxMillis)
        }

        override fun release() {
            leases.decrementAndGet()
            onVisibilityOrStayChanged()
        }
    }

    fun setPushEnabled(on: Boolean) {
        val c = _push.value ?: return
        scope.launch {
            if (on) {
                c.enable()
            } else {
                c.disable()
                holdUntilRelaysForgot()
            }
        }
    }

    fun choosePushDistributor(pkg: String) {
        _push.value?.let { c -> scope.launch { c.choose(pkg) } }
    }

    fun retryPush() {
        _push.value?.let { c -> scope.launch { c.retry() } }
    }

    /** The settings screen opened: look at what is installed now (a distributor may have been installed or removed). */
    fun refreshPush() {
        _push.value?.let { c -> scope.launch { c.start() } }
    }

    /** Keep Tor up (at most 90 seconds) until a relay took the DEREGISTER_PUSH; if not, it is retried the next time the engine runs. */
    private suspend fun holdUntilRelaysForgot() {
        val e = engine ?: return
        leases.incrementAndGet()
        onVisibilityOrStayChanged()
        try {
            withTimeoutOrNull(90_000) { while (e.push.deregisterPending) delay(500) }
        } finally {
            leases.decrementAndGet()
            onVisibilityOrStayChanged()
        }
    }

    private fun attachPush(engine: PizziniEngine, s: AppStorage) {
        val controller = PushController(
            store = object : PushStore {
                override fun load(): PushState = PushState.decode(s.loadState(PUSH_BLOB))
                override fun save(state: PushState) = s.saveState(PUSH_BLOB, state.encode())
            },
            bus = AndroidDistributorBus(app),
            sink = engine.push,
        )
        engine.push.onDeregistered = controller::relaysForgot
        _push.value = controller
        scope.launch { controller.start() }
    }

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
            val counter = rollbackCounter ?: RollbackCounterFile(
                File(File(app.noBackupFilesDir, "pizzini-counter"), "rollback.cnt"),
                KeystoreEpochKeys(),
            ).also { rollbackCounter = it }
            val o = opened ?: StorageOpener.open(File(app.noBackupFilesDir, "pizzini"), w, counter = counter).also {
                opened = it
                // The database is open and the counter holds its generation: from here on the counter belongs to a new epoch.
                counter.rotate()
            }
            val s = o.storage
            _rollbackNotice.value = runCatching { s.database?.rollbackStatus()?.noticePending == true }.getOrDefault(false)
            _storageNotice.value = o.mode == StorageMode.INTERIM && o.importError != null
            trust = loadTrust()
            if (!s.hasIdentity()) {
                _phase.value = Phase.Onboarding
                return
            }
            val engine = openEngine(PizziniEngine.restoreIdentity(s), s, w)
            // The old files of an upgraded install go only now: the database has run its first commit.
            if (o.cleanupPending && engine.flushNow()) runCatching { o.finishMigration() }
            _phase.value = Phase.Ready(engine)
            attachPush(engine, s)
            onVisibilityOrStayChanged()
        } catch (e: KeyUnavailableException) {
            _phase.value = Phase.Locked
        } catch (e: StorageCorruptException) {
            _phase.value = Phase.Failed(e.message ?: "storage")
        } catch (e: Exception) {
            _phase.value = Phase.Failed(e.javaClass.simpleName)
        }
    }

    private fun openEngine(store: app.pizzini.ffi.PizziniStore, s: AppStorage, w: KeystoreKeyWrapper): PizziniEngine {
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
                    val engine = openEngine(store, s, w)
                    _phase.value = Phase.Ready(engine)
                    attachPush(engine, s)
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
                // Tell the distributor to forget us (its endpoint then answers 404 or 410 and the relays drop it), then wipe.
                _push.value?.disable()
                _push.value = null
                (phase.value as? Phase.Ready)?.engine?.close()
                storage?.wipe()
                rollbackCounter?.erase()
                rollbackCounter = null
                wrapper?.destroy()
                opened = null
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
        scope.launch(serial) {
            if (activityVisible || stayReachable || leases.get() > 0) {
                e.start()
            } else {
                e.stop()
                // Backgrounded: the epoch of the rollback counter ends here (an older copy of the data directory cannot be verified any more).
                rollbackCounter?.rotate()
            }
        }
    }

    private fun loadTrust(): TransparencyLog = try {
        fun asset(name: String) = app.assets.open("trust/$name").use { it.readBytes().toString(Charsets.UTF_8) }
        TransparencyLog.build(asset("transparency-log.ndjson"), asset("operator-key.pub.pem"), asset("operator-key-slh-dsa.pub.pem"))
    } catch (e: Exception) {
        TransparencyLog.EMPTY
    }

    companion object {
        private const val KEY_STAY = "stay_reachable"
        private const val PUSH_BLOB = "push"
    }
}
