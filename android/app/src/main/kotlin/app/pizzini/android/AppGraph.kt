package app.pizzini.android

import android.app.Application
import android.content.Context
import app.pizzini.android.engine.ErrorKind
import app.pizzini.android.engine.errorKind
import app.pizzini.android.engine.Failures
import app.pizzini.android.engine.ArtiRuntime
import app.pizzini.android.voice.VoiceNotes
import app.pizzini.android.engine.PizziniEngine
import android.app.NotificationManager
import android.app.KeyguardManager
import android.os.Build
import android.content.Intent
import android.os.SystemClock
import android.provider.Settings
import app.pizzini.android.lock.DuressWipe
import app.pizzini.android.lock.IncompleteWipe
import app.pizzini.android.security.DeviceWarnings
import app.pizzini.android.lock.LockController
import app.pizzini.android.lock.LockCoordinator
import app.pizzini.android.lock.PasscodeVerifier
import app.pizzini.android.lock.SealedLockStore
import app.pizzini.android.lock.WipeSteps
import app.pizzini.android.push.AndroidDistributorBus
import app.pizzini.android.push.PushController
import app.pizzini.android.push.PushState
import app.pizzini.android.push.PushStore
import app.pizzini.android.security.AdaptiveKeyWrapper
import app.pizzini.android.security.CompatState
import app.pizzini.android.security.KeyUnavailableException
import app.pizzini.android.security.KeyUnavailableReason
import app.pizzini.android.security.KeystoreCompat
import app.pizzini.android.storage.sweepLeftovers
import app.pizzini.android.storage.SealedFileStorage
import app.pizzini.android.service.Notifications
import app.pizzini.android.service.ReachabilityService
import app.pizzini.android.service.SyncPort
import app.pizzini.android.service.WakeSyncService
import app.pizzini.android.service.WakeLimits
import app.pizzini.android.service.WakeNotifier
import app.pizzini.android.service.wakeSync
import app.pizzini.android.storage.AppStorage
import app.pizzini.android.store.StorePurchases
import app.pizzini.android.store.Unlock
import app.pizzini.android.security.KeystoreEpochKeys
import app.pizzini.android.security.KeystoreKeyWrapper
import app.pizzini.android.security.RelaxOutcome
import app.pizzini.android.security.RollbackCounterFile
import app.pizzini.android.storage.OpenedStorage
import app.pizzini.android.storage.StorageMode
import app.pizzini.android.storage.StorageOpener
import app.pizzini.android.storage.StorageCorruptException
import app.pizzini.android.trust.TransparencyLog
import app.pizzini.android.transfer.AndroidNetworkPolicy
import app.pizzini.android.transfer.NewPhoneOps
import app.pizzini.android.transfer.NsdDiscovery
import app.pizzini.android.transfer.OldPhoneOps
import app.pizzini.android.transfer.TcpTransferNet
import app.pizzini.android.transfer.DoubtMark
import app.pizzini.android.transfer.TransferDoubt
import app.pizzini.android.transfer.TransferNet
import app.pizzini.ffi.PizziniStorage
import app.pizzini.ffi.PostImportTaskRecord
import app.pizzini.ffi.ResumeMaterialRecord
import app.pizzini.ffi.SnapshotKindRecord
import app.pizzini.ffi.postImportRun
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

    /** The device is unlocked, but this phone only releases the key after an unlock with PIN, pattern or password (not face or fingerprint). */
    data object LockedNeedsCredential : Phase

    /** Stored data does not open. The app never replaces it with a new identity by itself. */
    data class Failed(val reason: ErrorKind) : Phase

    data class Ready(val engine: PizziniEngine) : Phase
}

/**
 * The process wide object graph: storage, Tor, engine. Lives in the Application so the activity and the "stay reachable"
 * service share one engine. Plain constructor wiring, no injection framework.
 */
class AppGraph(private val app: Application) {
    val failures = Failures()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default + failures.handler)
    private val mutex = Mutex()

    /** Start and stop of the engine, one after the other. */
    private val serial = Dispatchers.IO.limitedParallelism(1)
    private val _phase = MutableStateFlow<Phase>(Phase.Loading)
    val phase: StateFlow<Phase> = _phase.asStateFlow()
    private val prefs = app.getSharedPreferences("pizzini.ui", Context.MODE_PRIVATE)

    /** Trial and purchase (store/Unlock.kt). */
    val unlock = Unlock(StorePurchases(app), prefs)

    private var wrapper: AdaptiveKeyWrapper? = null

    private fun newWrapper() = AdaptiveKeyWrapper.forAndroid(app, KeystoreKeyWrapper.ALIAS, KeystoreKeyWrapper.RELAXED_ALIAS, app.noBackupFilesDir)
    private var opened: OpenedStorage? = null
    private val storage: AppStorage? get() = opened?.storage

    /** The counter outside the database (rollback detection, security/RollbackCounter.kt). */
    private var rollbackCounter: RollbackCounterFile? = null
    private val _counterWarning = MutableStateFlow(false)

    /** The counter that detects a restored older database can not be written at the moment. */
    val counterWarning: StateFlow<Boolean> = _counterWarning.asStateFlow()

    private fun refreshCounterWarning() {
        _counterWarning.value = rollbackCounter?.failing == true ||
            runCatching { storage?.database?.rollbackStatus()?.counterFailing == true }.getOrDefault(false)
    }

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

    private val _keyMoveNotice = MutableStateFlow(false)

    /**
     * True after this start moved the keys to the relaxed Keystore key (a phone that releases its key only after an unlock with PIN,
     * pattern or password). The move is one way, so the Home screen says it once; Settings keeps saying it for good.
     */
    val keyMoveNotice: StateFlow<Boolean> = _keyMoveNotice.asStateFlow()

    fun acknowledgeKeyMoveNotice() {
        _keyMoveNotice.value = false
    }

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
        scope.launch { failures.contained("broadcast", block) }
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

    /** Leftovers are swept once per process: later loads may run while a transfer is using its spool. */
    private var swept = false

    private fun loadLocked() {
        if (!swept) {
            swept = true
            sweepLeftovers(app.noBackupFilesDir)
        }
        if (phase.value is Phase.Ready || phase.value is Phase.Onboarding) return
        try {
            val w = wrapper ?: newWrapper().also { wrapper = it }
            val counter = rollbackCounter ?: RollbackCounterFile(
                File(File(app.noBackupFilesDir, "pizzini-counter"), "rollback.cnt"),
                KeystoreEpochKeys(),
            ).also { rollbackCounter = it }
            val o = opened ?: StorageOpener.open(File(app.noBackupFilesDir, "pizzini"), w, counter = counter).also {
                opened = it
                // The database is open and the counter holds its generation: from here on the counter belongs to a new epoch.
                counter.rotate()
            }
            // The storage opened, so the key was usable: on a phone that needs it, move the keys to the relaxed Keystore key now.
            if (runCatching { relaxKeys(w) }.getOrDefault(false)) _keyMoveNotice.value = true
            val s = o.storage
            _rollbackNotice.value = runCatching { s.database?.rollbackStatus()?.noticePending == true }.getOrDefault(false)
            _counterWarning.value = counter.failing || runCatching { s.database?.rollbackStatus()?.counterFailing == true }.getOrDefault(false)
            _storageNotice.value = o.mode == StorageMode.INTERIM && o.importError != null
            trust = loadTrust()
            if (!s.hasIdentity()) {
                // A mark written right before an import that never committed (the process died, the import rolled back) belongs to no
                // identity; left alone it would put the next identity behind a decision screen.
                DoubtMark.clearLeftover(s)
                _phase.value = Phase.Onboarding
                return
            }
            val engine = openEngine(PizziniEngine.restoreIdentity(s), s, w)
            // A transfer that was left undecided keeps this install offline until the user decides (PROTOCOL 21.3, rule 4).
            val pending = TransferDoubt.decode(s.loadState(TransferDoubt.NAME))
            _doubt.value = pending
            engine.setOfflineHold(pending != null)
            // The old files of an upgraded install go only now: the database has run its first commit.
            if (o.cleanupPending && engine.flushNow()) runCatching { o.finishMigration() }
            _phase.value = Phase.Ready(engine)
            attachPush(engine, s)
            watchRemoval(engine)
            resumePostImport(engine)
            onVisibilityOrStayChanged()
        } catch (e: KeyUnavailableException) {
            _phase.value = if (e.reason == KeyUnavailableReason.UNLOCK_WITH_CREDENTIAL) Phase.LockedNeedsCredential else Phase.Locked
        } catch (e: StorageCorruptException) {
            _phase.value = Phase.Failed(errorKind(e))
        } catch (e: Exception) {
            _phase.value = Phase.Failed(errorKind(e))
        }
    }

    /** The screen that asks for the credential unlock is up: the compat marker may now be taken for a real need. */
    fun credentialUnlockAsked() {
        runCatching { KeystoreCompat.of(app.noBackupFilesDir).markAsked() }
    }

    /** Only on a phone with the compat marker, and a no-op otherwise. Each file moves on its own; one that cannot move yet waits for the next start. */
    private fun relaxKeys(w: AdaptiveKeyWrapper): Boolean {
        val db = w.relax(File(File(app.noBackupFilesDir, "pizzini"), SealedFileStorage.KEY_FILE), markDbRelaxed = true)
        val lockKey = File(File(app.noBackupFilesDir, "pizzini-lock"), "lock.key")
        val lockMove = if (lockKey.exists()) lockWrapper.relax(lockKey, markDbRelaxed = false) else RelaxOutcome.NOT_NEEDED
        return db == RelaxOutcome.MIGRATED || lockMove == RelaxOutcome.MIGRATED
    }

    private fun openEngine(store: app.pizzini.ffi.PizziniStore, s: AppStorage, w: AdaptiveKeyWrapper): PizziniEngine {
        val torBase = File(app.noBackupFilesDir, "tor")
        return PizziniEngine(
            store = store,
            storage = s,
            tor = ArtiRuntime(File(torBase, "state"), File(app.cacheDir, "tor"), File(torBase, "s")),
            trust = trust,
            keyProtection = w.protection(),
            keyBoundToUnlockedDevice = w.boundToUnlockedDevice(),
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
                    watchRemoval(engine)
                } catch (e: Exception) {
                    _phase.value = Phase.Failed(errorKind(e))
                }
            }
            onVisibilityOrStayChanged()
        }
    }

    /** Delete every byte this app stored and the key that protected it; back to onboarding. */
    fun resetIdentity() {
        // A voice recording or draft in memory belongs to the identity that is going away.
        VoiceNotes.wipe()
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
                KeystoreCompat.of(app.noBackupFilesDir).clear()
                opened = null
                wrapper = null
                stayReachable = false
                _doubt.value = null
                prefs.edit().remove(KEY_POST_IMPORT).remove(KEY_AFTER_IMPORT_DONE).apply()
                File(app.noBackupFilesDir, "transfer").deleteRecursively()
                File(app.noBackupFilesDir, "tor").deleteRecursively()
                File(app.cacheDir, "tor").deleteRecursively()
                _phase.value = Phase.Loading
            }
            load()
        }
    }

    // ───── app passcode and duress passcode (lock/) ─────

    private val lockWrapper by lazy { AdaptiveKeyWrapper.forAndroid(app, KeystoreKeyWrapper.LOCK_ALIAS, KeystoreKeyWrapper.LOCK_RELAXED_ALIAS, app.noBackupFilesDir) }

    /**
     * The lock: the lock screen, the passcodes, the auto lock. Created on first use, which is the first frame, so a cold start
     * is locked before anything is drawn.
     */
    val lock: LockCoordinator by lazy {
        val controller = LockController(
            store = SealedLockStore(File(app.noBackupFilesDir, "pizzini-lock"), lockWrapper),
            verifier = PasscodeVerifier(),
            wallClockMillis = System::currentTimeMillis,
            uptimeMillis = SystemClock::elapsedRealtime,
            bootId = ::bootCount,
        )
        LockCoordinator(controller, wipe = ::duressWipe)
    }

    /**
     * Which start of the phone this is (`Settings.Global.BOOT_COUNT`), so the lock knows when its monotonic stamp stops meaning
     * anything. -1 when the system does not tell: the lock then relies on the monotonic clock alone.
     */
    private fun bootCount(): Long = try {
        Settings.Global.getInt(app.contentResolver, Settings.Global.BOOT_COUNT, -1).toLong()
    } catch (e: RuntimeException) {
        -1L
    }

    /** True until the user has seen that the app lock was started afresh at this start because its key was lost (never saved). */
    val lockResetNotice: StateFlow<Boolean> get() = lock.controller.resetNotice

    fun acknowledgeLockResetNotice() = lock.controller.acknowledgeResetNotice()

    /**
     * What the duress passcode does: the cryptographic erasure of `ChatStore.duressWipe`, in its order. Keys first, then the lock state,
     * then the files, then back to onboarding. Holds the start/stop lock for all of it, so nothing opens the storage in between.
     * The result is not shown to anyone.
     */
    private suspend fun duressWipe(): Boolean = mutex.withLock { runDuressWipe().also { incompleteWipe.record(it) } }

    private suspend fun runDuressWipe(): Boolean = DuressWipe(DuressSteps()).run()

    private val incompleteWipe = IncompleteWipe(object : IncompleteWipe.Mark {
        override fun isSet() = storage?.loadState(WIPE_MARK_BLOB) != null
        override fun set(value: Boolean) {
            val s = storage ?: return
            if (value) s.saveState(WIPE_MARK_BLOB, byteArrayOf(1)) else s.deleteState(WIPE_MARK_BLOB)
        }
    })

    /** Called when the app comes to the front: finish a duress wipe that could not confirm everything gone. */
    fun retryIncompleteWipe() {
        scope.launch {
            mutex.withLock {
                if (opened == null) loadLocked()
                incompleteWipe.retry(storage?.hasIdentity(), ::runDuressWipe)
            }
        }
    }

    private inner class DuressSteps : WipeSteps {
        override fun quiesce() {
            // Services first: a foreground service keeps the engine and Tor alive and its notification stays on the lock screen.
            stayReachable = false
            ReachabilityService.stop(app)
            app.stopService(Intent(app, WakeSyncService::class.java))
            // Tell the distributor to forget us and the relays to drop the registration, and wait (at most a second) for the relays'
            // acknowledgement: the offline hold below cuts the connections, and a frame still queued would never leave.
            runCatching { _push.value?.disableAndAwaitRelays(PUSH_FORGET_WAIT_MILLIS) }
            _push.value = null
            // Whatever the app already posted: the notification record itself is a telltale after a wipe.
            runCatching { app.getSystemService(NotificationManager::class.java).cancelAll() }
            // A recording or a draft lives only in memory: drop it, and stop playback (thread-safe).
            VoiceNotes.wipe()
            (phase.value as? Phase.Ready)?.engine?.setOfflineHold(true)
        }

        override fun destroyKeys(): Boolean {
            var ok = true
            // The key that wraps the master key of the database and of the sealed files: after this nothing on the disk opens.
            val w = wrapper ?: newWrapper()
            w.destroy()
            if (w.keyExists()) ok = false
            // The marker says this phone is special: after a wipe nothing may tell that the app was here.
            val compat = KeystoreCompat.of(app.noBackupFilesDir)
            compat.clear()
            if (compat.state() != CompatState.NONE) ok = false
            // The HMAC keys of the rollback counter.
            try {
                (rollbackCounter ?: RollbackCounterFile(File(File(app.noBackupFilesDir, "pizzini-counter"), "rollback.cnt"), KeystoreEpochKeys())).erase()
            } catch (e: Exception) {
                ok = false
            }
            // The key that seals the passcode slots.
            lockWrapper.destroy()
            if (lockWrapper.keyExists()) ok = false
            return ok
        }

        override fun eraseLockState() {
            lock.controller.eraseAll()
        }

        override fun eraseData() {
            (phase.value as? Phase.Ready)?.engine?.close()
            storage?.wipe()
            opened = null
            wrapper = null
            rollbackCounter = null
            _doubt.value = null
            _rollbackNotice.value = false
            _storageNotice.value = false
            _keyMoveNotice.value = false
            // Everything else the app keeps on the disk: the Tor state and cache, the transfer scratch space, the import marks.
            // A fresh install has none of it, and no preference file entry says that the app was ever used.
            for (dir in listOfNotNull(app.noBackupFilesDir, app.cacheDir, app.filesDir)) dir.listFiles()?.forEach { it.deleteRecursively() }
            prefs.edit().clear().commit()
        }

        override suspend fun reinitialize() {
            // The same as the start of a fresh install, under the lock this function already holds.
            _phase.value = Phase.Loading
            loadLocked()
        }
    }

    // ───── the one place that decides when Tor and the relay links run ─────

    private val _deviceWarnings = MutableStateFlow(DeviceWarnings())
    val deviceWarnings: StateFlow<DeviceWarnings> get() = _deviceWarnings

    fun setActivityVisible(visible: Boolean) {
        activityVisible = visible
        // Looked at again at every return: the screen lock can be switched on or off while the app is in the background.
        if (visible) refreshDeviceWarnings()
        onVisibilityOrStayChanged()
    }

    private fun refreshDeviceWarnings() {
        val keyguard = app.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        _deviceWarnings.value = DeviceWarnings.of(keyguard.isDeviceSecure, Build.TAGS)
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
            refreshCounterWarning()
        }
    }


    // ───── moving an account: transfer, link, restore (PROTOCOL 21) ─────

    private val _doubt = MutableStateFlow<TransferDoubt?>(null)

    /** Set while a transfer is undecided: the app shows the decision screen first and stays offline. */
    val transferDoubt: StateFlow<TransferDoubt?> = _doubt.asStateFlow()

    /** Wi-Fi or Ethernet and mDNS on the local link. Replaceable so a test can run a transfer over loopback. */
    var transferNet: TransferNet = TcpTransferNet(NsdDiscovery(app), AndroidNetworkPolicy(app))

    /** The sealed database, also on a fresh install, before there is an identity: what a restore, a transfer or a link imports into. */
    val database: PizziniStorage? get() = storage?.database

    /** The app's own storage (named sealed blobs), when it is open. */
    val appStorage: AppStorage? get() = storage

    /** Scratch space of a transfer or a restore. Never holds a file the user keeps; emptied after each use. */
    fun transferDir(name: String): File = File(app.noBackupFilesDir, "transfer/$name")

    /** An attachment folder that does not exist: attachments are sealed under this phone's keys and do not travel (docs/ANDROID-APP.md). */
    fun noAttachmentsDir(): File = File(app.noBackupFilesDir, "transfer/none")

    /** The old phone of a transfer. The core calls these on a worker thread. */
    val oldPhoneOps = object : OldPhoneOps {
        override fun goOffline() {
            val e = engine ?: return
            e.setOfflineHold(true)
            e.flushNow()
        }

        override fun markInDoubt(qrText: String, snapshotHash: ByteArray) {
            val s = storage ?: return
            val d = TransferDoubt(TransferDoubt.Role.OLD, qrText, snapshotHash, System.currentTimeMillis())
            s.saveState(TransferDoubt.NAME, d.encode())
            _doubt.value = d
        }

        override fun resumeOnline() {
            storage?.deleteState(TransferDoubt.NAME)
            _doubt.value = null
            engine?.setOfflineHold(false)
            onVisibilityOrStayChanged()
        }

        override fun wipe() = resetIdentity()
        override fun resetIdentityAndKeepPhone() = resetIdentity()
    }

    /** The new phone of a transfer, or a device being linked, on a fresh install: no engine runs while the flow does. */
    val newPhoneOps = object : NewPhoneOps {
        override fun holdRelays() {}
        override fun releaseAfterFailure() {}

        override fun goOnline() {
            // CONFIRMED was sent, or the user said the old phone is erased: the doubt is over. The screen's Continue opens the identity.
            storage?.deleteState(TransferDoubt.NAME)
            _doubt.value = null
            // After a relaunch the engine exists and was held offline; the late confirmation of the old phone releases it.
            engine?.setOfflineHold(false)
            onVisibilityOrStayChanged()
        }

        override fun committing(kind: SnapshotKindRecord) {
            // Only a transfer replaces this phone's identity and so can leave two live copies; linking keeps the main device. The mark is
            // written without showing the decision screen: the import is still running and either settles or is taken back.
            DoubtMark.set(storage ?: throw IllegalStateException("storage is not open"), kind, System.currentTimeMillis())
        }

        override fun commitFailed() {
            // The import rolled back, so this install holds no identity and nothing is in doubt.
            storage?.let { DoubtMark.clear(it) }
            _doubt.value = null
        }

        override fun committed(kind: SnapshotKindRecord, snapshotHash: ByteArray, resume: ResumeMaterialRecord?) {
            // From here this install holds the identity: remember it durably (with what a relaunch needs to answer the old phone's late
            // question), and stay offline until the flow is settled.
            val s = storage ?: return
            val d = TransferDoubt(TransferDoubt.Role.NEW, resume?.qrText, snapshotHash, System.currentTimeMillis(), resume?.privateKey)
            s.saveState(TransferDoubt.NAME, d.encode())
            _doubt.value = d
        }

        override fun eraseThisPhone() = resetIdentity()
    }

    /** The user settled a transfer that was in doubt on the NEW phone ("I erased the old phone"): the copy goes online. */
    fun settleDoubtAsNewPhone() {
        storage?.deleteState(TransferDoubt.NAME)
        _doubt.value = null
        engine?.setOfflineHold(false)
        onVisibilityOrStayChanged()
    }

    /**
     * An import committed into the database (a restored backup, a transfer, a linked device): open the identity it brought. A linked
     * device first puts the key it made before the link into the store it received. [kind] is `backup`, `transfer` or `linked_device`.
     * The follow up work (renewing the sessions, telling the contacts) runs once a relay is up, and again after a restart until done.
     */
    fun finishImport(kind: String, devicePrivate: ByteArray? = null) {
        scope.launch {
            mutex.withLock {
                val s = storage ?: return@withLock
                try {
                    if (devicePrivate != null) {
                        val st = PizziniEngine.restoreIdentity(s)
                        try {
                            st.setDevicePrivate(devicePrivate)
                            check(s.saveSnapshot(st.snapshot())) { "could not save the device key" }
                        } finally {
                            st.close()
                        }
                    }
                    prefs.edit().putString(KEY_POST_IMPORT, kind).putBoolean(KEY_AFTER_IMPORT_DONE, false).apply()
                    _phase.value = Phase.Loading
                } catch (e: Exception) {
                    _phase.value = Phase.Failed(errorKind(e))
                }
            }
            if (phase.value is Phase.Loading) load()
        }
    }

    private fun resumePostImport(e: PizziniEngine) {
        val kind = prefs.getString(KEY_POST_IMPORT, null) ?: return
        scope.launch {
            if (!prefs.getBoolean(KEY_AFTER_IMPORT_DONE, false)) {
                // The follow up of the import itself (device lists, group chains, the wait for the newest own list).
                if (runCatching { e.core.afterImport(kind) }.isSuccess) prefs.edit().putBoolean(KEY_AFTER_IMPORT_DONE, true).apply()
            }
            // The work towards the contacts needs a relay: wait for one, however long (the app stays in the foreground for it).
            e.connection.first { it.relaysOnline > 0 }
            try {
                when (kind) {
                    "linked_device" -> e.core.establishSessionsAfterLinking()
                    "transfer" -> postImportRun(e.core, PostImportTaskRecord.TRANSFER, 2_000uL)
                    else -> postImportRun(e.core, PostImportTaskRecord.RESTORE, 2_000uL)
                }
                prefs.edit().remove(KEY_POST_IMPORT).apply()
                e.devicesChanged()
            } catch (x: Exception) {
                // Tried again at the next start; nothing was lost.
            }
        }
    }

    /** True when this install erased itself because the main device removed it (or a link was never confirmed). Read once by the onboarding screen. */
    fun takeRemovedNotice(): Boolean = prefs.getBoolean(KEY_REMOVED, false).also { if (it) prefs.edit().remove(KEY_REMOVED).apply() }

    private fun watchRemoval(e: PizziniEngine) {
        scope.launch {
            e.removedFromAccount.filterNotNull().first()
            // The same cryptographic erasure as a reset: this device's data and key are gone, the main device keeps the account.
            prefs.edit().putBoolean(KEY_REMOVED, true).apply()
            resetIdentity()
        }
    }

    private fun loadTrust(): TransparencyLog = try {
        TransparencyLog.evaluate(app.assets.open("trust/transparency-log.ndjson").use { it.readBytes() })
    } catch (e: Exception) {
        TransparencyLog.EMPTY
    }

    companion object {
        private const val KEY_STAY = "stay_reachable"
        private const val KEY_POST_IMPORT = "post_import_task"
        private const val KEY_AFTER_IMPORT_DONE = "post_import_after_done"
        private const val KEY_REMOVED = "removed_from_account"
        private const val PUSH_BLOB = "push"
        private const val WIPE_MARK_BLOB = "wipe-retry"
        /** How long a duress wipe waits for the relays to acknowledge the push deregistration before it goes on regardless. */
        private const val PUSH_FORGET_WAIT_MILLIS = 1_000L
    }
}
