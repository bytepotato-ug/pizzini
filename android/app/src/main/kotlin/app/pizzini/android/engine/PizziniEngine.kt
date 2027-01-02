package app.pizzini.android.engine

import app.pizzini.android.security.KeyProtection
import app.pizzini.android.storage.AppStorage
import app.pizzini.android.storage.LegacyNames
import app.pizzini.android.storage.StoredContact
import app.pizzini.android.trust.TransparencyLog
import app.pizzini.android.trust.Verdict
import app.pizzini.ffi.ClientOptions
import app.pizzini.ffi.ClientTiming
import app.pizzini.ffi.ClientTransport
import app.pizzini.ffi.ContactStateRecord
import app.pizzini.ffi.GroupRecord
import app.pizzini.ffi.MessengerEventRecord
import app.pizzini.ffi.MessengerListener
import app.pizzini.ffi.PizziniException
import app.pizzini.ffi.PizziniMessenger
import app.pizzini.ffi.PizziniStorage
import app.pizzini.ffi.PizziniStore
import app.pizzini.ffi.PostImportTaskRecord
import app.pizzini.ffi.RelayDescriptorRecord
import app.pizzini.ffi.RowRecord
import app.pizzini.ffi.StatePersister
import app.pizzini.ffi.attachmentTier
import app.pizzini.ffi.contactCardEncode
import app.pizzini.ffi.contactCardEncodePq
import app.pizzini.ffi.contactCardParse
import app.pizzini.ffi.defaultClientTiming
import app.pizzini.ffi.postImportRun
import app.pizzini.ffi.safetyNumber
import app.pizzini.ffi.safetyNumberV2
import app.pizzini.ffi.trustedRelays
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.security.MessageDigest

/** How the engine reaches relays. The app uses the defaults (Arti, the bundled fleet); tests point it at a loopback relay. */
class EngineOptions(
    val transport: ClientTransport = ClientTransport.TOR,
    /** Empty: the bundled production fleet. */
    val relays: List<RelayDescriptorRecord> = emptyList(),
    val timing: ClientTiming? = null,
    val helloVersion: UByte = 3u,
    /** Tests shorten the random delay before each leg of a group send (the core's default is 25 seconds). */
    val groupFanoutJitterMs: ULong? = null,
    /** Tests only: runs before the ACK of a received message leaves, so a test can hold it back and "kill" the engine meanwhile. */
    val ackGate: (suspend () -> Unit)? = null,
    /** Tests shorten the pause after a failed round of the connection loop. */
    val failurePauseMillis: Long = 5_000,
    /**
     * The main device keeps the signed list of the account's devices and has a post-quantum identity (the default, as on iOS). A test of
     * the older session rules switches it off.
     */
    val manageOwnDeviceList: Boolean = true,
)

/**
 * The application core: the Rust messenger, Tor, and the storage, joined. The Rust core owns the rules (rows, message
 * actions, groups, attachments); the engine owns what the platform has to do:
 *
 *  1. the libsignal snapshot is written (synced) BEFORE a ciphertext that advanced a ratchet leaves, and before the event
 *     that carries a received message ([StatePersister]);
 *  2. the rows of the conversation, the groups and the ledger of the core are exported and written (synced) BEFORE the ACK
 *     of a received message is sent (`confirmReceived` follows [flush]); a received file is written before its row is shown;
 *  3. every change event of the core (`StateChanged`) writes what changed, so a restart finds the groups, the rows and the
 *     contact state again (docs/ANDROID-APP.md, persistence).
 *
 * Two persistence modes, decided by [AppStorage.database]:
 *
 *  * **Database** (stage 3): the core is built with `PizziniMessenger.withStorage`. It loads everything itself and commits
 *    the ratchet, the outbox and every changed row, group and contact in one transaction before a ciphertext leaves and
 *    before a received message is announced; rules 1 and 2 are the core's. The engine's [flush] is `flush()` of the core
 *    plus the one small blob the app owns ([EngineState]: delivery states of own messages, file names, session lines, texts
 *    waiting behind a chain refresh, read marks, when a contact was added).
 *  * **Interim** (the fallback for one release when the one time import did not complete): the earlier behaviour, rows,
 *    groups and the ledger as sealed blobs. Kept so that a failed upgrade leaves the app working on its old files.
 *
 * The messenger object lives as long as the engine: [start] and [stop] only connect and disconnect it, so the history is
 * readable (and a received message can be shown) while Tor is not running.
 *
 * Threading: the Rust listener calls [onEvent] on a blocking thread, one event at a time, in order. Kotlin state is guarded
 * by [lock]; calls into the messenger are never made while holding it. Suspending messenger calls run on [scope].
 */
class PizziniEngine(
    private val store: PizziniStore,
    private val storage: AppStorage,
    private val tor: TorRuntime,
    private val trust: TransparencyLog,
    override val keyProtection: KeyProtection,
    private val options: EngineOptions = EngineOptions(),
    private val clock: () -> Long = System::currentTimeMillis,
    parentScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
    override val keyBoundToUnlockedDevice: Boolean = true,
) : Messaging {
    private val failures = Failures()

    /** Whatever a coroutine of the engine throws ends here, not the process. */
    private val scope = CoroutineScope(
        parentScope.coroutineContext + CoroutineExceptionHandler { _, e ->
            failures.report("engine", e)
            _connection.update { it.copy(failed = true) }
        },
    )

    /** The database of stage 3, or null in the interim mode. */
    private val db: PizziniStorage? = storage.database

    /**
     * The database was older than what this phone committed (`PizziniStorage.rollbackStatus`, storage-core `rollback.rs`): every
     * session was dropped at open and a session refresh towards every contact is owed. It runs as soon as a relay is up, like the one
     * after a restored backup, and is recorded in the database until it has run through (a restart in between picks it up again).
     */
    @Volatile
    private var rollbackTaskOwed: Boolean = try {
        db?.rollbackStatus()?.taskPending == true
    } catch (e: Exception) {
        false
    }
    private var rollbackTaskRunning = false
    private val ownId: ByteArray = store.identityPublic()

    /** 1 for the main device; 2 to 5 for a device that was linked to an account (docs/DEVICES-AND-BACKUP.md). */
    private val localDeviceId: UByte = try { store.localDevice() } catch (e: PizziniException) { 1u }
    private val ownHex = hex(ownId)
    private val lock = Any()
    private val flushLock = Any()

    private class Meta(var name: String, val added: Long, var readUpTo: Long, var source: Int = 0, var verifiedAt: Long = 0L) {
        /** The core brought this contact and this app never saved anything about it. Not persisted. */
        var fromCore = false
    }

    /** Database mode: the app's view of a contact the core holds. Caller holds [lock] or is the constructor. */
    private fun metaOf(c: ContactStateRecord): Meta {
        val saved = state.contactMeta[hex(c.identity)]
        return Meta(c.displayName.ifBlank { saved?.name.orEmpty() }, saved?.added ?: clock(), saved?.readUpTo ?: 0L, saved?.source ?: 0, saved?.verifiedAt ?: 0L)
    }

    private class Chat(val scopeBytes: ByteArray) {
        var raw: List<RowRecord> = emptyList()
        val flow = MutableStateFlow<List<ChatRow>>(emptyList())
    }

    private val metas = LinkedHashMap<String, Meta>()
    private var states = HashMap<String, ContactStateRecord>()
    private val chats = HashMap<String, Chat>()
    private var groupRecords = LinkedHashMap<String, GroupRecord>()
    private val groupFlows = HashMap<String, MutableStateFlow<GroupDetail?>>()
    private val state: EngineState = loadEngineState()

    /** Message id (hex) of an own message -> the conversation it is in, so a status event finds its rows. */
    private val msgScope = HashMap<String, String>()

    /** Group messages every member has read (the core knows it only while the legs are in its outbox). */
    private val readByAllGroups = HashSet<String>()

    /** Conversations whose rows changed since they were written. */
    private val dirty = LinkedHashSet<String>()

    /** SHA-256 of the last bytes written per blob name, so an unchanged blob is not written again. */
    private val written = HashMap<String, String>()

    /** When the bundle request of a contact without a session was last sent (clock millis). */
    private val lastAttempt = HashMap<String, Long>()

    private val _connection = MutableStateFlow(ConnectionState(relaysTotal = fleet().size))
    override val connection: StateFlow<ConnectionState> = _connection.asStateFlow()
    private val _contacts = MutableStateFlow<List<ContactInfo>>(emptyList())
    override val contacts: StateFlow<List<ContactInfo>> = _contacts.asStateFlow()
    private val _blocked = MutableStateFlow<List<ContactInfo>>(emptyList())
    override val blockedContacts: StateFlow<List<ContactInfo>> = _blocked.asStateFlow()
    private val _groups = MutableStateFlow<List<GroupInfo>>(emptyList())
    override val groups: StateFlow<List<GroupInfo>> = _groups.asStateFlow()
    private val _reports = MutableStateFlow<List<RelayReport>>(emptyList())
    override val relayReports: StateFlow<List<RelayReport>> = _reports.asStateFlow()
    private val _refusals = MutableStateFlow<Map<String, RelayRefusal>>(emptyMap())
    override val relayRefusals: StateFlow<Map<String, RelayRefusal>> = _refusals.asStateFlow()
    private val ownListEnsured = java.util.concurrent.atomic.AtomicBoolean(false)
    private val _ownDevices = MutableStateFlow<List<OwnDeviceInfo>>(emptyList())
    override val ownDevices: StateFlow<List<OwnDeviceInfo>> = _ownDevices.asStateFlow()
    private val _restoreReport = MutableStateFlow<RestoreReportInfo?>(null)
    override val restoreReport: StateFlow<RestoreReportInfo?> = _restoreReport.asStateFlow()
    private val _removedFromAccount = MutableStateFlow<String?>(null)
    override val removedFromAccount: StateFlow<String?> = _removedFromAccount.asStateFlow()
    private val _incoming = MutableSharedFlow<String>(extraBufferCapacity = 32, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    override val incoming: SharedFlow<String> = _incoming.asSharedFlow()
    private val _held = MutableStateFlow<Set<String>>(emptySet())
    override val heldSessions: StateFlow<Set<String>> = _held.asStateFlow()
    private val _pairAgain = MutableStateFlow<Set<String>>(emptySet())
    override val pairAgain: StateFlow<Set<String>> = _pairAgain.asStateFlow()
    private val _defaultReceipts = MutableStateFlow(state.defaultReceipts)
    override val defaultReadReceipts: StateFlow<Boolean> = _defaultReceipts.asStateFlow()
    private val _inlineThumbnails = MutableStateFlow(state.inlineThumbnails)
    override val inlineThumbnails: StateFlow<Boolean> = _inlineThumbnails.asStateFlow()
    override val relays: List<RelayRef> = fleet().map { RelayRef(it.label, it.host) }
    override val transparencyEntries: Int get() = trust.verifiedCount

    /** Tests: the events and one line diagnostics of the core (never message text). */
    @Volatile
    internal var eventSink: ((String) -> Unit)? = null

    @Volatile
    internal var diagSink: ((String) -> Unit)? = null

    private var runJob: Job? = null

    @Volatile
    private var closed = false

    /**
     * Hard rule: the messenger is connected only after ALL persisted state (contacts, rows, groups, ledger, outbox) is loaded into
     * it, on every path that connects (start, reconnect, the wake-up sync, the foreground service: all go through [start]). A
     * frame that waits at a relay is processed the moment a link is up, and a reaction whose target row is not loaded yet would be
     * dropped (the core holds only edits and deletes as pending). Set at the end of the constructor; the database mode loads
     * everything inside `PizziniMessenger.withStorage`, the interim mode in `restoreFromBlobs`, both before this is set.
     */
    @Volatile
    private var restored = false
    private val persistSignal = Channel<Unit>(Channel.CONFLATED)
    private val rebuildSignal = Channel<Unit>(Channel.CONFLATED)
    private val m: PizziniMessenger = buildMessenger()

    /** Tests and measurements: how often the database mode committed through [flush] and how long it took (nanoseconds). */
    internal class FlushStats {
        @Volatile var count = 0L
        @Volatile var totalNanos = 0L
        @Volatile var maxNanos = 0L
    }

    internal val flushStats = FlushStats()

    /** The same for showing a conversation (`rebuild`: rows from the core, mapped for the screen): linear in the conversation. */
    internal val rebuildStats = FlushStats()

    /** Owed ACKs (key `peerHex:idHex`) that a coroutine of this process is sending right now. */
    private val ackInFlight = HashSet<String>()

    /** ACKs owed to senders (database mode): written down before the ACK may leave, see [onReceived]. */
    private val owedAcks: OwedAcks = if (db != null) OwedAcks.decode(storage.loadState(OWED_BLOB)) else OwedAcks()

    /** Receipts handed to the core whose ACK has not been confirmed yet; a wake-up sync waits for zero before it disconnects. */
    private val acksInFlight = java.util.concurrent.atomic.AtomicInteger()

    /** The relay side of UnifiedPush (docs/PROTOCOL.md 7.10a): REGISTER_PUSH kind 3 and DEREGISTER_PUSH on every relay link. */
    val push: PushRegistrar = PushRegistrar(
        link = object : PushRelayLink {
            override suspend fun register(endpoint: String): Int = m.registerPushUnified(endpoint).toInt()
            override suspend fun deregister(): Int = m.deregisterPush().toInt()
        },
        scope = scope,
        online = { try { m.connectedRelays().toInt() } catch (e: Exception) { 0 } },
    )

    private fun fleet(): List<RelayDescriptorRecord> = options.relays.ifEmpty { trustedRelays() }

    private fun loadEngineState(): EngineState = try {
        EngineState.decode(storage.loadState(ENGINE_BLOB))
    } catch (e: IllegalStateException) {
        // Bookkeeping only (delivery states, file names); the rows themselves are in their own blobs.
        EngineState()
    }

    init {
        if (db == null) restoreFromBlobs() else restoreFromDatabase()
        restored = true
        for (p in state.pending) p.failed = true
        refreshOwnDevices()
        rebuildAll()
        scope.launch {
            for (u in rebuildSignal) {
                delay(150)
                try {
                    rebuildAll()
                } catch (e: Exception) {
                    // The next event rebuilds again.
                }
            }
        }
        scope.launch {
            for (u in persistSignal) {
                try {
                    flush()
                } catch (e: Exception) {
                    // Retried on the next change; the previous files are intact (atomic replace).
                }
            }
        }
    }

    /** Interim mode: contacts from `contacts.blob`, then the core is filled from the blobs. */
    private fun restoreFromBlobs() {
        val contactsOnDisk = storage.loadContacts()
        for (c in contactsOnDisk) {
            val h = hex(c.identity)
            metas[h] = Meta(c.name, c.addedMillis, c.readUpToMillis)
            states[h] = ContactStateRecord(
                c.identity, c.blocked, c.sessionEstablished, c.outboundChain, c.peerVerifyKey,
                c.lastBundleServedAt, c.lastChainServedAt, c.ttlSeconds.toUInt(), c.name, c.readReceipts,
            )
        }
        m.setDefaultReadReceipts(state.defaultReceipts)
        options.groupFanoutJitterMs?.let { m.setGroupFanoutJitterMs(it) }
        // Restore the core: contacts with their chains, then groups, the ledger and every conversation.
        for (s in states.values) {
            try {
                m.importContactState(s)
            } catch (e: PizziniException) {
                // A contact whose state does not load is skipped; the user sees it as "no session" and can re-scan.
            }
        }
        for (blob in LegacyNames.decodeGroups(storage.loadState(GROUPS_BLOB))) {
            try {
                m.importGroup(blob)
            } catch (e: PizziniException) {
                // A group that does not load is dropped; the members' next message of that group is refused as unknown.
            }
        }
        storage.loadState(LEDGER_BLOB)?.let {
            try {
                m.importLedger(it)
            } catch (e: PizziniException) {
                // Without the ledger a retried message that was deleted could come back once; nothing else depends on it.
            }
        }
        for (g in m.groups()) groupRecords[hex(g.id)] = g
        for (h in metas.keys) restoreRows(h)
        for (h in groupRecords.keys) restoreRows(h)
        // The outbox of the messenger is in memory: what was not confirmed before the process died is not coming.
        for ((k, v) in state.statuses.entries.toList()) if (v == MessageState.SENDING) state.statuses[k] = MessageState.FAILED
    }

    /**
     * Database mode: the core loaded contacts, groups, rows, ledger, outbox and refresh log when it was built. What is left
     * is the app's own: names (the core keeps them in `contacts.display_name`), when a contact was added and what was read.
     */
    private fun restoreFromDatabase() {
        // Under the lock: the event pump of the core is already running and its first events call refreshStates().
        synchronized(lock) {
            for (c in m.contactStates()) {
                val h = hex(c.identity)
                states[h] = c
                metas[h] = metaOf(c)
            }
            for (g in m.groups()) groupRecords[hex(g.id)] = g
        }
        m.setDefaultReadReceipts(state.defaultReceipts)
        options.groupFanoutJitterMs?.let { m.setGroupFanoutJitterMs(it) }
        // A name the user gave that the core does not have (it was added before the contact existed in the core) is given to it now.
        for (c in m.contactStates()) {
            val name = synchronized(lock) { metas[hex(c.identity)]?.name }.orEmpty()
            if (c.displayName.isBlank() && name.isNotBlank()) m.setDisplayName(c.identity, name)
        }
        // The outbox is on disk now: what the core still holds has its own state, the rest was not confirmed before the stop.
        for ((k, v) in state.statuses.entries.toList()) {
            if (v != MessageState.SENDING) continue
            val known = try {
                val id = unhex(k)
                m.messageStatus(id)?.toUi() ?: m.groupRowStatus(id)?.status?.toUi() ?: m.attachmentDelivery(id)?.toUi()
            } catch (e: Exception) {
                null // a key that is not a message id of this core: it was never confirmed
            }
            state.statuses[k] = known ?: MessageState.FAILED
        }
    }

    private fun restoreRows(scopeHex: String) {
        val blob = storage.loadState(rowsName(unhex(scopeHex))) ?: return
        try {
            m.importRows(unhex(scopeHex), blob)
        } catch (e: PizziniException) {
            // A conversation that does not load starts empty; the sealed blob is left in place.
        }
    }

    // ───── lifecycle ──────────────────────────────────────────────────

    /**
     * Fully offline (PROTOCOL 21.3, offline rule 1, and a transfer that is in doubt): while set, nothing starts Tor or the relay
     * links, whatever asks for it (the screen, the foreground service, a wake-up sync, "reconnect now"). Setting it stops them.
     */
    @Volatile
    var offlineHold: Boolean = false
        private set

    fun setOfflineHold(on: Boolean) {
        offlineHold = on
        if (on) stop()
    }

    /** Start Tor and the relay links. Idempotent. */
    fun start() {
        synchronized(lock) {
            if (closed || offlineHold || runJob?.isActive == true) return
            check(restored) { "connect before the state was loaded" }
            refreshHeld()
            runJob = scope.launch { run() }
        }
    }

    /** Disconnect and stop Tor; chats and contacts stay. */
    fun stop() {
        if (closed) return
        val job: Job?
        synchronized(lock) {
            job = runJob
            runJob = null
        }
        job?.cancel()
        // No new frames from now on; what the core is still working on (an event in flight can carry a sender key or a
        // group operation) is allowed to finish, so that the last write below is not older than the ratchet snapshot.
        m.disconnect()
        awaitQuiet()
        try {
            markAllDirty()
            flush()
        } catch (e: Exception) {
            // Best effort; the last StateChanged already wrote them.
        }
        tor.stop()
        _connection.update { it.copy(running = false, torReady = false, relaysOnline = 0, torPercent = 0) }
    }

    /** Stop everything and release the Rust store. The engine cannot be used afterwards. */
    fun close() {
        stop()
        closed = true
        persistSignal.close()
        rebuildSignal.close()
        scope.coroutineContext[Job]?.cancel()
        m.shutdown()
        m.close()
        store.close()
        storage.close()
    }

    /**
     * Commit everything now. True when it is durable. The upgrade from the sealed files waits for this before it deletes them.
     */
    fun flushNow(): Boolean = try {
        markAllDirty()
        flush()
        true
    } catch (e: Exception) {
        false
    }


    /** Simulates a hard kill: no flush, no clean shutdown. Only what already reached the disk is left. */
    internal fun killForTest() {
        closed = true
        persistSignal.close()
        rebuildSignal.close()
        scope.coroutineContext[Job]?.cancel()
        m.disconnect()
        m.close()
        store.close()
        storage.close()
    }

    /** Wait (at most [maxMillis]) until every received message has been acknowledged to its relay. True when none is left. */
    suspend fun settleAcks(maxMillis: Long): Boolean {
        val deadline = System.nanoTime() + maxMillis * 1_000_000L
        while (acksInFlight.get() > 0 && System.nanoTime() < deadline) delay(25)
        return acksInFlight.get() == 0
    }

    override fun reconnect() {
        check(restored) { "connect before the state was loaded" }
        if (offlineHold) return
        tor.retireCircuits()
        m.disconnect()
        m.connect()
    }

    private suspend fun run() {
        _connection.update { it.copy(running = true, torPercent = 0, torReady = false, torFailed = false, failed = false) }
        var failed = false
        try {
            tor.start()
        } catch (e: Exception) {
            failed = true
            _connection.update { it.copy(torFailed = true) }
        }
        var connected = false
        var polls = 0
        var statusAsked = false
        val limit = RestartLimit(pauseMillis = options.failurePauseMillis)
        while (true) {
            try {
                val t = if (failed) TorState(0, false, true, "failed") else tor.status()
                if (!connected && (t.ready || t.blocked || polls > BOOTSTRAP_WAIT_POLLS)) {
                    check(restored) { "connect before the state was loaded" }
                    m.connect()
                    connected = true
                    // The main device keeps a signed list of the account's devices, and makes its post-quantum identity and the keys
                    // that sign it on the first run of this version (PROTOCOL 11.9, 11.11, 11.12). Never while a store is only loaded.
                    if (options.manageOwnDeviceList && localDeviceId == 1.toUByte() && ownListEnsured.compareAndSet(false, true)) {
                        scope.launch {
                            try {
                                m.ensureOwnDeviceList()
                                refreshOwnDevices()
                                persistSignal.trySend(Unit)
                            } catch (e: Exception) {
                                ownListEnsured.set(false)
                            }
                        }
                    }
                }
                val online = m.connectedRelays().toInt()
                _connection.update { it.copy(running = true, torPercent = t.percent, torReady = t.ready, torFailed = t.blocked || failed, relaysOnline = online) }
                if (online > 0 && (!statusAsked || polls % STATUS_EVERY_POLLS == 0)) {
                    statusAsked = true
                    m.requestRelayStatus()
                }
                if (polls % TICK_EVERY_POLLS == 0) {
                    m.tick()
                    // A sweep as a safety net: nothing that changed without an event stays unwritten for long.
                    markAllDirty()
                    persistSignal.trySend(Unit)
                }
                push.sync(online)
                if (online > 0) retryBundleRequests()
                if (online > 0 && db != null) sendOwedAcks()
                if (online > 0 && rollbackTaskOwed) runRollbackTask()
                publishContacts()
                polls++
                limit.succeeded()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                failures.report("connection", e)
                val pause = limit.failed()
                if (pause == null) {
                    // No endless retrying: the screen says that something is wrong, and the next start tries again.
                    _connection.update { it.copy(running = false, relaysOnline = 0, failed = true) }
                    return
                }
                delay(pause)
            }
            delay(POLL_MILLIS)
        }
    }

    /**
     * A contact whose session is not ready is waiting for a bundle: the other side may not have scanned us yet and answered
     * our first request with a decoy (PROTOCOL 4.3). Ask again: every minute for the first 15 minutes after adding, then every
     * ten minutes. `add_contact_card` on an existing contact is exactly such a retry.
     */
    private suspend fun retryBundleRequests() {
        val now = clock()
        val due = synchronized(lock) {
            metas.filter { (h, meta) ->
                val ready = states[h]?.sessionEstablished == true
                val every = if (now - meta.added < 15 * 60_000L) 60_000L else 600_000L
                !ready && now - (lastAttempt[h] ?: 0L) >= every
            }.keys.toList().also { for (h in it) lastAttempt[h] = now }
        }
        for (h in due) {
            try {
                m.addContactCard(contactCardEncode(unhex(h), ByteArray(0), false), false)
            } catch (e: PizziniException) {
                // Try again at the next due time.
            }
        }
    }

    /** The session refresh after a detected rollback of the local state, paced like the one after a restore. */
    private fun runRollbackTask() {
        val d = db ?: return
        synchronized(lock) {
            if (rollbackTaskRunning) return
            rollbackTaskRunning = true
        }
        scope.launch {
            try {
                if (postImportRun(m, PostImportTaskRecord.RESTORE, ROLLBACK_PACING_MILLIS.toULong())) {
                    d.rollbackTaskDone()
                    rollbackTaskOwed = false
                }
            } catch (e: Exception) {
                // Stays owed; the next poll with a relay up tries again.
            } finally {
                synchronized(lock) { rollbackTaskRunning = false }
            }
        }
    }

    /** ACKs of messages a previous run stored but never acknowledged (it was killed in between): send them now that a relay is up. */
    private suspend fun sendOwedAcks() {
        val due = synchronized(lock) {
            if (owedAcks.isEmpty()) return
            owedAcks.all().filter { it.key !in ackInFlight }.map { it.key to it }.also { for ((k, _) in it) ackInFlight.add(k) }
        }
        for ((key, owed) in due) {
            var done = false
            try {
                done = m.sendAck(unhex(owed.peerHex), owed.device.toUByte(), unhex(owed.idHex))
            } catch (e: Exception) {
                // Try again at the next poll.
            }
            synchronized(lock) {
                ackInFlight.remove(key)
                // An ACK that cannot leave for a week is dropped: the sender's own message expired long before.
                if (done || clock() - owed.atMillis > OWED_ACK_MILLIS) owedAcks.remove(key)
            }
            if (done) try { writeOwed() } catch (e: Exception) { /* sent again at most once: a duplicate ACK is harmless */ }
        }
    }

    private fun buildMessenger(): PizziniMessenger {
        val timing = options.timing ?: defaultClientTiming()
        val persister = object : StatePersister {
            override fun saveSnapshot(snapshot: ByteArray): Boolean = storage.saveSnapshot(snapshot)
        }
        val listener = object : MessengerListener {
            override fun onEvent(event: MessengerEventRecord) {
                try {
                    handle(event)
                } catch (e: Exception) {
                    // One event is lost, the messenger carries on. An unconfirmed message is re-sent by the other side.
                }
            }
        }
        // A linked device (id 2 to 5) speaks relay protocol 4 from the start; the main device chooses by itself once a second device exists.
        val clientOptions = ClientOptions(
            relays = options.relays,
            deviceId = localDeviceId,
            helloVersion = if (localDeviceId == 1.toUByte()) options.helloVersion else 4u,
            transport = options.transport,
            timing = timing,
        )
        // With the database the core persists (and loads) everything itself; the host's snapshot callback is not used.
        return if (db != null) PizziniMessenger.withStorage(store, db, clientOptions, listener) else PizziniMessenger(store, clientOptions, persister, listener)
    }

    // ───── events (Rust listener thread) ──────────────────────────────

    @Volatile
    private var lastEventNanos = System.nanoTime()

    /** Wait until the core has delivered no event for [QUIET_MILLIS] (at most [QUIET_MAX_MILLIS]). */
    private fun awaitQuiet() {
        val deadline = System.nanoTime() + QUIET_MAX_MILLIS * 1_000_000L
        while (System.nanoTime() < deadline && System.nanoTime() - lastEventNanos < QUIET_MILLIS * 1_000_000L) Thread.sleep(25)
    }

    internal fun handle(ev: MessengerEventRecord) {
        lastEventNanos = System.nanoTime()
        eventSink?.invoke(ev.toString().take(160))
        when (ev) {
            is MessengerEventRecord.Received -> onReceived(ev)
            is MessengerEventRecord.Delivered -> setState(hex(ev.messageId), MessageState.DELIVERED)
            is MessengerEventRecord.Relayed -> setState(hex(ev.messageId), MessageState.RELAYED)
            is MessengerEventRecord.Failed -> setState(hex(ev.messageId), MessageState.FAILED)
            is MessengerEventRecord.SessionEstablished -> sessionNote(hex(ev.peer), renewed = false)
            is MessengerEventRecord.SessionRenewed -> if (ev.showRow) sessionNote(hex(ev.peer), renewed = true)
            is MessengerEventRecord.SessionReplacementHeld -> refreshHeld()
            is MessengerEventRecord.PairAuthRefused -> refreshHeld()
            is MessengerEventRecord.PqAuthRefused -> refreshHeld()
            is MessengerEventRecord.QueuedSent -> onQueuedSent(ev)
            is MessengerEventRecord.StateChanged -> {
                refreshStates()
                refreshGroups()
                flush()
            }
            is MessengerEventRecord.RelayStatus -> onRelayStatus(ev)
            is MessengerEventRecord.Diag -> diagSink?.invoke(ev.line)
            is MessengerEventRecord.DeviceListChanged -> refreshOwnDevices()
            is MessengerEventRecord.DeviceRemovedSelf -> _removedFromAccount.value = ev.reason
            is MessengerEventRecord.RelayPqRefused -> _refusals.update { it + (ev.relay to RelayRefusal(ev.reason.toInt(), ev.days.toInt())) }
            is MessengerEventRecord.RowAdded -> onRowAdded(ev)
            is MessengerEventRecord.ActionApplied -> onActionApplied(ev)
            is MessengerEventRecord.System -> touch(hex(ev.scope))
            is MessengerEventRecord.ReadReceipt -> touch(hex(ev.peer))
            is MessengerEventRecord.AttachmentComplete -> onAttachment(ev)
            is MessengerEventRecord.AccountSynced -> if (ev.kind == "contactAdded") onContactFromSibling()
            is MessengerEventRecord.GroupInvitation, is MessengerEventRecord.GroupChanged, is MessengerEventRecord.GroupRemoved -> {
                refreshGroups()
                persistSignal.trySend(Unit)
            }
            else -> Unit
        }
    }

    private fun onReceived(ev: MessengerEventRecord.Received) {
        if (!ev.needsAck) return
        // Rows, groups and the ledger of this message are in the core by now; write them BEFORE the ACK leaves. If writing
        // fails nothing is confirmed, and the sender's retry settles it.
        val written = try {
            flush()
            true
        } catch (e: Exception) {
            false
        }
        if (!written) return
        val receipt = ev.receipt
        // Database mode: the message is committed, and the ACK is OWED from this moment until a relay took it. That debt is
        // written down (durably) before the ACK may leave, so a kill in between does not lose it: the core drops a redelivered
        // duplicate without an ACK, the sender's retry would never settle it (docs/ANDROID-APP.md, persistence).
        val owed = if (db != null) OwedAck(hex(ev.from), hex(ev.messageId), clock(), ev.device.toInt()) else null
        val owedKey = owed?.key
        if (owed != null) {
            synchronized(lock) {
                owedAcks.add(owed)
                ackInFlight.add(owed.key)
            }
            try {
                writeOwed()
            } catch (e: Exception) {
                synchronized(lock) { owedAcks.remove(owed.key); ackInFlight.remove(owed.key) }
                return
            }
        }
        acksInFlight.incrementAndGet()
        scope.launch {
            var sent = false
            try {
                options.ackGate?.invoke()
                m.confirmReceived(receipt)
                sent = true
            } catch (e: Exception) {
                // Unknown or already confirmed receipt, or the messenger was shut down: the owed entry stays (next connection).
            } finally {
                if (owedKey != null) {
                    synchronized(lock) {
                        ackInFlight.remove(owedKey)
                        if (sent) owedAcks.remove(owedKey)
                    }
                    if (sent) try { writeOwed() } catch (e: Exception) { /* the entry is sent again at most once more: a duplicate ACK is harmless */ }
                }
                acksInFlight.decrementAndGet()
            }
        }
    }

    private fun onRowAdded(ev: MessengerEventRecord.RowAdded) {
        val h = hex(ev.scope)
        touch(h)
        val incomingRow = chats[h]?.raw?.lastOrNull { it.id == ev.rowId }?.let { !it.fromMe && it.kind != "system" } == true
        if (incomingRow) _incoming.tryEmit(h)
    }

    private fun onActionApplied(ev: MessengerEventRecord.ActionApplied) {
        val h = hex(ev.scope)
        ev.changedRow?.let { rid ->
            val row = m.rows(ev.scope).firstOrNull { it.id == rid }
            // A row that was deleted for everyone loses its file (the core cleared the attachment of the row).
            if (row != null && row.deleted) eraseFile(rid)
        }
        touch(h)
    }

    private fun onAttachment(ev: MessengerEventRecord.AttachmentComplete) {
        val rid = ev.rowId
        // No row: the message was deleted for everyone before the file arrived. The file is not kept.
        if (rid != null) {
            val saved = saveWithRetry { storage.saveAttachment(rid, ev.data) }
            synchronized(lock) {
                state.attachments[rid] = AttachmentMeta(
                    ev.filename, ev.mime, ev.totalSize.toLong(), ev.tier,
                    if (saved) FileState.STORED else FileState.SAVE_FAILED, hex(ev.from), clock(),
                )
            }
            enforceBudget()
            persistSignal.trySend(Unit)
        }
        touch(hex(ev.scope))
    }

    private fun enforceBudget() {
        val gone = synchronized(lock) { AttachmentBudget.evictions(state.attachments, ownHex) }
        for (rid in gone) {
            runCatching { storage.deleteAttachment(rid) }
            synchronized(lock) { state.attachments[rid]?.let { state.attachments[rid] = it.inState(FileState.EVICTED) } }
        }
    }

    /**
     * Another device of this account added a contact. Nobody met that person in front of this phone, so the chat says the card
     * was pasted, not that it was first seen online. The event names nobody: it applies to every contact the core brought that has
     * no origin yet.
     */
    private fun onContactFromSibling() {
        refreshStates()
        synchronized(lock) {
            for (meta in metas.values) {
                if (meta.fromCore && meta.source == 0) meta.source = SOURCE_PASTED
                meta.fromCore = false
            }
        }
        publishContacts()
        persistSignal.trySend(Unit)
    }

    private fun onQueuedSent(ev: MessengerEventRecord.QueuedSent) {
        val peerHex = hex(ev.peer)
        synchronized(lock) {
            val p = state.pending.firstOrNull { it.scopeHex == peerHex && !it.failed } ?: return@synchronized
            val wire = ev.messageId
            when {
                wire != null -> {
                    state.pending.remove(p)
                    state.statuses[hex(wire)] = MessageState.SENDING
                    msgScope[hex(wire)] = peerHex
                }
                ev.error != null -> p.failed = true
                // Still waiting (sent again behind another refresh): keep it.
            }
        }
        touch(peerHex)
    }

    private fun onRelayStatus(ev: MessengerEventRecord.RelayStatus) {
        val s = ev.status
        val r = RelayReport(
            host = ev.relay,
            protocolVersion = s.protocolVersion.toInt(),
            gitDirty = s.gitDirty.toInt(),
            crateVersion = s.crateVersion,
            gitSha = s.gitSha,
            binarySha256Hex = hex(s.binarySha256),
            verdict = trust.verdict(s.binarySha256),
        )
        // A build the operator withdrew gets nothing from us but status requests. Anything else, also "unknown" and
        // "no usable log", only warns, and a later report of such a build lifts the block.
        m.setOutboundBlocked(ev.relay, r.verdict == Verdict.REVOKED)
        _reports.update { list -> list.filter { it.host != r.host } + r }
        // The relay answers again: whatever it remembered no longer applies.
        _refusals.update { it - r.host }
    }


    // ───── linked devices ─────────────────────────────────────────────

    /** The core, for the flows that need it as a whole (linking, backup): they live in the `account` package. */
    internal val core: PizziniMessenger get() = m

    /** The database of the core (database mode), for the snapshot flows. */
    internal val database: PizziniStorage? get() = db

    override val localDevice: Int get() = localDeviceId.toInt()

    private fun refreshOwnDevices() {
        val rows = try {
            m.ownDevices().map { OwnDeviceInfo(it.id.toInt(), it.name, it.addedAtMs.toLong(), it.isLocal) }.sortedBy { it.id }
        } catch (e: Exception) {
            return
        }
        _ownDevices.value = rows
        // The report is written when the restored list is published, which is also when the list of devices changes.
        _restoreReport.value = try { restoreReportOf(m.restoreReport()) } catch (e: Exception) { _restoreReport.value }
    }

    override fun dismissRestoreReport() {
        _restoreReport.value = null
        try { m.dismissRestoreReport() } catch (e: Exception) { return }
        persistSignal.trySend(Unit)
    }

    /** The list of devices changed outside an event (a link just finished): read it again. */
    fun devicesChanged() = refreshOwnDevices()

    override val canLinkAnotherDevice: Boolean
        get() = localDevice == 1 && try {
            store.nextFreeDeviceId(_ownDevices.value.map { it.id.toByte() }.toByteArray()) != null
        } catch (e: PizziniException) {
            false
        }

    override val deviceIdsExhausted: Boolean
        get() = localDevice == 1 && _ownDevices.value.size < 5 && !canLinkAnotherDevice

    override fun suggestedDeviceName(): String {
        val id = try { store.nextFreeDeviceId(_ownDevices.value.map { it.id.toByte() }.toByteArray()) } catch (e: PizziniException) { null } ?: return ""
        return "Device ${id.toInt()}"
    }

    override suspend fun removeLinkedDevice(id: Int): Boolean {
        if (id == 1 || localDevice != 1) return false
        val ok = m.removeLinkedDevice(id.toUByte())
        refreshOwnDevices()
        persistSignal.trySend(Unit)
        return ok
    }

    override suspend fun removeAllOtherDevices(): Boolean {
        if (localDevice != 1) return false
        val ok = m.removeAllOtherDevices()
        refreshOwnDevices()
        persistSignal.trySend(Unit)
        return ok
    }

    /** The contacts whose new session is held (the core keeps the frames in its snapshot, so this is also right after a restart). */
    private fun refreshHeld() {
        _held.value = m.heldSessionReplacements().map { hex(it.peer) }.toSet()
        _pairAgain.value = synchronized(lock) { metas.keys.toList() }.filter { m.needsPairAgain(unhex(it)) }.toSet()
    }

    override fun repairCode(): String? = m.repairCode()

    override suspend fun pairAgainWithCode(text: String): Boolean {
        if (!m.pairAgainWithCode(text)) return false
        refreshHeld()
        return true
    }

    override suspend fun acceptSessionReplacement(peerHex: String) {
        val peer = unhex(peerHex)
        for (h in m.heldSessionReplacements().filter { it.peer.contentEquals(peer) }) m.acceptSessionReplacement(h.peer, h.device)
        refreshHeld()
        touch(peerHex)
    }

    override fun ignoreSessionReplacement(peerHex: String) {
        val peer = unhex(peerHex)
        for (h in m.heldSessionReplacements().filter { it.peer.contentEquals(peer) }) m.discardHeldSessionReplacement(h.peer, h.device)
        m.dismissPairRefusal(peer)
        refreshHeld()
    }

    private fun sessionNote(peerHex: String, renewed: Boolean, kind: Int = 0) {
        if (peerHex !in metas) return
        synchronized(lock) { state.notes.add(SessionNote(peerHex, clock(), renewed, kind)) }
        touch(peerHex)
        persistSignal.trySend(Unit)
    }

    private fun setState(idHex: String, new: MessageState) {
        val scopeHex: String?
        synchronized(lock) {
            val merged = mergeState(state.statuses[idHex], new)
            if (state.statuses[idHex] == merged) return
            state.statuses[idHex] = merged
            scopeHex = msgScope[idHex]
        }
        // An id the engine does not know (a chunk of a file): one rebuild for a burst of them, not one per event.
        if (scopeHex != null) touch(scopeHex, rowsChanged = false) else rebuildSignal.trySend(Unit)
        persistSignal.trySend(Unit)
    }

    /** Rows of [scopeHex] changed: write them at the next flush and show them. */
    private fun touch(scopeHex: String, rowsChanged: Boolean = true) {
        if (rowsChanged) synchronized(lock) { dirty.add(scopeHex) }
        rebuild(scopeHex)
    }

    private fun markAllDirty() = synchronized(lock) {
        dirty.addAll(metas.keys)
        dirty.addAll(groupRecords.keys)
    }

    // ───── showing conversations ──────────────────────────────────────

    private fun chatFor(scopeHex: String): Chat = synchronized(lock) { chats.getOrPut(scopeHex) { Chat(unhex(scopeHex)) } }

    private fun rebuildAll() {
        val all = synchronized(lock) { metas.keys + groupRecords.keys }
        for (h in all) rebuild(h, publish = false)
        publishContacts()
        publishGroups()
    }

    private fun rebuild(scopeHex: String, publish: Boolean = true) {
        val t0 = System.nanoTime()
        try {
            rebuildInner(scopeHex, publish)
        } finally {
            val took = System.nanoTime() - t0
            rebuildStats.count++
            rebuildStats.totalNanos += took
            if (took > rebuildStats.maxNanos) rebuildStats.maxNanos = took
        }
    }

    private fun rebuildInner(scopeHex: String, publish: Boolean) {
        val chat = chatFor(scopeHex)
        val raw = m.rows(chat.scopeBytes)
        // Own group messages and own files: the rolled up delivery state lives in the outbox of the core while their legs
        // or chunks are in it.
        for (r in raw) {
            if (!r.fromMe) continue
            val gm = r.groupMessageId
            val aid = r.attachmentId
            if (gm != null) {
                m.groupRowStatus(gm)?.let { gs ->
                    val key = hex(gm)
                    synchronized(lock) {
                        state.statuses[key] = mergeState(state.statuses[key], gs.status.toUi())
                        if (gs.readByAll) readByAllGroups.add(key)
                    }
                }
            } else if (aid != null && r.messageId == null) {
                m.attachmentDelivery(aid)?.let { st ->
                    val key = hex(aid)
                    synchronized(lock) { state.statuses[key] = mergeState(state.statuses[key], st.toUi()) }
                }
            }
        }
        val isGroup = scopeHex.length == GROUP_HEX
        val rows: List<ChatRow>
        synchronized(lock) {
            chat.raw = raw
            for (r in raw) {
                val id = (r.groupMessageId ?: r.messageId) ?: continue
                if (r.fromMe) msgScope[hex(id)] = scopeHex
            }
            val group = groupRecords[scopeHex]
            val receiptsShown = if (isGroup) state.defaultReceipts else receiptsOn(scopeHex)
            val ctx = MapContext(
                peerId = if (isGroup) ByteArray(0) else chat.scopeBytes,
                ownId = ownId,
                nameOf = { peer -> nameFor(peer, group) },
                stateOf = { r -> (r.groupMessageId ?: r.messageId ?: r.attachmentId)?.let { state.statuses[hex(it)] } ?: MessageState.RELAYED },
                attachmentOf = { state.attachments[it] },
                fileAvailable = { state.attachments[it]?.state == FileState.STORED },
                receiptsShown = receiptsShown,
                readByAll = { r -> r.groupMessageId?.let { hex(it) in readByAllGroups } == true },
                nowMillis = clock(),
                sessionNotes = state.notes.filter { it.scopeHex == scopeHex },
            )
            val mapped = RowMapping.map(raw, ctx).toMutableList()
            for ((i, p) in state.pending.withIndex()) {
                if (p.scopeHex != scopeHex) continue
                mapped.add(
                    ChatRow.Message(
                        rowId = "pending$i${p.timeMillis}", referenceHex = "", outgoing = true, senderIdHex = null, senderName = "",
                        text = p.text, timeMillis = p.timeMillis, state = if (p.failed) MessageState.FAILED else MessageState.SENDING,
                    ),
                )
            }
            rows = mapped.sortedBy { it.timeMillis }
        }
        chat.flow.value = rows
        if (publish) {
            if (isGroup) publishGroups() else publishContacts()
        }
    }

    private fun receiptsOn(peerHex: String): Boolean = when (ReceiptMode.of(states[peerHex]?.readReceipts ?: "default")) {
        ReceiptMode.ON -> true
        ReceiptMode.OFF -> false
        ReceiptMode.DEFAULT -> state.defaultReceipts
    }

    /** Caller holds [lock]. The name the user knows [peer] by; blank when there is none ("Contact xxxx" is the screen's job). */
    private fun nameFor(peer: ByteArray, group: GroupRecord?): String {
        val h = hex(peer)
        metas[h]?.name?.takeIf { it.isNotBlank() }?.let { return it }
        group?.members?.firstOrNull { it.peerId.contentEquals(peer) }?.displayName?.takeIf { it.isNotBlank() }?.let { return it }
        return ""
    }

    override fun chat(scopeHex: String): StateFlow<List<ChatRow>> = synchronized(lock) {
        chats[scopeHex]?.flow ?: MutableStateFlow<List<ChatRow>>(emptyList())
    }

    override fun group(groupHex: String): StateFlow<GroupDetail?> = synchronized(lock) {
        groupFlows.getOrPut(groupHex) { MutableStateFlow(groupDetail(groupHex)) }
    }

    // ───── Messaging: text and actions ────────────────────────────────

    override fun ownCardText(): String =
        contactCardEncodePq(ownId, store.ownListFingerprint() ?: ByteArray(0), store.ownPqFingerprint() ?: ByteArray(0), false)

    override suspend fun addContact(cardText: String, name: String, inPerson: Boolean): AddResult {
        val card = try {
            contactCardParse(cardText.trim())
        } catch (e: PizziniException) {
            return AddResult.NotACard
        }
        if (card.peerId.contentEquals(ownId)) return AddResult.OwnCard
        val peerHex = hex(card.peerId)
        synchronized(lock) {
            if (peerHex !in metas) {
                metas[peerHex] = Meta(name.trim(), clock(), clock())
                chats.getOrPut(peerHex) { Chat(card.peerId) }
            }
            lastAttempt[peerHex] = clock()
        }
        return try {
            val added = m.addNamedContactCard(cardText.trim(), name.trim(), inPerson)
            // The core reports `alreadyPaired` for every known contact; only a scan in person may go on to replace pins.
            if (added.alreadyPaired && !inPerson) {
                // A pasted card for a contact the user has: the core repeated the bundle request and nothing else. The name and
                // the pins stay as they are, so a text someone sent cannot rename the contact or swap what was pinned.
                refreshStates()
                flush()
                rebuild(peerHex)
                return AddResult.AlreadyPaired(synchronized(lock) { metas[peerHex]?.name.orEmpty() }, peerHex)
            }
            if (name.isNotBlank()) synchronized(lock) { metas[peerHex]?.name = name.trim() }
            if (db != null && name.isNotBlank()) m.setDisplayName(card.peerId, name.trim())
            if (added.pqPinReplaced) {
                // The scan replaced the pinned post-quantum fingerprint, so the number the user compared is gone.
                setVerified(peerHex, false)
                sessionNote(peerHex, renewed = false, kind = SessionNote.PIN_REPLACED)
            }
            refreshStates()
            flush()
            rebuild(peerHex)
            AddResult.Added(peerHex)
        } catch (e: PizziniException) {
            // `MessengerError::Blocked`: the identity is a blocked contact (the meta above exists already, so nothing was invented).
            if ("blocked" in e.message.orEmpty()) AddResult.Blocked else AddResult.Failed(errorKind(e))
        }
    }

    override suspend fun sendText(scopeHex: String, text: String, replyToHex: String?): SendResultUi {
        val t = text.trim()
        if (t.isEmpty()) return SendResultUi.Empty
        if (_connection.value.relaysOnline == 0) return SendResultUi.NoRelay
        val target = scopeHex
        val reply = replyToHex?.takeIf { it.isNotEmpty() }?.let { unhex(it) }
        return if (scopeHex.length == GROUP_HEX) sendGroupText(target, t, reply) else sendOneToOne(target, t, reply)
    }

    private suspend fun sendOneToOne(peerHex: String, t: String, reply: ByteArray?): SendResultUi {
        val peer = unhex(peerHex)
        val st = synchronized(lock) { states[peerHex] }
        if (st?.blocked == true) return SendResultUi.Blocked
        if (st == null || !st.sessionEstablished) return SendResultUi.NoSession
        if (reply != null) {
            // A reply needs a token at once (only plain text is queued behind a chain refresh).
            awaitChains(listOf(peerHex), CHAIN_WAIT_MILLIS)
            return try {
                m.sendReply(peer, reply, t)
                afterSend(peerHex)
                SendResultUi.Sent
            } catch (e: PizziniException) {
                mapSendError(e)
            }
        }
        // Shown at once as "sending"; the row of the core replaces it when the text went out (or the queue releases it).
        val pending = PendingText(peerHex, t, clock(), false)
        synchronized(lock) { state.pending.add(pending) }
        rebuild(peerHex)
        return try {
            val r = m.sendText(peer, t)
            synchronized(lock) {
                if (!r.queued) {
                    state.pending.remove(pending)
                    val id = hex(r.messageId)
                    state.statuses[id] = if (r.relayed) MessageState.RELAYED else MessageState.SENDING
                    msgScope[id] = peerHex
                }
            }
            afterSend(peerHex)
            if (r.queued) SendResultUi.Queued else SendResultUi.Sent
        } catch (e: PizziniException) {
            synchronized(lock) { state.pending.remove(pending) }
            rebuild(peerHex)
            mapSendError(e)
        }
    }

    private suspend fun sendGroupText(groupHex: String, t: String, reply: ByteArray?): SendResultUi {
        val g = synchronized(lock) { groupRecords[groupHex] } ?: return SendResultUi.NotMember
        if (g.pendingInvitation) return SendResultUi.NotMember
        return try {
            val r = m.sendGroupText(unhex(groupHex), t, reply ?: ByteArray(0))
            synchronized(lock) {
                state.statuses[hex(r.groupMessageId)] = MessageState.SENDING
                msgScope[hex(r.groupMessageId)] = groupHex
            }
            afterSend(groupHex)
            SendResultUi.Sent
        } catch (e: PizziniException) {
            afterSend(groupHex)
            mapSendError(e)
        }
    }

    private fun afterSend(scopeHex: String) {
        touch(scopeHex)
        persistSignal.trySend(Unit)
    }

    private fun mapSendError(e: PizziniException): SendResultUi {
        val msg = e.message.orEmpty()
        return when {
            "queued" in msg -> SendResultUi.QueueFull
            "not a member" in msg || "no such group" in msg -> SendResultUi.NotMember
            "no own chain" in msg || "pending invitation" in msg -> SendResultUi.GroupNotReady
            "session" in msg -> SendResultUi.NoSession
            "relay" in msg -> SendResultUi.NoRelay
            "delivery token chain" in msg -> SendResultUi.NoRelay
            else -> SendResultUi.EncryptFailed
        }
    }

    override suspend fun edit(scopeHex: String, rowId: String, newText: String): ActionResultUi =
        action(scopeHex) { m.sendEdit(unhex(scopeHex), rowId, newText.trim()) }

    override suspend fun deleteForEveryone(scopeHex: String, rowId: String): ActionResultUi {
        val r = action(scopeHex) { m.sendDelete(unhex(scopeHex), rowId) }
        // The core cleared the attachment of the deleted row: the file goes with it.
        if (r == ActionResultUi.Done) eraseFile(rowId)
        return r
    }

    override suspend fun react(scopeHex: String, rowId: String, emoji: String): ActionResultUi =
        action(scopeHex) { m.sendReaction(unhex(scopeHex), rowId, emoji) }

    private suspend fun action(scopeHex: String, block: suspend () -> Unit): ActionResultUi {
        if (_connection.value.relaysOnline == 0) return ActionResultUi.NoRelay
        if (scopeHex.length != GROUP_HEX) awaitChains(listOf(scopeHex), CHAIN_WAIT_MILLIS)
        return try {
            block()
            afterSend(scopeHex)
            ActionResultUi.Done
        } catch (e: PizziniException) {
            afterSend(scopeHex)
            val msg = e.message.orEmpty()
            when {
                "cannot be changed" in msg -> ActionResultUi.Refused
                "relay" in msg -> ActionResultUi.NoRelay
                else -> ActionResultUi.Failed
            }
        }
    }

    // ───── attachments ────────────────────────────────────────────────

    override suspend fun sendFile(scopeHex: String, file: PreparedFile, caption: String): FileResultUi {
        if (_connection.value.relaysOnline == 0) return FileResultUi.NoRelay
        if (scopeHex.length != GROUP_HEX) {
            if (synchronized(lock) { states[scopeHex]?.sessionEstablished } != true) return FileResultUi.NoSession
            // Right after pairing the chain of tokens may still be on its way; a file needs one token per chunk at once.
            awaitChains(listOf(scopeHex), CHAIN_WAIT_MILLIS)
        }
        return try {
            val r = m.sendFile(unhex(scopeHex), file.filename, file.mime, file.bytes, caption)
            val rowId = r.rowId
            // The sender keeps its own copy, sealed like a received one, so the chat can show it.
            storage.saveAttachment(rowId, file.bytes)
            synchronized(lock) {
                state.attachments[rowId] = AttachmentMeta(
                    r.sanitizedFilename, file.mime, file.bytes.size.toLong(), attachmentTier(r.sanitizedFilename),
                    FileState.STORED, ownHex, clock(),
                )
            }
            afterSend(scopeHex)
            FileResultUi.Sent
        } catch (e: PizziniException) {
            afterSend(scopeHex)
            val msg = e.message.orEmpty()
            when {
                "blocked type" in msg -> FileResultUi.Blocked
                "too large" in msg -> FileResultUi.TooLarge
                "delivery token chain" in msg -> FileResultUi.Refreshing
                "relay" in msg -> FileResultUi.NoRelay
                "session" in msg -> FileResultUi.NoSession
                else -> FileResultUi.Failed
            }
        }
    }

    override fun attachmentBytes(rowId: String): ByteArray? = storage.loadAttachment(rowId)

    private fun eraseFile(rowId: String) {
        storage.deleteAttachment(rowId)
        synchronized(lock) { state.attachments.remove(rowId) }
        persistSignal.trySend(Unit)
    }

    // ───── groups ─────────────────────────────────────────────────────

    override suspend fun createGroup(name: String, memberHexes: List<String>): GroupResultUi {
        if (_connection.value.relaysOnline == 0) return GroupResultUi.NoRelay
        awaitChains(memberHexes)
        return try {
            val id = m.createGroup(name.trim(), memberHexes.map { unhex(it) })
            refreshGroups()
            touch(hex(id))
            flush()
            GroupResultUi.Done(hex(id))
        } catch (e: PizziniException) {
            GroupResultUi.Refused(e.message.orEmpty())
        }
    }

    override suspend fun groupAction(groupHex: String, action: GroupAction): GroupResultUi {
        val id = unhex(groupHex)
        val online = _connection.value.relaysOnline > 0
        if (online) {
            // Group operations and keys travel to each member on that member's token chain and are not retried: wait for the chains.
            when (action) {
                is GroupAction.Invite -> awaitChains(listOf(action.contactHex))
                GroupAction.Accept, GroupAction.RotateKey, GroupAction.ResendKeys, is GroupAction.Rename, is GroupAction.Remove, is GroupAction.Promote, is GroupAction.Demote ->
                    awaitChains(synchronized(lock) { groupRecords[groupHex]?.members.orEmpty() }.filter { it.status != "removed" && !it.peerId.contentEquals(ownId) }.map { hex(it.peerId) }.filter { it in metas })
                else -> Unit
            }
        }
        return try {
            when (action) {
                is GroupAction.Invite -> { if (!online) return GroupResultUi.NoRelay; m.inviteToGroup(id, unhex(action.contactHex)) }
                is GroupAction.Remove -> { if (!online) return GroupResultUi.NoRelay; m.removeFromGroup(id, unhex(action.memberHex)) }
                is GroupAction.Promote -> { if (!online) return GroupResultUi.NoRelay; m.promoteToAdmin(id, unhex(action.memberHex)) }
                is GroupAction.Demote -> { if (!online) return GroupResultUi.NoRelay; m.demoteFromAdmin(id, unhex(action.memberHex)) }
                is GroupAction.Rename -> { if (!online) return GroupResultUi.NoRelay; m.renameGroup(id, action.name.trim()) }
                GroupAction.Accept -> { if (!online) return GroupResultUi.NoRelay; m.acceptGroupInvitation(id) }
                GroupAction.Decline -> { m.declineGroupInvitation(id); dropGroup(groupHex) }
                GroupAction.Leave -> { m.leaveGroup(id); dropGroup(groupHex) }
                GroupAction.RotateKey -> { if (!online) return GroupResultUi.NoRelay; m.rotateGroupChain(id) }
                GroupAction.ResendKeys -> { if (!online) return GroupResultUi.NoRelay; m.resendGroupKeys(id) }
            }
            refreshGroups()
            if (action != GroupAction.Leave && action != GroupAction.Decline) touch(groupHex)
            flush()
            GroupResultUi.Done(groupHex)
        } catch (e: PizziniException) {
            refreshGroups()
            GroupResultUi.Refused(e.message.orEmpty())
        }
    }

    /** Wait (at most [maxMillis]) until every contact in [peers] has a chain of delivery tokens; then go on whatever the answer. */
    private suspend fun awaitChains(peers: List<String>, maxMillis: Long = 20_000L) {
        val deadline = clock() + maxMillis
        while (clock() < deadline) {
            val have = m.contacts().filter { it.hasChain && it.tokensRemaining > 0u }.map { hex(it.identity) }.toSet()
            if (peers.all { it in have }) return
            delay(200)
        }
    }

    /**
     * After a restore of OLD state (a backup, a copy of the files): every group forgets its own sender key chain, which moved
     * on at the members, and mints a new one at once (docs/ANDROID.md 3.5, `invalidate_restored_chains`).
     */
    suspend fun renewGroupChains() {
        m.invalidateRestoredChains()
        for (g in m.groups()) if (!g.pendingInvitation) m.rotateGroupChain(g.id)
        refreshGroups()
        flush()
    }

    /** The group is gone from this device (left, declined, or removed): its rows and files go with it. */
    private fun dropGroup(groupHex: String) {
        val rowIds = synchronized(lock) { chats.remove(groupHex)?.raw?.map { it.id }.orEmpty() }
        for (rid in rowIds) eraseFile(rid)
        if (db == null) storage.deleteState(rowsName(unhex(groupHex)))
        synchronized(lock) {
            groupRecords.remove(groupHex)
            dirty.remove(groupHex)
            state.groupRead.remove(groupHex)
            written.remove(rowsName(unhex(groupHex)))
        }
        groupFlows[groupHex]?.value = null
        publishGroups()
    }

    private fun refreshGroups() {
        val fresh = LinkedHashMap<String, GroupRecord>()
        for (g in m.groups()) fresh[hex(g.id)] = g
        val gone: List<String>
        val added: List<String>
        synchronized(lock) {
            gone = groupRecords.keys.filter { it !in fresh }
            added = fresh.keys.filter { it !in groupRecords }
            groupRecords = fresh
        }
        for (h in gone) dropGroup(h)
        for (h in added) {
            chatFor(h)
            rebuild(h, publish = false)
        }
        publishGroups()
    }

    private fun groupDetail(groupHex: String): GroupDetail? {
        val g = groupRecords[groupHex] ?: return null
        val active = g.members.filter { it.status != "removed" }
        val me = active.firstOrNull { it.peerId.contentEquals(ownId) }
        val contactsList = _contacts.value
        val members = active.map { mem ->
            val h = hex(mem.peerId)
            val isMe = mem.peerId.contentEquals(ownId)
            val adder = mem.addedBy
            MemberInfo(
                idHex = h,
                name = if (isMe) "" else nameFor(mem.peerId, g),
                admin = mem.admin,
                isMe = isMe,
                pendingKeys = mem.status == "pending_keys",
                inContacts = h in metas,
                addedBy = if (adder.isEmpty() || adder.contentEquals(ownId)) "" else nameFor(adder, g),
                addedByMe = adder.contentEquals(ownId),
            )
        }
        val inGroup = active.map { hex(it.peerId) }.toSet()
        val myRow = g.members.firstOrNull { it.peerId.contentEquals(ownId) }
        return GroupDetail(
            postQuantumAuthentication = g.postQuantumAuthentication,
            idHex = groupHex,
            name = g.displayName,
            invitation = g.pendingInvitation,
            createdMillis = millis(g.createdAt),
            members = members,
            iAmAdmin = me?.admin == true,
            iAmActive = me != null,
            moreThanOneAdmin = active.count { it.admin } > 1,
            anyMemberPendingKeys = active.any { !it.peerId.contentEquals(ownId) && it.status == "pending_keys" },
            addCandidates = contactsList.filter { it.idHex !in inGroup },
            invitedBy = myRow?.addedBy?.takeIf { it.isNotEmpty() && !it.contentEquals(ownId) }?.let { nameFor(it, g) }.orEmpty(),
        )
    }

    private fun publishGroups() {
        val list: List<GroupInfo>
        synchronized(lock) {
            list = groupRecords.map { (h, g) ->
                val rows = chats[h]?.raw.orEmpty()
                val readUp = state.groupRead[h] ?: 0L
                val last = rows.lastOrNull { it.kind != "system" && !it.deleted }
                GroupInfo(
                    idHex = h,
                    name = g.displayName,
                    lastText = last?.let { it.text.ifEmpty { state.attachments[it.id]?.filename } },
                    lastTimeMillis = rows.lastOrNull()?.let { millis(it.timestamp) } ?: millis(g.createdAt),
                    unread = rows.count { !it.fromMe && it.kind != "system" && millis(it.timestamp) > readUp },
                    memberCount = g.members.count { it.status != "removed" },
                    invitation = g.pendingInvitation,
                )
            }.sortedByDescending { it.lastTimeMillis }
        }
        _groups.value = list
        val flows = synchronized(lock) { groupFlows.toMap() }
        for ((h, f) in flows) f.value = synchronized(lock) { groupDetail(h) }
    }

    // ───── contacts and settings ──────────────────────────────────────

    override fun rename(peerHex: String, name: String) {
        synchronized(lock) { metas[peerHex]?.name = name.trim() }
        if (db != null) m.setDisplayName(unhex(peerHex), name.trim())
        publishContacts()
        rebuild(peerHex)
        persistSignal.trySend(Unit)
    }

    override suspend fun setBlocked(peerHex: String, blocked: Boolean): Boolean {
        val id = unhex(peerHex)
        val known = try {
            m.setBlocked(id, blocked)
        } catch (e: PizziniException) {
            false
        }
        if (!known) return false
        refreshStates()
        flush()
        persistSignal.trySend(Unit)
        // The other devices of the account follow (PROTOCOL 12, `BlockChanged`); each of them applies its own guard
        // (`block_change_allowed`). With no other device the core sends nothing.
        try {
            m.syncBlockChanged(id, blocked)
        } catch (e: Exception) {
            // A device that is offline catches up at the next sync; the block itself is already in force here.
        }
        return true
    }

    override fun markRead(scopeHex: String) {
        val isGroup = scopeHex.length == GROUP_HEX
        synchronized(lock) {
            val last = chats[scopeHex]?.raw?.lastOrNull { !it.fromMe && it.kind != "system" }?.let { millis(it.timestamp) }
            if (last != null) {
                if (isGroup) {
                    if (last > (state.groupRead[scopeHex] ?: 0L)) state.groupRead[scopeHex] = last
                } else {
                    val meta = metas[scopeHex]
                    if (meta != null && last > meta.readUpTo) meta.readUpTo = last
                }
            }
        }
        if (isGroup) publishGroups() else publishContacts()
        persistSignal.trySend(Unit)
        // The core decides whether a read receipt leaves (per contact mode, global default); it also marks the rows read.
        scope.launch {
            try {
                if (isGroup) m.markGroupRead(unhex(scopeHex)) else m.markRead(unhex(scopeHex))
            } catch (e: Exception) {
                // Receipts are best effort.
            }
        }
    }

    override fun setInlineThumbnails(on: Boolean) {
        synchronized(lock) { state.inlineThumbnails = on }
        _inlineThumbnails.value = on
        persistSignal.trySend(Unit)
    }

    override fun setDefaultReadReceipts(on: Boolean) {
        synchronized(lock) { state.defaultReceipts = on }
        _defaultReceipts.value = on
        m.setDefaultReadReceipts(on)
        rebuildAll()
        persistSignal.trySend(Unit)
    }

    override fun setReadReceipts(peerHex: String, mode: ReceiptMode) {
        try {
            m.setReadReceiptsMode(unhex(peerHex), mode.wire)
        } catch (e: PizziniException) {
            return
        }
        refreshStates()
        rebuild(peerHex)
        persistSignal.trySend(Unit)
    }

    /** Version 2 (it commits to both post-quantum fingerprints, PROTOCOL 14) once both are known, version 1 until then. */
    override fun safetyNumber(peerHex: String): String? = try {
        val peer = unhex(peerHex)
        val fps = store.safetyNumberFingerprints(peer)
        if (fps.size == 64) safetyNumberV2(ownId, fps.copyOfRange(0, 32), peer, fps.copyOfRange(32, 64)) else safetyNumber(ownId, peer)
    } catch (e: PizziniException) {
        null
    }

    override fun pqIdentityAuthentication(peerHex: String): PqIdentityAuthentication = try {
        val status = store.pqStatus(unhex(peerHex))
        val scanned = scannedPq(peerHex, status.fromCard)
        when {
            status.status.toInt() == 3 && scanned -> PqIdentityAuthentication.SCANNED_AND_PROVEN
            status.status.toInt() == 3 -> PqIdentityAuthentication.FIRST_SEEN_ONLINE
            status.status.toInt() == 2 && scanned -> PqIdentityAuthentication.SCANNED_AWAITING_PROOF
            else -> PqIdentityAuthentication.UNKNOWN
        }
    } catch (e: PizziniException) {
        PqIdentityAuthentication.UNKNOWN
    }

    /**
     * The core says the pinned fingerprint came from a card; it cannot tell a scan from a pasted text. Only a card the user scanned
     * with the contact in front of them counts as scanned in the screens, a pasted one is shown as what it is.
     */
    private fun scannedPq(peerHex: String, fromCard: Boolean): Boolean =
        fromCard && synchronized(lock) { metas[peerHex]?.source == SOURCE_SCANNED }

    override fun noteAddedHow(peerHex: String, inPerson: Boolean) {
        synchronized(lock) {
            val m = metas[peerHex] ?: return
            // A scan always counts; a paste only says "pasted" when nothing better is known.
            if (inPerson) m.source = SOURCE_SCANNED else if (m.source == 0) m.source = SOURCE_PASTED
        }
        publishContacts()
        persistSignal.trySend(Unit)
    }

    override fun setVerified(peerHex: String, verified: Boolean) {
        synchronized(lock) {
            val m = metas[peerHex] ?: return
            m.verifiedAt = if (verified) clock() else 0L
        }
        publishContacts()
        persistSignal.trySend(Unit)
    }

    /**
     * The first time the safety number with a contact can be version 2 (both post-quantum fingerprints known) the chat gets one line
     * that says why the number is different now. The core remembers that it was told (PROTOCOL 14).
     */
    private fun noteSafetyNumberUpgrades(hexes: Collection<String>) {
        for (h in hexes) {
            val taken = try {
                store.takeSafetyNumberUpgrade(unhex(h))
            } catch (e: PizziniException) {
                false
            }
            if (!taken) continue
            val verified = synchronized(lock) { (metas[h]?.verifiedAt ?: 0L) > 0 }
            // The number the user compared is not the number shown now: the mark goes, the line says to compare again.
            if (verified) setVerified(h, false)
            storage.saveSnapshot(store.snapshot())
            sessionNote(h, renewed = false, kind = if (verified) SessionNote.UPGRADED_VERIFIED else SessionNote.UPGRADED)
        }
    }

    override fun identityLines(peerHex: String): IdentityLines? = try {
        val peer = unhex(peerHex)
        fun groups(b: ByteArray, n: Int) = b.take(n).joinToString("") { "%02X".format(it) }.chunked(8).joinToString(" ")
        val list = store.listFingerprint(peer)
        val pq = store.pqStatus(peer)
        IdentityLines(
            listKey = list?.let { groups(it.fingerprint, 16) },
            listKeyFromList = list?.pinned == true,
            pqFingerprint = pq.fingerprint.takeIf { it.isNotEmpty() }?.let { groups(it, 16) },
            pqFromCard = scannedPq(peerHex, pq.fromCard),
            numberIsV2 = store.safetyNumberFingerprints(peer).size == 64,
        )
    } catch (e: PizziniException) {
        null
    }

    override fun requestRelayStatus() {
        scope.launch { m.requestRelayStatus() }
    }

    private fun refreshStates() {
        val fresh = HashMap<String, ContactStateRecord>()
        for (s in m.contactStates()) fresh[hex(s.identity)] = s
        val toName = ArrayList<Pair<String, String>>()
        synchronized(lock) {
            states = fresh
            for ((h, s) in fresh) {
                if (h !in metas) {
                    // The messenger learned a contact the app did not name (database mode: it was loaded or imported just now).
                    metas[h] = if (db != null) metaOf(s).also { it.fromCore = h !in state.contactMeta } else Meta("", clock(), clock())
                    chats.getOrPut(h) { Chat(s.identity) }
                } else if (db != null && s.displayName.isBlank() && metas[h]?.name.orEmpty().isNotBlank()) {
                    // The contact has reached the core after the user named it: the core gets the name now.
                    toName.add(h to metas.getValue(h).name)
                }
            }
        }
        for ((h, name) in toName) m.setDisplayName(unhex(h), name)
        publishContacts()
        noteSafetyNumberUpgrades(fresh.keys)
    }

    private fun publishContacts() {
        val all = synchronized(lock) {
            metas.map { (h, meta) ->
                val raw = chats[h]?.raw.orEmpty()
                val last = raw.lastOrNull { it.kind != "system" && !it.deleted }
                ContactInfo(
                    idHex = h,
                    name = meta.name,
                    lastText = last?.let { it.text.ifEmpty { state.attachments[it.id]?.filename } },
                    lastTimeMillis = raw.lastOrNull()?.let { millis(it.timestamp) } ?: meta.added,
                    unread = raw.count { !it.fromMe && it.kind != "system" && millis(it.timestamp) > meta.readUpTo },
                    sessionReady = states[h]?.sessionEstablished == true,
                    reconnecting = states[h]?.let { !it.sessionEstablished && it.peerVerifyKey.isNotEmpty() } == true,
                    readReceipts = ReceiptMode.of(states[h]?.readReceipts ?: "default"),
                    verification = when {
                        meta.verifiedAt > 0 -> Verification.VERIFIED
                        meta.source == SOURCE_SCANNED -> Verification.SCANNED
                        meta.source == SOURCE_PASTED -> Verification.PASTED
                        else -> Verification.UNKNOWN
                    },
                    verifiedAtMillis = meta.verifiedAt,
                    blocked = states[h]?.blocked == true,
                )
            }.sortedByDescending { it.lastTimeMillis }
        }
        _contacts.value = all.filter { !it.blocked }
        _blocked.value = all.filter { it.blocked }.sortedBy { it.name.lowercase().ifEmpty { it.idHex } }
    }

    // ───── what tests compare after a restart ─────────────────────────

    /** The opaque blobs of the core as they would be written now: a restart must give back exactly these. */
    internal fun debugRowsBlob(scopeHex: String): ByteArray = m.exportRows(unhex(scopeHex))

    internal fun debugGroupBlob(groupHex: String): ByteArray? = m.exportGroup(unhex(groupHex))

    internal fun debugLedgerBlob(): ByteArray = m.exportLedger()

    /**
     * The rows of a conversation as text, times rounded to the millisecond (what the database keeps): two views are equal when
     * a restart lost nothing the database can hold.
     */
    internal fun debugRowsView(scopeHex: String): List<String> = m.rows(unhex(scopeHex)).map { r ->
        fun ms(t: Double) = Math.round(t * 1000.0)
        listOf(
            r.id, r.fromMe, r.kind, r.text, ms(r.timestamp), r.messageId?.let(::hex), r.sender?.let(::hex), r.replyTo?.let(::hex),
            r.referenceId.let(::hex), r.edited, ms(r.editedAt), r.deleted, r.read, r.attachmentId?.let(::hex), r.groupMessageId?.let(::hex),
            r.reactions.joinToString(",") { hex(it.reactor) + it.emoji },
        ).joinToString("|")
    }

    internal fun debugGroupView(groupHex: String): String? = m.group(unhex(groupHex))?.let { g ->
        listOf(hex(g.id), g.displayName, Math.round(g.createdAt * 1000.0), g.pendingInvitation, g.members.sortedBy { hex(it.peerId) }.joinToString(",") { hex(it.peerId) + it.status + it.admin + it.displayName + hex(it.addedBy) }).joinToString("|")
    }

    // ───── persistence ────────────────────────────────────────────────

    /**
     * Write what changed since the last call: contacts, groups, the ledger, the engine's own state and the rows of every
     * conversation marked dirty. Synchronous; an unchanged blob is not written again. Throws when the disk refuses, so a
     * caller that must not go on (the ACK of a received message) does not.
     */
    private fun flush() = synchronized(flushLock) {
        if (db != null) {
            flushDatabase()
            return@synchronized
        }
        val dirtyNow: List<String> = synchronized(lock) { dirty.toList().also { dirty.clear() } }
        try {
            refreshStatesQuiet()
            writeContacts()
            val groupBlobs = m.groups().mapNotNull { m.exportGroup(it.id) }
            writeIfChanged(GROUPS_BLOB, encodeGroups(groupBlobs))
            writeIfChanged(LEDGER_BLOB, m.exportLedger())
            for (h in dirtyNow) {
                val scopeBytes = unhex(h)
                if (h !in metas && h !in groupRecords) continue
                writeIfChanged(rowsName(scopeBytes), m.exportRows(scopeBytes))
            }
            val engineBlob = synchronized(lock) { state.encode() }
            writeIfChanged(ENGINE_BLOB, engineBlob)
        } catch (e: Exception) {
            synchronized(lock) { dirty.addAll(dirtyNow) }
            throw e
        }
    }

    /** Database mode: the core commits its state (one transaction), then the app's own blob is written if it changed. */
    private fun flushDatabase() {
        val t0 = System.nanoTime()
        if (!m.flush()) throw java.io.IOException("the database refused the commit")
        refreshStatesQuiet()
        writeAppBlob()
        val took = System.nanoTime() - t0
        flushStats.count++
        flushStats.totalNanos += took
        if (took > flushStats.maxNanos) flushStats.maxNanos = took
    }

    /** Database mode: the list of owed ACKs, written at once. Throws when the database refuses. */
    private fun writeOwed() {
        val bytes = synchronized(lock) { owedAcks.encode() }
        storage.saveState(OWED_BLOB, bytes)
    }

    /** Database mode: the app's own blob (`engine`), written when it changed. Throws when the database refuses. */
    private fun writeAppBlob() = synchronized(flushLock) {
        val blob = synchronized(lock) {
            state.contactMeta.clear()
            for ((h, meta) in metas) state.contactMeta[h] = ContactMeta(meta.name, meta.added, meta.readUpTo, meta.source, meta.verifiedAt)
            state.encode()
        }
        writeIfChanged(ENGINE_BLOB, blob)
    }

    private fun refreshStatesQuiet() {
        val fresh = HashMap<String, ContactStateRecord>()
        for (s in m.contactStates()) fresh[hex(s.identity)] = s
        synchronized(lock) { states = fresh }
    }

    private fun writeContacts() {
        val list: List<StoredContact> = synchronized(lock) {
            metas.map { (h, meta) ->
                val s = states[h] ?: newState(unhex(h))
                StoredContact(
                    s.identity, meta.name, meta.added, meta.readUpTo, s.blocked, s.sessionEstablished, s.outboundChain, s.peerVerifyKey,
                    s.lastBundleServedAt, s.lastChainServedAt, s.ttlSeconds.toInt(), s.readReceipts,
                )
            }
        }
        val digest = digestOf(list.joinToString("|") { c ->
            listOf(hex(c.identity), c.name, c.addedMillis, c.readUpToMillis, c.blocked, c.sessionEstablished, hex(c.outboundChain), hex(c.peerVerifyKey), c.lastBundleServedAt, c.lastChainServedAt, c.ttlSeconds, c.readReceipts).joinToString(",")
        }.toByteArray())
        if (written[CONTACTS_KEY] == digest) return
        storage.saveContacts(list)
        written[CONTACTS_KEY] = digest
    }

    private fun writeIfChanged(name: String, bytes: ByteArray) {
        val digest = digestOf(bytes)
        if (written[name] == digest) return
        storage.saveState(name, bytes)
        written[name] = digest
    }

    private fun newState(identity: ByteArray) = ContactStateRecord(identity, false, false, ByteArray(0), ByteArray(0), null, null, 7u * 24u * 3600u, "", "default")

    // ───── helpers ────────────────────────────────────────────────────

    private fun app.pizzini.ffi.MessageStatus.toUi(): MessageState = when (this) {
        app.pizzini.ffi.MessageStatus.PENDING -> MessageState.SENDING
        app.pizzini.ffi.MessageStatus.RELAYED -> MessageState.RELAYED
        app.pizzini.ffi.MessageStatus.DELIVERED -> MessageState.DELIVERED
        app.pizzini.ffi.MessageStatus.FAILED -> MessageState.FAILED
    }

    companion object {
        private const val POLL_MILLIS = 1000L
        private const val ROLLBACK_PACING_MILLIS = 2000L
        private const val BOOTSTRAP_WAIT_POLLS = 180
        private const val STATUS_EVERY_POLLS = 300
        private const val TICK_EVERY_POLLS = 30
        private const val OWED_ACK_MILLIS = 7L * 24 * 3600 * 1000
        private const val QUIET_MILLIS = 150L
        private const val CHAIN_WAIT_MILLIS = 8_000L
        private const val QUIET_MAX_MILLIS = 3000L
        private const val GROUP_HEX = 32
        private const val SOURCE_SCANNED = 1
        private const val SOURCE_PASTED = 2
        private const val ENGINE_BLOB = "engine"
        private const val OWED_BLOB = "owed"
        private const val GROUPS_BLOB = "groups"
        private const val LEDGER_BLOB = "ledger"
        private const val CONTACTS_KEY = "contacts"

        fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

        /** Unix seconds as milliseconds, rounded: the database keeps milliseconds, and "read up to" marks compare against them. */
        fun millis(seconds: Double): Long = Math.round(seconds * 1000.0)

        fun unhex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

        /** The name of the state blob that holds the rows of a conversation ([scope]: contact identity or group id). */
        fun rowsName(scope: ByteArray): String = LegacyNames.rowsName(scope)

        private fun digestOf(b: ByteArray): String = hex(MessageDigest.getInstance("SHA-256").digest(b))

        /** A delivery state never goes backwards: delivered stays delivered, a late "relayed" changes nothing. */
        fun mergeState(old: MessageState?, new: MessageState): MessageState = when {
            old == null -> new
            old == MessageState.RECEIVED || old == MessageState.DELIVERED -> old
            new == MessageState.DELIVERED -> new
            old == MessageState.FAILED -> old
            new == MessageState.FAILED -> new
            new.ordinal > old.ordinal -> new
            else -> old
        }

        internal fun encodeGroups(blobs: List<ByteArray>): ByteArray = LegacyNames.encodeGroups(blobs)

        internal fun decodeGroups(b: ByteArray?): List<ByteArray> = LegacyNames.decodeGroups(b)

        /** First start: a new identity, saved before anything else happens. */
        fun createIdentity(storage: AppStorage): PizziniStore {
            val store = PizziniStore.create()
            if (!storage.saveSnapshot(store.snapshot())) {
                store.close()
                throw java.io.IOException("could not save the new identity")
            }
            return store
        }

        fun restoreIdentity(storage: AppStorage): PizziniStore {
            val snap = storage.loadSnapshot() ?: throw IllegalStateException("no identity stored")
            return PizziniStore.fromSnapshot(snap)
        }
    }
}
