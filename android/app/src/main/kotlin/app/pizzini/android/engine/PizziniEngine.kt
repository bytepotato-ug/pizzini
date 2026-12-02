package app.pizzini.android.engine

import app.pizzini.android.security.KeyProtection
import app.pizzini.android.storage.AppStorage
import app.pizzini.android.storage.ChatRecord
import app.pizzini.android.storage.SealedFileStorage
import app.pizzini.android.storage.StoredContact
import app.pizzini.android.storage.StoredMessage
import app.pizzini.android.storage.StoredStatus
import app.pizzini.android.storage.SystemKind
import app.pizzini.android.trust.TransparencyLog
import app.pizzini.ffi.ClientOptions
import app.pizzini.ffi.ClientTiming
import app.pizzini.ffi.ClientTransport
import app.pizzini.ffi.ContactStateRecord
import app.pizzini.ffi.MessengerEventRecord
import app.pizzini.ffi.MessengerListener
import app.pizzini.ffi.PizziniException
import app.pizzini.ffi.PizziniMessenger
import app.pizzini.ffi.PizziniStore
import app.pizzini.ffi.RelayDescriptorRecord
import app.pizzini.ffi.StatePersister
import app.pizzini.ffi.contactCardEncode
import app.pizzini.ffi.contactCardParse
import app.pizzini.ffi.defaultClientTiming
import app.pizzini.ffi.safetyNumber
import app.pizzini.ffi.trustedRelays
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
import java.security.SecureRandom

/** How the engine reaches relays. The app uses the defaults (Arti, the bundled fleet); tests point it at a loopback relay. */
class EngineOptions(
    val transport: ClientTransport = ClientTransport.TOR,
    /** Empty: the bundled production fleet. */
    val relays: List<RelayDescriptorRecord> = emptyList(),
    val timing: ClientTiming? = null,
    val helloVersion: UByte = 3u,
)

/**
 * The application core: the Rust messenger, Tor, and the storage, joined. It owns the persistence rules of the protocol:
 *
 *  1. the libsignal snapshot is written (synced) BEFORE a ciphertext that advanced a ratchet leaves, and before the event
 *     that carries a received message ([StatePersister]);
 *  2. a received message is written to the chat log BEFORE its ACK is sent (`confirmReceived` follows the write);
 *  3. an outgoing text is written to the chat log BEFORE it is handed to the messenger.
 *
 * Threading: the Rust listener calls [onEvent] on a blocking thread, one event at a time, in order. Everything that mutates
 * chats or contacts runs under [lock]. Calls back into the messenger that suspend are launched on [scope], never made from
 * the listener thread.
 */
class PizziniEngine(
    private val store: PizziniStore,
    private val storage: AppStorage,
    private val tor: TorRuntime,
    private val trust: TransparencyLog,
    override val keyProtection: KeyProtection,
    private val options: EngineOptions = EngineOptions(),
    private val clock: () -> Long = System::currentTimeMillis,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
) : Messaging {
    private val ownId: ByteArray = store.identityPublic()
    private val lock = Any()
    private val random = SecureRandom()

    private class Meta(var name: String, val added: Long, var readUpTo: Long)

    private class Chat(val peer: ByteArray) {
        var rows: List<ChatRow> = emptyList()
        val flow = MutableStateFlow<List<ChatRow>>(emptyList())
    }

    private val metas = LinkedHashMap<String, Meta>()
    private var states = HashMap<String, ContactStateRecord>()
    private val chats = HashMap<String, Chat>()

    /** Outgoing message id (hex) -> contact (hex), so a status event that only carries the id finds its chat. */
    private val outgoing = HashMap<String, String>()

    /** A status that arrived before the local message was re-keyed to its relay id. */
    private val earlyStatus = HashMap<String, MessageState>()

    /** Messages queued behind a chain refresh: local ids, oldest first, per contact. */
    private val queued = HashMap<String, ArrayDeque<String>>()

    /** A queued text went out (QueuedSent) before `sendText` returned and registered its local id: the relay id waits here. */
    private val earlyQueued = HashMap<String, ArrayDeque<String>>()

    /** When the bundle request of a contact without a session was last sent (clock millis). */
    private val lastAttempt = HashMap<String, Long>()

    private val _connection = MutableStateFlow(ConnectionState(relaysTotal = fleet().size))
    override val connection: StateFlow<ConnectionState> = _connection.asStateFlow()
    private val _contacts = MutableStateFlow<List<ContactInfo>>(emptyList())
    override val contacts: StateFlow<List<ContactInfo>> = _contacts.asStateFlow()
    private val _reports = MutableStateFlow<List<RelayReport>>(emptyList())
    override val relayReports: StateFlow<List<RelayReport>> = _reports.asStateFlow()
    private val _incoming = MutableSharedFlow<String>(extraBufferCapacity = 32, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    override val incoming: SharedFlow<String> = _incoming.asSharedFlow()
    override val relays: List<RelayRef> = fleet().map { RelayRef(it.label, it.host) }
    override val transparencyEntries: Int get() = trust.verifiedCount

    @Volatile
    private var messenger: PizziniMessenger? = null
    private var runJob: Job? = null
    private val persistSignal = Channel<Unit>(Channel.CONFLATED)

    private fun fleet(): List<RelayDescriptorRecord> = options.relays.ifEmpty { trustedRelays() }

    init {
        for (c in storage.loadContacts()) {
            val h = hex(c.identity)
            metas[h] = Meta(c.name, c.addedMillis, c.readUpToMillis)
            states[h] = ContactStateRecord(
                c.identity, c.blocked, c.sessionEstablished, c.outboundChain, c.peerVerifyKey,
                c.lastBundleServedAt, c.lastChainServedAt, c.ttlSeconds.toUInt(),
                // The app keeps the name itself (Meta); read receipt modes per contact are not in this version.
                c.name, "default",
            )
            loadChat(h, c.identity, markStuckAsFailed = true)
        }
        publishContacts()
        scope.launch {
            for (u in persistSignal) {
                try {
                    writeContacts()
                } catch (e: Exception) {
                    // Retried on the next change; the previous file is intact (atomic replace).
                }
            }
        }
    }

    // ───── lifecycle ──────────────────────────────────────────────────

    /** Start Tor and the relay links. Idempotent. */
    fun start() {
        synchronized(lock) {
            if (runJob?.isActive == true) return
            runJob = scope.launch { run() }
        }
    }

    /** Disconnect and stop Tor; chats and contacts stay. */
    fun stop() {
        val job: Job?
        val m: PizziniMessenger?
        synchronized(lock) {
            job = runJob
            runJob = null
            m = messenger
            messenger = null
        }
        job?.cancel()
        if (m != null) {
            try {
                writeContacts(m)
            } catch (e: Exception) {
                // Best effort; the last StateChanged already wrote them.
            }
            m.shutdown()
            m.close()
        }
        tor.stop()
        _connection.update { it.copy(running = false, torReady = false, relaysOnline = 0, torPercent = 0) }
    }

    /** Stop everything and release the Rust store. The engine cannot be used afterwards. */
    fun close() {
        stop()
        persistSignal.close()
        scope.coroutineContext[Job]?.cancel()
        store.close()
    }

    override fun reconnect() {
        tor.retireCircuits()
        val m = messenger ?: return
        m.disconnect()
        m.connect()
    }

    private suspend fun run() {
        _connection.update { it.copy(running = true, torPercent = 0, torReady = false, torFailed = false) }
        var failed = false
        try {
            tor.start()
        } catch (e: Exception) {
            failed = true
            _connection.update { it.copy(torFailed = true) }
        }
        val m = buildMessenger()
        synchronized(lock) { messenger = m }
        for (s in states.values) {
            try {
                m.importContactState(s)
            } catch (e: PizziniException) {
                // A contact whose state does not load is skipped; the user sees it as "no session" and can re-scan.
            }
        }
        var connected = false
        var polls = 0
        var statusAsked = false
        while (true) {
            val t = if (failed) TorState(0, false, true, "failed") else tor.status()
            if (!connected && (t.ready || t.blocked || polls > BOOTSTRAP_WAIT_POLLS)) {
                m.connect()
                connected = true
            }
            val online = m.connectedRelays().toInt()
            _connection.update { it.copy(running = true, torPercent = t.percent, torReady = t.ready, torFailed = t.blocked || failed, relaysOnline = online) }
            if (online > 0 && (!statusAsked || polls % STATUS_EVERY_POLLS == 0)) {
                statusAsked = true
                m.requestRelayStatus()
            }
            if (polls % TICK_EVERY_POLLS == 0) m.tick()
            if (online > 0) retryBundleRequests(m)
            publishContacts()
            polls++
            delay(POLL_MILLIS)
        }
    }

    /**
     * A contact whose session is not ready is waiting for a bundle: the other side may not have scanned us yet and answered
     * our first request with a decoy (PROTOCOL 4.3). Ask again: every minute for the first 15 minutes after adding, then every
     * ten minutes. `add_contact_card` on an existing contact is exactly such a retry.
     */
    private suspend fun retryBundleRequests(m: PizziniMessenger) {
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
                m.addContactCard(contactCardEncode(unhex(h), ByteArray(0), false))
            } catch (e: PizziniException) {
                // Try again at the next due time.
            }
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
        return PizziniMessenger(
            store,
            ClientOptions(
                relays = options.relays,
                deviceId = 1u,
                helloVersion = options.helloVersion,
                transport = options.transport,
                timing = timing,
            ),
            persister,
            listener,
        )
    }

    // ───── events (Rust listener thread) ──────────────────────────────

    private fun handle(ev: MessengerEventRecord) {
        when (ev) {
            is MessengerEventRecord.Received -> onReceived(ev)
            is MessengerEventRecord.Delivered -> setState(hex(ev.messageId), MessageState.DELIVERED)
            is MessengerEventRecord.Relayed -> setState(hex(ev.messageId), MessageState.RELAYED)
            is MessengerEventRecord.Failed -> setState(hex(ev.messageId), MessageState.FAILED)
            is MessengerEventRecord.SessionEstablished -> systemRow(hex(ev.peer), SystemKind.SESSION_ESTABLISHED)
            is MessengerEventRecord.SessionRenewed -> if (ev.showRow) systemRow(hex(ev.peer), SystemKind.SESSION_RENEWED)
            is MessengerEventRecord.QueuedSent -> onQueuedSent(ev)
            is MessengerEventRecord.StateChanged -> {
                refreshStates()
                persistSignal.trySend(Unit)
            }
            is MessengerEventRecord.RelayStatus -> onRelayStatus(ev)
            else -> Unit
        }
    }

    private fun onReceived(ev: MessengerEventRecord.Received) {
        val m = messenger
        val peerHex = hex(ev.from)
        val text = ev.text
        val isText = (ev.kind.toInt() == KIND_CHAT || ev.kind.toInt() == KIND_REPLY) && text != null && text.isNotBlank()
        synchronized(lock) {
            if (isText && peerHex in metas) {
                val idHex = hex(ev.messageId)
                val chat = chats.getValue(peerHex)
                val known = chat.rows.any { it is ChatRow.Message && it.idHex == idHex }
                if (!known) {
                    val msg = StoredMessage(ev.messageId, false, clock(), StoredStatus.RECEIVED, text!!)
                    // Persist BEFORE the ACK: if this throws, nothing is confirmed and the sender's retry settles it.
                    storage.appendMessage(chat.peer, msg)
                    addRow(peerHex, msg)
                    _incoming.tryEmit(peerHex)
                }
            }
        }
        if (ev.needsAck && m != null) {
            val receipt = ev.receipt
            scope.launch {
                try {
                    m.confirmReceived(receipt)
                } catch (e: Exception) {
                    // Unknown or already confirmed receipt, or the messenger was shut down: nothing to do.
                }
            }
        }
    }

    private fun onQueuedSent(ev: MessengerEventRecord.QueuedSent) {
        val peerHex = hex(ev.peer)
        synchronized(lock) {
            val wire = ev.messageId
            val local = queued[peerHex]?.removeFirstOrNull()
            if (local == null) {
                // The event outran the return of `sendText`, which has not registered its local id yet.
                if (wire != null) earlyQueued.getOrPut(peerHex) { ArrayDeque() }.addLast(hex(wire))
                return
            }
            if (wire != null) {
                rekey(peerHex, local, hex(wire))
            } else if (ev.error != null) {
                setStateLocked(local, MessageState.FAILED)
            } else {
                // Still waiting (sent again behind another refresh): keep it at the front.
                queued.getOrPut(peerHex) { ArrayDeque() }.addFirst(local)
            }
        }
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
            inTransparencyLog = trust.contains(s.binarySha256),
        )
        _reports.update { list -> list.filter { it.host != r.host } + r }
    }

    // ───── chats ──────────────────────────────────────────────────────

    private fun loadChat(peerHex: String, peer: ByteArray, markStuckAsFailed: Boolean = false): Chat {
        chats[peerHex]?.let { return it }
        val chat = Chat(peer)
        val rows = ArrayList<ChatRow>()
        for (r in storage.loadChat(peer)) {
            when (r) {
                is ChatRecord.Message -> {
                    var st = r.message.status
                    val idHex = hex(r.message.id)
                    if (r.message.outgoing) {
                        outgoing[idHex] = peerHex
                        // The outbox of the messenger lives in memory: a message that never got a relay after a restart
                        // is not coming. Say so instead of showing a clock forever.
                        if (markStuckAsFailed && st == StoredStatus.SENDING) {
                            st = StoredStatus.FAILED
                            storage.updateStatus(peer, r.message.id, st)
                        }
                    }
                    rows.add(ChatRow.Message(idHex, r.message.outgoing, r.message.text, r.message.timeMillis, st.toUi()))
                }
                is ChatRecord.System -> rows.add(ChatRow.Session(r.kind == SystemKind.SESSION_RENEWED, r.timeMillis))
            }
        }
        chat.rows = rows
        chat.flow.value = rows
        chats[peerHex] = chat
        return chat
    }

    override fun chat(peerHex: String): StateFlow<List<ChatRow>> = synchronized(lock) {
        chats[peerHex]?.flow ?: Chat(unhex(peerHex)).flow
    }

    /** Caller holds [lock]. Appends an already persisted message to the in-memory chat. */
    private fun addRow(peerHex: String, m: StoredMessage) {
        val chat = chats.getValue(peerHex)
        val idHex = hex(m.id)
        if (m.outgoing) outgoing[idHex] = peerHex
        chat.rows = chat.rows + ChatRow.Message(idHex, m.outgoing, m.text, m.timeMillis, m.status.toUi())
        chat.flow.value = chat.rows
        publishContacts()
    }

    private fun systemRow(peerHex: String, kind: SystemKind) {
        synchronized(lock) {
            val chat = chats[peerHex] ?: return
            val now = clock()
            storage.appendSystem(chat.peer, now, kind)
            chat.rows = chat.rows + ChatRow.Session(kind == SystemKind.SESSION_RENEWED, now)
            chat.flow.value = chat.rows
        }
    }

    private fun setState(idHex: String, state: MessageState) = synchronized(lock) { setStateLocked(idHex, state) }

    private fun setStateLocked(idHex: String, state: MessageState) {
        val peerHex = outgoing[idHex]
        if (peerHex == null) {
            earlyStatus[idHex] = mergeState(earlyStatus[idHex], state)
            return
        }
        val chat = chats[peerHex] ?: return
        var changed: StoredStatus? = null
        chat.rows = chat.rows.map { row ->
            if (row is ChatRow.Message && row.idHex == idHex) {
                val merged = mergeState(row.state, state)
                if (merged != row.state) {
                    changed = merged.toStored()
                    row.copy(state = merged)
                } else {
                    row
                }
            } else {
                row
            }
        }
        changed?.let {
            chat.flow.value = chat.rows
            storage.updateStatus(chat.peer, unhex(idHex), it)
        }
    }

    private fun rekey(peerHex: String, oldHex: String, newHex: String) {
        val chat = chats[peerHex] ?: return
        storage.rekey(chat.peer, unhex(oldHex), unhex(newHex))
        outgoing.remove(oldHex)
        outgoing[newHex] = peerHex
        chat.rows = chat.rows.map { if (it is ChatRow.Message && it.idHex == oldHex) it.copy(idHex = newHex) else it }
        chat.flow.value = chat.rows
        earlyStatus.remove(newHex)?.let { setStateLocked(newHex, it) }
    }

    // ───── Messaging ──────────────────────────────────────────────────

    override fun ownCardText(): String = contactCardEncode(ownId, store.ownListFingerprint() ?: ByteArray(0), false)

    override suspend fun addContact(cardText: String, name: String): AddResult {
        val card = try {
            contactCardParse(cardText.trim())
        } catch (e: PizziniException) {
            return AddResult.NotACard
        }
        if (card.peerId.contentEquals(ownId)) return AddResult.OwnCard
        val peerHex = hex(card.peerId)
        val m = messenger
        synchronized(lock) {
            if (peerHex !in metas) {
                metas[peerHex] = Meta(name.trim(), clock(), clock())
                loadChat(peerHex, card.peerId)
            } else if (name.isNotBlank()) {
                metas[peerHex]?.name = name.trim()
            }
        }
        synchronized(lock) { lastAttempt[peerHex] = clock() }
        return try {
            if (m != null) {
                m.addContactCard(cardText.trim())
            } else {
                // Not connected (the app is closing): remember the contact, the bundle request happens on the next start.
                synchronized(lock) { states.putIfAbsent(peerHex, newState(card.peerId)) }
            }
            refreshStates()
            writeContacts()
            publishContacts()
            AddResult.Added(peerHex)
        } catch (e: PizziniException) {
            AddResult.Failed(e.message ?: "failed")
        }
    }

    private fun newState(identity: ByteArray) = ContactStateRecord(identity, false, false, ByteArray(0), ByteArray(0), null, null, 7u * 24u * 3600u, "", "default")

    override suspend fun sendText(peerHex: String, text: String): SendResultUi {
        val t = text.trim()
        if (t.isEmpty()) return SendResultUi.Empty
        val m = messenger ?: return SendResultUi.NoRelay
        val peer = unhex(peerHex)
        val state = states[peerHex]
        if (state == null || !state.sessionEstablished) return SendResultUi.NoSession
        if (_connection.value.relaysOnline == 0) return SendResultUi.NoRelay
        val local = ByteArray(16).also(random::nextBytes)
        val localHex = hex(local)
        synchronized(lock) {
            val msg = StoredMessage(local, true, clock(), StoredStatus.SENDING, t)
            storage.appendMessage(peer, msg)
            addRow(peerHex, msg)
        }
        return try {
            val r = m.sendText(peer, t)
            synchronized(lock) {
                if (r.queued) {
                    val early = earlyQueued[peerHex]?.removeFirstOrNull()
                    if (early != null) rekey(peerHex, localHex, early) else queued.getOrPut(peerHex) { ArrayDeque() }.addLast(localHex)
                } else {
                    val wire = hex(r.messageId)
                    rekey(peerHex, localHex, wire)
                    if (r.relayed) setStateLocked(wire, MessageState.RELAYED)
                }
            }
            if (r.queued) SendResultUi.Queued else SendResultUi.Sent
        } catch (e: PizziniException) {
            synchronized(lock) { setStateLocked(localHex, MessageState.FAILED) }
            val msg = e.message.orEmpty()
            when {
                "queued" in msg -> SendResultUi.QueueFull
                "session" in msg -> SendResultUi.NoSession
                "relay" in msg -> SendResultUi.NoRelay
                else -> SendResultUi.EncryptFailed
            }
        }
    }

    override fun rename(peerHex: String, name: String) {
        synchronized(lock) { metas[peerHex]?.name = name.trim() }
        publishContacts()
        persistSignal.trySend(Unit)
    }

    override fun markRead(peerHex: String) {
        synchronized(lock) {
            val meta = metas[peerHex] ?: return
            val last = chats[peerHex]?.rows?.lastOrNull()?.timeMillis ?: return
            if (last <= meta.readUpTo) return
            meta.readUpTo = last
        }
        publishContacts()
        persistSignal.trySend(Unit)
    }

    override fun safetyNumber(peerHex: String): String? = try {
        safetyNumber(ownId, unhex(peerHex))
    } catch (e: PizziniException) {
        null
    }

    override fun requestRelayStatus() {
        val m = messenger ?: return
        scope.launch { m.requestRelayStatus() }
    }

    // ───── contacts ───────────────────────────────────────────────────

    private fun refreshStates() {
        val m = messenger ?: return
        val fresh = HashMap<String, ContactStateRecord>()
        for (s in m.contactStates()) fresh[hex(s.identity)] = s
        synchronized(lock) {
            states = fresh
            for ((h, s) in fresh) {
                if (h !in metas) {
                    // The messenger learned a contact the app did not name (cannot happen today; keep the data anyway).
                    metas[h] = Meta("", clock(), clock())
                    loadChat(h, s.identity)
                }
            }
        }
        publishContacts()
    }

    private fun writeContacts(m: PizziniMessenger? = messenger) {
        val fresh = m?.contactStates()
        val list: List<StoredContact> = synchronized(lock) {
            if (fresh != null) states = HashMap<String, ContactStateRecord>().also { map -> fresh.forEach { map[hex(it.identity)] = it } }
            metas.map { (h, meta) ->
                val s = states[h] ?: newState(unhex(h))
                StoredContact(
                    s.identity, meta.name, meta.added, meta.readUpTo, s.blocked, s.sessionEstablished, s.outboundChain, s.peerVerifyKey,
                    s.lastBundleServedAt, s.lastChainServedAt, s.ttlSeconds.toInt(),
                )
            }
        }
        storage.saveContacts(list)
    }

    private fun publishContacts() {
        val list = synchronized(lock) {
            metas.map { (h, meta) ->
                val rows = chats[h]?.rows.orEmpty()
                val lastMsg = rows.lastOrNull { it is ChatRow.Message } as? ChatRow.Message
                ContactInfo(
                    idHex = h,
                    name = meta.name,
                    lastText = lastMsg?.text,
                    lastTimeMillis = rows.lastOrNull()?.timeMillis ?: meta.added,
                    unread = rows.count { it is ChatRow.Message && !it.outgoing && it.timeMillis > meta.readUpTo },
                    sessionReady = states[h]?.sessionEstablished == true,
                )
            }.sortedByDescending { it.lastTimeMillis }
        }
        _contacts.value = list
    }

    // ───── helpers ────────────────────────────────────────────────────

    private fun StoredStatus.toUi(): MessageState = when (this) {
        StoredStatus.SENDING -> MessageState.SENDING
        StoredStatus.RELAYED -> MessageState.RELAYED
        StoredStatus.DELIVERED -> MessageState.DELIVERED
        StoredStatus.FAILED -> MessageState.FAILED
        StoredStatus.RECEIVED -> MessageState.RECEIVED
    }

    private fun MessageState.toStored(): StoredStatus = when (this) {
        MessageState.SENDING -> StoredStatus.SENDING
        MessageState.RELAYED -> StoredStatus.RELAYED
        MessageState.DELIVERED -> StoredStatus.DELIVERED
        MessageState.FAILED -> StoredStatus.FAILED
        MessageState.RECEIVED -> StoredStatus.RECEIVED
    }

    private fun mergeState(old: MessageState?, new: MessageState): MessageState {
        if (old == null) return new
        return SealedFileStorage.mergeStatus(old.toStored(), new.toStored()).toUi()
    }

    companion object {
        private const val KIND_CHAT = 0x01
        private const val KIND_REPLY = 0x0D
        private const val POLL_MILLIS = 1000L
        private const val BOOTSTRAP_WAIT_POLLS = 180
        private const val STATUS_EVERY_POLLS = 300
        private const val TICK_EVERY_POLLS = 30

        fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

        fun unhex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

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
