package app.pizzini.android.ui

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import app.pizzini.android.AppGraph
import app.pizzini.android.backup.BackupReminder
import app.pizzini.android.backup.BackupService
import app.pizzini.android.backup.BackupSettings
import app.pizzini.android.backup.BackupStore
import app.pizzini.android.backup.ChannelSource
import app.pizzini.android.backup.RestoreFailure
import app.pizzini.android.backup.RestoreOutcome
import app.pizzini.android.backup.SealedAttachmentFiles
import app.pizzini.android.backup.StreamSink
import app.pizzini.android.engine.PizziniEngine
import app.pizzini.android.lock.ConfirmedPresence
import app.pizzini.android.transfer.LinkSendFlow
import app.pizzini.android.transfer.NewPhoneFlow
import app.pizzini.android.transfer.OldPhoneFlow
import app.pizzini.android.transfer.TransferDoubt
import app.pizzini.ffi.DeviceKeyPairRecord
import app.pizzini.ffi.LinkPhaseRecord
import app.pizzini.ffi.NewPhaseRecord
import app.pizzini.ffi.OldPhaseRecord
import app.pizzini.ffi.PizziniRecoveryKey
import app.pizzini.ffi.SnapshotKindRecord
import app.pizzini.ffi.newDeviceKeyPair
import app.pizzini.ffi.recoveryConfirmationPositions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

/** A factory for the view models of the account screens: they need the process wide graph. */
class AccountViewModelFactory(private val make: () -> ViewModel) : ViewModelProvider.Factory {
    @Suppress("UNCHECKED_CAST")
    override fun <T : ViewModel> create(modelClass: Class<T>): T = make() as T
}

/** How starting a link or a transfer from a scanned code went. */
enum class ScanStart { STARTED, NOT_A_CODE, NOT_CONFIRMED }

/** The main device linking a new device (docs/DEVICES-AND-BACKUP.md; the screen is `LinkNewDeviceScreen`). */
class LinkSendViewModel(private val graph: AppGraph, private val engine: PizziniEngine) : ViewModel() {
    private val _phase = MutableStateFlow<LinkPhaseRecord>(LinkPhaseRecord.Idle)
    val phase: StateFlow<LinkPhaseRecord> = _phase.asStateFlow()
    private var flow: LinkSendFlow? = null
    private var watch: Job? = null

    /** The confirmation of the person at the phone, kept here (not in the screen) so that turning the phone does not lose it. */
    var heldPresence: ConfirmedPresence? = null

    /**
     * Nothing starts without a fresh, unused [presence] (the device lock confirmed just now): this is where the account is about to
     * be copied to another device, and a retry after a failure is a new start that must be confirmed again.
     */
    fun start(qrText: String, name: String, copyHistory: Boolean, presence: ConfirmedPresence?): ScanStart {
        // The camera can deliver the same code on several frames before the screen reacts: one start only.
        if (flow != null) return ScanStart.STARTED
        if (presence == null || !presence.redeem()) return ScanStart.NOT_CONFIRMED
        val db = engine.database ?: return ScanStart.NOT_A_CODE
        flow?.close()
        watch?.cancel()
        val f = LinkSendFlow(graph.transferNet, engine.core, db, graph.noAttachmentsDir())
        flow = f
        watch = viewModelScope.launch {
            f.phase.collect {
                _phase.value = it
                if (it is LinkPhaseRecord.Finished) engine.devicesChanged()
            }
        }
        val ok = f.start(qrText, name.trim(), if (copyHistory) 30u else null)
        if (!ok) reset()
        return if (ok) ScanStart.STARTED else ScanStart.NOT_A_CODE
    }

    fun confirm() { flow?.confirmCheckNumber() }
    fun reject() { flow?.rejectCheckNumber() }
    fun cancel() { flow?.cancel() }
    fun reset() { flow?.close(); flow = null; watch?.cancel(); _phase.value = LinkPhaseRecord.Idle }
    override fun onCleared() { flow?.close() }
}

/** The old phone of a device transfer. */
class OldPhoneViewModel(private val graph: AppGraph, private val engine: PizziniEngine) : ViewModel() {
    private val _phase = MutableStateFlow<OldPhaseRecord>(OldPhaseRecord.Idle)
    val phase: StateFlow<OldPhaseRecord> = _phase.asStateFlow()
    private var flow: OldPhoneFlow? = null
    private var watch: Job? = null

    /** The confirmation of the person at the phone, kept here (not in the screen) so that turning the phone does not lose it. */
    var heldPresence: ConfirmedPresence? = null

    /** Nothing starts without a fresh, unused [presence]: this is where the whole identity is about to leave the phone. */
    fun start(qrText: String, presence: ConfirmedPresence?): ScanStart {
        if (flow != null) return ScanStart.STARTED
        if (presence == null || !presence.redeem()) return ScanStart.NOT_CONFIRMED
        val db = engine.database ?: return ScanStart.NOT_A_CODE
        flow?.close()
        watch?.cancel()
        val f = OldPhoneFlow(graph.transferNet, db, SealedAttachmentFiles(graph.appStorage!!), graph.oldPhoneOps)
        flow = f
        watch = viewModelScope.launch { f.phase.collect { _phase.value = it } }
        val ok = f.start(qrText)
        if (!ok) reset()
        return if (ok) ScanStart.STARTED else ScanStart.NOT_A_CODE
    }

    fun confirm() { flow?.confirmCheckNumber() }
    fun reject() { flow?.rejectCheckNumber() }
    fun cancel() { flow?.cancel() }
    fun eraseNow() { flow?.eraseNow() }
    fun stopAfterHandover() { flow?.stopAfterHandover() }
    fun resetIdentityAndKeepPhone() { flow?.resetIdentityAndKeepPhone() }
    fun transferDidNotHappen() { flow?.transferDidNotHappen() }
    fun checkAgain() { flow?.checkAgain() }
    fun reset() { flow?.close(); flow = null; watch?.cancel(); _phase.value = OldPhaseRecord.Idle }
    override fun onCleared() { flow?.close() }
}

/** After a relaunch with an undecided transfer: the same old phone flow, asked to resume with the kept material. */
class DoubtViewModel(private val graph: AppGraph, private val engine: PizziniEngine?, private val doubt: TransferDoubt) : ViewModel() {
    private val _phase = MutableStateFlow<OldPhaseRecord>(OldPhaseRecord.Idle)
    val phase: StateFlow<OldPhaseRecord> = _phase.asStateFlow()
    private var flow: OldPhoneFlow? = null

    val role: TransferDoubt.Role get() = doubt.role
    private var late: NewPhoneFlow? = null

    init {
        // A new phone that committed and could not confirm answers the old phone's late question again, for ten minutes after the commit.
        val db = engine?.database
        if (db != null && doubt.canListenAgain(System.currentTimeMillis())) {
            val f = NewPhoneFlow(
                SnapshotKindRecord.TRANSFER, graph.transferNet, db, SealedAttachmentFiles(graph.appStorage!!), graph.transferDir("spool"), graph.newPhoneOps,
            )
            late = f
            f.resumeCommitted(doubt.qrText!!, doubt.privateKey!!, doubt.snapshotHash!!)
        }
    }
    fun canAskAgain(now: Long = System.currentTimeMillis()) = doubt.canAskAgain(now)

    fun askAgain() {
        val db = engine?.database ?: return
        if (!doubt.canAskAgain(System.currentTimeMillis())) return
        val f = flow ?: OldPhoneFlow(graph.transferNet, db, SealedAttachmentFiles(graph.appStorage!!), graph.oldPhoneOps).also { f ->
            flow = f
            viewModelScope.launch { f.phase.collect { _phase.value = it } }
        }
        f.resumeInDoubt(doubt.qrText ?: return, doubt.snapshotHash ?: return)
    }

    /** "Erase this phone" (old) or "Erase this copy and start over" (new). */
    fun erase() { graph.oldPhoneOps.wipe() }

    /** "The transfer did not work" (old phone: back online) or "I erased the old phone" (new phone: online). */
    fun resolved() {
        if (doubt.role == TransferDoubt.Role.OLD) graph.oldPhoneOps.resumeOnline() else graph.settleDoubtAsNewPhone()
    }

    override fun onCleared() { flow?.close(); late?.close() }
}

/** The new phone of a transfer, or a device that is linked to an account (kind `LINKED_DEVICE`). */
class NewPhoneViewModel(private val graph: AppGraph, val kind: SnapshotKindRecord) : ViewModel() {
    private val _phase = MutableStateFlow<NewPhaseRecord>(NewPhaseRecord.Idle)
    val phase: StateFlow<NewPhaseRecord> = _phase.asStateFlow()
    private val _qr = MutableStateFlow<String?>(null)
    val qrText: StateFlow<String?> = _qr.asStateFlow()
    private var flow: NewPhoneFlow? = null
    private var watch: Job? = null

    /** The device's own key of a link: the public half is in the QR code, the private half stays here until the import is opened. */
    private var deviceKeys: DeviceKeyPairRecord? = null

    val isLinking: Boolean get() = kind == SnapshotKindRecord.LINKED_DEVICE

    /** The listener could not start (not on Wi-Fi): the screen says "not on your local network" instead of the core's generic failure. */
    val listenFailed: Boolean get() = flow?.listenFailed == true

    /** Fresh key, code and service name. False when the phone is not on a local network or storage is not open. */
    fun start(): Boolean {
        val db = graph.database ?: return false
        flow?.close()
        watch?.cancel()
        if (isLinking) deviceKeys = newDeviceKeyPair()
        val f = NewPhoneFlow(
            kind, graph.transferNet, db, SealedAttachmentFiles(graph.appStorage!!), graph.transferDir("spool"),
            graph.newPhoneOps, deviceKeys?.public, freeSpace = { graph.transferDir("spool").apply { mkdirs() }.usableSpace.toULong() },
        )
        flow = f
        watch = viewModelScope.launch {
            launch { f.phase.collect { _phase.value = it } }
            launch { f.qr.collect { _qr.value = it } }
        }
        return f.start()
    }

    fun confirm() { flow?.confirmCheckNumber() }
    fun reject() { flow?.rejectCheckNumber() }
    fun oldPhoneIsErased() { flow?.oldPhoneIsErased() }
    fun eraseThisPhone() { flow?.eraseThisPhone() }
    fun cancel() { flow?.cancel(); stop() }

    fun stop() {
        flow?.close()
        flow = null
        watch?.cancel()
        scratchOut()
    }

    /** The import is settled: open the identity it brought. */
    fun finish() {
        val keys = deviceKeys
        scratchOut()
        graph.finishImport(if (isLinking) "linked_device" else "transfer", keys?.private)
    }

    private fun scratchOut() {
        // The spool of a transfer (sealed under a key that only lived in memory) never stays.
        for (n in listOf("spool")) graph.transferDir(n).deleteRecursively()
    }

    override fun onCleared() { flow?.close() }
}

/** Restoring a backup on a fresh install. */
class RestoreViewModel(private val graph: AppGraph) : ViewModel() {
    sealed interface State {
        data object Idle : State
        data object Working : State
        data class Done(val backupMillis: Long) : State
        data class Failed(val failure: RestoreFailure) : State
    }

    private val _state = MutableStateFlow<State>(State.Idle)
    val state: StateFlow<State> = _state.asStateFlow()
    var pickedName: String? = null

    fun reset() { _state.value = State.Idle }

    fun restore(resolver: ContentResolver, uri: Uri, keyText: String, acceptNewListKey: Boolean) {
        val db = graph.database ?: return
        _state.value = State.Working
        viewModelScope.launch {
            val outcome = withContext(Dispatchers.IO) {
                try {
                    resolver.openFileDescriptor(uri, "r")!!.use { pfd ->
                        FileInputStream(pfd.fileDescriptor).use { fis ->
                            BackupService.restore(ChannelSource.of(fis), keyText, db, SealedAttachmentFiles(graph.appStorage!!), acceptNewListKey, System.currentTimeMillis())
                        }
                    }
                } catch (e: Exception) {
                    RestoreOutcome.Failed(RestoreFailure.OTHER)
                }
            }
            _state.value = when (outcome) {
                is RestoreOutcome.Done -> State.Done(outcome.backupMillis)
                is RestoreOutcome.Failed -> State.Failed(outcome.failure)
            }
        }
    }

    /** The restore is shown as done: open the identity, renew the sessions. */
    fun finish() = graph.finishImport("backup")
}

/** The backup section of the settings and the recovery key screens. */
class BackupViewModel(private val graph: AppGraph, private val engine: PizziniEngine, private val clock: () -> Long = System::currentTimeMillis) : ViewModel() {
    private val store = BackupStore(graph.appStorage!!)
    private val _settings = MutableStateFlow(store.load())
    val settings: StateFlow<BackupSettings?> = _settings.asStateFlow()

    sealed interface Work {
        data object Idle : Work
        data object Working : Work
        data object Saved : Work
        data object Failed : Work
    }

    private val _work = MutableStateFlow<Work>(Work.Idle)
    val work: StateFlow<Work> = _work.asStateFlow()

    /** The recovery key being shown (never stored). One per run of the setup screen; it survives a rotation, not leaving the screen. */
    var newKey: PizziniRecoveryKey = PizziniRecoveryKey.generate()
        private set
    var confirmPositions: List<Int> = recoveryConfirmationPositions(3u).map { it.toInt() }
        private set
    private var keyShown = false

    /** Called when the setup screen opens: a key that was already shown and left behind is replaced. */
    fun freshKey() {
        if (keyShown) return
        keyShown = true
    }

    /** The setup screen was left (not rotated): the next one shows a different key. */
    fun discardKey() {
        keyShown = false
        newKey = PizziniRecoveryKey.generate()
        confirmPositions = recoveryConfirmationPositions(3u).map { it.toInt() }
    }

    fun reminderDue(): Boolean = settings.value?.reminderDue(clock()) ?: false

    /** Turn encrypted backups on (or replace the key): Argon2id runs off the main thread. */
    fun enable(onDone: (Boolean) -> Unit) {
        viewModelScope.launch {
            val s = try {
                withContext(Dispatchers.Default) { BackupService.newSettings(newKey, clock(), settings.value?.reminder ?: BackupReminder.WEEKLY) }
            } catch (e: Exception) {
                null
            }
            if (s != null) {
                store.save(s)
                _settings.value = s
                discardKey()
            }
            onDone(s != null)
        }
    }

    /** Turning backups off drops the key that opens them: it needs a fresh, unused [presence]. False when it was refused. */
    fun disable(presence: ConfirmedPresence?): Boolean {
        if (presence == null || !presence.redeem()) return false
        store.clear()
        _settings.value = null
        return true
    }

    fun setReminder(r: BackupReminder) {
        val s = settings.value ?: return
        val n = s.copy(reminder = r)
        store.save(n)
        _settings.value = n
    }

    fun dismissWork() { _work.value = Work.Idle }

    /** Write a backup into the document the user chose and read it back. A failed backup removes the document. */
    fun create(resolver: ContentResolver, uri: Uri, presence: ConfirmedPresence?) {
        val s = settings.value ?: return
        val db = engine.database ?: return
        // The document is where the whole history is written: a fresh, unused confirmation, or nothing is written.
        if (presence == null || !presence.redeem()) {
            _work.value = Work.Failed
            return
        }
        _work.value = Work.Working
        viewModelScope.launch {
            val ok = withContext(Dispatchers.IO) {
                try {
                    engine.flushNow()
                    resolver.openFileDescriptor(uri, "wt")!!.use { pfd ->
                        FileOutputStream(pfd.fileDescriptor).use { fos ->
                            BackupService.write(db, s, StreamSink.of(fos), SealedAttachmentFiles(graph.appStorage!!), clock())
                        }
                    }
                    resolver.openFileDescriptor(uri, "r")!!.use { pfd ->
                        FileInputStream(pfd.fileDescriptor).use { fis -> BackupService.verify(ChannelSource.of(fis), s) }
                    }
                    true
                } catch (e: Exception) {
                    // A document that is not a complete backup is worse than none.
                    runCatching { DocumentsContract.deleteDocument(resolver, uri) }
                    false
                }
            }
            if (ok) {
                val n = s.copy(lastBackupMillis = clock())
                store.save(n)
                _settings.value = n
            }
            _work.value = if (ok) Work.Saved else Work.Failed
        }
    }
}

/** The file name the system file picker suggests for a backup. */
fun backupFileName(nowMillis: Long): String {
    val f = java.text.SimpleDateFormat("yyyyMMdd-HHmm", java.util.Locale.ROOT)
    return "Pizzini-backup-${f.format(java.util.Date(nowMillis))}.pzbackup"
}
