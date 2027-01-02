package app.pizzini.android.transfer

import app.pizzini.ffi.AttachmentFiles
import app.pizzini.ffi.HostException
import app.pizzini.ffi.LinkHost
import app.pizzini.ffi.LinkPhaseRecord
import app.pizzini.ffi.NewPhaseRecord
import app.pizzini.ffi.NewPhoneHost
import app.pizzini.ffi.OldPhaseRecord
import app.pizzini.ffi.OldPhoneHost
import app.pizzini.ffi.PizziniLinkSend
import app.pizzini.ffi.PizziniMessenger
import app.pizzini.ffi.PizziniNewPhoneTransfer
import app.pizzini.ffi.PizziniOldPhoneTransfer
import app.pizzini.ffi.PizziniStorage
import app.pizzini.ffi.ResumeMaterialRecord
import app.pizzini.ffi.SnapshotKindRecord
import app.pizzini.ffi.TransferTimingRecord
import app.pizzini.ffi.TransferTransport
import app.pizzini.ffi.defaultTransferTiming
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.File

/**
 * What the app does for the OLD phone of a transfer (PROTOCOL 21.3, offline rules). Called by the core on a worker thread; an
 * exception is reported to the core as a failed step.
 */
interface OldPhoneOps {
    /** Relays and Tor torn down, every way to come back online blocked, the messenger committed. */
    fun goOffline()

    /** Right before END: persist "transfer in doubt" with the material for a late question (sealed, ten minutes). */
    fun markInDoubt(qrText: String, snapshotHash: ByteArray)

    /** The transfer demonstrably did not happen: come back online and clear the flag. */
    fun resumeOnline()

    /** The cryptographic erasure of this install. */
    fun wipe()

    fun resetIdentityAndKeepPhone()
}

/** What the app does for the NEW phone of a transfer, or for a device that is being linked. */
interface NewPhoneOps {
    /** The fresh install's throw away identity must not go online while the flow runs. */
    fun holdRelays()
    fun releaseAfterFailure()

    /** CONFIRMED was sent (or the user said the old phone is erased): connect with the imported identity. */
    fun goOnline()

    /**
     * Right before the import writes anything: for a transfer ([kind] `TRANSFER`) persist the "in doubt, new phone" mark now, so a
     * process that dies between the import and [committed] still starts offline with the decision screen. A linked device has no mark.
     */
    fun committing(kind: SnapshotKindRecord)

    /** The import failed and rolled back: take back what [committing] persisted. */
    fun commitFailed()

    /** The import committed: this install holds the identity now. Persist the flag, reload, stay offline. */
    fun committed(kind: SnapshotKindRecord, snapshotHash: ByteArray, resume: ResumeMaterialRecord?)

    /** Erase this install (a copy that must not live, or the user's choice after an unclear transfer). */
    fun eraseThisPhone()
}

/** Shared by the three flows: failures of a step become `HostException` for the core. */
private inline fun <T> hostStep(block: () -> T): T = try {
    block()
} catch (e: HostException) {
    throw e
} catch (e: Exception) {
    throw HostException.Failed()
}

/** The old phone: scan the new phone's code, compare the number, send, erase. */
class OldPhoneFlow(
    private val net: TransferNet,
    storage: PizziniStorage,
    files: AttachmentFiles,
    private val ops: OldPhoneOps,
    timing: TransferTimingRecord = defaultTransferTiming(),
) {
    private val _phase = MutableStateFlow<OldPhaseRecord>(OldPhaseRecord.Idle)
    val phase: StateFlow<OldPhaseRecord> = _phase.asStateFlow()

    private val host = object : OldPhoneHost {
        override fun connect(serviceName: String, timeoutMs: ULong): TransferTransport = hostStep { net.connect(serviceName, timeoutMs.toLong()) }
        override fun goOffline() = hostStep { ops.goOffline() }
        override fun markInDoubt(qrText: String, snapshotHash: ByteArray) = hostStep { ops.markInDoubt(qrText, snapshotHash) }
        override fun resumeAfterFailedTransfer() = hostStep { ops.resumeOnline() }
        override fun wipe() = hostStep { ops.wipe() }
        override fun resetIdentityAndKeepPhone() = hostStep { ops.resetIdentityAndKeepPhone() }
        override fun onPhase(phase: OldPhaseRecord) {
            _phase.value = phase
        }
    }
    private val transfer = PizziniOldPhoneTransfer.withFiles(host, storage, files, timing)

    /** [qrText] is what the camera read. A code that is not a transfer code is refused at once. */
    fun start(qrText: String): Boolean = try {
        transfer.start(qrText)
        true
    } catch (e: Exception) {
        false
    }

    fun confirmCheckNumber() = transfer.confirmCheckNumber()
    fun rejectCheckNumber() = transfer.rejectCheckNumber()
    fun cancel() = transfer.cancel()
    fun eraseNow() = transfer.eraseNow()
    fun stopAfterHandover() = transfer.stopAfterHandover()
    fun resetIdentityAndKeepPhone() = transfer.resetIdentityAndKeepPhone()
    fun transferDidNotHappen() = transfer.transferDidNotHappen()
    fun checkAgain() = transfer.checkAgain()

    /** After a relaunch: ask the new phone again with the material that was kept. */
    fun resumeInDoubt(qrText: String, snapshotHash: ByteArray): Boolean = try {
        transfer.resumeInDoubt(qrText, snapshotHash)
        true
    } catch (e: Exception) {
        false
    }

    fun close() {
        runCatching { transfer.cancel() }
        runCatching { transfer.close() }
    }
}

/**
 * The new phone of a transfer, or a device that is being linked ([kind] `LINKED_DEVICE`, with the device's own public key in the QR
 * code): shows the code, listens, shows the number, imports.
 */
class NewPhoneFlow(
    private val kind: SnapshotKindRecord,
    private val net: TransferNet,
    private val storage: PizziniStorage,
    private val files: AttachmentFiles,
    private val spoolDir: File,
    private val ops: NewPhoneOps,
    private val devicePublic: ByteArray? = null,
    private val timing: TransferTimingRecord = defaultTransferTiming(),
    private val freeSpace: () -> ULong? = { null },
) {
    private val _phase = MutableStateFlow<NewPhaseRecord>(NewPhaseRecord.Idle)
    val phase: StateFlow<NewPhaseRecord> = _phase.asStateFlow()
    private var transfer: PizziniNewPhoneTransfer? = null
    private var listening: TransferNet.Listening? = null

    /** The listener could not start: not on Wi-Fi or Ethernet, or the name service refused. The core's failure says only "other". */
    @Volatile
    var listenFailed: Boolean = false
        private set

    private val _qr = MutableStateFlow<String?>(null)

    /**
     * The text of the QR code while the phase is `Waiting`. The core replaces it after its lifetime (new key, code and service name)
     * and reports `Waiting` again, which a phase flow does not repeat, so the screen watches this flow instead.
     */
    val qr: StateFlow<String?> = _qr.asStateFlow()
    val qrText: String? get() = _qr.value

    private val host = object : NewPhoneHost {
        override fun holdRelays() = hostStep { ops.holdRelays() }
        override fun releaseRelaysAfterFailure() = hostStep { ops.releaseAfterFailure() }
        override fun goOnline() = hostStep { ops.goOnline() }
        override fun startListening(serviceName: String) = hostStep {
            val t = transfer ?: throw HostException.Failed()
            try {
                listening = net.listen(serviceName) { c -> t.handleConnection(c) }
            } catch (e: Exception) {
                // The core reports a listener that cannot start as a plain failure; the screen can say why.
                listenFailed = true
                throw e
            }
        }

        override fun stopListening() {
            listening?.stop()
            listening = null
        }

        override fun availableSpace(): ULong? = freeSpace()
        override fun committing(kind: SnapshotKindRecord) = hostStep { ops.committing(kind) }
        override fun commitFailed() = hostStep { ops.commitFailed() }
        override fun committed(kind: SnapshotKindRecord, snapshotHash: ByteArray) = hostStep { ops.committed(kind, snapshotHash, transfer?.resumeMaterial()) }
        override fun eraseThisPhone() = hostStep { ops.eraseThisPhone() }
        override fun abandonUnconfirmedLink() = hostStep { ops.eraseThisPhone() }
        override fun onPhase(phase: NewPhaseRecord) {
            // Read the code before the phase is published, so a screen that reacts to the phase never shows the expired one.
            if (phase == NewPhaseRecord.Waiting) transfer?.let { _qr.value = runCatching { it.qrText() }.getOrNull() ?: _qr.value }
            _phase.value = phase
        }
    }

    /** Make fresh key, code and service name and listen. Calling it again (after a failure) makes new ones. */
    fun start(): Boolean {
        close()
        listenFailed = false
        _qr.value = null
        val t = PizziniNewPhoneTransfer.withFiles(host, storage, files, spoolDir.absolutePath, timing)
        transfer = t
        return try {
            t.start(kind, devicePublic)
            _qr.value = t.qrText()
            true
        } catch (e: Exception) {
            false
        }
    }

    /**
     * After a relaunch of a phone that committed and could not confirm (PROTOCOL 21.3, rule 5): listen again with the kept material, so
     * that the old phone's late question is answered. The phase becomes `CommittedUnconfirmed`; a matching question ends in `Finished`.
     */
    fun resumeCommitted(qrText: String, privateKey: ByteArray, snapshotHash: ByteArray): Boolean {
        close()
        listenFailed = false
        val t = PizziniNewPhoneTransfer.withFiles(host, storage, files, spoolDir.absolutePath, timing)
        transfer = t
        return try {
            t.resumeCommitted(qrText, privateKey, snapshotHash)
            true
        } catch (e: Exception) {
            false
        }
    }

    fun confirmCheckNumber() = transfer?.confirmCheckNumber() ?: Unit
    fun rejectCheckNumber() = transfer?.rejectCheckNumber() ?: Unit
    fun oldPhoneIsErased() = transfer?.oldPhoneIsErased() ?: Unit
    fun eraseThisPhone() = transfer?.eraseThisPhone() ?: Unit

    /** The user leaves the screen. Does nothing after the import committed (the phase says so). */
    fun cancel() {
        transfer?.cancel()
    }

    fun close() {
        listening?.stop()
        listening = null
        transfer?.let {
            runCatching { it.cancel() }
            runCatching { it.close() }
        }
        transfer = null
    }
}

/** The main device that links a new device: scan its code, compare the number, send the account. It stays online and keeps everything. */
class LinkSendFlow(
    private val net: TransferNet,
    messenger: PizziniMessenger,
    storage: PizziniStorage,
    attachmentsDir: File,
    timing: TransferTimingRecord = defaultTransferTiming(),
) {
    private val _phase = MutableStateFlow<LinkPhaseRecord>(LinkPhaseRecord.Idle)
    val phase: StateFlow<LinkPhaseRecord> = _phase.asStateFlow()

    private val host = object : LinkHost {
        override fun connect(serviceName: String, timeoutMs: ULong): TransferTransport = hostStep { net.connect(serviceName, timeoutMs.toLong()) }
        override fun onPhase(phase: LinkPhaseRecord) {
            _phase.value = phase
        }
    }
    private val link = PizziniLinkSend(host, messenger, storage, attachmentsDir.absolutePath, timing)

    /** [historyDays] copies that many days of text (attachments never travel); null copies none. False when the code is not a link code. */
    fun start(qrText: String, name: String, historyDays: UInt?): Boolean = try {
        link.start(qrText, name, historyDays)
        true
    } catch (e: Exception) {
        false
    }

    fun confirmCheckNumber() = link.confirmCheckNumber()
    fun rejectCheckNumber() = link.rejectCheckNumber()
    fun cancel() = link.cancel()
    fun close() {
        runCatching { link.cancel() }
        runCatching { link.close() }
    }
}
