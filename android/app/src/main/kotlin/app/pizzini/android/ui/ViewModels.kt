package app.pizzini.android.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import app.pizzini.android.trust.Verdict
import app.pizzini.android.engine.ErrorKind
import app.pizzini.android.engine.ActionResultUi
import app.pizzini.android.engine.AddResult
import app.pizzini.android.engine.ChatRow
import app.pizzini.android.engine.ConnectionState
import app.pizzini.android.engine.ContactInfo
import app.pizzini.android.engine.FileResultUi
import app.pizzini.android.engine.FileWarning
import app.pizzini.android.engine.GroupAction
import app.pizzini.android.engine.GroupDetail
import app.pizzini.android.engine.GroupResultUi
import app.pizzini.android.engine.Messaging
import app.pizzini.android.engine.PreparedFile
import app.pizzini.android.engine.ReceiptMode
import app.pizzini.android.engine.RelayReport
import app.pizzini.android.engine.SendResultUi
import app.pizzini.android.voice.CafAudio
import app.pizzini.android.voice.VOICE_NOTE_FILENAME
import app.pizzini.android.voice.VOICE_NOTE_MIME
import app.pizzini.android.voice.VoiceNotes
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** Why a send did not go through, for the one line under the composer. */
enum class SendProblem { BLOCKED, NO_SESSION, NO_RELAY, QUEUE_FULL, ENCRYPT_FAILED, GROUP_NOT_READY, NOT_MEMBER, EDIT_REFUSED }

/** Why a file was not sent, for the line under the composer. */
sealed interface FileIssue {
    data class Blocked(val name: String) : FileIssue
    data class TooLarge(val name: String, val size: Long, val max: Long) : FileIssue
    data class CouldNotProcess(val name: String) : FileIssue

    /** A format whose hidden data the app cannot remove, so it was not sent. */
    data class UnsupportedMedia(val name: String) : FileIssue

    /** The delivery token chain is being refreshed: send again in a moment. */
    data object Refreshing : FileIssue
}

/** What the banner above the composer says the next send is. */
sealed interface Banner {
    /** Quoting [row]. */
    data class Reply(val row: ChatRow.Message) : Banner

    /** Editing [row]: the composer holds its text. */
    data class Edit(val row: ChatRow.Message) : Banner
}

/** A file that was read and cleaned and waits for the user's yes (it carries a warning, or metadata was removed). */
class FileConfirm(val file: PreparedFile)

/** One chat screen, for a contact or a group: [scopeHex] has 66 hex digits for a contact, 32 for a group. */
class ChatViewModel(private val messaging: Messaging, val scopeHex: String) : ViewModel() {
    val peerHex: String get() = scopeHex
    val isGroup: Boolean = scopeHex.length == 32
    val rows: StateFlow<List<ChatRow>> = messaging.chat(scopeHex)
    /** The contact of this chat; a blocked contact is not in the list of chats, but its chat can still be open (a notification, a link), with [ContactInfo.blocked] set. */
    val contact: StateFlow<ContactInfo?> = combine(messaging.contacts, messaging.blockedContacts) { list, blocked ->
        list.firstOrNull { it.idHex == scopeHex } ?: blocked.firstOrNull { it.idHex == scopeHex }
    }.stateIn(
        viewModelScope,
        SharingStarted.Eagerly,
        messaging.contacts.value.firstOrNull { it.idHex == scopeHex } ?: messaging.blockedContacts.value.firstOrNull { it.idHex == scopeHex },
    )

    /** Block or unblock this contact; [done] runs when the core took it. */
    fun setBlocked(blocked: Boolean, done: () -> Unit = {}) {
        viewModelScope.launch { if (messaging.setBlocked(scopeHex, blocked)) done() }
    }
    val group: StateFlow<GroupDetail?> = if (isGroup) messaging.group(scopeHex) else MutableStateFlow(null)
    /** The contact's new secure session is held for the user's decision (PROTOCOL 11.8). */
    val sessionHeld: StateFlow<Boolean> = combine(messaging.heldSessions, messaging.pairAgain) { held, pair -> !isGroup && (scopeHex in held || scopeHex in pair) }
        .stateIn(viewModelScope, SharingStarted.Eagerly, !isGroup && (scopeHex in messaging.heldSessions.value || scopeHex in messaging.pairAgain.value))

    /** The held session or refused bundle needs a QR scan in person, not an "accept" (PROTOCOL 11.10). */
    val needsPairAgain: StateFlow<Boolean> = messaging.pairAgain
        .map { !isGroup && scopeHex in it }
        .stateIn(viewModelScope, SharingStarted.Eagerly, !isGroup && scopeHex in messaging.pairAgain.value)

    fun repairCode(): String? = messaging.repairCode()

    fun pairAgainWithCode(text: String) {
        viewModelScope.launch { messaging.pairAgainWithCode(text) }
    }

    fun acceptHeldSession() {
        viewModelScope.launch { messaging.acceptSessionReplacement(scopeHex) }
    }

    fun ignoreHeldSession() = messaging.ignoreSessionReplacement(scopeHex)

    val connection: StateFlow<ConnectionState> = messaging.connection
    val defaultReceipts: StateFlow<Boolean> = messaging.defaultReadReceipts
    val inlineThumbnails: StateFlow<Boolean> = messaging.inlineThumbnails

    private val _problem = MutableStateFlow<SendProblem?>(null)
    val problem: StateFlow<SendProblem?> = _problem.asStateFlow()
    private val _banner = MutableStateFlow<Banner?>(null)
    val banner: StateFlow<Banner?> = _banner.asStateFlow()
    private val _fileIssue = MutableStateFlow<FileIssue?>(null)
    val fileIssue: StateFlow<FileIssue?> = _fileIssue.asStateFlow()
    private val _confirm = MutableStateFlow<FileConfirm?>(null)
    val confirm: StateFlow<FileConfirm?> = _confirm.asStateFlow()

    /** The text the composer should hold after [startEdit]; the screen copies it into the field once. */
    private val _editText = MutableStateFlow<String?>(null)
    val editText: StateFlow<String?> = _editText.asStateFlow()

    /** Send [text]; [onAccepted] runs when the text left the composer (sent or queued), so the field can be cleared. */
    fun send(text: String, onAccepted: () -> Unit) {
        val b = _banner.value
        viewModelScope.launch {
            if (b is Banner.Edit) {
                _problem.value = when (messaging.edit(scopeHex, b.row.rowId, text)) {
                    ActionResultUi.Done -> {
                        _banner.value = null
                        onAccepted()
                        null
                    }
                    ActionResultUi.Refused -> SendProblem.EDIT_REFUSED
                    ActionResultUi.NoRelay -> SendProblem.NO_RELAY
                    ActionResultUi.Failed -> SendProblem.ENCRYPT_FAILED
                }
                return@launch
            }
            val reply = (b as? Banner.Reply)?.row?.referenceHex
            _problem.value = when (messaging.sendText(scopeHex, text, reply)) {
                SendResultUi.Sent, SendResultUi.Queued -> {
                    _banner.value = null
                    onAccepted()
                    null
                }
                SendResultUi.Empty -> null
                SendResultUi.NoSession -> SendProblem.NO_SESSION
                SendResultUi.NoRelay -> SendProblem.NO_RELAY
                SendResultUi.QueueFull -> SendProblem.QUEUE_FULL
                SendResultUi.EncryptFailed -> SendProblem.ENCRYPT_FAILED
                SendResultUi.GroupNotReady -> SendProblem.GROUP_NOT_READY
                SendResultUi.NotMember -> SendProblem.NOT_MEMBER
                SendResultUi.Blocked -> SendProblem.BLOCKED
            }
        }
    }

    fun startReply(row: ChatRow.Message) {
        _banner.value = if (row.deleted || row.referenceHex.isEmpty()) null else Banner.Reply(row)
        _editText.value = null
    }

    fun startEdit(row: ChatRow.Message) {
        if (!row.canEdit) return
        _banner.value = Banner.Edit(row)
        _editText.value = row.text
    }

    fun editTextShown() {
        _editText.value = null
    }

    fun cancelBanner() {
        _banner.value = null
        _editText.value = null
    }

    fun react(row: ChatRow.Message, emoji: String) {
        viewModelScope.launch {
            val mine = row.reactions.firstOrNull { it.mine }?.emoji
            // Tapping the emoji you already used takes the reaction back (MessageContextMenu).
            val r = messaging.react(scopeHex, row.rowId, if (mine == emoji) "" else emoji)
            _problem.value = when (r) {
                ActionResultUi.Refused -> SendProblem.EDIT_REFUSED
                ActionResultUi.NoRelay -> SendProblem.NO_RELAY
                else -> null
            }
        }
    }

    fun deleteForEveryone(row: ChatRow.Message) {
        viewModelScope.launch {
            _problem.value = when (messaging.deleteForEveryone(scopeHex, row.rowId)) {
                ActionResultUi.Done -> null
                ActionResultUi.Refused -> SendProblem.EDIT_REFUSED
                ActionResultUi.NoRelay -> SendProblem.NO_RELAY
                ActionResultUi.Failed -> SendProblem.ENCRYPT_FAILED
            }
        }
    }

    /** A prepared file: sent at once when nothing needs saying, otherwise [confirm] asks first. */
    fun fileReady(file: PreparedFile) {
        if (file.metadataStripped || file.warning != FileWarning.NONE) _confirm.value = FileConfirm(file) else sendFile(file)
    }

    /**
     * A finished voice note (docs/PROTOCOL.md 12.4: an ordinary attachment, `audio/opus`, `voice-note.caf`). Only the chunks
     * that play are sent, and a CAF that does not parse is never sent. A send that fails keeps the note as a draft.
     */
    fun sendVoice(d: VoiceNotes.Draft): Boolean {
        val clean = try {
            CafAudio.stripped(d.caf).also { CafAudio.info(it) }
        } catch (e: CafAudio.CafException) {
            return false
        }
        val file = PreparedFile(VOICE_NOTE_FILENAME, VOICE_NOTE_MIME, clean, metadataStripped = false, warning = FileWarning.NONE)
        viewModelScope.launch {
            _fileIssue.value = null
            _problem.value = null
            when (messaging.sendFile(scopeHex, file, "")) {
                FileResultUi.Sent -> Unit
                FileResultUi.NoRelay -> { _problem.value = SendProblem.NO_RELAY; VoiceNotes.keepAsDraft(d) }
                FileResultUi.NoSession -> { _problem.value = SendProblem.NO_SESSION; VoiceNotes.keepAsDraft(d) }
                else -> VoiceNotes.keepAsDraft(d)
            }
        }
        return true
    }

    fun confirmFile() {
        val f = _confirm.value?.file ?: return
        _confirm.value = null
        sendFile(f)
    }

    fun dismissFile() {
        _confirm.value = null
    }

    /** The picked file was refused before it could be prepared; the screen shows the reason. */
    fun fileRefused(issue: FileIssue) {
        _fileIssue.value = issue
        _problem.value = null
    }

    private fun sendFile(file: PreparedFile) {
        viewModelScope.launch {
            _fileIssue.value = null
            _problem.value = null
            when (messaging.sendFile(scopeHex, file, "")) {
                FileResultUi.Sent -> Unit
                FileResultUi.NoRelay -> _problem.value = SendProblem.NO_RELAY
                FileResultUi.NoSession -> _problem.value = SendProblem.NO_SESSION
                FileResultUi.Refreshing -> _fileIssue.value = FileIssue.Refreshing
                FileResultUi.TooLarge -> _fileIssue.value = FileIssue.TooLarge(file.filename, file.bytes.size.toLong(), 0L)
                FileResultUi.Blocked -> _fileIssue.value = FileIssue.Blocked(file.filename)
                FileResultUi.Failed -> _fileIssue.value = FileIssue.CouldNotProcess(file.filename)
            }
        }
    }

    fun clearProblem() {
        _problem.value = null
        _fileIssue.value = null
    }

    fun attachmentBytes(rowId: String): ByteArray? = messaging.attachmentBytes(rowId)

    fun opened() = messaging.markRead(scopeHex)

    fun rename(name: String) = messaging.rename(scopeHex, name)

    fun setReadReceipts(mode: ReceiptMode) = messaging.setReadReceipts(scopeHex, mode)

    fun safetyNumber(): String? = messaging.safetyNumber(scopeHex)
    fun identityLines() = messaging.identityLines(scopeHex)
    fun setVerified(verified: Boolean) = messaging.setVerified(scopeHex, verified)
}

/** Choosing the members of a new group. */
class NewGroupViewModel(private val messaging: Messaging) : ViewModel() {
    val contacts: StateFlow<List<ContactInfo>> = messaging.contacts
    private val _selected = MutableStateFlow<Set<String>>(emptySet())
    val selected: StateFlow<Set<String>> = _selected.asStateFlow()
    private val _state = MutableStateFlow<GroupFormState>(GroupFormState.Idle)
    val state: StateFlow<GroupFormState> = _state.asStateFlow()

    fun toggle(idHex: String) {
        _selected.value = if (idHex in _selected.value) _selected.value - idHex else _selected.value + idHex
    }

    /** A name, somebody chosen, and the creator on top of them not more than [MAX_MEMBERS] (NewGroupSheet.swift). */
    fun canCreate(name: String): Boolean = name.isNotBlank() && _selected.value.isNotEmpty() && _selected.value.size + 1 <= MAX_MEMBERS

    fun create(name: String) {
        if (!canCreate(name) || _state.value == GroupFormState.Working) return
        _state.value = GroupFormState.Working
        viewModelScope.launch {
            _state.value = when (val r = messaging.createGroup(name, contacts.value.map { it.idHex }.filter { it in _selected.value })) {
                is GroupResultUi.Done -> GroupFormState.Created(r.groupIdHex)
                is GroupResultUi.Refused -> GroupFormState.Failed
                GroupResultUi.NoRelay -> GroupFormState.NoRelay
            }
        }
    }

    companion object {
        /** `ChatGroup.maxMembers`. */
        const val MAX_MEMBERS = 50
    }
}

sealed interface GroupFormState {
    data object Idle : GroupFormState
    data object Working : GroupFormState
    data class Created(val groupHex: String) : GroupFormState
    data object Failed : GroupFormState
    data object NoRelay : GroupFormState
}

/** The group settings and invitation screens. */
class GroupViewModel(private val messaging: Messaging, val groupHex: String) : ViewModel() {
    val group: StateFlow<GroupDetail?> = messaging.group(groupHex)
    val connection: StateFlow<ConnectionState> = messaging.connection
    private val _error = MutableStateFlow<GroupError?>(null)
    val error: StateFlow<GroupError?> = _error.asStateFlow()

    /** Run [action]; [onDone] runs when it went through. A refusal shows the matching line. */
    fun run(action: GroupAction, onDone: () -> Unit = {}) {
        viewModelScope.launch {
            when (val result = messaging.groupAction(groupHex, action)) {
                is GroupResultUi.Done -> {
                    _error.value = null
                    onDone()
                }
                is GroupResultUi.Refused -> _error.value = GroupError(action, refusal = groupRefusalOf(result.reason))
                GroupResultUi.NoRelay -> _error.value = GroupError(action, offline = true)
            }
        }
    }

    fun opened() = messaging.markRead(groupHex)

    fun clearError() {
        _error.value = null
    }
}

/** Why the core refused a group action, where the user can act on the reason. */
enum class GroupRefusal { OUTRANKED, CANNOT_PROMOTE_OLDER, OTHER }

/**
 * The core reports a refusal as text ("group action refused: <name>"); the two rank rules are told apart by their name so
 * that the screen can say what the rule is instead of a generic encryption failure. Anything else stays [GroupRefusal.OTHER].
 */
fun groupRefusalOf(reason: String): GroupRefusal = when {
    reason.contains("TargetOutranksYou") -> GroupRefusal.OUTRANKED
    reason.contains("CannotPromoteOlder") -> GroupRefusal.CANNOT_PROMOTE_OLDER
    else -> GroupRefusal.OTHER
}

/** A group action that did not go through; the screen picks its line by [refusal] and [action]. */
data class GroupError(val action: GroupAction, val offline: Boolean = false, val refusal: GroupRefusal = GroupRefusal.OTHER)

sealed interface AddState {
    data object Idle : AddState
    data object Working : AddState
    data class Done(val peerHex: String) : AddState

    /** A non-error: the contact exists already, [name] is how the user knows them (may be blank). */
    data class AlreadyPaired(val name: String, val idHex: String = "") : AddState
    data object NotACard : AddState
    data object OwnCard : AddState
    data object Blocked : AddState
    data class Failed(val kind: ErrorKind) : AddState
}

/** The card path: a scanned or pasted text becomes a contact (or a clear refusal). */
class AddContactViewModel(private val messaging: Messaging) : ViewModel() {
    private val _state = MutableStateFlow<AddState>(AddState.Idle)
    val state: StateFlow<AddState> = _state.asStateFlow()

    /** [inPerson]: the text came from the camera. A pasted card does not count as being with the person. */
    fun submit(cardText: String, name: String, inPerson: Boolean = false) {
        if (_state.value == AddState.Working) return
        _state.value = AddState.Working
        viewModelScope.launch {
            // A code the camera read, of a contact that cannot prove the pair key, is the way back (PROTOCOL 11.10).
            if (inPerson && messaging.pairAgainWithCode(cardText)) {
                _state.value = AddState.Idle
                return@launch
            }
            _state.value = when (val r = messaging.addContact(cardText, name, inPerson)) {
                is AddResult.Added -> {
                    messaging.noteAddedHow(r.idHex, inPerson)
                    AddState.Done(r.idHex)
                }
                is AddResult.AlreadyPaired -> AddState.AlreadyPaired(r.name, r.idHex)
                AddResult.NotACard -> AddState.NotACard
                AddResult.OwnCard -> AddState.OwnCard
                AddResult.Blocked -> AddState.Blocked
                is AddResult.Failed -> AddState.Failed(r.kind)
            }
        }
    }

    fun reset() {
        _state.value = AddState.Idle
    }
}

/** The list of blocked contacts in Settings. */
class BlockedContactsViewModel(private val messaging: Messaging) : ViewModel() {
    val blocked: StateFlow<List<ContactInfo>> = messaging.blockedContacts

    fun unblock(idHex: String) {
        viewModelScope.launch { messaging.setBlocked(idHex, false) }
    }
}

enum class RelayLinkState { OFFLINE, CONNECTING, REQUESTING, VERIFIED, NOT_IN_LOG, REVOKED, UNVERIFIABLE }

/** The warning the chat list shows: a withdrawn build outweighs an unknown one. Null when no relay calls for one. */
fun relayWarning(reports: List<RelayReport>): Verdict? = when {
    reports.any { it.verdict == Verdict.REVOKED } -> Verdict.REVOKED
    reports.any { it.verdict == Verdict.MISMATCH } -> Verdict.MISMATCH
    else -> null
}

data class RelayRow(val label: String, val host: String, val state: RelayLinkState, val report: RelayReport?)

class RelayStatusViewModel(private val messaging: Messaging) : ViewModel() {
    val rows: StateFlow<List<RelayRow>> = combine(messaging.connection, messaging.relayReports) { c, reports ->
        buildRows(messaging, c, reports)
    }.stateIn(viewModelScope, SharingStarted.Eagerly, buildRows(messaging, messaging.connection.value, messaging.relayReports.value))

    val connection: StateFlow<ConnectionState> = messaging.connection
    val entries: Int get() = messaging.transparencyEntries

    fun refresh() = messaging.requestRelayStatus()

    companion object {
        fun buildRows(m: Messaging, c: ConnectionState, reports: List<RelayReport>): List<RelayRow> = m.relays.map { ref ->
            val r = reports.firstOrNull { it.host == ref.host }
            val state = when {
                r != null -> when (r.verdict) {
                    Verdict.VERIFIED -> RelayLinkState.VERIFIED
                    Verdict.MISMATCH -> RelayLinkState.NOT_IN_LOG
                    Verdict.REVOKED -> RelayLinkState.REVOKED
                    Verdict.UNVERIFIABLE -> RelayLinkState.UNVERIFIABLE
                }
                c.relaysOnline > 0 -> RelayLinkState.REQUESTING
                c.running && !c.torFailed -> RelayLinkState.CONNECTING
                else -> RelayLinkState.OFFLINE
            }
            RelayRow(ref.label, ref.host, state, r)
        }
    }
}

/** One factory for all of them: the view models take the messaging object, nothing else. */
class PizziniViewModelFactory(private val messaging: Messaging, private val peerHex: String? = null) : ViewModelProvider.Factory {
    @Suppress("UNCHECKED_CAST")
    override fun <T : ViewModel> create(modelClass: Class<T>): T = when (modelClass) {
        ChatViewModel::class.java -> ChatViewModel(messaging, requireNotNull(peerHex))
        GroupViewModel::class.java -> GroupViewModel(messaging, requireNotNull(peerHex))
        NewGroupViewModel::class.java -> NewGroupViewModel(messaging)
        AddContactViewModel::class.java -> AddContactViewModel(messaging)
        RelayStatusViewModel::class.java -> RelayStatusViewModel(messaging)
        BlockedContactsViewModel::class.java -> BlockedContactsViewModel(messaging)
        else -> error("unknown view model ${modelClass.name}")
    } as T
}
