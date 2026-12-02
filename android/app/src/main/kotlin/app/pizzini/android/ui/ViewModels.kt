package app.pizzini.android.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import app.pizzini.android.engine.AddResult
import app.pizzini.android.engine.ChatRow
import app.pizzini.android.engine.ConnectionState
import app.pizzini.android.engine.ContactInfo
import app.pizzini.android.engine.Messaging
import app.pizzini.android.engine.RelayReport
import app.pizzini.android.engine.SendResultUi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** Why a send did not go through, for the one line under the composer. */
enum class SendProblem { NO_SESSION, NO_RELAY, QUEUE_FULL, ENCRYPT_FAILED }

class ChatViewModel(private val messaging: Messaging, val peerHex: String) : ViewModel() {
    val rows: StateFlow<List<ChatRow>> = messaging.chat(peerHex)
    val contact: StateFlow<ContactInfo?> = messaging.contacts
        .map { list -> list.firstOrNull { it.idHex == peerHex } }
        .stateIn(viewModelScope, SharingStarted.Eagerly, messaging.contacts.value.firstOrNull { it.idHex == peerHex })
    val connection: StateFlow<ConnectionState> = messaging.connection

    private val _problem = MutableStateFlow<SendProblem?>(null)
    val problem: StateFlow<SendProblem?> = _problem.asStateFlow()

    /** Send [text]; [onAccepted] runs when the text left the composer (sent or queued), so the field can be cleared. */
    fun send(text: String, onAccepted: () -> Unit) {
        viewModelScope.launch {
            _problem.value = when (messaging.sendText(peerHex, text)) {
                SendResultUi.Sent, SendResultUi.Queued -> {
                    onAccepted()
                    null
                }
                SendResultUi.Empty -> null
                SendResultUi.NoSession -> SendProblem.NO_SESSION
                SendResultUi.NoRelay -> SendProblem.NO_RELAY
                SendResultUi.QueueFull -> SendProblem.QUEUE_FULL
                SendResultUi.EncryptFailed -> SendProblem.ENCRYPT_FAILED
            }
        }
    }

    fun opened() = messaging.markRead(peerHex)

    fun rename(name: String) = messaging.rename(peerHex, name)

    fun safetyNumber(): String? = messaging.safetyNumber(peerHex)
}

sealed interface AddState {
    data object Idle : AddState
    data object Working : AddState
    data class Done(val peerHex: String) : AddState
    data object NotACard : AddState
    data object OwnCard : AddState
    data class Failed(val message: String) : AddState
}

/** The card path: a scanned or pasted text becomes a contact (or a clear refusal). */
class AddContactViewModel(private val messaging: Messaging) : ViewModel() {
    private val _state = MutableStateFlow<AddState>(AddState.Idle)
    val state: StateFlow<AddState> = _state.asStateFlow()

    fun submit(cardText: String, name: String) {
        if (_state.value == AddState.Working) return
        _state.value = AddState.Working
        viewModelScope.launch {
            _state.value = when (val r = messaging.addContact(cardText, name)) {
                is AddResult.Added -> AddState.Done(r.idHex)
                AddResult.NotACard -> AddState.NotACard
                AddResult.OwnCard -> AddState.OwnCard
                is AddResult.Failed -> AddState.Failed(r.message)
            }
        }
    }

    fun reset() {
        _state.value = AddState.Idle
    }
}

enum class RelayLinkState { OFFLINE, CONNECTING, REQUESTING, VERIFIED, NOT_IN_LOG }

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
                r != null && r.inTransparencyLog -> RelayLinkState.VERIFIED
                r != null -> RelayLinkState.NOT_IN_LOG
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
        AddContactViewModel::class.java -> AddContactViewModel(messaging)
        RelayStatusViewModel::class.java -> RelayStatusViewModel(messaging)
        else -> error("unknown view model ${modelClass.name}")
    } as T
}
