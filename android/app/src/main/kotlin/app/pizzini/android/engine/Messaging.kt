package app.pizzini.android.engine

import app.pizzini.android.security.KeyProtection
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow

/** What the UI knows about the network. `torPercent` is Arti's bootstrap progress, `relaysOnline` the connected relay links. */
data class ConnectionState(
    val running: Boolean = false,
    val torPercent: Int = 0,
    val torReady: Boolean = false,
    val torFailed: Boolean = false,
    val relaysOnline: Int = 0,
    val relaysTotal: Int = 0,
)

enum class MessageState { SENDING, RELAYED, DELIVERED, FAILED, RECEIVED }

sealed interface ChatRow {
    val timeMillis: Long

    data class Message(
        val idHex: String,
        val outgoing: Boolean,
        val text: String,
        override val timeMillis: Long,
        val state: MessageState,
    ) : ChatRow

    data class Session(val renewed: Boolean, override val timeMillis: Long) : ChatRow
}

data class ContactInfo(
    val idHex: String,
    val name: String,
    val lastText: String?,
    val lastTimeMillis: Long,
    val unread: Int,
    /** The libsignal session exists: sending works. */
    val sessionReady: Boolean,
)

/** One relay of the bundled fleet: its English label ("Relay Germany 1") and its onion host. */
data class RelayRef(val label: String, val host: String)

/** A relay's self report (STATUS_RESPONSE) and what the transparency log says about its binary. */
data class RelayReport(
    /** The onion host the report came from (the key of [RelayRef]). */
    val host: String,
    val protocolVersion: Int,
    /** 0 clean, 1 dirty, 2 unknown. */
    val gitDirty: Int,
    val crateVersion: String,
    val gitSha: String,
    val binarySha256Hex: String,
    val inTransparencyLog: Boolean,
)

sealed interface AddResult {
    data class Added(val idHex: String) : AddResult
    data object OwnCard : AddResult
    data object NotACard : AddResult
    data class Failed(val message: String) : AddResult
}

sealed interface SendResultUi {
    data object Sent : SendResultUi
    data object Queued : SendResultUi
    data object Empty : SendResultUi
    data object NoSession : SendResultUi
    data object NoRelay : SendResultUi
    data object QueueFull : SendResultUi
    data object EncryptFailed : SendResultUi
}

/**
 * What the screens use. The one implementation is [PizziniEngine]; the view model tests use a fake.
 * Every function is safe to call from the main thread: blocking work happens inside.
 */
interface Messaging {
    val connection: StateFlow<ConnectionState>
    val contacts: StateFlow<List<ContactInfo>>
    val relayReports: StateFlow<List<RelayReport>>
    val relays: List<RelayRef>
    val keyProtection: KeyProtection
    val transparencyEntries: Int

    /** A message was received from this contact (hex id); the service shows a content free notification. */
    val incoming: SharedFlow<String>

    fun chat(peerHex: String): StateFlow<List<ChatRow>>
    fun ownCardText(): String
    suspend fun addContact(cardText: String, name: String): AddResult
    suspend fun sendText(peerHex: String, text: String): SendResultUi
    fun rename(peerHex: String, name: String)
    fun markRead(peerHex: String)
    fun safetyNumber(peerHex: String): String?
    fun requestRelayStatus()
    fun reconnect()
}
