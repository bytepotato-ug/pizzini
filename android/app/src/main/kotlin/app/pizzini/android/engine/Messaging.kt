package app.pizzini.android.engine

import app.pizzini.android.trust.Verdict
import app.pizzini.android.security.KeyProtection
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** What the UI knows about the network. `torPercent` is Arti's bootstrap progress, `relaysOnline` the connected relay links. */
data class ConnectionState(
    val running: Boolean = false,
    val torPercent: Int = 0,
    val torReady: Boolean = false,
    val torFailed: Boolean = false,
    /** Background work gave up; the app has to be opened again. */
    val failed: Boolean = false,
    val relaysOnline: Int = 0,
    val relaysTotal: Int = 0,
)

enum class MessageState { SENDING, RELAYED, DELIVERED, FAILED, RECEIVED }

/** How a contact's read receipts are decided (`ReadReceiptsMode`, Models.swift:240). */
enum class ReceiptMode(val wire: String) {
    DEFAULT("default"),
    ON("on"),
    OFF("off"),
    ;

    companion object {
        fun of(wire: String): ReceiptMode = entries.firstOrNull { it.wire == wire } ?: DEFAULT
    }
}

/** One emoji under a message: how many people used it and whether the local user is one of them. */
data class ReactionGroup(val emoji: String, val count: Int, val mine: Boolean)

/** What a reply shows above its text. [text] null: the quoted message is not available (never received, or deleted). */
data class QuoteInfo(val authorIsMe: Boolean, val authorIdHex: String, val author: String, val text: String?, val edited: Boolean)

/** Why a file carries a warning in the app (the tiers of `AttachmentTier`). */
enum class FileWarning { NONE, AUTHOR_INFO, EXECUTABLE }

/** The file of an attachment row. [available]: its bytes are stored on this phone. */
data class AttachmentInfo(
    val filename: String,
    val mime: String,
    val size: Long,
    val tier: String,
    val isImage: Boolean,
    val available: Boolean,
    val warning: FileWarning,
    /** The phone could not write the file when it arrived. */
    val saveFailed: Boolean = false,
)

sealed interface ChatRow {
    val timeMillis: Long

    /** Stable identity of the row in the list. */
    val key: String

    data class Message(
        /** The core's row id: what edits, deletes, reactions and attachment files are addressed by. */
        val rowId: String,
        /** Hex of the 16 byte reference id a reply to this row names; empty when the row cannot be replied to. */
        val referenceHex: String,
        val outgoing: Boolean,
        /** Group chats: who wrote it (never for the local user); [senderName] is blank when the user has no name for them. */
        val senderIdHex: String?,
        val senderName: String,
        val text: String,
        override val timeMillis: Long,
        val state: MessageState,
        val edited: Boolean = false,
        val deleted: Boolean = false,
        /** The contact's read receipt covers this row, and receipts are on for this chat. */
        val readByPeer: Boolean = false,
        val quote: QuoteInfo? = null,
        val reactions: List<ReactionGroup> = emptyList(),
        val attachment: AttachmentInfo? = null,
        val canEdit: Boolean = false,
        val canDeleteForEveryone: Boolean = false,
    ) : ChatRow {
        override val key: String get() = "m$rowId"
    }

    data class Session(val renewed: Boolean, override val timeMillis: Long, val kind: Int = 0) : ChatRow {
        override val key: String get() = "s$timeMillis$renewed$kind"
    }

    /** A note of the core in the log ("Couldn't change this message ..."). [text] is the English text of the core. */
    data class Note(val rowId: String, val text: String, override val timeMillis: Long) : ChatRow {
        override val key: String get() = "n$rowId"
    }
}

data class ContactInfo(
    val idHex: String,
    val name: String,
    val lastText: String?,
    val lastTimeMillis: Long,
    val unread: Int,
    /** The libsignal session exists: sending works. */
    val sessionReady: Boolean,
    /** Paired before, but the session is gone and is being set up again on its own (after a restore or a detected rollback). */
    val reconnecting: Boolean = false,
    val readReceipts: ReceiptMode = ReceiptMode.DEFAULT,
    /** How this contact was added and whether its safety number was compared (the three states of the iOS `ContactVerificationState`). */
    val verification: Verification = Verification.UNKNOWN,
    /** When the safety number was marked as compared; 0 when not. */
    val verifiedAtMillis: Long = 0,
    /** The user blocked this contact: the core drops everything it sends and sends nothing to it. Such a contact is not in [Messaging.contacts]. */
    val blocked: Boolean = false,
)

/** [UNKNOWN]: a contact the core learned without the app seeing how (someone who scanned this phone first). */
enum class Verification { VERIFIED, SCANNED, PASTED, UNKNOWN }

/** A group in the chat list. */
data class GroupInfo(
    val idHex: String,
    val name: String,
    val lastText: String?,
    val lastTimeMillis: Long,
    val unread: Int,
    val memberCount: Int,
    /** The group was created by someone else and the user has not said yes or no yet. */
    val invitation: Boolean,
)

data class MemberInfo(
    val idHex: String,
    val name: String,
    val admin: Boolean,
    val isMe: Boolean,
    /** Waiting for the sender key of this member (or ours reaching them). */
    val pendingKeys: Boolean,
    /** The user has a 1:1 contact with this member. */
    val inContacts: Boolean,
    /** Name of whoever added this member, when known ("" when unknown). */
    val addedBy: String,
    val addedByMe: Boolean,
)

enum class PqIdentityAuthentication { UNKNOWN, SCANNED_AWAITING_PROOF, FIRST_SEEN_ONLINE, SCANNED_AND_PROVEN }

data class GroupDetail(
    val idHex: String,
    val postQuantumAuthentication: Boolean,
    val name: String,
    val invitation: Boolean,
    val createdMillis: Long,
    val members: List<MemberInfo>,
    val iAmAdmin: Boolean,
    /** The user is among the active members (not removed while deciding). */
    val iAmActive: Boolean,
    val moreThanOneAdmin: Boolean,
    val anyMemberPendingKeys: Boolean,
    /** Contacts that can still be added. */
    val addCandidates: List<ContactInfo>,
    val invitedBy: String,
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
    val verdict: Verdict,
)

sealed interface AddResult {
    data class Added(val idHex: String) : AddResult

    /** A pasted card of a contact the user has already: nothing was renamed or re-pinned. [name] is the contact's name here (may be blank). */
    data class AlreadyPaired(val name: String, val idHex: String = "") : AddResult
    data object OwnCard : AddResult

    /** The card is of a contact the user blocked (`MessengerError::Blocked`): unblock first. */
    data object Blocked : AddResult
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

    /** The user blocked this contact: nothing is sent until the block is lifted. */
    data object Blocked : SendResultUi

    /** Group: no sender key chain yet, waiting for the members' keys. */
    data object GroupNotReady : SendResultUi

    /** Group: the user is no longer a member. */
    data object NotMember : SendResultUi
}

/** The result of an edit, a delete or a reaction. */
sealed interface ActionResultUi {
    data object Done : ActionResultUi

    /** The rules of the core refused it: too old (48 hours), already deleted, or not the user's message. */
    data object Refused : ActionResultUi
    data object NoRelay : ActionResultUi
    data object Failed : ActionResultUi
}

sealed interface FileResultUi {
    data object Sent : FileResultUi
    data object NoRelay : FileResultUi
    data object NoSession : FileResultUi

    /** The chain of delivery tokens is used up or missing: a refresh runs, send again in a moment. */
    data object Refreshing : FileResultUi
    data object TooLarge : FileResultUi
    data object Blocked : FileResultUi
    data object Failed : FileResultUi
}

sealed interface GroupResultUi {
    data class Done(val groupIdHex: String) : GroupResultUi
    data class Refused(val reason: String) : GroupResultUi
    data object NoRelay : GroupResultUi
}

/** Something an admin or a member does to a group (GroupSettingsView.swift). */
sealed interface GroupAction {
    data class Invite(val contactHex: String) : GroupAction
    data class Remove(val memberHex: String) : GroupAction
    data class Promote(val memberHex: String) : GroupAction
    data class Demote(val memberHex: String) : GroupAction
    data class Rename(val name: String) : GroupAction
    data object Accept : GroupAction
    data object Decline : GroupAction
    data object Leave : GroupAction
    data object RotateKey : GroupAction
    data object ResendKeys : GroupAction
}

/** A file ready to send: what goes on the wire (metadata already stripped), its name and the notes for the user. */
class PreparedFile(
    val filename: String,
    val mime: String,
    val bytes: ByteArray,
    /** Container metadata was removed (images and videos). */
    val metadataStripped: Boolean,
    val warning: FileWarning,
)

/**
 * A relay refused this account because it remembers a different post-quantum identity for it (docs/PROTOCOL.md 7.14.5a).
 * [reason]: 1 another identity is pinned, 2 a HELLO without one for a pinned account, 3 the relay's table is full.
 * [days]: whole days until the relay forgets the pinned identity if it stops connecting, 0 when unknown.
 * The link waits an hour before it tries again; other relays may still work.
 */
data class RelayRefusal(val reason: Int, val days: Int)

/**
 * What the screens use. The one implementation is [PizziniEngine]; the view model tests use a fake.
 * Every function is safe to call from the main thread: blocking work happens inside.
 */
interface Messaging {
    val connection: StateFlow<ConnectionState>

    /** The chats of the list: every contact that is not blocked. */
    val contacts: StateFlow<List<ContactInfo>>

    /** Contacts the user blocked (their `blocked` flag is set), by name. The core keeps the contact, so a name is shown and unblocking restores the chat. */
    val blockedContacts: StateFlow<List<ContactInfo>> get() = MutableStateFlow(emptyList())
    val groups: StateFlow<List<GroupInfo>>
    val relayReports: StateFlow<List<RelayReport>>

    /** Relays (by host) that refused this account for its post-quantum identity; cleared when the relay answers again. */
    val relayRefusals: StateFlow<Map<String, RelayRefusal>> get() = MutableStateFlow(emptyMap())
    val relays: List<RelayRef>
    val keyProtection: KeyProtection

    /** False once the key was moved to the relaxed Keystore key (a phone that does not release the strict one after a biometric unlock). */
    val keyBoundToUnlockedDevice: Boolean get() = true
    val transparencyEntries: Int

    /** A message was received from this contact or group (hex id); the service shows a content free notification. */
    val incoming: SharedFlow<String>

    /** The global "send read receipts" setting (off by default). */
    val defaultReadReceipts: StateFlow<Boolean>

    /** Whether received pictures are decoded into a small preview in the chat (off by default). */
    val inlineThumbnails: StateFlow<Boolean>

    /** The rows of a conversation: [scopeHex] is a contact (66 hex digits) or a group (32). */
    fun chat(scopeHex: String): StateFlow<List<ChatRow>>
    fun group(groupHex: String): StateFlow<GroupDetail?>
    fun ownCardText(): String
    suspend fun addContact(cardText: String, name: String, inPerson: Boolean = false): AddResult

    /** Text to a contact or a group. [replyToHex]: the `referenceHex` of the quoted row. */
    suspend fun sendText(scopeHex: String, text: String, replyToHex: String? = null): SendResultUi
    suspend fun edit(scopeHex: String, rowId: String, newText: String): ActionResultUi
    suspend fun deleteForEveryone(scopeHex: String, rowId: String): ActionResultUi

    /** [emoji] empty removes the user's reaction. */
    suspend fun react(scopeHex: String, rowId: String, emoji: String): ActionResultUi
    suspend fun sendFile(scopeHex: String, file: PreparedFile, caption: String): FileResultUi

    /** The bytes of an attachment row, or null. Blocking: decrypts a file, call it off the main thread. */
    fun attachmentBytes(rowId: String): ByteArray?
    suspend fun createGroup(name: String, memberHexes: List<String>): GroupResultUi
    suspend fun groupAction(groupHex: String, action: GroupAction): GroupResultUi
    fun setDefaultReadReceipts(on: Boolean)
    fun setInlineThumbnails(on: Boolean)
    fun setReadReceipts(peerHex: String, mode: ReceiptMode)

    /**
     * Block or unblock a contact (`PizziniMessenger.set_blocked`) and tell the other devices of the account (`sync_block_changed`).
     * False when the core knows no such contact. A blocked contact leaves [contacts] and shows in [blockedContacts].
     */
    suspend fun setBlocked(peerHex: String, blocked: Boolean): Boolean = false
    fun rename(peerHex: String, name: String)
    fun markRead(scopeHex: String)
    fun safetyNumber(peerHex: String): String?
    fun pqIdentityAuthentication(peerHex: String): PqIdentityAuthentication

    /** The contact was added from [inPerson] (the camera) or from pasted text; remembered for the strip and the safety number screen. */
    fun noteAddedHow(peerHex: String, inPerson: Boolean) {}

    /** "They match": the user compared the safety number (true), or takes the mark back (false). */
    fun setVerified(peerHex: String, verified: Boolean) {}

    /** The two extra lines under the safety number (the device list key and the post-quantum identity), null while the core has no identity. */
    fun identityLines(peerHex: String): IdentityLines? = null

    /**
     * Contacts (hex id) whose new secure session the core is holding back (PROTOCOL 11.8, "Session replacement"). The old
     * session stays in force until the user calls [acceptSessionReplacement] or [ignoreSessionReplacement].
     */
    val heldSessions: StateFlow<Set<String>> get() = MutableStateFlow(emptySet())

    /** The user accepted: the held frames are processed again, oldest first, and the first one replaces the session. */
    suspend fun acceptSessionReplacement(peerHex: String) {}

    /** The user refused: the held frames are dropped and the old session stays. */
    fun ignoreSessionReplacement(peerHex: String) {}

    /**
     * Contacts (hex id) whose new session or bundle is refused because they cannot prove the pair key (PROTOCOL 11.10): the
     * chat strip offers no "accept" for them, only a pairing code shown by one and scanned by the other in person ([repairCode], [pairAgainWithCode]).
     */
    val pairAgain: StateFlow<Set<String>> get() = MutableStateFlow(emptySet())

    /**
     * The text of a pairing code (PROTOCOL 11.10, "Re-pairing"): our card behind a fresh secret, valid ten minutes. Shown as a
     * QR code; the contact scans it in person. Null when there is no store.
     */
    fun repairCode(): String? = null

    /**
     * The camera read [text]. When it is the pairing code of a contact, a new pair key is made from its secret, whatever was held
     * from that contact is dropped (a scan proves who stands in front of the user, not who made a held session) and a new session
     * is asked for. True when [text] was such a code.
     */
    suspend fun pairAgainWithCode(text: String): Boolean = false
    fun requestRelayStatus()
    fun reconnect()

    // ───── linked devices (docs/DEVICES-AND-BACKUP.md) ─────

    /** The devices of this account; empty until the core knows a list (the screen then shows this device alone). */
    val ownDevices: StateFlow<List<OwnDeviceInfo>> get() = MutableStateFlow(emptyList())

    /** 1 for the main device, 2 to 5 for a linked device. */
    val localDevice: Int get() = 1

    /** The main device with a free device number. */
    val canLinkAnotherDevice: Boolean get() = false

    /** Every device number of this identity was used once (none is ever reused). */
    val deviceIdsExhausted: Boolean get() = false

    /** "Device 2": the name offered for the next device. Empty when none can be linked. */
    fun suggestedDeviceName(): String = ""
    suspend fun removeLinkedDevice(id: Int): Boolean = false
    suspend fun removeAllOtherDevices(): Boolean = false

    /**
     * What a restored main device did with the devices its backup named, until the person has read it (null when there is nothing to
     * tell). The notice sits on the linked devices screen.
     */
    val restoreReport: StateFlow<RestoreReportInfo?> get() = MutableStateFlow(null)

    /** The person read the restore notice: the core forgets it and it does not come back. */
    fun dismissRestoreReport() {}

    /** Set (`list` or `link`) when this device was removed from the account or a link was never confirmed: erase it. */
    val removedFromAccount: StateFlow<String?> get() = MutableStateFlow(null)
}

/**
 * What the safety number screen shows besides the digits (PROTOCOL 11.9, 11.11, 14). The texts are the fingerprints as groups of eight
 * hex digits; null when nothing is known yet.
 * [listKeyFromList]: the line comes from a device list the contact sent (otherwise from the QR code that was scanned).
 * [pqFromCard]: the post-quantum line is the one from the scanned QR code. [numberIsV2]: the digits already include both post-quantum identities.
 */
data class IdentityLines(
    val listKey: String?,
    val listKeyFromList: Boolean,
    val pqFingerprint: String?,
    val pqFromCard: Boolean,
    val numberIsV2: Boolean,
)

/**
 * After a restore on the main device: [kept] are the device numbers (2 to 5) that answered while the account was restored and stay on
 * the list, [dropped] those of the backup's list that did not and were left off it.
 */
data class RestoreReportInfo(val kept: List<Int>, val dropped: List<Int>)

/** One row of the list of linked devices. */
data class OwnDeviceInfo(val id: Int, val name: String, val addedMillis: Long, val isLocal: Boolean)
