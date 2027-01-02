//! The messaging path through UniFFI (docs/ANDROID.md 3.4, stages 1b and 2: one to one, groups, message actions and
//! attachments): `PizziniMessenger` owns the relay
//! client and the protocol of `pizzini_client_core::messenger` on the keys of a `PizziniStore`. A host sends text,
//! gets events, and acknowledges only after it persisted what it got:
//!
//! 1. `on_event(Received { receipt, .. })`: the listener stores the message, and the ratchet snapshot that went with it
//!    (`StatePersister.save_snapshot` was called before the event);
//! 2. `confirm_received(receipt)`: only now does the ACK leave. A crash before this call means no ACK. The sender's
//!    entry then stays `relayed`, which is never sent again: it ends as failed when its TTL runs out, and the
//!    message is lost for the recipient.
//!
//! Threading and delivery order are those of `PizziniClient` (one blocking thread per event, in order).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use pizzini_client_core as cc;
use pizzini_client_core::card::{CardError, ContactCard};
use pizzini_client_core::client::{Client, ClientConfig, Timing};
use pizzini_client_core::envelope::{encode_inner, Inner};
use pizzini_client_core::messenger::{
    Contact, Messenger, MessengerConfig, MessengerError, MessengerEvent, Persister, SendOutcome, StoreSigner,
};
use pizzini_client_core::outbox::Status;
use pizzini_client_core::refresh::Start;

use crate::client::{ClientOptions, ClientTransport, ListenerError, RelayDescriptorRecord};
use crate::persist;
use crate::{invalid, PizziniError, PizziniStore};

// ───── Records ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, uniffi::Record)]
pub struct ContactCardRecord {
    pub peer_id: Vec<u8>,
    pub host: String,
    pub port: u16,
    /// 16 bytes, or empty when the card carries no list key fingerprint.
    pub list_fingerprint: Vec<u8>,
    /// 32 bytes, or empty when the card carries no post-quantum fingerprint (`?q=`).
    pub pq_fingerprint: Vec<u8>,
    /// Only set by `add_contact_card`: the contact existed already, so nothing was pinned or renamed.
    pub already_paired: bool,
    /// Only set by `add_contact_card`: a scan in person replaced the pinned post-quantum fingerprint, the safety number
    /// changed, and a "verified" mark must go.
    pub pq_pin_replaced: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ContactRecord {
    pub identity: Vec<u8>,
    pub blocked: bool,
    pub session_established: bool,
    /// Tokens left on the chain for frames to this contact, 0 without a chain.
    pub tokens_remaining: u32,
    pub has_chain: bool,
    pub ttl_seconds: u32,
}

/// Everything the host must keep of a contact to run after a restart without a new bundle exchange (stage 3 moves this
/// into the Rust storage). `outbound_chain` is the 88 byte (version 0) or 89 byte (version 1) encoding of the chain of tokens for frames to this contact.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ContactStateRecord {
    pub identity: Vec<u8>,
    pub blocked: bool,
    pub session_established: bool,
    /// 88 or 89 bytes, or empty when there is no chain.
    pub outbound_chain: Vec<u8>,
    /// Empty when unknown.
    pub peer_verify_key: Vec<u8>,
    pub last_bundle_served_at: Option<f64>,
    pub last_chain_served_at: Option<f64>,
    pub ttl_seconds: u32,
    /// The name the user gave this contact; empty when none.
    pub display_name: String,
    /// "default" (follow the global setting), "on" or "off".
    pub read_receipts: String,
}

/// A contact device with a held new session.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HeldReplacementRecord {
    pub peer: Vec<u8>,
    pub device: u8,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SendResult {
    /// 16 bytes; empty when the text was queued behind a chain refresh.
    pub message_id: Vec<u8>,
    /// At least one relay took the bytes.
    pub relayed: bool,
    /// No chain yet: the text waits, a `QueuedSent` event reports it later.
    pub queued: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ReactionRecord {
    /// 33 bytes; empty for the local user.
    pub reactor: Vec<u8>,
    pub emoji: String,
}

/// One row of a conversation log (`pizzini_client_core::actions::Row`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct RowRecord {
    pub id: String,
    pub from_me: bool,
    /// `text`, `attachment` or `system`.
    pub kind: String,
    pub text: String,
    /// Unix seconds.
    pub timestamp: f64,
    pub message_id: Option<Vec<u8>>,
    /// Group rows: the 33 byte sender.
    pub sender: Option<Vec<u8>>,
    pub reply_to: Option<Vec<u8>>,
    /// The id an edit, delete, reaction or reply names (empty when the row cannot be named).
    pub reference_id: Vec<u8>,
    pub edited: bool,
    /// Unix seconds of the last edit, 0 when never edited.
    pub edited_at: f64,
    pub deleted: bool,
    pub read: bool,
    pub reactions: Vec<ReactionRecord>,
    pub attachment_id: Option<Vec<u8>>,
    /// Group rows: stamped on every pairwise leg of the message; names it for `group_row_status`.
    pub group_message_id: Option<Vec<u8>>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupMemberRecord {
    pub peer_id: Vec<u8>,
    pub display_name: String,
    pub admin: bool,
    /// `active`, `pending_keys` or `removed`.
    pub status: String,
    /// The 33 byte identity of whoever added this member, or empty when unknown.
    pub added_by: Vec<u8>,
}

/// The rolled up delivery state of a group message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct GroupRowStatus {
    pub status: MessageStatus,
    /// Every leg is covered by a read receipt.
    pub read_by_all: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupRecord {
    pub id: Vec<u8>,
    pub display_name: String,
    pub pending_invitation: bool,
    pub post_quantum_authentication: bool,
    pub epoch: u64,
    pub has_own_chain: bool,
    pub members: Vec<GroupMemberRecord>,
    /// Unix seconds.
    pub created_at: f64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupSendRecord {
    pub group_message_id: Vec<u8>,
    pub reference_id: Vec<u8>,
    pub row_id: Option<String>,
    /// Members that got no copy yet (no contact, no token).
    pub skipped: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SentFileRecord {
    pub attachment_id: Vec<u8>,
    pub row_id: String,
    pub sanitized_filename: String,
    pub chunks: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MessageStatus {
    Pending,
    Relayed,
    Delivered,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SessionRefreshStart {
    Started,
    AlreadyPending,
    NotEligible,
    TooSoon,
    DailyLimit,
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum MessengerEventRecord {
    /// Persist, then `confirm_received(receipt)` when `needs_ack`. `plaintext` is the whole inner plaintext (kind byte first),
    /// `text` the readable text of a chat, reply or edit.
    Received { receipt: u64, from: Vec<u8>, device: u8, message_id: Vec<u8>, kind: u8, text: Option<String>, plaintext: Vec<u8>, needs_ack: bool },
    UnknownEnvelope { from: Vec<u8>, kind: Option<u8> },
    Rejected { from: Vec<u8>, reason: String },
    Delivered { peer: Vec<u8>, message_id: Vec<u8> },
    Failed { message_id: Vec<u8> },
    Relayed { message_id: Vec<u8> },
    SessionEstablished { peer: Vec<u8> },
    SessionRenewed { peer: Vec<u8>, show_row: bool },
    /// A new secure session of `peer`'s `device` was held back (PROTOCOL 11.8, "Session replacement"). Show a row when
    /// `show_row`; offer `accept_session_replacement` / `discard_held_session_replacement`.
    SessionReplacementHeld { peer: Vec<u8>, device: u8, show_row: bool },
    /// A bundle from a contact that holds the pair key carried no valid bundle tag and was refused (PROTOCOL 11.10).
    PairAuthRefused { peer: Vec<u8>, show_row: bool },
    /// A bundle, or a certificate inside a session, did not match the post-quantum identity pinned for `peer` (PROTOCOL 11.11).
    PqAuthRefused { peer: Vec<u8>, show_row: bool },
    ChainInstalled { peer: Vec<u8> },
    QueuedSent { peer: Vec<u8>, message_id: Option<Vec<u8>>, error: Option<String> },
    /// Contacts, outbox or refresh log changed.
    StateChanged,
    /// Saving failed (`failing`) or works again. While it fails, what arrived is shown but only in memory: tell the person
    /// (a banner). The core saves again by itself and sends this once per change.
    StorageHealth { failing: bool },
    InternalError { poisoned: bool },
    ClockCheck { peer: Vec<u8> },
    Diag { line: String },
    /// The relay's self report on one link; compare `binary_sha256` with the transparency log.
    RelayStatus { relay: String, status: crate::client::RelayStatusRecord },
    /// A relay refused this account because it remembers a different post-quantum identity for it (docs/PROTOCOL.md
    /// 7.14.5a): `reason` 1 another identity is pinned, 2 a HELLO without one for a pinned account, 3 the relay's table is
    /// full; `days` until the relay forgets the pinned identity if it stops connecting (0 unknown). Other relays may still
    /// work; the link tries again after an hour.
    RelayPqRefused { relay: String, reason: u8, days: u8 },
    /// A row was added to the conversation `scope` (contact identity or group id): read it with `rows`.
    RowAdded { scope: Vec<u8>, row_id: String },
    /// A received message action ran: `outcome` is `applied` or `ignored: <reason>`.
    ActionApplied { scope: Vec<u8>, author: Vec<u8>, outcome: String, changed_row: Option<String> },
    GroupInvitation { group_id: Vec<u8>, operator: Vec<u8> },
    GroupChanged { group_id: Vec<u8> },
    GroupRemoved { group_id: Vec<u8> },
    /// This device asked device 1 to sign a group operation and waits for it (PROTOCOL 13.9).
    GroupOpRequested { group_id: Vec<u8>, request_id: Vec<u8> },
    /// A pending request ended: `done` when the operation arrived, else it ran out of time.
    GroupOpSettled { group_id: Vec<u8>, request_id: Vec<u8>, done: bool },
    /// An admin resynchronised the group with a signed snapshot (PROTOCOL 13.5): save it.
    GroupResynced { group_id: Vec<u8>, from: Vec<u8> },
    System { scope: Vec<u8>, text: String },
    ReadReceipt { peer: Vec<u8> },
    /// A transfer finished: store `data`. `row_id` is `None` when the message was deleted for everyone before (erase it).
    AttachmentComplete { scope: Vec<u8>, from: Vec<u8>, row_id: Option<String>, filename: String, mime: String, tier: String, total_size: u64, attachment_id: Vec<u8>, data: Vec<u8> },
    /// The device list of `owner` (a contact, or our own identity) changed (stage 4, linked devices).
    DeviceListChanged { owner: Vec<u8>, added: Vec<u8>, removed: Vec<u8> },
    /// This device was removed from the account (or a link was never confirmed): erase it. `reason` is `list` or `link`.
    DeviceRemovedSelf { reason: String },
    /// The session and delivery chain toward one device of `peer` are ready.
    DeviceChannelReady { peer: Vec<u8>, device: u8 },
    /// Another device of ours read `scope` up to `up_to`.
    ReadSynced { scope: Vec<u8>, up_to: Option<Vec<u8>>, at_millis: u64 },
    /// A change another device of ours made was applied: `kind` is the change type name (`blockChanged`, `contactChanged`, ...).
    AccountSynced { kind: String },
}

/// A group operation a device other than 1 asked device 1 to sign. `kind` is `Create`, `AddMember`, `RemoveMember`, `Rename`,
/// `PromoteAdmin` or `DemoteAdmin`.
#[derive(uniffi::Record, Debug, Clone)]
pub struct PendingGroupRequestRecord {
    pub group_id: Vec<u8>,
    pub request_id: Vec<u8>,
    pub kind: String,
    /// Unix seconds.
    pub created_at: f64,
}

/// Called once per event, in order, from a blocking thread.
#[uniffi::export(with_foreign)]
pub trait MessengerListener: Send + Sync {
    fn on_event(&self, event: MessengerEventRecord) -> Result<(), ListenerError>;
}

/// Saves the libsignal state. Return true only when it is durably written: nothing encrypted goes on the wire otherwise.
/// Called before the event that carries a received message, and before every frame that advanced a ratchet.
#[uniffi::export(with_foreign)]
pub trait StatePersister: Send + Sync {
    fn save_snapshot(&self, snapshot: Vec<u8>) -> Result<bool, ListenerError>;
}

/// The persister of a messenger that runs on a store: the store takes the snapshot with the rest of the state, this is never called.
struct NoPersister;

impl Persister for NoPersister {
    fn persist(&self, _snapshot: &[u8]) -> bool {
        false
    }
}

struct ForeignPersister(Arc<dyn StatePersister>);

impl Persister for ForeignPersister {
    fn persist(&self, snapshot: &[u8]) -> bool {
        self.0.save_snapshot(snapshot.to_vec()).unwrap_or(false)
    }
}

// ───── Conversions ─────────────────────────────────────────────────────

fn card_error(e: CardError) -> PizziniError {
    invalid(&format!("contact card refused: {e:?}"))
}

fn messenger_error(e: MessengerError) -> PizziniError {
    match e {
        MessengerError::BadIdentity => invalid("not a contact identity, or our own"),
        MessengerError::Blocked => invalid("contact is blocked"),
        MessengerError::UnknownContact => invalid("no such contact"),
        MessengerError::Empty => invalid("text is empty"),
        MessengerError::NoRelayReady => invalid("no relay is connected"),
        MessengerError::NotEstablished => invalid("session not established yet"),
        MessengerError::QueueFull => invalid("too many messages queued behind a chain refresh"),
        MessengerError::Crypto(_) => PizziniError::Protocol,
        MessengerError::PersistFailed => PizziniError::Internal,
        MessengerError::Lock => PizziniError::Internal,
        MessengerError::UnknownReceipt => invalid("unknown or already confirmed receipt"),
        MessengerError::NoChain => invalid("no delivery token chain for this contact yet"),
        MessengerError::UnknownGroup => invalid("no such group"),
        MessengerError::GroupRefused(why) => invalid(&format!("group action refused: {why}")),
        MessengerError::ActionRefused => invalid("the message cannot be changed (too old, deleted, or not yours)"),
        MessengerError::Attachment(why) => invalid(&format!("attachment refused: {why}")),
    }
}

fn contact_record(c: &Contact) -> ContactRecord {
    ContactRecord {
        identity: c.identity.clone(),
        blocked: c.blocked,
        session_established: c.session_established,
        tokens_remaining: c.outbound_chain.as_ref().map_or(0, |ch| ch.remaining()),
        has_chain: c.outbound_chain.is_some(),
        ttl_seconds: c.ttl_seconds,
    }
}

fn row_record(r: &cc::actions::Row) -> RowRecord {
    use cc::actions::{RowKind, Side};
    RowRecord {
        id: r.id.clone(),
        from_me: r.side == Side::Me,
        kind: match r.kind {
            RowKind::Text => "text",
            RowKind::Attachment => "attachment",
            RowKind::System => "system",
        }
        .into(),
        text: r.text.clone(),
        timestamp: r.timestamp,
        message_id: r.message_id.clone(),
        sender: r.sender_peer_id.clone(),
        reply_to: r.reply_to.clone(),
        reference_id: cc::actions::reference_id(r).unwrap_or_default(),
        edited: r.edited_at.is_some(),
        edited_at: r.edited_at.unwrap_or(0.0),
        deleted: r.deleted_at.is_some(),
        read: r.read_at.is_some(),
        reactions: r.reactions.iter().filter(|x| !x.emoji.is_empty()).map(|x| ReactionRecord { reactor: x.reactor.clone(), emoji: x.emoji.clone() }).collect(),
        attachment_id: r.attachment.as_ref().map(|a| a.attachment_id.clone()),
        group_message_id: r.group_message_id.clone(),
    }
}

fn group_record(g: &cc::group::ChatGroup) -> GroupRecord {
    use cc::group::{GroupRole, MemberStatus};
    GroupRecord {
        id: g.id.to_vec(),
        display_name: g.display_name.clone(),
        pending_invitation: g.pending_invitation,
        post_quantum_authentication: g.pq,
        epoch: g.current_epoch,
        has_own_chain: g.my_current_distribution_id.is_some(),
        members: g
            .members
            .iter()
            .map(|m| GroupMemberRecord {
                peer_id: m.peer_id.to_vec(),
                display_name: m.display_name.clone(),
                admin: m.role == GroupRole::Admin,
                status: match m.status {
                    MemberStatus::Active => "active",
                    MemberStatus::PendingSkdm => "pending_keys",
                    MemberStatus::Removed => "removed",
                }
                .into(),
                added_by: m.added_by.map(|a| a.to_vec()).unwrap_or_default(),
            })
            .collect(),
        created_at: g.created_at,
    }
}

fn group_send_record(g: cc::messenger::GroupSend) -> GroupSendRecord {
    GroupSendRecord { group_message_id: g.group_message_id.to_vec(), reference_id: g.reference_id.to_vec(), row_id: g.row_id, skipped: g.skipped }
}

fn contact_state_record(c: &Contact) -> ContactStateRecord {
    ContactStateRecord {
        identity: c.identity.clone(),
        blocked: c.blocked,
        session_established: c.session_established,
        outbound_chain: c.outbound_chain.as_ref().map(cc::token::encode_chain).unwrap_or_default(),
        peer_verify_key: c.peer_verify_key.clone().unwrap_or_default(),
        last_bundle_served_at: c.last_bundle_served_at,
        last_chain_served_at: c.last_chain_served_at,
        ttl_seconds: c.ttl_seconds,
        display_name: c.display_name.clone(),
        read_receipts: match c.read_receipts {
            cc::messenger::ReadReceiptsMode::FollowDefault => "default",
            cc::messenger::ReadReceiptsMode::AlwaysOn => "on",
            cc::messenger::ReadReceiptsMode::AlwaysOff => "off",
        }
        .into(),
    }
}

pub(crate) fn contact_from_state(s: ContactStateRecord) -> Result<Contact, PizziniError> {
    let outbound_chain = if s.outbound_chain.is_empty() {
        None
    } else {
        Some(cc::token::decode_chain(&s.outbound_chain).ok_or_else(|| invalid("stored chain is malformed"))?)
    };
    Ok(Contact {
        identity: s.identity,
        blocked: s.blocked,
        session_established: s.session_established,
        outbound_chain,
        peer_verify_key: if s.peer_verify_key.is_empty() { None } else { Some(s.peer_verify_key) },
        last_bundle_served_at: s.last_bundle_served_at,
        last_chain_served_at: s.last_chain_served_at,
        ttl_seconds: s.ttl_seconds,
        display_name: s.display_name,
        read_receipts: match s.read_receipts.as_str() {
            "" | "default" => cc::messenger::ReadReceiptsMode::FollowDefault,
            "on" => cc::messenger::ReadReceiptsMode::AlwaysOn,
            "off" => cc::messenger::ReadReceiptsMode::AlwaysOff,
            _ => return Err(invalid("stored read receipt mode is unknown")),
        },
    })
}

fn event_record(ev: MessengerEvent) -> MessengerEventRecord {
    match ev {
        MessengerEvent::RowAdded { scope, row_id } => MessengerEventRecord::RowAdded { scope, row_id },
        MessengerEvent::ActionApplied { scope, author, result } => MessengerEventRecord::ActionApplied {
            scope,
            author,
            outcome: match result.outcome {
                cc::actions::Outcome::Applied => "applied".into(),
                cc::actions::Outcome::Ignored(r) => format!("ignored: {r:?}"),
            },
            changed_row: result.changed_row,
        },
        MessengerEvent::GroupInvitation { group_id, operator } => MessengerEventRecord::GroupInvitation { group_id: group_id.to_vec(), operator },
        MessengerEvent::GroupChanged { group_id } => MessengerEventRecord::GroupChanged { group_id: group_id.to_vec() },
        MessengerEvent::GroupRemoved { group_id } => MessengerEventRecord::GroupRemoved { group_id: group_id.to_vec() },
        MessengerEvent::GroupOpRequested { group_id, request_id } => MessengerEventRecord::GroupOpRequested { group_id: group_id.to_vec(), request_id: request_id.to_vec() },
        MessengerEvent::GroupOpSettled { group_id, request_id, done } => MessengerEventRecord::GroupOpSettled { group_id: group_id.to_vec(), request_id: request_id.to_vec(), done },
        MessengerEvent::GroupResynced { group_id, from } => MessengerEventRecord::GroupResynced { group_id: group_id.to_vec(), from },
        MessengerEvent::System { scope, text } => MessengerEventRecord::System { scope, text },
        MessengerEvent::ReadReceipt { peer } => MessengerEventRecord::ReadReceipt { peer },
        MessengerEvent::AttachmentComplete { scope, from, row_id, completion } => {
            let c = *completion;
            MessengerEventRecord::AttachmentComplete {
                scope,
                from,
                row_id,
                filename: c.sanitized_filename,
                mime: c.mime,
                tier: c.tier.as_str().to_string(),
                total_size: c.total_size,
                attachment_id: c.attachment_id.to_vec(),
                data: c.data,
            }
        }
        MessengerEvent::Received { receipt, from, device, message_id, inner, needs_ack, .. } => {
            let text = match &inner {
                Inner::Chat { text, .. } => Some(text.clone()),
                Inner::Action { action: cc::envelope::MessageAction::Reply { text, .. } | cc::envelope::MessageAction::Edit { text, .. }, .. } => Some(text.clone()),
                _ => None,
            };
            let plaintext = encode_inner(&inner).unwrap_or_default();
            MessengerEventRecord::Received { receipt, from, device, message_id: message_id.to_vec(), kind: plaintext.first().copied().unwrap_or(0), text, plaintext, needs_ack }
        }
        MessengerEvent::UnknownEnvelope { from, kind } => MessengerEventRecord::UnknownEnvelope { from, kind },
        MessengerEvent::Rejected { from, rejection } => MessengerEventRecord::Rejected { from, reason: format!("{rejection:?}") },
        MessengerEvent::Delivered { peer, message_id } => MessengerEventRecord::Delivered { peer, message_id: message_id.to_vec() },
        MessengerEvent::Failed { message_id } => MessengerEventRecord::Failed { message_id: message_id.to_vec() },
        MessengerEvent::Relayed { message_id } => MessengerEventRecord::Relayed { message_id: message_id.to_vec() },
        MessengerEvent::SessionEstablished { peer } => MessengerEventRecord::SessionEstablished { peer },
        MessengerEvent::SessionRenewed { peer, show_row } => MessengerEventRecord::SessionRenewed { peer, show_row },
        MessengerEvent::SessionReplacementHeld { peer, device, show_row } => MessengerEventRecord::SessionReplacementHeld { peer, device, show_row },
        MessengerEvent::PairAuthRefused { peer, show_row } => MessengerEventRecord::PairAuthRefused { peer, show_row },
        MessengerEvent::PqAuthRefused { peer, show_row } => MessengerEventRecord::PqAuthRefused { peer, show_row },
        MessengerEvent::ChainInstalled { peer } => MessengerEventRecord::ChainInstalled { peer },
        MessengerEvent::QueuedSent { peer, outcome } => match outcome {
            Ok(SendOutcome::Sent { message_id, .. }) => MessengerEventRecord::QueuedSent { peer, message_id: Some(message_id.to_vec()), error: None },
            Ok(SendOutcome::Queued) => MessengerEventRecord::QueuedSent { peer, message_id: None, error: None },
            Err(e) => MessengerEventRecord::QueuedSent { peer, message_id: None, error: Some(format!("{e:?}")) },
        },
        MessengerEvent::StateChanged => MessengerEventRecord::StateChanged,
        MessengerEvent::StorageHealth { failing } => MessengerEventRecord::StorageHealth { failing },
        MessengerEvent::InternalError { poisoned } => MessengerEventRecord::InternalError { poisoned },
        MessengerEvent::ClockCheck { peer } => MessengerEventRecord::ClockCheck { peer },
        MessengerEvent::Diag(line) => MessengerEventRecord::Diag { line },
        MessengerEvent::RelayStatus { relay, status } => MessengerEventRecord::RelayStatus { relay, status: status.into() },
        MessengerEvent::RelayPqRefused { relay, reason, days } => MessengerEventRecord::RelayPqRefused { relay, reason, days },
        MessengerEvent::DeviceListChanged { owner, added, removed } => MessengerEventRecord::DeviceListChanged { owner, added, removed },
        MessengerEvent::DeviceRemovedSelf { reason } => MessengerEventRecord::DeviceRemovedSelf {
            reason: match reason {
                cc::messenger::RemovedReason::ListNoLongerNamesDevice => "list".to_string(),
                cc::messenger::RemovedReason::LinkNeverConfirmed => "link".to_string(),
            },
        },
        MessengerEvent::DeviceChannelReady { peer, device } => MessengerEventRecord::DeviceChannelReady { peer, device },
        MessengerEvent::ReadSynced { scope, up_to, at_millis } => MessengerEventRecord::ReadSynced { scope, up_to, at_millis },
        MessengerEvent::AccountSynced { change } => MessengerEventRecord::AccountSynced {
            kind: match change {
                cc::envelope::AccountChange::ChatCleared { .. } => "chatCleared",
                cc::envelope::AccountChange::MessageRemoved { .. } => "messageRemoved",
                cc::envelope::AccountChange::BlockChanged { .. } => "blockChanged",
                cc::envelope::AccountChange::ContactAdded { .. } => "contactAdded",
                cc::envelope::AccountChange::ContactChanged(_) => "contactChanged",
                cc::envelope::AccountChange::ContactRemoved { .. } => "contactRemoved",
                cc::envelope::AccountChange::GroupDecision { .. } => "groupDecision",
                cc::envelope::AccountChange::Settings(_) => "settings",
                cc::envelope::AccountChange::GroupOpRequest { .. } => "groupOpRequest",
            }
            .to_string(),
        },
    }
}

fn message_id(id: &[u8]) -> Result<[u8; 16], PizziniError> {
    id.try_into().map_err(|_| invalid("message id must be 16 bytes"))
}

// ───── Stateless card functions ────────────────────────────────────────

/// `ContactCard.validate`: the strict parser of the QR or pasted text (PROTOCOL 4.2).
#[uniffi::export]
pub fn contact_card_parse(raw: String) -> Result<ContactCardRecord, PizziniError> {
    let c = ContactCard::validate(&raw).map_err(card_error)?;
    Ok(ContactCardRecord { peer_id: c.peer_id.to_vec(), host: c.host, port: c.port, list_fingerprint: c.list_fingerprint.map(|f| f.to_vec()).unwrap_or_default(), pq_fingerprint: c.pq_fingerprint.map(|f| f.to_vec()).unwrap_or_default(), already_paired: false, pq_pin_replaced: false })
}

/// The text of the card this install shows: empty host, port 7777, `?l=` unless `for_older_apps`.
#[uniffi::export]
pub fn contact_card_encode(identity: Vec<u8>, list_fingerprint: Vec<u8>, for_older_apps: bool) -> Result<String, PizziniError> {
    contact_card_encode_pq(identity, list_fingerprint, Vec::new(), for_older_apps)
}

/// `contact_card_encode` with the post-quantum fingerprint (`?q=`, 32 bytes, or empty) of docs/PROTOCOL.md 4.1 and 11.11. The card
/// for older apps (`for_older_apps`) carries neither field.
#[uniffi::export]
pub fn contact_card_encode_pq(identity: Vec<u8>, list_fingerprint: Vec<u8>, pq_fingerprint: Vec<u8>, for_older_apps: bool) -> Result<String, PizziniError> {
    let id: [u8; 33] = identity.try_into().map_err(|_| invalid("identity must be 33 bytes"))?;
    let fp = match list_fingerprint.len() {
        0 => None,
        16 => Some(<[u8; 16]>::try_from(list_fingerprint.as_slice()).map_err(|_| invalid("list key fingerprint"))?),
        _ => return Err(invalid("list key fingerprint must be 16 bytes or empty")),
    };
    let pq = match pq_fingerprint.len() {
        0 => None,
        32 => Some(<[u8; 32]>::try_from(pq_fingerprint.as_slice()).map_err(|_| invalid("post-quantum fingerprint"))?),
        _ => return Err(invalid("post-quantum fingerprint must be 32 bytes or empty")),
    };
    let card = ContactCard::own(id, fp).with_pq(pq);
    Ok(if for_older_apps { card.for_older_apps().encode() } else { card.encode() })
}

/// The file name rule of the core (`FilenameSanitizer`): what a receiver will see for `raw`.
#[uniffi::export]
pub fn attachment_sanitize_filename(raw: String) -> String {
    cc::attachment::sanitize_filename(&raw)
}

/// The tier of a file by its (sanitized) name: `textFamily`, `archive`, `mediaStripAndWarn`, `authorLeakingDoc` or `codeOnTap`.
#[uniffi::export]
pub fn attachment_tier(filename: String) -> String {
    cc::attachment::tier_for_filename(&filename).as_str().to_string()
}

/// Types that are refused at send (they run when tapped on iOS).
#[uniffi::export]
pub fn attachment_blocked_at_send(filename: String) -> bool {
    cc::attachment::is_blocked_at_send(&cc::attachment::sanitize_filename(&filename))
}

/// Types that are executable on a desktop: the receiver shows a red warning.
#[uniffi::export]
pub fn attachment_is_desktop_executable(filename: String) -> bool {
    cc::attachment::is_desktop_executable(&filename)
}

/// The largest file the protocol carries, in bytes (1024 chunks of 64 KiB).
#[uniffi::export]
pub fn attachment_max_bytes() -> u64 {
    cc::attachment::limits::MAX_TOTAL_SIZE
}

// ───── The object ──────────────────────────────────────────────────────

#[derive(uniffi::Object)]
pub struct PizziniMessenger {
    runtime: Mutex<Option<tokio::runtime::Runtime>>,
    pub(crate) handle: tokio::runtime::Handle,
    client: Arc<Client>,
    pub(crate) messenger: Messenger,
    pump: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for PizziniMessenger {
    fn drop(&mut self) {
        if let Ok(mut p) = self.pump.lock() {
            if let Some(h) = p.take() {
                h.abort();
            }
        }
        if let Ok(mut r) = self.runtime.lock() {
            if let Some(rt) = r.take() {
                rt.shutdown_background();
            }
        }
    }
}

#[uniffi::export]
impl PizziniMessenger {
    /// Create the messenger for the identity of `store`. Nothing connects until `connect()`. Both callbacks are
    /// invoked from threads of this object: they must not call back into its blocking methods.
    #[uniffi::constructor]
    pub fn new(
        store: Arc<PizziniStore>,
        options: ClientOptions,
        persister: Arc<dyn StatePersister>,
        listener: Arc<dyn MessengerListener>,
    ) -> Result<Arc<Self>, PizziniError> {
        Self::build(store, options, Arc::new(ForeignPersister(persister)), listener, None)
    }

    /// Run the messenger on the SQLCipher database (stage 3) instead of host files. `store` must be the libsignal state
    /// of the database: `PizziniStore.from_snapshot(storage.load_device_store())`, or a new identity on the first start
    /// (its snapshot is saved here). Contacts, outbox, conversation rows, groups, the ledger and the refresh log are
    /// loaded and imported; from then on every ratchet step is committed together with them before a frame leaves, and
    /// before a received message is announced. The listener needs no persister and no `export_*` calls: `confirm_received`
    /// itself checks that everything is saved before the ACK leaves.
    #[uniffi::constructor]
    pub fn with_storage(
        store: Arc<PizziniStore>,
        storage: Arc<crate::storage::PizziniStorage>,
        options: ClientOptions,
        listener: Arc<dyn MessengerListener>,
    ) -> Result<Arc<Self>, PizziniError> {
        let loaded = storage.store.load_all().map_err(crate::storage::storage_error)?;
        if loaded.device_store.is_none() {
            // First start: the identity must be durable before anything can be sent with it.
            let snap = store.lock()?.serialize().map_err(|_| PizziniError::Protocol)?;
            storage.store.save_device_store(&snap).map_err(crate::storage::storage_error)?;
        }
        let m = Self::build(store, options, Arc::new(NoPersister), listener, Some(storage.store.clone()))?;
        loaded.apply_to(&m.messenger).map_err(messenger_error)?;
        // Attach only after everything was imported: the store deletes what the messenger no longer holds.
        m.messenger.set_sink(storage.store.clone());
        Ok(m)
    }

    pub fn connect(&self) {
        self.client.connect();
    }

    /// Commit what changed since the last commit to the store (a no-op without one). The messenger does it itself before
    /// every event and before every ACK; call it after a burst of host calls that change rows (edits, reactions, read
    /// marks) when the app may be killed right after. `false` when the store refused (disk full).
    pub fn flush(&self) -> bool {
        self.messenger.flush_state()
    }

    pub fn disconnect(&self) {
        self.client.disconnect();
    }

    /// Stop all links and the event pump. The object cannot be used afterwards.
    pub fn shutdown(&self) {
        let _ = self.messenger.flush_state();
        self.client.disconnect();
        if let Ok(mut p) = self.pump.lock() {
            if let Some(h) = p.take() {
                h.abort();
            }
        }
    }

    /// How many relays are connected right now.
    pub fn connected_relays(&self) -> u32 {
        self.client.connected_links().len() as u32
    }

    /// Refuse (`true`) or allow (`false`) everything but STATUS_REQUEST on the link to `relay` (its host name). The app
    /// blocks a relay whose build the transparency log marks as revoked. False for an unknown relay.
    pub fn set_outbound_blocked(&self, relay: String, blocked: bool) -> bool {
        let _runtime = self.handle.enter();
        self.messenger.set_outbound_blocked(&relay, blocked)
    }

    /// Ask every relay for its self report. Each answer arrives as `MessengerEventRecord::RelayStatus`: the app
    /// compares `binary_sha256` with the transparency log, and an answer also proves that the relay has registered
    /// this connection (connected only means the HELLO is written).
    pub async fn request_relay_status(&self) {
        let client = self.client.clone();
        let _ = self
            .handle
            .spawn(async move {
                for link in client.links() {
                    link.request_status().await;
                }
            })
            .await;
    }

    /// Register a UnifiedPush endpoint (an `https://` URL the user's distributor issued) with every relay
    /// link: REGISTER_PUSH kind 3 (docs/PROTOCOL.md 7.10a). The client core caches it per link and re-sends it
    /// after every reconnect, so one call per messenger lifetime (and per endpoint change) is enough. Returns
    /// how many links were registered right now (the others get it when they connect). The endpoint is never
    /// logged here and goes nowhere else.
    pub async fn register_push_unified(&self, endpoint: String) -> Result<u32, PizziniError> {
        cc::wire::check_unified_push_endpoint(endpoint.as_bytes()).map_err(|e| invalid(&e.to_string()))?;
        let client = self.client.clone();
        let sent = self
            .handle
            .spawn(async move {
                let mut n = 0u32;
                for link in client.links() {
                    if matches!(link.register_push_unified(&endpoint).await, cc::fleet::RelayOutcome::Ack) {
                        n += 1;
                    }
                }
                n
            })
            .await
            .map_err(|_| invalid("client runtime stopped"))?;
        Ok(sent)
    }

    /// Release the push registration on every relay link and forget the cached one (DEREGISTER_PUSH, which
    /// removes a registration of any kind). Returns how many links acknowledged it right now.
    pub async fn deregister_push(&self) -> u32 {
        let client = self.client.clone();
        self.handle
            .spawn(async move {
                let mut n = 0u32;
                for link in client.links() {
                    if matches!(link.deregister_push().await, cc::fleet::RelayOutcome::Ack) {
                        n += 1;
                    }
                }
                n
            })
            .await
            .unwrap_or(0)
    }

    /// Add a contact from a scanned or pasted card text and start the first contact (bundle request with hashcash).
    /// `in_person`: the card was scanned in front of the user. Only then may it replace the pins of an existing contact;
    /// a pasted card for an existing contact comes back with `already_paired` and changes nothing.
    pub async fn add_contact_card(&self, card: String, in_person: bool) -> Result<ContactCardRecord, PizziniError> {
        self.add_named_contact_card(card, String::new(), in_person).await
    }

    /// `add_contact_card` with the name the user typed: a new contact gets it, and our other devices learn the contact
    /// under that name.
    pub async fn add_named_contact_card(&self, card: String, name: String, in_person: bool) -> Result<ContactCardRecord, PizziniError> {
        let c = ContactCard::validate(&card).map_err(card_error)?;
        let m = self.messenger.clone();
        let id = c.peer_id.to_vec();
        let (pq, list) = (c.pq_fingerprint, c.list_fingerprint);
        let out = self.handle.spawn(async move { m.add_named_contact(&id, &name, pq, list, in_person).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)?;
        Ok(ContactCardRecord {
            peer_id: c.peer_id.to_vec(),
            host: c.host,
            port: c.port,
            list_fingerprint: c.list_fingerprint.map(|f| f.to_vec()).unwrap_or_default(),
            pq_fingerprint: c.pq_fingerprint.map(|f| f.to_vec()).unwrap_or_default(),
            already_paired: out.kind == cc::messenger::AddKind::AlreadyPaired,
            pq_pin_replaced: out.pq_pin_replaced,
        })
    }

    /// Register a contact the host loaded from its own storage; no traffic.
    pub fn restore_contact(&self, identity: Vec<u8>) -> Result<(), PizziniError> {
        self.messenger.restore_contact(&identity).map_err(messenger_error)
    }

    pub fn contacts(&self) -> Vec<ContactRecord> {
        self.messenger.contacts().iter().map(contact_record).collect()
    }

    /// The state of every contact, for the host to store (call it on each `StateChanged`).
    pub fn contact_states(&self) -> Vec<ContactStateRecord> {
        self.messenger.contacts().iter().map(contact_state_record).collect()
    }

    /// Load a contact the host stored earlier (after a restart), with its chain and stamps. No traffic. Only for state
    /// this host exported itself together with the matching ratchet snapshot: after a restore of an OLD backup pass
    /// `session_established: false`.
    pub fn import_contact_state(&self, state: ContactStateRecord) -> Result<(), PizziniError> {
        let contact = contact_from_state(state)?;
        self.messenger.import_contact(contact).map_err(messenger_error)
    }

    pub fn set_blocked(&self, identity: Vec<u8>, blocked: bool) -> bool {
        // Blocking withdraws the contact's chains at the relays from a task, which needs this client's runtime.
        let _guard = self.handle.enter();
        self.messenger.set_blocked(&identity, blocked)
    }

    pub fn set_ttl_seconds(&self, identity: Vec<u8>, seconds: u32) -> bool {
        self.messenger.set_ttl_seconds(&identity, seconds)
    }

    /// Contact devices (identity, device) whose new session is held for the user's decision.
    pub fn held_session_replacements(&self) -> Vec<HeldReplacementRecord> {
        self.messenger.held_session_replacements().into_iter().map(|(peer, device)| HeldReplacementRecord { peer, device }).collect()
    }

    /// The user accepted the held session: it is committed and the held frames are processed. Returns the frame count.
    pub async fn accept_session_replacement(&self, peer: Vec<u8>, device: u8) -> u32 {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.accept_session_replacement(&peer, device).await as u32 }).await.unwrap_or(0)
    }

    /// 0 nothing known, 1 exchanging, 2 the contact proved it holds the pair key (docs/PROTOCOL.md 11.10).
    pub fn pair_status(&self, peer: Vec<u8>) -> u8 {
        self.messenger.pair_status(&peer)
    }

    /// The contact's new session or bundle is refused because it cannot prove the pair key; only an in person scan of
    /// their code helps ([`pair_again`]).
    pub fn needs_pair_again(&self, peer: Vec<u8>) -> bool {
        self.messenger.needs_pair_again(&peer)
    }

    /// The user ignores a refused bundle (nothing was held): the banner ends.
    pub fn dismiss_pair_refusal(&self, peer: Vec<u8>) {
        self.messenger.dismiss_pair_refusal(&peer)
    }

    /// The text of a pairing code (docs/PROTOCOL.md 11.10, "Re-pairing") to show as a QR code: our card behind a fresh secret.
    pub fn repair_code(&self) -> Option<String> {
        self.messenger.repair_code()
    }

    /// The user scanned a contact's pairing code in person: a new pair key from its secret, held sessions of that contact are
    /// dropped, a new session is asked for. False when the text is no pairing code of a contact.
    pub async fn pair_again_with_code(&self, text: String) -> bool {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.pair_again_with_code(&text).await }).await.unwrap_or(false)
    }

    /// The user refused the held session: the frames are dropped and the old session stays.
    pub fn discard_held_session_replacement(&self, peer: Vec<u8>, device: u8) -> u32 {
        self.messenger.discard_held_session_replacement(&peer, device) as u32
    }

    /// Send a text. Returns once the frame is on the wire path (or queued behind a chain refresh).
    pub async fn send_text(&self, to: Vec<u8>, text: String) -> Result<SendResult, PizziniError> {
        let m = self.messenger.clone();
        let out = self.handle.spawn(async move { m.send_text(&to, &text).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)?;
        Ok(match out {
            SendOutcome::Sent { message_id, relayed } => SendResult { message_id: message_id.to_vec(), relayed, queued: false },
            SendOutcome::Queued => SendResult { message_id: Vec::new(), relayed: false, queued: true },
        })
    }

    /// Send the ACK of a message an earlier run stored but did not acknowledge (the app keeps such a list). Same ACK as
    /// `confirm_received`, addressed by sender and message id instead of by a receipt that died with the process. True when a
    /// relay took it. `device` is the sender's device from the `Received` event (1 for a sender without linked devices).
    pub async fn send_ack(&self, peer: Vec<u8>, device: u8, message_id: Vec<u8>) -> Result<bool, PizziniError> {
        let id = self::message_id(&message_id)?;
        if device == 0 {
            return Err(PizziniError::InvalidArgument { reason: "device 0".into() });
        }
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.send_ack(&peer, device, &id).await }).await.map_err(|_| PizziniError::Internal)
    }

    /// The host persisted the message of `receipt`: send its ACK now.
    pub async fn confirm_received(&self, receipt: u64) -> Result<(), PizziniError> {
        let m = self.messenger.clone();
        // On a store: the ACK leaves only when everything up to here is durable (PROTOCOL 6.5).
        if !m.flush_state() {
            return Err(PizziniError::Internal);
        }
        self.handle.spawn(async move { m.confirm_received(receipt).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)
    }

    /// Status of an own message by id.
    pub fn message_status(&self, message_id: Vec<u8>) -> Result<Option<MessageStatus>, PizziniError> {
        let id = self::message_id(&message_id)?;
        Ok(self.messenger.status(&id).map(|s| match s {
            Status::Pending => MessageStatus::Pending,
            Status::Relayed => MessageStatus::Relayed,
            Status::Delivered => MessageStatus::Delivered,
            Status::Failed => MessageStatus::Failed,
        }))
    }

    // ───── groups ──────────────────────────────────────────────────────

    pub fn groups(&self) -> Vec<GroupRecord> {
        self.messenger.groups().iter().map(group_record).collect()
    }

    pub fn group(&self, group_id: Vec<u8>) -> Option<GroupRecord> {
        self.messenger.group(&group_id).as_ref().map(group_record)
    }

    /// Create a group with 1:1 contacts as the first members; returns the 16 byte group id.
    pub async fn create_group(&self, name: String, invitees: Vec<Vec<u8>>) -> Result<Vec<u8>, PizziniError> {
        let m = self.messenger.clone();
        let id = self.handle.spawn(async move { m.create_group(&name, &invitees).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)?;
        Ok(id.to_vec())
    }

    pub async fn invite_to_group(&self, group_id: Vec<u8>, contact: Vec<u8>) -> Result<(), PizziniError> {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.invite_to_group(&group_id, &contact).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)
    }

    pub async fn remove_from_group(&self, group_id: Vec<u8>, member: Vec<u8>) -> Result<(), PizziniError> {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.remove_from_group(&group_id, &member).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)
    }

    pub async fn promote_to_admin(&self, group_id: Vec<u8>, member: Vec<u8>) -> Result<(), PizziniError> {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.promote_to_admin(&group_id, &member).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)
    }

    pub async fn demote_from_admin(&self, group_id: Vec<u8>, member: Vec<u8>) -> Result<(), PizziniError> {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.demote_from_admin(&group_id, &member).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)
    }

    pub async fn rename_group(&self, group_id: Vec<u8>, new_name: String) -> Result<(), PizziniError> {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.rename_group(&group_id, &new_name).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)
    }

    pub async fn accept_group_invitation(&self, group_id: Vec<u8>) -> Result<(), PizziniError> {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.accept_group_invitation(&group_id).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)
    }

    pub fn decline_group_invitation(&self, group_id: Vec<u8>) -> Result<(), PizziniError> {
        self.messenger.decline_group_invitation(&group_id).map_err(messenger_error)?;
        // Our other devices drop the invitation too (`accountSync` 0x07), in the background: the call stays synchronous.
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.sync_group_declined(&group_id).await });
        Ok(())
    }

    pub async fn leave_group(&self, group_id: Vec<u8>) -> Result<(), PizziniError> {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.leave_group(&group_id).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)
    }

    /// Mint a new own sender key chain and send it to every member (done by itself after 256 messages or 7 days).
    pub async fn rotate_group_chain(&self, group_id: Vec<u8>) {
        let m = self.messenger.clone();
        let _ = self.handle.spawn(async move { m.rotate_group_chain(&group_id).await }).await;
    }

    /// Admin, device 1: send the current state of the group, signed, to every active member (PROTOCOL 13.5). It heals a
    /// group whose operation chain forked and brings a member that missed operations up to date.
    pub async fn resync_group(&self, group_id: Vec<u8>) -> Result<(), PizziniError> {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.resync_group(&group_id).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)
    }

    /// Group operations this device asked device 1 to sign that have not come back yet (empty on device 1).
    pub fn pending_group_requests(&self) -> Vec<PendingGroupRequestRecord> {
        self.messenger
            .pending_group_requests()
            .into_iter()
            .map(|r| PendingGroupRequestRecord { group_id: r.group_id.to_vec(), request_id: r.request_id.to_vec(), kind: r.kind.label().to_string(), created_at: r.created_at })
            .collect()
    }

    pub async fn resend_group_keys(&self, group_id: Vec<u8>) -> Result<(), PizziniError> {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.resend_group_keys(&group_id).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)
    }

    /// `reply_to`: the `reference_id` of the quoted row (16 bytes), or empty.
    pub async fn send_group_text(&self, group_id: Vec<u8>, text: String, reply_to: Vec<u8>) -> Result<GroupSendRecord, PizziniError> {
        let reply = match reply_to.len() {
            0 => None,
            16 => Some(<[u8; 16]>::try_from(reply_to.as_slice()).map_err(|_| PizziniError::Internal)?),
            _ => return Err(invalid("reply target must be 16 bytes or empty")),
        };
        let m = self.messenger.clone();
        let r = self.handle.spawn(async move { m.send_group_text(&group_id, &text, reply).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)?;
        Ok(group_send_record(r))
    }

    pub fn set_group_fanout_jitter_ms(&self, ms: u64) {
        self.messenger.set_group_fanout_jitter(Duration::from_millis(ms));
    }

    // ───── rows, message actions, receipts ─────────────────────────────

    /// The rows of a conversation: `scope` is a contact identity (33 bytes) or a group id (16 bytes).
    pub fn rows(&self, scope: Vec<u8>) -> Vec<RowRecord> {
        self.messenger.rows(&scope).iter().map(row_record).collect()
    }

    pub async fn send_reply(&self, scope: Vec<u8>, target_reference: Vec<u8>, text: String) -> Result<(), PizziniError> {
        let t: [u8; 16] = target_reference.try_into().map_err(|_| invalid("reference id must be 16 bytes"))?;
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.send_reply(&scope, t, &text).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)
    }

    pub async fn send_edit(&self, scope: Vec<u8>, row_id: String, new_text: String) -> Result<(), PizziniError> {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.send_edit(&scope, &row_id, &new_text).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)
    }

    pub async fn send_delete(&self, scope: Vec<u8>, row_id: String) -> Result<(), PizziniError> {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.send_delete(&scope, &row_id).await }).await.map_err(|_| PizziniError::Internal)?.map_err(messenger_error)
    }

    /// `emoji` empty removes the reaction.
    pub async fn send_reaction(&self, scope: Vec<u8>, row_id: String, emoji: String) -> Result<(), PizziniError> {
        let m = self.messenger.clone();
        self.handle
            .spawn(async move { m.send_reaction(&scope, &row_id, if emoji.is_empty() { None } else { Some(emoji.as_str()) }).await })
            .await
            .map_err(|_| PizziniError::Internal)?
            .map_err(messenger_error)
    }

    /// Mark a 1:1 chat read and send the read receipt if it is on for this contact.
    pub async fn mark_read(&self, contact: Vec<u8>) {
        let m = self.messenger.clone();
        let _ = self.handle.spawn(async move { m.mark_read(&contact).await }).await;
    }

    pub async fn mark_group_read(&self, group_id: Vec<u8>) {
        let m = self.messenger.clone();
        let _ = self.handle.spawn(async move { m.mark_group_read(&group_id).await }).await;
    }

    /// `mode`: "default" (follow the global setting), "on" or "off".
    pub fn set_read_receipts_mode(&self, contact: Vec<u8>, mode: String) -> Result<bool, PizziniError> {
        let m = match mode.as_str() {
            "default" => cc::messenger::ReadReceiptsMode::FollowDefault,
            "on" => cc::messenger::ReadReceiptsMode::AlwaysOn,
            "off" => cc::messenger::ReadReceiptsMode::AlwaysOff,
            _ => return Err(invalid("read receipt mode must be default, on or off")),
        };
        Ok(self.messenger.set_read_receipts_mode(&contact, m))
    }

    pub fn set_display_name(&self, contact: Vec<u8>, name: String) -> bool {
        self.messenger.set_display_name(&contact, &name)
    }

    pub fn set_default_read_receipts(&self, on: bool) {
        self.messenger.set_default_read_receipts(on);
    }

    /// The delivery state of a group message by the `group_message_id` of its row, as long as its legs are in the
    /// outbox (in memory: unknown after a restart).
    pub fn group_row_status(&self, group_message_id: Vec<u8>) -> Option<GroupRowStatus> {
        self.messenger.group_message_status(&group_message_id).map(|(s, read_by_all)| GroupRowStatus {
            status: match s {
                Status::Pending => MessageStatus::Pending,
                Status::Relayed => MessageStatus::Relayed,
                Status::Delivered => MessageStatus::Delivered,
                Status::Failed => MessageStatus::Failed,
            },
            read_by_all,
        })
    }

    /// The delivery state of a file sent to one contact, by `attachment_id` of its row (a group file is named by its
    /// `group_message_id` instead). Known while its chunks are in the outbox (in memory: unknown after a restart).
    pub fn attachment_delivery(&self, attachment_id: Vec<u8>) -> Option<MessageStatus> {
        self.messenger.attachment_status(&attachment_id).map(|s| match s {
            Status::Pending => MessageStatus::Pending,
            Status::Relayed => MessageStatus::Relayed,
            Status::Delivered => MessageStatus::Delivered,
            Status::Failed => MessageStatus::Failed,
        })
    }

    // ───── persistence for the host (until stage 3), see persist.rs ────

    /// The rows of one conversation as an opaque blob (`import_rows` takes it back).
    pub fn export_rows(&self, scope: Vec<u8>) -> Vec<u8> {
        persist::encode_rows(&self.messenger.rows(&scope))
    }

    /// Replace the log of `scope` with a blob from `export_rows`. Nothing is sent.
    pub fn import_rows(&self, scope: Vec<u8>, blob: Vec<u8>) -> Result<(), PizziniError> {
        let rows = persist::decode_rows(&blob).map_err(|e| invalid(e.0))?;
        self.messenger.import_rows(&scope, rows);
        Ok(())
    }

    /// One group as an opaque blob, or `None` for an unknown id.
    pub fn export_group(&self, group_id: Vec<u8>) -> Option<Vec<u8>> {
        self.messenger.group(&group_id).as_ref().map(persist::encode_group)
    }

    pub fn import_group(&self, blob: Vec<u8>) -> Result<(), PizziniError> {
        let g = persist::decode_group(&blob).map_err(|e| invalid(e.0))?;
        if !self.messenger.import_group(g) {
            return Err(invalid("group authentication version differs from the stored group"));
        }
        Ok(())
    }

    /// The ledger of tombstones and waiting message actions as an opaque blob.
    pub fn export_ledger(&self) -> Vec<u8> {
        persist::encode_ledger(&self.messenger.ledger())
    }

    pub fn import_ledger(&self, blob: Vec<u8>) -> Result<(), PizziniError> {
        let l = persist::decode_ledger(&blob).map_err(|e| invalid(e.0))?;
        self.messenger.import_ledger(l);
        Ok(())
    }

    /// After a restore of OLD state: every group forgets its own sender key chain (it moved on at the members).
    pub fn invalidate_restored_chains(&self) {
        self.messenger.invalidate_restored_chains();
    }

    // ───── attachments ─────────────────────────────────────────────────

    /// Send a file to a contact (33 byte scope) or a group (16 byte scope). `bytes` are what goes on the wire: strip
    /// metadata first. `mime` empty means `application/octet-stream`.
    pub async fn send_file(&self, scope: Vec<u8>, filename: String, mime: String, bytes: Vec<u8>, caption: String) -> Result<SentFileRecord, PizziniError> {
        let m = self.messenger.clone();
        let r = self
            .handle
            .spawn(async move {
                m.send_file(&scope, &filename, if mime.is_empty() { None } else { Some(mime.as_str()) }, &bytes, if caption.is_empty() { None } else { Some(caption.as_str()) }).await
            })
            .await
            .map_err(|_| PizziniError::Internal)?
            .map_err(messenger_error)?;
        Ok(SentFileRecord { attachment_id: r.attachment_id.to_vec(), row_id: r.row_id, sanitized_filename: r.sanitized_filename, chunks: r.chunks as u32 })
    }

    /// Run the outbox walk now (it also runs every 30 seconds): expiry, retries, cleanup.
    pub async fn tick(&self) {
        let m = self.messenger.clone();
        let _ = self.handle.spawn(async move { m.tick().await }).await;
    }

    /// Start a session refresh on purpose (after a restore or a transfer).
    pub async fn start_session_refresh(&self, identity: Vec<u8>, reship_chain: bool) -> SessionRefreshStart {
        let m = self.messenger.clone();
        match self.handle.spawn(async move { m.start_session_refresh(&identity, reship_chain).await }).await {
            Ok(Start::Started) => SessionRefreshStart::Started,
            Ok(Start::AlreadyPending) => SessionRefreshStart::AlreadyPending,
            Ok(Start::NotEligible) | Err(_) => SessionRefreshStart::NotEligible,
            Ok(Start::RateLimited(cc::refresh::Decision::TooSoon)) => SessionRefreshStart::TooSoon,
            Ok(Start::RateLimited(_)) => SessionRefreshStart::DailyLimit,
        }
    }
}

fn connector_for(t: ClientTransport) -> Result<Arc<dyn cc::connector::Connector>, PizziniError> {
    match t {
        #[cfg(feature = "arti")]
        ClientTransport::Tor => Ok(Arc::new(cc::connector::ArtiConnector)),
        #[cfg(not(feature = "arti"))]
        ClientTransport::Tor => Err(PizziniError::Unsupported),
        #[cfg(feature = "loopback-transport")]
        ClientTransport::Loopback => Ok(Arc::new(cc::connector::LoopbackConnector)),
        #[cfg(not(feature = "loopback-transport"))]
        ClientTransport::Loopback => Err(PizziniError::Unsupported),
    }
}

impl PizziniMessenger {
    fn build(
        store: Arc<PizziniStore>,
        options: ClientOptions,
        persister: Arc<dyn Persister>,
        listener: Arc<dyn MessengerListener>,
        flush: Option<Arc<pizzini_storage::Store>>,
    ) -> Result<Arc<Self>, PizziniError> {
        let (peer_id, verify_key) = {
            let g = store.lock()?;
            (g.identity_public_bytes(), g.delivery_token_verify_key_bytes()?)
        };
        let relays: Vec<cc::fleet::RelayDescriptor> = if options.relays.is_empty() {
            cc::trusted_relays()
        } else {
            options.relays.iter().map(|r: &RelayDescriptorRecord| cc::fleet::RelayDescriptor::new(&r.label, &r.host, r.port)).collect()
        };
        let t = &options.timing;
        let timing = Timing {
            cover_interval: Duration::from_millis(t.cover_interval_ms),
            dial_budget: Duration::from_millis(t.dial_budget_ms),
            dial_retries: t.dial_retries,
            dial_retry_delay: Duration::from_millis(t.dial_retry_delay_ms),
            backoff_floor: Duration::from_millis(t.backoff_floor_ms),
            backoff_ceiling: Duration::from_millis(t.backoff_ceiling_ms),
            send_timeout: Duration::from_millis(t.send_timeout_ms),
        };
        let connector = connector_for(options.transport)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("pizzini-messenger")
            .enable_all()
            .build()
            .map_err(|_| PizziniError::Internal)?;
        let handle = runtime.handle().clone();
        let guard = runtime.enter();
        let signer = Arc::new(StoreSigner::new(store.inner.clone()));
        let (client, events) = Client::new(ClientConfig {
            peer_id,
            verify_key,
            device_id: options.device_id,
            hello_version: options.hello_version,
            signer,
            relays,
            connector,
            timing,
            event_capacity: ClientConfig::DEFAULT_EVENT_CAPACITY,
        })
        .map_err(|e| invalid(&format!("client configuration rejected: {e:?}")))?;
        let client = Arc::new(client);
        let (messenger, mut out) = Messenger::start(client.clone(), events, store.inner.clone(), persister, MessengerConfig::default())
            .map_err(messenger_error)?;
        let flusher = messenger.clone();
        let pump = handle.spawn(async move {
            while let Some(ev) = out.recv().await {
                let l = listener.clone();
                let rec = event_record(ev);
                let f = flusher.clone();
                let has_store = flush.is_some();
                // With a store, whatever changed is committed before the host hears of the event (rows before the ACK).
                let _ = tokio::task::spawn_blocking(move || {
                    if has_store {
                        // A failed commit is not hidden: `flush_state` records it, the core sends `StorageHealth` and saves
                        // again on its walk. The event still goes out, so nothing the person has not seen is held back.
                        let _saved = f.flush_state();
                    }
                    l.on_event(rec)
                })
                .await;
            }
        });
        drop(guard);
        Ok(Arc::new(Self { runtime: Mutex::new(Some(runtime)), handle, client, messenger, pump: Mutex::new(Some(pump)) }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cc::group::ActionRefusal;

    /// A save that fails reaches the host as its own event, with the state it announces.
    #[test]
    fn a_storage_health_change_reaches_the_host() {
        assert!(matches!(event_record(MessengerEvent::StorageHealth { failing: true }), MessengerEventRecord::StorageHealth { failing: true }));
        assert!(matches!(event_record(MessengerEvent::StorageHealth { failing: false }), MessengerEventRecord::StorageHealth { failing: false }));
    }

    /// The two seniority refusals reach the host as text with their name in it, like every other group refusal.
    #[test]
    fn the_seniority_refusals_reach_the_host_as_text() {
        for refusal in [ActionRefusal::TargetOutranksYou, ActionRefusal::CannotPromoteOlder] {
            let name = format!("{refusal:?}");
            let shown = messenger_error(MessengerError::GroupRefused(name.clone())).to_string();
            assert_eq!(shown, format!("invalid argument: group action refused: {name}"));
        }
    }
}
