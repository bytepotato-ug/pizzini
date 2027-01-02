//! The one to one messaging path on top of `Client` and `DeviceStore`: first contact (bundle request with
//! hashcash, sealed sender), text both ways, ACK after the app confirmed persistence, delivery token chains,
//! the outbox walk, session refresh, decoy answers.
//!
//! This is the protocol half of `ChatStore.swift` (the UI half stays in the apps). Every rule that is copied
//! cites the Swift line it comes from; the pure parts (token chains, refresh limits, outbox, ledger, codecs) live
//! in their own modules and are replayed against recorded Swift output by `tests/client_vectors.rs`. What this
//! file adds is the choreography, which `tests/messenger_e2e.rs` runs between two clients and a real relay.
//!
//! What it does not do yet (docs/ANDROID.md 3.4): groups, attachments, message actions beyond decoding them
//! (stage 2), linked devices (stage 4: an envelope from device other than 1, or from our own identity, is
//! dropped), storage (stage 3: the host persists the snapshots and the state this hands out).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use pizzini_crypto_core::{extract_bundle_verify_key, DeviceStore, SealReceiveError};
use tokio::sync::mpsc;

mod announce;
mod devices;
mod files;
mod groups;
mod issue;
mod message_actions;
mod siblings;
mod storage_health;

pub use devices::{bundle_device, default_device_name, PreparedLinking, RemovedReason};
pub use files::SentFile;
pub use groups::GroupSend;
pub use message_actions::ReadReceiptsMode;

use crate::actions::{ActionTracker, ChatLog, Row};
use crate::attachment::{MemoryChunkStore, Reassembler};
use crate::client::{Client, Event, HelloSigner, LinkState};
use crate::group::ChatGroup;
use crate::ledger::Ledger;
use crate::state::{Logs, StateSink, StateView, Tracked};
use crate::envelope::{decode_inner, Inner, InnerKind, Rejection};
use crate::fleet::{RelayOutcome, SendVerdict};
use crate::outbox::{AckVerdict, MessageId, Outbox, OutboxEntry, Status};
use crate::refresh::{BundleDecision, Start as RefreshStart, SessionRefresher};
use crate::token::{self, Chain, Token};
use crate::wire::Incoming;

/// The shortest time between two [`MessengerEvent::ClockCheck`], in seconds.
const CLOCK_CHECK_EVERY_SECS: f64 = 24.0 * 60.0 * 60.0;

/// Whether another [`MessengerEvent::ClockCheck`] is due. A clock set back since the last one does not keep it quiet.
fn clock_check_due(last: Option<f64>, now: f64) -> bool {
    !last.is_some_and(|at| now >= at && now - at < CLOCK_CHECK_EVERY_SECS)
}

/// Seconds since 1970. A test substitutes its own.
pub type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;

/// The text of a pairing code starts with this, then 64 hex digits of the secret, a colon and a contact card.
pub const REPAIR_PREFIX: &str = "pizzini-repair1:";

/// `(secret, card)` of a pairing code, or `None` for any other text.
pub fn parse_repair_code(text: &str) -> Option<([u8; 32], crate::card::ContactCard)> {
    let rest = text.trim().strip_prefix(REPAIR_PREFIX)?;
    let (hex, card) = rest.split_once(':')?;
    if hex.len() != 64 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut secret = [0u8; 32];
    for (i, b) in secret.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some((secret, crate::card::ContactCard::validate(card).ok()?))
}

pub fn system_clock() -> Clock {
    Arc::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0))
}

/// Per contact message timer default: 1 day (Models.swift:324-330, ChatStore.swift:3211 `defaultTTLSeconds`).
pub const DEFAULT_TTL_SECONDS: u32 = 24 * 60 * 60;
/// 6 h between bundle answers for one requester, and between bundle coupled chain serves (Models.swift:387).
pub const CHAIN_SERVE_COOLDOWN: f64 = 6.0 * 60.0 * 60.0;
/// Lifetime of a chain refresh request frame (30 min, Models.swift:400). How often a request is served is
/// [`crate::chain_refresh`], not this.
pub const CHAIN_REFRESH_COOLDOWN: f64 = 30.0 * 60.0;
/// A consumer asks for a new chain at most once an hour per contact (ChatStore.swift:2987).
pub const CHAIN_ROTATION_REQUEST_COOLDOWN: f64 = 60.0 * 60.0;
/// Cooldown for asking a contact to replace a version 0 chain that is nowhere near used up. Longer than the hour of
/// the 80 percent case: a peer that still issues version 0 answers with version 0 again, so the ask repeats once a day.
pub const LEGACY_CHAIN_ROTATION_COOLDOWN: f64 = 24.0 * 60.0 * 60.0;
/// Texts held per contact while a chain is missing (ChatStore.swift:2972).
pub const MAX_PENDING_SENDS_PER_CONTACT: usize = 16;
/// A decoy for an unknown requester: 6 h per peer, one a minute overall, exactly the length of a real answer to that
/// requester (`DeviceStore::bundle_length_for`: 1867 bytes, 1933 with the device proof) after 900 to 1100 ms
/// (ChatStore.swift:2284-2316, 2353-2392).
pub const DECOY_PER_PEER_COOLDOWN: f64 = 6.0 * 60.0 * 60.0;
pub const DECOY_AGGREGATE_PER_MINUTE: usize = 1;

/// Saves the store snapshot. `true` only when it is durably saved: nothing encrypted goes on the wire unless it was
/// (ChatStore.swift `persistSession`, :4434; PROTOCOL 6.5).
pub trait Persister: Send + Sync + 'static {
    fn persist(&self, snapshot: &[u8]) -> bool;
}

/// The HELLO signer on top of a `DeviceStore`: a signature borrows the keys for one call, no key is copied.
pub struct StoreSigner {
    pub store: Arc<Mutex<DeviceStore>>,
    pub list: Mutex<Vec<u8>>,
}

impl StoreSigner {
    pub fn new(store: Arc<Mutex<DeviceStore>>) -> Self {
        Self { store, list: Mutex::new(Vec::new()) }
    }
}

impl HelloSigner for StoreSigner {
    fn sign_identity(&self, message: &[u8]) -> Option<Vec<u8>> {
        use rand::TryRngCore as _;
        let kp = self.store.lock().ok()?.local_identity_keypair();
        let mut rng = rand::rngs::OsRng.unwrap_err();
        Some(kp.private_key().calculate_signature(message, &mut rng).ok()?.to_vec())
    }
    fn device_public(&self) -> Option<Vec<u8>> {
        Some(self.store.lock().ok()?.device_public_bytes())
    }
    fn device_list(&self) -> Vec<u8> {
        // The newest own list the store holds (it follows every list this install published or adopted); the `list` field
        // is only the fallback of a host that sets one by hand.
        if let Ok(s) = self.store.lock() {
            let own = s.identity_public_bytes();
            if let Some(l) = s.peer_list(&own) {
                return l.wire.clone();
            }
        }
        self.list.lock().map(|l| l.clone()).unwrap_or_default()
    }
    fn sign_device(&self, message: &[u8]) -> Option<Vec<u8>> {
        self.store.lock().ok()?.device_sign(message).ok()
    }
    fn pq_certificate(&self) -> Option<Vec<u8>> {
        self.store.lock().ok()?.pq_certificate()
    }
    fn sign_pq(&self, message: &[u8]) -> Option<Vec<u8>> {
        self.store.lock().ok()?.pq_sign_relay_hello(message)
    }
}

#[derive(Clone)]
pub struct MessengerConfig {
    pub clock: Clock,
    /// How often the outbox walk runs (`scheduleRetryTimer`, ChatStore.swift:1675: 30 s). `None`: only `tick()`.
    pub tick_interval: Option<Duration>,
    pub event_capacity: usize,
    /// Wait before a decoy goes out, uniformly in `[min, max]`.
    pub decoy_delay: (Duration, Duration),
    pub chain_length: u32,
    /// Each leg of a group send waits a random time in `[0, cap]` (ChatStoreGroups.swift:713, 25 s) so a relay cannot
    /// read the group size from a burst. Tests use zero.
    pub group_fanout_jitter_cap: Duration,
    /// Off (`None`) for every app. A public service that has no contact list to protect (the review contact,
    /// docs/REVIEW-CONTACT.md) turns it on: a BUNDLE_REQUEST from an identity we do not know then makes it a contact
    /// instead of drawing a decoy. See [`AcceptUnknown`] for the limits.
    pub accept_unknown: Option<AcceptUnknown>,
}

/// The policy of a messenger that takes first contacts from anyone (docs/REVIEW-CONTACT.md 4). It changes ONE decision, the
/// answer to a BUNDLE_REQUEST of an unknown identity; the session, the pair key and the post-quantum identity checks run
/// exactly as for a contact that was added from a card. The requester still paid the relay's hashcash to get here.
#[derive(Debug, Clone)]
pub struct AcceptUnknown {
    /// No new contact once the table holds this many (the host frees room by deleting idle ones); the request then gets the
    /// ordinary decoy.
    pub max_contacts: usize,
    /// At most this many new contacts per hour; the rest get the decoy.
    pub per_hour: usize,
    /// Replaces the 6 hour wait between two bundle answers for the same contact: a reviewer who removed the contact and added
    /// it again must not wait six hours.
    pub serve_cooldown_secs: f64,
}

impl Default for AcceptUnknown {
    fn default() -> Self {
        Self { max_contacts: 300, per_hour: 30, serve_cooldown_secs: 60.0 }
    }
}

impl Default for MessengerConfig {
    fn default() -> Self {
        Self {
            clock: system_clock(),
            tick_interval: Some(Duration::from_secs(30)),
            event_capacity: 256,
            decoy_delay: (Duration::from_millis(900), Duration::from_millis(1100)),
            chain_length: token::DEFAULT_LENGTH,
            group_fanout_jitter_cap: Duration::from_secs(25),
            accept_unknown: None,
        }
    }
}

/// Whether `add_contact_with_card` made a new contact or met an existing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddKind {
    Added,
    AlreadyPaired,
}

/// The result of `add_contact_with_card`. `pq_pin_replaced`: a scan in person put another post-quantum fingerprint in
/// place of the pinned one, so the safety number changed and an earlier comparison no longer holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddOutcome {
    pub kind: AddKind,
    pub pq_pin_replaced: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessengerError {
    /// Not a 33 byte identity starting with 0x05, or our own identity.
    BadIdentity,
    Blocked,
    UnknownContact,
    /// Text empty after trimming (ChatStore.swift:2424).
    Empty,
    /// No relay is connected (ChatStore.swift:2433).
    NoRelayReady,
    /// "Session not established yet" (ChatStore.swift:2437-2442).
    NotEstablished,
    /// 16 texts already wait for a chain (ChatStore.swift:3099-3107).
    QueueFull,
    /// Encrypting failed.
    Crypto(String),
    /// The ratchet state could not be saved; nothing was sent.
    PersistFailed,
    Lock,
    UnknownReceipt,
    /// The contact has no delivery token chain (yet), or it is spent: nothing was sent.
    NoChain,
    UnknownGroup,
    /// A group rule or guard said no (text of the refusal; no user content).
    GroupRefused(String),
    /// The local rules refuse the message action ("Couldn't change this message", ChatStore+MessageActions.swift:206).
    ActionRefused,
    /// An attachment problem (blocked type, too large, chain too short for all chunks, store failure).
    Attachment(String),
}

/// What a send did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendOutcome {
    /// Sealed, in the outbox. `relayed` is whether at least one relay took the bytes.
    Sent { message_id: MessageId, relayed: bool },
    /// No chain yet: the text waits and a bundle request is on its way (ChatStore.swift:3096-3123).
    Queued,
}

#[derive(Debug, Clone, PartialEq)]
pub enum MessengerEvent {
    /// A message from a contact. Persist it, then `confirm_received(receipt)`: the ACK goes out only then.
    /// `needs_ack` is false for kinds that are never acknowledged (PROTOCOL 11.3).
    /// `device` is the sender's device the message came from: an ACK sent later (`send_ack`) goes back to it.
    Received { receipt: u64, from: Vec<u8>, device: u8, message_id: MessageId, inner: Inner, sealed_size: usize, needs_ack: bool },
    /// An envelope that is no known kind (empty or unknown byte): the app shows "Received an unknown envelope".
    UnknownEnvelope { from: Vec<u8>, kind: Option<u8> },
    /// A known kind whose body failed the codec; nothing changed, and message actions are acknowledged anyway.
    Rejected { from: Vec<u8>, rejection: Rejection },
    /// The peer's ACK arrived (the row turns to delivered).
    Delivered { peer: Vec<u8>, message_id: MessageId },
    /// An own message ran past its TTL without ACK.
    Failed { message_id: MessageId },
    /// A message went through a relay (first time).
    Relayed { message_id: MessageId },
    SessionEstablished { peer: Vec<u8> },
    /// A refresh happened (we sent one, or the peer's arrived). `show_row`: the system row may be shown now.
    SessionRenewed { peer: Vec<u8>, show_row: bool },
    /// A PreKey message would have replaced the acknowledged session with `peer`'s `device` and was held back
    /// (PROTOCOL 11.8, "Session replacement"): the old session stays in force. `show_row`: tell the user now (a system
    /// row: the contact started a new secure session, verify the safety number). The app then offers
    /// `accept_session_replacement` or `discard_held_session_replacement`.
    SessionReplacementHeld { peer: Vec<u8>, device: u8, show_row: bool },
    /// A bundle from `peer`, a contact that proved it holds the pair key (PROTOCOL 11.10), carried no valid bundle tag and was
    /// refused; nothing changed. The contact either lost its pair key (a reinstall, an old backup) or someone is serving
    /// bundles in its name. `show_row`: tell the user now; the app offers `pair_again` after an in person QR scan.
    PairAuthRefused { peer: Vec<u8>, show_row: bool },
    /// A bundle, or a certificate delivered inside a session, from `peer` did not match the post-quantum identity we pinned
    /// (its card, or the first certificate it showed), or a contact that showed one sent none (PROTOCOL 11.11). Nothing
    /// changed. The contact lost or replaced its post-quantum key, or someone holds its identity key without it.
    /// `show_row`: tell the user now; only scanning the contact's card again in person clears it.
    PqAuthRefused { peer: Vec<u8>, show_row: bool },
    /// The peer's chain seed is installed: we can send.
    ChainInstalled { peer: Vec<u8> },
    /// A text that waited for a chain went out (or failed).
    QueuedSent { peer: Vec<u8>, outcome: Result<SendOutcome, MessengerError> },
    /// The contact table, outbox or refresh log changed: save `export_state`.
    StateChanged,
    /// Saving the state failed (`failing: true`) or works again (`false`). One event per change, never one per attempt. While
    /// it fails, what was received is still shown but is only in memory, and the host tells the person (a full disk, a locked
    /// database). The core saves again by itself; nothing for the host to retry.
    StorageHealth { failing: bool },
    /// Something inside the messenger failed and was dropped (a panic, caught in builds that unwind). With `poisoned` the
    /// state in memory may be half updated.
    InternalError { poisoned: bool },
    /// A message of `peer` was refused because its certificate expired long ago: the host asks the user to check the
    /// device's clock. At most one per [`CLOCK_CHECK_EVERY_SECS`], not one per message.
    ClockCheck { peer: Vec<u8> },
    /// A line for the host's diagnostic log (no key material, no content).
    Diag(String),
    /// The answer to `PizziniClient::request_status` on one relay link.
    RelayStatus { relay: String, status: crate::wire::RelayStatus },
    /// A relay refused this account's HELLO because it remembers a different post-quantum identity for it (PROTOCOL
    /// 7.14.5a). `reason` is 1 (another `Q_id` is pinned), 2 (a HELLO without `Q_id` for a pinned account) or 3 (the relay's
    /// table is full); `days` is how long until the relay forgets the pinned identity if it stops connecting (0 unknown).
    /// Other relays may still work. The link waits an hour before it tries again.
    RelayPqRefused { relay: String, reason: u8, days: u8 },
    /// A row was added to the log of `scope` (contact identity or group id): text, reply, or a finished attachment.
    /// Persist the log (`rows`), then `confirm_received` for the receipt of a 1:1 message.
    RowAdded { scope: Vec<u8>, row_id: String },
    /// A received message action changed the log of `scope` (or was ignored: `result.outcome`).
    ActionApplied { scope: Vec<u8>, author: Vec<u8>, result: crate::actions::ActionResult },
    /// A group invitation arrived (a Create or a bootstrap); accept or decline it.
    GroupInvitation { group_id: [u8; 16], operator: Vec<u8> },
    /// A group changed (op applied, member chain installed, accepted, renamed): save `group(id)`.
    GroupChanged { group_id: [u8; 16] },
    /// A group was removed from this device (declined, left).
    GroupRemoved { group_id: [u8; 16] },
    /// This device asked device 1 to sign a group operation (PROTOCOL 13.9) and waits for it: the host shows the change as
    /// pending. [`MessengerEvent::GroupOpSettled`] ends it.
    GroupOpRequested { group_id: [u8; 16], request_id: [u8; 16] },
    /// A pending request ended: `done` when the operation arrived (device 1 signed it), else it ran out of time (7 days).
    GroupOpSettled { group_id: [u8; 16], request_id: [u8; 16], done: bool },
    /// An admin resynchronised this group (a signed snapshot, 13.5): save `group(id)`; `from` is the admin.
    GroupResynced { group_id: [u8; 16], from: Vec<u8> },
    /// A system line for the conversation of `scope` (the host shows it as a system row).
    System { scope: Vec<u8>, text: String },
    /// A peer's read receipt covered own rows of `scope` (1:1) or legs of group messages.
    ReadReceipt { peer: Vec<u8> },
    /// A transfer finished. `row_id` is the new row, `None` when a tombstone dropped it (the host erases the bytes).
    AttachmentComplete { scope: Vec<u8>, from: Vec<u8>, row_id: Option<String>, completion: Box<crate::attachment::Completion> },
    /// The newest device list of `owner` (a contact, or our own identity) was adopted and named these changes (stage 4).
    DeviceListChanged { owner: Vec<u8>, added: Vec<u8>, removed: Vec<u8> },
    /// This device was removed from the account (or a link was never confirmed): the host erases it (the same cryptographic
    /// erasure as the duress wipe, for this device only). Device 1 is never erased by a list.
    DeviceRemovedSelf { reason: RemovedReason },
    /// The session and delivery chain toward one device of `peer` (a contact or our own identity) are ready.
    DeviceChannelReady { peer: Vec<u8>, device: u8 },
    /// Another device of ours read `scope` up to `up_to` (readSync); the host moves its "last seen" mark.
    ReadSynced { scope: Vec<u8>, up_to: Option<Vec<u8>>, at_millis: u64 },
    /// A change another device of ours made was applied (accountSync). Fields the core does not model (verified, muted at)
    /// are for the host.
    AccountSynced { change: crate::envelope::AccountChange },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Contact {
    pub identity: Vec<u8>,
    pub blocked: bool,
    pub session_established: bool,
    /// Tokens for frames we send TO this contact; they minted it and registered the root with the relays.
    pub outbound_chain: Option<Chain>,
    pub peer_verify_key: Option<Vec<u8>>,
    pub last_bundle_served_at: Option<f64>,
    pub last_chain_served_at: Option<f64>,
    pub ttl_seconds: u32,
    /// The name shown for the contact; it goes into a group Create or AddMember (ChatStoreGroups.swift:114-119).
    pub display_name: String,
    pub read_receipts: message_actions::ReadReceiptsMode,
}

impl Contact {
    fn new(identity: Vec<u8>) -> Self {
        Self {
            identity,
            blocked: false,
            session_established: false,
            outbound_chain: None,
            peer_verify_key: None,
            last_bundle_served_at: None,
            last_chain_served_at: None,
            ttl_seconds: DEFAULT_TTL_SECONDS,
            display_name: String::new(),
            read_receipts: message_actions::ReadReceiptsMode::FollowDefault,
        }
    }
}

/// What marks an outbox entry beyond the sealed bytes: the chunk of an attachment, the group message a leg belongs to.
#[derive(Debug, Clone, Default)]
pub(crate) struct Extra {
    pub attachment: Option<(Vec<u8>, u32, u32)>,
    pub group_message_id: Option<Vec<u8>>,
}

/// A sealed message that is in the outbox and waits for the wire.
pub(crate) struct Leg {
    pub id: MessageId,
    pub peer: Vec<u8>,
    pub sealed: Vec<u8>,
    pub tok: Token,
    pub ttl: u32,
    pub sent_at: f64,
}

struct Receipt {
    from: Vec<u8>,
    message_id: MessageId,
    /// The device of `from` the message came from: the ACK goes back to that device.
    device: u8,
}

struct State {
    contacts: HashMap<Vec<u8>, Contact>,
    outbox: Outbox,
    refresher: SessionRefresher,
    pending_sends: HashMap<Vec<u8>, Vec<String>>,
    rotation_requested_at: HashMap<Vec<u8>, f64>,
    /// Per contact, when we last served a chain on its refresh request ([`crate::chain_refresh`]); persisted.
    chain_refresh_served: HashMap<Vec<u8>, Vec<f64>>,
    /// (contact, device) pairs that were unblocked and still wait for a new chain. In memory only: after a restart the
    /// register of issued chains says the same (revoked rows and no active one).
    chains_owed: HashSet<(Vec<u8>, u8)>,
    /// When the last [`MessengerEvent::ClockCheck`] went out.
    clock_check_at: Option<f64>,
    /// The chains this device issued to its contacts ([`crate::issued`]); persisted, never part of a backup.
    issued: Vec<crate::issued::IssuedChain>,
    /// Per relay: when the issued chains were last announced on a connection, and the connection they belong to (memory only).
    announcer: announce::Announcer,
    decoy_last: HashMap<Vec<u8>, f64>,
    decoy_recent: Vec<f64>,
    receipts: HashMap<u64, Receipt>,
    next_receipt: u64,
    /// Groups of this device (ChatStore `state.groups`). The host persists them through `groups()` / `import_group`.
    groups: Tracked<Vec<ChatGroup>>,
    /// The message log per conversation: the 1:1 chat with a contact (key: 33 byte identity) or a group (16 byte id).
    logs: Logs,
    ledger: Tracked<Ledger>,
    tracker: ActionTracker,
    /// One reassembler for 1:1 chunks and one for group chunks, as in Swift (ChatStore.swift:467-470).
    reassembler: Reassembler<MemoryChunkStore>,
    group_reassembler: Reassembler<MemoryChunkStore>,
    /// `(sender, attachment id)` to the group it started in (`groupAttachmentRouting`, ChatStoreGroups.swift:1294).
    group_routing: HashMap<(Vec<u8>, [u8; 16]), [u8; 16]>,
    /// `state.defaultReadReceiptsEnabled`, off by default (Models.swift:735).
    default_read_receipts: bool,
    /// Runtime copy of `MessengerConfig::group_fanout_jitter_cap`.
    jitter_cap: Duration,
    /// Linked devices (stage 4): the directory, the timers and the channels.
    dev: devices::DeviceRuntime,
    /// Frames the session replacement guard refused, per contact device (in memory).
    held_replacements: crate::replacement::HeldReplacements,
    /// Group operations a device other than 1 asked device 1 to sign, and the requests device 1 already served (memory only).
    group_requests: groups::GroupRequests,
    /// `(contact, when)` of bundles refused for lack of the pair tag, in memory, newest per contact.
    pair_refusals: Vec<(Vec<u8>, f64)>,
    /// `(contact, requesting device)` we answered with a bundle that carried no post-quantum proof because the contact had not
    /// announced one yet; answered again, without the 6 hour cooldown, once it does (PROTOCOL 11.11). Not persisted.
    served_plain: Vec<(Vec<u8>, u8)>,
    /// `(contact, when)` of the last pairing in person: for ten minutes a late untagged PreKey message of that contact (one it
    /// sent before the scan) is dropped quietly instead of raising the banner again.
    repaired_at: Vec<(Vec<u8>, f64)>,
    /// When the unknown requesters were accepted that [`AcceptUnknown`] let in during the last hour (memory only).
    accepted_recent: Vec<f64>,
}

struct Inner_ {
    /// Serialises the passes that serve chains owed after an unblock.
    owed_pass: tokio::sync::Mutex<()>,
    client: Arc<Client>,
    store: Arc<Mutex<DeviceStore>>,
    persister: Arc<dyn Persister>,
    /// A storage layer (stage 3). With a sink, the ratchet snapshot and the messenger state are committed together.
    sink: Mutex<Option<Arc<dyn StateSink>>>,
    /// The last save failed (see `storage_health.rs`).
    storage_failing: AtomicBool,
    /// What the host was last told with `StorageHealth`.
    storage_reported: AtomicBool,
    /// When a failed save was last tried again by the maintenance walk.
    storage_retry_at: Mutex<f64>,
    cfg: MessengerConfig,
    own: Vec<u8>,
    state: Mutex<State>,
    events: mpsc::Sender<MessengerEvent>,
    /// Tokens reach the relay in the order they were minted (`ship_order`).
    ship: crate::ship_order::ShipOrder,
    /// Redials we started ourselves that have no connected relay yet (`rebuild_relay_connections`).
    redials: std::sync::atomic::AtomicUsize,
}

/// Cheap to clone.
#[derive(Clone)]
pub struct Messenger(Arc<Inner_>);

fn rand_bytes<const N: usize>() -> [u8; N] {
    use rand::TryRngCore as _;
    let mut b = [0u8; N];
    let mut rng = rand::rngs::OsRng.unwrap_err();
    rand::RngCore::fill_bytes(&mut rng, &mut b);
    b
}

fn is_identity(b: &[u8]) -> bool {
    b.len() == 33 && b[0] == 0x05
}

impl Messenger {
    /// Start the pump over the client's events and, if configured, the outbox walk. Runs inside a tokio runtime.
    /// The client must have been created with the receiver this takes.
    pub fn start(
        client: Arc<Client>,
        events_in: mpsc::Receiver<Event>,
        store: Arc<Mutex<DeviceStore>>,
        persister: Arc<dyn Persister>,
        mut cfg: MessengerConfig,
    ) -> Result<(Messenger, mpsc::Receiver<MessengerEvent>), MessengerError> {
        // A longer chain could never be minted (`mint_chain` refuses it) and would stop every send.
        cfg.chain_length = cfg.chain_length.min(token::MAX_CHAIN_LENGTH);
        let own = store.lock().map_err(|_| MessengerError::Lock)?.identity_public_bytes();
        let (etx, erx) = mpsc::channel(cfg.event_capacity.max(1));
        let tick_interval = cfg.tick_interval;
        let jitter0 = cfg.group_fanout_jitter_cap;
        let m = Messenger(Arc::new(Inner_ {
            ship: Default::default(),
            redials: Default::default(),
            owed_pass: Default::default(),
            client,
            store,
            persister,
            sink: Mutex::new(None),
            storage_failing: AtomicBool::new(false),
            storage_reported: AtomicBool::new(false),
            storage_retry_at: Mutex::new(0.0),
            cfg,
            own,
            state: Mutex::new(State {
                contacts: HashMap::new(),
                outbox: Outbox::new(),
                refresher: SessionRefresher::new(),
                pending_sends: HashMap::new(),
                rotation_requested_at: HashMap::new(),
                chain_refresh_served: HashMap::new(),
                chains_owed: HashSet::new(),
                clock_check_at: None,
                issued: Vec::new(),
                announcer: announce::Announcer::default(),
                decoy_last: HashMap::new(),
                decoy_recent: Vec::new(),
                receipts: HashMap::new(),
                next_receipt: 1,
                groups: Tracked::default(),
                logs: Logs::default(),
                ledger: Tracked::default(),
                tracker: ActionTracker::new(),
                reassembler: Reassembler::default(),
                group_reassembler: Reassembler::default(),
                group_routing: HashMap::new(),
                default_read_receipts: false,
                jitter_cap: jitter0,
                dev: devices::DeviceRuntime::new(),
                held_replacements: crate::replacement::HeldReplacements::default(),
                group_requests: groups::GroupRequests::default(),
                pair_refusals: Vec::new(),
                served_plain: Vec::new(),
                repaired_at: Vec::new(),
                accepted_recent: Vec::new(),
            }),
            events: etx,
        }));
        {
            // Frames the guard held before the last stop (kept in the store snapshot).
            let blob = m.0.store.lock().map(|s| s.held_replacements().to_vec()).unwrap_or_default();
            m.st().held_replacements = crate::replacement::HeldReplacements::decode(&blob);
        }
        {
            // A linked device knows its own id from the store; the rows of the device list screen follow the lists.
            let local = m.local_device();
            if local != 1 {
                m.st().dev.dir.own_devices = vec![crate::devices::OwnDevice { id: local, name: default_device_name(local), added_at: m.now(), is_local: true }];
            }
            m.apply_hello_version();
        }
        let pump = m.clone();
        let mut events_in = events_in;
        tokio::spawn(async move {
            // One event at a time, in order: the ratchet is order sensitive.
            // Each event in a task of its own, so that a panic drops that event only (unwinding builds).
            while let Some(ev) = events_in.recv().await {
                let one = pump.clone();
                if tokio::spawn(async move { one.on_event(ev).await }).await.is_err_and(|e| e.is_panic()) {
                    pump.report_panic("an event").await;
                }
            }
        });
        if let Some(every) = tick_interval {
            let t = m.clone();
            tokio::spawn(async move {
                let mut iv = tokio::time::interval(every);
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    iv.tick().await;
                    let one = t.clone();
                    if tokio::spawn(async move { one.tick().await }).await.is_err_and(|e| e.is_panic()) {
                        t.report_panic("the maintenance walk").await;
                    }
                }
            });
        }
        Ok((m, erx))
    }

    // ───── helpers ─────────────────────────────────────────────────────

    fn now(&self) -> f64 {
        (self.0.cfg.clock)()
    }

    /// A task of the messenger panicked and was dropped. The host tells the person; `poisoned` says the panic left the
    /// messenger's state mid update, so only a restart of the app brings back a consistent one.
    async fn report_panic(&self, what: &str) {
        let poisoned = self.0.state.is_poisoned();
        self.diag(format!("internal error in {what}, dropped (state poisoned: {poisoned})"));
        self.emit(MessengerEvent::InternalError { poisoned }).await;
    }

    /// Tell the host to have the clock checked, at most once per [`CLOCK_CHECK_EVERY_SECS`].
    async fn note_clock_check(&self, peer: Vec<u8>) {
        let now = self.now();
        {
            let mut st = self.st();
            if !clock_check_due(st.clock_check_at, now) {
                return;
            }
            st.clock_check_at = Some(now);
        }
        self.emit(MessengerEvent::ClockCheck { peer }).await;
    }

    fn st(&self) -> MutexGuard<'_, State> {
        // A poisoned lock means a panic mid update; the unwinding builds restart the link, the data stays usable.
        self.0.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn emit(&self, ev: MessengerEvent) {
        let _ = self.0.events.send(ev).await;
    }

    fn changed(&self) {
        let _ = self.0.events.try_send(MessengerEvent::StateChanged);
    }

    fn diag(&self, s: impl Into<String>) {
        let _ = self.0.events.try_send(MessengerEvent::Diag(s.into()));
    }

    fn persist(&self) -> bool {
        let snap = match self.0.store.lock() {
            Ok(mut s) => s.serialize(),
            Err(_) => return false,
        };
        let snap = match snap {
            Ok(b) => b,
            Err(_) => return false,
        };
        match self.sink() {
            // One transaction for the ratchet and every other change made so far (`commit_to` records the outcome).
            Some(sink) => self.commit_to(&sink, Some(&snap)),
            None => {
                let ok = self.0.persister.persist(&snap);
                self.note_storage(ok);
                ok
            }
        }
    }

    fn sink(&self) -> Option<Arc<dyn StateSink>> {
        self.0.sink.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Hand the changes to the sink; if it fails, everything taken is unsaved again.
    fn commit_to(&self, sink: &Arc<dyn StateSink>, snapshot: Option<&[u8]>) -> bool {
        let view = self.take_view();
        let ok = sink.commit(snapshot, &view);
        if !ok {
            self.requeue_view(&view);
        }
        self.note_storage(ok);
        ok
    }

    /// Attach a storage layer. From now on the ratchet snapshot goes to the sink (not to the `Persister`) together with
    /// the state, and [`Messenger::flush_state`] saves what changed without a ratchet.
    pub fn set_sink(&self, sink: Arc<dyn StateSink>) {
        *self.0.sink.lock().unwrap_or_else(|e| e.into_inner()) = Some(sink);
    }

    /// Save every change made since the last commit (no ratchet snapshot). `true` also when there is no sink.
    pub fn flush_state(&self) -> bool {
        match self.sink() {
            Some(sink) => self.commit_to(&sink, None),
            None => true,
        }
    }

    fn take_view(&self) -> StateView {
        let now_ms = (self.now() * 1000.0).round() as i64;
        let mut st = self.st();
        let mut contacts: Vec<Contact> = st.contacts.values().cloned().collect();
        contacts.sort_by(|a, b| a.identity.cmp(&b.identity));
        let groups = st.groups.take_dirty().then(|| st.groups.to_vec());
        let ledger = st.ledger.take_dirty().then(|| (*st.ledger).clone());
        // A deleted contact takes its serve history along.
        let known: std::collections::HashSet<Vec<u8>> = st.contacts.keys().cloned().collect();
        st.chain_refresh_served.retain(|k, _| known.contains(k));
        let mut chain_refresh_served: Vec<(Vec<u8>, Vec<f64>)> = st.chain_refresh_served.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        chain_refresh_served.sort_by(|a, b| a.0.cmp(&b.0));
        // Rows past their time leave with the next commit: the store deletes what the view no longer holds.
        crate::issued::sweep(&mut st.issued, now_ms);
        let mut issued = st.issued.clone();
        crate::issued::normalize(&mut issued);
        StateView {
            contacts,
            outbox: st.outbox.entries().cloned().collect(),
            refresh_log: st.refresher.export_log(),
            groups,
            logs: st.logs.take_changes(),
            ledger,
            devices: Some(st.dev.view()).filter(|v| !v.is_trivial()),
            chain_refresh_served,
            issued,
        }
    }

    fn requeue_view(&self, view: &StateView) {
        let mut st = self.st();
        if view.groups.is_some() {
            st.groups.mark_dirty();
        }
        if view.ledger.is_some() {
            st.ledger.mark_dirty();
        }
        st.logs.requeue(&view.logs);
    }

    /// Load what a store kept (after a start): the outbox entries and the refresh log. Contacts, groups, rows and the
    /// ledger come back through `import_contact`, `import_group`, `import_rows` and `import_ledger`. Nothing is sent and
    /// nothing counts as a change to save.
    pub fn import_outbox(&self, entries: Vec<OutboxEntry>) {
        let mut st = self.st();
        for e in entries {
            st.outbox.insert(e);
        }
    }

    /// Load the refresh serve times a store kept. Entries for identities that are not contacts are ignored.
    pub fn import_chain_refresh_served(&self, served: Vec<(Vec<u8>, Vec<f64>)>) {
        let mut st = self.st();
        for (identity, mut times) in served {
            if st.contacts.contains_key(&identity) {
                times.sort_by(f64::total_cmp);
                let excess = times.len().saturating_sub(crate::chain_refresh::MAX_SERVES);
                times.drain(..excess);
                st.chain_refresh_served.insert(identity, times);
            }
        }
    }

    /// Load the register of issued chains a store kept. Nothing is sent and nothing counts as a change to save.
    pub fn import_issued(&self, rows: Vec<crate::issued::IssuedChain>) {
        let mut st = self.st();
        for r in rows {
            crate::issued::issue(&mut st.issued, r);
        }
    }

    /// The register of issued chains as it stands now, ordered by chain id.
    pub fn issued_chains(&self) -> Vec<crate::issued::IssuedChain> {
        let mut rows = self.st().issued.clone();
        crate::issued::normalize(&mut rows);
        rows
    }

    /// Record a chain that was just minted for `owner_identity`'s device, before anything is sent (state active).
    pub fn issued_record(&self, chain: &crate::token::Chain, owner_identity: &[u8], owner_device: u8) {
        let now_ms = (self.now() * 1000.0).round() as i64;
        let mut st = self.st();
        crate::issued::sweep(&mut st.issued, now_ms);
        let row = crate::issued::IssuedChain::new(chain.chain_id, owner_identity.to_vec(), owner_device, chain.root, chain.length, chain.version, now_ms);
        crate::issued::issue(&mut st.issued, row);
    }

    /// The seed did not reach the contact: forget the row.
    pub fn issued_discard(&self, chain_id: &[u8; 16]) -> bool {
        crate::issued::discard(&mut self.st().issued, chain_id)
    }

    /// The seed of `keep` reached the contact: the other active chains of that contact and device are superseded.
    pub fn issued_supersede(&self, owner_identity: &[u8], owner_device: u8, keep: &[u8; 16]) -> crate::issued::Replaced {
        let now_ms = (self.now() * 1000.0).round() as i64;
        crate::issued::supersede(&mut self.st().issued, owner_identity, owner_device, keep, now_ms)
    }

    /// A contact was blocked or removed: revoke every chain issued to it. Returns the chains that changed.
    pub fn issued_revoke_contact(&self, owner_identity: &[u8]) -> Vec<[u8; 16]> {
        let now_ms = (self.now() * 1000.0).round() as i64;
        crate::issued::revoke_contact(&mut self.st().issued, owner_identity, now_ms)
    }

    /// One device was removed: revoke the chains issued to it. Returns the chains that changed.
    pub fn issued_revoke_device(&self, owner_identity: &[u8], owner_device: u8) -> Vec<[u8; 16]> {
        let now_ms = (self.now() * 1000.0).round() as i64;
        crate::issued::revoke_device(&mut self.st().issued, owner_identity, owner_device, now_ms)
    }

    pub fn import_refresh_log(&self, log: Vec<(Vec<u8>, crate::refresh::LogKind, f64)>) {
        self.st().refresher.import_log(log);
    }

    fn seal(&self, peer: &[u8], id: &MessageId, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut s = self.0.store.lock().map_err(|_| "store lock".to_string())?;
        s.seal_send(peer, id, plaintext).map_err(|e| format!("{e}"))
    }

    fn connected(&self) -> bool {
        self.0.client.links().iter().any(|l| l.state() == LinkState::Connected)
    }

    /// Like `connected`, but a redial we started ourselves gets the time to finish: the user did nothing wrong and is online.
    /// Without a redial of ours the answer comes at once.
    pub(crate) async fn connected_after_redial(&self) -> bool {
        while self.0.redials.load(std::sync::atomic::Ordering::Acquire) > 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.connected()
    }

    /// One token per relay: the same chain value under each relay's own chain id (PROTOCOL 8.4, ChatStore.swift:1627).
    /// Write a frame with its token: not before the tokens minted earlier for the same chain have been written (`ship_order`).
    pub(crate) async fn ship_send(&self, to: &[u8], device: u8, sealed: &[u8], ttl: u32, tok: &Token) -> crate::client::FanoutResult {
        let _turn = self.0.ship.turn(&(to.to_vec(), device), tok.index).await;
        self.0.client.fanout_send(to, device, sealed, ttl, &self.scoped(tok)).await
    }

    pub(crate) async fn ship_ack(&self, to: &[u8], device: u8, sealed: &[u8], ttl: u32, tok: &Token) -> crate::client::FanoutResult {
        let _turn = self.0.ship.turn(&(to.to_vec(), device), tok.index).await;
        self.0.client.fanout_ack(to, device, sealed, ttl, &self.scoped(tok)).await
    }

    fn scoped(&self, base: &Token) -> HashMap<String, Vec<u8>> {
        let mut m = HashMap::new();
        for l in self.0.client.links() {
            if let Ok(t) = token::relay_scoped_token(base, &l.delivery_token_namespace()) {
                m.insert(l.descriptor().host.clone(), token::encode_token(&t).to_vec());
            }
        }
        m
    }

    /// Pop the next token off the contact's outbound chain (`mintV2DeliveryToken`, ChatStore.swift:3150-3170).
    fn mint(&self, peer: &[u8]) -> Option<Token> {
        let mut st = self.st();
        let chain = st.contacts.get_mut(peer)?.outbound_chain.as_mut()?;
        let t = token::next_token(chain)?;
        self.0.ship.minted(&(peer.to_vec(), 1), t.index);
        drop(st);
        self.changed();
        Some(t)
    }

    /// `rollbackV2DeliveryToken` (ChatStore.swift:3185-3200).
    fn rollback(&self, peer: &[u8], minted: u32) {
        self.0.ship.released(&(peer.to_vec(), 1), minted);
        let mut st = self.st();
        if let Some(chain) = st.contacts.get_mut(peer).and_then(|c| c.outbound_chain.as_mut()) {
            token::rollback(chain, minted);
        }
    }

    fn is_blocked(&self, peer: &[u8]) -> bool {
        let st = self.st();
        st.contacts.get(peer).is_some_and(|c| c.blocked) || st.dev.blocked_unknown.contains(peer)
    }

    // ───── public API ──────────────────────────────────────────────────

    pub fn contacts(&self) -> Vec<Contact> {
        let mut v: Vec<Contact> = self.st().contacts.values().cloned().collect();
        v.sort_by(|a, b| a.identity.cmp(&b.identity));
        v
    }

    pub fn contact(&self, peer: &[u8]) -> Option<Contact> {
        self.st().contacts.get(peer).cloned()
    }

    /// Status of an own message.
    pub fn status(&self, id: &MessageId) -> Option<Status> {
        self.st().outbox.get(id).map(|e| e.status())
    }

    /// The rolled up delivery state of a group message (worst leg wins) and whether every leg is covered by a read
    /// receipt (`groupMessageStatus`, `groupMessageReadByAll`, Outbox.swift:531-554). `None` once no leg is in the outbox.
    pub fn group_message_status(&self, group_message_id: &[u8]) -> Option<(Status, bool)> {
        let st = self.st();
        st.outbox.group_message_status(group_message_id).map(|s| (s, st.outbox.group_message_read_by_all(group_message_id)))
    }

    /// The rolled up delivery state of a 1:1 attachment by its attachment id (`attachmentStatus`, Outbox.swift:517-523):
    /// failed, then pending, then relayed, then delivered over its chunks. `None` once no chunk is in the outbox.
    pub fn attachment_status(&self, attachment_id: &[u8]) -> Option<Status> {
        self.st().outbox.attachment_status(attachment_id)
    }

    pub fn outbox_entry(&self, id: &MessageId) -> Option<OutboxEntry> {
        self.st().outbox.get(id).cloned()
    }

    pub fn pending_text_count(&self, peer: &[u8]) -> usize {
        self.st().pending_sends.get(peer).map_or(0, Vec::len)
    }

    /// Add a contact (the card was scanned or pasted) and start the bundle request (ChatStore.swift `addContact`, PROTOCOL 4.3).
    /// An existing contact is treated as a retry of the bundle request.
    pub async fn add_contact(&self, identity: &[u8]) -> Result<(), MessengerError> {
        self.add_contact_with_pq(identity, None).await
    }

    /// `add_contact` for a card that was pasted (never replaces a pin), with the post-quantum fingerprint it carried.
    /// Hosts that know whether the card was scanned call `add_contact_with_card`.
    pub async fn add_contact_with_pq(&self, identity: &[u8], pq_fingerprint: Option<[u8; 32]>) -> Result<(), MessengerError> {
        self.add_contact_with_card(identity, pq_fingerprint, None, false).await.map(|_| ())
    }

    /// Add a contact from a card (`?q=` post-quantum fingerprint, `?l=` list key fingerprint, PROTOCOL 4.1 and 11.11).
    /// A new contact gets both pins before the bundle request goes out, so the answer is checked against them. For an
    /// existing contact only a card scanned in person (`in_person`) may replace the pins: a pasted text is whatever
    /// somebody sent the user, so it changes nothing and only repeats the bundle request.
    pub async fn add_contact_with_card(
        &self,
        identity: &[u8],
        pq_fingerprint: Option<[u8; 32]>,
        list_fingerprint: Option<[u8; 16]>,
        in_person: bool,
    ) -> Result<AddOutcome, MessengerError> {
        self.add_named_contact(identity, "", pq_fingerprint, list_fingerprint, in_person).await
    }

    /// `add_contact_with_card` with the name the user gave the contact. A new contact gets it, and our other devices learn
    /// the contact with it (`syncContactAdded`). An existing contact keeps its name and nothing is sent to them.
    pub async fn add_named_contact(
        &self,
        identity: &[u8],
        name: &str,
        pq_fingerprint: Option<[u8; 32]>,
        list_fingerprint: Option<[u8; 16]>,
        in_person: bool,
    ) -> Result<AddOutcome, MessengerError> {
        if !is_identity(identity) || identity == self.0.own.as_slice() {
            return Err(MessengerError::BadIdentity);
        }
        if self.is_blocked(identity) {
            return Err(MessengerError::Blocked);
        }
        let new = !self.st().contacts.contains_key(identity);
        let mut pq_pin_replaced = false;
        {
            let mut s = self.0.store.lock().map_err(|_| MessengerError::Lock)?;
            s.register_peer(identity);
            if new || in_person {
                if let Some(fp) = pq_fingerprint {
                    pq_pin_replaced = s.pq_fingerprint_of(identity).is_some_and(|old| old != fp);
                    s.pin_pq_fingerprint(identity, &fp);
                }
                if let Some(fp) = list_fingerprint {
                    s.pin_list_fingerprint(identity, &fp);
                }
            }
        }
        if new {
            self.st().contacts.entry(identity.to_vec()).or_insert_with(|| Contact::new(identity.to_vec()));
            if !name.trim().is_empty() {
                self.set_display_name(identity, name.trim());
            }
            if !self.persist() {
                return Err(MessengerError::PersistFailed);
            }
        }
        self.changed();
        self.request_bundle(identity).await;
        if new {
            self.sync_contact_added(identity, in_person).await;
        }
        Ok(AddOutcome { kind: if new { AddKind::Added } else { AddKind::AlreadyPaired }, pq_pin_replaced })
    }

    /// Register a contact that already exists (loaded from the host's storage after a start, or after a restore):
    /// no network traffic, no bundle request.
    pub fn restore_contact(&self, identity: &[u8]) -> Result<(), MessengerError> {
        if !is_identity(identity) || identity == self.0.own.as_slice() {
            return Err(MessengerError::BadIdentity);
        }
        self.0.store.lock().map_err(|_| MessengerError::Lock)?.register_peer(identity);
        self.st().contacts.entry(identity.to_vec()).or_insert_with(|| Contact::new(identity.to_vec()));
        self.changed();
        Ok(())
    }

    /// Load a contact the host stored earlier, with its chain and stamps (after a restart or a restore). The store learns
    /// the peer, nothing is sent. After a restore the host passes `session_established: false`: every libsignal session
    /// was dropped (PROTOCOL 11.8, "Restored state is never used").
    pub fn import_contact(&self, contact: Contact) -> Result<(), MessengerError> {
        if !is_identity(&contact.identity) || contact.identity == self.0.own {
            return Err(MessengerError::BadIdentity);
        }
        self.0.store.lock().map_err(|_| MessengerError::Lock)?.register_peer(&contact.identity);
        self.st().contacts.insert(contact.identity.clone(), contact);
        self.changed();
        Ok(())
    }

    /// Blocking also withdraws every chain issued to the contact at the relays: a token the contact already holds would
    /// otherwise keep passing there and keep waking this device. Unblocking issues a new chain to each of the contact's
    /// devices: without one the contact would go on writing with a chain the relays no longer accept.
    pub fn set_blocked(&self, peer: &[u8], blocked: bool) -> bool {
        let Some(was_blocked) = self.st().contacts.get_mut(peer).map(|c| std::mem::replace(&mut c.blocked, blocked)) else {
            return false;
        };
        let revoked = if blocked { self.issued_revoke_contact(peer) } else { Vec::new() };
        self.changed();
        self.withdraw_revoked(revoked);
        if blocked {
            self.st().chains_owed.retain(|(p, _)| p.as_slice() != peer);
        } else if was_blocked {
            self.owe_chains(peer);
        }
        true
    }

    pub fn set_ttl_seconds(&self, peer: &[u8], seconds: u32) -> bool {
        let ok = self.st().contacts.get_mut(peer).map(|c| c.ttl_seconds = seconds).is_some();
        if ok {
            self.changed();
        }
        ok
    }

    async fn request_bundle(&self, peer: &[u8]) {
        match self.0.client.fanout_request_bundle(peer, 1).await {
            Ok(r) => self.diag(format!("BUNDLE_REQUEST fanout: {:?}", r.verdict)),
            Err(e) => self.diag(format!("BUNDLE_REQUEST not sent: {e:?}")),
        }
    }

    /// `send(_:to:)` (ChatStore.swift:2423-2469).
    pub async fn send_text(&self, peer: &[u8], text: &str) -> Result<SendOutcome, MessengerError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(MessengerError::Empty);
        }
        let contact = self.contact(peer).ok_or(MessengerError::UnknownContact)?;
        if contact.blocked {
            return Err(MessengerError::Blocked);
        }
        if !self.connected_after_redial().await {
            return Err(MessengerError::NoRelayReady);
        }
        if !contact.session_established {
            return Err(MessengerError::NotEstablished);
        }
        match self.mint(peer) {
            Some(tok) => self.send_v2(peer, trimmed, tok).await,
            None => self.refresh_chain_and_queue(peer, trimmed).await,
        }
    }

    /// `sendV2` (ChatStore.swift:2470-2610): one text.
    async fn send_v2(&self, peer: &[u8], text: &str, tok: Token) -> Result<SendOutcome, MessengerError> {
        let id: MessageId = rand_bytes();
        let mut inner = vec![InnerKind::Chat.byte()];
        inner.extend_from_slice(text.as_bytes());
        let (relayed, now) = self.send_with_token(peer, id, &inner, Extra::default(), tok).await?;
        // The own row of the log (ChatStore.swift:2570-2600), with the outbox id as its message id.
        let row = Row {
            id: self.new_row_id(),
            side: crate::actions::Side::Me,
            kind: crate::actions::RowKind::Text,
            text: text.to_string(),
            timestamp: now,
            message_id: Some(id.to_vec()),
            ..Row::default()
        };
        self.st().logs.entry(peer.to_vec()).or_default().rows.push(row);
        self.changed();
        self.maybe_request_proactive_rotation(peer).await;
        Ok(SendOutcome::Sent { message_id: id, relayed })
    }

    /// A row id: 16 bytes, the first eight a strictly increasing microsecond counter (big endian), the rest random. The iOS
    /// schema reads a chat back ordered by `timestamp, id` (`SQLiteStorage.loadMessagesWhere`), and two rows of the same
    /// millisecond must come back in the order they were made: the counter makes the id order the creation order. The wall
    /// clock is the real one on purpose, a test clock with whole seconds does not matter here.
    pub(crate) fn new_row_id(&self) -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static LAST: AtomicU64 = AtomicU64::new(0);
        let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_micros() as u64).unwrap_or(0);
        let mut prev = LAST.load(Ordering::Relaxed);
        let micros = loop {
            let next = wall.max(prev + 1);
            match LAST.compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break next,
                Err(p) => prev = p,
            }
        };
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&micros.to_be_bytes());
        id[8..].copy_from_slice(&rand_bytes::<8>());
        id.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The gates every 1:1 send shares (ChatStore.swift:2423-2442).
    pub(crate) async fn gate_one_to_one(&self, peer: &[u8]) -> Result<Contact, MessengerError> {
        let contact = self.contact(peer).ok_or(MessengerError::UnknownContact)?;
        if contact.blocked {
            return Err(MessengerError::Blocked);
        }
        if !self.connected_after_redial().await {
            return Err(MessengerError::NoRelayReady);
        }
        if !contact.session_established {
            return Err(MessengerError::NotEstablished);
        }
        Ok(contact)
    }

    /// Seal `inner` to `peer` with a token the caller minted, put it in the outbox and save the ratchet, without
    /// sending. A seal failure gives the token index back (ChatStore.swift:2490-2500). The entry is in the outbox when
    /// this returns, so a crash before the send is settled by the retry walk.
    pub(crate) fn prepare_leg(&self, peer: &[u8], id: MessageId, inner: &[u8], extra: &Extra, tok: Token) -> Result<Leg, MessengerError> {
        let sealed = match self.seal(peer, &id, inner) {
            Ok(s) => s,
            Err(e) => {
                self.rollback(peer, tok.index);
                return Err(MessengerError::Crypto(e));
            }
        };
        let ttl = self.contact(peer).map_or(DEFAULT_TTL_SECONDS, |c| c.ttl_seconds);
        let now = self.now();
        let wire_token = token::encode_token(&tok).to_vec();
        let mut entry = OutboxEntry::new(id, peer.to_vec(), sealed.clone(), wire_token, f64::from(ttl), now);
        if let Some((aid, idx, count)) = &extra.attachment {
            entry.attachment_id = Some(aid.clone());
            entry.chunk_index = Some(*idx);
            entry.chunk_count = Some(*count);
        }
        entry.group_message_id = extra.group_message_id.clone();
        self.st().outbox.insert(entry);
        Ok(Leg { id, peer: peer.to_vec(), sealed, tok, ttl, sent_at: now })
    }

    /// Write one prepared leg to the relays and mark it relayed when one took it.
    pub(crate) async fn ship_leg(&self, leg: &Leg) -> bool {
        // A leg no relay took stays in the outbox; the retry walk sends it again with a fresh token.
        let r = self.ship_send(&leg.peer, 1, &leg.sealed, leg.ttl, &leg.tok).await;
        let relayed = r.outcomes.iter().any(|(_, o)| *o == RelayOutcome::Ack);
        if relayed {
            self.st().outbox.mark_relayed(&leg.id, leg.sent_at);
            self.emit(MessengerEvent::Relayed { message_id: leg.id }).await;
        }
        self.changed();
        relayed
    }

    /// Fail closed: the ratchet advanced, and if that is not saved nothing may reach the wire (ChatStore.swift:2523-2550).
    pub(crate) fn persist_or_fail(&self, ids: &[MessageId]) -> Result<(), MessengerError> {
        if self.persist() {
            return Ok(());
        }
        let now = self.now();
        {
            let mut st = self.st();
            for id in ids {
                st.outbox.mark_failed(id, now);
            }
        }
        self.changed();
        Err(MessengerError::PersistFailed)
    }

    /// Prepare, persist and ship one message with a token in hand. Returns whether a relay took it and the send time.
    pub(crate) async fn send_with_token(&self, peer: &[u8], id: MessageId, inner: &[u8], extra: Extra, tok: Token) -> Result<(bool, f64), MessengerError> {
        let leg = self.prepare_leg(peer, id, inner, &extra, tok)?;
        self.persist_or_fail(&[id])?;
        let relayed = self.ship_leg(&leg).await;
        if extra.group_message_id.is_none() {
            // The contact's other devices get the same message, our own other devices a transcript (stage 4). Without a list
            // either answer is "no other device" and nothing happens.
            self.after_one_to_one_send(peer, id, inner, leg.sent_at, leg.ttl).await;
        }
        Ok((relayed, leg.sent_at))
    }

    /// One message of any kind to one contact, minting its own token: `Err(NoChain)` when there is none.
    pub(crate) async fn send_one(&self, peer: &[u8], inner: &[u8], extra: Extra) -> Result<(MessageId, bool), MessengerError> {
        self.gate_one_to_one(peer).await?;
        let tok = self.mint(peer).ok_or(MessengerError::NoChain)?;
        let id: MessageId = rand_bytes();
        let (relayed, _) = self.send_with_token(peer, id, inner, extra, tok).await?;
        Ok((id, relayed))
    }

    /// Housekeeping that carries no row and is not retried (group op, sender key, bootstrap: ChatStoreGroups.swift
    /// `broadcastGroupOp` :2504, `broadcastSenderKeyDistribution` :2544, `broadcastGroupBootstrap` :2589). Needs a
    /// contact and a token. The token goes back when no relay took it. Returns whether a relay took it.
    pub(crate) async fn send_housekeeping(&self, peer: &[u8], inner: &[u8]) -> bool {
        if !self.contact(peer).is_some_and(|c| !c.blocked) {
            self.diag("housekeeping to an unknown contact dropped");
            return false;
        }
        let Some(tok) = self.mint(peer) else {
            self.diag("housekeeping dropped: no delivery token for this peer");
            return false;
        };
        let sealed = match self.seal(peer, &rand_bytes(), inner) {
            Ok(s) => s,
            Err(e) => {
                self.diag(format!("housekeeping seal failed: {e}"));
                self.rollback(peer, tok.index);
                return false;
            }
        };
        if !self.persist() {
            self.diag("housekeeping aborted: session persist failed");
            self.rollback(peer, tok.index);
            return false;
        }
        let ttl = self.contact(peer).map_or(DEFAULT_TTL_SECONDS, |c| c.ttl_seconds);
        let r = self.ship_send(peer, 1, &sealed, ttl, &tok).await;
        let sent = r.outcomes.iter().any(|(_, o)| *o == RelayOutcome::Ack);
        if !sent {
            self.rollback(peer, tok.index);
        }
        sent
    }

    /// `refreshChainAndQueue` (ChatStore.swift:3096-3123).
    async fn refresh_chain_and_queue(&self, peer: &[u8], text: &str) -> Result<SendOutcome, MessengerError> {
        {
            let mut st = self.st();
            let q = st.pending_sends.entry(peer.to_vec()).or_default();
            if q.len() >= MAX_PENDING_SENDS_PER_CONTACT {
                return Err(MessengerError::QueueFull);
            }
            q.push(text.to_string());
        }
        self.changed();
        self.request_bundle(peer).await;
        Ok(SendOutcome::Queued)
    }

    /// `drainPendingV2Sends` (ChatStore.swift:3126-3133).
    async fn drain_pending_sends(&self, peer: &[u8]) {
        let texts = self.st().pending_sends.remove(peer).unwrap_or_default();
        for t in texts {
            let outcome = self.send_text(peer, &t).await;
            self.emit(MessengerEvent::QueuedSent { peer: peer.to_vec(), outcome }).await;
        }
    }

    /// The app persisted the message of `receipt`: send its ACK (ChatStore.swift `emitAck`, :5504-5575).
    pub async fn confirm_received(&self, receipt: u64) -> Result<(), MessengerError> {
        let r = self.st().receipts.remove(&receipt).ok_or(MessengerError::UnknownReceipt)?;
        self.emit_ack_to(&r.from, r.device, &r.message_id).await;
        Ok(())
    }

    /// The ACK of a message that an earlier run of the app stored but did not get to acknowledge. The host keeps a list of
    /// those: the core drops a redelivered duplicate without an ACK (:5010-5036), so the sender's retry of the same bytes
    /// never settles it. `device` is the sender's device the message came from (`Received::device`), as for every ACK.
    /// True when a relay took the ACK (or when nobody is owed one any more); false when it could not leave (no chain, no
    /// relay): the host keeps the entry for the next connection.
    pub async fn send_ack(&self, peer: &[u8], device: u8, message_id: &MessageId) -> bool {
        if !self.contact(peer).is_some_and(|c| !c.blocked) {
            return true;
        }
        self.emit_ack_to(peer, device, message_id).await
    }

    /// Open receipts the app has not confirmed (a crash loses them with the process; the host's owed list settles it).
    pub fn unconfirmed_receipts(&self) -> usize {
        self.st().receipts.len()
    }

    /// The ACK of the message being processed goes back to the device it came from (`inboundDevice`).
    async fn emit_ack(&self, peer: &[u8], message_id: &MessageId) -> bool {
        let device = self.st().dev.rx_device;
        self.emit_ack_to(peer, device, message_id).await
    }

    async fn emit_ack_to(&self, peer: &[u8], device: u8, message_id: &MessageId) -> bool {
        let Some(tok) = self.mint_for(peer, device) else {
            self.diag("cannot emit ACK: chain missing or exhausted");
            if device == 1 {
                self.recover_chain_after_exhaustion(peer).await;
            } else {
                self.ensure_device_channel(peer, device).await;
            }
            return false;
        };
        let mut inner = vec![InnerKind::Ack.byte()];
        inner.extend_from_slice(message_id);
        let sealed = match self.seal(&pizzini_crypto_core::peer_ref(peer, device), &rand_bytes(), &inner) {
            Ok(s) => s,
            Err(e) => {
                self.diag(format!("failed to emit ACK: {e}"));
                self.rollback_for(peer, device, tok.index);
                return false;
            }
        };
        if !self.persist() {
            self.diag("ACK ABORTED: session persist failed, no ciphertext on wire");
            self.rollback_for(peer, device, tok.index);
            return false;
        }
        let r = self.ship_ack(peer, device, &sealed, DEFAULT_TTL_SECONDS, &tok).await;
        if !r.outcomes.iter().any(|(_, o)| *o == RelayOutcome::Ack) {
            self.rollback_for(peer, device, tok.index);
            return false;
        }
        true
    }

    /// `recoverChainAfterExhaustion` (ChatStore.swift:5583-5596): a bundle request, at most once an hour per contact.
    async fn recover_chain_after_exhaustion(&self, peer: &[u8]) {
        let now = self.now();
        {
            let mut st = self.st();
            if st.rotation_requested_at.get(peer).is_some_and(|last| now - last < CHAIN_ROTATION_REQUEST_COOLDOWN) {
                return;
            }
            st.rotation_requested_at.insert(peer.to_vec(), now);
        }
        self.request_bundle(peer).await;
    }

    /// `maybeRequestProactiveChainRotation` (ChatStore.swift:2999-3020) and `sendChainRefreshRequest` (:3303-3343).
    async fn maybe_request_proactive_rotation(&self, peer: &[u8]) {
        let now = self.now();
        {
            let st = self.st();
            let Some(chain) = st.contacts.get(peer).and_then(|c| c.outbound_chain.as_ref()) else { return };
            // A version 0 chain is replaced early, but at its own slow pace; the 80 percent case keeps its hour.
            let cooldown = if chain.should_rotate() {
                CHAIN_ROTATION_REQUEST_COOLDOWN
            } else if chain.is_legacy() {
                LEGACY_CHAIN_ROTATION_COOLDOWN
            } else {
                return;
            };
            if st.rotation_requested_at.get(peer).is_some_and(|last| now - last < cooldown) {
                return;
            }
        }
        let Some(tok) = self.mint(peer) else { return };
        let sealed = match self.seal(peer, &rand_bytes(), &[InnerKind::ChainRefreshRequest.byte()]) {
            Ok(s) => s,
            Err(_) => {
                self.rollback(peer, tok.index);
                return;
            }
        };
        if !self.persist() {
            self.rollback(peer, tok.index);
            return;
        }
        let _ = self.ship_send(peer, 1, &sealed, CHAIN_REFRESH_COOLDOWN as u32, &tok).await;
        self.st().rotation_requested_at.insert(peer.to_vec(), now);
    }

    /// The outbox walk (`runRetryWalk`, ChatStore.swift:5397-5470): expire, retry, collect.
    pub async fn tick(&self) {
        let now = self.now();
        self.retry_failed_storage().await;
        self.announce_due().await;
        self.device_maintenance().await;
        self.serve_owed_chains().await;
        self.settle_group_requests();
        let flipped = self.st().outbox.expire(now);
        for id in flipped {
            self.emit(MessengerEvent::Failed { message_id: id }).await;
        }
        if self.connected() {
            let due: Vec<OutboxEntry> = self.st().outbox.retryable_entries(now).into_iter().cloned().collect();
            for e in due {
                if !self.st().contacts.contains_key(&e.recipient_peer_id) {
                    continue;
                }
                let Some(tok) = self.mint(&e.recipient_peer_id) else {
                    self.diag("cannot retry: chain missing or exhausted");
                    continue;
                };
                let r = self.ship_send(&e.recipient_peer_id, 1, &e.sealed, e.ttl as u32, &tok).await;
                let reached = r.outcomes.iter().any(|(_, o)| *o == RelayOutcome::Ack);
                if !reached {
                    // The frame went nowhere: give the index back and do not count it (:5428-5433).
                    self.rollback(&e.recipient_peer_id, tok.index);
                    continue;
                }
                self.st().outbox.record_retry(&e.message_id, true, now);
                self.emit(MessengerEvent::Relayed { message_id: e.message_id }).await;
            }
        }
        {
            let mut st = self.st();
            st.outbox.gc(now);
            st.refresher.prune(now);
            st.ledger.prune(now);
        }
        self.discard_stale_transfers(now);
        self.changed();
    }

    // ───── incoming ────────────────────────────────────────────────────

    async fn on_event(&self, ev: Event) {
        match ev {
            Event::State { relay, state: LinkState::Connected } => {
                self.chain_link_up(&relay);
                self.tick().await
            }
            Event::State { relay, .. } => self.chain_link_down(&relay),
            // A version 4 HELLO that was never answered by one frame, then the connection ended (7.13.10).
            Event::HelloV4EndedWithoutAnyFrame { relay } => self.note_relay_protocol(&relay, crate::devices::rules::relay_wire::Observation::V4ClosedBeforeAnyFrame),
            Event::Frame { relay, frame } => match frame {
                Incoming::Refused { reason, days } => self.emit(MessengerEvent::RelayPqRefused { relay, reason, days }).await,
                // A hint about a chain frame, rationed by the relay and never a promise: see `on_chain_notice`.
                Incoming::ChainNotice { reason, chain_id } => self.on_chain_notice(&relay, reason, chain_id).await,
                Incoming::Send { sealed } | Incoming::Ack { sealed } => self.handle_sealed(&sealed).await,
                Incoming::ChainSeed { sealed, .. } => self.handle_chain_seed_frame(&sealed).await,
                // Device 1 of a contact keeps the unchanged handlers; everything else (a device other than 1, or one of our
                // own devices) goes to the device flows (`ChatStore+DeviceRelay.swift`).
                Incoming::BundleRequest { from, from_device } => {
                    if from_device == 1 && from != self.0.own {
                        self.handle_bundle_request(&from, from_device).await
                    } else {
                        self.handle_device_bundle_request(&from, from_device).await
                    }
                }
                Incoming::BundleResponse { from, from_device, bundle } => {
                    if from_device == 1 && from != self.0.own {
                        self.handle_bundle_response(&from, &bundle).await
                    } else {
                        self.handle_device_bundle(&from, from_device, &bundle).await
                    }
                }
                // The relay's self report. The host compares the binary hash with the transparency log (the
                // iOS RelayAttestationView). It is also proof that the relay has processed this connection's
                // HELLO and registered the route: frames on one connection are handled in order (relay
                // main.rs registers the route before its frame loop).
                Incoming::Status(status) => {
                    self.note_status_protocol(&relay, status.protocol_version);
                    self.emit(MessengerEvent::RelayStatus { relay, status }).await
                }
            },
        }
        // Envelopes the device gate refused because a list was missing are tried again once one was adopted.
        self.retry_gated_frames().await;
    }

    /// Decrypt, or say why not. `Ok(None)` means the frame is handled (a refresh started, a frame dropped).
    async fn open(&self, sealed: &[u8], pipe: &str) -> Option<pizzini_crypto_core::SealReceived> {
        let res = match self.0.store.lock() {
            Ok(mut s) => s.seal_receive(sealed),
            Err(_) => return None,
        };
        match res {
            Ok(r) => {
                self.drop_held_after_repair();
                Some(r)
            }
            Err(SealReceiveError::Ratchet { sender, sender_device, .. }) => {
                // Verified outer layer, broken inner ratchet: a lost or restored session (ChatStore.swift:4950-4961).
                self.diag(format!("{pipe}: ratchet decrypt failed, session refresh candidate"));
                if sender_device == 1 && sender != self.0.own {
                    self.handle_ratchet_failure(&sender).await;
                } else {
                    // A device other than 1, or one of our own devices: drop that device's session and ask for a new bundle.
                    self.reset_device_channel(&sender, sender_device).await;
                }
                None
            }
            Err(SealReceiveError::SessionReplacement { sender, sender_device }) => {
                self.hold_session_replacement(sealed, &sender, sender_device, pipe == "chain-seed-frame").await;
                None
            }
            Err(SealReceiveError::UnknownDevice) | Err(SealReceiveError::DeviceProof) => {
                // Known contact, but the device is not (yet) in its list or sent no valid proof: nothing was decrypted. Keep
                // the bytes for the list that may still be on its way (L11).
                self.hold_gated_frame(sealed, pipe == "chain-seed-frame").await;
                None
            }
            Err(SealReceiveError::CertificateExpired) => {
                self.diag(format!("{pipe}: sender certificate expired"));
                if let Some(peer) = self.with_store(|s| s.peek_sealed_sender(sealed)).flatten() {
                    self.note_clock_check(peer).await;
                }
                None
            }
            Err(e) => {
                self.diag(format!("{pipe}: decrypt failed: {}", match e {
                    SealReceiveError::BadSignature(_) => "unknown sender or bad certificate",
                    _ => "internal",
                }));
                None
            }
        }
    }

    /// The guard refused a PreKey message that would replace the acknowledged session with `sender`'s device. Nothing was
    /// decrypted. Keep the bytes and tell the user (at most once per interval). A contact we do not know or have blocked is
    /// not worth a notice: the frame is dropped like any other from such a sender.
    async fn hold_session_replacement(&self, sealed: &[u8], sender: &[u8], device: u8, chain_seed: bool) {
        if sender == self.0.own.as_slice() {
            // One of our own devices: the sibling channel logic resets and re-requests it. Never ask the user.
            self.diag("PreKey message from an own device would replace its session, dropped");
            return;
        }
        if self.contact(sender).is_none() || self.is_blocked(sender) {
            return;
        }
        let now = self.now();
        if self.st().repaired_at.iter().any(|(p, t)| p.as_slice() == sender && now - t < 600.0) {
            self.diag("a late untagged session of a contact paired again in person was dropped");
            return;
        }
        let show_row = self.st().held_replacements.hold(
            sender,
            device,
            crate::replacement::HeldFrame { sealed: sealed.to_vec(), chain_seed, held_since: now },
            now,
        );
        self.keep_held_replacements();
        self.diag("a PreKey message would replace an acknowledged session: held, the old session stays");
        self.emit(MessengerEvent::SessionReplacementHeld { peer: sender.to_vec(), device, show_row }).await;
    }

    /// Put the held frames into the store snapshot and save it: a relayed frame is never sent again.
    fn keep_held_replacements(&self) {
        let blob = self.st().held_replacements.encode();
        let _ = self.with_store(|s| s.set_held_replacements(&blob));
        let _ = self.persist();
    }

    /// Contact devices whose new session is waiting for the user's decision.
    pub fn held_session_replacements(&self) -> Vec<(Vec<u8>, u8)> {
        let now = self.now();
        self.st().held_replacements.devices(now)
    }

    /// The user accepted the new session of `peer`'s `device`: the core commits the next replacement and the held frames
    /// are processed again, oldest first. Returns how many frames were replayed.
    pub async fn accept_session_replacement(&self, peer: &[u8], device: u8) -> usize {
        let now = self.now();
        let frames = self.st().held_replacements.take(peer, device, now);
        if frames.is_empty() {
            return 0;
        }
        self.with_store(|s| s.accept_session_replacement(&pizzini_crypto_core::peer_ref(peer, device)));
        // The grant and the shorter list of held frames are saved before anything is replayed.
        self.keep_held_replacements();
        let n = frames.len();
        for f in frames {
            if f.chain_seed {
                self.handle_chain_seed_frame(&f.sealed).await;
            } else {
                self.handle_sealed(&f.sealed).await;
            }
        }
        n
    }

    // ───── pair key (PROTOCOL 11.10) ───────────────────────────────────────────────────────────────────────────────

    async fn note_pair_refusal(&self, peer: &[u8]) {
        let now = self.now();
        let show_row = {
            let mut st = self.st();
            let last = st.pair_refusals.iter().find(|(p, _)| p.as_slice() == peer).map(|(_, t)| *t);
            st.pair_refusals.retain(|(p, _)| p.as_slice() != peer);
            st.pair_refusals.push((peer.to_vec(), now));
            if st.pair_refusals.len() > 64 {
                st.pair_refusals.remove(0);
            }
            crate::replacement::may_show_notice(last, now)
        };
        self.emit(MessengerEvent::PairAuthRefused { peer: peer.to_vec(), show_row }).await;
    }

    async fn note_pq_refusal(&self, peer: &[u8]) {
        let now = self.now();
        let show_row = {
            let mut st = self.st();
            let last = st.pair_refusals.iter().find(|(p, _)| p.as_slice() == peer).map(|(_, t)| *t);
            st.pair_refusals.retain(|(p, _)| p.as_slice() != peer);
            st.pair_refusals.push((peer.to_vec(), now));
            if st.pair_refusals.len() > 64 {
                st.pair_refusals.remove(0);
            }
            crate::replacement::may_show_notice(last, now)
        };
        self.emit(MessengerEvent::PqAuthRefused { peer: peer.to_vec(), show_row }).await;
    }

    /// 0 nothing known, 1 exchanging, 2 the contact proved it holds the pair key (`DeviceStore::pair_status`).
    pub fn pair_status(&self, peer: &[u8]) -> u8 {
        self.with_store(|s| s.pair_status(peer)).unwrap_or(0)
    }

    /// The contact's new session or bundle is refused because it cannot prove the pair key, and only an in person scan of
    /// their code helps (`pair_again`). The user is not offered "accept" for such a contact: a stolen identity key would
    /// pass a safety number check.
    pub fn needs_pair_again(&self, peer: &[u8]) -> bool {
        let now = self.now();
        let held = self.st().held_replacements.devices(now).iter().any(|(p, _)| p.as_slice() == peer);
        let refused = self.st().pair_refusals.iter().find(|(p, _)| p.as_slice() == peer).map(|(_, t)| *t);
        // A contact whose post-quantum identity is pinned is treated like one that holds the pair key: a held session or a refused
        // bundle is cleared by scanning its card again, never by "accept" (a stolen identity key passes a safety number check).
        let status = if self.with_store(|s| s.pq_required(peer)).unwrap_or(false) { 2 } else { self.pair_status(peer) };
        crate::replacement::needs_pair_again(status, held, refused, now)
    }

    /// The user ignores a refused bundle (no frame was held): the banner ends.
    pub fn dismiss_pair_refusal(&self, peer: &[u8]) {
        self.st().pair_refusals.retain(|(p, _)| p.as_slice() != peer);
        self.changed();
    }

    /// A contact scanned a code of ours: what was held from it before is stale (a scan adopts nothing held).
    fn drop_held_after_repair(&self) {
        let adopted = self.with_store(|s| s.take_repair_adopted()).unwrap_or_default();
        if adopted.is_empty() {
            return;
        }
        let now = self.now();
        for peer in adopted {
            let devices: Vec<u8> = self.st().held_replacements.devices(now).into_iter().filter(|(p, _)| *p == peer).map(|(_, d)| d).collect();
            for d in devices {
                self.discard_held_session_replacement(&peer, d);
            }
            self.st().pair_refusals.retain(|(p, _)| *p != peer);
            self.note_repaired(&peer);
        }
        self.changed();
    }

    fn note_repaired(&self, peer: &[u8]) {
        let now = self.now();
        let mut st = self.st();
        st.repaired_at.retain(|(p, t)| p.as_slice() != peer && now - t < 600.0);
        st.repaired_at.push((peer.to_vec(), now));
    }

    /// The text of a pairing code (PROTOCOL 11.10, "Re-pairing"): our contact card behind a fresh secret that only the person
    /// who sees the screen learns. Valid ten minutes. Another contact scans it with `pair_again_with_code`.
    pub fn repair_code(&self) -> Option<String> {
        let (secret, fp, pq) = self.with_store(|s| (s.new_repair_offer(), s.own_list_fingerprint(), s.own_pq_fingerprint()))?;
        let id: [u8; 33] = self.0.own.as_slice().try_into().ok()?;
        let card = crate::card::ContactCard::own(id, fp).with_pq(pq).encode();
        let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
        let _ = self.persist();
        Some(format!("{REPAIR_PREFIX}{hex}:{card}"))
    }

    /// The user scanned a pairing code of a contact, in person. What it proves is that the person who showed it stood in
    /// front of the user; it does NOT vouch for any session that was held before. So: the secret in the code makes a new pair
    /// key, everything held from that contact is dropped, and a new session is asked for, which must carry a tag under the
    /// new key. Returns false for a code that is no code, an unknown contact or our own.
    pub async fn pair_again_with_code(&self, text: &str) -> bool {
        let Some((secret, card)) = parse_repair_code(text) else { return false };
        let peer = card.peer_id.to_vec();
        if peer == self.0.own || self.contact(&peer).is_none_or(|c| c.blocked) {
            return false;
        }
        if self.with_store(|s| s.accept_repair_secret(&peer, &secret)) != Some(true) {
            return false;
        }
        // The code is a card shown in person: the post-quantum fingerprint it carries is pinned like a scanned card's.
        if let Some(fp) = card.pq_fingerprint {
            self.with_store(|s| s.pin_pq_fingerprint(&peer, &fp));
        }
        let now = self.now();
        let devices: Vec<u8> = self.st().held_replacements.devices(now).into_iter().filter(|(p, _)| *p == peer).map(|(_, d)| d).collect();
        for d in devices {
            self.discard_held_session_replacement(&peer, d);
        }
        self.st().pair_refusals.retain(|(p, _)| *p != peer);
        self.note_repaired(&peer);
        let _ = self.persist();
        let started = {
            let now = self.now();
            self.st().refresher.start_forced(&peer, false, now, true)
        };
        self.changed();
        if started == RefreshStart::Started {
            self.request_bundle(&peer).await;
        }
        true
    }

    /// The user does not want the new session: the held frames are dropped, the old session stays.
    pub fn discard_held_session_replacement(&self, peer: &[u8], device: u8) -> usize {
        let now = self.now();
        let n = self.st().held_replacements.take(peer, device, now).len();
        self.keep_held_replacements();
        n
    }

    /// `handleSealedFrame` (ChatStore.swift:4935-5121).
    async fn handle_sealed(&self, sealed: &[u8]) {
        let Some(rx) = self.open(sealed, "sealed").await else { return };
        // The ratchet advanced: save it before anything else (:4977-4982). A failure is not fatal: the message is shown (the
        // step is spent and the relay has let go of it), the host is told through `StorageHealth`, the save is retried, and no
        // ACK leaves until a save worked (`emit_ack_to`).
        if !self.persist() {
            self.diag("received message not saved yet, will retry");
        }
        let peer = rx.sender_identity_pub.clone();
        // The envelope may have carried a newer device list of its sender.
        self.sync_list_from_core(&peer).await;
        if self.is_blocked(&peer) {
            return;
        }
        // Another device of OUR OWN account: a sibling channel, never a contact.
        if peer == self.0.own {
            if !rx.is_duplicate {
                self.st().dev.rx_device = rx.sender_device;
                self.handle_sibling_envelope(&rx).await;
                self.st().dev.rx_device = 1;
            }
            return;
        }
        if self.contact(&peer).is_none() {
            self.diag("DROPPED sealed frame from an unknown peer");
            return;
        }
        // The contact just showed it understands device keys: give it our list (once per change).
        self.offer_own_list_to(&peer).await;
        // ... and, if it announced a post-quantum identity, our certificate (once, PROTOCOL 11.11).
        self.offer_pq_identity_to(&peer).await;
        // ... and the attestation of our device list (PROTOCOL 11.12), once per list, if it announced support; and an attestation of
        // its own that arrived before its certificate, now that the certificate may be here.
        self.offer_pq_list_to(&peer).await;
        self.retry_pending_pq_list(&peer, rx.sender_device).await;
        self.st().dev.rx_device = rx.sender_device;
        self.dispatch_contact_envelope(rx, peer).await;
        self.st().dev.rx_device = 1;
    }

    /// The rest of `handleSealedFrame` for an envelope of a known contact device: the device is in `dev.rx_device`.
    async fn dispatch_contact_envelope(&self, rx: pizzini_crypto_core::SealReceived, peer: Vec<u8>) {
        // A relay queue redelivery or the copy from another relay: never an ACK (:5010-5036).
        if rx.is_duplicate {
            self.diag("duplicate envelope ignored");
            return;
        }
        let inner = match decode_inner(&rx.plaintext) {
            Ok(i) => i,
            Err(Rejection::UnknownKind(k)) => {
                self.diag(format!("envelope of unknown kind {k:?}"));
                self.emit(MessengerEvent::UnknownEnvelope { from: peer, kind: k }).await;
                return;
            }
            Err(r) => {
                self.diag(format!("envelope rejected: {r:?}"));
                // Message actions and chunks are acknowledged whatever their body (PROTOCOL 11.7), nothing else is.
                let acked = matches!(&r, Rejection::BadAction(..)) || matches!(&r, Rejection::Malformed(InnerKind::FileChunk));
                self.emit(MessengerEvent::Rejected { from: peer.clone(), rejection: r }).await;
                if acked {
                    self.emit_ack(&peer, &rx.message_id).await;
                }
                return;
            }
        };
        let mid = rx.message_id;
        match inner {
            Inner::Ack { message_id } => {
                let v = self.st().outbox.on_ack(&message_id, &peer, self.now());
                match v {
                    AckVerdict::Delivered => {
                        self.changed();
                        self.emit(MessengerEvent::Delivered { peer, message_id }).await;
                    }
                    AckVerdict::Unknown => self.diag("ACK for an unknown message id"),
                    AckVerdict::WrongSender => self.diag("ACK recipient mismatch, ignored (F-PAIR-01)"),
                }
            }
            Inner::ChainSeedDelivery(chain) if rx.sender_device != 1 => self.install_device_chain(&peer, rx.sender_device, chain).await,
            Inner::ChainSeedDelivery(chain) => self.install_chain(&peer, chain).await,
            Inner::ChainRefreshRequest if rx.sender_device != 1 => {
                // A device's chain is renewed by the channel set-up, rate limited like a bundle request.
                self.reset_device_channel(&peer, rx.sender_device).await;
            }
            Inner::ChainRefreshRequest => {
                // Device 1 only. A contact that asks too often is ignored without an answer: every serve costs a relay slot.
                self.serve_chain_refresh(&peer).await;
            }
            Inner::SessionRefresh { .. } if rx.sender_device != 1 => self.diag("sessionRefresh from a device other than 1 ignored"),
            Inner::SessionRefresh { empty_body } => self.on_incoming_refresh(&peer, empty_body, rx.was_prekey).await,
            Inner::DeviceList(wire) => self.handle_device_list_envelope(&wire, &peer, rx.sender_device).await,
            Inner::PqDeviceList(object) => self.handle_pq_device_list_envelope(&object, &peer, rx.sender_device).await,
            Inner::PqIdentity(cert) => {
                let ok = self.with_store(|s| s.accept_pq_certificate(&peer, &cert)).unwrap_or(false);
                if ok {
                    let _ = self.persist();
                    self.changed();
                } else {
                    self.diag("a post-quantum certificate that does not match the pinned identity was refused");
                    self.note_pq_refusal(&peer).await;
                }
            }
            inner @ (Inner::SentTranscript(_) | Inner::ReadSync(_) | Inner::AccountSync(_)) => {
                // Only our own devices may send these, a contact's are dropped without a trace (:5057-5062).
                self.diag(format!("dropped a {:?} from a contact device", inner_name(&inner)));
            }
            Inner::ReadReceipt { highest } => self.handle_read_receipt(&peer, highest),
            Inner::Chat { ref text, .. } => {
                let text = text.clone();
                let size = rx.plaintext.len();
                self.receive_text(peer, mid, text, None, inner, size).await;
            }
            Inner::FileChunk(ref bytes) => {
                let bytes = bytes.clone();
                let size = rx.plaintext.len();
                self.receive_file_chunk(peer, mid, bytes, inner, size).await;
            }
            Inner::Action { ref action, sent_at_ms } => {
                let action = action.clone();
                let size = rx.plaintext.len();
                self.receive_one_to_one_action(peer, mid, action, sent_at_ms, inner, size).await;
            }
            Inner::GroupOp(ref bytes) => self.handle_group_op(&peer, bytes).await,
            Inner::Group { kind, group_id, ref rest } => {
                // The handlers take the whole body `group_id || rest` like the Swift ones (GroupEnvelope.swift).
                let payload = crate::envelope::join_group_body(&group_id, rest);
                match kind {
                    InnerKind::GroupChat => self.handle_group_chat(&peer, &payload, mid),
                    InnerKind::GroupAction => self.handle_group_action(&peer, &payload, mid),
                    InnerKind::GroupFileChunk => self.handle_group_file_chunk(&peer, &payload).await,
                    InnerKind::GroupKeyDistribution => self.handle_group_skdm(&peer, &payload).await,
                    InnerKind::GroupBootstrap => self.handle_group_bootstrap(&peer, &payload).await,
                    _ => {}
                }
            }
        }
    }

    async fn deliver(&self, from: Vec<u8>, message_id: MessageId, inner: Inner, size: usize, needs_ack: bool) {
        // A chat from a contact proves the session works (ChatStore.swift:5138).
        if matches!(inner, Inner::Chat { .. }) {
            let mut st = self.st();
            if let Some(c) = st.contacts.get_mut(&from) {
                c.session_established = true;
            }
        }
        let device = self.st().dev.rx_device;
        let receipt = {
            let mut st = self.st();
            let r = st.next_receipt;
            st.next_receipt += 1;
            if needs_ack {
                st.receipts.insert(r, Receipt { from: from.clone(), message_id, device });
            }
            r
        };
        self.emit(MessengerEvent::Received { receipt, from, device, message_id, inner, sealed_size: size, needs_ack }).await;
    }

    /// `handleChainSeedFrame` (ChatStore.swift:4758-4856): the no token pipe carries exactly two kinds.
    async fn handle_chain_seed_frame(&self, sealed: &[u8]) {
        let Some(rx) = self.open(sealed, "chain-seed-frame").await else { return };
        if !self.persist() {
            self.diag("received chain seed not saved yet, will retry");
        }
        let peer = rx.sender_identity_pub.clone();
        self.sync_list_from_core(&peer).await;
        if rx.is_duplicate || self.is_blocked(&peer) {
            return;
        }
        let device = rx.sender_device;
        // The seed of one of our own devices, or of a device of a contact other than 1, belongs to that device's channel.
        if peer == self.0.own {
            self.note_sibling_alive(device).await;
            if let Ok(Inner::ChainSeedDelivery(chain)) = decode_inner(&rx.plaintext) {
                self.install_device_chain(&peer, device, chain).await;
            }
            return;
        }
        if self.contact(&peer).is_none() {
            self.diag("chain-seed-frame from an unknown sender dropped");
            return;
        }
        // Decoding a seed delivery recomputes its root (up to MAX_CHAIN_LENGTH hashes), so it must stay outside `st()`.
        match decode_inner(&rx.plaintext) {
            Ok(Inner::ChainSeedDelivery(chain)) if device != 1 => self.install_device_chain(&peer, device, chain).await,
            Ok(Inner::SessionRefresh { empty_body }) if device == 1 => self.on_incoming_refresh(&peer, empty_body, rx.was_prekey).await,
            Ok(Inner::ChainSeedDelivery(chain)) => self.install_chain(&peer, chain).await,
            _ => self.diag("chain-seed-frame REJECTED an inner kind other than chainSeedDelivery or sessionRefresh"),
        }
    }

    /// `handleChainSeedDelivery` (ChatStore.swift:3234-3270).
    async fn install_chain(&self, peer: &[u8], chain: Chain) {
        {
            let mut st = self.st();
            if let Some(c) = st.contacts.get_mut(peer) {
                c.outbound_chain = Some(chain);
            }
        }
        self.changed();
        self.emit(MessengerEvent::ChainInstalled { peer: peer.to_vec() }).await;
        self.drain_pending_sends(peer).await;
        // With the chain we can finally tell the contact about our devices (a no-op without a list of ours), and send what was
        // held for it (`handleChainSeedDelivery`, stage 4).
        self.offer_own_list_to(peer).await;
        self.offer_pq_list_to(peer).await;
        self.flush_device_backlog(peer, 1).await;
    }

    // ───── bundles and chains ──────────────────────────────────────────

    /// `didReceiveBundleRequestFrom` (ChatStore.swift:5598-5660).
    async fn handle_bundle_request(&self, from: &[u8], from_device: u8) {
        if self.is_blocked(from) {
            return;
        }
        if self.contact(from).is_none() && !self.accept_unknown_requester(from) {
            // F-402: a same shape, same timing decoy hides contact list membership from the relay.
            self.emit_decoy(from, from_device).await;
            return;
        }
        let now = self.now();
        let serve_cooldown = self.0.cfg.accept_unknown.as_ref().map_or(CHAIN_SERVE_COOLDOWN, |a| a.serve_cooldown_secs);
        // A pairing code of ours is showing and someone scanned it: no cooldown (PROTOCOL 11.10, "Re-pairing").
        let code_showing = self.with_store(|s| s.has_live_repair_offer()).unwrap_or(false);
        if !code_showing && self.contact(from).and_then(|c| c.last_bundle_served_at).is_some_and(|t| now - t < serve_cooldown) {
            self.diag("BUNDLE_REQUEST rate limited (6 h per requester)");
            // A kill between the bundle and the chain leaves a contact that holds a bundle stamp but never got a chain, and it
            // asks again because it cannot send. The chain is owed, not a new bundle: serve it (once, the stamp then stops it).
            self.maybe_serve_pending_chain(from).await;
            return;
        }
        let bundle = match self.0.store.lock() {
            Ok(mut s) => s.publish_bundle_for(from),
            Err(_) => return,
        };
        let bundle = match bundle {
            Ok(b) => b,
            Err(e) => {
                self.diag(format!("publishBundle failed: {e}"));
                return;
            }
        };
        // The one time pre-keys it used must be on disk before the bundle leaves.
        if !self.persist() {
            self.diag("BUNDLE_RESPONSE ABORTED: could not save the new pre-keys");
            return;
        }
        let _ = self.0.client.fanout_send_bundle(from, from_device, &bundle).await;
        if let Some(c) = self.st().contacts.get_mut(from) {
            c.last_bundle_served_at = Some(now);
        }
        {
            let plain = pizzini_crypto_core::pq::split_bundle_trailer(&bundle).1.is_none();
            let mut st = self.st();
            st.served_plain.retain(|(p, d)| !(p.as_slice() == from && *d == from_device));
            if plain {
                st.served_plain.push((from.to_vec(), from_device));
                if st.served_plain.len() > 64 {
                    st.served_plain.remove(0);
                }
            }
        }
        self.changed();
        // Right after the bundle, a fresh chain (the root is registered with every relay first).
        self.serve_chain(from, serve_cooldown).await;
        // The peer proved it has us in its contacts: ask for its bundle too (closes the asymmetric pairing, :5648-5652).
        if !self.contact(from).is_some_and(|c| c.session_established) {
            self.request_bundle(from).await;
        }
    }

    /// [`AcceptUnknown`]: make `from` a contact because it asked for our bundle. No bundle request goes out here; the caller
    /// asks for the requester's bundle at the end of `handle_bundle_request` like for every contact without a session.
    /// `false` (nothing changed) when the policy is off, the table is full, the hourly allowance is used up, or the state
    /// could not be saved: the request then gets the decoy.
    fn accept_unknown_requester(&self, from: &[u8]) -> bool {
        let Some(policy) = self.0.cfg.accept_unknown.as_ref() else { return false };
        if !is_identity(from) || from == self.0.own.as_slice() {
            return false;
        }
        let now = self.now();
        {
            let mut st = self.st();
            st.accepted_recent.retain(|t| now - t < 3600.0);
            if st.contacts.len() >= policy.max_contacts || st.accepted_recent.len() >= policy.per_hour {
                drop(st);
                self.diag("unknown requester not accepted: table full or hourly allowance used");
                return false;
            }
            st.accepted_recent.push(now);
            st.contacts.insert(from.to_vec(), Contact::new(from.to_vec()));
        }
        match self.0.store.lock() {
            Ok(mut s) => {
                s.register_peer(from);
            }
            Err(_) => {
                self.st().contacts.remove(from);
                return false;
            }
        }
        if !self.persist() {
            self.st().contacts.remove(from);
            return false;
        }
        self.diag("unknown requester accepted as a contact (review contact mode)");
        self.changed();
        true
    }

    /// Forget the rows of one conversation in memory (a host that keeps no history, the review contact, calls this once it has
    /// acted on a message). The ledger and the contact stay.
    pub fn discard_rows(&self, scope: &[u8]) {
        self.st().logs.remove(scope);
    }

    /// A contact asked for our bundle before it showed us that it understands post-quantum identities, so it got the plain one,
    /// and a contact that pinned our fingerprint from a card refuses that (PROTOCOL 11.11). Now that its own bundle announced it,
    /// answer again, with the proof and without the 6 hour cooldown. A contact of an older app never announces and is not
    /// answered twice.
    async fn reserve_bundle_after_pq_announce(&self, from: &[u8]) {
        let announced = self.with_store(|s| s.pq_status(from) >= 1).unwrap_or(false);
        if !announced {
            return;
        }
        let devices: Vec<u8> = {
            let mut st = self.st();
            let d = st.served_plain.iter().filter(|(p, _)| p.as_slice() == from).map(|(_, d)| *d).collect();
            st.served_plain.retain(|(p, _)| p.as_slice() != from);
            d
        };
        for device in devices {
            let bundle = match self.0.store.lock() {
                Ok(mut s) => s.publish_bundle_for(from),
                Err(_) => return,
            };
            let Ok(bundle) = bundle else { return };
            if !self.persist() {
                return;
            }
            self.diag("answering a bundle request again, now with the post-quantum proof");
            let _ = self.0.client.fanout_send_bundle(from, device, &bundle).await;
        }
    }

    async fn emit_decoy(&self, from: &[u8], from_device: u8) {
        let now = self.now();
        {
            let mut st = self.st();
            if st.decoy_last.get(from).is_some_and(|t| now - t < DECOY_PER_PEER_COOLDOWN) {
                return;
            }
            st.decoy_recent.retain(|t| now - t < 60.0);
            if st.decoy_recent.len() >= DECOY_AGGREGATE_PER_MINUTE {
                return;
            }
            st.decoy_last.insert(from.to_vec(), now);
            st.decoy_recent.push(now);
        }
        let (lo, hi) = self.0.cfg.decoy_delay;
        let span = hi.saturating_sub(lo).as_millis() as u64;
        let jitter = if span == 0 { 0 } else { u64::from_le_bytes(rand_bytes::<8>()) % (span + 1) };
        let me = self.clone();
        let (from, device) = (from.to_vec(), from_device);
        // The length a real answer to this requester would have.
        let length = self.with_store(|s| s.bundle_length_for(&from)).unwrap_or(pizzini_crypto_core::BUNDLE_LEN);
        tokio::spawn(async move {
            tokio::time::sleep(lo + Duration::from_millis(jitter)).await;
            let decoy = {
                let mut v = vec![0u8; length];
                for chunk in v.chunks_mut(32) {
                    let r = rand_bytes::<32>();
                    chunk.copy_from_slice(&r[..chunk.len()]);
                }
                v
            };
            let _ = me.0.client.fanout_send_bundle(&from, device, &decoy).await;
        });
    }

    /// `serveChain` and `sendChainSeedDelivery` (ChatStore.swift:3427-3470, 3345-3425). True when a chain went out.
    async fn serve_chain(&self, peer: &[u8], cooldown: f64) -> bool {
        self.serve_chain_gated(peer, Some(cooldown)).await
    }

    /// A refresh request of a contact: served under the rule of [`crate::chain_refresh`], which keeps its own times, so a
    /// refresh never holds back the bundle coupled serve (that one runs on `last_chain_served_at`).
    async fn serve_chain_refresh(&self, peer: &[u8]) {
        let now = self.now();
        let admitted = {
            let st = self.st();
            crate::chain_refresh::admits(st.chain_refresh_served.get(peer).map_or(&[][..], |v| v.as_slice()), now)
        };
        if !admitted {
            self.diag("chain refresh request ignored: asked too often");
            return;
        }
        if self.serve_chain_gated(peer, None).await {
            let mut st = self.st();
            crate::chain_refresh::record(st.chain_refresh_served.entry(peer.to_vec()).or_default(), now);
            // A first chain still stands for "a chain was served"; later ones leave the bundle coupled stamp alone.
            if let Some(c) = st.contacts.get_mut(peer) {
                c.last_chain_served_at.get_or_insert(now);
            }
            drop(st);
            self.changed();
        }
    }

    /// The serve itself; `cooldown` is the bundle coupled rule on `last_chain_served_at`, `None` when the caller gated it.
    async fn serve_chain_gated(&self, peer: &[u8], cooldown: Option<f64>) -> bool {
        let now = self.now();
        let Some(c) = self.contact(peer) else { return false };
        if cooldown.is_some_and(|cd| c.last_chain_served_at.is_some_and(|t| now - t < cd)) {
            self.diag("chain serve rate limited");
            return false;
        }
        // Sealing needs a session: the common asymmetric pairing defers here (:3446-3453) and `maybe_serve_pending_chain`
        // retries when the session exists.
        if !c.session_established {
            self.diag("chain serve deferred: no session yet");
            return false;
        }
        let Ok(chain) = token::mint_chain(self.0.cfg.chain_length) else { return false };
        // 1. The register row, then REGISTER_CHAIN on every relay BEFORE the peer can present a token.
        if !self.begin_issue(&chain, peer, 1).await {
            return false;
        }
        // 2. The seed rides the ratchet, on the no token frame.
        let mut inner = vec![InnerKind::ChainSeedDelivery.byte()];
        inner.extend_from_slice(&token::encode_chain(&chain));
        let sealed = match self.seal(peer, &rand_bytes(), &inner) {
            Ok(s) => s,
            Err(e) => {
                self.diag(format!("chainSeedDelivery encrypt failed: {e}"));
                self.abandon_issue(&chain.chain_id).await;
                return false;
            }
        };
        if !self.persist() {
            self.diag("chainSeedDelivery ABORTED: session persist failed, no ciphertext on wire");
            self.abandon_issue(&chain.chain_id).await;
            return false;
        }
        let r = self.0.client.fanout_chain_seed(peer, 1, &sealed).await;
        if r.verdict != SendVerdict::Delivered {
            self.abandon_issue(&chain.chain_id).await;
            return false;
        }
        // 3. Only now do the older chains of this contact step down.
        self.finish_issue(&chain.chain_id, peer, 1).await;
        // Only a chain that went out starts the cooldown (:3460-3466). A refresh serve is counted by its caller instead.
        if cooldown.is_some() {
            if let Some(c) = self.st().contacts.get_mut(peer) {
                c.last_chain_served_at = Some(now);
            }
        }
        self.changed();
        true
    }

    /// `maybeServePendingChain` (ChatStore.swift:3487-3503): we served a bundle but never a chain.
    async fn maybe_serve_pending_chain(&self, peer: &[u8]) {
        let Some(c) = self.contact(peer) else { return };
        if c.session_established && c.last_bundle_served_at.is_some() && c.last_chain_served_at.is_none() {
            self.serve_chain(peer, CHAIN_SERVE_COOLDOWN).await;
        }
    }

    /// `didReceiveBundleFrom` (ChatStore.swift:5667-5760).
    async fn handle_bundle_response(&self, from: &[u8], bundle: &[u8]) {
        if self.is_blocked(from) {
            return;
        }
        let Some(contact) = self.contact(from) else {
            self.diag("dropped BUNDLE_RESPONSE from an unknown peer");
            return;
        };
        let Ok(vk) = extract_bundle_verify_key(bundle) else {
            // A decoy (random bytes) fails here, as designed (PROTOCOL 5.4).
            self.diag("BUNDLE_RESPONSE did not parse");
            return;
        };
        let now = self.now();
        let decision = self.st().refresher.on_bundle(from, bundle, contact.session_established, now);
        let refresh = match decision {
            BundleDecision::DropReplayed => {
                self.diag("BUNDLE_RESPONSE for a pending refresh ignored: bundle already used");
                return;
            }
            BundleDecision::SkipAlreadyEstablished => {
                // Queue redelivery: no second `initiate_session`, but a chain serve may still be owed (:5722-5728).
                self.maybe_serve_pending_chain(from).await;
                return;
            }
            BundleDecision::Process { refresh } => refresh,
        };
        let init = match self.0.store.lock() {
            Ok(mut s) => s.initiate_session(from, bundle),
            Err(_) => return,
        };
        if let Err(e) = init {
            if e.to_string().contains(pizzini_crypto_core::PQ_AUTH_ERROR) {
                self.diag("BUNDLE_RESPONSE without the post-quantum proof of a pinned contact: refused");
                self.note_pq_refusal(from).await;
                return;
            }
            if e.to_string().contains(pizzini_crypto_core::PAIR_AUTH_ERROR) {
                self.diag("BUNDLE_RESPONSE without a valid pair tag from a contact that holds the pair key: refused");
                self.note_pair_refusal(from).await;
                return;
            }
            self.diag(format!("initiateSession failed: {e}"));
            return;
        }
        {
            let mut st = self.st();
            st.refresher.after_session_initiated(from, bundle);
            if let Some(c) = st.contacts.get_mut(from) {
                // Stored for the record only: the field is not covered by any signature, so no decision may rest on it.
                c.peer_verify_key = Some(vk);
                c.session_established = true;
            }
        }
        let _ = self.persist();
        self.changed();
        self.emit(MessengerEvent::SessionEstablished { peer: from.to_vec() }).await;
        self.reserve_bundle_after_pq_announce(from).await;
        if let Some(p) = refresh {
            // Our side of the new session exists; tell the peer so it replaces its own (:5748-5752).
            self.send_session_refresh(from, p.reship_chain).await;
        }
        self.maybe_serve_pending_chain(from).await;
    }

    // ───── session refresh ─────────────────────────────────────────────

    /// `handleRatchetFailure` and `startSessionRefresh` (ChatStore+SessionRefresh.swift:24-72).
    async fn handle_ratchet_failure(&self, peer: &[u8]) {
        let eligible = self.contact(peer).is_some_and(|c| !c.blocked);
        let now = self.now();
        let started = self.st().refresher.start(peer, false, now, eligible);
        self.changed();
        if started == RefreshStart::Started {
            self.request_bundle(peer).await;
        } else {
            self.diag(format!("session refresh not started: {started:?}"));
        }
    }

    /// `reshipDeliveryChain(toPeer:)`: after a transfer, a fresh delivery token chain for `peer` (no cooldown; the chain cursors
    /// are not part of a snapshot). True when a chain went out. Used by `backup::restore::run_post_import_task`.
    pub async fn reship_delivery_chain(&self, peer: &[u8]) -> bool {
        self.serve_chain(peer, 0.0).await
    }

    /// Start a refresh on purpose (after a restore or a transfer, `reship_chain` true).
    pub async fn start_session_refresh(&self, peer: &[u8], reship_chain: bool) -> RefreshStart {
        let eligible = self.contact(peer).is_some_and(|c| !c.blocked);
        let now = self.now();
        let started = self.st().refresher.start(peer, reship_chain, now, eligible);
        self.changed();
        if started == RefreshStart::Started {
            self.request_bundle(peer).await;
        }
        started
    }

    /// `sendSessionRefresh` (ChatStore+SessionRefresh.swift:93-117).
    async fn send_session_refresh(&self, peer: &[u8], reship_chain: bool) {
        let sealed = match self.seal(peer, &rand_bytes(), &[InnerKind::SessionRefresh.byte()]) {
            Ok(s) => s,
            Err(e) => {
                self.diag(format!("sessionRefresh encrypt failed: {e}"));
                return;
            }
        };
        if !self.persist() {
            self.diag("sessionRefresh ABORTED: session persist failed, nothing sent");
            return;
        }
        let _ = self.0.client.fanout_chain_seed(peer, 1, &sealed).await;
        self.emit(MessengerEvent::SessionRenewed { peer: peer.to_vec(), show_row: true }).await;
        if reship_chain {
            self.serve_chain(peer, 0.0).await;
        }
    }

    /// `handleSessionRefreshEnvelope` (ChatStore+SessionRefresh.swift:119-131).
    async fn on_incoming_refresh(&self, peer: &[u8], empty_body: bool, was_prekey: bool) {
        let now = self.now();
        let (outcome, show) = self.st().refresher.on_incoming(peer, empty_body, was_prekey, now);
        if outcome != crate::refresh::ReceiverOutcome::SessionRenewed {
            self.diag("sessionRefresh ignored (not a PreKey message or non-empty body)");
            return;
        }
        let served_before = {
            let mut st = self.st();
            let c = st.contacts.get_mut(peer);
            c.map(|c| {
                c.session_established = true;
                c.last_chain_served_at.is_some()
            })
        };
        self.changed();
        self.emit(MessengerEvent::SessionRenewed { peer: peer.to_vec(), show_row: show }).await;
        // A chain we served before this refresh was sealed with the session the peer lost (after a restore it has none at
        // all): it cannot read it and has nothing to send to us with. Serve a fresh one under the new session now, past the
        // cooldown. Bounded: a refresh only counts after the session replacement gate (11.8), which a contact passes once
        // per bundle we served it.
        if served_before == Some(true) {
            self.serve_chain(peer, 0.0).await;
        }
    }
}

fn inner_name(i: &Inner) -> &'static str {
    match i {
        Inner::SentTranscript(_) => "sentTranscript",
        Inner::ReadSync(_) => "readSync",
        Inner::AccountSync(_) => "accountSync",
        Inner::DeviceList(_) => "deviceList",
        Inner::PqDeviceList(_) => "pqDeviceList",
        _ => "inner",
    }
}

#[cfg(test)]
mod clock_check_tests {
    use super::*;

    #[test]
    fn one_clock_check_per_day_not_per_message() {
        let t = 1_800_000_000.0;
        assert!(clock_check_due(None, t));
        assert!(!clock_check_due(Some(t), t));
        assert!(!clock_check_due(Some(t), t + CLOCK_CHECK_EVERY_SECS - 1.0));
        assert!(clock_check_due(Some(t), t + CLOCK_CHECK_EVERY_SECS));
        assert!(clock_check_due(Some(t), t - 3600.0), "clock set back");
    }
}
