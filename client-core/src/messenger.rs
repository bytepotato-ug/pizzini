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

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use pizzini_crypto_core::{extract_bundle_verify_key, DeviceStore, SealReceiveError};
use tokio::sync::mpsc;

use crate::client::{Client, Event, HelloSigner, LinkState};
use crate::envelope::{decode_inner, Inner, InnerKind, Rejection};
use crate::fleet::{RelayOutcome, SendVerdict};
use crate::outbox::{AckVerdict, MessageId, Outbox, OutboxEntry, Status};
use crate::refresh::{BundleDecision, Start as RefreshStart, SessionRefresher};
use crate::token::{self, Chain, Token};
use crate::wire::Incoming;

/// Seconds since 1970. A test substitutes its own.
pub type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0))
}

/// Per contact message timer default: 1 day (Models.swift:324-330, ChatStore.swift:3211 `defaultTTLSeconds`).
pub const DEFAULT_TTL_SECONDS: u32 = 24 * 60 * 60;
/// 6 h between bundle answers for one requester, and between bundle coupled chain serves (Models.swift:387).
pub const CHAIN_SERVE_COOLDOWN: f64 = 6.0 * 60.0 * 60.0;
/// 30 min between chain refresh answers (Models.swift:400).
pub const CHAIN_REFRESH_COOLDOWN: f64 = 30.0 * 60.0;
/// A consumer asks for a new chain at most once an hour per contact (ChatStore.swift:2987).
pub const CHAIN_ROTATION_REQUEST_COOLDOWN: f64 = 60.0 * 60.0;
/// Texts held per contact while a chain is missing (ChatStore.swift:2972).
pub const MAX_PENDING_SENDS_PER_CONTACT: usize = 16;
/// A decoy for an unknown requester: 6 h per peer, one a minute overall, 1860 bytes after 900 to 1100 ms
/// (ChatStore.swift:2284-2316, 2353-2392).
pub const DECOY_PER_PEER_COOLDOWN: f64 = 6.0 * 60.0 * 60.0;
pub const DECOY_AGGREGATE_PER_MINUTE: usize = 1;
pub const DECOY_BUNDLE_SIZE: usize = 1860;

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
        self.list.lock().map(|l| l.clone()).unwrap_or_default()
    }
    fn sign_device(&self, message: &[u8]) -> Option<Vec<u8>> {
        self.store.lock().ok()?.device_sign(message).ok()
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
}

impl Default for MessengerConfig {
    fn default() -> Self {
        Self {
            clock: system_clock(),
            tick_interval: Some(Duration::from_secs(30)),
            event_capacity: 256,
            decoy_delay: (Duration::from_millis(900), Duration::from_millis(1100)),
            chain_length: token::DEFAULT_LENGTH,
        }
    }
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
}

/// What a send did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendOutcome {
    /// Sealed, in the outbox. `relayed` is whether at least one relay took the bytes.
    Sent { message_id: MessageId, relayed: bool },
    /// No chain yet: the text waits and a bundle request is on its way (ChatStore.swift:3096-3123).
    Queued,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessengerEvent {
    /// A message from a contact. Persist it, then `confirm_received(receipt)`: the ACK goes out only then.
    /// `needs_ack` is false for kinds that are never acknowledged (PROTOCOL 11.3).
    Received { receipt: u64, from: Vec<u8>, message_id: MessageId, inner: Inner, sealed_size: usize, needs_ack: bool },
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
    /// The peer's chain seed is installed: we can send.
    ChainInstalled { peer: Vec<u8> },
    /// A text that waited for a chain went out (or failed).
    QueuedSent { peer: Vec<u8>, outcome: Result<SendOutcome, MessengerError> },
    /// The contact table, outbox or refresh log changed: save `export_state`.
    StateChanged,
    /// A line for the host's diagnostic log (no key material, no content).
    Diag(String),
    /// The answer to `PizziniClient::request_status` on one relay link.
    RelayStatus { relay: String, status: crate::wire::RelayStatus },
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
        }
    }
}

struct Receipt {
    from: Vec<u8>,
    message_id: MessageId,
}

struct State {
    contacts: HashMap<Vec<u8>, Contact>,
    outbox: Outbox,
    refresher: SessionRefresher,
    pending_sends: HashMap<Vec<u8>, Vec<String>>,
    rotation_requested_at: HashMap<Vec<u8>, f64>,
    decoy_last: HashMap<Vec<u8>, f64>,
    decoy_recent: Vec<f64>,
    receipts: HashMap<u64, Receipt>,
    next_receipt: u64,
}

struct Inner_ {
    client: Arc<Client>,
    store: Arc<Mutex<DeviceStore>>,
    persister: Arc<dyn Persister>,
    cfg: MessengerConfig,
    own: Vec<u8>,
    state: Mutex<State>,
    events: mpsc::Sender<MessengerEvent>,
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
        cfg: MessengerConfig,
    ) -> Result<(Messenger, mpsc::Receiver<MessengerEvent>), MessengerError> {
        let own = store.lock().map_err(|_| MessengerError::Lock)?.identity_public_bytes();
        let (etx, erx) = mpsc::channel(cfg.event_capacity.max(1));
        let tick_interval = cfg.tick_interval;
        let m = Messenger(Arc::new(Inner_ {
            client,
            store,
            persister,
            cfg,
            own,
            state: Mutex::new(State {
                contacts: HashMap::new(),
                outbox: Outbox::new(),
                refresher: SessionRefresher::new(),
                pending_sends: HashMap::new(),
                rotation_requested_at: HashMap::new(),
                decoy_last: HashMap::new(),
                decoy_recent: Vec::new(),
                receipts: HashMap::new(),
                next_receipt: 1,
            }),
            events: etx,
        }));
        let pump = m.clone();
        let mut events_in = events_in;
        tokio::spawn(async move {
            // One event at a time, in order: the ratchet is order sensitive.
            while let Some(ev) = events_in.recv().await {
                pump.on_event(ev).await;
            }
        });
        if let Some(every) = tick_interval {
            let t = m.clone();
            tokio::spawn(async move {
                let mut iv = tokio::time::interval(every);
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    iv.tick().await;
                    t.tick().await;
                }
            });
        }
        Ok((m, erx))
    }

    // ───── helpers ─────────────────────────────────────────────────────

    fn now(&self) -> f64 {
        (self.0.cfg.clock)()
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
        match snap {
            Ok(b) => self.0.persister.persist(&b),
            Err(_) => false,
        }
    }

    fn seal(&self, peer: &[u8], id: &MessageId, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut s = self.0.store.lock().map_err(|_| "store lock".to_string())?;
        s.seal_send(peer, id, plaintext).map_err(|e| format!("{e}"))
    }

    fn connected(&self) -> bool {
        self.0.client.links().iter().any(|l| l.state() == LinkState::Connected)
    }

    /// One token per relay: the same chain value under each relay's own chain id (PROTOCOL 8.4, ChatStore.swift:1627).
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
        drop(st);
        self.changed();
        Some(t)
    }

    /// `rollbackV2DeliveryToken` (ChatStore.swift:3185-3200).
    fn rollback(&self, peer: &[u8], minted: u32) {
        let mut st = self.st();
        if let Some(chain) = st.contacts.get_mut(peer).and_then(|c| c.outbound_chain.as_mut()) {
            token::rollback(chain, minted);
        }
    }

    fn is_blocked(&self, peer: &[u8]) -> bool {
        self.st().contacts.get(peer).is_some_and(|c| c.blocked)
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

    pub fn outbox_entry(&self, id: &MessageId) -> Option<OutboxEntry> {
        self.st().outbox.get(id).cloned()
    }

    pub fn pending_text_count(&self, peer: &[u8]) -> usize {
        self.st().pending_sends.get(peer).map_or(0, Vec::len)
    }

    /// Add a contact (the card was scanned or pasted) and start the bundle request (ChatStore.swift `addContact`, PROTOCOL 4.3).
    /// An existing contact is treated as a retry of the bundle request.
    pub async fn add_contact(&self, identity: &[u8]) -> Result<(), MessengerError> {
        if !is_identity(identity) || identity == self.0.own.as_slice() {
            return Err(MessengerError::BadIdentity);
        }
        if self.is_blocked(identity) {
            return Err(MessengerError::Blocked);
        }
        {
            let mut s = self.0.store.lock().map_err(|_| MessengerError::Lock)?;
            s.register_peer(identity);
        }
        let new = {
            let mut st = self.st();
            let new = !st.contacts.contains_key(identity);
            st.contacts.entry(identity.to_vec()).or_insert_with(|| Contact::new(identity.to_vec()));
            new
        };
        if new && !self.persist() {
            return Err(MessengerError::PersistFailed);
        }
        self.changed();
        self.request_bundle(identity).await;
        Ok(())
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

    pub fn set_blocked(&self, peer: &[u8], blocked: bool) -> bool {
        let ok = self.st().contacts.get_mut(peer).map(|c| c.blocked = blocked).is_some();
        if ok {
            self.changed();
        }
        ok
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
        if !self.connected() {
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

    /// `sendV2` (ChatStore.swift:2470-2610).
    async fn send_v2(&self, peer: &[u8], text: &str, tok: Token) -> Result<SendOutcome, MessengerError> {
        let id: MessageId = rand_bytes();
        let mut inner = vec![InnerKind::Chat.byte()];
        inner.extend_from_slice(text.as_bytes());
        let sealed = match self.seal(peer, &id, &inner) {
            Ok(s) => s,
            Err(e) => {
                // The cursor advanced for a frame that never reached the wire path: give the index back (:2490-2500).
                self.rollback(peer, tok.index);
                return Err(MessengerError::Crypto(e));
            }
        };
        let ttl = self.contact(peer).map_or(DEFAULT_TTL_SECONDS, |c| c.ttl_seconds);
        let now = self.now();
        let wire_token = token::encode_token(&tok).to_vec();
        self.st().outbox.insert(OutboxEntry::new(id, peer.to_vec(), sealed.clone(), wire_token, f64::from(ttl), now));
        // Fail closed: the ratchet advanced. If that is not saved, the ciphertext must not reach the wire (:2523-2550).
        if !self.persist() {
            self.st().outbox.mark_failed(&id, now);
            self.changed();
            return Err(MessengerError::PersistFailed);
        }
        let r = self.0.client.fanout_send(peer, 1, &sealed, ttl, &self.scoped(&tok)).await;
        let relayed = r.outcomes.iter().any(|(_, o)| *o == RelayOutcome::Ack);
        if relayed {
            self.st().outbox.mark_relayed(&id, now);
            self.emit(MessengerEvent::Relayed { message_id: id }).await;
        }
        self.changed();
        self.maybe_request_proactive_rotation(peer).await;
        Ok(SendOutcome::Sent { message_id: id, relayed })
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
        self.emit_ack(&r.from, &r.message_id).await;
        Ok(())
    }

    /// Open receipts the app has not confirmed (a crash loses them with the process; the sender's retry or the TTL settles it).
    pub fn unconfirmed_receipts(&self) -> usize {
        self.st().receipts.len()
    }

    async fn emit_ack(&self, peer: &[u8], message_id: &MessageId) {
        let Some(tok) = self.mint(peer) else {
            self.diag("cannot emit ACK: chain missing or exhausted");
            self.recover_chain_after_exhaustion(peer).await;
            return;
        };
        let mut inner = vec![InnerKind::Ack.byte()];
        inner.extend_from_slice(message_id);
        let sealed = match self.seal(peer, &rand_bytes(), &inner) {
            Ok(s) => s,
            Err(e) => {
                self.diag(format!("failed to emit ACK: {e}"));
                self.rollback(peer, tok.index);
                return;
            }
        };
        if !self.persist() {
            self.diag("ACK ABORTED: session persist failed, no ciphertext on wire");
            self.rollback(peer, tok.index);
            return;
        }
        let r = self.0.client.fanout_ack(peer, 1, &sealed, DEFAULT_TTL_SECONDS, &self.scoped(&tok)).await;
        if !r.outcomes.iter().any(|(_, o)| *o == RelayOutcome::Ack) {
            self.rollback(peer, tok.index);
        }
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
            if !chain.should_rotate() {
                return;
            }
            if st.rotation_requested_at.get(peer).is_some_and(|last| now - last < CHAIN_ROTATION_REQUEST_COOLDOWN) {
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
        let _ = self.0.client.fanout_send(peer, 1, &sealed, CHAIN_REFRESH_COOLDOWN as u32, &self.scoped(&tok)).await;
        self.st().rotation_requested_at.insert(peer.to_vec(), now);
    }

    /// The outbox walk (`runRetryWalk`, ChatStore.swift:5397-5470): expire, retry, collect.
    pub async fn tick(&self) {
        let now = self.now();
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
                let r = self.0.client.fanout_send(&e.recipient_peer_id, 1, &e.sealed, e.ttl as u32, &self.scoped(&tok)).await;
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
        }
        self.changed();
    }

    // ───── incoming ────────────────────────────────────────────────────

    async fn on_event(&self, ev: Event) {
        match ev {
            Event::State { state: LinkState::Connected, .. } => self.tick().await,
            Event::State { .. } | Event::HelloV4EndedWithoutAnyFrame { .. } => {}
            Event::Frame { relay, frame } => match frame {
                Incoming::Send { sealed } | Incoming::Ack { sealed } => self.handle_sealed(&sealed).await,
                Incoming::ChainSeed { sealed, .. } => self.handle_chain_seed_frame(&sealed).await,
                Incoming::BundleRequest { from, from_device } => self.handle_bundle_request(&from, from_device).await,
                Incoming::BundleResponse { from, bundle, .. } => self.handle_bundle_response(&from, &bundle).await,
                // The relay's self report. The host compares the binary hash with the transparency log (the
                // iOS RelayAttestationView). It is also proof that the relay has processed this connection's
                // HELLO and registered the route: frames on one connection are handled in order (relay
                // main.rs registers the route before its frame loop).
                Incoming::Status(status) => self.emit(MessengerEvent::RelayStatus { relay, status }).await,
            },
        }
    }

    /// Decrypt, or say why not. `Ok(None)` means the frame is handled (a refresh started, a frame dropped).
    async fn open(&self, sealed: &[u8], pipe: &str) -> Option<pizzini_crypto_core::SealReceived> {
        let res = match self.0.store.lock() {
            Ok(mut s) => s.seal_receive(sealed),
            Err(_) => return None,
        };
        match res {
            Ok(r) => Some(r),
            Err(SealReceiveError::Ratchet { sender, sender_device, .. }) => {
                // Verified outer layer, broken inner ratchet: a lost or restored session (ChatStore.swift:4950-4961).
                self.diag(format!("{pipe}: ratchet decrypt failed, session refresh candidate"));
                if sender_device == 1 && sender != self.0.own {
                    self.handle_ratchet_failure(&sender).await;
                }
                None
            }
            Err(SealReceiveError::UnknownDevice) | Err(SealReceiveError::DeviceProof) => {
                self.diag(format!("{pipe}: frame from a device the gate does not know (linked devices are stage 4), dropped"));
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

    /// `handleSealedFrame` (ChatStore.swift:4935-5121).
    async fn handle_sealed(&self, sealed: &[u8]) {
        let Some(rx) = self.open(sealed, "sealed").await else { return };
        // The ratchet advanced: save it before anything else (:4977-4982).
        let _ = self.persist();
        let peer = rx.sender_identity_pub.clone();
        if self.is_blocked(&peer) {
            return;
        }
        if peer == self.0.own || rx.sender_device != 1 {
            self.diag("envelope from an own or linked device dropped (stage 4)");
            return;
        }
        if self.contact(&peer).is_none() {
            self.diag("DROPPED sealed frame from an unknown peer");
            return;
        }
        // A relay queue redelivery or the copy from another relay: never an ACK (:5010-5036).
        if rx.is_duplicate {
            return;
        }
        let inner = match decode_inner(&rx.plaintext) {
            Ok(i) => i,
            Err(Rejection::UnknownKind(k)) => {
                self.emit(MessengerEvent::UnknownEnvelope { from: peer, kind: k }).await;
                return;
            }
            Err(r) => {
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
            Inner::ChainSeedDelivery(chain) => self.install_chain(&peer, chain).await,
            Inner::ChainRefreshRequest => {
                // Device 1 only; the 30 minute cooldown bounds a buggy peer (ChatStore.swift:3208-3225, 5088-5101).
                self.serve_chain(&peer, CHAIN_REFRESH_COOLDOWN).await;
            }
            Inner::SessionRefresh { empty_body } => self.on_incoming_refresh(&peer, empty_body, rx.was_prekey).await,
            inner @ (Inner::SentTranscript(_) | Inner::ReadSync(_) | Inner::AccountSync(_) | Inner::DeviceList(_)) => {
                // Only our own devices may send these, a contact's are dropped without a trace (:5057-5062); the
                // device list kind is the stage 4 path.
                self.diag(format!("dropped a {:?} from a contact device", inner_name(&inner)));
            }
            other => {
                let needs_ack = matches!(
                    other,
                    Inner::Chat { .. } | Inner::FileChunk(_) | Inner::Action { .. }
                );
                self.deliver(peer, mid, other, rx.plaintext.len(), needs_ack).await;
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
        let receipt = {
            let mut st = self.st();
            let r = st.next_receipt;
            st.next_receipt += 1;
            if needs_ack {
                st.receipts.insert(r, Receipt { from: from.clone(), message_id });
            }
            r
        };
        self.emit(MessengerEvent::Received { receipt, from, message_id, inner, sealed_size: size, needs_ack }).await;
    }

    /// `handleChainSeedFrame` (ChatStore.swift:4758-4856): the no token pipe carries exactly two kinds.
    async fn handle_chain_seed_frame(&self, sealed: &[u8]) {
        let Some(rx) = self.open(sealed, "chain-seed-frame").await else { return };
        let _ = self.persist();
        let peer = rx.sender_identity_pub.clone();
        if rx.is_duplicate || self.is_blocked(&peer) {
            return;
        }
        if peer == self.0.own || rx.sender_device != 1 || self.contact(&peer).is_none() {
            self.diag("chain-seed-frame from an own, linked or unknown sender dropped");
            return;
        }
        match decode_inner(&rx.plaintext) {
            Ok(Inner::SessionRefresh { empty_body }) => self.on_incoming_refresh(&peer, empty_body, rx.was_prekey).await,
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
    }

    // ───── bundles and chains ──────────────────────────────────────────

    /// `didReceiveBundleRequestFrom` (ChatStore.swift:5598-5660).
    async fn handle_bundle_request(&self, from: &[u8], from_device: u8) {
        if self.is_blocked(from) {
            return;
        }
        if self.contact(from).is_none() {
            // F-402: a same shape, same timing decoy hides contact list membership from the relay.
            self.emit_decoy(from, from_device).await;
            return;
        }
        let now = self.now();
        if self.contact(from).and_then(|c| c.last_bundle_served_at).is_some_and(|t| now - t < CHAIN_SERVE_COOLDOWN) {
            self.diag("BUNDLE_REQUEST rate limited (6 h per requester)");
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
        self.changed();
        // Right after the bundle, a fresh chain (the root is registered with every relay first).
        self.serve_chain(from, CHAIN_SERVE_COOLDOWN).await;
        // The peer proved it has us in its contacts: ask for its bundle too (closes the asymmetric pairing, :5648-5652).
        if !self.contact(from).is_some_and(|c| c.session_established) {
            self.request_bundle(from).await;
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
        tokio::spawn(async move {
            tokio::time::sleep(lo + Duration::from_millis(jitter)).await;
            let decoy = {
                let mut v = vec![0u8; DECOY_BUNDLE_SIZE];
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
        let now = self.now();
        let Some(c) = self.contact(peer) else { return false };
        if c.last_chain_served_at.is_some_and(|t| now - t < cooldown) {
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
        // 1. REGISTER_CHAIN on every relay BEFORE the peer can present a token.
        let mut ids = HashMap::new();
        for l in self.0.client.links() {
            if let Ok(id) = token::relay_scoped_chain_id(&chain.chain_id, &l.delivery_token_namespace()) {
                ids.insert(l.descriptor().host.clone(), id);
            }
        }
        let reg = self.0.client.fanout_register_chain(&ids, chain.root, chain.length).await;
        if reg.verdict != SendVerdict::Delivered {
            self.diag(format!("chain registration reached no relay ({:?}), seed not shipped", reg.verdict));
            return false;
        }
        // 2. The seed rides the ratchet, on the no token frame.
        let mut inner = vec![InnerKind::ChainSeedDelivery.byte()];
        inner.extend_from_slice(&token::encode_chain(&chain));
        let sealed = match self.seal(peer, &rand_bytes(), &inner) {
            Ok(s) => s,
            Err(e) => {
                self.diag(format!("chainSeedDelivery encrypt failed: {e}"));
                return false;
            }
        };
        if !self.persist() {
            self.diag("chainSeedDelivery ABORTED: session persist failed, no ciphertext on wire");
            return false;
        }
        let r = self.0.client.fanout_chain_seed(peer, 1, &sealed).await;
        if r.verdict != SendVerdict::Delivered {
            return false;
        }
        // Only a chain that went out starts the cooldown (:3460-3466).
        if let Some(c) = self.st().contacts.get_mut(peer) {
            c.last_chain_served_at = Some(now);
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
        let unchanged = contact.peer_verify_key.as_deref() == Some(vk.as_slice());
        let decision = self.st().refresher.on_bundle(from, bundle, contact.session_established, unchanged, now);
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
            self.diag(format!("initiateSession failed: {e}"));
            return;
        }
        {
            let mut st = self.st();
            st.refresher.after_session_initiated(from, bundle);
            if let Some(c) = st.contacts.get_mut(from) {
                // A peer that rotated its identity invalidates our outbound chain: its root was registered under the old state (:5735-5741).
                if c.peer_verify_key.is_some() && !unchanged {
                    c.outbound_chain = None;
                }
                c.peer_verify_key = Some(vk);
                c.session_established = true;
            }
        }
        let _ = self.persist();
        self.changed();
        self.emit(MessengerEvent::SessionEstablished { peer: from.to_vec() }).await;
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
        if let Some(c) = self.st().contacts.get_mut(peer) {
            c.session_established = true;
        }
        self.changed();
        self.emit(MessengerEvent::SessionRenewed { peer: peer.to_vec(), show_row: show }).await;
    }
}

fn inner_name(i: &Inner) -> &'static str {
    match i {
        Inner::SentTranscript(_) => "sentTranscript",
        Inner::ReadSync(_) => "readSync",
        Inner::AccountSync(_) => "accountSync",
        Inner::DeviceList(_) => "deviceList",
        _ => "inner",
    }
}
