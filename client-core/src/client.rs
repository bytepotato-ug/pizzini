//! The relay client: one `Link` per relay of the fleet, each with the
//! connection lifecycle of `RelayClient.swift` (dial, HELLO, receive loop,
//! cover traffic, state), plus the reconnect policy the Swift host
//! (`ChatStore`) wraps around it, and the fanout over all links.
//!
//! What the relay does NOT do shapes the API (PROTOCOL 7.5, 7.12): it never
//! acknowledges a frame, it deletes a queued frame once it has written it to a
//! socket, and it drops anything it dislikes without a word. So
//!
//! * "relayed" is the completion of the socket write (`RelayOutcome::Ack`),
//!   exactly as in Swift (`Outbox.swift`, `ChatStore.swift:2395-2403`);
//! * the only proof of delivery is the end to end ACK, an ordinary sealed
//!   frame the application builds and sends AFTER it has persisted the message
//!   (`Link::send_ack`). The client core never sends one by itself;
//! * events are handed over one at a time through a bounded channel. The link
//!   does not read the next frame from the socket while the channel is full,
//!   so a consumer that is still persisting slows the relay down instead of
//!   losing frames. This is the only back pressure there is.
//!
//! Rules copied from Swift carry a `Swift:` comment with the source.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::RngCore;
use tokio::io::{AsyncWriteExt, WriteHalf};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::task::JoinHandle;

use crate::connector::{BoxStream, Connector};
use crate::fleet::{relay_fanout_verdict, RelayDescriptor, RelayOutcome, SendVerdict};
use crate::wire::{
    self, device_in_range, encode_framed, hello_signing_message, parse_incoming, BundleRequest, Frame, FrameReader,
    FromAddressed, Hello, Incoming, Routed, COVER_PAYLOAD_LEN, HELLO_NONCE_LEN, HELLO_SIG_LEN, KEY_LEN, MAX_LIST_BYTES,
    MAX_TTL_SECONDS,
};

// ---------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------

/// What the client needs from the key store (`HelloSigner`, `DeviceHelloAuth`
/// of `RelayClient.swift`). Both signatures are XEd25519 over `message`
/// VERBATIM: `message` is already `u16_be(len(tag)) || tag || payload`
/// (`wire::hello_signing_message`), so the signer is a plain signature
/// primitive. `PizziniStore::identity_sign` composes the prefix itself and is
/// therefore not the right call here.
pub trait HelloSigner: Send + Sync + 'static {
    /// 64 byte signature of the identity key over `message`.
    fn sign_identity(&self, message: &[u8]) -> Option<Vec<u8>>;
    /// Version 4 only: the 33 byte public key of this device.
    fn device_public(&self) -> Option<Vec<u8>> {
        None
    }
    /// Version 4 only: the newest signed device list (at most 381 bytes, may be empty).
    fn device_list(&self) -> Vec<u8> {
        Vec::new()
    }
    /// Version 4 only: 64 byte signature of the device key over `message`.
    fn sign_device(&self, _message: &[u8]) -> Option<Vec<u8>> {
        None
    }
    /// Version 5 only: the account's `Q_id` certificate (`pq::CERT_LEN`, 5371 bytes), `None` when the account has no `Q_id`.
    fn pq_certificate(&self) -> Option<Vec<u8>> {
        None
    }
    /// Version 5 only: ML-DSA-65 signature of `Q_id` over `message` under the context `wire::HELLO_PQ_CONTEXT`.
    fn sign_pq(&self, _message: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// Timers. `Default` is Swift's production values.
#[derive(Debug, Clone)]
pub struct Timing {
    /// Silence on the outgoing side after which a COVER frame goes out
    /// (Swift: `coverInterval` 30 s). Checked every half interval.
    pub cover_interval: Duration,
    /// Whole dial, all retries included (Swift: `dialBudget` 7 minutes).
    pub dial_budget: Duration,
    /// Dial retries after a failed attempt (Swift: `maxSocksRetries` 4) ...
    pub dial_retries: u32,
    /// ... spaced by this (Swift: `socksRetryDelay` 5 s).
    pub dial_retry_delay: Duration,
    /// Per relay reconnect backoff, doubling from the floor to the ceiling,
    /// no attempt cap (Swift: `ChatStore.perRelayBackoffFloor` 2 s, ceiling 60 s).
    pub backoff_floor: Duration,
    pub backoff_ceiling: Duration,
    /// How long a caller waits for the socket write of one frame before the
    /// outcome is `Timeout` (the Swift doc of `RelayOutcome.timeout` names a
    /// per relay timeout without fixing it; 30 s).
    pub send_timeout: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            cover_interval: Duration::from_secs(30),
            dial_budget: Duration::from_secs(7 * 60),
            dial_retries: 4,
            dial_retry_delay: Duration::from_secs(5),
            backoff_floor: Duration::from_secs(2),
            backoff_ceiling: Duration::from_secs(60),
            send_timeout: Duration::from_secs(30),
        }
    }
}

pub struct ClientConfig {
    /// The 33 byte identity public key, the peer id.
    pub peer_id: Vec<u8>,
    /// The 33 byte delivery token verify key (PROTOCOL 3.4).
    pub verify_key: Vec<u8>,
    /// This install's device id, 1 is the primary.
    pub device_id: u8,
    /// HELLO version of the NEXT connections, 3 or 4. The host decides
    /// (`RelayWireDecision`, PROTOCOL 7.13.10); a device other than 1 always
    /// needs 4. Change it later with `Client::set_hello_version`.
    pub hello_version: u8,
    pub signer: Arc<dyn HelloSigner>,
    pub relays: Vec<RelayDescriptor>,
    pub connector: Arc<dyn Connector>,
    pub timing: Timing,
    /// Capacity of the event channel.
    pub event_capacity: usize,
}

impl ClientConfig {
    pub const DEFAULT_EVENT_CAPACITY: usize = 256;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    PeerId,
    VerifyKey,
    Device,
    HelloVersion,
    NoRelays,
}

// ---------------------------------------------------------------------
// State and events
// ---------------------------------------------------------------------

/// `RelayClient.State` without `connectingToTor`: Tor progress belongs to the
/// Tor client (`pizzini_crypto_core::tor::status`), not to a relay link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkState {
    Idle,
    Connecting,
    Connected,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// `relayClient(_:didChange:)`, only when the state really changed.
    State { relay: String, state: LinkState },
    /// A frame the relay delivered.
    Frame { relay: String, frame: Incoming },
    /// `helloV4EndedWithoutAnyFrame`: a connection that had sent a version 4
    /// HELLO ended before the relay sent one frame (PROTOCOL 7.13.10).
    HelloV4EndedWithoutAnyFrame { relay: String },
}

// ---------------------------------------------------------------------
// Link
// ---------------------------------------------------------------------

struct OutFrame {
    bytes: Vec<u8>,
    done: Option<oneshot::Sender<Result<(), String>>>,
}

struct ActiveConn {
    tx: mpsc::Sender<OutFrame>,
    wire_version: u8,
    /// STATUS requests put into the queue of this connection, and answers read from it.
    status_asked: u64,
    status_answered: watch::Sender<u64>,
}

/// A STATUS answer still awaited: the count of answers of one connection, and the count that includes it.
type Barrier = (watch::Receiver<u64>, u64);

struct Shared {
    peer_id: Vec<u8>,
    verify_key: Vec<u8>,
    device_id: u8,
    hello_version: Mutex<u8>,
    signer: Arc<dyn HelloSigner>,
    connector: Arc<dyn Connector>,
    timing: Timing,
    events: mpsc::Sender<Event>,
    /// Set when the event receiver is gone: every link stops for good.
    closed: AtomicBool,
}

#[derive(Clone)]
enum PushReg {
    Apns(Vec<u8>),
    UnifiedPush(String),
}

impl PushReg {
    fn frame(&self) -> Frame {
        match self {
            PushReg::Apns(token) => Frame::RegisterPush { token: token.clone() },
            PushReg::UnifiedPush(endpoint) => Frame::RegisterPushUnified { endpoint: endpoint.clone() },
        }
    }
}

struct LinkInner {
    shared: Arc<Shared>,
    desc: RelayDescriptor,
    state: Mutex<LinkState>,
    conn: Mutex<Option<ActiveConn>>,
    /// Swift: `pushToken`, re-sent after every reconnect. A device has one
    /// registration: an APNs token or a UnifiedPush endpoint.
    push_token: Mutex<Option<PushReg>>,
    want: watch::Sender<bool>,
    kick: Notify,
    last_sent: Mutex<Instant>,
    /// Which of the pinned channel keys (`desc.pq_keys`) the next connection uses: the newest first, the next one after a
    /// handshake that failed (a relay that already retired the newest key's predecessor or has not got the newest yet).
    key_index: std::sync::atomic::AtomicUsize,
    /// Set when the relay sent the refusal notice of PROTOCOL 7.14.5a on the current connection: the account's post-quantum
    /// identity is not the one the relay remembers. Read once by `run_link`, which then waits much longer than the ordinary
    /// backoff before the next attempt (hammering changes nothing: the pin lapses with time, not with retries).
    /// The reason of the refusal notice this connection got (PROTOCOL 7.14.5a), 0 when there was none.
    refused: AtomicU8,
    /// Set by the host when it must not hand this relay anything more to carry (the operator withdrew the build the relay
    /// runs). The connection, the status request and every received frame stay as they are, so the warning that explains
    /// the block stays visible; only frames the client would write are refused (see `Link::send`).
    outbound_blocked: AtomicBool,
}

/// One relay. Cheap to clone.
#[derive(Clone)]
pub struct Link(Arc<LinkInner>);

impl Link {
    pub fn descriptor(&self) -> &RelayDescriptor {
        &self.0.desc
    }

    pub fn state(&self) -> LinkState {
        lock(&self.0.state).clone()
    }

    /// Refuse (`true`) or allow (`false`) every frame this client would send over this relay, except STATUS_REQUEST. A blocked
    /// call returns `RelayOutcome::NotAttempted` without touching the connection, so a fanout is still delivered through the
    /// other relays. The connection stays up and everything the relay sends keeps arriving. Takes effect for the next frame.
    pub fn set_outbound_blocked(&self, blocked: bool) {
        let was = self.0.outbound_blocked.swap(blocked, Ordering::SeqCst);
        if was && !blocked {
            // A connection made while blocked did not send the cached push registration.
            let cached = lock(&self.0.push_token).clone();
            if let (Some(reg), Some(c)) = (cached, lock(&self.0.conn).as_ref()) {
                if let Ok(bytes) = reg.frame().encode(c.wire_version).and_then(|p| encode_framed(&p)) {
                    let _ = c.tx.try_send(OutFrame { bytes, done: None });
                }
            }
        }
    }

    pub fn is_outbound_blocked(&self) -> bool {
        self.0.outbound_blocked.load(Ordering::SeqCst)
    }

    /// Stable bytes scoping delivery token chain ids to this relay (PROTOCOL 8.4).
    pub fn delivery_token_namespace(&self) -> Vec<u8> {
        crate::fleet::delivery_token_namespace(&self.0.desc.host, self.0.desc.port)
    }

    /// Version of the HELLO of the current connection, if connected.
    pub fn wire_version(&self) -> Option<u8> {
        lock(&self.0.conn).as_ref().map(|c| c.wire_version)
    }

    /// `RelayClient.canAddress(device:)`: device 1 always, other devices only on a
    /// version 4 connection. False when not connected.
    pub fn can_address(&self, device: u8) -> bool {
        match lock(&self.0.conn).as_ref() {
            Some(c) => can_address(c.wire_version, device),
            None => false,
        }
    }

    // ---- outgoing frames -------------------------------------------------

    /// SEND. The TTL is clamped to 7 days before it is written (Swift:
    /// `writeRoutedSealed`); the relay clamps again to 60 s .. 7 days.
    pub async fn send_sealed(&self, to: &[u8], to_device: u8, sealed: &[u8], ttl_seconds: u32, token: &[u8]) -> RelayOutcome {
        let f = Routed { to: to.to_vec(), to_device, ttl: ttl_seconds.min(MAX_TTL_SECONDS), token: token.to_vec(), sealed: sealed.to_vec() };
        self.send(Frame::Send(f), Some(to_device)).await
    }

    /// ACK: same shape as SEND; the sealed envelope carries `ackMarker || message_id`
    /// (PROTOCOL 11.3). Call it only after the received message is persisted.
    pub async fn send_ack(&self, to: &[u8], to_device: u8, sealed: &[u8], ttl_seconds: u32, token: &[u8]) -> RelayOutcome {
        let f = Routed { to: to.to_vec(), to_device, ttl: ttl_seconds.min(MAX_TTL_SECONDS), token: token.to_vec(), sealed: sealed.to_vec() };
        self.send(Frame::Ack(f), Some(to_device)).await
    }

    /// BUNDLE_REQUEST with a hashcash nonce computed by the caller
    /// (`hashcash::bundle_nonce`).
    pub async fn request_bundle(&self, to: &[u8], to_device: u8, hashcash_nonce: u64) -> RelayOutcome {
        let f = BundleRequest {
            to: to.to_vec(),
            to_device,
            from: self.0.shared.peer_id.clone(),
            from_device: self.0.shared.device_id,
            hashcash_nonce,
        };
        self.send(Frame::BundleRequest(f), Some(to_device)).await
    }

    pub async fn send_bundle(&self, to: &[u8], to_device: u8, bundle: &[u8]) -> RelayOutcome {
        let f = self.from_addressed(to, to_device, bundle);
        self.send(Frame::BundleResponse(f), Some(to_device)).await
    }

    /// CHAIN_SEED_DELIVERY (type 13), the no token pipe for the first seed.
    pub async fn send_chain_seed(&self, to: &[u8], to_device: u8, sealed: &[u8]) -> RelayOutcome {
        let f = self.from_addressed(to, to_device, sealed);
        self.send(Frame::ChainSeedDelivery(f), Some(to_device)).await
    }

    /// REGISTER_CHAIN for the chain this device minted. `chain_id` is the
    /// relay scoped id (PROTOCOL 8.4). The relay never answers.
    pub async fn register_chain(&self, chain_id: [u8; 16], root: [u8; 32], length: u32, version: u8) -> RelayOutcome {
        self.send(Frame::RegisterChain { chain_id, root, length, version }, None).await
    }

    /// DEREGISTER_CHAIN: withdraw a chain this device registered. `chain_id` is the relay scoped id. `mode` 0 removes it
    /// now, 1 lets it run out after the relay's grace period. The relay never answers.
    pub async fn deregister_chain(&self, chain_id: [u8; 16], mode: u8) -> RelayOutcome {
        self.send(Frame::DeregisterChain { chain_id, mode }, None).await
    }

    /// STATUS_REQUEST; the answer arrives as `Incoming::Status`. Idempotent;
    /// the reference client asks on every connect.
    pub async fn request_status(&self) -> RelayOutcome {
        self.send(Frame::StatusRequest, None).await
    }

    /// Cache the push token and register it now if connected; it is re-sent
    /// after every reconnect (Swift: `registerPush`).
    pub async fn register_push(&self, token: &[u8]) -> RelayOutcome {
        self.register(PushReg::Apns(token.to_vec())).await
    }

    /// Cache a UnifiedPush endpoint URL (the distributor's HTTPS endpoint) and
    /// register it now if connected; re-sent after every reconnect like the
    /// APNs token (docs/PROTOCOL.md 7.10a). An endpoint the codec refuses is
    /// answered with `Nack` and not cached. A relay without UnifiedPush drops
    /// the frame silently, the relay never answers REGISTER_PUSH.
    pub async fn register_push_unified(&self, endpoint: &str) -> RelayOutcome {
        if let Err(e) = wire::check_unified_push_endpoint(endpoint.as_bytes()) {
            return RelayOutcome::Nack { reason: e.to_string() };
        }
        self.register(PushReg::UnifiedPush(endpoint.to_string())).await
    }

    async fn register(&self, reg: PushReg) -> RelayOutcome {
        *lock(&self.0.push_token) = Some(reg.clone());
        if self.state() == LinkState::Connected {
            self.send(reg.frame(), None).await
        } else {
            RelayOutcome::NotAttempted
        }
    }

    /// Release the relay's claim on the token (Swift: `deregisterPush`). Idempotent.
    pub async fn deregister_push(&self) -> RelayOutcome {
        *lock(&self.0.push_token) = None;
        if self.state() == LinkState::Connected {
            self.send(Frame::DeregisterPush, None).await
        } else {
            RelayOutcome::NotAttempted
        }
    }

    fn from_addressed(&self, to: &[u8], to_device: u8, rest: &[u8]) -> FromAddressed {
        FromAddressed {
            to: to.to_vec(),
            to_device,
            from: self.0.shared.peer_id.clone(),
            from_device: self.0.shared.device_id,
            rest: rest.to_vec(),
        }
    }

    /// Put a STATUS request behind what is already queued for this connection. A relay handles the frames of one connection in
    /// order, so its answer shows that it has handled everything written before. `None` when not connected.
    fn begin_barrier(&self) -> Option<Barrier> {
        let mut g = lock(&self.0.conn);
        let c = g.as_mut()?;
        let bytes = Frame::StatusRequest.encode(c.wire_version).and_then(|p| encode_framed(&p)).ok()?;
        c.tx.try_send(OutFrame { bytes, done: None }).ok()?;
        c.status_asked += 1;
        Some((c.status_answered.subscribe(), c.status_asked))
    }

    async fn send(&self, frame: Frame, device: Option<u8>) -> RelayOutcome {
        // The status request is the one frame a blocked link still writes: it only reads, and the host needs the answer to keep
        // the reason for the block current. Push registrations are held back too, they would tell the relay where to wake us.
        if self.is_outbound_blocked() && !matches!(frame, Frame::StatusRequest) {
            return RelayOutcome::NotAttempted;
        }
        // Swift: `guard let connection, state == .connected, canAddress(device:)`.
        let (tx, version) = {
            let g = lock(&self.0.conn);
            match g.as_ref() {
                Some(c) if device.map_or(true, |d| can_address(c.wire_version, d)) => (c.tx.clone(), c.wire_version),
                _ => return RelayOutcome::NotAttempted,
            }
        };
        let bytes = match frame.encode(version).and_then(|p| encode_framed(&p)) {
            Ok(b) => b,
            Err(e) => return RelayOutcome::Nack { reason: e.to_string() },
        };
        if matches!(frame, Frame::StatusRequest) {
            // Counted before it is queued, so that a barrier never takes this answer for its own.
            if let Some(c) = lock(&self.0.conn).as_mut().filter(|c| c.tx.same_channel(&tx)) {
                c.status_asked += 1;
            }
        }
        let (done_tx, done_rx) = oneshot::channel();
        if tx.try_send(OutFrame { bytes, done: Some(done_tx) }).is_err() {
            return RelayOutcome::NetworkError { reason: "send queue full or connection closing".into() };
        }
        match tokio::time::timeout(self.0.shared.timing.send_timeout, done_rx).await {
            Ok(Ok(Ok(()))) => RelayOutcome::Ack,
            Ok(Ok(Err(e))) => RelayOutcome::NetworkError { reason: e },
            Ok(Err(_)) => RelayOutcome::NetworkError { reason: "connection closed before the frame was written".into() },
            Err(_) => RelayOutcome::Timeout,
        }
    }
}

fn can_address(wire_version: u8, device: u8) -> bool {
    device == 1 || (wire_version == 4 && device_in_range(device))
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // A poisoned lock only means another thread panicked while holding a plain
    // value; the value is still consistent for everything stored here.
    m.lock().unwrap_or_else(|p| p.into_inner())
}

// ---------------------------------------------------------------------
// The link task
// ---------------------------------------------------------------------

enum End {
    /// `disconnect()` or shutdown.
    Stopped,
    /// The peer closed the stream (Swift: `.idle`).
    Closed,
    /// Anything else (Swift: `.failed`).
    Failed(String),
    /// The event receiver is gone.
    Gone,
}

impl LinkInner {
    async fn set_state(&self, new: LinkState) -> bool {
        {
            let mut s = lock(&self.state);
            if *s == new {
                return true;
            }
            *s = new.clone();
        }
        self.emit(Event::State { relay: self.desc.host.clone(), state: new }).await
    }

    /// Hand an event to the consumer. False when the consumer is gone.
    async fn emit(&self, ev: Event) -> bool {
        if self.shared.closed.load(Ordering::Relaxed) {
            return false;
        }
        if self.shared.events.send(ev).await.is_err() {
            self.shared.closed.store(true, Ordering::Relaxed);
            return false;
        }
        true
    }
}

/// The lifecycle of one relay, forever: wait until wanted, dial, run the
/// session, back off, repeat.
async fn run_link(inner: Arc<LinkInner>, mut want: watch::Receiver<bool>) {
    let timing = inner.shared.timing.clone();
    let mut backoff = timing.backoff_floor;
    loop {
        if inner.shared.closed.load(Ordering::Relaxed) {
            return;
        }
        if !*want.borrow_and_update() {
            if !inner.set_state(LinkState::Idle).await {
                return;
            }
            if want.changed().await.is_err() {
                return;
            }
            continue;
        }
        let (end, was_connected) = attempt(&inner, &mut want).await;
        if was_connected {
            backoff = timing.backoff_floor;
        }
        let reason = inner.refused.swap(0, Ordering::Relaxed);
        let refused = reason != 0;
        let end = if refused { End::Failed(refused_text(reason).to_string()) } else { end };
        match end {
            End::Gone => return,
            End::Stopped => {
                if !inner.set_state(LinkState::Idle).await {
                    return;
                }
                continue;
            }
            End::Closed => {
                if !inner.set_state(LinkState::Idle).await {
                    return;
                }
            }
            End::Failed(msg) => {
                if !inner.set_state(LinkState::Failed(msg)).await {
                    return;
                }
            }
        }
        // Swift: ChatStore.computePerRelayRetryDecision, no attempt cap.
        let mut delay = backoff.max(timing.backoff_floor).min(timing.backoff_ceiling);
        backoff = (delay * 2).min(timing.backoff_ceiling);
        if refused {
            // Sixty times the ordinary ceiling (one hour with the production 60 s): the refusal only ends when the relay's pin
            // lapses, which takes days. `Link::reconnect_now` (the kick below) still tries at once.
            delay = timing.backoff_ceiling * REFUSED_HOLD_FACTOR;
            backoff = timing.backoff_floor;
        }
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = inner.kick.notified() => { backoff = timing.backoff_floor; }
            r = want.changed() => { if r.is_err() { return; } }
        }
    }
}

/// What the link state says after a refusal notice (the host shows its own, calmer text from the `Refused` frame).
pub const REFUSED_TEXT: &str = "This relay remembers a different post-quantum identity for this account.";
/// The link state for refusal reason 4: this relay accepts only the post-quantum HELLO and this device cannot send it.
pub const REFUSED_V5_TEXT: &str = "This relay needs this account's post-quantum identity. This device does not have it yet.";
const REFUSED_V5_REASON: u8 = 4;

fn refused_text(reason: u8) -> &'static str {
    if reason == REFUSED_V5_REASON {
        REFUSED_V5_TEXT
    } else {
        REFUSED_TEXT
    }
}

/// A refused link waits this many times the ordinary backoff ceiling before it tries again.
const REFUSED_HOLD_FACTOR: u32 = 60;

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

async fn attempt(inner: &Arc<LinkInner>, want: &mut watch::Receiver<bool>) -> (End, bool) {
    let sh = &inner.shared;
    // Version of the HELLO. Swift: `(helloVersion >= 4 && deviceRange.contains(deviceID)) ? ... : 3`. Version 5 needs a channel
    // (a pinned relay key in the descriptor) and a `Q_id` certificate; without either it is version 4.
    let configured = *lock(&sh.hello_version);
    let channel_keys = &inner.desc.pq_keys;
    // A relay with pinned channel keys speaks version 4 and 5 by construction, so the configured version (a statement about
    // relays that may predate version 4, PROTOCOL 7.13.10) is not consulted for it: version 5 when the account has a `Q_id`,
    // else 4. Without pinned keys the configured version decides as before (5 counts as 4 there).
    let version: u8 = if !channel_keys.is_empty() && device_in_range(sh.device_id) {
        if sh.signer.pq_certificate().is_some() {
            5
        } else {
            4
        }
    } else if configured >= 4 && device_in_range(sh.device_id) {
        4
    } else {
        3
    };
    // The layout of the addressed frames: a version 5 connection addresses like version 4.
    let wire = version.min(4);
    if version == 3 && sh.device_id != 1 {
        // Swift: "This relay is too old for linked devices." (a device other than 1 never speaks version 3).
        return (End::Failed("This relay is too old for linked devices.".into()), false);
    }
    if !inner.set_state(LinkState::Connecting).await {
        return (End::Gone, false);
    }

    // 1. Dial, with the end to end budget and the retry rule of the SOCKS path.
    let dial = async {
        let mut tries = 0u32;
        loop {
            match sh.connector.connect(&inner.desc).await {
                Ok(s) => return Ok(s),
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => return Err(e),
                Err(e) => {
                    if tries >= sh.timing.dial_retries {
                        return Err(e);
                    }
                    tries += 1;
                    tokio::time::sleep(sh.timing.dial_retry_delay).await;
                }
            }
        }
    };
    let stream: BoxStream = tokio::select! {
        r = tokio::time::timeout(sh.timing.dial_budget, dial) => match r {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return (End::Failed(format!("Tor proxy: {e}")), false),
            Err(_) => {
                return (
                    End::Failed(format!(
                        "Couldn't reach this relay within {}s — network might be blocking Tor.",
                        sh.timing.dial_budget.as_secs()
                    )),
                    false,
                )
            }
        },
        () = wait_unwanted(want) => return (End::Stopped, false),
    };

    // 1b. The post-quantum channel (PROTOCOL 7.14), when the app pins a key for this relay. It is ALWAYS used then: a failure
    // ends the attempt, the plain protocol is never tried on a relay whose key is pinned (downgrade resistance).
    let mut binding: Option<[u8; 32]> = None;
    let stream: BoxStream = if channel_keys.is_empty() {
        stream
    } else {
        let idx = inner.key_index.load(Ordering::Relaxed) % channel_keys.len();
        let key = &channel_keys[idx];
        let opened = tokio::select! {
            r = tokio::time::timeout(CHANNEL_HANDSHAKE_TIMEOUT, pizzini_relay_channel::stream::connect(stream, key)) => r,
            () = wait_unwanted(want) => return (End::Stopped, false),
        };
        match opened {
            Ok(Ok(ch)) => {
                binding = Some(ch.binding);
                Box::new(ch.stream)
            }
            Ok(Err(e)) => {
                inner.key_index.fetch_add(1, Ordering::Relaxed);
                return (End::Failed(format!("Secure channel to this relay failed: {e}")), false);
            }
            Err(_) => {
                inner.key_index.fetch_add(1, Ordering::Relaxed);
                return (End::Failed("Secure channel to this relay timed out.".to_string()), false);
            }
        }
    };

    // 2. HELLO. Both keys sign the same bytes (PROTOCOL 7.13.2).
    let hello = match build_hello(sh, version, binding.as_ref()) {
        Ok(h) => h,
        Err(msg) => return (End::Failed(msg), false),
    };
    let hello_frame = match Frame::Hello(hello).encode(version).and_then(|p| encode_framed(&p)) {
        Ok(b) => b,
        Err(e) => return (End::Failed(format!("HELLO: {e}")), false),
    };

    let (rd, wr) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel::<OutFrame>(256);
    *lock(&inner.last_sent) = Instant::now();
    let writer: JoinHandle<Result<(), String>> = tokio::spawn(writer_task(wr, rx, inner.clone()));
    // Swift: HELLO, then REGISTER_PUSH if a token is cached, then `.connected`.
    let _ = tx.try_send(OutFrame { bytes: hello_frame, done: None });
    // A blocked relay is not told where to wake us; the cached registration is sent again once the block is lifted
    // and the link reconnects (or the host registers again).
    let cached = if inner.outbound_blocked.load(Ordering::SeqCst) { None } else { lock(&inner.push_token).clone() };
    if let Some(reg) = cached {
        if let Ok(b) = reg.frame().encode(wire).and_then(|p| encode_framed(&p)) {
            let _ = tx.try_send(OutFrame { bytes: b, done: None });
        }
    }
    *lock(&inner.conn) = Some(ActiveConn { tx: tx.clone(), wire_version: wire, status_asked: 0, status_answered: watch::channel(0).0 });
    if !inner.set_state(LinkState::Connected).await {
        writer.abort();
        *lock(&inner.conn) = None;
        return (End::Gone, true);
    }

    // 3. Session.
    let (end, frames) = session(inner, want, rd, tx.clone(), writer, wire).await;

    *lock(&inner.conn) = None;
    drop(tx);
    // Swift: a version 4 HELLO that was never answered by one frame, then the connection ended.
    if version == 4 && frames == 0 && matches!(end, End::Closed | End::Failed(_)) {
        inner.emit(Event::HelloV4EndedWithoutAnyFrame { relay: inner.desc.host.clone() }).await;
    }
    (end, true)
}

async fn wait_unwanted(want: &mut watch::Receiver<bool>) {
    loop {
        if !*want.borrow() {
            return;
        }
        if want.changed().await.is_err() {
            // The sender is gone: treat as unwanted.
            return;
        }
    }
}

/// The handshake of the post-quantum channel (one round trip) must finish within this, like the relay's own 30 s for a HELLO.
const CHANNEL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// `F = SHA-256("pizzini.pq-id-fp.v1" || certificate body)`, the fingerprint a certificate names (crypto-core `pq`).
fn certificate_fingerprint(cert: &[u8]) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    const BODY_LEN: usize = 1 + 33 + 1952 + 8;
    if cert.len() != wire::Q_CERT_LEN {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"pizzini.pq-id-fp.v1");
    h.update(&cert[..BODY_LEN]);
    Some(h.finalize().into())
}

fn build_hello(sh: &Shared, version: u8, binding: Option<&[u8; 32]>) -> Result<Hello, String> {
    let timestamp = unix_now();
    let mut nonce = vec![0u8; HELLO_NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce);
    let (mut device_pub, mut list) = (Vec::new(), Vec::new());
    if version >= 4 {
        // Swift: `a.devicePublic.count == 33, a.list.count <= 400`; the relay's own bound is 381.
        let unavailable = || "Couldn't sign in to this relay (device key unavailable).".to_string();
        device_pub = sh.signer.device_public().ok_or_else(unavailable)?;
        list = sh.signer.device_list();
        if device_pub.len() != KEY_LEN || list.len() > MAX_LIST_BYTES {
            return Err(unavailable());
        }
    }
    let unavailable_pq = || "Couldn't sign in to this relay (post-quantum identity unavailable).".to_string();
    let (mut q_cert, mut fingerprint) = (Vec::new(), [0u8; 32]);
    let message = if version == 5 {
        q_cert = sh.signer.pq_certificate().ok_or_else(unavailable_pq)?;
        fingerprint = certificate_fingerprint(&q_cert).ok_or_else(unavailable_pq)?;
        let binding = binding.ok_or_else(|| "HELLO v5 needs the post-quantum channel.".to_string())?;
        wire::hello_v5_signing_message(&sh.peer_id, &sh.verify_key, timestamp, &nonce, sh.device_id, &device_pub, &list, binding, &fingerprint)
            .map_err(|e| format!("HELLO: {e}"))?
    } else {
        hello_signing_message(version, &sh.peer_id, &sh.verify_key, timestamp, &nonce, sh.device_id, &device_pub, &list)
            .map_err(|e| format!("HELLO: {e}"))?
    };
    let _ = fingerprint;
    let mut q_signature = Vec::new();
    if version == 5 {
        q_signature = sh.signer.sign_pq(&message).filter(|s| s.len() == wire::Q_SIG_LEN).ok_or_else(unavailable_pq)?;
    }
    let mut device_signature = Vec::new();
    if version >= 4 {
        device_signature = sh
            .signer
            .sign_device(&message)
            .filter(|s| s.len() == HELLO_SIG_LEN)
            .ok_or_else(|| "Couldn't sign in to this relay (device key unavailable).".to_string())?;
    }
    let signature = sh
        .signer
        .sign_identity(&message)
        .filter(|s| s.len() == HELLO_SIG_LEN)
        .ok_or_else(|| "Couldn't sign in to this relay (identity key unavailable).".to_string())?;
    Ok(Hello {
        version,
        peer_id: sh.peer_id.clone(),
        verify_key: sh.verify_key.clone(),
        timestamp,
        nonce,
        device_id: if version >= 4 { sh.device_id } else { 1 },
        device_pub,
        list,
        signature,
        device_signature,
        q_cert,
        q_signature,
    })
}

async fn writer_task(mut wr: WriteHalf<BoxStream>, mut rx: mpsc::Receiver<OutFrame>, inner: Arc<LinkInner>) -> Result<(), String> {
    while let Some(f) = rx.recv().await {
        let res = async {
            wr.write_all(&f.bytes).await?;
            wr.flush().await
        }
        .await;
        // Swift: every outgoing frame, real or cover, pushes `lastFrameSentAt`.
        *lock(&inner.last_sent) = Instant::now();
        match res {
            Ok(()) => {
                if let Some(d) = f.done {
                    let _ = d.send(Ok(()));
                }
            }
            Err(e) => {
                let msg = e.to_string();
                if let Some(d) = f.done {
                    let _ = d.send(Err(msg.clone()));
                }
                // Queued frames behind this one are dropped with their senders:
                // their callers see "connection closed".
                return Err(msg);
            }
        }
    }
    let _ = wr.shutdown().await;
    Ok(())
}

async fn session(
    inner: &Arc<LinkInner>,
    want: &mut watch::Receiver<bool>,
    rd: tokio::io::ReadHalf<BoxStream>,
    tx: mpsc::Sender<OutFrame>,
    mut writer: JoinHandle<Result<(), String>>,
    version: u8,
) -> (End, u64) {
    let timing = &inner.shared.timing;
    let mut reader = FrameReader::new(rd);
    let cadence = (timing.cover_interval / 2).max(Duration::from_millis(1));
    let mut cover = tokio::time::interval_at(tokio::time::Instant::now() + cadence, cadence);
    cover.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut frames: u64 = 0;
    let end = loop {
        tokio::select! {
            biased;
            () = wait_unwanted(want) => break End::Stopped,
            w = &mut writer => {
                break match w {
                    Ok(Err(e)) => End::Failed(e),
                    Ok(Ok(())) => End::Closed,
                    Err(e) => End::Failed(format!("writer task: {e}")),
                };
            }
            f = reader.next_frame() => match f {
                Ok(Some(p)) => {
                    // Swift: an empty payload is ignored and not counted.
                    if p.is_empty() { continue; }
                    frames += 1;
                    if let Some(frame) = parse_incoming(version, &p) {
                        if let Incoming::Refused { reason, .. } = frame {
                            // A reason of 0 does not exist; it still counts as a refusal.
                            inner.refused.store(reason.max(1), Ordering::Relaxed);
                        }
                        if matches!(frame, Incoming::Status(_)) {
                            if let Some(c) = lock(&inner.conn).as_ref() {
                                c.status_answered.send_modify(|n| *n += 1);
                            }
                        }
                        let ev = Event::Frame { relay: inner.desc.host.clone(), frame };
                        // Back pressure: wait for room, but stay stoppable.
                        let sent = tokio::select! {
                            ok = inner.emit(ev) => ok,
                            () = wait_unwanted(want) => break End::Stopped,
                        };
                        if !sent { break End::Gone; }
                    }
                }
                Ok(None) => break End::Closed,
                Err(e) => {
                    // Swift: an oversize frame reads "This relay sent a frame larger than Pizzini accepts".
                    break End::Failed(if e.kind() == std::io::ErrorKind::InvalidData {
                        "This relay sent a frame larger than Pizzini accepts.".to_string()
                    } else {
                        e.to_string()
                    });
                }
            },
            _ = cover.tick() => {
                // Swift: `maybeSendCover`, only when the channel has been silent for `coverInterval`.
                let silent = lock(&inner.last_sent).elapsed() >= timing.cover_interval;
                if silent {
                    let mut body = vec![0u8; COVER_PAYLOAD_LEN];
                    rand::rng().fill_bytes(&mut body);
                    if let Ok(b) = (Frame::Cover { body }).encode(version).and_then(|p| encode_framed(&p)) {
                        let _ = tx.try_send(OutFrame { bytes: b, done: None });
                    }
                }
            }
        }
    };
    writer.abort();
    (end, frames)
}

// ---------------------------------------------------------------------
// Client: the fleet
// ---------------------------------------------------------------------

/// Result of one frame sent to every connected relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FanoutResult {
    /// One entry per relay of the fleet, in fleet order.
    pub outcomes: Vec<(String, RelayOutcome)>,
    pub verdict: SendVerdict,
}

/// All relays of the fleet. Dropping it stops every link.
pub struct Client {
    links: Vec<Link>,
    tasks: Vec<JoinHandle<()>>,
    shared: Arc<Shared>,
}

impl Client {
    /// Create the links (idle: call `connect`) and the event channel. Must run
    /// inside a tokio runtime.
    pub fn new(cfg: ClientConfig) -> Result<(Client, mpsc::Receiver<Event>), ConfigError> {
        if cfg.peer_id.is_empty() || cfg.peer_id.len() > wire::MAX_PEER_ID_BYTES {
            return Err(ConfigError::PeerId);
        }
        if cfg.verify_key.len() != KEY_LEN {
            return Err(ConfigError::VerifyKey);
        }
        if !device_in_range(cfg.device_id) {
            return Err(ConfigError::Device);
        }
        if cfg.hello_version != 3 && cfg.hello_version != 4 && cfg.hello_version != 5 {
            return Err(ConfigError::HelloVersion);
        }
        if cfg.relays.is_empty() {
            return Err(ConfigError::NoRelays);
        }
        let (etx, erx) = mpsc::channel(cfg.event_capacity.max(1));
        let shared = Arc::new(Shared {
            peer_id: cfg.peer_id,
            verify_key: cfg.verify_key,
            device_id: cfg.device_id,
            hello_version: Mutex::new(cfg.hello_version),
            signer: cfg.signer,
            connector: cfg.connector,
            timing: cfg.timing,
            events: etx,
            closed: AtomicBool::new(false),
        });
        let mut links = Vec::new();
        let mut tasks = Vec::new();
        for desc in cfg.relays {
            let (want_tx, want_rx) = watch::channel(false);
            let inner = Arc::new(LinkInner {
                shared: shared.clone(),
                desc,
                state: Mutex::new(LinkState::Idle),
                conn: Mutex::new(None),
                push_token: Mutex::new(None),
                want: want_tx,
                kick: Notify::new(),
                last_sent: Mutex::new(Instant::now()),
                key_index: std::sync::atomic::AtomicUsize::new(0),
                refused: AtomicU8::new(0),
                outbound_blocked: AtomicBool::new(false),
            });
            tasks.push(tokio::spawn(supervise(inner.clone(), want_rx)));
            links.push(Link(inner));
        }
        Ok((Client { links, tasks, shared }, erx))
    }

    pub fn links(&self) -> &[Link] {
        &self.links
    }

    pub fn link(&self, host: &str) -> Option<&Link> {
        self.links.iter().find(|l| l.0.desc.host == host)
    }

    /// HELLO version of the next connections (3 or 4; anything else is ignored).
    pub fn set_hello_version(&self, version: u8) {
        if version == 3 || version == 4 || version == 5 {
            *lock(&self.shared.hello_version) = version;
        }
    }

    /// Start connecting every relay (and keep them connected, with backoff).
    pub fn connect(&self) {
        for l in &self.links {
            let _ = l.0.want.send(true);
        }
    }

    /// Wait until every connected relay has handled what was written to it so far, at most `limit`. A connection that ends
    /// meanwhile, or a relay that does not answer in time, is not waited for any longer.
    pub(crate) async fn wait_until_handled(&self, limit: Duration) {
        let barriers: Vec<Barrier> = self.links.iter().filter_map(Link::begin_barrier).collect();
        let deadline = tokio::time::Instant::now() + limit;
        for (mut answered, mine) in barriers {
            let _ = tokio::time::timeout_at(deadline, answered.wait_for(|n| *n >= mine)).await;
        }
    }

    /// Whether the host wants the connections up (`connect` without a `disconnect` after it).
    pub(crate) fn is_wanted(&self) -> bool {
        self.links.iter().any(|l| *l.0.want.borrow())
    }

    /// Close every connection and stop retrying.
    pub fn disconnect(&self) {
        for l in &self.links {
            let _ = l.0.want.send(false);
        }
    }

    /// Skip the backoff wait of every link that is waiting to retry
    /// (Swift: the Reconnect button, `forceReconnectRelays`).
    pub fn reconnect_now(&self) {
        for l in &self.links {
            l.0.kick.notify_one();
        }
    }

    /// `Link::set_outbound_blocked` for the relay with this host. False when the fleet has no such relay.
    pub fn set_outbound_blocked(&self, host: &str, blocked: bool) -> bool {
        match self.link(host) {
            Some(l) => {
                l.set_outbound_blocked(blocked);
                true
            }
            None => false,
        }
    }

    pub fn connected_links(&self) -> Vec<Link> {
        self.links.iter().filter(|l| l.state() == LinkState::Connected).cloned().collect()
    }

    async fn fanout<F, Fut>(&self, f: F) -> FanoutResult
    where
        F: Fn(Link) -> Fut,
        Fut: std::future::Future<Output = RelayOutcome>,
    {
        let futs = self.links.iter().map(|l| {
            let host = l.0.desc.host.clone();
            let fut = f(l.clone());
            async move { (host, fut.await) }
        });
        let outcomes = futures_util::future::join_all(futs).await;
        let verdict = relay_fanout_verdict(&outcomes.iter().map(|(_, o)| o.clone()).collect::<Vec<_>>());
        FanoutResult { outcomes, verdict }
    }

    /// SEND on every relay (Swift host: `broadcastToRelays`). `tokens` maps a
    /// relay host to its token (each relay gets a token of its own scoped
    /// chain, PROTOCOL 8.4); a relay without an entry gets an empty token and
    /// the relay will drop the frame.
    pub async fn fanout_send(&self, to: &[u8], to_device: u8, sealed: &[u8], ttl: u32, tokens: &HashMap<String, Vec<u8>>) -> FanoutResult {
        self.fanout(|l| async move {
            let empty = Vec::new();
            let t = tokens.get(&l.0.desc.host).unwrap_or(&empty);
            l.send_sealed(to, to_device, sealed, ttl, t).await
        })
        .await
    }

    pub async fn fanout_ack(&self, to: &[u8], to_device: u8, sealed: &[u8], ttl: u32, tokens: &HashMap<String, Vec<u8>>) -> FanoutResult {
        self.fanout(|l| async move {
            let empty = Vec::new();
            let t = tokens.get(&l.0.desc.host).unwrap_or(&empty);
            l.send_ack(to, to_device, sealed, ttl, t).await
        })
        .await
    }

    /// BUNDLE_REQUEST on every relay with ONE hashcash proof (the challenge
    /// depends on `to`, our own identity and the hour, not on the relay). The proof is computed on the
    /// blocking pool with the hour read right before computing.
    pub async fn fanout_request_bundle(&self, to: &[u8], to_device: u8) -> Result<FanoutResult, wire::WireError> {
        let nonce = crate::hashcash::bundle_nonce(to.to_vec(), self.shared.peer_id.clone(), crate::hashcash::HASHCASH_BITS).await?;
        Ok(self.fanout(|l| async move { l.request_bundle(to, to_device, nonce).await }).await)
    }

    pub async fn fanout_send_bundle(&self, to: &[u8], to_device: u8, bundle: &[u8]) -> FanoutResult {
        self.fanout(|l| async move { l.send_bundle(to, to_device, bundle).await }).await
    }

    pub async fn fanout_chain_seed(&self, to: &[u8], to_device: u8, sealed: &[u8]) -> FanoutResult {
        self.fanout(|l| async move { l.send_chain_seed(to, to_device, sealed).await }).await
    }

    /// REGISTER_CHAIN on every relay with the relay scoped chain id of each.
    pub async fn fanout_register_chain(&self, chain_ids: &HashMap<String, [u8; 16]>, root: [u8; 32], length: u32, version: u8) -> FanoutResult {
        self.fanout(|l| async move {
            match chain_ids.get(&l.0.desc.host) {
                Some(id) => l.register_chain(*id, root, length, version).await,
                None => RelayOutcome::NotAttempted,
            }
        })
        .await
    }

    /// DEREGISTER_CHAIN on every relay with the relay scoped chain id of each (best effort, a relay without an entry or
    /// without a connection is skipped).
    pub async fn fanout_deregister_chain(&self, chain_ids: &HashMap<String, [u8; 16]>, mode: u8) -> FanoutResult {
        self.fanout(|l| async move {
            match chain_ids.get(&l.0.desc.host) {
                Some(id) => l.deregister_chain(*id, mode).await,
                None => RelayOutcome::NotAttempted,
            }
        })
        .await
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.shared.closed.store(true, Ordering::Relaxed);
        for t in &self.tasks {
            t.abort();
        }
    }
}

// ---------------------------------------------------------------------
// Supervision of the long lived tasks (docs/ANDROID.md 3.3 point 2)
// ---------------------------------------------------------------------

/// A link that panicked this many times within [`PANIC_WINDOW`] stays down.
pub const MAX_LINK_PANICS: usize = 5;
const PANIC_WINDOW: Duration = Duration::from_secs(10 * 60);
/// The link state after the last allowed panic. `reconnect_now` or a new `connect` tries again.
pub const STOPPED_TEXT: &str = "internal error, stopped";

/// Run a link, and run it again if its task panics, waiting longer each time and giving up after
/// [`MAX_LINK_PANICS`]. tokio catches a panic of a spawned task and reports it as a `JoinError`, which needs the
/// unwinding panic strategy; with `panic = "abort"` the process ends at the panic and this loop never sees it (the
/// policy is in docs/ANDROID.md 3.3).
async fn supervise(inner: Arc<LinkInner>, mut want: watch::Receiver<bool>) {
    let mut panics: Vec<tokio::time::Instant> = Vec::new();
    loop {
        let h = tokio::spawn(run_link(inner.clone(), want.clone()));
        match h.await {
            Ok(()) => return,
            Err(e) if e.is_panic() => {
                *lock(&inner.conn) = None;
                let now = tokio::time::Instant::now();
                panics.retain(|t| now.duration_since(*t) < PANIC_WINDOW);
                panics.push(now);
                if panics.len() >= MAX_LINK_PANICS {
                    want.borrow_and_update();
                    if !inner.set_state(LinkState::Failed(STOPPED_TEXT.into())).await {
                        return;
                    }
                    tokio::select! {
                        () = inner.kick.notified() => {}
                        r = want.changed() => { if r.is_err() { return; } }
                    }
                    panics.clear();
                    continue;
                }
                if !inner.set_state(LinkState::Failed("internal error, reconnecting".into())).await {
                    return;
                }
                let timing = &inner.shared.timing;
                let pause = timing.backoff_floor.saturating_mul(1 << (panics.len() - 1)).min(timing.backoff_ceiling);
                tokio::time::sleep(pause).await;
            }
            Err(_) => return, // cancelled
        }
    }
}

/// Run `make()` as a task, and again whenever it panics (unwinding strategy
/// only). Returns when the task finishes without a panic. Exposed so the
/// policy test can run it with a task that panics on purpose.
pub async fn run_supervised<F, Fut>(make: F, pause: Duration) -> u32
where
    F: Fn(u32) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let mut restarts = 0;
    loop {
        match tokio::spawn(make(restarts)).await {
            Ok(()) => return restarts,
            Err(e) if e.is_panic() => {
                restarts += 1;
                tokio::time::sleep(pause).await;
            }
            Err(_) => return restarts,
        }
    }
}
