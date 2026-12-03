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
use std::sync::atomic::{AtomicBool, Ordering};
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
}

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
    pub async fn register_chain(&self, chain_id: [u8; 16], root: [u8; 32], length: u32) -> RelayOutcome {
        self.send(Frame::RegisterChain { chain_id, root, length }, None).await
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

    async fn send(&self, frame: Frame, device: Option<u8>) -> RelayOutcome {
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
        let delay = backoff.max(timing.backoff_floor).min(timing.backoff_ceiling);
        backoff = (delay * 2).min(timing.backoff_ceiling);
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = inner.kick.notified() => { backoff = timing.backoff_floor; }
            r = want.changed() => { if r.is_err() { return; } }
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

async fn attempt(inner: &Arc<LinkInner>, want: &mut watch::Receiver<bool>) -> (End, bool) {
    let sh = &inner.shared;
    // Version of the HELLO. Swift: `(helloVersion == 4 && deviceRange.contains(deviceID)) ? 4 : 3`.
    let version: u8 = if *lock(&sh.hello_version) == 4 && device_in_range(sh.device_id) { 4 } else { 3 };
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

    // 2. HELLO. Both keys sign the same bytes (PROTOCOL 7.13.2).
    let hello = match build_hello(sh, version) {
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
    let cached = lock(&inner.push_token).clone();
    if let Some(reg) = cached {
        if let Ok(b) = reg.frame().encode(version).and_then(|p| encode_framed(&p)) {
            let _ = tx.try_send(OutFrame { bytes: b, done: None });
        }
    }
    *lock(&inner.conn) = Some(ActiveConn { tx: tx.clone(), wire_version: version });
    if !inner.set_state(LinkState::Connected).await {
        writer.abort();
        *lock(&inner.conn) = None;
        return (End::Gone, true);
    }

    // 3. Session.
    let (end, frames) = session(inner, want, rd, tx.clone(), writer, version).await;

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

fn build_hello(sh: &Shared, version: u8) -> Result<Hello, String> {
    let timestamp = unix_now();
    let mut nonce = vec![0u8; HELLO_NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce);
    let (mut device_pub, mut list) = (Vec::new(), Vec::new());
    if version == 4 {
        // Swift: `a.devicePublic.count == 33, a.list.count <= 400`; the relay's own bound is 381.
        let unavailable = || "Couldn't sign in to this relay (device key unavailable).".to_string();
        device_pub = sh.signer.device_public().ok_or_else(unavailable)?;
        list = sh.signer.device_list();
        if device_pub.len() != KEY_LEN || list.len() > MAX_LIST_BYTES {
            return Err(unavailable());
        }
    }
    let message = hello_signing_message(version, &sh.peer_id, &sh.verify_key, timestamp, &nonce, sh.device_id, &device_pub, &list)
        .map_err(|e| format!("HELLO: {e}"))?;
    let mut device_signature = Vec::new();
    if version == 4 {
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
        device_id: if version == 4 { sh.device_id } else { 1 },
        device_pub,
        list,
        signature,
        device_signature,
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
        if cfg.hello_version != 3 && cfg.hello_version != 4 {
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
        if version == 3 || version == 4 {
            *lock(&self.shared.hello_version) = version;
        }
    }

    /// Start connecting every relay (and keep them connected, with backoff).
    pub fn connect(&self) {
        for l in &self.links {
            let _ = l.0.want.send(true);
        }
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
    /// depends on `to` and the hour only). The proof is computed on the
    /// blocking pool with the hour read right before computing.
    pub async fn fanout_request_bundle(&self, to: &[u8], to_device: u8) -> Result<FanoutResult, wire::WireError> {
        let nonce = crate::hashcash::bundle_nonce(to.to_vec(), crate::hashcash::HASHCASH_BITS).await?;
        Ok(self.fanout(|l| async move { l.request_bundle(to, to_device, nonce).await }).await)
    }

    pub async fn fanout_send_bundle(&self, to: &[u8], to_device: u8, bundle: &[u8]) -> FanoutResult {
        self.fanout(|l| async move { l.send_bundle(to, to_device, bundle).await }).await
    }

    pub async fn fanout_chain_seed(&self, to: &[u8], to_device: u8, sealed: &[u8]) -> FanoutResult {
        self.fanout(|l| async move { l.send_chain_seed(to, to_device, sealed).await }).await
    }

    /// REGISTER_CHAIN on every relay with the relay scoped chain id of each.
    pub async fn fanout_register_chain(&self, chain_ids: &HashMap<String, [u8; 16]>, root: [u8; 32], length: u32) -> FanoutResult {
        self.fanout(|l| async move {
            match chain_ids.get(&l.0.desc.host) {
                Some(id) => l.register_chain(*id, root, length).await,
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

/// Run a link, and run it again if its task panics. tokio catches a panic of a
/// spawned task and reports it as a `JoinError`, which needs the unwinding
/// panic strategy; with `panic = "abort"` the process ends at the panic and
/// this loop never sees it (the policy is in docs/ANDROID.md 3.3).
async fn supervise(inner: Arc<LinkInner>, want: watch::Receiver<bool>) {
    loop {
        let h = tokio::spawn(run_link(inner.clone(), want.clone()));
        match h.await {
            Ok(()) => return,
            Err(e) if e.is_panic() => {
                *lock(&inner.conn) = None;
                if !inner.set_state(LinkState::Failed("internal error, reconnecting".into())).await {
                    return;
                }
                tokio::time::sleep(inner.shared.timing.backoff_floor).await;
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
