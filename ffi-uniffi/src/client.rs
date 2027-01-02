//! The shared client core (`pizzini-client-core`) through UniFFI: a
//! `PizziniClient` object with async methods (Kotlin `suspend`, Swift `async`)
//! and an event callback trait for incoming frames and state changes.
//!
//! The client owns a small tokio runtime of its own (two worker threads), so a
//! caller needs no Rust async runtime. The foreign side only awaits: every
//! method spawns its work on that runtime and awaits the join handle, which
//! needs no tokio context on the calling thread.
//!
//! Keys stay in the `PizziniStore`: the HELLO signatures are made by borrowing
//! the store for one signature (identity key, device key), never by copying a
//! key into the client.
//!
//! Events are delivered one at a time on a blocking thread, in order. While the
//! listener is still running for one event, the channel behind it fills up and
//! the relay links stop reading their sockets (docs/ANDROID.md, stage 1): a slow
//! listener slows the relay down, it does not lose frames.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pizzini_client_core as cc;
use pizzini_client_core::client::{Client, ClientConfig, Event, HelloSigner, LinkState, Timing};
use pizzini_client_core::connector::Connector;
use pizzini_client_core::fleet::{RelayDescriptor, RelayOutcome, SendVerdict};
use pizzini_client_core::wire::{Incoming, RelayStatus};
use rand::TryRngCore as _;

use crate::{invalid, PizziniError, PizziniStore};

// ───── Records ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, uniffi::Record)]
pub struct RelayDescriptorRecord {
    /// User facing label ("Relay Germany 1").
    pub label: String,
    /// Canonical onion host (`<56 chars>.onion`); `127.0.0.1` only for the loopback test transport.
    pub host: String,
    pub port: u16,
    /// The post-quantum channel keys pinned for this relay, newest first: each is the 1217 byte blob of
    /// `PinnedKey::to_bytes` (docs/PROTOCOL.md 7.14.1). Empty: no channel (the plain protocol). Not empty: every
    /// connection to this relay is a channel connection or no connection (7.14.6). A blob that does not validate fails
    /// `PizziniClient::new`, it is never silently dropped.
    #[uniffi(default = [])]
    pub pq_keys: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum LinkStateRecord {
    Idle,
    Connecting,
    Connected,
    Failed { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum RelayOutcomeRecord {
    /// The relay accepted the bytes (the socket write completed). The relay never answers
    /// a frame; this is not delivery (docs/PROTOCOL.md 7.12).
    Ack,
    Nack { reason: String },
    Timeout,
    NetworkError { reason: String },
    NotAttempted,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SendVerdictRecord {
    Delivered,
    Pending { retry_after_seconds: u32 },
    Failed { reason: String },
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FanoutOutcome {
    pub relay: String,
    pub outcome: RelayOutcomeRecord,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FanoutResultRecord {
    pub outcomes: Vec<FanoutOutcome>,
    pub verdict: SendVerdictRecord,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RelayStatusRecord {
    pub protocol_version: u8,
    /// 0 clean, 1 dirty, 2 unknown.
    pub git_dirty: u8,
    pub crate_version: String,
    pub git_sha: String,
    pub binary_sha256: Vec<u8>,
}

/// The token to present at one relay (each relay has its own scoped chain id, PROTOCOL 8.4).
#[derive(Debug, Clone, uniffi::Record)]
pub struct RelayToken {
    pub relay: String,
    pub token: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RelayChainId {
    pub relay: String,
    pub chain_id: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RelayInfo {
    pub descriptor: RelayDescriptorRecord,
    pub state: LinkStateRecord,
    /// Version of the HELLO of the current connection (3 or 4), absent when not connected.
    pub wire_version: Option<u8>,
    pub delivery_token_namespace: Vec<u8>,
}

/// What reaches the listener.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum ClientEvent {
    StateChanged { relay: String, state: LinkStateRecord },
    /// A SEND: the sealed-sender envelope, to be fed to `PizziniStore::seal_receive`.
    Send { relay: String, sealed: Vec<u8> },
    /// An ACK: an envelope whose inner plaintext is the ack marker and a message id.
    Ack { relay: String, sealed: Vec<u8> },
    BundleRequest { relay: String, from: Vec<u8>, from_device: u8 },
    BundleResponse { relay: String, from: Vec<u8>, from_device: u8, bundle: Vec<u8> },
    /// A chain seed delivery: the receiver MUST check the inner kind (0x0B or 0x12) and the contact gate.
    ChainSeed { relay: String, from: Vec<u8>, from_device: u8, sealed: Vec<u8> },
    Status { relay: String, status: RelayStatusRecord },
    /// A connection that sent a version 4 HELLO ended before the relay sent a single frame
    /// (docs/PROTOCOL.md 7.13.10).
    HelloV4EndedWithoutAnyFrame { relay: String },
    /// The relay refused the HELLO because it remembers a different post-quantum identity for this account (7.14.5a).
    PqIdentityRefused { relay: String, reason: u8, days: u8 },
    /// CHAIN_NOTICE: the relay says why it did not honour a chain frame (a rationed hint, never a promise). `chain_id` is the
    /// relay scoped id the client gave that relay.
    ChainNotice { relay: String, reason: u8, chain_id: Vec<u8> },
}

/// What a listener reports when it could not take an event.
#[derive(Debug, uniffi::Error)]
pub enum ListenerError {
    /// The listener threw (or returned this). The event is lost, the client carries on.
    Failed,
}

impl std::fmt::Display for ListenerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("listener failed")
    }
}

impl std::error::Error for ListenerError {}

/// Without this, an exception thrown by a Kotlin listener becomes a Rust panic inside the
/// UniFFI callback shim (measured: with `panic = "abort"` the whole process ends with SIGABRT).
/// With it, any exception of the foreign implementation is an ordinary `ListenerError::Failed`.
impl From<uniffi::UnexpectedUniFFICallbackError> for ListenerError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        ListenerError::Failed
    }
}

/// Called once per event, in order, from a blocking thread. Persist first, then
/// return. An exception thrown by the implementation loses that one event and
/// nothing else.
#[uniffi::export(with_foreign)]
pub trait ClientListener: Send + Sync {
    fn on_event(&self, event: ClientEvent) -> Result<(), ListenerError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ClientTransport {
    /// Dial onion services through the in-process Arti client (`tor_start` first). Needs the `arti` feature.
    Tor,
    /// Plain TCP to 127.0.0.1, for tests with a local relay. Needs the `loopback-transport` feature,
    /// which no shipped build enables.
    Loopback,
}

/// Timers in milliseconds. `default_client_timing()` is the production set.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ClientTiming {
    pub cover_interval_ms: u64,
    pub dial_budget_ms: u64,
    pub dial_retries: u32,
    pub dial_retry_delay_ms: u64,
    pub backoff_floor_ms: u64,
    pub backoff_ceiling_ms: u64,
    pub send_timeout_ms: u64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ClientOptions {
    /// Empty: the bundled fleet (`trusted_relays()`).
    pub relays: Vec<RelayDescriptorRecord>,
    pub device_id: u8,
    /// HELLO version of the next connections for relays WITHOUT pinned channel keys: 3 or 4 (5 counts as 4 there). A relay
    /// with pinned keys (`RelayDescriptorRecord.pq_keys`) is dialled through the channel and gets version 5 when the account
    /// has a post-quantum identity, else 4, whatever this says (docs/PROTOCOL.md 7.14.6).
    pub hello_version: u8,
    pub transport: ClientTransport,
    pub timing: ClientTiming,
}

// ───── Conversions ─────────────────────────────────────────────────────

impl From<&RelayDescriptor> for RelayDescriptorRecord {
    fn from(d: &RelayDescriptor) -> Self {
        Self { label: d.label.clone(), host: d.host.clone(), port: d.port, pq_keys: d.pq_keys.iter().map(|k| k.to_bytes()).collect() }
    }
}

impl From<LinkState> for LinkStateRecord {
    fn from(s: LinkState) -> Self {
        match s {
            LinkState::Idle => Self::Idle,
            LinkState::Connecting => Self::Connecting,
            LinkState::Connected => Self::Connected,
            LinkState::Failed(reason) => Self::Failed { reason },
        }
    }
}

impl From<RelayOutcome> for RelayOutcomeRecord {
    fn from(o: RelayOutcome) -> Self {
        match o {
            RelayOutcome::Ack => Self::Ack,
            RelayOutcome::Nack { reason } => Self::Nack { reason },
            RelayOutcome::Timeout => Self::Timeout,
            RelayOutcome::NetworkError { reason } => Self::NetworkError { reason },
            RelayOutcome::NotAttempted => Self::NotAttempted,
        }
    }
}

impl From<RelayOutcomeRecord> for RelayOutcome {
    fn from(o: RelayOutcomeRecord) -> Self {
        match o {
            RelayOutcomeRecord::Ack => Self::Ack,
            RelayOutcomeRecord::Nack { reason } => Self::Nack { reason },
            RelayOutcomeRecord::Timeout => Self::Timeout,
            RelayOutcomeRecord::NetworkError { reason } => Self::NetworkError { reason },
            RelayOutcomeRecord::NotAttempted => Self::NotAttempted,
        }
    }
}

impl From<SendVerdict> for SendVerdictRecord {
    fn from(v: SendVerdict) -> Self {
        match v {
            SendVerdict::Delivered => Self::Delivered,
            SendVerdict::Pending { retry_after } => Self::Pending { retry_after_seconds: retry_after.as_secs() as u32 },
            SendVerdict::Failed { reason } => Self::Failed { reason },
        }
    }
}

impl From<cc::FanoutResult> for FanoutResultRecord {
    fn from(r: cc::FanoutResult) -> Self {
        Self {
            outcomes: r.outcomes.into_iter().map(|(relay, o)| FanoutOutcome { relay, outcome: o.into() }).collect(),
            verdict: r.verdict.into(),
        }
    }
}

impl From<RelayStatus> for RelayStatusRecord {
    fn from(s: RelayStatus) -> Self {
        Self {
            protocol_version: s.protocol_version,
            git_dirty: s.git_dirty,
            crate_version: s.crate_version,
            git_sha: s.git_sha,
            binary_sha256: s.binary_sha256.to_vec(),
        }
    }
}

fn to_record(ev: Event) -> ClientEvent {
    match ev {
        Event::State { relay, state } => ClientEvent::StateChanged { relay, state: state.into() },
        Event::HelloV4EndedWithoutAnyFrame { relay } => ClientEvent::HelloV4EndedWithoutAnyFrame { relay },
        Event::Frame { relay, frame } => match frame {
            Incoming::Send { sealed } => ClientEvent::Send { relay, sealed },
            Incoming::Ack { sealed } => ClientEvent::Ack { relay, sealed },
            Incoming::BundleRequest { from, from_device } => ClientEvent::BundleRequest { relay, from, from_device },
            Incoming::BundleResponse { from, from_device, bundle } => ClientEvent::BundleResponse { relay, from, from_device, bundle },
            Incoming::ChainSeed { from, from_device, sealed } => ClientEvent::ChainSeed { relay, from, from_device, sealed },
            Incoming::Status(s) => ClientEvent::Status { relay, status: s.into() },
            Incoming::Refused { reason, days } => ClientEvent::PqIdentityRefused { relay, reason, days },
            Incoming::ChainNotice { reason, chain_id } => ClientEvent::ChainNotice { relay, reason, chain_id: chain_id.to_vec() },
        },
    }
}

fn arr<const N: usize>(b: &[u8], what: &str) -> Result<[u8; N], PizziniError> {
    b.try_into().map_err(|_| invalid(&format!("{what} must be {N} bytes")))
}

// ───── Stateless functions ─────────────────────────────────────────────

/// The bundled production fleet (`RelayRegistry.trusted`).
#[uniffi::export]
pub fn trusted_relays() -> Vec<RelayDescriptorRecord> {
    cc::trusted_relays().iter().map(Into::into).collect()
}

/// `OnionHost.canonical`: the lowercase form of a valid v3 onion address, else `None`.
#[uniffi::export]
pub fn canonical_onion(raw: String) -> Option<String> {
    cc::canonical_onion(&raw)
}

/// The relay scoped namespace for delivery token chain ids (PROTOCOL 8.4).
#[uniffi::export]
pub fn delivery_token_namespace(host: String, port: u16) -> Vec<u8> {
    cc::delivery_token_namespace(&host, port)
}

/// The fanout verdict over per relay outcomes (`relayFanoutVerdict`).
#[uniffi::export]
pub fn relay_fanout_verdict(outcomes: Vec<RelayOutcomeRecord>) -> SendVerdictRecord {
    let o: Vec<RelayOutcome> = outcomes.into_iter().map(Into::into).collect();
    cc::relay_fanout_verdict(&o).into()
}

/// The production timer set (Swift's values).
#[uniffi::export]
pub fn default_client_timing() -> ClientTiming {
    let t = Timing::default();
    ClientTiming {
        cover_interval_ms: t.cover_interval.as_millis() as u64,
        dial_budget_ms: t.dial_budget.as_millis() as u64,
        dial_retries: t.dial_retries,
        dial_retry_delay_ms: t.dial_retry_delay.as_millis() as u64,
        backoff_floor_ms: t.backoff_floor.as_millis() as u64,
        backoff_ceiling_ms: t.backoff_ceiling.as_millis() as u64,
        send_timeout_ms: t.send_timeout.as_millis() as u64,
    }
}

/// Hashcash challenge of a BUNDLE_REQUEST from `from_id` to `to_id` in `hour` (PROTOCOL 8.1).
#[uniffi::export]
pub fn hashcash_bundle_challenge(to_id: Vec<u8>, from_id: Vec<u8>, hour: u64) -> Result<Vec<u8>, PizziniError> {
    cc::hashcash::hashcash_challenge(&to_id, &from_id, hour)
        .map(|c| c.to_vec())
        .map_err(|_| invalid("peer id too long"))
}

// ───── Signer ──────────────────────────────────────────────────────────

/// Signs the HELLO with the keys of a `PizziniStore`.
struct StoreSigner {
    store: Arc<PizziniStore>,
    list: Mutex<Vec<u8>>,
}

impl HelloSigner for StoreSigner {
    fn sign_identity(&self, message: &[u8]) -> Option<Vec<u8>> {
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
    fn pq_certificate(&self) -> Option<Vec<u8>> {
        let mut g = self.store.lock().ok()?;
        g.pq_certificate()
    }
    fn sign_pq(&self, message: &[u8]) -> Option<Vec<u8>> {
        self.store.lock().ok()?.pq_sign_relay_hello(message)
    }
}

// ───── The object ──────────────────────────────────────────────────────

#[derive(uniffi::Object)]
pub struct PizziniClient {
    runtime: Mutex<Option<tokio::runtime::Runtime>>,
    handle: tokio::runtime::Handle,
    client: Arc<Client>,
    signer: Arc<StoreSigner>,
    pump: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for PizziniClient {
    fn drop(&mut self) {
        if let Ok(mut p) = self.pump.lock() {
            if let Some(h) = p.take() {
                h.abort();
            }
        }
        // `shutdown_background`: dropping a runtime is not allowed from inside an async context.
        if let Ok(mut r) = self.runtime.lock() {
            if let Some(rt) = r.take() {
                rt.shutdown_background();
            }
        }
    }
}

fn connector_for(t: ClientTransport) -> Result<Arc<dyn Connector>, PizziniError> {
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

#[uniffi::export]
impl PizziniClient {
    /// Create the client for the identity and device of `store`. Nothing connects until
    /// `connect()`. `listener` receives every event; it must not call back into this
    /// object's blocking methods.
    #[uniffi::constructor]
    pub fn new(
        store: Arc<PizziniStore>,
        options: ClientOptions,
        listener: Arc<dyn ClientListener>,
    ) -> Result<Arc<Self>, PizziniError> {
        let (peer_id, verify_key) = {
            let g = store.lock()?;
            (g.identity_public_bytes(), g.delivery_token_verify_key_bytes()?)
        };
        let relays: Vec<RelayDescriptor> = if options.relays.is_empty() {
            cc::trusted_relays()
        } else {
            options
                .relays
                .iter()
                .map(|r| {
                    let keys = r
                        .pq_keys
                        .iter()
                        .map(|k| cc::fleet::PinnedKey::from_bytes(k).map_err(|e| invalid(&format!("relay key of {} rejected: {e}", r.label))))
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(RelayDescriptor::new(&r.label, &r.host, r.port).with_pq_keys(keys))
                })
                .collect::<Result<Vec<_>, PizziniError>>()?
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
        let signer = Arc::new(StoreSigner { store, list: Mutex::new(Vec::new()) });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("pizzini-client")
            .enable_all()
            .build()
            .map_err(|_| PizziniError::Internal)?;
        let handle = runtime.handle().clone();
        let _guard = runtime.enter();
        let (client, mut events) = Client::new(ClientConfig {
            peer_id,
            verify_key,
            device_id: options.device_id,
            hello_version: options.hello_version,
            signer: signer.clone(),
            relays,
            connector,
            timing,
            event_capacity: ClientConfig::DEFAULT_EVENT_CAPACITY,
        })
        .map_err(|e| invalid(&format!("client configuration rejected: {e:?}")))?;
        let pump = handle.spawn(async move {
            while let Some(ev) = events.recv().await {
                let l = listener.clone();
                let rec = to_record(ev);
                // A blocking thread per event, awaited: order is kept and a listener that
                // takes its time holds the channel (and with it the sockets) back.
                let _ = tokio::task::spawn_blocking(move || l.on_event(rec)).await;
            }
        });
        drop(_guard);
        Ok(Arc::new(Self {
            runtime: Mutex::new(Some(runtime)),
            handle,
            client: Arc::new(client),
            signer,
            pump: Mutex::new(Some(pump)),
        }))
    }

    /// Start connecting every relay and keep them connected (backoff 2 s to 60 s).
    pub fn connect(&self) {
        self.client.connect();
    }

    /// Close every connection and stop retrying.
    pub fn disconnect(&self) {
        self.client.disconnect();
    }

    /// Skip the backoff wait of relays that are waiting to retry.
    pub fn reconnect_now(&self) {
        self.client.reconnect_now();
    }

    /// HELLO version of the next connections (3 or 4; others are ignored).
    pub fn set_hello_version(&self, version: u8) {
        self.client.set_hello_version(version);
    }

    /// The newest signed device list of the account, presented in every version 4 HELLO
    /// (at most 381 bytes). Takes effect on the next connection.
    pub fn set_device_list(&self, list: Vec<u8>) -> Result<(), PizziniError> {
        if list.len() > cc::wire::MAX_LIST_BYTES {
            return Err(invalid("device list longer than 381 bytes"));
        }
        *self.signer.list.lock().map_err(|_| PizziniError::Internal)? = list;
        Ok(())
    }

    pub fn relays(&self) -> Vec<RelayInfo> {
        self.client
            .links()
            .iter()
            .map(|l| RelayInfo {
                descriptor: l.descriptor().into(),
                state: l.state().into(),
                wire_version: l.wire_version(),
                delivery_token_namespace: l.delivery_token_namespace(),
            })
            .collect()
    }

    /// Refuse (`true`) or allow (`false`) every frame this client would send over the relay with this host, except the status
    /// request. The connection stays up and everything the relay sends keeps arriving; sends over it return `NotAttempted`
    /// and a fanout is delivered through the other relays. False when no relay has this host.
    pub fn set_outbound_blocked(&self, relay: String, blocked: bool) -> bool {
        self.client.set_outbound_blocked(&relay, blocked)
    }

    /// Stop all links and the event pump. The object cannot be used afterwards.
    pub fn shutdown(&self) {
        self.client.disconnect();
        if let Ok(mut p) = self.pump.lock() {
            if let Some(h) = p.take() {
                h.abort();
            }
        }
    }

    // ── one relay ────────────────────────────────────────────────────

    pub async fn send_sealed(
        &self,
        relay: String,
        to: Vec<u8>,
        to_device: u8,
        sealed: Vec<u8>,
        ttl_seconds: u32,
        token: Vec<u8>,
    ) -> RelayOutcomeRecord {
        self.on_link(&relay, move |l| async move { l.send_sealed(&to, to_device, &sealed, ttl_seconds, &token).await }).await
    }

    /// ACK frame. Send it only after the received message is persisted: the relay deletes a
    /// frame once it has written it, so the end to end ACK is the only proof of delivery.
    pub async fn send_ack(
        &self,
        relay: String,
        to: Vec<u8>,
        to_device: u8,
        sealed: Vec<u8>,
        ttl_seconds: u32,
        token: Vec<u8>,
    ) -> RelayOutcomeRecord {
        self.on_link(&relay, move |l| async move { l.send_ack(&to, to_device, &sealed, ttl_seconds, &token).await }).await
    }

    pub async fn request_bundle(&self, relay: String, to: Vec<u8>, to_device: u8, hashcash_nonce: u64) -> RelayOutcomeRecord {
        self.on_link(&relay, move |l| async move { l.request_bundle(&to, to_device, hashcash_nonce).await }).await
    }

    pub async fn send_bundle(&self, relay: String, to: Vec<u8>, to_device: u8, bundle: Vec<u8>) -> RelayOutcomeRecord {
        self.on_link(&relay, move |l| async move { l.send_bundle(&to, to_device, &bundle).await }).await
    }

    pub async fn send_chain_seed(&self, relay: String, to: Vec<u8>, to_device: u8, sealed: Vec<u8>) -> RelayOutcomeRecord {
        self.on_link(&relay, move |l| async move { l.send_chain_seed(&to, to_device, &sealed).await }).await
    }

    pub async fn register_chain(&self, relay: String, chain_id: Vec<u8>, root: Vec<u8>, length: u32, version: u8) -> Result<RelayOutcomeRecord, PizziniError> {
        let (id, root) = (arr::<16>(&chain_id, "chain id")?, arr::<32>(&root, "root")?);
        Ok(self.on_link(&relay, move |l| async move { l.register_chain(id, root, length, version).await }).await)
    }

    /// DEREGISTER_CHAIN on one relay. `chain_id` is the relay scoped id; `mode` 0 removes the chain now, 1 lets it run out.
    pub async fn deregister_chain(&self, relay: String, chain_id: Vec<u8>, mode: u8) -> Result<RelayOutcomeRecord, PizziniError> {
        let id = arr::<16>(&chain_id, "chain id")?;
        if mode > 1 {
            return Err(invalid("deregister mode must be 0 or 1"));
        }
        Ok(self.on_link(&relay, move |l| async move { l.deregister_chain(id, mode).await }).await)
    }

    pub async fn request_status(&self, relay: String) -> RelayOutcomeRecord {
        self.on_link(&relay, move |l| async move { l.request_status().await }).await
    }

    pub async fn register_push(&self, relay: String, token: Vec<u8>) -> RelayOutcomeRecord {
        self.on_link(&relay, move |l| async move { l.register_push(&token).await }).await
    }

    /// Register a UnifiedPush endpoint URL (an `https://` URL of the user's
    /// distributor) instead of an APNs token. Cached and re-sent after every
    /// reconnect. An endpoint the codec refuses is an `InvalidArgument`.
    pub async fn register_push_unified(&self, relay: String, endpoint: String) -> Result<RelayOutcomeRecord, PizziniError> {
        cc::wire::check_unified_push_endpoint(endpoint.as_bytes()).map_err(|e| invalid(&e.to_string()))?;
        Ok(self.on_link(&relay, move |l| async move { l.register_push_unified(&endpoint).await }).await)
    }

    pub async fn deregister_push(&self, relay: String) -> RelayOutcomeRecord {
        self.on_link(&relay, move |l| async move { l.deregister_push().await }).await
    }

    // ── every relay ──────────────────────────────────────────────────

    pub async fn fanout_send(&self, to: Vec<u8>, to_device: u8, sealed: Vec<u8>, ttl_seconds: u32, tokens: Vec<RelayToken>) -> FanoutResultRecord {
        let map: HashMap<String, Vec<u8>> = tokens.into_iter().map(|t| (t.relay, t.token)).collect();
        self.on_client(move |c| async move { c.fanout_send(&to, to_device, &sealed, ttl_seconds, &map).await }).await
    }

    pub async fn fanout_ack(&self, to: Vec<u8>, to_device: u8, sealed: Vec<u8>, ttl_seconds: u32, tokens: Vec<RelayToken>) -> FanoutResultRecord {
        let map: HashMap<String, Vec<u8>> = tokens.into_iter().map(|t| (t.relay, t.token)).collect();
        self.on_client(move |c| async move { c.fanout_ack(&to, to_device, &sealed, ttl_seconds, &map).await }).await
    }

    /// BUNDLE_REQUEST on every relay with one hashcash proof (22 bits, about a second on a phone,
    /// computed on a blocking thread with the hour read right before).
    pub async fn fanout_request_bundle(&self, to: Vec<u8>, to_device: u8) -> Result<FanoutResultRecord, PizziniError> {
        let c = self.client.clone();
        self.handle
            .spawn(async move { c.fanout_request_bundle(&to, to_device).await })
            .await
            .map_err(|_| PizziniError::Internal)?
            .map(Into::into)
            .map_err(|_| invalid("peer id too long"))
    }

    pub async fn fanout_send_bundle(&self, to: Vec<u8>, to_device: u8, bundle: Vec<u8>) -> FanoutResultRecord {
        self.on_client(move |c| async move { c.fanout_send_bundle(&to, to_device, &bundle).await }).await
    }

    pub async fn fanout_chain_seed(&self, to: Vec<u8>, to_device: u8, sealed: Vec<u8>) -> FanoutResultRecord {
        self.on_client(move |c| async move { c.fanout_chain_seed(&to, to_device, &sealed).await }).await
    }

    pub async fn fanout_register_chain(&self, chain_ids: Vec<RelayChainId>, root: Vec<u8>, length: u32, version: u8) -> Result<FanoutResultRecord, PizziniError> {
        let root = arr::<32>(&root, "root")?;
        let mut map = HashMap::new();
        for c in chain_ids {
            map.insert(c.relay, arr::<16>(&c.chain_id, "chain id")?);
        }
        Ok(self.on_client(move |c| async move { c.fanout_register_chain(&map, root, length, version).await }).await)
    }

    pub async fn fanout_deregister_chain(&self, chain_ids: Vec<RelayChainId>, mode: u8) -> Result<FanoutResultRecord, PizziniError> {
        if mode > 1 {
            return Err(invalid("deregister mode must be 0 or 1"));
        }
        let mut map = HashMap::new();
        for c in chain_ids {
            map.insert(c.relay, arr::<16>(&c.chain_id, "chain id")?);
        }
        Ok(self.on_client(move |c| async move { c.fanout_deregister_chain(&map, mode).await }).await)
    }
}

impl PizziniClient {
    async fn on_link<F, Fut>(&self, relay: &str, f: F) -> RelayOutcomeRecord
    where
        F: FnOnce(cc::Link) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = RelayOutcome> + Send + 'static,
    {
        let Some(link) = self.client.link(relay).cloned() else {
            return RelayOutcomeRecord::NotAttempted;
        };
        match self.handle.spawn(f(link)).await {
            Ok(o) => o.into(),
            Err(_) => RelayOutcomeRecord::NetworkError { reason: "client runtime stopped".into() },
        }
    }

    async fn on_client<F, Fut>(&self, f: F) -> FanoutResultRecord
    where
        F: FnOnce(Arc<Client>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = cc::FanoutResult> + Send + 'static,
    {
        match self.handle.spawn(f(self.client.clone())).await {
            Ok(r) => r.into(),
            Err(_) => FanoutResultRecord {
                outcomes: Vec::new(),
                verdict: SendVerdictRecord::Failed { reason: "client runtime stopped".into() },
            },
        }
    }
}
