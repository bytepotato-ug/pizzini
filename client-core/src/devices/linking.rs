//! Linking a new device over the transfer channel (docs/DEVICES-AND-BACKUP.md "Linking flow", PROTOCOL 21.5), the main device's
//! side (`LinkProvisioning.swift`, `LinkFlow.swift` `LinkSendFlow`, `ChatStore+Linking.swift`).
//!
//! ```text
//! new device                      main device
//!   QR v2 (key, code, device pub) ---> scanned after the unlock of the main device
//!   Noise NKpsk0 handshake, both show the check number, both users confirm
//!   READY         ----------------->
//!                 <----------------- BEGIN(kind = 3) .. CHUNK .. END
//!   verify, import, CONFIRMED ----->
//!                                     publish the new device list
//! ```
//!
//! The Noise channel, the frames, the snapshot stream and the new device's side (`NewPhoneFlow` with `SnapshotKind::LinkedDevice`)
//! are `backup::transfer`; nothing of that is repeated here. What this module adds is what only a linking has:
//!
//! * [`LinkProvisioning`]: how the provisioning reshapes the snapshot (the `Provisioning` trait of `backup::snapshot`): a NEW
//!   libsignal store for the new device, the lists, our own devices, no pending delivery state, optional text history.
//! * [`LinkSendFlow`]: the main device's state machine. The main device stays online and keeps the identity, nothing is erased;
//!   if anything fails before CONFIRMED nothing is published and the new device erases its copy.
//! * [`adopt_linked_store`]: the new device puts its own device key into the store it received.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;

use super::directory::OwnDevice;
use crate::backup::error::{SnapshotError, TransferError};
use crate::backup::snapshot::{AttachmentSource, Override, Provisioning, SnapshotPlan, Value};
use crate::backup::transfer::session::{self, SendHooks};
use crate::backup::transfer::{BoxFut, SecureChannel, TransferFailure, TransferFrame, TransferQrPayload, TransferTiming, Transport};
use crate::messenger::PreparedLinking;
use pizzini_crypto_core::DeviceStore;

/// What the new device receives, as the `Provisioning` of a kind 3 snapshot.
#[derive(Clone)]
pub struct LinkProvisioning {
    /// The new device's own libsignal store (`DeviceStore::serialize_export`): the account identity, the device id, the lists, no
    /// session, no sender key, no list key, no device key.
    pub device_store_blob: Vec<u8>,
    pub own_identity: Vec<u8>,
    pub new_device_id: u8,
    /// The signed list that names the new device. The main device publishes exactly these bytes once the new device confirmed.
    pub new_list: Vec<u8>,
    pub new_list_counter: u32,
    pub own_devices: Vec<OwnDevice>,
    /// Text history of the last N days to include; `None`: none.
    pub history_days: Option<u32>,
}

/// The store blob holds the account's identity key: never printed.
impl std::fmt::Debug for LinkProvisioning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkProvisioning")
            .field("new_device_id", &self.new_device_id)
            .field("new_list_counter", &self.new_list_counter)
            .field("history_days", &self.history_days)
            .finish_non_exhaustive()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl LinkProvisioning {
    pub fn new(p: &PreparedLinking, own_identity: &[u8], history_days: Option<u32>) -> Option<Self> {
        let counter = pizzini_device_list::decode_signed(&p.new_list, 5).ok()?.body.counter;
        Some(Self {
            device_store_blob: p.device_store_blob.clone(),
            own_identity: own_identity.to_vec(),
            new_device_id: p.new_device_id,
            new_list: p.new_list.clone(),
            new_list_counter: counter,
            own_devices: p.own_devices.clone(),
            history_days,
        })
    }
}

impl Provisioning for LinkProvisioning {
    fn select_sql(&self, table: &str, now_ms: u64) -> Option<String> {
        let cutoff = (now_ms as i64) - i64::from(self.history_days.unwrap_or(0)) * 86_400 * 1000;
        let history = format!("attachment_id IS NULL AND timestamp >= {cutoff}");
        match table {
            // Pending delivery state of the main device stays with it.
            "outbox" | "held_messages" | "device_peers" | "device_store" | "linked_devices" => Some(format!("SELECT * FROM {table} WHERE 0;")),
            // The lists of the contacts; ours is replaced by the new one below.
            "device_lists" => Some(format!("SELECT * FROM device_lists WHERE identity_pub != x'{}';", hex(&self.own_identity))),
            "messages" => Some(if self.history_days.is_none() { "SELECT * FROM messages WHERE 0;".into() } else { format!("SELECT * FROM messages WHERE {history};") }),
            "message_reactions" => Some(if self.history_days.is_none() {
                "SELECT * FROM message_reactions WHERE 0;".into()
            } else {
                format!("SELECT * FROM message_reactions WHERE message_id IN (SELECT id FROM messages WHERE {history});")
            }),
            _ => None,
        }
    }

    /// Contacts are copied with `session_established = 0`: the new device has no session with anyone yet.
    fn extra_overrides(&self, table: &str) -> Vec<(&'static str, Override)> {
        if table == "contacts" {
            vec![("session_established", Override::Int(0))]
        } else {
            Vec::new()
        }
    }

    fn synthetic_rows(&self, table: &str, now_ms: u64) -> Vec<Vec<Value>> {
        let now = now_ms as i64;
        match table {
            "device_store" => vec![vec![Value::Int(1), Value::Blob(self.device_store_blob.clone()), Value::Int(now)]],
            "device_lists" => vec![vec![Value::Blob(self.own_identity.clone()), Value::Int(i64::from(self.new_list_counter)), Value::Blob(self.new_list.clone()), Value::Int(now)]],
            "linked_devices" => self
                .own_devices
                .iter()
                .map(|d| {
                    vec![Value::Int(i64::from(d.id)), Value::Text(d.name.clone()), Value::Int((d.added_at * 1000.0).round() as i64), Value::Int(i64::from(d.id == self.new_device_id))]
                })
                .collect(),
            _ => Vec::new(),
        }
    }
}

/// The new device puts the device key it made for its QR code (`private`, 32 bytes) into the libsignal store of the
/// provisioning it imported. The private key never moved, except inside this device from the throw-away store to this one.
pub fn adopt_linked_store(imported_blob: &[u8], device_private: &[u8]) -> Result<DeviceStore, TransferError> {
    let mut s = DeviceStore::from_serialized(imported_blob).map_err(|_| TransferError::MalformedFrame)?;
    s.set_device_private(device_private).map_err(|_| TransferError::MalformedFrame)?;
    Ok(s)
}

/// The key pair a new device shows in its QR code: `(public 33, private 32)`.
pub fn new_device_keys() -> ([u8; 33], Vec<u8>) {
    let s = DeviceStore::fresh().expect("a fresh store");
    let public: [u8; 33] = s.device_public_bytes().try_into().expect("a device key is 33 bytes");
    (public, s.device_private_bytes())
}

// ───── the main device's flow ─────────────────────────────────────────────────────────────────────────────

/// Where the main device is (`LinkSendFlow.Phase`).
#[derive(Debug, Clone, PartialEq)]
pub enum LinkPhase {
    Idle,
    Connecting,
    /// Both people compare this number.
    Checking { number: String },
    Sending { progress: f64 },
    /// Everything was sent; the new device imports and confirms.
    WaitingForNewDevice,
    /// The new device confirmed and the list that names it is published.
    Finished,
    Failed(TransferFailure),
}

/// What the main device's platform provides.
pub trait LinkPlatform: Send + Sync + 'static {
    /// Find the new device's service by name and connect (Bonjour or NSD, local network only). The main device stays online.
    fn connect<'a>(&'a self, service_name: &'a str, timeout: Duration) -> BoxFut<'a, Result<Arc<dyn Transport>, TransferError>>;
    /// Build the provisioning (`Messenger::prepare_linking`). `None`: no id is free, the key is already listed, not device 1.
    fn prepare(&self, name: &str, device_public: &[u8]) -> Option<PreparedLinking>;
    /// Read the database into a plan (`Store::export_snapshot_plan(.., SnapshotKind::LinkedDevice, .., Some(provisioning))`).
    /// Blocking.
    fn plan(&self, provisioning: &LinkProvisioning) -> Result<(SnapshotPlan, Arc<dyn AttachmentSource>), SnapshotError>;
    /// The new device confirmed it holds everything: publish the list that names it (`Messenger::complete_linking`).
    fn complete<'a>(&'a self, prepared: &'a PreparedLinking) -> BoxFut<'a, bool>;
    fn own_identity(&self) -> Vec<u8>;
    fn phase_changed(&self, _phase: &LinkPhase) {}
}

struct Decision {
    tx: watch::Sender<Option<bool>>,
    rx: watch::Receiver<Option<bool>>,
}

impl Decision {
    fn new() -> Arc<Decision> {
        let (tx, rx) = watch::channel(None);
        Arc::new(Decision { tx, rx })
    }
    fn decide(&self, v: bool) {
        self.tx.send_if_modified(|cur| {
            if cur.is_none() {
                *cur = Some(v);
                true
            } else {
                false
            }
        });
    }
    async fn wait(&self) -> bool {
        let mut rx = self.rx.clone();
        rx.wait_for(|v| v.is_some()).await.ok().and_then(|v| *v).unwrap_or(false)
    }
}

struct Inner {
    platform: Arc<dyn LinkPlatform>,
    timing: TransferTiming,
    phase: Mutex<LinkPhase>,
    decision: Mutex<Arc<Decision>>,
    channel: Mutex<Option<Arc<SecureChannel>>>,
}

/// The main device's side of linking a new device: the same encrypted local network channel and check number as a device
/// transfer, but this device stays online and keeps the identity; nothing is erased.
#[derive(Clone)]
pub struct LinkSendFlow {
    inner: Arc<Inner>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Hooks<'a> {
    flow: &'a LinkSendFlow,
}

impl SendHooks for Hooks<'_> {
    fn progress(&mut self, fraction: f64) {
        self.flow.set_phase(if fraction >= 1.0 { LinkPhase::WaitingForNewDevice } else { LinkPhase::Sending { progress: fraction } });
    }
}

impl LinkSendFlow {
    pub fn new(platform: Arc<dyn LinkPlatform>, timing: TransferTiming) -> Self {
        Self { inner: Arc::new(Inner { platform, timing, phase: Mutex::new(LinkPhase::Idle), decision: Mutex::new(Decision::new()), channel: Mutex::new(None) }) }
    }

    pub fn phase(&self) -> LinkPhase {
        lock(&self.inner.phase).clone()
    }

    fn set_phase(&self, p: LinkPhase) {
        *lock(&self.inner.phase) = p.clone();
        self.inner.platform.phase_changed(&p);
    }

    /// Both people saw the same number.
    pub fn confirm_check_number(&self) {
        lock(&self.inner.decision).decide(true);
    }

    pub fn reject_check_number(&self) {
        lock(&self.inner.decision).decide(false);
        self.fail(TransferFailure::NumbersDiffer);
    }

    pub fn cancel(&self) {
        if self.phase() == LinkPhase::Finished {
            return;
        }
        lock(&self.inner.decision).decide(false);
        if let Some(c) = lock(&self.inner.channel).take() {
            c.close();
        }
        self.set_phase(LinkPhase::Idle);
    }

    fn fail(&self, f: TransferFailure) {
        if let Some(c) = lock(&self.inner.channel).take() {
            c.close();
        }
        if matches!(self.phase(), LinkPhase::Finished | LinkPhase::Failed(TransferFailure::NumbersDiffer)) {
            return;
        }
        self.set_phase(LinkPhase::Failed(f));
    }

    /// Run the whole flow for the scanned QR code. `name` is what the list of devices shows, `history_days` the text history to
    /// copy (`None`: none).
    pub fn start(&self, payload: TransferQrPayload, name: String, history_days: Option<u32>) -> tokio::task::JoinHandle<()> {
        *lock(&self.inner.decision) = Decision::new();
        let me = self.clone();
        tokio::spawn(async move { me.run(payload, name, history_days).await })
    }

    pub async fn run(&self, payload: TransferQrPayload, name: String, history_days: Option<u32>) {
        self.set_phase(LinkPhase::Connecting);
        let p = &self.inner.platform;
        let result: Result<(), TransferFailure> = async {
            let transport = p.connect(&payload.service_name, self.inner.timing.connect_timeout).await.map_err(|e| TransferFailure::from_error(&e))?;
            let handshake = SecureChannel::initiate(transport.clone(), &payload.public_key, &payload.code, &payload.service_name, None);
            let channel = match tokio::time::timeout(self.inner.timing.handshake_timeout_old, handshake).await {
                Ok(Ok(c)) => Arc::new(c),
                Ok(Err(e)) => {
                    transport.close();
                    return Err(TransferFailure::from_error(&e));
                }
                Err(_) => {
                    transport.close();
                    return Err(TransferFailure::ConnectionLost);
                }
            };
            *lock(&self.inner.channel) = Some(channel.clone());
            self.set_phase(LinkPhase::Checking { number: channel.check_number().to_string() });
            let decision = lock(&self.inner.decision).clone();
            if !decision.wait().await {
                let _ = channel.send(&TransferFrame::Abort).await;
                return Err(TransferFailure::Cancelled);
            }
            // Built only after both people confirmed the number.
            let own = p.own_identity();
            let prepared = match payload.device_public.as_ref().and_then(|d| p.prepare(&name, d)) {
                Some(x) => x,
                None => {
                    let _ = channel.send(&TransferFrame::Abort).await;
                    return Err(TransferFailure::Cancelled);
                }
            };
            let Some(provisioning) = LinkProvisioning::new(&prepared, &own, history_days) else {
                let _ = channel.send(&TransferFrame::Abort).await;
                return Err(TransferFailure::Other);
            };
            let (plan, files) = match p.plan(&provisioning) {
                Ok(x) => x,
                Err(_) => {
                    let _ = channel.send(&TransferFrame::Abort).await;
                    return Err(TransferFailure::Other);
                }
            };
            let mut hooks = Hooks { flow: self };
            session::send(&plan, files, &channel, &mut hooks).await.map_err(|e| TransferFailure::from_error(&e))?;
            // The new device confirmed the verified, committed provisioning.
            channel.close();
            if !p.complete(&prepared).await {
                return Err(TransferFailure::Cancelled);
            }
            Ok(())
        }
        .await;
        match result {
            Ok(()) => self.set_phase(LinkPhase::Finished),
            // Not confirmed (including an unknown outcome): nothing is published. A new device that did import erases itself
            // when it cannot confirm, or after 15 minutes without a sign of life from device 1.
            Err(f) => self.fail(f),
        }
        *lock(&self.inner.channel) = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prov(history: Option<u32>) -> LinkProvisioning {
        LinkProvisioning {
            device_store_blob: vec![1, 2, 3],
            own_identity: vec![0x05, 0xAB],
            new_device_id: 2,
            new_list: vec![9, 9],
            new_list_counter: 77,
            own_devices: vec![
                OwnDevice { id: 1, name: "This device".into(), added_at: 10.0, is_local: true },
                OwnDevice { id: 2, name: "Tablet".into(), added_at: 20.5, is_local: false },
            ],
            history_days: history,
        }
    }

    #[test]
    fn what_stays_with_the_main_device() {
        let p = prov(None);
        for t in ["outbox", "held_messages", "device_peers", "device_store", "linked_devices"] {
            assert_eq!(p.select_sql(t, 0), Some(format!("SELECT * FROM {t} WHERE 0;")));
        }
        assert_eq!(p.select_sql("device_lists", 0).unwrap(), "SELECT * FROM device_lists WHERE identity_pub != x'05ab';");
        assert_eq!(p.select_sql("messages", 0).unwrap(), "SELECT * FROM messages WHERE 0;");
        assert_eq!(p.select_sql("contacts", 0), None);
        assert_eq!(p.extra_overrides("contacts"), vec![("session_established", Override::Int(0))]);
        assert!(p.extra_overrides("groups").is_empty());
    }

    #[test]
    fn history_is_text_only_and_bounded_by_days() {
        let p = prov(Some(3));
        let now = 10 * 86_400 * 1000u64;
        let sql = p.select_sql("messages", now).unwrap();
        assert!(sql.contains("attachment_id IS NULL") && sql.contains(&format!("timestamp >= {}", now - 3 * 86_400 * 1000)), "{sql}");
        assert!(p.select_sql("message_reactions", now).unwrap().contains("message_id IN (SELECT id FROM messages WHERE attachment_id IS NULL"));
    }

    #[test]
    fn the_rows_the_provisioning_writes_itself() {
        let p = prov(None);
        assert_eq!(p.synthetic_rows("device_store", 5), vec![vec![Value::Int(1), Value::Blob(vec![1, 2, 3]), Value::Int(5)]]);
        assert_eq!(p.synthetic_rows("device_lists", 5), vec![vec![Value::Blob(vec![0x05, 0xAB]), Value::Int(77), Value::Blob(vec![9, 9]), Value::Int(5)]]);
        let rows = p.synthetic_rows("linked_devices", 5);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1], vec![Value::Int(2), Value::Text("Tablet".into()), Value::Int(20_500), Value::Int(1)]);
        assert_eq!(rows[0][3], Value::Int(0), "only the new device is local there");
        assert!(p.synthetic_rows("contacts", 5).is_empty());
    }

    #[test]
    fn the_new_device_adopts_its_own_key() {
        let (public, private) = new_device_keys();
        let mut main = DeviceStore::fresh().unwrap();
        let mut fresh = DeviceStore::from_identity(&main.identity_keypair_bytes()).unwrap();
        fresh.set_local_device(2).unwrap();
        let blob = fresh.serialize_export().unwrap();
        let s = adopt_linked_store(&blob, &private).unwrap();
        assert_eq!(s.device_public_bytes(), public.to_vec());
        assert_eq!(s.local_device(), 2);
        assert!(!s.holds_list_key(), "a linked device never holds the list key");
        let _ = main.serialize();
    }
}
