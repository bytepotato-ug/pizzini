//! The messenger on top of the SQLCipher store (docs/ANDROID.md stage 3): two clients through real relay processes, one
//! of them with a `pizzini_storage::Store` as its state sink. First contact, texts both ways, then the app "restarts":
//! the messenger is dropped, the database is opened again, the libsignal snapshot and the state are loaded from it, and
//! the conversation goes on with the same ratchet, the same delivery token chain, the rows and the outbox as they were.
//! Also: nothing leaves when the commit fails, and the ratchet and the outbox entry of a send are one transaction.

#![allow(dead_code)]

mod common;

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{fast_timing, Relay};
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::envelope::Inner;
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{Clock, Messenger, MessengerConfig, MessengerError, MessengerEvent, Persister, SendOutcome, StoreSigner};
use pizzini_client_core::outbox::Status;
use pizzini_crypto_core::DeviceStore;
use tokio::sync::mpsc;

/// Relay hosts are distinct names here (the fanout keys by host); both map to loopback ports.
struct MapConnector(HashMap<String, u16>);

impl Connector for MapConnector {
    fn connect<'a>(&'a self, relay: &'a RelayDescriptor) -> ConnectFuture<'a> {
        Box::pin(async move {
            let port = self.0.get(&relay.host).copied().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unknown test relay"))?;
            let s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
            s.set_nodelay(true)?;
            Ok(Box::new(s) as BoxStream)
        })
    }
}

#[derive(Default)]
struct Snap {
    saved: Mutex<u32>,
    fail: AtomicBool,
}

impl Persister for Snap {
    fn persist(&self, snapshot: &[u8]) -> bool {
        if self.fail.load(Ordering::SeqCst) {
            return false;
        }
        assert!(!snapshot.is_empty());
        *self.saved.lock().unwrap() += 1;
        true
    }
}

struct Peer {
    m: Messenger,
    rx: mpsc::Receiver<MessengerEvent>,
    store: Arc<Mutex<DeviceStore>>,
    client: Arc<Client>,
    snap: Arc<Snap>,
    clock: Arc<AtomicU64>,
    id: Vec<u8>,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn make_peer(relays: &[(String, u16)], store: DeviceStore, tick: Option<Duration>) -> Peer {
    make_peer_with(relays, store, tick, None)
}

fn make_peer_with(relays: &[(String, u16)], store: DeviceStore, tick: Option<Duration>, sink: Option<Arc<dyn pizzini_client_core::state::StateSink>>) -> Peer {
    let store = Arc::new(Mutex::new(store));
    let (id, vk) = {
        let s = store.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap())
    };
    let map: HashMap<String, u16> = relays.iter().cloned().collect();
    let (client, events) = Client::new(ClientConfig {
        peer_id: id.clone(),
        verify_key: vk,
        device_id: 1,
        hello_version: 3,
        signer: Arc::new(StoreSigner::new(store.clone())),
        relays: relays.iter().map(|(h, p)| RelayDescriptor::new(h, h, *p)).collect(),
        connector: Arc::new(MapConnector(map)),
        timing: fast_timing(),
        event_capacity: 64,
    })
    .expect("client config");
    let client = Arc::new(client);
    client.connect();
    let snap = Arc::new(Snap::default());
    let clock = Arc::new(AtomicU64::new(now_secs()));
    let c2 = clock.clone();
    let clk: Clock = Arc::new(move || c2.load(Ordering::SeqCst) as f64);
    let cfg = MessengerConfig { clock: clk, tick_interval: tick, decoy_delay: (Duration::from_millis(50), Duration::from_millis(80)), ..MessengerConfig::default() };
    let (m, rx) = Messenger::start(client.clone(), events, store.clone(), snap.clone(), cfg).expect("messenger");
    if let Some(s) = sink {
        m.set_sink(s);
    }
    Peer { m, rx, store, client, snap, clock, id }
}

impl Peer {
    async fn connected(&mut self) {
        let t = Instant::now() + Duration::from_secs(20);
        while self.client.connected_links().len() < self.client.links().len() {
            assert!(Instant::now() < t, "relays did not connect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Connected only means the HELLO is written. A STATUS answer proves each relay registered the route
        // (common/mod.rs, connect_and_wait); without it a bundle request sent in that window is dropped.
        let n = self.client.links().len();
        for link in self.client.links() {
            link.request_status().await;
        }
        let mut answered = std::collections::HashSet::new();
        while answered.len() < n {
            let relay = self.wait(20, "relay status", |e| match e {
                MessengerEvent::RelayStatus { relay, .. } => Some(relay.clone()),
                _ => None,
            }).await;
            answered.insert(relay);
        }
    }

    /// Wait for an event `pick` accepts; everything before it is dropped.
    async fn wait<T>(&mut self, secs: u64, what: &str, mut pick: impl FnMut(&MessengerEvent) -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let ev = tokio::time::timeout(left, self.rx.recv()).await.unwrap_or_else(|_| panic!("timed out waiting for {what}")).expect("event channel closed");
            if let Some(t) = pick(&ev) {
                return t;
            }
        }
    }

    /// True when no event satisfying `pick` arrives within `ms`.
    async fn none_within(&mut self, ms: u64, mut pick: impl FnMut(&MessengerEvent) -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_millis(ms);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, self.rx.recv()).await {
                Err(_) | Ok(None) => return true,
                Ok(Some(ev)) if pick(&ev) => return false,
                Ok(Some(_)) => {}
            }
        }
    }

    async fn expect_text(&mut self, from: &[u8], text: &str) -> (u64, [u8; 16]) {
        let from = from.to_vec();
        let text = text.to_string();
        self.wait(30, "a text message", move |e| match e {
            MessengerEvent::Received { receipt, from: f, message_id, inner: Inner::Chat { text: t, .. }, needs_ack: true, .. } if *f == from && *t == text => {
                Some((*receipt, *message_id))
            }
            _ => None,
        })
        .await
    }
}

fn two_relays() -> (Relay, Relay, Vec<(String, u16)>) {
    let r1 = Relay::start();
    let r2 = Relay::start();
    let list = vec![("relay-a.test".to_string(), r1.port), ("relay-b.test".to_string(), r2.port)];
    (r1, r2, list)
}

/// Both sides added each other, sessions and chains are in place.
async fn pair(a: &mut Peer, b: &mut Peer) {
    a.connected().await;
    b.connected().await;
    // B registers A first, so A's bundle request finds a contact on the other side (PROTOCOL 4.3). B's own request
    // reaches A before A knows B: A answers with a decoy, B drops it.
    b.m.add_contact(&a.id).await.unwrap();
    a.m.add_contact(&b.id).await.unwrap();
    let (aid, bid) = (a.id.clone(), b.id.clone());
    a.wait(60, "A: chain from B", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == bid).then_some(())).await;
    b.wait(60, "B: chain from A", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == aid).then_some(())).await;
    assert!(a.m.contact(&b.id).unwrap().session_established);
    assert!(b.m.contact(&a.id).unwrap().session_established);
}

async fn send_and_settle(from: &mut Peer, to: &mut Peer, text: &str) {
    let out = from.m.send_text(&to.id, text).await.expect("send");
    let id = match out {
        SendOutcome::Sent { message_id, relayed } => {
            assert!(relayed, "a relay took the frame");
            message_id
        }
        SendOutcome::Queued => {
            // A chain was still missing: the text goes out when it arrives.
            let (fid, tid) = (from.id.clone(), to.id.clone());
            let _ = tid;
            from.wait(30, "queued send", move |e| match e {
                MessengerEvent::QueuedSent { peer, outcome: Ok(SendOutcome::Sent { message_id, .. }) } if *peer != fid => Some(*message_id),
                _ => None,
            })
            .await
        }
    };
    let (receipt, got_id) = to.expect_text(&from.id, text).await;
    assert_eq!(got_id, id, "the receiver acknowledges the id the sender chose");
    // Nothing is acknowledged before the host confirms it persisted the message.
    assert!(from.none_within(300, |e| matches!(e, MessengerEvent::Delivered { .. })).await, "no ACK before confirm");
    assert_eq!(from.m.status(&id), Some(Status::Relayed));
    to.m.confirm_received(receipt).await.expect("confirm");
    let tid = to.id.clone();
    from.wait(30, "ACK", move |e| matches!(e, MessengerEvent::Delivered { peer, message_id } if *peer == tid && *message_id == id).then_some(())).await;
    assert_eq!(from.m.status(&id), Some(Status::Delivered));
    // The second relay delivered the same sealed bytes too: libsignal says duplicate, so no second message and no second ACK.
    assert!(to.none_within(700, |e| matches!(e, MessengerEvent::Received { .. })).await, "duplicate must not surface");
    assert!(from.none_within(300, |e| matches!(e, MessengerEvent::Delivered { .. })).await, "no second ACK");
    assert_eq!(to.m.unconfirmed_receipts(), 0);
}


use pizzini_client_core::state::{StateSink, StateView};
use pizzini_storage::Store;

const KEY: [u8; 32] = [7u8; 32];

/// A sink in front of a real store that can refuse commits and records every commit.
struct Probe {
    inner: Arc<Store>,
    fail: AtomicBool,
    /// (had a ratchet snapshot, message ids in the outbox at that commit)
    commits: Mutex<Vec<(bool, Vec<[u8; 16]>)>>,
}

impl Probe {
    fn new(inner: Arc<Store>) -> Arc<Self> {
        Arc::new(Self { inner, fail: AtomicBool::new(false), commits: Mutex::new(Vec::new()) })
    }
}

impl StateSink for Probe {
    fn commit(&self, snapshot: Option<&[u8]>, view: &StateView) -> bool {
        if self.fail.load(Ordering::SeqCst) {
            return false;
        }
        self.commits.lock().unwrap().push((snapshot.is_some(), view.outbox.iter().map(|e| e.message_id).collect()));
        self.inner.commit(snapshot, view)
    }
}

#[tokio::test]
async fn restart_keeps_the_ratchet_the_chain_the_rows_and_the_outbox() {
    let (_r1, _r2, relays) = two_relays();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pizzini.db");
    let store = Arc::new(Store::open(&path, &KEY).unwrap());
    store.load_all().unwrap();
    let mut a = make_peer_with(&relays, DeviceStore::fresh().unwrap(), None, Some(store.clone()));
    let mut b = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    pair(&mut a, &mut b).await;
    send_and_settle(&mut a, &mut b, "hello bob").await;
    let sent = a.m.send_text(&b.id, "one more").await.unwrap();
    let SendOutcome::Sent { message_id, .. } = sent else { panic!("queued") };
    let (receipt, _) = b.expect_text(&a.id, "one more").await;
    b.m.confirm_received(receipt).await.unwrap();
    let bid = b.id.clone();
    a.wait(30, "ACK", move |e| matches!(e, MessengerEvent::Delivered { peer, message_id: m } if *peer == bid && *m == message_id).then_some(())).await;
    send_and_settle(&mut b, &mut a, "hello alice").await;
    // What the FFI pump does ahead of every event: save the rows before the host acts on them.
    assert!(a.m.flush_state());

    let rows_before = a.m.rows(&b.id);
    let contact_before = a.m.contact(&b.id).unwrap();
    let outbox_before = a.m.outbox_entry(&message_id).unwrap();
    assert_eq!(rows_before.len(), 3, "two own rows and one received");
    assert_eq!(outbox_before.status(), Status::Delivered);

    // ── the app is killed and started again ──
    a.client.disconnect();
    drop(a);
    drop(store);
    let store2 = Arc::new(Store::open(&path, &KEY).unwrap());
    let loaded = store2.load_all().unwrap();
    let snapshot = loaded.device_store.clone().expect("the ratchet snapshot is in the database");
    let mut a2 = make_peer_with(&relays, DeviceStore::from_serialized(&snapshot).unwrap(), None, Some(store2.clone()));
    loaded.apply_to(&a2.m).unwrap();
    assert_eq!(a2.m.rows(&b.id), rows_before, "the conversation is as it was");
    assert_eq!(a2.m.contact(&b.id).unwrap(), contact_before, "contact, session flag and delivery token chain");
    assert_eq!(a2.m.outbox_entry(&message_id).unwrap(), outbox_before, "the outbox entry with its delivered mark");

    // The same ratchet and chain carry on: no new first contact, no refresh.
    a2.connected().await;
    send_and_settle(&mut a2, &mut b, "after the restart").await;
    send_and_settle(&mut b, &mut a2, "and back again").await;
    assert!(a2.m.flush_state());
    assert_eq!(a2.m.rows(&b.id).len(), 5);
    assert_eq!(store2.user_version().unwrap(), 6);
}

#[tokio::test]
async fn the_ratchet_and_the_outbox_entry_of_a_send_are_one_commit() {
    let (_r1, _r2, relays) = two_relays();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&dir.path().join("p.db"), &KEY).unwrap());
    store.load_all().unwrap();
    let probe = Probe::new(store);
    let mut a = make_peer_with(&relays, DeviceStore::fresh().unwrap(), None, Some(probe.clone()));
    let mut b = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    pair(&mut a, &mut b).await;
    let SendOutcome::Sent { message_id, .. } = a.m.send_text(&b.id, "atomic").await.unwrap() else { panic!("queued") };
    let commits = probe.commits.lock().unwrap().clone();
    let first = commits.iter().find(|(_, ids)| ids.contains(&message_id)).expect("the entry was committed");
    assert!(first.0, "the first commit that holds the sealed message also holds the ratchet snapshot");
    // The ciphertext was handed to the wire path only after that commit: the peer receives it.
    b.expect_text(&a.id, "atomic").await;
}

#[tokio::test]
async fn nothing_leaves_when_the_commit_fails() {
    let (_r1, _r2, relays) = two_relays();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&dir.path().join("p.db"), &KEY).unwrap());
    store.load_all().unwrap();
    let probe = Probe::new(store);
    let mut a = make_peer_with(&relays, DeviceStore::fresh().unwrap(), None, Some(probe.clone()));
    let mut b = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    pair(&mut a, &mut b).await;
    probe.fail.store(true, Ordering::SeqCst);
    assert_eq!(a.m.send_text(&b.id, "never leaves").await, Err(MessengerError::PersistFailed));
    assert!(b.none_within(800, |e| matches!(e, MessengerEvent::Received { .. })).await, "nothing reached the peer");
    probe.fail.store(false, Ordering::SeqCst);
    send_and_settle(&mut a, &mut b, "this one does").await;
}
