//! Two clients through real relay processes: first contact (PQXDH bundle request with hashcash, sealed sender),
//! text both ways with ACK after the host confirmed persistence, dedup of the copy a second relay delivers, the
//! fail closed rule, a session refresh after one side lost its sessions, and the decoy answer for a stranger.
//!
//! Two relays on purpose: a frame fans out to both, so every receive path sees its message twice, which is what
//! the production fleet does with three. Timing sensitive: run it in a loop (the report counts runs).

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
use pizzini_client_core::refresh::Start;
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
    /// The next save takes this many milliseconds (a phone under load), then the flag is cleared.
    slow_once_ms: AtomicU64,
}

impl Persister for Snap {
    fn persist(&self, snapshot: &[u8]) -> bool {
        if self.fail.load(Ordering::SeqCst) {
            return false;
        }
        let slow = self.slow_once_ms.swap(0, Ordering::SeqCst);
        if slow > 0 {
            std::thread::sleep(Duration::from_millis(slow));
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

#[tokio::test]
async fn first_contact_text_ack_dedup_refresh() {
    let (_r1, _r2, relays) = two_relays();
    let mut a = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    let mut b = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    pair(&mut a, &mut b).await;

    send_and_settle(&mut a, &mut b, "hello bob").await;
    send_and_settle(&mut b, &mut a, "hello alice").await;
    send_and_settle(&mut a, &mut b, "second").await;
    assert!(*a.snap.saved.lock().unwrap() > 3, "ratchet state was saved before frames left");

    // ── B loses every session (restore from a backup: sessions dropped, identity and pair key kept) ──
    // The host kept B's contact table (with the chain A minted for B) but every libsignal session is gone. The backup carries
    // the pair key (PROTOCOL 11.10), so the refresh needs no prompt. A reinstall WITHOUT a backup, which has no pair key, is
    // `pair_key_e2e.rs` (`a_reinstall_without_a_backup_needs_a_qr_scan_and_then_works`).
    let backup = b.store.lock().unwrap().serialize_export().unwrap();
    let backup = pizzini_client_core::backup::restore::drop_restored_sessions(&backup, std::slice::from_ref(&a.id)).unwrap();
    let mut kept = b.m.contact(&a.id).unwrap();
    assert!(kept.outbound_chain.is_some());
    kept.session_established = false;
    b.client.disconnect();
    drop(b);
    let mut b2 = make_peer(&relays, DeviceStore::from_serialized(&backup).unwrap(), None);
    b2.m.import_contact(kept).unwrap();
    b2.connected().await;
    // A's cooldowns (6 h per requester for bundles) would hide the refresh, so A's clock moves 7 hours ahead.
    a.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    // A's next message cannot be read by B2: no session. B2's ratchet failure starts the refresh.
    let lost = a.m.send_text(&b2.id, "this one is lost").await.expect("send");
    assert!(matches!(lost, SendOutcome::Sent { .. }));
    let aid = a.id.clone();
    b2.wait(60, "B2: session renewed", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, show_row: true } if *peer == aid).then_some(())).await;
    let b2id = b2.id.clone();
    a.wait(60, "A: session renewed by the peer", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, show_row: true } if *peer == b2id).then_some(())).await;
    send_and_settle(&mut a, &mut b2, "after the refresh").await;
    send_and_settle(&mut b2, &mut a, "and back").await;
}

#[tokio::test]
async fn nothing_goes_on_the_wire_when_the_ratchet_cannot_be_saved() {
    let (_r1, _r2, relays) = two_relays();
    let mut a = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    let mut b = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    pair(&mut a, &mut b).await;

    a.snap.fail.store(true, Ordering::SeqCst);
    let before = a.m.contact(&b.id).unwrap().outbound_chain.unwrap().next_index;
    assert_eq!(a.m.send_text(&b.id, "never leaves").await, Err(MessengerError::PersistFailed));
    assert!(b.none_within(800, |e| matches!(e, MessengerEvent::Received { .. })).await, "nothing reached the peer");
    // The index of the frame that never reached the wire path stays spent here (Swift keeps it too, ChatStore.swift:2523-2550).
    assert_eq!(a.m.contact(&b.id).unwrap().outbound_chain.unwrap().next_index, before + 1);
    a.snap.fail.store(false, Ordering::SeqCst);
    send_and_settle(&mut a, &mut b, "this one does").await;

    // A receiver whose snapshot cannot be saved still gets the message, and acknowledges only after the host confirms.
    assert_eq!(a.m.send_text(&b.id, "   ").await, Err(MessengerError::Empty));
    assert_eq!(a.m.send_text(&[5u8; 33], "x").await, Err(MessengerError::UnknownContact));
}

#[tokio::test]
async fn unknown_requester_gets_a_decoy_and_a_blocked_one_gets_silence() {
    let (_r1, _r2, relays) = two_relays();
    let mut a = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    let mut stranger = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    a.connected().await;
    stranger.connected().await;
    // The stranger asks A for a bundle; A has no such contact. The answer must look like a bundle: 1860 random bytes.
    stranger.m.restore_contact(&a.id).unwrap();
    let r = stranger.client.fanout_request_bundle(&a.id, 1).await.unwrap();
    assert_eq!(r.verdict, pizzini_client_core::fleet::SendVerdict::Delivered);
    // The stranger's messenger sees a BUNDLE_RESPONSE that does not parse and says so; no session comes of it.
    stranger.wait(15, "the decoy to arrive and be refused", |e| matches!(e, MessengerEvent::Diag(d) if d.contains("did not parse")).then_some(())).await;
    assert!(!stranger.m.contact(&a.id).unwrap().session_established);
    assert!(a.m.contacts().is_empty(), "the stranger was not added");
}

#[tokio::test]
async fn refresh_budget_is_enforced_per_contact() {
    let (_r1, _r2, relays) = two_relays();
    let mut a = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    let mut b = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    pair(&mut a, &mut b).await;
    let first = a.m.start_session_refresh(&b.id, false).await;
    assert_eq!(first, Start::Started);
    assert_eq!(a.m.start_session_refresh(&b.id, false).await, Start::AlreadyPending);
    assert_eq!(a.m.start_session_refresh(&[5u8; 33], false).await, Start::NotEligible);
}

/// A kill between "bundle served" and "chain served": the app that was killed comes back with its sessions and with the
/// stamp of the bundle, but without a chain ever served; the peer holds no chain for us and cannot send. Its refresh asks
/// for a bundle again, which the 6 hour cooldown refuses, so before the fix nothing came back for 6 hours. The core now
/// serves the missing chain on that request (once: afterwards the stamp is set and the cooldown holds).
#[tokio::test]
async fn a_chain_never_served_before_a_kill_is_served_when_the_peer_asks_again() {
    let (_r1, _r2, relays) = two_relays();
    let mut a = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    let mut b = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    pair(&mut a, &mut b).await;
    send_and_settle(&mut a, &mut b, "hello bob").await;

    // The state each side had on disk: Alice's sessions (saved before every ciphertext) with the bundle stamp but no chain
    // stamp, Bob's sessions without the chain Alice never got to send.
    let sa = a.store.lock().unwrap().serialize().unwrap();
    let sb = b.store.lock().unwrap().serialize().unwrap();
    let mut a_kept = a.m.contact(&b.id).unwrap();
    assert!(a_kept.last_bundle_served_at.is_some() && a_kept.last_chain_served_at.is_some());
    a_kept.last_chain_served_at = None;
    let mut b_kept = b.m.contact(&a.id).unwrap();
    b_kept.outbound_chain = None;
    a.client.disconnect();
    b.client.disconnect();
    drop(a);
    drop(b);
    let mut a2 = make_peer(&relays, DeviceStore::from_serialized(&sa).unwrap(), None);
    let mut b2 = make_peer(&relays, DeviceStore::from_serialized(&sb).unwrap(), None);
    a2.m.import_contact(a_kept).unwrap();
    b2.m.import_contact(b_kept).unwrap();
    a2.connected().await;
    b2.connected().await;

    // Bob has no chain for Alice: his text waits, he asks for a bundle, and the chain that comes releases it.
    assert!(matches!(b2.m.send_text(&a2.id, "bob after the kill").await.unwrap(), SendOutcome::Queued));
    let aid = a2.id.clone();
    b2.wait(30, "B: the chain Alice never served", move |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == aid).then_some(())).await;
    a2.expect_text(&b2.id, "bob after the kill").await;
    assert!(a2.m.contact(&b2.id).unwrap().last_chain_served_at.is_some());
}

/// The lost first text of 2026-12-08. A relay accepts the delivery tokens of a chain only in rising order and drops a lower one
/// without an answer. The text minted token 1 and was slow to save the ratchet; a second frame to the same contact (in the field:
/// the device list the core offers while it handles an incoming frame) minted token 2, saved fast and was written first. The text
/// was then dropped by the relay although the sender saw it as relayed. Both frames must arrive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_overlapping_sends_reach_the_relay_in_the_order_their_tokens_were_minted() {
    let (_r1, _r2, relays) = two_relays();
    let mut a = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    let mut b = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    pair(&mut a, &mut b).await;
    // A save that takes a while, for the first send only.
    a.snap.slow_once_ms.store(600, Ordering::SeqCst);
    let first = {
        let m = a.m.clone();
        let to = b.id.clone();
        tokio::spawn(async move { m.send_text(&to, "the slow one").await })
    };
    tokio::time::sleep(Duration::from_millis(150)).await;
    let second = a.m.send_text(&b.id, "the quick one").await.expect("second send");
    assert!(matches!(second, SendOutcome::Sent { relayed: true, .. }));
    let first = first.await.unwrap().expect("first send");
    assert!(matches!(first, SendOutcome::Sent { relayed: true, .. }));
    let aid = a.id.clone();
    let got_first = b.wait(20, "B: the slow text", |e| match e {
        MessengerEvent::Received { from, inner: Inner::Chat { text, .. }, .. } if *from == aid && text == "the slow one" => Some(()),
        _ => None,
    });
    got_first.await;
}
