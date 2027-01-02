//! Post-quantum device lists, device keys and group signatures (PROTOCOL 11.12, 13.10) end to end, through a real relay process.
//!
//! Threat: an attacker who holds a contact's classical identity key and its classical list key (a break of Curve25519), and a
//! device that was removed from an account (it holds the identity key and `Q_id`, never device 1's `Q_dev`). Tests: (c1) a forged
//! device list is refused by a contact that holds the account's attestation, the real owner still updates it; (c2) an older app
//! interoperates in both directions and a group with it stays on version 2; (c3) a linked device registers its `Q_dev` and opens a
//! session with the proof; (c4) a removed device cannot sign a group operation, nor can a version 2 operation enter a version 3
//! group, and device 1 can.
//!
//! Timing sensitive: run it in a loop (the report counts runs).

#![allow(dead_code)]

mod common;

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{fast_timing, Relay};
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::envelope::Inner;
use pizzini_client_core::group::{GroupOp, GroupOpKind};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{Clock, Messenger, MessengerConfig, MessengerEvent, Persister, SendOutcome, StoreSigner};
use pizzini_crypto_core::DeviceStore;
use tokio::sync::mpsc;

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

struct Snap;

impl Persister for Snap {
    fn persist(&self, snapshot: &[u8]) -> bool {
        assert!(!snapshot.is_empty());
        true
    }
}

/// Every event of a peer, kept until a test takes it (a match is removed, the rest stays).
struct Events {
    log: Arc<Mutex<Vec<MessengerEvent>>>,
}

impl Events {
    fn new(name: &'static str, mut rx: mpsc::Receiver<MessengerEvent>) -> Self {
        let log = Arc::new(Mutex::new(Vec::new()));
        let l2 = log.clone();
        let verbose = std::env::var("PZ_DIAG").is_ok();
        tokio::spawn(async move {
            while let Some(e) = rx.recv().await {
                if verbose && !matches!(e, MessengerEvent::StateChanged) {
                    eprintln!("[{name}] {e:?}");
                }
                l2.lock().unwrap().push(e);
            }
        });
        Events { log }
    }

    /// Forget what happened so far (the pairing), so a test looks only at what follows.
    fn clear(&self) {
        self.log.lock().unwrap().clear();
    }

    async fn wait<T>(&self, secs: u64, what: &str, mut pick: impl FnMut(&MessengerEvent) -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            {
                let mut g = self.log.lock().unwrap();
                if let Some((i, t)) = g.iter().enumerate().find_map(|(i, e)| pick(e).map(|t| (i, t))) {
                    g.remove(i);
                    return t;
                }
            }
            if Instant::now() > deadline {
                let g = self.log.lock().unwrap();
                let diag: Vec<String> = g.iter().filter_map(|e| if let MessengerEvent::Diag(d) = e { Some(d.clone()) } else { None }).rev().take(25).collect();
                panic!("timed out waiting for {what}; last diag lines: {diag:#?}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// True when nothing `pick` accepts arrives within `ms`.
    async fn none_within(&self, ms: u64, mut pick: impl FnMut(&MessengerEvent) -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_millis(ms);
        loop {
            if self.log.lock().unwrap().iter().any(&mut pick) {
                return false;
            }
            if Instant::now() > deadline {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

struct Peer {
    name: &'static str,
    m: Messenger,
    ev: Events,
    store: Arc<Mutex<DeviceStore>>,
    client: Arc<Client>,
    clock: Arc<AtomicU64>,
    id: Vec<u8>,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn make_peer(name: &'static str, relays: &[(String, u16)], store: DeviceStore, tick: Option<Duration>) -> Peer {
    let store = Arc::new(Mutex::new(store));
    let (id, vk, device) = {
        let s = store.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap(), s.local_device())
    };
    let map: HashMap<String, u16> = relays.iter().cloned().collect();
    let (client, events) = Client::new(ClientConfig {
        peer_id: id.clone(),
        verify_key: vk,
        device_id: device,
        hello_version: if device == 1 { 3 } else { 4 },
        signer: Arc::new(StoreSigner::new(store.clone())),
        relays: relays.iter().map(|(h, p)| RelayDescriptor::new(h, h, *p)).collect(),
        connector: Arc::new(MapConnector(map)),
        timing: fast_timing(),
        event_capacity: 64,
    })
    .expect("client config");
    let client = Arc::new(client);
    client.connect();
    let clock = Arc::new(AtomicU64::new(now_secs()));
    let c2 = clock.clone();
    let clk: Clock = Arc::new(move || c2.load(Ordering::SeqCst) as f64);
    let cfg = MessengerConfig { clock: clk, tick_interval: tick, decoy_delay: (Duration::from_millis(50), Duration::from_millis(80)), ..MessengerConfig::default() };
    let (m, rx) = Messenger::start(client.clone(), events, store.clone(), Arc::new(Snap), cfg).expect("messenger");
    Peer { name, m, ev: Events::new(name, rx), store, client, clock, id }
}

impl Peer {
    async fn connected(&self) {
        let t = Instant::now() + Duration::from_secs(20);
        while self.client.connected_links().len() < self.client.links().len() {
            assert!(Instant::now() < t, "{}: relays did not connect", self.name);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // A STATUS answer proves each relay registered the route (see common/mod.rs).
        let n = self.client.links().len();
        for link in self.client.links() {
            link.request_status().await;
        }
        let mut answered = std::collections::HashSet::new();
        while answered.len() < n {
            let relay = self
                .ev
                .wait(20, "relay status", |e| match e {
                    MessengerEvent::RelayStatus { relay, .. } => Some(relay.clone()),
                    _ => None,
                })
                .await;
            answered.insert(relay);
        }
    }

    async fn expect_text(&self, from: &[u8], text: &str) -> (u64, [u8; 16]) {
        let from = from.to_vec();
        let text = text.to_string();
        self.ev
            .wait(30, &format!("{}: a text message {text:?}", self.name), move |e| match e {
                MessengerEvent::Received { receipt, from: f, message_id, inner: Inner::Chat { text: t, .. }, needs_ack: true, .. } if *f == from && *t == text => {
                    Some((*receipt, *message_id))
                }
                _ => None,
            })
            .await
    }
}

async fn eventually(secs: u64, what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// A and B1 added each other, sessions and chains are in place.
async fn pair(a: &Peer, b: &Peer) {
    a.connected().await;
    b.connected().await;
    // Both publish their first list before anything else: the list rides inside the padding of the first envelopes, which is
    // what tells the other side that device keys are understood.
    a.m.ensure_own_device_list().await;
    b.m.ensure_own_device_list().await;
    b.m.add_contact(&a.id).await.unwrap();
    a.m.add_contact(&b.id).await.unwrap();
    let (aid, bid) = (a.id.clone(), b.id.clone());
    a.ev.wait(60, "A: chain from B", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == bid).then_some(())).await;
    b.ev.wait(60, "B: chain from A", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == aid).then_some(())).await;
    assert!(a.m.contact(&b.id).unwrap().session_established);
    assert!(b.m.contact(&a.id).unwrap().session_established);
    // A short message carries the sender's one device list inside its padding (an envelope under 36 bytes of plaintext has
    // room for it): that is how a contact learns that device keys are understood (`peer_understands_device_keys`).
    for (from, to, text) in [(a, b, "hi"), (b, a, "hi back")] {
        from.m.send_text(&to.id, text).await.unwrap();
        let (r, _) = to.expect_text(&from.id, text).await;
        to.m.confirm_received(r).await.unwrap();
    }
    eventually(30, "both sides hold the other's list", || a.m.device_list_wire(&b.id).is_some() && b.m.device_list_wire(&a.id).is_some()).await;
}

/// A and B added each other with no device lists published (the case phase 0 leaves open: nothing proves a device).
async fn pair_plain(a: &Peer, b: &Peer) {
    a.connected().await;
    b.connected().await;
    b.m.add_contact(&a.id).await.unwrap();
    a.m.add_contact(&b.id).await.unwrap();
    let (aid, bid) = (a.id.clone(), b.id.clone());
    a.ev.wait(60, "A: chain from B", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == bid).then_some(())).await;
    b.ev.wait(60, "B: chain from A", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == aid).then_some(())).await;
}

/// What the app does: the new device makes its own key, the main device prepares and, after the import, completes.
async fn link_second_device(b1: &Peer, relays: &[(String, u16)], contacts: &[&Peer]) -> Peer {
    let (dev_pub, dev_priv) = {
        let tmp = DeviceStore::fresh().unwrap();
        (tmp.device_public_bytes(), tmp.device_private_bytes())
    };
    let prep = b1.m.prepare_linking("Tablet", &dev_pub).expect("prepare linking");
    assert_eq!(prep.new_device_id, 2);
    let mut store2 = DeviceStore::from_serialized(&prep.device_store_blob).unwrap();
    assert_eq!(store2.local_device(), 2);
    store2.set_device_private(&dev_priv).unwrap();
    let b2 = make_peer("B2", relays, store2, Some(Duration::from_millis(700)));
    for c in contacts {
        let kept = pizzini_client_core::messenger::Contact {
            identity: c.id.clone(),
            blocked: false,
            session_established: false,
            outbound_chain: None,
            peer_verify_key: None,
            last_bundle_served_at: None,
            last_chain_served_at: None,
            ttl_seconds: 86_400,
            display_name: String::new(),
            read_receipts: Default::default(),
        };
        b2.m.import_contact(kept).unwrap();
    }
    b2.m.adopt_imported_lists(prep.own_devices.clone()).await;
    b2.m.begin_link_pending();
    b2.connected().await;
    assert!(b1.m.complete_linking(&prep).await, "the list naming the new device is published");
    b2
}

fn one_relay() -> (Relay, Vec<(String, u16)>) {
    let r = Relay::start();
    let list = vec![("relay-a.test".to_string(), r.port)];
    (r, list)
}

fn kept_contact(identity: &[u8]) -> pizzini_client_core::messenger::Contact {
    pizzini_client_core::messenger::Contact {
        identity: identity.to_vec(),
        blocked: false,
        session_established: false,
        outbound_chain: None,
        peer_verify_key: None,
        last_bundle_served_at: None,
        last_chain_served_at: None,
        ttl_seconds: 86_400,
        display_name: String::new(),
        read_receipts: Default::default(),
    }
}

/// A text that arrives and is acknowledged.
async fn say(from: &Peer, to: &Peer, text: &str) {
    assert!(matches!(from.m.send_text(&to.id, text).await.expect("send"), SendOutcome::Sent { .. }), "a chain was in place");
    let (receipt, _) = to.expect_text(&from.id, text).await;
    to.m.confirm_received(receipt).await.expect("confirm");
    let tid = to.id.clone();
    from.ev.wait(30, "ACK", move |e| matches!(e, MessengerEvent::Delivered { peer, .. } if *peer == tid).then_some(())).await;
}

/// A and B paired, a few texts both ways: both sides hold the pair key and require it (a contribution rides on the first
/// envelopes, the key confirmation on the ones after).
async fn established(relays: &[(String, u16)], with_lists: bool) -> (Peer, Peer) {
    let a = make_peer("A", relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b = make_peer("B", relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    if with_lists {
        pair(&a, &b).await;
    } else {
        pair_plain(&a, &b).await;
    }
    for i in 0..3 {
        say(&a, &b, &format!("a{i}")).await;
        say(&b, &a, &format!("b{i}")).await;
    }
    eventually(30, "both sides require the pair key", || a.m.pair_status(&b.id) == 2 && b.m.pair_status(&a.id) == 2).await;
    (a, b)
}

/// The attacker: the victim's identity private key and nothing else, on a relay route of its own that it took over.
fn attacker_of(victim: &Peer, relays: &[(String, u16)], contact: &Peer) -> Peer {
    let seed = victim.store.lock().unwrap().identity_keypair_bytes();
    let e = make_peer("EVIL", relays, DeviceStore::from_identity(&seed).unwrap(), None);
    e.m.restore_contact(&contact.id).unwrap();
    e
}



fn pid(p: &Peer) -> [u8; 33] {
    p.id.as_slice().try_into().unwrap()
}

// ───── phase 3: post-quantum device lists, device keys, group signatures (PROTOCOL 11.12, 13.10) ─────

/// The devices an attestation of `owner` names, as `(id, has a Q_dev)`.
fn attested(p: &Peer, owner: &Peer) -> Vec<(u8, bool)> {
    p.store.lock().unwrap().pq_list_devices(&owner.id).into_iter().map(|(i, h)| (i, h != [0u8; 32])).collect()
}

fn list_status(p: &Peer, of: &Peer) -> u8 {
    p.store.lock().unwrap().pq_list_status(&of.id)
}

/// A and B paired with lists and announced to each other, and both hold the other's attestation.
async fn paired_with_attestations() -> (Relay, Vec<(String, u16)>, Peer, Peer) {
    let (r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b = make_peer("B", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    pair(&a, &b).await;
    for i in 0..3 {
        say(&a, &b, &format!("a{i}")).await;
        say(&b, &a, &format!("b{i}")).await;
    }
    eventually(60, "both sides hold the other's attestation", || list_status(&a, &b) == 2 && list_status(&b, &a) == 2).await;
    (r, relays, a, b)
}

fn raw(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![kind];
    v.extend_from_slice(body);
    v
}

#[tokio::test]
async fn c1_an_attacker_with_the_classical_keys_cannot_change_a_contacts_device_list_but_the_real_owner_can() {
    let (_r, relays, a, b) = paired_with_attestations().await;
    let before = b.m.device_list_wire(&a.id).expect("B holds A's list");
    let counter_before = b.store.lock().unwrap().peer_list_counter(&a.id).unwrap();
    assert_eq!(attested(&b, &a), vec![(1, true)], "device 1 names a Q_dev");
    // The attacker broke Curve25519: A's identity key and A's classical list key. It signs a list that adds its own device.
    let seed = a.store.lock().unwrap().identity_keypair_bytes();
    let mut evil = DeviceStore::from_identity(&seed).unwrap();
    evil.test_copy_classical_list_key_from(&a.store.lock().unwrap());
    let fake_device = DeviceStore::fresh().unwrap().device_public_bytes();
    let entries = [(1u8, 1_700_000_000u64, evil.device_public_bytes()), (2u8, 1_700_000_001u64, fake_device)];
    let forged = evil.sign_device_list(counter_before + 5, &entries).expect("the attacker can sign a classical list");
    // It reaches B through the one channel that does carry A's name (A's own session), as a classical 0x13.
    a.m.send_raw_inner_for_test(&b.id, &raw(0x13, &forged)).await.expect("raw send");
    say(&a, &b, "after the forged list").await;
    assert_eq!(b.m.device_list_wire(&a.id).unwrap(), before, "B kept the attested list");
    assert_eq!(b.store.lock().unwrap().peer_list_counter(&a.id), Some(counter_before));
    assert_eq!(b.m.devices_of(&a.id), vec![1]);
    // Even a forged list with its own, matching attestation (its own Q_id and Q_list) is refused: not bound by A's Q_id.
    evil.generate_pq_list_key();
    let evil_id = evil.identity_public_bytes();
    evil.apply_device_list(&evil_id, &forged, now_secs()).unwrap();
    let evil_obj = evil.sign_pq_attestation(&forged).expect("its own attestation");
    a.m.send_raw_inner_for_test(&b.id, &raw(0x18, &evil_obj)).await.expect("raw send");
    say(&a, &b, "after the forged attestation").await;
    assert_eq!(b.m.device_list_wire(&a.id).unwrap(), before);
    assert_eq!(b.m.devices_of(&a.id), vec![1]);
    // The real owner still updates its list: the attested copy is adopted.
    let _ = relays;
    let tablet = DeviceStore::fresh().unwrap();
    let wire = a.m.publish_own_device_list(Some((2, "Tablet".into(), tablet.device_public_bytes())), &Default::default(), None).await;
    assert!(wire, "A publishes a new list");
    eventually(60, "B adopts the attested list", || b.m.devices_of(&a.id) == vec![1, 2]).await;
    assert_eq!(attested(&b, &a), vec![(1, true), (2, false)], "device 2 has no Q_dev yet");
}

#[tokio::test]
async fn c2_an_older_app_interoperates_both_ways_and_keeps_its_classical_lists() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let mut old = DeviceStore::fresh().unwrap();
    old.emulate_app_without_pq_lists(true);
    let b = make_peer("B", &relays, old, Some(Duration::from_millis(700)));
    pair(&a, &b).await;
    for i in 0..3 {
        say(&a, &b, &format!("a{i}")).await;
        say(&b, &a, &format!("b{i}")).await;
    }
    // Nothing is attested and nothing is required, in either direction; the classical lists were adopted as before.
    assert_eq!((list_status(&a, &b), list_status(&b, &a)), (0, 0));
    assert!(a.m.device_list_wire(&b.id).is_some() && b.m.device_list_wire(&a.id).is_some());
    // A links a device: B (older) adopts the classical list; A requires nothing of B.
    let ok = a.m.publish_own_device_list(Some((2, "Tablet".into(), DeviceStore::fresh().unwrap().device_public_bytes())), &Default::default(), None).await;
    assert!(ok);
    eventually(60, "the older app adopts the classical list", || b.m.devices_of(&a.id) == vec![1, 2]).await;
    assert_eq!(list_status(&b, &a), 0);
    // A second device switches the publisher's relays to HELLO v4: it reconnects. Let both settle before the next publish, or a frame
    // that arrives during the reconnect is lost (the relay's known best-effort drain, PROTOCOL 20 item 22).
    tokio::time::sleep(Duration::from_secs(3)).await;
    // B publishes too; A (new) takes the classical list of an account that never attested.
    let ok = b.m.publish_own_device_list(Some((2, "Pad".into(), DeviceStore::fresh().unwrap().device_public_bytes())), &Default::default(), None).await;
    assert!(ok);
    tokio::time::sleep(Duration::from_secs(3)).await;
    eventually(60, "the new app adopts the classical list of an older app", || a.m.devices_of(&b.id) == vec![1, 2]).await;
    // A group with the older app is a version 2 group, and works.
    let gid = a.m.create_group("Mixed", &[b.id.clone()]).await.expect("create");
    eventually(60, "B holds the invitation", || b.m.group(&gid).is_some_and(|g| g.pending_invitation)).await;
    b.m.accept_group_invitation(&gid).await.expect("accepts");
    assert!(!a.m.group(&gid).unwrap().pq && !b.m.group(&gid).unwrap().pq, "a group stays on the version every member understands");
    a.m.rename_group(&gid, "Renamed").await.expect("rename");
    eventually(60, "B sees the new name", || b.m.group(&gid).is_some_and(|g| g.display_name == "Renamed")).await;
}

#[tokio::test]
async fn c3_a_linked_device_registers_its_q_dev_and_starts_a_session_with_the_proof() {
    let (_r, relays, a, b) = paired_with_attestations().await;
    let a2 = link_second_device(&a, &relays, &[&b]).await;
    eventually(60, "B learns A's second device", || b.m.devices_of(&a.id) == vec![1, 2]).await;
    eventually(60, "A2 confirms the link", || a2.m.link_pending_since().is_none()).await;
    // A2 registers its Q_dev with device 1 on its first envelopes to it; device 1 signs the list and the attestation again.
    eventually(90, "B holds an attestation that names a Q_dev for device 2", || attested(&b, &a) == vec![(1, true), (2, true)]).await;
    eventually(90, "A2 holds the same attestation of its own account", || attested(&a2, &a) == vec![(1, true), (2, true)]).await;
    // From now on a PreKey message from device 2 needs the Q_dev proof; A2 sends one and B accepts the session. A2 asks B
    // for the bundle on its own once it is linked (a proof of work of about a second, longer on a loaded machine), so the
    // session is only there when that exchange is through.
    eventually(60, "A2 holds a session with B", || a2.m.contact(&b.id).is_some_and(|c| c.session_established)).await;
    a2.m.send_text(&b.id, "hello from the second device").await.expect("send from A2");
    b.ev
        .wait(60, "B: text from device 2", |e| match e {
            MessengerEvent::Received { inner: Inner::Chat { text, .. }, from, .. } if *from == a.id && text == "hello from the second device" => Some(()),
            _ => None,
        })
        .await;
}

#[tokio::test]
async fn c4_a_removed_device_cannot_sign_a_group_operation_but_device_1_can() {
    let (_r, relays) = one_relay();
    let tick = Some(Duration::from_millis(700));
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), tick);
    let b = make_peer("B", &relays, DeviceStore::fresh().unwrap(), tick);
    let c = make_peer("C", &relays, DeviceStore::fresh().unwrap(), tick);
    pair(&a, &b).await;
    pair(&a, &c).await;
    pair(&b, &c).await;
    for (x, y) in [(&a, &b), (&a, &c), (&b, &c)] {
        for i in 0..3 {
            say(x, y, &format!("x{i}")).await;
            say(y, x, &format!("y{i}")).await;
        }
    }
    eventually(90, "everyone holds everyone's attestation", || {
        [(&a, &b), (&a, &c), (&b, &a), (&b, &c), (&c, &a), (&c, &b)].iter().all(|(p, o)| list_status(p, o) == 2)
    })
    .await;
    // A links a device, which registers its key; then A removes it. The device keeps the identity key and `Q_id`, not device 1's `Q_dev`.
    let a2 = link_second_device(&a, &relays, &[&b, &c]).await;
    eventually(90, "B and C name a Q_dev for A's device 2", || attested(&b, &a) == vec![(1, true), (2, true)] && attested(&c, &a) == vec![(1, true), (2, true)]).await;
    let stolen = DeviceStore::from_serialized(&a2.store.lock().unwrap().serialize().unwrap()).unwrap();
    assert!(a.m.remove_linked_device(2).await);
    eventually(60, "B and C drop device 2", || b.m.devices_of(&a.id) == vec![1] && c.m.devices_of(&a.id) == vec![1]).await;

    // Group of three: every member understands version 3, so the group is on version 3.
    let gid = a.m.create_group("Trio", &[b.id.clone(), c.id.clone()]).await.expect("create");
    for p in [&b, &c] {
        let what = format!("{} holds the invitation", p.name);
        eventually(60, &what, || p.m.group(&gid).is_some_and(|g| g.pending_invitation)).await;
        p.m.accept_group_invitation(&gid).await.expect("accepts");
    }
    assert!([&a, &b, &c].iter().all(|p| p.m.group(&gid).unwrap().pq), "a group of capable members is on version 3");
    let g = b.m.group(&gid).unwrap();
    let make = |version: u8, signer: &dyn pizzini_client_core::group::GroupSigner, name: &str| {
        GroupOp::sign_versioned(signer, version, gid, g.current_epoch + 1, g.last_op_digest, pid(&a), 5_000, g.member_set_root(), GroupOpKind::Rename { new_name: name.into() }).unwrap()
    };

    // The removed device: A's identity key (classical signature valid), `Q_id`, its own `Q_dev`.
    struct Stolen(Arc<Mutex<DeviceStore>>, DeviceStore);
    impl pizzini_client_core::group::GroupSigner for Stolen {
        fn identity_public(&self) -> pizzini_client_core::group::PeerId {
            StoreSigner::new(self.0.clone()).identity_public()
        }
        fn sign_identity_v2(&self, tag: &[u8], payload: &[u8]) -> Option<pizzini_client_core::group::Signature> {
            StoreSigner::new(self.0.clone()).sign_identity_v2(tag, payload)
        }
        fn sign_pq_group(&self, kind: u8, prefix: &[u8]) -> Option<Vec<u8>> {
            self.1.test_forge_group_block(kind, prefix)
        }
    }
    let forged = make(3, &Stolen(a.store.clone(), stolen), "forged by a removed device");
    a.m.send_raw_inner_for_test(&b.id, &raw(0x08, &forged.encoded().unwrap())).await.expect("raw send");
    a.m.send_raw_inner_for_test(&c.id, &raw(0x08, &forged.encoded().unwrap())).await.expect("raw send");
    // A classical-only operation of A in a group on version 3 is refused too (no downgrade).
    let downgraded = make(2, &StoreSigner::new(a.store.clone()), "downgraded");
    a.m.send_raw_inner_for_test(&b.id, &raw(0x08, &downgraded.encoded().unwrap())).await.expect("raw send");
    a.m.send_raw_inner_for_test(&c.id, &raw(0x08, &downgraded.encoded().unwrap())).await.expect("raw send");
    say(&a, &b, "ping").await;
    say(&a, &c, "ping").await;
    for p in [&b, &c] {
        assert_eq!(p.m.group(&gid).unwrap().display_name, "Trio", "{} did not take the forged or the downgraded operation", p.name);
        assert_eq!(p.m.group(&gid).unwrap().current_epoch, g.current_epoch);
    }
    // Device 1 signs with `Q_id` and its own `Q_dev`: taken by everyone.
    a.m.rename_group(&gid, "Real name").await.expect("rename");
    eventually(60, "B and C take the real operation", || [&b, &c].iter().all(|p| p.m.group(&gid).is_some_and(|g| g.display_name == "Real name"))).await;
    let _ = c;
}

#[tokio::test]
async fn c5_a_restored_primary_keeps_q_list_and_its_contacts_take_the_attestation_that_names_its_new_q_dev() {
    let (_r, relays, a, b1) = paired_with_attestations().await;
    let q_list_before = a.store.lock().unwrap().pq_list_public_of(&b1.id).expect("A pinned B's Q_list");
    let devices_before = a.store.lock().unwrap().pq_list_devices(&b1.id);
    // B is restored on a new phone: the backup has the list key and `Q_list`, the sessions are dropped, the device key and `Q_dev` are new.
    let backup = b1.store.lock().unwrap().serialize_export().unwrap();
    let backup = pizzini_client_core::backup::restore::drop_restored_sessions(&backup, std::slice::from_ref(&a.id)).unwrap();
    // Let the frames of the pairing exchange settle before B goes offline. A frame of A that is still on its way would reach
    // the restored device, which has no session for it and starts a refresh of its own. The explicit refresh below, the one
    // this test follows, would then not be the first.
    tokio::time::sleep(Duration::from_millis(300)).await;
    b1.client.disconnect();
    let restored = DeviceStore::from_serialized(&backup).unwrap();
    assert!(restored.holds_pq_list_key(), "a backup keeps Q_list");
    let b1r = make_peer("B1r", &relays, restored, Some(Duration::from_millis(700)));
    b1r.m.import_contact(kept_contact(&a.id)).unwrap();
    b1r.connected().await;
    b1r.m.after_import(pizzini_client_core::devices::restore::ImportKind::Backup).await;
    a.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    assert_eq!(b1r.m.start_session_refresh(&a.id, true).await, pizzini_client_core::refresh::Start::Started);
    let bid = b1.id.clone();
    a.ev.wait(60, "A: the restored primary is accepted", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, show_row: true } if *peer == bid).then_some(())).await;
    // A holds the same Q_list and an attestation that names a different Q_dev for device 1 (the first message carried both).
    let devices_after = a.store.lock().unwrap().pq_list_devices(&b1.id);
    assert_eq!(a.store.lock().unwrap().pq_list_public_of(&b1.id), Some(q_list_before));
    assert_eq!(devices_after.len(), 1);
    assert_ne!(devices_after[0].1, devices_before[0].1, "the new phone has a new Q_dev");
}
