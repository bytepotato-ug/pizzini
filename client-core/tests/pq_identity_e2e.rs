//! The post-quantum identity (PROTOCOL 11.11) end to end, through a real relay process.
//!
//! Threat: someone who holds a contact's classical identity private key (a classical or quantum break of Curve25519, or a
//! removed device) and also takes over that contact's relay route. Phases 0 and 1 stop that for a relationship that has a pair
//! key; they cannot stop it for a first contact, or for anyone who lost the pair key. With a post-quantum identity pinned from the
//! card (`?q=`), the bundle and the first PreKey message of every session must carry an ML-DSA-65 proof under a key only the real
//! account holds.
//!
//! Tests: (a) first contact with post-quantum identities on both sides; (b) an attacker holding the victim's classical identity
//! key but not `Q_id` cannot complete a first contact with someone who scanned the card, nor a new session; (c) an older app
//! interoperates; (d) a backup, a device transfer and a linked device keep `Q_id`; a lost key needs the card again.
//!
//! Timing sensitive: run it in a loop (the report counts runs).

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


fn fp_of(p: &Peer) -> [u8; 32] {
    p.store.lock().unwrap().own_pq_fingerprint().expect("a post-quantum identity")
}

/// Both sides scanned the other's card (`?q=` pinned before the bundle request), no lists, sessions and chains in place.
async fn pair_cards(a: &Peer, b: &Peer) {
    a.connected().await;
    b.connected().await;
    b.m.add_contact_with_pq(&a.id, Some(fp_of(a))).await.unwrap();
    a.m.add_contact_with_pq(&b.id, Some(fp_of(b))).await.unwrap();
    let (aid, bid) = (a.id.clone(), b.id.clone());
    a.ev.wait(60, "A: chain from B", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == bid).then_some(())).await;
    b.ev.wait(60, "B: chain from A", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == aid).then_some(())).await;
}

fn pq_status(p: &Peer, of: &Peer) -> u8 {
    p.store.lock().unwrap().pq_status(&of.id)
}

async fn chat_both_ways(a: &Peer, b: &Peer) {
    for i in 0..3 {
        say(a, b, &format!("a{i}")).await;
        say(b, a, &format!("b{i}")).await;
    }
}

#[tokio::test]
async fn a_first_contact_with_post_quantum_identities_on_both_sides() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b = make_peer("B", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    pair_cards(&a, &b).await;
    // The certificates arrived with the bundles and the proof of the first PreKey message, each checked against the card.
    assert_eq!((pq_status(&a, &b), pq_status(&b, &a)), (3, 3), "pinned from the card, certificate verified");
    assert!(a.store.lock().unwrap().pq_pinned_from_card(&b.id) && b.store.lock().unwrap().pq_pinned_from_card(&a.id));
    chat_both_ways(&a, &b).await;
    // Safety number v2: both sides hold both fingerprints and agree on the number.
    let (sa, sb) = (a.store.lock().unwrap().safety_number_fingerprints(&b.id).unwrap(), b.store.lock().unwrap().safety_number_fingerprints(&a.id).unwrap());
    assert_eq!(sa, (fp_of(&a), fp_of(&b)));
    assert_eq!(sb, (fp_of(&b), fp_of(&a)));
    let ai: [u8; 33] = a.id.as_slice().try_into().unwrap();
    let bi: [u8; 33] = b.id.as_slice().try_into().unwrap();
    assert_eq!(pizzini_crypto_core::pq::safety_number_v2(&ai, &sa.0, &bi, &sa.1), pizzini_crypto_core::pq::safety_number_v2(&bi, &sb.0, &ai, &sb.1));
    assert!(a.ev.none_within(200, |e| matches!(e, MessengerEvent::PqAuthRefused { .. })).await);
}

#[tokio::test]
async fn a_first_contact_where_only_one_side_scanned_a_card_pins_the_other_by_first_use_inside_the_session() {
    // B scanned A's card (pinned); A scanned a card of B without `?q=` (an older app's card, or "card for older apps").
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b = make_peer("B", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    a.connected().await;
    b.connected().await;
    b.m.add_contact_with_pq(&a.id, Some(fp_of(&a))).await.unwrap();
    a.m.add_contact(&b.id).await.unwrap();
    let (aid, bid) = (a.id.clone(), b.id.clone());
    a.ev.wait(60, "A: chain from B", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == bid).then_some(())).await;
    b.ev.wait(60, "B: chain from A", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == aid).then_some(())).await;
    chat_both_ways(&a, &b).await;
    // The certificate travelled inside the session (inner kind 0x17) and A pinned it on first use.
    eventually(30, "A holds B's certificate", || pq_status(&a, &b) == 3).await;
    assert!(!a.store.lock().unwrap().pq_pinned_from_card(&b.id), "first use, not a card");
    assert!(a.store.lock().unwrap().pq_required(&b.id), "from now on B must prove it");
    assert_eq!(pq_status(&b, &a), 3);
}

#[tokio::test]
async fn b1_an_attacker_with_the_classical_identity_key_cannot_answer_a_card_contacts_bundle_request() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b = make_peer("B", &relays, DeviceStore::fresh().unwrap(), None);
    let b_fp = fp_of(&b);
    let b_id = b.id.clone();
    let seed = b.store.lock().unwrap().identity_keypair_bytes();
    // Alice scans Bob's card; Bob's route is taken over before Bob answers: the attacker holds Bob's identity key and a
    // post-quantum identity of its own, and has Alice as a contact, so it serves a real bundle in Bob's name.
    b.client.disconnect();
    let evil = make_peer("EVIL", &relays, DeviceStore::from_identity(&seed).unwrap(), None);
    evil.m.restore_contact(&a.id).unwrap();
    evil.store.lock().unwrap().pin_pq_fingerprint(&a.id, &fp_of(&a));
    a.connected().await;
    evil.connected().await;
    a.m.add_contact_with_pq(&b_id, Some(b_fp)).await.unwrap();
    let bid = b_id.clone();
    a.ev.wait(30, "A: the forged bundle is refused", move |e| matches!(e, MessengerEvent::PqAuthRefused { peer, .. } if *peer == bid).then_some(())).await;
    assert!(!a.m.contact(&b_id).unwrap().session_established, "no session was made from it");
    assert_eq!(pq_status(&a, &b), 2, "still waiting for the real certificate");
    assert!(a.m.needs_pair_again(&b_id));
}

#[tokio::test]
async fn b2_an_attacker_with_the_classical_identity_key_cannot_open_a_new_session_with_someone_who_pinned_the_fingerprint() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b = make_peer("B", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    pair_cards(&a, &b).await;
    chat_both_ways(&a, &b).await;
    // Take the pair key (11.10) out of the picture so that the post-quantum proof alone decides.
    a.store.lock().unwrap().pair_reset(&b.id);
    assert_eq!(a.m.pair_status(&b.id), 0);
    // The attacker takes Bob's route and asks Alice for a bundle as Bob; Alice serves one (the window of 11.8 opens).
    let b_id = b.id.clone();
    let seed = b.store.lock().unwrap().identity_keypair_bytes();
    b.client.disconnect();
    a.ev.clear();
    a.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    let evil = make_peer("EVIL", &relays, DeviceStore::from_identity(&seed).unwrap(), None);
    evil.m.restore_contact(&a.id).unwrap();
    evil.store.lock().unwrap().pin_pq_fingerprint(&a.id, &fp_of(&a));
    evil.connected().await;
    assert_eq!(evil.m.start_session_refresh(&a.id, false).await, pizzini_client_core::refresh::Start::Started);
    let bid = b_id.clone();
    a.ev.wait(30, "A: the forged new session is held", move |e| matches!(e, MessengerEvent::SessionReplacementHeld { peer, device: 1, .. } if *peer == bid).then_some(())).await;
    assert!(a.m.needs_pair_again(&b_id), "only the card helps; no accept is offered");
    assert!(a.ev.none_within(400, |e| matches!(e, MessengerEvent::SessionRenewed { .. })).await, "the session was not replaced");
    // Alice's next message goes into the old session: the attacker never reads it.
    assert!(a.m.send_text(&b_id, "secret for bob").await.is_ok());
    let aid = a.id.clone();
    assert!(evil.ev.none_within(2500, move |e| matches!(e, MessengerEvent::Received { from, inner: Inner::Chat { .. }, .. } if *from == aid)).await, "the attacker did not read it");
}

#[tokio::test]
async fn b3_control_the_same_takeover_succeeds_when_nothing_is_pinned() {
    // Same as b2, but Alice holds no post-quantum state for Bob and no pair key: the attack of 11.8 variant b, which phases 0 and 1
    // alone do not stop here. It shows that the pin is what holds the attacker in b1 and b2.
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b = make_peer("B", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    pair_cards(&a, &b).await;
    chat_both_ways(&a, &b).await;
    {
        let mut s = a.store.lock().unwrap();
        s.pair_reset(&b.id);
        s.pq_reset(&b.id);
    }
    let b_id = b.id.clone();
    let seed = b.store.lock().unwrap().identity_keypair_bytes();
    b.client.disconnect();
    a.ev.clear();
    a.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    let evil = make_peer("EVIL", &relays, DeviceStore::from_identity(&seed).unwrap(), None);
    evil.m.restore_contact(&a.id).unwrap();
    evil.connected().await;
    assert_eq!(evil.m.start_session_refresh(&a.id, false).await, pizzini_client_core::refresh::Start::Started);
    a.ev.wait(30, "A: the attacker's session replaces the real one", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, .. } if *peer == b_id).then_some(())).await;
}

#[tokio::test]
async fn c_an_older_app_interoperates_and_nothing_is_required_of_it() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let mut old = DeviceStore::fresh().unwrap();
    old.emulate_app_without_pair_key(true);
    let o = make_peer("OLD", &relays, old, Some(Duration::from_millis(700)));
    pair_plain(&a, &o).await;
    chat_both_ways(&a, &o).await;
    assert_eq!(pq_status(&a, &o), 0, "the old app never announced anything");
    assert!(!a.store.lock().unwrap().pq_required(&o.id));
    // A refresh by the old app is accepted as before.
    let backup = o.store.lock().unwrap().serialize_export().unwrap();
    let backup = pizzini_client_core::backup::restore::drop_restored_sessions(&backup, std::slice::from_ref(&a.id)).unwrap();
    o.client.disconnect();
    let mut restored = DeviceStore::from_serialized(&backup).unwrap();
    restored.emulate_app_without_pair_key(true);
    let o2 = make_peer("OLD2", &relays, restored, Some(Duration::from_millis(700)));
    o2.m.import_contact(kept_contact(&a.id)).unwrap();
    o2.connected().await;
    a.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    assert_eq!(o2.m.start_session_refresh(&a.id, true).await, pizzini_client_core::refresh::Start::Started);
    let oid = o.id.clone();
    a.ev.wait(60, "A: the old app's refresh is accepted", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, .. } if *peer == oid).then_some(())).await;
    assert!(a.m.held_session_replacements().is_empty());
}

#[tokio::test]
async fn d1_a_backup_keeps_the_post_quantum_identity_and_the_pins_so_the_restored_device_is_accepted_without_a_prompt() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b = make_peer("B", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    pair_cards(&a, &b).await;
    chat_both_ways(&a, &b).await;
    let a_fp = fp_of(&a);
    let backup = a.store.lock().unwrap().serialize_export().unwrap();
    let backup = pizzini_client_core::backup::restore::drop_restored_sessions(&backup, std::slice::from_ref(&b.id)).unwrap();
    a.client.disconnect();
    let restored = DeviceStore::from_serialized(&backup).unwrap();
    assert_eq!(restored.own_pq_fingerprint(), Some(a_fp), "the same Q_id: the fingerprint B pinned still stands");
    assert_eq!(restored.pq_status(&b.id), 3, "and what A pinned of B came with it");
    let a2 = make_peer("A2", &relays, restored, Some(Duration::from_millis(700)));
    a2.m.import_contact(kept_contact(&b.id)).unwrap();
    a2.connected().await;
    a2.m.after_import(pizzini_client_core::devices::restore::ImportKind::Backup).await;
    b.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    assert_eq!(a2.m.start_session_refresh(&b.id, true).await, pizzini_client_core::refresh::Start::Started);
    let aid = a.id.clone();
    b.ev.wait(60, "B: the restored device is accepted", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, show_row: true } if *peer == aid).then_some(())).await;
    assert!(b.m.held_session_replacements().is_empty() && !b.m.needs_pair_again(&a.id));
    b.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    assert!(matches!(a2.m.send_text(&b.id, "welcome back").await.unwrap(), SendOutcome::Queued | SendOutcome::Sent { .. }));
    let (r, _) = b.expect_text(&a.id, "welcome back").await;
    b.m.confirm_received(r).await.unwrap();
}

#[tokio::test]
async fn d2_a_device_transfer_and_a_linked_device_hold_the_same_q_id() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b1 = make_peer("B1", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    a.connected().await;
    b1.connected().await;
    a.m.ensure_own_device_list().await;
    b1.m.ensure_own_device_list().await;
    b1.m.add_contact_with_pq(&a.id, Some(fp_of(&a))).await.unwrap();
    a.m.add_contact_with_pq(&b1.id, Some(fp_of(&b1))).await.unwrap();
    let (aid, bid) = (a.id.clone(), b1.id.clone());
    a.ev.wait(60, "A: chain", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == bid).then_some(())).await;
    b1.ev.wait(60, "B1: chain", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == aid).then_some(())).await;
    for (from, to, text) in [(&a, &b1, "hi"), (&b1, &a, "hi back")] {
        from.m.send_text(&to.id, text).await.unwrap();
        let (r, _) = to.expect_text(&from.id, text).await;
        to.m.confirm_received(r).await.unwrap();
    }
    eventually(30, "both sides hold the other's list", || a.m.device_list_wire(&b1.id).is_some() && b1.m.device_list_wire(&a.id).is_some()).await;
    let b2 = link_second_device(&b1, &relays, &[&a]).await;
    assert_eq!(b2.store.lock().unwrap().own_pq_fingerprint(), Some(fp_of(&b1)), "linking carried Q_id");
    assert_eq!(pq_status(&b2, &a), 3, "and the pin of A");
    // A (which pinned B's fingerprint) accepts device 2: its first session carries a proof by the same Q_id.
    eventually(60, "A learns B's list", || a.m.devices_of(&b1.id) == vec![1, 2]).await;
    let bid = b1.id.clone();
    a.ev.wait(60, "A: channel to B2", |e| matches!(e, MessengerEvent::DeviceChannelReady { peer, device: 2 } if *peer == bid).then_some(())).await;
    assert!(a.m.held_session_replacements().is_empty());
    a.m.send_text(&b1.id, "hello both").await.unwrap();
    let (r1, _) = b1.expect_text(&a.id, "hello both").await;
    let (r2, _) = b2.expect_text(&a.id, "hello both").await;
    b1.m.confirm_received(r1).await.unwrap();
    b2.m.confirm_received(r2).await.unwrap();
    // A transfer to a new phone: the export blob is what the new phone loads; same fingerprint, same pins.
    let transfer = DeviceStore::from_serialized(&b1.store.lock().unwrap().serialize_export().unwrap()).unwrap();
    assert_eq!(transfer.own_pq_fingerprint(), Some(fp_of(&b1)));
    assert_eq!(transfer.pq_status(&a.id), 3);
}

#[tokio::test]
async fn d3_a_reinstall_with_the_identity_but_no_backup_has_a_new_q_id_and_needs_the_card_again() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b = make_peer("B", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    pair_cards(&a, &b).await;
    chat_both_ways(&a, &b).await;
    let old_fp = fp_of(&a);
    let identity = a.store.lock().unwrap().identity_keypair_bytes();
    a.client.disconnect();
    // A reinstalls with the identity key only: no pair key, a NEW Q_id (the old one was never exported).
    let a2 = make_peer("A2", &relays, DeviceStore::from_identity(&identity).unwrap(), Some(Duration::from_millis(700)));
    assert_ne!(fp_of(&a2), old_fp);
    a2.m.import_contact(kept_contact(&b.id)).unwrap();
    a2.connected().await;
    b.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    b.ev.clear();
    assert_eq!(a2.m.start_session_refresh(&b.id, true).await, pizzini_client_core::refresh::Start::Started);
    let aid = a.id.clone();
    b.ev.wait(60, "B: the new session is held or refused", move |e| match e {
        MessengerEvent::SessionReplacementHeld { peer, .. } | MessengerEvent::PqAuthRefused { peer, .. } if *peer == aid => Some(()),
        _ => None,
    })
    .await;
    assert!(b.m.needs_pair_again(&a.id));
    // In person: A2 shows its code (a card with `?q=`), B scans it: the new fingerprint is pinned and the new session accepted.
    let code = a2.m.repair_code().expect("a code");
    assert!(code.contains("q="), "the code carries the new fingerprint: {code}");
    assert!(b.m.pair_again_with_code(&code).await);
    assert_eq!(b.store.lock().unwrap().pq_fingerprint_of(&a.id), Some(fp_of(&a2)));
    let bid = b.id.clone();
    a2.ev.wait(60, "A2: the new session", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, .. } if *peer == bid).then_some(())).await;
    eventually(60, "B holds the new certificate", || pq_status(&b, &a) == 3).await;
    a2.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    b.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    assert!(matches!(a2.m.send_text(&b.id, "back after the reinstall").await.unwrap(), SendOutcome::Queued | SendOutcome::Sent { .. }));
    let (r, _) = b.expect_text(&a.id, "back after the reinstall").await;
    b.m.confirm_received(r).await.unwrap();
}
