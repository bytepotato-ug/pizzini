//! Session replacement guard end to end (PROTOCOL 11.8, "Session replacement"), through real relay processes.
//!
//! The attack: someone who holds a victim's identity private key (here a test-only store built with
//! `DeviceStore::from_identity`) sends a fresh PreKey message to a contact that has an acknowledged session with the
//! victim. Before the guard the contact's libsignal made the attacker's session the active one: the contact's
//! next messages to the victim went into the attacker's session and the victim's own next message could not be read.
//!
//! Variants:
//! - `removed_device_...`: a removed linked device (device 2) holds the identity key and obtained a bundle the contact
//!   served to ITS device (2). It claims device 1 in the sealed sender certificate. No window exists for device 1.
//! - `impersonator_who_asks_for_a_bundle_...`: the attacker also takes over the victim's relay route and asks the
//!   contact for a bundle as the victim. The contact serves it, so a window exists. Phase 0 alone committed the attacker's
//!   session here (the test used to assert that damage); the pair key of phase 1 (PROTOCOL 11.10, `pair_key_e2e.rs`) holds it.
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
use pizzini_client_core::envelope::{Inner, InnerKind};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{Clock, Messenger, MessengerConfig, MessengerEvent, Persister, SendOutcome, StoreSigner};
use pizzini_crypto_core::{peer_ref, DeviceStore};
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

struct Peer {
    m: Messenger,
    rx: mpsc::Receiver<MessengerEvent>,
    store: Arc<Mutex<DeviceStore>>,
    client: Arc<Client>,
    clock: Arc<AtomicU64>,
    id: Vec<u8>,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn make_peer(relays: &[(String, u16)], store: DeviceStore) -> Peer {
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
    let clock = Arc::new(AtomicU64::new(now_secs()));
    let c2 = clock.clone();
    let clk: Clock = Arc::new(move || c2.load(Ordering::SeqCst) as f64);
    let cfg = MessengerConfig { clock: clk, tick_interval: None, decoy_delay: (Duration::from_millis(50), Duration::from_millis(80)), ..MessengerConfig::default() };
    let (m, rx) = Messenger::start(client.clone(), events, store.clone(), Arc::new(Snap), cfg).expect("messenger");
    Peer { m, rx, store, client, clock, id }
}

impl Peer {
    async fn connected(&mut self) {
        let t = Instant::now() + Duration::from_secs(20);
        while self.client.connected_links().len() < self.client.links().len() {
            assert!(Instant::now() < t, "relays did not connect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // A STATUS answer proves each relay registered the route (see messenger_e2e.rs).
        let n = self.client.links().len();
        for link in self.client.links() {
            link.request_status().await;
        }
        let mut answered = std::collections::HashSet::new();
        while answered.len() < n {
            let relay = self
                .wait(20, "relay status", |e| match e {
                    MessengerEvent::RelayStatus { relay, .. } => Some(relay.clone()),
                    _ => None,
                })
                .await;
            answered.insert(relay);
        }
    }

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

    /// A text that arrives and is acknowledged both ways.
    async fn say(&mut self, to: &mut Peer, text: &str) {
        let out = self.m.send_text(&to.id, text).await.expect("send");
        assert!(matches!(out, SendOutcome::Sent { .. }), "a chain was in place");
        let (receipt, _) = to.expect_text(&self.id, text).await;
        to.m.confirm_received(receipt).await.expect("confirm");
        let tid = to.id.clone();
        self.wait(30, "ACK", move |e| matches!(e, MessengerEvent::Delivered { peer, .. } if *peer == tid).then_some(())).await;
    }
}

fn two_relays() -> (Relay, Relay, Vec<(String, u16)>) {
    let r1 = Relay::start();
    let r2 = Relay::start();
    let list = vec![("relay-a.test".to_string(), r1.port), ("relay-b.test".to_string(), r2.port)];
    (r1, r2, list)
}

async fn pair(a: &mut Peer, b: &mut Peer) {
    a.connected().await;
    b.connected().await;
    b.m.add_contact(&a.id).await.unwrap();
    a.m.add_contact(&b.id).await.unwrap();
    let (aid, bid) = (a.id.clone(), b.id.clone());
    a.wait(60, "A: chain from B", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == bid).then_some(())).await;
    b.wait(60, "B: chain from A", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == aid).then_some(())).await;
}

/// A victim A and a contact B with an acknowledged session in both directions (texts went both ways).
async fn established() -> (Relay, Relay, Vec<(String, u16)>, Peer, Peer) {
    established_with(false).await
}

/// The same, with a victim whose app predates the pair key (PROTOCOL 11.10), so that the contact never requires it: what
/// phase 0 alone guards. The tests of the user's accept (11.8) need such a pair, because for a contact that proved the pair
/// key "accept" does not help without the initiation tag (`pair_key_e2e.rs`).
async fn established_without_pair_key() -> (Relay, Relay, Vec<(String, u16)>, Peer, Peer) {
    established_with(true).await
}

async fn established_with(victim_without_pair_key: bool) -> (Relay, Relay, Vec<(String, u16)>, Peer, Peer) {
    let (r1, r2, relays) = two_relays();
    let mut victim = DeviceStore::fresh().unwrap();
    victim.emulate_app_without_pair_key(victim_without_pair_key);
    let mut a = make_peer(&relays, victim);
    let mut b = make_peer(&relays, DeviceStore::fresh().unwrap());
    pair(&mut a, &mut b).await;
    a.say(&mut b, "hello bob").await;
    b.say(&mut a, "hello alice").await;
    a.say(&mut b, "one more").await;
    (r1, r2, relays, a, b)
}

/// The attacker's store: the victim's identity private key and nothing else (no session, no list, no device key of the
/// victim's device 1). Test-only: the production code has no such constructor path besides restoring a backup.
fn attacker_store(victim: &Peer, contact_id: &[u8]) -> DeviceStore {
    let seed = victim.store.lock().unwrap().identity_keypair_bytes();
    let mut e = DeviceStore::from_identity(&seed).unwrap();
    e.register_peer(contact_id);
    e
}

/// What the attacker sends: a `sessionRefresh` PreKey envelope on the chain seed pipe (no delivery token needed).
fn refresh_frame(e: &mut DeviceStore, contact_id: &[u8]) -> Vec<u8> {
    e.seal_send(contact_id, &[0xEE; 16], &[InnerKind::SessionRefresh.byte()]).expect("seal")
}

#[tokio::test]
async fn removed_device_cannot_replace_the_acknowledged_session() {
    let (_r1, _r2, relays, mut a, mut b) = established().await;

    // The removed linked device (device 2) held the identity key. Bob once served it a bundle for ITS device.
    let bundle = b.store.lock().unwrap().publish_bundle_for(&peer_ref(&a.id, 2)).unwrap();
    let mut e = attacker_store(&a, &b.id);
    e.initiate_session(&b.id, &bundle).unwrap();
    let frame = refresh_frame(&mut e, &b.id);
    // The frame travels over any connection: the relay does not look at who sends it.
    let mut courier = make_peer(&relays, DeviceStore::fresh().unwrap());
    courier.connected().await;
    let sent = courier.client.fanout_chain_seed(&b.id, 1, &frame).await;
    assert_eq!(sent.verdict, pizzini_client_core::fleet::SendVerdict::Delivered);

    // With the guard: held, the old session stays, the user is told. Without it: libsignal replaced the session.
    let aid = a.id.clone();
    b.wait(30, "B: the new session is held back", move |e| {
        matches!(e, MessengerEvent::SessionReplacementHeld { peer, device: 1, show_row: true } if *peer == aid).then_some(())
    })
    .await;
    assert_eq!(b.m.held_session_replacements(), vec![(a.id.clone(), 1)]);
    let aid = a.id.clone();
    assert!(b.none_within(300, move |e| matches!(e, MessengerEvent::SessionRenewed { peer, .. } if *peer == aid)).await, "the session was not replaced");

    // The victim's next message is still readable, and B's next message still reaches the victim.
    a.say(&mut b, "still me").await;
    b.say(&mut a, "hi alice, still you").await;
}

#[tokio::test]
async fn accepting_a_held_session_commits_it_and_ignoring_it_drops_it() {
    let (_r1, _r2, relays, a, mut b) = established_without_pair_key().await;
    let bundle = b.store.lock().unwrap().publish_bundle_for(&peer_ref(&a.id, 2)).unwrap();
    let mut e = attacker_store(&a, &b.id);
    e.initiate_session(&b.id, &bundle).unwrap();
    let frame = refresh_frame(&mut e, &b.id);
    let mut courier = make_peer(&relays, DeviceStore::fresh().unwrap());
    courier.connected().await;
    courier.client.fanout_chain_seed(&b.id, 1, &frame).await;
    let aid = a.id.clone();
    b.wait(30, "held", move |e| matches!(e, MessengerEvent::SessionReplacementHeld { peer, .. } if *peer == aid).then_some(())).await;

    // The second relay delivers the same bytes too: one held frame, not two.
    assert!(b.none_within(700, |_| false).await);
    // Ignore: the frames go, the old session stays, a second copy is held again.
    assert_eq!(b.m.discard_held_session_replacement(&a.id, 1), 1);
    assert!(b.m.held_session_replacements().is_empty());
    courier.client.fanout_chain_seed(&b.id, 1, &frame).await;
    let aid = a.id.clone();
    b.wait(30, "held again", move |e| matches!(e, MessengerEvent::SessionReplacementHeld { peer, .. } if *peer == aid).then_some(())).await;
    assert!(b.none_within(700, |_| false).await);

    // Accept: the user checked the safety number and wants it. The held frame is processed, the session is replaced.
    assert_eq!(b.m.accept_session_replacement(&a.id, 1).await, 1);
    let aid = a.id.clone();
    b.wait(30, "B: session renewed after the user's accept", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, .. } if *peer == aid).then_some(())).await;
    assert!(b.m.held_session_replacements().is_empty());
}

#[tokio::test]
async fn impersonator_who_asks_for_a_bundle_as_the_victim_is_held_by_the_pair_key() {
    let (_r1, _r2, relays, mut a, mut b) = established().await;
    // `established()` exchanged texts both ways, so both sides hold the pair key and require it (PROTOCOL 11.10).
    let aid = a.id.clone();
    assert_eq!((a.m.pair_status(&b.id), b.m.pair_status(&aid)), (2, 2));
    // The attacker takes over the victim's route (HELLO as the victim) and asks Bob for a bundle. Bob's 6 hour cooldown
    // from the pairing would hide it, so Bob's clock moves ahead.
    b.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    // The victim is offline while the attacker holds its route. A relay keeps one connection per identity and device, so a
    // victim that stayed connected would take the route back at its next reconnect and the two would replace each other.
    a.client.disconnect();
    let seed = a.store.lock().unwrap().identity_keypair_bytes();
    let mut e = make_peer(&relays, DeviceStore::from_identity(&seed).unwrap());
    e.connected().await;
    e.m.restore_contact(&b.id).unwrap();
    let r = e.m.start_session_refresh(&b.id, false).await;
    assert_eq!(r, pizzini_client_core::refresh::Start::Started);
    // Bob served a bundle to "Alice", so the phase 0 window exists; before the pair key the attacker's PreKey message was
    // committed here (measured: Bob's next message went into the attacker's session, the victim could not read it). Now it
    // carries no initiation tag and is held.
    let aid = a.id.clone();
    b.wait(30, "B: the forged session is held", move |ev| {
        matches!(ev, MessengerEvent::SessionReplacementHeld { peer, device: 1, .. } if *peer == aid)
            .then_some(())
    })
    .await;
    assert!(b.m.needs_pair_again(&a.id));
    let aid = a.id.clone();
    assert!(b.none_within(300, move |ev| matches!(ev, MessengerEvent::SessionRenewed { peer, .. } if *peer == aid)).await, "the session was not replaced");
    // Bob's next message goes into the old session, not into the attacker's: the attacker (who holds the route now) cannot
    // read it. (`pair_key_e2e.rs` checks the old session with the victim offline.)
    assert!(b.m.send_text(&a.id, "secret for alice").await.is_ok());
    let bid = b.id.clone();
    assert!(
        e.none_within(2500, move |ev| matches!(ev, MessengerEvent::Received { from, inner: Inner::Chat { .. }, .. } if *from == bid)).await,
        "the attacker could not read it"
    );
    let _ = &mut a;
}

/// The length of the first BUNDLE_RESPONSE from `from` a raw wire client receives, measured on the wire after the relay.
async fn bundle_response_length(tc: &mut common::TestClient, from: &[u8]) -> usize {
    use pizzini_client_core::client::Event;
    use pizzini_client_core::wire::Incoming;
    let from = from.to_vec();
    tc.wait_for(30, move |e| match e {
        Event::Frame { frame: Incoming::BundleResponse { from: f, bundle, .. }, .. } if *f == from => Some(bundle.len()),
        _ => None,
    })
    .await
}

#[tokio::test]
async fn decoy_and_real_bundle_responses_have_the_same_length_on_the_wire() {
    let relay = Relay::start();
    let relays = vec![("relay-a.test".to_string(), relay.port)];
    let mut a = make_peer(&relays, DeviceStore::fresh().unwrap());
    a.connected().await;
    let real = common::Identity::new();
    let carded = common::Identity::new();
    let stranger = common::Identity::new();
    // A requester A knows with no post-quantum state (a contact restored from storage, or an app without the identity) gets a
    // plain bundle; one A knows from a scanned card (`?q=`, PROTOCOL 11.11) gets the post-quantum bundle; the stranger gets the
    // decoy. The decoy has the length of the answer to a contact known from a card, which is what a first contact is today
    // (PROTOCOL 5.4); a contact without a post-quantum identity is answered shorter than any decoy (documented limit).
    a.m.restore_contact(&real.id).unwrap();
    a.m.restore_contact(&carded.id).unwrap();
    assert!(a.store.lock().unwrap().pin_pq_fingerprint(&carded.id, &[0x42; 32]));
    let mut rc = common::new_client(&relay, &real, 1, 3, vec![]);
    rc.connect_and_wait().await;
    let mut cc = common::new_client(&relay, &carded, 1, 3, vec![]);
    cc.connect_and_wait().await;
    let mut sc = common::new_client(&relay, &stranger, 1, 3, vec![]);
    sc.connect_and_wait().await;
    rc.client.fanout_request_bundle(&a.id, 1).await.unwrap();
    let real_len = bundle_response_length(&mut rc, &a.id).await;
    cc.client.fanout_request_bundle(&a.id, 1).await.unwrap();
    let carded_len = bundle_response_length(&mut cc, &a.id).await;
    sc.client.fanout_request_bundle(&a.id, 1).await.unwrap();
    let decoy_len = bundle_response_length(&mut sc, &a.id).await;
    eprintln!("MEASURED on the wire: plain answer {real_len} bytes, answer to a card contact {carded_len} bytes, decoy {decoy_len} bytes");
    assert_eq!(real_len, pizzini_crypto_core::BUNDLE_LEN, "a real answer to a requester without a list or a post-quantum identity");
    assert_eq!(carded_len, pizzini_crypto_core::BUNDLE_LEN + pizzini_crypto_core::BUNDLE_PROOF_FIELD_LEN + pizzini_crypto_core::pq::BUNDLE_TRAILER_LEN);
    assert_eq!(decoy_len, carded_len, "a decoy has exactly the length of the first answer to a contact known from a card");
}

#[tokio::test]
async fn held_frames_and_a_served_bundle_survive_a_restart() {
    let (_r1, _r2, relays, a, mut b) = established_without_pair_key().await;
    // A refresh the real contact started while B was away: B served the bundle, then the app was stopped before the
    // PreKey message arrived. B's snapshot is what the next launch loads.
    let served = b.store.lock().unwrap().publish_bundle_for(&a.id).unwrap();
    // And a frame nobody asked for, which B holds for the user.
    let unasked = b.store.lock().unwrap().publish_bundle_for(&peer_ref(&a.id, 2)).unwrap();
    let mut evil = attacker_store(&a, &b.id);
    evil.initiate_session(&b.id, &unasked).unwrap();
    let evil_frame = refresh_frame(&mut evil, &b.id);
    let mut courier = make_peer(&relays, DeviceStore::fresh().unwrap());
    courier.connected().await;
    courier.client.fanout_chain_seed(&b.id, 1, &evil_frame).await;
    let aid = a.id.clone();
    b.wait(30, "held", move |e| matches!(e, MessengerEvent::SessionReplacementHeld { peer, .. } if *peer == aid).then_some(())).await;

    // Restart: a new store from the snapshot, a new messenger with the contact table kept.
    let snapshot = b.store.lock().unwrap().serialize().unwrap();
    let kept = b.m.contact(&a.id).unwrap();
    b.client.disconnect();
    drop(b);
    let mut b2 = make_peer(&relays, DeviceStore::from_serialized(&snapshot).unwrap());
    b2.m.import_contact(kept).unwrap();
    b2.connected().await;
    assert_eq!(b2.m.held_session_replacements(), vec![(a.id.clone(), 1)], "the held frame came back with the snapshot");

    // The served bundle came back too: the real refresh is accepted at once, no prompt.
    let mut real = attacker_store(&a, &b2.id);
    real.initiate_session(&b2.id, &served).unwrap();
    let frame = refresh_frame(&mut real, &b2.id);
    courier.client.fanout_chain_seed(&b2.id, 1, &frame).await;
    let aid = a.id.clone();
    b2.wait(30, "B2: the refresh is accepted", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, .. } if *peer == aid).then_some(())).await;

    // The held frame is still the user's decision; accepting it after the restart replays it.
    assert_eq!(b2.m.discard_held_session_replacement(&a.id, 1), 1);
    assert!(b2.m.held_session_replacements().is_empty());
}
