//! The pair key ("continuity key", PROTOCOL 11.10) end to end, through a real relay process.
//!
//! Threat: someone who holds a contact's identity private key (a classical or quantum break of Curve25519, or a removed
//! device) and also takes over that contact's relay route, so the victim's contact serves them a bundle and the phase 0 window
//! (PROTOCOL 11.8) is open. Phase 0 alone accepted their PreKey message (`session_replacement_e2e.rs`, variant b, measured
//! before this change). With the pair key every PreKey message of a contact that proved it holds the key must carry the
//! initiation tag, which only the real account can make.
//!
//! Tests: (a) variant b is now held; (b) a genuine restore from backup refreshes without a prompt; (c) a bundle without the
//! tag from such a contact is refused; (d) a peer that never sent a contribution (an app without the pair key) still
//! interoperates, protected by phase 0 only; (e) a linked device of the account uses the shared key.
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

#[tokio::test]
async fn variant_b_the_identity_key_plus_a_taken_over_route_is_now_held() {
    let (_r, relays) = one_relay();
    let (a, b) = established(&relays, false).await;
    assert_eq!((a.m.pair_status(&b.id), b.m.pair_status(&a.id)), (2, 2));
    // The attacker takes over the victim's route and asks Bob for a bundle as the victim, so Bob serves one: the window that
    // phase 0 accepts. Bob's 6 hour cooldown from the pairing would hide the request, so his clock moves ahead.
    b.ev.clear();
    b.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    a.client.disconnect();
    let e = attacker_of(&a, &relays, &b);
    e.connected().await;
    assert_eq!(e.m.start_session_refresh(&b.id, false).await, pizzini_client_core::refresh::Start::Started);
    let aid = a.id.clone();
    b.ev.wait(30, "B: the forged new session is held", move |ev| matches!(ev, MessengerEvent::SessionReplacementHeld { peer, device: 1, .. } if *peer == aid).then_some(())).await;
    // No tag: only an in person scan helps. The banner offers that and not "accept".
    assert!(b.m.needs_pair_again(&a.id));
    let aid = a.id.clone();
    assert!(b.ev.none_within(500, move |ev| matches!(ev, MessengerEvent::SessionRenewed { peer, .. } if *peer == aid)).await, "the session was not replaced");
    // Bob's next message does NOT go into the attacker's session: the attacker never receives it.
    assert!(matches!(b.m.send_text(&a.id, "secret for alice").await, Ok(_)));
    let bid = b.id.clone();
    assert!(
        e.ev.none_within(2500, move |ev| matches!(ev, MessengerEvent::Received { from, inner: Inner::Chat { .. }, .. } if *from == bid)).await,
        "the attacker did not read it"
    );
}

#[tokio::test]
async fn a_genuine_restore_from_backup_refreshes_without_a_prompt() {
    let (_r, relays) = one_relay();
    let (a, b) = established(&relays, false).await;
    // A is restored on a new phone from a backup made after the pair key existed; its sessions are dropped.
    let backup = a.store.lock().unwrap().serialize_export().unwrap();
    let backup = pizzini_client_core::backup::restore::drop_restored_sessions(&backup, std::slice::from_ref(&b.id)).unwrap();
    a.client.disconnect();
    let restored = DeviceStore::from_serialized(&backup).unwrap();
    assert_eq!(restored.pair_status(&b.id), 2, "the backup carries the pair key");
    let a2 = make_peer("A2", &relays, restored, Some(Duration::from_millis(700)));
    a2.m.import_contact(kept_contact(&b.id)).unwrap();
    a2.connected().await;
    a2.m.after_import(pizzini_client_core::devices::restore::ImportKind::Backup).await;
    b.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    assert_eq!(a2.m.start_session_refresh(&b.id, true).await, pizzini_client_core::refresh::Start::Started);
    let aid = a.id.clone();
    b.ev.wait(60, "B: the restored device is accepted", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, show_row: true } if *peer == aid).then_some(())).await;
    assert!(b.m.held_session_replacements().is_empty(), "no prompt: the tag was valid");
    assert!(!b.m.needs_pair_again(&a.id));
    // Both ways work again.
    b.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    assert!(matches!(a2.m.send_text(&b.id, "welcome back").await.unwrap(), SendOutcome::Queued | SendOutcome::Sent { .. }));
    let (r, _) = b.expect_text(&a.id, "welcome back").await;
    b.m.confirm_received(r).await.unwrap();
    b.m.send_text(&a.id, "after the restore").await.unwrap();
    let (r, _) = a2.expect_text(&b.id, "after the restore").await;
    a2.m.confirm_received(r).await.unwrap();
    assert_eq!((a2.m.pair_status(&b.id), b.m.pair_status(&a.id)), (2, 2));
}

#[tokio::test]
async fn a_bundle_without_the_tag_from_a_pair_key_contact_is_refused() {
    let (_r, relays) = one_relay();
    let (a, b) = established(&relays, false).await;
    // Someone with Bob's identity key answers Alice's bundle request in Bob's name: a real bundle of Bob's identity, no tag.
    a.ev.clear();
    b.client.disconnect();
    let evil = attacker_of(&b, &relays, &a);
    evil.connected().await;
    a.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    evil.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    assert_eq!(a.m.start_session_refresh(&b.id, false).await, pizzini_client_core::refresh::Start::Started);
    let bid = b.id.clone();
    a.ev.wait(30, "A: the untagged bundle is refused", move |e| matches!(e, MessengerEvent::PairAuthRefused { peer, .. } if *peer == bid).then_some(())).await;
    let bid = b.id.clone();
    assert!(a.ev.none_within(500, move |e| matches!(e, MessengerEvent::SessionEstablished { peer } if *peer == bid)).await, "no session was made from it");
    assert!(a.m.needs_pair_again(&b.id));
}

#[tokio::test]
async fn a_peer_that_predates_the_pair_key_still_interoperates_protected_by_phase_0_only() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let mut old = DeviceStore::fresh().unwrap();
    old.emulate_app_without_pair_key(true);
    let b = make_peer("OLD", &relays, old, Some(Duration::from_millis(700)));
    pair_plain(&a, &b).await;
    for i in 0..3 {
        say(&a, &b, &format!("a{i}")).await;
        say(&b, &a, &format!("b{i}")).await;
    }
    assert_eq!(a.m.pair_status(&b.id), 0, "A sent its contribution and never heard one back");
    assert_eq!(b.m.pair_status(&a.id), 0);
    // A genuine refresh by the old app (it started the bundle request, A served it) is accepted without any tag.
    let backup = b.store.lock().unwrap().serialize_export().unwrap();
    let backup = pizzini_client_core::backup::restore::drop_restored_sessions(&backup, std::slice::from_ref(&a.id)).unwrap();
    b.client.disconnect();
    let mut restored = DeviceStore::from_serialized(&backup).unwrap();
    restored.emulate_app_without_pair_key(true);
    let b2 = make_peer("OLD2", &relays, restored, Some(Duration::from_millis(700)));
    b2.m.import_contact(kept_contact(&a.id)).unwrap();
    b2.connected().await;
    a.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    assert_eq!(b2.m.start_session_refresh(&a.id, true).await, pizzini_client_core::refresh::Start::Started);
    let bid = b.id.clone();
    a.ev.wait(60, "A: the old app's refresh is accepted", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, .. } if *peer == bid).then_some(())).await;
    assert!(a.m.held_session_replacements().is_empty());
}

#[tokio::test]
async fn a_linked_device_uses_the_accounts_pair_key_for_its_first_session() {
    let (_r, relays) = one_relay();
    let (a, b1) = established(&relays, true).await;
    a.m.ensure_own_device_list().await;
    b1.m.ensure_own_device_list().await;
    let b2 = link_second_device(&b1, &relays, &[&a]).await;
    assert!(b2.store.lock().unwrap().holds_pair_root());
    assert_eq!(b2.m.pair_status(&a.id), 2, "provisioning carried the pair key");
    // The first session between device 2 of B and A: whoever starts it, the PreKey message carries the initiation tag,
    // and A (which requires it from the account) accepts the new device.
    eventually(60, "A learns B's list", || a.m.devices_of(&b1.id) == vec![1, 2]).await;
    let bid = b1.id.clone();
    a.ev.wait(60, "A: channel to B2", |e| matches!(e, MessengerEvent::DeviceChannelReady { peer, device: 2 } if *peer == bid).then_some(())).await;
    assert!(a.m.held_session_replacements().is_empty());
    assert!(a.ev.none_within(300, |e| matches!(e, MessengerEvent::SessionReplacementHeld { .. })).await);
    // A message from A reaches both devices of B.
    a.m.send_text(&b1.id, "hello both").await.unwrap();
    let (r1, _) = b1.expect_text(&a.id, "hello both").await;
    let (r2, _) = b2.expect_text(&a.id, "hello both").await;
    b1.m.confirm_received(r1).await.unwrap();
    b2.m.confirm_received(r2).await.unwrap();
}

#[tokio::test]
async fn pairing_again_in_person_drops_the_attackers_held_session_b2_shows_a_scans() {
    pair_again_scenario(true).await;
}

#[tokio::test]
async fn pairing_again_in_person_drops_the_attackers_held_session_a_shows_b2_scans() {
    pair_again_scenario(false).await;
}

/// B lost its pair key (reinstall, identity restored, no backup). Meanwhile someone with B's identity key got a bundle served by
/// A (they took B's route for a moment), so A holds TWO unproven new sessions: the attacker's and the real B2's. The user meets B
/// in person. A scan proves who stands in front of the user, not who made a held PreKey message, so it adopts neither: it makes a
/// new key from a secret only the two people know, drops everything held, and the new session must carry a tag under that key.
async fn pair_again_scenario(b2_shows: bool) {
    let (_r, relays) = one_relay();
    let (a, b) = established(&relays, false).await;
    let identity = b.store.lock().unwrap().identity_keypair_bytes();
    b.client.disconnect();
    a.ev.clear();
    // The attacker: B's identity key and a bundle A served to "B". Its frame reaches A through any connection.
    a.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    let served = a.store.lock().unwrap().publish_bundle_for(&b.id).unwrap();
    let mut evil = DeviceStore::from_identity(&identity).unwrap();
    evil.register_peer(&a.id);
    evil.initiate_session(&a.id, &served).unwrap();
    let evil_frame = evil.seal_send(&a.id, &[0xEE; 16], &[pizzini_client_core::envelope::InnerKind::SessionRefresh.byte()]).unwrap();
    let courier = make_peer("COURIER", &relays, DeviceStore::fresh().unwrap(), None);
    courier.connected().await;
    courier.client.fanout_chain_seed(&a.id, 1, &evil_frame).await;
    let bid = b.id.clone();
    a.ev.wait(60, "A: the attacker's session is held", move |e| matches!(e, MessengerEvent::SessionReplacementHeld { peer, .. } if *peer == bid).then_some(())).await;
    // The real B2 starts a refresh too: its PreKey message has no tag either and is held as well.
    let b2 = make_peer("B2", &relays, DeviceStore::from_identity(&identity).unwrap(), Some(Duration::from_millis(700)));
    b2.m.import_contact(kept_contact(&a.id)).unwrap();
    b2.connected().await;
    assert_eq!(b2.m.start_session_refresh(&a.id, true).await, pizzini_client_core::refresh::Start::Started);
    eventually(60, "A holds frames", || a.m.needs_pair_again(&b.id) && !a.m.held_session_replacements().is_empty()).await;
    assert_eq!(a.m.pair_status(&b.id), 2);
    // The old way out, accepting what is held, does not exist: an accept without a tag changes nothing.
    a.m.accept_session_replacement(&b.id, 1).await;
    assert!(a.m.needs_pair_again(&b.id), "still held after an accept: no tag");

    // In person.
    a.ev.clear();
    let ok = if b2_shows {
        let code = b2.m.repair_code().expect("a code");
        a.m.pair_again_with_code(&code).await
    } else {
        let code = a.m.repair_code().expect("a code");
        b2.m.pair_again_with_code(&code).await
    };
    assert!(ok);
    if b2_shows {
        assert!(a.m.held_session_replacements().is_empty(), "everything held from before is dropped, not adopted");
    }
    // A new session between A and B2 with a tag under the new key.
    let bid = b.id.clone();
    let aid = a.id.clone();
    if b2_shows {
        b2.ev.wait(60, "B2: the new session", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, .. } if *peer == aid).then_some(())).await;
    } else {
        a.ev.wait(60, "A: the new session", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, .. } if *peer == bid).then_some(())).await;
    }
    eventually(30, "both sides hold the new key", || a.m.pair_status(&b.id) == 2 && b2.m.pair_status(&a.id) == 2).await;
    assert!(a.m.held_session_replacements().is_empty(), "nothing held from before is left");
    // Texts flow both ways.
    a.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    b2.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    assert!(matches!(b2.m.send_text(&a.id, "back after the reinstall").await.unwrap(), SendOutcome::Queued | SendOutcome::Sent { .. }));
    let (r, _) = a.expect_text(&b.id, "back after the reinstall").await;
    a.m.confirm_received(r).await.unwrap();
    a.m.send_text(&b.id, "welcome back").await.unwrap();
    let (r, _) = b2.expect_text(&a.id, "welcome back").await;
    b2.m.confirm_received(r).await.unwrap();
    // The attacker's frame, delivered once more, is refused again and A's chat with B2 is untouched.
    a.ev.clear();
    courier.client.fanout_chain_seed(&a.id, 1, &evil_frame).await;
    let bid = b.id.clone();
    a.ev.wait(60, "A: the attacker's frame is held again", move |e| matches!(e, MessengerEvent::SessionReplacementHeld { peer, .. } if *peer == bid).then_some(())).await;
    say(&a, &b2, "x").await;
    say(&b2, &a, "y").await;
}
