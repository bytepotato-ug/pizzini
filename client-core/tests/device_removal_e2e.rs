//! Removing a linked device takes effect at once and the new list keeps being offered (device 1, a real relay process).
//!
//! The main device B1 has a contact A and linked devices. After a removal it dials every relay again (the HELLO then carries
//! the new list, so the relay cuts the removed device off), and for 30 days it gives a contact or sibling that shows up the
//! current list again, at most once per 6 hours and peer. The clocks are the test clocks of the peers.

mod common;

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{fast_timing, Relay};
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::envelope::Inner;
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{Clock, Messenger, MessengerConfig, MessengerEvent, Persister, StoreSigner};
use pizzini_crypto_core::DeviceStore;
use tokio::sync::mpsc;

/// Counts every dial, so a test can tell how often the relays were connected again.
struct MapConnector(HashMap<String, u16>, Arc<AtomicUsize>);

impl Connector for MapConnector {
    fn connect<'a>(&'a self, relay: &'a RelayDescriptor) -> ConnectFuture<'a> {
        Box::pin(async move {
            self.1.fetch_add(1, Ordering::SeqCst);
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
}

struct Peer {
    name: &'static str,
    m: Messenger,
    ev: Events,
    client: Arc<Client>,
    clock: Arc<AtomicU64>,
    id: Vec<u8>,
    dials: Arc<AtomicUsize>,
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
    let dials = Arc::new(AtomicUsize::new(0));
    let (client, events) = Client::new(ClientConfig {
        peer_id: id.clone(),
        verify_key: vk,
        device_id: device,
        hello_version: if device == 1 { 3 } else { 4 },
        signer: Arc::new(StoreSigner::new(store.clone())),
        relays: relays.iter().map(|(h, p)| RelayDescriptor::new(h, h, *p)).collect(),
        connector: Arc::new(MapConnector(map, dials.clone())),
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
    Peer { name, m, ev: Events::new(name, rx), client, clock, id, dials }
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

/// What the app does: the new device makes its own key, the main device prepares and, after the import, completes.
async fn link_device(b1: &Peer, relays: &[(String, u16)], contacts: &[&Peer], name: &'static str, id: u8) -> Peer {
    let (dev_pub, dev_priv) = {
        let tmp = DeviceStore::fresh().unwrap();
        (tmp.device_public_bytes(), tmp.device_private_bytes())
    };
    let prep = b1.m.prepare_linking(name, &dev_pub).expect("prepare linking");
    assert_eq!(prep.new_device_id, id);
    let mut store2 = DeviceStore::from_serialized(&prep.device_store_blob).unwrap();
    assert_eq!(store2.local_device(), id);
    store2.set_device_private(&dev_priv).unwrap();
    let b2 = make_peer(name, relays, store2, Some(Duration::from_millis(700)));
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


const DAY: u64 = 86_400;

fn count_diag(p: &Peer, needle: &str) -> usize {
    p.ev.log.lock().unwrap().iter().filter(|e| matches!(e, MessengerEvent::Diag(d) if d.contains(needle))).count()
}

fn advance_all(peers: &[&Peer], secs: u64) {
    for p in peers {
        p.clock.fetch_add(secs, Ordering::SeqCst);
    }
}

/// Keeps the last committed device state, as the host's store would.
#[derive(Default)]
struct Last(Mutex<Option<pizzini_client_core::devices::directory::DeviceStateView>>);

impl pizzini_client_core::state::StateSink for Last {
    fn commit(&self, _snapshot: Option<&[u8]>, view: &pizzini_client_core::state::StateView) -> bool {
        if let Some(d) = &view.devices {
            *self.0.lock().unwrap() = Some(d.clone());
        }
        true
    }
}

async fn settle_connected(p: &Peer) {
    eventually(20, "the relays are connected", || p.client.connected_links().len() == p.client.links().len()).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
}

#[tokio::test]
async fn removing_a_device_dials_the_relays_again_exactly_once() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b1 = make_peer("B1", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    pair(&a, &b1).await;
    let _b2 = link_device(&b1, &relays, &[&a], "Tablet", 2).await;
    // The link itself redialled the relays once (version 4); let that and the bundle exchange of the new device finish.
    settle_connected(&b1).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let before = b1.dials.load(Ordering::SeqCst);
    assert!(b1.m.remove_linked_device(2).await);
    let deadline = Instant::now() + Duration::from_secs(20);
    while b1.dials.load(Ordering::SeqCst) == before {
        assert!(Instant::now() < deadline, "the relays were not dialled again after the removal");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    settle_connected(&b1).await;
    assert_eq!(b1.dials.load(Ordering::SeqCst), before + 1, "one relay, one new connection, no more");
}

#[tokio::test]
async fn a_contact_that_comes_back_late_is_given_the_list_again() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b1 = make_peer("B1", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    pair(&a, &b1).await;
    let b2 = link_device(&b1, &relays, &[&a], "Tablet", 2).await;
    eventually(60, "A learns B's list", || a.m.devices_of(&b1.id) == vec![1, 2]).await;
    let sink = Arc::new(Last::default());
    b1.m.set_sink(sink.clone());
    assert!(b1.m.remove_linked_device(2).await);
    eventually(60, "A learns the removal", || a.m.devices_of(&b1.id) == vec![1]).await;
    // B1 dials the relays again after the removal; a message sent into that gap waits for a resend.
    settle_connected(&b1).await;
    let _ = b2;
    let again = "own device list offered again to";
    assert_eq!(count_diag(&b1, again), 0, "nothing is repeated at the removal itself");

    // The window is stored with the device state, so a restart keeps it.
    assert!(b1.m.flush_state());
    let view = sink.0.lock().unwrap().clone().expect("the device state was committed");
    let until = view.own_list_removal_until.expect("the deadline is part of the stored state");
    let removed_at = b1.clock.load(Ordering::SeqCst) as f64;
    assert!((until - removed_at - 30.0 * DAY as f64).abs() < 120.0, "30 days after the removal: {until} vs {removed_at}");
    let restarted = make_peer("B1r", &relays, DeviceStore::fresh().unwrap(), None);
    let sink2 = Arc::new(Last::default());
    restarted.m.set_sink(sink2.clone());
    restarted.m.import_device_state(view.clone());
    assert!(restarted.m.flush_state());
    assert_eq!(sink2.0.lock().unwrap().as_ref().and_then(|v| v.own_list_removal_until), Some(until), "the deadline survives export and import");
    restarted.client.disconnect();

    // The contact writes after 7 days: the list is offered again. One hour later it is not (6 hour limit), after 7 more hours it is.
    async fn contact_writes(a: &Peer, b1: &Peer, text: &str) {
        a.m.send_text(&b1.id, text).await.unwrap();
        let (r, _) = b1.expect_text(&a.id, text).await;
        b1.m.confirm_received(r).await.unwrap();
    }
    advance_all(&[&a, &b1], 7 * DAY);
    contact_writes(&a, &b1, "back after a week").await;
    assert_eq!(count_diag(&b1, again), 1);
    advance_all(&[&a, &b1], 3600);
    contact_writes(&a, &b1, "an hour later").await;
    assert_eq!(count_diag(&b1, again), 1, "at most once in 6 hours");
    advance_all(&[&a, &b1], 7 * 3600);
    contact_writes(&a, &b1, "seven hours later").await;
    assert_eq!(count_diag(&b1, again), 2);
    // After the window the old rule applies again: the list went out once for its counter.
    advance_all(&[&a, &b1], 24 * DAY);
    contact_writes(&a, &b1, "a month later").await;
    assert_eq!(count_diag(&b1, again), 2, "the window is over");
}

#[tokio::test]
async fn a_sibling_that_shows_up_late_gets_the_list_from_the_main_device() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b1 = make_peer("B1", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    pair(&a, &b1).await;
    let b2 = link_device(&b1, &relays, &[&a], "Tablet", 2).await;
    let b3 = link_device(&b1, &relays, &[&a], "Phone", 3).await;
    eventually(60, "B2 confirms the link", || b2.m.link_pending_since().is_none()).await;
    eventually(60, "B3 confirms the link", || b3.m.link_pending_since().is_none()).await;
    eventually(60, "B1 has a channel to both", || b1.m.siblings() == vec![2, 3] && b2.m.siblings() == vec![1, 3]).await;
    settle_connected(&b1).await;
    assert!(b1.m.remove_linked_device(2).await);
    b2.ev.wait(30, "B2: removed", |e| matches!(e, MessengerEvent::DeviceRemovedSelf { .. }).then_some(())).await;
    eventually(60, "B3 learns the removal", || b3.m.siblings() == vec![1]).await;
    assert_eq!(count_diag(&b1, "own device list offered again to device"), 0);

    // B3 asks A for the bundle on its own once it is linked (a proof of work, longer on a loaded machine): it can send
    // when that exchange is through.
    eventually(60, "B3 holds a session with A", || b3.m.contact(&a.id).is_some_and(|c| c.session_established)).await;
    advance_all(&[&a, &b1, &b3], 8 * DAY);
    b3.m.send_text(&a.id, "from the phone").await.unwrap();
    let (r, _) = a.expect_text(&b1.id, "from the phone").await;
    a.m.confirm_received(r).await.unwrap();
    eventually(30, "B1 offers the list to B3", || count_diag(&b1, "own device list offered again to device 3") == 1).await;
    assert_eq!(count_diag(&b1, "own device list offered again to device 2"), 0, "the removed device is never offered anything");
    assert_eq!(count_diag(&b1, "own device list offered again to device"), 1);
}
