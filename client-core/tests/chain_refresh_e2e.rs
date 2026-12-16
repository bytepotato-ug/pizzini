//! A contact that asks for a fresh delivery chain is served at most once in 6 hours and at most 8 times in 30 days, on the
//! clock of the owner, and the count is part of the state a store keeps. A refresh serve does not touch the stamp the bundle
//! coupled serve runs on.

mod common;

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{fast_timing, Relay};
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{
    Clock, Messenger, MessengerConfig, MessengerEvent, Persister, StoreSigner,
};
use pizzini_client_core::state::{StateSink, StateView};
use pizzini_crypto_core::DeviceStore;
use tokio::sync::mpsc;

struct MapConnector(HashMap<String, u16>);

impl Connector for MapConnector {
    fn connect<'a>(&'a self, relay: &'a RelayDescriptor) -> ConnectFuture<'a> {
        Box::pin(async move {
            let port =
                self.0.get(&relay.host).copied().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "unknown test relay")
                })?;
            let s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
            s.set_nodelay(true)?;
            Ok(Box::new(s) as BoxStream)
        })
    }
}

struct Snap;

impl Persister for Snap {
    fn persist(&self, snapshot: &[u8]) -> bool {
        !snapshot.is_empty()
    }
}

/// A sink that keeps the last view it was handed.
#[derive(Default)]
struct Keep(Mutex<Option<StateView>>);

impl StateSink for Keep {
    fn commit(&self, _snapshot: Option<&[u8]>, view: &StateView) -> bool {
        *self.0.lock().unwrap() = Some(view.clone());
        true
    }
}

struct Peer {
    m: Messenger,
    rx: mpsc::Receiver<MessengerEvent>,
    client: Arc<Client>,
    clock: Arc<AtomicU64>,
    id: Vec<u8>,
}

fn make_peer(relays: &[(String, u16)]) -> Peer {
    make_peer_with_chain_length(relays, pizzini_client_core::token::DEFAULT_LENGTH)
}

fn make_peer_with_chain_length(relays: &[(String, u16)], chain_length: u32) -> Peer {
    let store = Arc::new(Mutex::new(DeviceStore::fresh().unwrap()));
    let (id, vk) = {
        let s = store.lock().unwrap();
        (
            s.identity_public_bytes(),
            s.delivery_token_verify_key_bytes().unwrap(),
        )
    };
    let map: HashMap<String, u16> = relays.iter().cloned().collect();
    let (client, events) = Client::new(ClientConfig {
        peer_id: id.clone(),
        verify_key: vk,
        device_id: 1,
        hello_version: 3,
        signer: Arc::new(StoreSigner::new(store.clone())),
        relays: relays
            .iter()
            .map(|(h, p)| RelayDescriptor::new(h, h, *p))
            .collect(),
        connector: Arc::new(MapConnector(map)),
        timing: fast_timing(),
        event_capacity: 64,
    })
    .expect("client config");
    let client = Arc::new(client);
    client.connect();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let clock = Arc::new(AtomicU64::new(now));
    let c2 = clock.clone();
    let clk: Clock = Arc::new(move || c2.load(Ordering::SeqCst) as f64);
    let cfg = MessengerConfig {
        clock: clk,
        tick_interval: None,
        decoy_delay: (Duration::from_millis(50), Duration::from_millis(80)),
        chain_length,
        ..MessengerConfig::default()
    };
    let (m, rx) =
        Messenger::start(client.clone(), events, store, Arc::new(Snap), cfg).expect("messenger");
    Peer {
        m,
        rx,
        client,
        clock,
        id,
    }
}

impl Peer {
    async fn wait<T>(
        &mut self,
        secs: u64,
        what: &str,
        mut pick: impl FnMut(&MessengerEvent) -> Option<T>,
    ) -> T {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let ev = tokio::time::timeout(left, self.rx.recv())
                .await
                .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
                .expect("event channel closed");
            if let Some(t) = pick(&ev) {
                return t;
            }
        }
    }

    /// True when a chain from `from` is installed within `ms`.
    async fn chain_arrives(&mut self, from: &[u8], ms: u64) -> bool {
        let deadline = Instant::now() + Duration::from_millis(ms);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, self.rx.recv()).await {
                Err(_) | Ok(None) => return false,
                Ok(Some(MessengerEvent::ChainInstalled { peer })) if peer == from => return true,
                Ok(Some(_)) => {}
            }
        }
    }

    async fn connected(&mut self) {
        let t = Instant::now() + Duration::from_secs(20);
        while self.client.connected_links().len() < self.client.links().len() {
            assert!(Instant::now() < t, "relays did not connect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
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
}

async fn pair(a: &mut Peer, b: &mut Peer) {
    a.connected().await;
    b.connected().await;
    b.m.add_contact(&a.id).await.unwrap();
    a.m.add_contact(&b.id).await.unwrap();
    let (aid, bid) = (a.id.clone(), b.id.clone());
    a.wait(60, "A: chain from B", |e| {
        matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == bid).then_some(())
    })
    .await;
    b.wait(60, "B: chain from A", |e| {
        matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == aid).then_some(())
    })
    .await;
}

#[tokio::test]
async fn a_contact_is_served_on_the_shared_vector_and_the_count_survives_a_restart() {
    let (r1, r2) = (Relay::start(), Relay::start());
    let relays = vec![
        ("relay-a.test".to_string(), r1.port),
        ("relay-b.test".to_string(), r2.port),
    ];
    let mut a = make_peer(&relays);
    let mut b = make_peer(&relays);
    pair(&mut a, &mut b).await;
    let keep = Arc::new(Keep::default());
    a.m.set_sink(keep.clone());

    // The pairing served a chain a moment ago, so the stamp of the bundle coupled serve is fresh. The refresh counts on its
    // own: the first request is served although that stamp is younger than the old 30 minutes.
    let base = a.clock.load(Ordering::SeqCst);
    // The relay lets one sender seed a recipient 4 times a minute (the pairing used one), so the run stops after the third
    // serve; the whole table is the unit test of the rule in `chain_refresh.rs`.
    let at = [0u64, 10_000, 21_600, 30_000, 43_200];
    let want = [true, false, true, false, true];
    let aid = a.id.clone();
    for (t, expect) in at.iter().zip(want) {
        // Both clocks move: a sealed sender certificate of B is only good for a limited time on A's clock.
        a.clock.store(base + t, Ordering::SeqCst);
        b.clock.store(base + t, Ordering::SeqCst);
        b.m.send_raw_inner_for_test(&a.id, &[0x0C])
            .await
            .expect("refresh request");
        let served = b
            .chain_arrives(&aid, if expect { 20_000 } else { 1_500 })
            .await;
        assert_eq!(served, expect, "request at +{t} s");
    }

    // What the store has to keep: the three serve times for this contact.
    assert!(a.m.flush_state());
    let view = keep.0.lock().unwrap().clone().unwrap();
    let served: Vec<_> = view
        .chain_refresh_served
        .iter()
        .filter(|(i, _)| *i == b.id)
        .collect();
    assert_eq!(served.len(), 1);
    assert_eq!(
        served[0].1,
        [base as f64, (base + 21_600) as f64, (base + 43_200) as f64]
    );

    // A restart: a messenger that imports the contact and the kept times hands the same times out again.
    let c = make_peer(&relays);
    let keep2 = Arc::new(Keep::default());
    c.m.set_sink(keep2.clone());
    c.m.import_contact(a.m.contact(&b.id).unwrap()).unwrap();
    c.m.import_chain_refresh_served(view.chain_refresh_served.clone());
    assert!(c.m.flush_state());
    assert_eq!(
        keep2
            .0
            .lock()
            .unwrap()
            .clone()
            .unwrap()
            .chain_refresh_served,
        view.chain_refresh_served
    );

    // The imported count is enforced: eight serves in the last 30 days (as after a restart) and the request is ignored
    // although the last one is long enough ago.
    let history: Vec<f64> = (0..8).map(|i| (base + 21_600 * i) as f64).collect();
    a.m.import_chain_refresh_served(vec![(b.id.clone(), history)]);
    a.clock.store(base + 172_800, Ordering::SeqCst);
    b.clock.store(base + 172_800, Ordering::SeqCst);
    b.m.send_raw_inner_for_test(&a.id, &[0x0C])
        .await
        .expect("refresh request");
    assert!(
        !b.chain_arrives(&aid, 1_500).await,
        "the eighth serve in 30 days was the last one"
    );

    // A deleted contact takes its history along.
    assert!(a.m.delete_contact(&b.id).await);
    assert!(a.m.flush_state());
    assert!(keep
        .0
        .lock()
        .unwrap()
        .clone()
        .unwrap()
        .chain_refresh_served
        .is_empty());
}

#[tokio::test]
async fn a_clock_set_back_does_not_let_a_contact_ask_again() {
    let (r1, r2) = (Relay::start(), Relay::start());
    let relays = vec![
        ("relay-a.test".to_string(), r1.port),
        ("relay-b.test".to_string(), r2.port),
    ];
    let mut a = make_peer(&relays);
    let mut b = make_peer(&relays);
    pair(&mut a, &mut b).await;
    let base = a.clock.load(Ordering::SeqCst);
    let aid = a.id.clone();
    b.m.send_raw_inner_for_test(&a.id, &[0x0C])
        .await
        .expect("refresh request");
    assert!(
        b.chain_arrives(&aid, 20_000).await,
        "the first request is served"
    );
    // The owner's clock is turned back a day: the earlier serve counts as just now, nothing is served.
    a.clock.store(base - 86_400, Ordering::SeqCst);
    b.m.send_raw_inner_for_test(&a.id, &[0x0C])
        .await
        .expect("refresh request");
    assert!(
        !b.chain_arrives(&aid, 1_500).await,
        "a turned back clock must not allow a serve"
    );
}

#[tokio::test]
async fn a_configured_chain_length_above_the_cap_is_limited_at_start() {
    let (r1, r2) = (Relay::start(), Relay::start());
    let relays = vec![
        ("relay-a.test".to_string(), r1.port),
        ("relay-b.test".to_string(), r2.port),
    ];
    let mut a = make_peer_with_chain_length(&relays, u32::MAX);
    let mut b = make_peer(&relays);
    pair(&mut a, &mut b).await;
    // B accepted the delivery (it passed the length cap and the root check), so A did not mint 2^32 - 1 steps.
    let chain = b.m.contact(&a.id).unwrap().outbound_chain.unwrap();
    assert_eq!(chain.length, pizzini_client_core::token::MAX_CHAIN_LENGTH);
}
