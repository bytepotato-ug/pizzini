//! Shared setup for the attachment tests that need a real relay process and a host whose pace the test controls: the event
//! consumer of a peer can be slowed down or stopped, and the capacity of its event queue is chosen per peer.

#![allow(dead_code)]

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::common::{fast_timing, Relay};
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{Clock, Messenger, MessengerConfig, MessengerEvent, Persister, StoreSigner};
use pizzini_crypto_core::DeviceStore;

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
        !snapshot.is_empty()
    }
}

/// How fast the host of one peer takes events off the queue.
#[derive(Default)]
pub struct Pace {
    /// Pause after every event, in milliseconds.
    pub delay_ms: AtomicU64,
    /// While set, the host takes nothing off the queue.
    pub stopped: AtomicBool,
}

pub struct Peer {
    pub name: &'static str,
    pub m: Messenger,
    pub store: Arc<Mutex<DeviceStore>>,
    pub client: Arc<Client>,
    pub id: Vec<u8>,
    pub log: Arc<Mutex<Vec<MessengerEvent>>>,
    pub pace: Arc<Pace>,
}

pub fn make_peer(name: &'static str, relays: &[(String, u16)], event_capacity: usize) -> Peer {
    let store = Arc::new(Mutex::new(DeviceStore::fresh().unwrap()));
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
    let clock = Arc::new(AtomicU64::new(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()));
    let clk: Clock = Arc::new(move || clock.load(Ordering::SeqCst) as f64);
    let cfg = MessengerConfig {
        clock: clk,
        tick_interval: None,
        decoy_delay: (Duration::from_millis(50), Duration::from_millis(80)),
        group_fanout_jitter_cap: Duration::ZERO,
        event_capacity,
        ..MessengerConfig::default()
    };
    let (m, mut rx) = Messenger::start(client.clone(), events, store.clone(), Arc::new(Snap), cfg).expect("messenger");
    let log = Arc::new(Mutex::new(Vec::new()));
    let pace = Arc::new(Pace::default());
    let (l2, p2) = (log.clone(), pace.clone());
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            while p2.stopped.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            l2.lock().unwrap().push(ev);
            let d = p2.delay_ms.load(Ordering::SeqCst);
            if d > 0 {
                tokio::time::sleep(Duration::from_millis(d)).await;
            }
        }
    });
    Peer { name, m, store, client, id, log, pace }
}

impl Peer {
    pub async fn connected(&self) {
        let t = Instant::now() + Duration::from_secs(30);
        while self.client.connected_links().len() < self.client.links().len() {
            assert!(Instant::now() < t, "{}: relays did not connect", self.name);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // The relay keeps what arrives before the route is registered; a short pause is enough for the hello to settle.
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    pub fn count(&self, pick: impl Fn(&MessengerEvent) -> bool) -> usize {
        self.log.lock().unwrap().iter().filter(|e| pick(e)).count()
    }

    pub fn completes(&self) -> Vec<Vec<u8>> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                MessengerEvent::AttachmentComplete { completion, .. } => Some(completion.data.clone()),
                _ => None,
            })
            .collect()
    }
}

pub async fn until(secs: u64, what: &str, mut cond: impl FnMut() -> bool) {
    let t = Instant::now() + Duration::from_secs(secs);
    while !cond() {
        assert!(Instant::now() < t, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

pub fn one_relay() -> (Relay, Vec<(String, u16)>) {
    let r = Relay::start();
    let list = vec![("relay-a.test".to_string(), r.port)];
    (r, list)
}

pub async fn pair(a: &Peer, b: &Peer) {
    a.connected().await;
    b.connected().await;
    b.m.add_contact(&a.id).await.unwrap();
    a.m.add_contact(&b.id).await.unwrap();
    let (aid, bid) = (a.id.clone(), b.id.clone());
    until(90, "chains installed", || {
        a.m.contact(&bid).is_some_and(|c| c.session_established && c.outbound_chain.is_some()) && b.m.contact(&aid).is_some_and(|c| c.session_established && c.outbound_chain.is_some())
    })
    .await;
}

pub fn pid(p: &Peer) -> [u8; 33] {
    <[u8; 33]>::try_from(p.id.as_slice()).unwrap()
}

/// A, B and C know each other and A's group holds all three, every member with every other member's chain.
pub async fn three_members(relays: &[(String, u16)], capacity_of_b: usize) -> (Peer, Peer, Peer, [u8; 16]) {
    let a = make_peer("A", relays, 4096);
    let b = make_peer("B", relays, capacity_of_b);
    let c = make_peer("C", relays, 4096);
    pair(&a, &b).await;
    pair(&a, &c).await;
    pair(&b, &c).await;
    let gid = a.m.create_group("Files", &[b.id.clone(), c.id.clone()]).await.expect("create");
    until(60, "invitations", || b.m.group(&gid).is_some_and(|g| g.pending_invitation) && c.m.group(&gid).is_some_and(|g| g.pending_invitation)).await;
    b.m.accept_group_invitation(&gid).await.unwrap();
    c.m.accept_group_invitation(&gid).await.unwrap();
    until(90, "chains", || {
        [&a, &b, &c].iter().all(|p| {
            let g = p.m.group(&gid).unwrap();
            [&a, &b, &c].iter().all(|q| q.id == p.id || g.current_dist_id(&pid(q), 1).is_some())
        })
    })
    .await;
    (a, b, c, gid)
}
