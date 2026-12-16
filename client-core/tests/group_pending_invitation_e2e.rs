//! A group invitation that is not accepted yet costs the receiver nothing per message (PROTOCOL 13.7): a group message from
//! the operator is dropped after the gates and before the sender key decryption, so no number of messages advances the
//! chain or writes the session. The chain is not needed afterwards: the first decryption after the acceptance winds forward
//! by itself, up to what an honest chain can hold.
//!
//! The decryption counter is a loopback only test hook; this file holds one network test, so the process-wide counter is
//! its own.

#![allow(dead_code, unused_imports)]

mod common;

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{fast_timing, Relay};
use pizzini_client_core::actions::{RowKind, Side};
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::envelope::Inner;
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::envelope::join_group_body;
use pizzini_client_core::group::{GroupOp, GroupOpKind, GroupRole};
use pizzini_client_core::messenger::{Clock, Messenger, MessengerConfig, MessengerEvent, Persister, StoreSigner};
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
    let cfg = MessengerConfig { clock: clk, tick_interval: tick, group_fanout_jitter_cap: Duration::ZERO, decoy_delay: (Duration::from_millis(50), Duration::from_millis(80)), ..MessengerConfig::default() };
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

fn one_relay() -> (Relay, Vec<(String, u16)>) {
    let r = Relay::start();
    let list = vec![("relay-a.test".to_string(), r.port)];
    (r, list)
}

fn pid(p: &Peer) -> [u8; 33] {
    <[u8; 33]>::try_from(p.id.as_slice()).unwrap()
}

/// Every shown text row of a group log: ours (a transcript from a sibling counts) and the members'.
fn group_texts(p: &Peer, gid: &[u8]) -> Vec<String> {
    p.m.rows(gid).into_iter().filter(|r| r.kind == RowKind::Text && r.deleted_at.is_none()).map(|r| r.text).collect()
}

fn has(p: &Peer, gid: &[u8], text: &str) -> bool {
    group_texts(p, gid).iter().any(|t| t == text)
}

/// This device holds the chain of `member`'s `device`.
fn holds_chain(p: &Peer, gid: &[u8], member: &Peer, device: u8) -> bool {
    p.m.group(gid).is_some_and(|g| g.current_dist_id(&pid(member), device).is_some())
}

/// An honest chain carries at most 255 + 1024 messages before it is replaced (the rotation gate and the longest file), so
/// the first decryption after an acceptance never has to wind forward further than this.
const HONEST_CHAIN_MAX: usize = 255 + 1024;

#[tokio::test]
async fn messages_before_the_acceptance_are_dropped_without_decrypting_and_the_chain_still_works_afterwards() {
    let (_r, relays) = one_relay();
    let tick = Some(Duration::from_millis(700));
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), tick);
    let b = make_peer("B", &relays, DeviceStore::fresh().unwrap(), tick);
    pair(&a, &b).await;
    let gid = a.m.create_group("Pending", &[b.id.clone()]).await.expect("create");
    eventually(60, "B holds the invitation", || b.m.group(&gid).is_some_and(|g| g.pending_invitation)).await;
    // The key distribution is taken without the acceptance, so the chain of A is installed at B.
    eventually(60, "B holds the chain of A", || holds_chain(&b, &gid, &a, 1)).await;

    let before = Messenger::group_decrypt_calls_for_test();
    // More than one rotation (256 messages) and a mix of kinds: texts and replies (an action).
    for i in 0..300 {
        if i % 3 == 2 {
            a.m.send_group_text(&gid, &format!("reply {i}"), Some([9; 16])).await.expect("A sends a reply");
        } else {
            a.m.send_group_text(&gid, &format!("text {i}"), None).await.expect("A sends");
        }
    }
    // A pairwise text sent after them is taken by B after the group messages (one receive loop, one route).
    a.m.send_text(&b.id, "marker").await.unwrap();
    b.expect_text(&a.id, "marker").await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(Messenger::group_decrypt_calls_for_test(), before, "a pending invitation must not decrypt");
    assert!(group_texts(&b, &gid).is_empty(), "nothing is shown before the user joins");
    assert!(b.m.group(&gid).unwrap().pending_invitation);

    b.m.accept_group_invitation(&gid).await.expect("B accepts");
    a.m.send_group_text(&gid, "after the acceptance", None).await.expect("A sends");
    eventually(60, "B shows the message after the acceptance", || has(&b, &gid, "after the acceptance")).await;
    assert!(Messenger::group_decrypt_calls_for_test() > before);
    assert!(!has(&b, &gid, "text 0"), "what came before the acceptance stays unseen");
}

/// The claim behind the drop: a chain that nobody decrypted on is wound forward by the first decryption, so skipping the
/// decryption while the invitation is pending cannot make the later messages unreadable. An honest chain carries at most
/// [`HONEST_CHAIN_MAX`] messages, far below the forward limit of the sender key implementation.
#[test]
fn the_first_decryption_after_an_honest_chain_winds_forward_by_itself() {
    let mut sender = DeviceStore::fresh().unwrap();
    let mut receiver = DeviceStore::fresh().unwrap();
    let dist = [0x42u8; 16];
    let skdm = sender.sender_key_distribution_create(dist).unwrap();
    let sender_ref = pizzini_crypto_core::peer_ref(&sender.identity_public_bytes(), sender.local_device());
    receiver.sender_key_distribution_process(&sender_ref, &skdm).unwrap();
    let mut last = Vec::new();
    for i in 0..=HONEST_CHAIN_MAX {
        last = sender.group_encrypt(dist, format!("message {i}").as_bytes()).unwrap();
    }
    let plain = receiver.group_decrypt(&sender_ref, &last).expect("the last message of an honest chain decrypts without the ones before");
    assert_eq!(plain, format!("message {HONEST_CHAIN_MAX}").into_bytes());
}
