//! Issuing a delivery chain against a relay stand-in that only writes down the chain frames it receives: the order is
//! REGISTER_CHAIN, the seed, then DEREGISTER_CHAIN (mode 1) for the chain that was replaced; a seed that never leaves
//! takes the new chain back (mode 0) and leaves the old one active; a fourth replaced chain is withdrawn at once.
//! Every frame names the chain by the id of the relay it goes to.

mod common;

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::fast_timing;
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::issued::ChainState;
use pizzini_client_core::messenger::{Clock, Contact, Messenger, MessengerConfig, Persister, StoreSigner};
use pizzini_client_core::token::relay_scoped_chain_id;
use pizzini_crypto_core::DeviceStore;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

const REGISTER: u8 = 12;
const SEED: u8 = 13;
const DEREGISTER: u8 = 15;

/// What one stand-in relay was sent: chain frames only (type and body), in arrival order.
type Seen = Arc<Mutex<Vec<(u8, Vec<u8>)>>>;

/// Accepts connections, reads length prefixed frames and keeps the chain frames. It never answers.
async fn recording_relay() -> (u16, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let keep = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { return };
            let keep = keep.clone();
            tokio::spawn(async move {
                loop {
                    let mut len = [0u8; 4];
                    if s.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                    if s.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    if matches!(body.first(), Some(&(REGISTER | SEED | DEREGISTER))) {
                        keep.lock().unwrap().push((body[0], body[1..].to_vec()));
                    }
                }
            });
        }
    });
    (port, seen)
}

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

/// Saves the ratchet unless told not to: the seed is only sent after that save, so a refusal stops the issue before the wire.
struct Snap(Arc<AtomicBool>);

impl Persister for Snap {
    fn persist(&self, snapshot: &[u8]) -> bool {
        !snapshot.is_empty() && self.0.load(Ordering::SeqCst)
    }
}

struct Owner {
    m: Messenger,
    client: Arc<Client>,
    clock: Arc<AtomicU64>,
    saves: Arc<AtomicBool>,
    contact: Vec<u8>,
    seen: Vec<Seen>,
    hosts: Vec<String>,
}

async fn owner() -> Owner {
    let (mut ports, mut seen, mut hosts) = (Vec::new(), Vec::new(), Vec::new());
    for h in ["relay-a.test", "relay-b.test"] {
        let (port, s) = recording_relay().await;
        ports.push(port);
        seen.push(s);
        hosts.push(h.to_string());
    }
    let store = Arc::new(Mutex::new(DeviceStore::fresh().unwrap()));
    let (id, vk) = {
        let s = store.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap())
    };
    let map: HashMap<String, u16> = hosts.iter().cloned().zip(ports.iter().copied()).collect();
    let (client, events) = Client::new(ClientConfig {
        peer_id: id.clone(),
        verify_key: vk,
        device_id: 1,
        hello_version: 3,
        signer: Arc::new(StoreSigner::new(store.clone())),
        relays: hosts.iter().zip(&ports).map(|(h, p)| RelayDescriptor::new(h, h, *p)).collect(),
        connector: Arc::new(MapConnector(map)),
        timing: fast_timing(),
        event_capacity: 64,
    })
    .expect("client config");
    let client = Arc::new(client);
    client.connect();
    let clock = Arc::new(AtomicU64::new(1_800_000_000));
    let c2 = clock.clone();
    let clk: Clock = Arc::new(move || c2.load(Ordering::SeqCst) as f64);
    let saves = Arc::new(AtomicBool::new(true));
    let cfg = MessengerConfig { clock: clk, tick_interval: None, decoy_delay: (Duration::from_secs(60), Duration::from_secs(61)), ..MessengerConfig::default() };
    let (m, _rx) = Messenger::start(client.clone(), events, store.clone(), Arc::new(Snap(saves.clone())), cfg).expect("messenger");

    // A contact with an established session, made without any relay traffic.
    let mut peer = DeviceStore::fresh().unwrap();
    let contact = peer.identity_public_bytes();
    let bundle = peer.publish_bundle_for(&id).unwrap();
    store.lock().unwrap().initiate_session(&contact, &bundle).unwrap();
    m.import_contact(Contact {
        identity: contact.clone(),
        blocked: false,
        session_established: true,
        outbound_chain: None,
        peer_verify_key: None,
        last_bundle_served_at: None,
        last_chain_served_at: None,
        ttl_seconds: 86_400,
        display_name: String::new(),
        read_receipts: Default::default(),
    })
    .unwrap();

    let t = Instant::now() + Duration::from_secs(20);
    while client.connected_links().len() < 2 {
        assert!(Instant::now() < t, "relays did not connect");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Owner { m, client, clock, saves, contact, seen, hosts }
}

impl Owner {
    /// The id relay `i` knows `base` by.
    fn scoped(&self, i: usize, base: &[u8; 16]) -> [u8; 16] {
        let link = self.client.links().into_iter().find(|l| l.descriptor().host == self.hosts[i]).unwrap();
        relay_scoped_chain_id(base, &link.delivery_token_namespace()).unwrap()
    }

    /// Issue one chain and say which row is new.
    async fn issue(&self) -> (bool, Option<[u8; 16]>) {
        let before: Vec<[u8; 16]> = self.m.issued_chains().iter().map(|r| r.base_chain_id).collect();
        self.clock.fetch_add(10, Ordering::SeqCst);
        let ok = self.m.reship_delivery_chain(&self.contact).await;
        let fresh = self.m.issued_chains().into_iter().map(|r| r.base_chain_id).find(|id| !before.contains(id));
        (ok, fresh)
    }

    /// Wait until relay `i` has seen `n` chain frames, then a moment longer so a frame that must not come would have.
    async fn frames(&self, i: usize, n: usize) -> Vec<(u8, Vec<u8>)> {
        let t = Instant::now() + Duration::from_secs(10);
        while self.seen[i].lock().unwrap().len() < n && Instant::now() < t {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        self.seen[i].lock().unwrap().clone()
    }

    fn state_of(&self, base: &[u8; 16]) -> Option<ChainState> {
        self.m.issued_chains().iter().find(|r| &r.base_chain_id == base).map(|r| r.state)
    }
}

fn register_id(body: &[u8]) -> [u8; 16] {
    body[..16].try_into().unwrap()
}

fn deregister(body: &[u8]) -> ([u8; 16], u8) {
    assert_eq!(body.len(), 17, "a DEREGISTER_CHAIN body is the id and the mode");
    (body[..16].try_into().unwrap(), body[16])
}

#[tokio::test]
async fn issuing_registers_first_then_sends_the_seed_then_lets_the_old_chain_run_out() {
    let o = owner().await;
    let (ok, first) = o.issue().await;
    let first = first.expect("a row for the first chain");
    assert!(ok);
    for i in 0..2 {
        let f = o.frames(i, 2).await;
        assert_eq!(f.iter().map(|(t, _)| *t).collect::<Vec<_>>(), [REGISTER, SEED], "relay {i}: nothing replaced yet");
        assert_eq!(register_id(&f[0].1), o.scoped(i, &first), "relay {i} is told its own id of the chain");
        assert_eq!(f[0].1.len(), 16 + 32 + 4 + 1, "version 1 REGISTER_CHAIN");
    }
    assert_ne!(o.scoped(0, &first), o.scoped(1, &first), "the id differs per relay");
    assert_eq!(o.state_of(&first), Some(ChainState::Active));

    let (ok, second) = o.issue().await;
    let second = second.expect("a row for the second chain");
    assert!(ok);
    for i in 0..2 {
        let f = o.frames(i, 5).await;
        assert_eq!(f.iter().map(|(t, _)| *t).collect::<Vec<_>>(), [REGISTER, SEED, REGISTER, SEED, DEREGISTER], "relay {i}");
        assert_eq!(register_id(&f[2].1), o.scoped(i, &second));
        assert_eq!(deregister(&f[4].1), (o.scoped(i, &first), 1), "relay {i}: the replaced chain runs out");
    }
    let rows = o.m.issued_chains();
    assert_eq!(rows.len(), 2);
    assert_eq!(o.state_of(&first), Some(ChainState::Superseded));
    assert_eq!(o.state_of(&second), Some(ChainState::Active));
}

#[tokio::test]
async fn a_seed_that_never_leaves_takes_the_new_chain_back_and_keeps_the_old_one() {
    let o = owner().await;
    let (ok, first) = o.issue().await;
    assert!(ok);
    let first = first.unwrap();
    o.frames(0, 2).await;

    // The ratchet cannot be saved, so the seed is not sent.
    o.saves.store(false, Ordering::SeqCst);
    let (ok, _) = o.issue().await;
    assert!(!ok);
    let rows = o.m.issued_chains();
    assert_eq!(rows.len(), 1, "the row of the chain that never arrived is gone");
    assert_eq!(rows[0].base_chain_id, first);
    assert_eq!(rows[0].state, ChainState::Active, "the contact still uses the first chain");
    for i in 0..2 {
        let f = o.frames(i, 4).await;
        assert_eq!(f.iter().map(|(t, _)| *t).collect::<Vec<_>>(), [REGISTER, SEED, REGISTER, DEREGISTER], "relay {i}: no second seed");
        assert_eq!(register_id(&f[2].1), deregister(&f[3].1).0, "the chain announced is the chain taken back");
        assert_eq!(deregister(&f[3].1).1, 0, "taken back at once");
        assert_ne!(register_id(&f[2].1), o.scoped(i, &first));
    }

    // Once saving works again the next issue goes through and replaces the first chain.
    o.saves.store(true, Ordering::SeqCst);
    let (ok, second) = o.issue().await;
    assert!(ok);
    assert_eq!(o.state_of(&first), Some(ChainState::Superseded));
    assert_eq!(o.state_of(&second.unwrap()), Some(ChainState::Active));
}

#[tokio::test]
async fn the_fourth_replaced_chain_is_withdrawn_at_once() {
    let o = owner().await;
    let mut bases = Vec::new();
    for _ in 0..5 {
        let (ok, b) = o.issue().await;
        assert!(ok);
        bases.push(b.unwrap());
    }
    // Chains 1 to 4 were replaced, 5 is active. Only three replaced chains are kept: the oldest was revoked.
    assert_eq!(o.state_of(&bases[0]), Some(ChainState::Revoked));
    for b in &bases[1..4] {
        assert_eq!(o.state_of(b), Some(ChainState::Superseded));
    }
    assert_eq!(o.state_of(&bases[4]), Some(ChainState::Active));
    // Per relay: 5 x (REGISTER, SEED), DEREGISTER mode 1 for chains 1 to 3 (when 2 to 4 arrived), and for the fifth issue
    // mode 1 for chain 4 then mode 0 for chain 1.
    for i in 0..2 {
        let f = o.frames(i, 14).await;
        let withdrawals: Vec<([u8; 16], u8)> = f.iter().filter(|(t, _)| *t == DEREGISTER).map(|(_, b)| deregister(b)).collect();
        let want: Vec<([u8; 16], u8)> = vec![
            (o.scoped(i, &bases[0]), 1),
            (o.scoped(i, &bases[1]), 1),
            (o.scoped(i, &bases[2]), 1),
            (o.scoped(i, &bases[3]), 1),
            (o.scoped(i, &bases[0]), 0),
        ];
        assert_eq!(withdrawals, want, "relay {i}");
        assert_eq!(f.len(), 15, "relay {i}: nothing else was sent");
    }
}
