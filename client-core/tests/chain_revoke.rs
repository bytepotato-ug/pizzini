//! Blocking or removing a contact withdraws every chain issued to it at every connected relay, at once and again on every
//! later connection, against relay stand-ins that only write down the frames they get.
//!
//! The register of issued chains outlives the contact row, so a deleted contact's chains stay withdrawn on later connections
//! until the rows age out. Unblocking issues a new chain. None of this needs a storage layer: a messenger without
//! one (the in-memory fallback of Android) takes the same path and fails at nothing.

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
use pizzini_client_core::issued::{ChainState, IssuedChain};
use pizzini_client_core::messenger::{Clock, Contact, Messenger, MessengerConfig, Persister, StoreSigner};
use pizzini_client_core::token::relay_scoped_chain_id;
use pizzini_crypto_core::DeviceStore;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::broadcast;

const BUNDLE_REQUEST: u8 = 3;
const REGISTER: u8 = 12;
const DEREGISTER: u8 = 15;

type Seen = Arc<Mutex<Vec<(u8, Vec<u8>)>>>;

#[derive(Clone)]
enum Ctl {
    Kill,
}

/// A relay stand-in: keeps the frames of the types this test cares about, can send a frame to every open connection, can close
/// every open connection, and can refuse new ones for a while.
struct Relay {
    port: u16,
    seen: Seen,
    ctl: broadcast::Sender<Ctl>,
    refusing: Arc<AtomicBool>,
}

async fn relay() -> Relay {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let (ctl, _) = broadcast::channel::<Ctl>(16);
    let refusing = Arc::new(AtomicBool::new(false));
    let (keep, tx, refuse) = (seen.clone(), ctl.clone(), refusing.clone());
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else { return };
            if refuse.load(Ordering::SeqCst) {
                continue;
            }
            let (mut rd, wr) = s.into_split();
            let keep = keep.clone();
            let reader = tokio::spawn(async move {
                loop {
                    let mut len = [0u8; 4];
                    if rd.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                    if rd.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    if matches!(body.first(), Some(&(BUNDLE_REQUEST | REGISTER | DEREGISTER))) {
                        keep.lock().unwrap().push((body[0], body[1..].to_vec()));
                    }
                }
            });
            let mut rx = tx.subscribe();
            tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(Ctl::Kill) | Err(broadcast::error::RecvError::Closed) => break,
                        Err(_) => {}
                    }
                }
                // The write half stays open until the connection is to end.
                drop(wr);
                reader.abort();
            });
        }
    });
    Relay { port, seen, ctl, refusing }
}

impl Relay {
    fn clear(&self) {
        self.seen.lock().unwrap().clear();
    }

    fn kill_connections(&self) {
        let _ = self.ctl.send(Ctl::Kill);
    }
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

/// Saves unless told not to: an issue stops before anything is sent when its register row cannot be saved.
struct Save(Arc<AtomicBool>);

impl Persister for Save {
    fn persist(&self, snapshot: &[u8]) -> bool {
        !snapshot.is_empty() && self.0.load(Ordering::SeqCst)
    }
}

struct Owner {
    m: Messenger,
    client: Arc<Client>,
    clock: Arc<AtomicU64>,
    contact: Vec<u8>,
    relays: Vec<Relay>,
    saves: Arc<AtomicBool>,
    hosts: Vec<String>,
}

const HOSTS: [&str; 2] = ["relay-a.test", "relay-b.test"];

fn contact_with(identity: &[u8], chain: Option<pizzini_client_core::token::Chain>) -> Contact {
    Contact {
        identity: identity.to_vec(),
        blocked: false,
        session_established: true,
        outbound_chain: chain,
        peer_verify_key: None,
        last_bundle_served_at: None,
        last_chain_served_at: None,
        ttl_seconds: 86_400,
        display_name: String::new(),
        read_receipts: Default::default(),
    }
}

async fn owner(hello_version: u8) -> Owner {
    let (mut relays, mut ports) = (Vec::new(), Vec::new());
    for _ in HOSTS {
        let r = relay().await;
        ports.push(r.port);
        relays.push(r);
    }
    let hosts: Vec<String> = HOSTS.iter().map(|h| h.to_string()).collect();
    let store = Arc::new(Mutex::new(DeviceStore::fresh().unwrap()));
    let (id, vk) = {
        let s = store.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap())
    };
    let map: HashMap<String, u16> = hosts.iter().cloned().zip(ports.iter().copied()).collect();
    let saves = Arc::new(AtomicBool::new(true));
    let (client, events) = Client::new(ClientConfig {
        peer_id: id.clone(),
        verify_key: vk,
        device_id: 1,
        hello_version,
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
    let cfg = MessengerConfig { clock: clk, tick_interval: None, decoy_delay: (Duration::from_secs(60), Duration::from_secs(61)), ..MessengerConfig::default() };
    let (m, _rx) = Messenger::start(client.clone(), events, store.clone(), Arc::new(Save(saves.clone())), cfg).expect("messenger");

    let mut peer = DeviceStore::fresh().unwrap();
    let contact = peer.identity_public_bytes();
    let bundle = peer.publish_bundle_for(&id).unwrap();
    store.lock().unwrap().initiate_session(&contact, &bundle).unwrap();
    m.import_contact(contact_with(&contact, None)).unwrap();

    let t = Instant::now() + Duration::from_secs(20);
    while client.connected_links().len() < 2 {
        assert!(Instant::now() < t, "relays did not connect");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The messenger starts with version 3 until a second device is known; a test of the device path needs addressing, so the
    // links are dialled again with version 4.
    if hello_version == 4 {
        client.set_hello_version(4);
        for r in &relays {
            r.kill_connections();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let t = Instant::now() + Duration::from_secs(20);
        while client.connected_links().len() < 2 || client.links().iter().any(|l| l.wire_version() != Some(4)) {
            assert!(Instant::now() < t, "relays did not connect with version 4");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    // The first connection's pass (with nothing registered yet) has to be over before a test changes the register.
    tokio::time::sleep(Duration::from_millis(300)).await;
    Owner { m, client, clock, contact, relays, saves, hosts }
}

impl Owner {
    fn now_ms(&self) -> i64 {
        self.clock.load(Ordering::SeqCst) as i64 * 1000
    }

    fn advance(&self, secs: u64) {
        self.clock.fetch_add(secs, Ordering::SeqCst);
    }

    /// The id relay `i` knows `base` by.
    fn scoped(&self, i: usize, base: &[u8; 16]) -> [u8; 16] {
        let link = self.client.links().into_iter().find(|l| l.descriptor().host == self.hosts[i]).unwrap();
        relay_scoped_chain_id(base, &link.delivery_token_namespace()).unwrap()
    }

    /// Wait until relay `i` has `n` frames of the kept types, then a moment longer so a frame that must not come would have.
    async fn frames(&self, i: usize, n: usize) -> Vec<(u8, Vec<u8>)> {
        let t = Instant::now() + Duration::from_secs(10);
        while self.relays[i].seen.lock().unwrap().len() < n && Instant::now() < t {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        self.relays[i].seen.lock().unwrap().clone()
    }

    async fn reconnected(&self, i: usize) {
        let t = Instant::now() + Duration::from_secs(10);
        tokio::time::sleep(Duration::from_millis(200)).await;
        while self.client.connected_links().len() < 2 {
            assert!(Instant::now() < t, "relay {i} did not come back");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

fn deregister(body: &[u8]) -> ([u8; 16], u8) {
    assert_eq!(body.len(), 17, "a DEREGISTER_CHAIN body is the id and the mode");
    (body[..16].try_into().unwrap(), body[16])
}

fn withdrawn(frames: &[(u8, Vec<u8>)]) -> Vec<([u8; 16], u8)> {
    let mut v: Vec<_> = frames.iter().filter(|(t, _)| *t == DEREGISTER).map(|(_, b)| deregister(b)).collect();
    v.sort();
    v
}

impl Owner {
    /// What relay `i` saw after a moment in which a frame that must not come would have.
    async fn quiet(&self, i: usize) -> Vec<(u8, Vec<u8>)> {
        tokio::time::sleep(Duration::from_millis(600)).await;
        self.relays[i].seen.lock().unwrap().clone()
    }

    fn row_for(&self, n: u8, who: &[u8], device: u8, state: ChainState) -> IssuedChain {
        let mut r = IssuedChain::new([n; 16], who.to_vec(), device, [n.wrapping_add(100); 32], 16384, 1, self.now_ms());
        r.state = state;
        r
    }

    /// Expected frames at relay `i` for the chains `ids`, all mode 0.
    fn expect_mode0(&self, i: usize, ids: &[u8]) -> Vec<([u8; 16], u8)> {
        let mut v: Vec<_> = ids.iter().map(|n| (self.scoped(i, &[*n; 16]), 0u8)).collect();
        v.sort();
        v
    }

    fn states(&self) -> Vec<(u8, ChainState)> {
        let mut v: Vec<_> = self.m.issued_chains().iter().map(|r| (r.base_chain_id[0], r.state)).collect();
        v.sort_by_key(|(n, _)| *n);
        v
    }
}

/// A contact with two devices (rows 1 and 2 for device 1, one active and one superseded; row 3 for device 2) and a second
/// contact of the register (row 9) that must not be touched.
async fn with_register() -> (Owner, Vec<u8>) {
    let o = owner(3).await;
    let other = vec![0x05; 33];
    o.m.import_issued(vec![
        o.row_for(1, &o.contact, 1, ChainState::Active),
        o.row_for(2, &o.contact, 1, ChainState::Superseded),
        o.row_for(3, &o.contact, 2, ChainState::Active),
        o.row_for(9, &other, 1, ChainState::Active),
    ]);
    (o, other)
}

#[tokio::test]
async fn blocking_withdraws_every_chain_of_the_contact_at_every_relay_and_again_on_the_next_connection() {
    let (o, _) = with_register().await;
    assert!(o.m.set_blocked(&o.contact, true));
    for i in 0..2 {
        let f = o.frames(i, 3).await;
        assert_eq!(withdrawn(&f), o.expect_mode0(i, &[1, 2, 3]), "relay {i}: all devices and states, mode 0, its own ids");
        assert!(f.iter().all(|(t, _)| *t == DEREGISTER), "nothing else is sent");
    }
    assert_eq!(
        o.states(),
        [(1, ChainState::Revoked), (2, ChainState::Revoked), (3, ChainState::Revoked), (9, ChainState::Active)],
        "the other contact's chain is untouched"
    );

    // The relay drops us after the withdrawal was lost with the connection: the next pass withdraws again.
    o.relays[0].clear();
    o.advance(400);
    o.relays[0].kill_connections();
    o.reconnected(0).await;
    let f = o.frames(0, 4).await;
    let mut again = withdrawn(&f);
    again.sort();
    assert_eq!(again, o.expect_mode0(0, &[1, 2, 3]), "revoked rows are withdrawn on every connection");
    assert_eq!(f.iter().filter(|(t, _)| *t == REGISTER).count(), 1, "only the other contact's active chain is registered");
}

#[tokio::test]
async fn the_withdrawal_survives_deleting_the_contact_row() {
    let (o, _) = with_register().await;
    assert!(o.m.delete_contact(&o.contact).await);
    assert!(o.m.contact(&o.contact).is_none());
    for i in 0..2 {
        let f = o.frames(i, 3).await;
        assert_eq!(withdrawn(&f), o.expect_mode0(i, &[1, 2, 3]), "relay {i}");
    }
    assert_eq!(o.states()[..3], [(1, ChainState::Revoked), (2, ChainState::Revoked), (3, ChainState::Revoked)], "the register keeps the rows");

    o.relays[1].clear();
    o.advance(400);
    o.relays[1].kill_connections();
    o.reconnected(1).await;
    assert_eq!(withdrawn(&o.frames(1, 4).await), o.expect_mode0(1, &[1, 2, 3]), "and withdraws again after the contact is gone");
}

#[tokio::test]
async fn unblocking_issues_a_new_chain_and_keeps_the_old_ones_revoked() {
    let (o, _) = with_register().await;
    assert!(o.m.set_blocked(&o.contact, true));
    o.frames(0, 3).await;
    o.frames(1, 3).await;
    o.relays[0].clear();
    o.relays[1].clear();
    assert!(o.m.set_blocked(&o.contact, false));
    assert!(!o.m.contact(&o.contact).unwrap().blocked);
    for i in 0..2 {
        let f = o.frames(i, 1).await;
        assert_eq!(f.iter().filter(|(t, _)| *t == REGISTER).count(), 1, "relay {i}: the new chain is registered");
        assert!(f.iter().all(|(t, _)| *t == REGISTER), "relay {i}: nothing is taken back");
    }
    let rows = o.m.issued_chains();
    let of_contact: Vec<_> = rows.iter().filter(|r| r.owner_identity == o.contact && r.owner_device == 1).collect();
    assert_eq!(of_contact.iter().filter(|r| r.state == ChainState::Active).count(), 1);
    assert_eq!(of_contact.iter().filter(|r| r.state == ChainState::Revoked).count(), 2, "the old ones stay withdrawn");
}

#[tokio::test]
async fn a_chain_that_could_not_be_issued_on_unblock_is_issued_on_a_later_tick() {
    let (o, _) = with_register().await;
    assert!(o.m.set_blocked(&o.contact, true));
    o.frames(0, 3).await;
    o.relays[0].clear();
    o.saves.store(false, Ordering::SeqCst);
    assert!(o.m.set_blocked(&o.contact, false));
    o.quiet(0).await;
    assert!(o.states().iter().all(|(n, s)| *n == 9 || *s == ChainState::Revoked), "the seed did not go out: no new chain");
    o.relays[0].clear();

    o.saves.store(true, Ordering::SeqCst);
    o.m.tick().await;
    o.m.tick().await;
    let f = o.frames(0, 1).await;
    assert_eq!(f.iter().filter(|(t, _)| *t == REGISTER).count(), 1, "one new chain, however often the walk runs");
    let active = o.m.issued_chains().iter().filter(|r| r.owner_identity == o.contact && r.state == ChainState::Active).count();
    assert_eq!(active, 1);
}

#[tokio::test]
async fn blocking_twice_sends_nothing_more() {
    let (o, _) = with_register().await;
    assert!(o.m.set_blocked(&o.contact, true));
    o.frames(0, 3).await;
    o.relays[0].clear();
    assert!(o.m.set_blocked(&o.contact, true));
    assert!(o.quiet(0).await.is_empty(), "already revoked rows are not withdrawn a second time");
}

#[tokio::test]
async fn a_relay_that_is_not_connected_is_withdrawn_at_when_it_comes_back() {
    let (o, _) = with_register().await;
    o.relays[0].refusing.store(true, Ordering::SeqCst);
    o.relays[0].kill_connections();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(o.m.set_blocked(&o.contact, true));
    assert_eq!(withdrawn(&o.frames(1, 3).await), o.expect_mode0(1, &[1, 2, 3]), "the connected relay at once");
    assert!(o.quiet(0).await.is_empty());

    o.relays[0].refusing.store(false, Ordering::SeqCst);
    o.advance(400);
    o.reconnected(0).await;
    o.m.tick().await;
    assert_eq!(withdrawn(&o.frames(0, 3).await), o.expect_mode0(0, &[1, 2, 3]), "the other one on its next connection");
}
