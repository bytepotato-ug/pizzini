//! Announcing the issued chains on every connection, and reacting to a relay's hint that a chain is unknown, against relay
//! stand-ins that only write down the frames they get (and can send a hint, close their connections or refuse them).
//!
//! A relay that lost its state must learn the chains again without anyone doing anything: on every connection each active row
//! of the register is registered, each superseded one runs out (mode 1), each revoked one is withdrawn (mode 0), by the id that
//! relay knows the chain by. A relay that connects again within five minutes is served after the five minutes, not skipped, and
//! a disconnect before that drops the wait. A hint with reason 1 or 3 that names the chain we currently send to a contact with
//! asks that contact for a new one, once an hour; a hint about an older chain, or with another reason, asks for nothing, and the
//! chain we hold stays in use.

mod common;

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::fast_timing;
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::devices::directory::{Channel, DeviceStateView};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::issued::{ChainState, IssuedChain};
use pizzini_client_core::messenger::{Clock, Contact, Messenger, MessengerConfig, Persister, StoreSigner};
use pizzini_client_core::token::{mint_chain, relay_scoped_chain_id, Chain};
use pizzini_crypto_core::DeviceStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

const BUNDLE_REQUEST: u8 = 3;
const REGISTER_PUSH: u8 = 5;
const REGISTER: u8 = 12;
const DEREGISTER: u8 = 15;
const CHAIN_NOTICE: u8 = 16;

type Seen = Arc<Mutex<Vec<(u8, Vec<u8>)>>>;

#[derive(Clone)]
enum Ctl {
    Write(Vec<u8>),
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
            let (mut rd, mut wr) = s.into_split();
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
                    if matches!(body.first(), Some(&(BUNDLE_REQUEST | REGISTER_PUSH | REGISTER | DEREGISTER))) {
                        keep.lock().unwrap().push((body[0], body[1..].to_vec()));
                    }
                }
            });
            let mut rx = tx.subscribe();
            tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(Ctl::Write(b)) => {
                            if wr.write_all(&b).await.is_err() {
                                break;
                            }
                        }
                        Ok(Ctl::Kill) | Err(broadcast::error::RecvError::Closed) => break,
                        Err(_) => {}
                    }
                }
                reader.abort();
            });
        }
    });
    Relay { port, seen, ctl, refusing }
}

impl Relay {
    fn count(&self, ty: u8) -> usize {
        self.seen.lock().unwrap().iter().filter(|(t, _)| *t == ty).count()
    }

    fn clear(&self) {
        self.seen.lock().unwrap().clear();
    }

    fn kill_connections(&self) {
        let _ = self.ctl.send(Ctl::Kill);
    }

    fn send_notice(&self, reason: u8, chain_id: &[u8; 16]) {
        let mut b = Vec::new();
        b.extend_from_slice(&18u32.to_be_bytes());
        b.push(CHAIN_NOTICE);
        b.push(reason);
        b.extend_from_slice(chain_id);
        let _ = self.ctl.send(Ctl::Write(b));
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

struct Save;

impl Persister for Save {
    fn persist(&self, snapshot: &[u8]) -> bool {
        !snapshot.is_empty()
    }
}

struct Owner {
    m: Messenger,
    client: Arc<Client>,
    clock: Arc<AtomicU64>,
    contact: Vec<u8>,
    relays: Vec<Relay>,
    hosts: Vec<String>,
    chain: Option<Chain>,
}

const HOSTS: [&str; 2] = ["relay-a.test", "relay-b.test"];

fn contact_with(identity: &[u8], chain: Option<Chain>) -> Contact {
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

async fn owner(hello_version: u8, with_chain: bool) -> Owner {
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
    let (m, _rx) = Messenger::start(client.clone(), events, store.clone(), Arc::new(Save), cfg).expect("messenger");

    let mut peer = DeviceStore::fresh().unwrap();
    let contact = peer.identity_public_bytes();
    let bundle = peer.publish_bundle_for(&id).unwrap();
    store.lock().unwrap().initiate_session(&contact, &bundle).unwrap();
    let chain = with_chain.then(|| mint_chain(16384).unwrap());
    m.import_contact(contact_with(&contact, chain.clone())).unwrap();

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
    Owner { m, client, clock, contact, relays, hosts, chain }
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

    fn row(&self, n: u8, state: ChainState) -> IssuedChain {
        let mut r = IssuedChain::new([n; 16], self.contact.clone(), 1, [n.wrapping_add(100); 32], 16384, 1, self.now_ms());
        r.state = state;
        r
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

    /// Wait for the relay to see `n` connections' worth of time: nothing more than `n` frames of type `ty` arrive.
    async fn settle(&self, i: usize, ty: u8, n: usize) {
        let t = Instant::now() + Duration::from_secs(10);
        while self.relays[i].count(ty) < n && Instant::now() < t {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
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

#[tokio::test]
async fn a_connection_announces_every_row_by_its_state_with_the_id_of_that_relay() {
    let o = owner(3, false).await;
    let (a, s, r) = (o.row(1, ChainState::Active), o.row(2, ChainState::Superseded), o.row(3, ChainState::Revoked));
    o.m.import_issued(vec![r.clone(), s.clone(), a.clone()]);
    o.advance(400);

    // Relay 0 restarts (and forgot everything): its connections end, the client connects again.
    o.relays[0].kill_connections();
    let f = o.frames(0, 3).await;
    assert_eq!(f.iter().map(|(t, _)| *t).collect::<Vec<_>>(), [REGISTER, DEREGISTER, DEREGISTER], "one frame per row, the active chain first");
    let reg = &f[0].1;
    assert_eq!(reg.len(), 16 + 32 + 4 + 1, "a version 1 REGISTER_CHAIN");
    assert_eq!(reg[..16], o.scoped(0, &a.base_chain_id), "the id relay 0 knows the chain by, not the base id");
    assert_ne!(reg[..16], a.base_chain_id);
    assert_eq!(reg[16..48], a.root);
    assert_eq!(u32::from_be_bytes(reg[48..52].try_into().unwrap()), 16384);
    assert_eq!(reg[52], 1);
    assert_eq!(deregister(&f[1].1), (o.scoped(0, &s.base_chain_id), 1), "a replaced chain runs out");
    assert_eq!(deregister(&f[2].1), (o.scoped(0, &r.base_chain_id), 0), "a revoked chain is withdrawn at once");
    assert_ne!(o.scoped(0, &a.base_chain_id), o.scoped(1, &a.base_chain_id));
    assert!(o.frames(1, 0).await.is_empty(), "relay 1 stayed connected and was not told again");
}

#[tokio::test]
async fn a_second_connection_within_five_minutes_waits_and_is_then_served() {
    let o = owner(3, false).await;
    let a = o.row(1, ChainState::Active);
    o.m.import_issued(vec![a.clone()]);
    o.advance(400);
    o.relays[0].kill_connections();
    assert_eq!(o.frames(0, 1).await.len(), 1, "the first pass");
    o.reconnected(0).await;
    o.relays[0].clear();

    // Ten seconds later the relay drops us again: the connection is up, but the last pass is too recent.
    o.advance(10);
    o.relays[0].kill_connections();
    o.reconnected(0).await;
    assert!(o.frames(0, 1).await.is_empty(), "nothing is sent at once");
    o.advance(120);
    o.m.tick().await;
    assert!(o.frames(0, 1).await.is_empty(), "still inside the five minutes");

    o.advance(200);
    o.m.tick().await;
    let f = o.frames(0, 1).await;
    assert_eq!(f.len(), 1, "after the five minutes the postponed pass runs once");
    assert_eq!(f[0].0, REGISTER);
    assert_eq!(f[0].1[..16], o.scoped(0, &a.base_chain_id));
    o.advance(10);
    o.m.tick().await;
    assert_eq!(o.frames(0, 1).await.len(), 1, "and does not run again");
}

#[tokio::test]
async fn a_disconnect_before_the_wait_is_over_drops_it() {
    let o = owner(3, false).await;
    o.m.import_issued(vec![o.row(1, ChainState::Active)]);
    o.advance(400);
    o.relays[0].kill_connections();
    assert_eq!(o.frames(0, 1).await.len(), 1);
    o.reconnected(0).await;
    o.relays[0].clear();

    // Within the five minutes the relay drops us and then stays away.
    o.advance(10);
    o.relays[0].refusing.store(true, Ordering::SeqCst);
    o.relays[0].kill_connections();
    tokio::time::sleep(Duration::from_millis(500)).await;
    o.advance(300);
    o.m.tick().await;
    assert!(o.frames(0, 1).await.is_empty(), "the postponed pass of the lost connection is gone, nothing reaches the relay");

    // It comes back later: one pass for the new connection, not one more for the lost one.
    o.relays[0].refusing.store(false, Ordering::SeqCst);
    o.advance(400);
    o.relays[0].kill_connections();
    o.reconnected(0).await;
    o.m.tick().await;
    assert_eq!(o.frames(0, 1).await.len(), 1);
}

#[tokio::test]
async fn a_hint_about_the_current_chain_asks_for_a_new_one_once_an_hour() {
    let o = owner(3, true).await;
    let chain = o.chain.clone().unwrap();
    let id0 = o.scoped(0, &chain.chain_id);

    o.relays[0].send_notice(1, &id0);
    o.settle(0, BUNDLE_REQUEST, 1).await;
    for i in 0..2 {
        assert_eq!(o.relays[i].count(BUNDLE_REQUEST), 1, "relay {i}: exactly one request for a new chain");
    }
    let held = o.m.contact(&o.contact).unwrap().outbound_chain.unwrap();
    assert_eq!(held.chain_id, chain.chain_id, "the chain stays stored and in use until a new one arrives");

    o.advance(1000);
    o.relays[0].send_notice(3, &id0);
    o.settle(0, BUNDLE_REQUEST, 2).await;
    assert_eq!(o.relays[0].count(BUNDLE_REQUEST), 1, "a second hint inside the hour asks for nothing");

    o.advance(3600);
    o.relays[0].send_notice(3, &id0);
    o.settle(0, BUNDLE_REQUEST, 2).await;
    assert_eq!(o.relays[0].count(BUNDLE_REQUEST), 2, "after the hour a bad value asks again");
    assert_eq!(o.m.contact(&o.contact).unwrap().outbound_chain.unwrap().chain_id, chain.chain_id);
}

#[tokio::test]
async fn hints_that_do_not_name_the_current_chain_or_are_only_diagnostics_ask_for_nothing() {
    let o = owner(3, true).await;
    let chain = o.chain.clone().unwrap();
    let id0 = o.scoped(0, &chain.chain_id);

    // Reasons 2 (stale token), 4 (throttled) and 17 to 19 (registration refused) are diagnostics.
    for reason in [2u8, 4, 16, 17, 18, 19] {
        o.relays[0].send_notice(reason, &id0);
    }
    // The id relay 1 knows the chain by means nothing to relay 0.
    o.relays[0].send_notice(1, &o.scoped(1, &chain.chain_id));
    // A chain that is not ours at all.
    o.relays[0].send_notice(1, &[0x77; 16]);
    o.settle(0, BUNDLE_REQUEST, 1).await;
    assert_eq!(o.relays[0].count(BUNDLE_REQUEST), 0);
    assert_eq!(o.relays[1].count(BUNDLE_REQUEST), 0);

    // The chain is replaced by a newer one: a late hint about the old one is about a chain we no longer send with.
    let newer = mint_chain(16384).unwrap();
    o.m.import_contact(contact_with(&o.contact, Some(newer.clone()))).unwrap();
    o.advance(10_000);
    o.relays[0].send_notice(1, &id0);
    o.settle(0, BUNDLE_REQUEST, 1).await;
    assert_eq!(o.relays[0].count(BUNDLE_REQUEST), 0, "a hint about a replaced chain asks for nothing");
    assert_eq!(o.m.contact(&o.contact).unwrap().outbound_chain.unwrap().chain_id, newer.chain_id);

    // Whereas the hint about the newer one does.
    o.relays[0].send_notice(1, &o.scoped(0, &newer.chain_id));
    o.settle(0, BUNDLE_REQUEST, 1).await;
    assert_eq!(o.relays[0].count(BUNDLE_REQUEST), 1);
}

#[tokio::test]
async fn a_blocked_contact_is_not_asked() {
    let o = owner(3, true).await;
    let chain = o.chain.clone().unwrap();
    let mut c = contact_with(&o.contact, Some(chain.clone()));
    c.blocked = true;
    o.m.import_contact(c).unwrap();
    o.relays[0].send_notice(1, &o.scoped(0, &chain.chain_id));
    o.settle(0, BUNDLE_REQUEST, 1).await;
    assert_eq!(o.relays[0].count(BUNDLE_REQUEST), 0);
}

#[tokio::test]
async fn a_hint_about_the_chain_of_a_second_device_asks_that_device_once_an_hour() {
    let o = owner(4, false).await;
    let chain = mint_chain(16384).unwrap();
    o.m.import_device_state(DeviceStateView {
        channels: vec![(o.contact.clone(), 2, Channel { session_established: true, outbound_chain: Some(chain.clone()), last_chain_served_at: None, last_bundle_served_at: None })],
        ..Default::default()
    });
    let id0 = o.scoped(0, &chain.chain_id);
    o.relays[0].send_notice(1, &id0);
    o.settle(0, BUNDLE_REQUEST, 1).await;
    assert_eq!(o.relays[0].count(BUNDLE_REQUEST), 1);
    assert_eq!(o.relays[1].count(BUNDLE_REQUEST), 1);

    o.advance(1000);
    o.relays[0].send_notice(1, &id0);
    o.settle(0, BUNDLE_REQUEST, 2).await;
    assert_eq!(o.relays[0].count(BUNDLE_REQUEST), 1, "inside the hour nothing more");

    o.advance(3600);
    o.relays[0].send_notice(1, &id0);
    o.settle(0, BUNDLE_REQUEST, 2).await;
    assert_eq!(o.relays[0].count(BUNDLE_REQUEST), 2);
}

#[tokio::test]
async fn lifting_an_outbound_block_announces_the_chains_and_the_push_registration_the_block_held_back() {
    let o = owner(3, false).await;
    o.m.import_issued(vec![o.row(1, ChainState::Active)]);
    assert!(o.m.set_outbound_blocked(&o.hosts[0], true));
    assert!(!o.m.set_outbound_blocked("unknown.test", true));
    let link = o.client.link(&o.hosts[0]).unwrap().clone();
    link.register_push(b"0123456789abcdef0123456789abcdef").await;
    // The relay comes back while it is still blocked: the pass of that connection reaches nothing.
    o.advance(400);
    for r in &o.relays {
        r.clear();
        r.kill_connections();
    }
    o.reconnected(0).await;
    o.settle(1, REGISTER, 1).await;
    assert_eq!((o.relays[0].count(REGISTER), o.relays[0].count(REGISTER_PUSH)), (0, 0));

    assert!(o.m.set_outbound_blocked(&o.hosts[0], false));
    o.settle(0, REGISTER, 1).await;
    assert_eq!((o.relays[0].count(REGISTER), o.relays[0].count(REGISTER_PUSH)), (1, 1));
}
