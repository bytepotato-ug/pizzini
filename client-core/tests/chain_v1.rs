//! Chain versions: version 1 puts a purpose tag into the hash step so a chain value cannot be confused with a plain
//! BLAKE3 output, and the version travels with the chain (seed delivery, REGISTER_CHAIN, storage). Version 0 stays
//! byte for byte what it was. The fixed values are the shared chain vectors (seed 02 x 32, id 01 x 16, length 4); the
//! other implementations carry the same literals in their own tests.
//!
//! The rotation test at the end needs a relay that understands version 1 chains (set `PZ_RELAY_BIN`).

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
use pizzini_client_core::messenger::{Clock, Messenger, MessengerConfig, MessengerEvent, Persister, StoreSigner};
use pizzini_client_core::token::{
    apply_hash, chain_from_parts, decode_chain, decode_seed_delivery, encode_chain, mint_chain, next_token,
    relay_scoped_chain_id, verify, Chain, Token, TokenError, Validator, CHAIN_WIRE_SIZE, CHAIN_WIRE_SIZE_V1,
    MINT_CHAIN_VERSION,
};
use pizzini_client_core::wire::{encode_framed, parse_incoming, Direction, Frame, Incoming, WireError};
use pizzini_crypto_core::DeviceStore;
use tokio::sync::mpsc;

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect()
}

fn h32(s: &str) -> [u8; 32] {
    unhex(s).try_into().unwrap()
}

const STEP0_ZERO: &str = "2ada83c1819a5372dae1238fc1ded123c8104fdaa15862aaee69428a1820fcda";
const STEP1_ZERO: &str = "111a05c8d222b6daaf0136b2824e7b4e63b82583bd1e588788e748b695333574";
const ROOT0: &str = "0466487c25991152c269ddf42e22607eacc2f13b79b546fac3b7e67b229a94f4";
const ROOT1: &str = "4f306c76f6e1cd7c6643234b55932b1d1331ab9de6942d553ccfe5a34e06a753";
const TOKENS0: [&str; 3] = [
    "6ee97c59e9a9342b85bcde6de38e28afdd5f92ef11bba56754974801041edda8",
    "eef5f19936101f46ad1a9f4284c370b4e0989119354dc8349a11e4e8f05f9e73",
    "e4d60b4531b114100aab5f9907d1718c613e603482a15bee8ccda17e5c9bb3ea",
];
const TOKENS1: [&str; 3] = [
    "b634d0f27be8d90a8648b7be0278cd66060ffef81919338d1ee708566939f893",
    "a893980a82ce1ae146efc63e3c985445e4d49262763f281b71f4e6c8c2fad24c",
    "50c6f77da96dd7975356c862356292db410d4122af0f806a7839822f9d020598",
];
const SEED: [u8; 32] = [2; 32];
const ID: [u8; 16] = [1; 16];

fn chain(version: u8) -> Chain {
    chain_from_parts(ID, SEED, 4, version).unwrap()
}

#[test]
fn step_roots_and_tokens_match_the_shared_vectors() {
    assert_eq!(apply_hash(0, &[0; 32], 1), h32(STEP0_ZERO));
    assert_eq!(apply_hash(1, &[0; 32], 1), h32(STEP1_ZERO));
    assert_eq!(apply_hash(1, &SEED, 0), SEED, "no steps returns the input");
    for (version, root, tokens) in [(0u8, ROOT0, TOKENS0), (1, ROOT1, TOKENS1)] {
        let mut c = chain(version);
        assert_eq!(c.root, h32(root), "root of version {version}");
        assert_eq!(apply_hash(version, &SEED, 4), c.root);
        for (i, want) in tokens.iter().enumerate() {
            let t = next_token(&mut c).unwrap();
            assert_eq!((t.index, t.value), (i as u32 + 1, h32(want)), "token {} of version {version}", i + 1);
            assert!(verify(version, &t, &c.root, 4));
        }
        // The last token is the seed itself.
        assert_eq!(next_token(&mut c).unwrap().value, SEED);
        assert!(next_token(&mut c).is_none());
    }
}

#[test]
fn minting_issues_the_configured_version() {
    assert_eq!(MINT_CHAIN_VERSION, 1, "the rollout setting the apps share");
    let c = mint_chain(8).unwrap();
    assert_eq!(c.version, MINT_CHAIN_VERSION);
    assert!(!c.is_legacy());
    assert!(chain(0).is_legacy());
    assert_eq!(chain_from_parts(ID, SEED, 4, 2).err(), Some(TokenError::UnknownVersion));
}

#[test]
fn a_token_of_one_version_never_verifies_under_the_other() {
    let (c0, c1) = (chain(0), chain(1));
    let t0 = |i: u32| Token { chain_id: ID, index: i, value: h32(TOKENS0[i as usize - 1]) };
    let t1 = |i: u32| Token { chain_id: ID, index: i, value: h32(TOKENS1[i as usize - 1]) };
    for i in 1..=3 {
        assert!(!verify(1, &t0(i), &c0.root, 4), "version 0 token against root0 with version 1");
        assert!(!verify(0, &t1(i), &c1.root, 4), "version 1 token against root1 with version 0");
        assert!(!verify(0, &t1(i), &c0.root, 4), "version 1 token against root0");
        assert!(!verify(1, &t0(i), &c1.root, 4), "version 0 token against root1");
    }
    // The replay protected state refuses them too (this is what the relay does with a registered chain).
    let mut v = Validator::new(ID, c0.root, 4, 1);
    assert!(!v.validate(&t0(1)));
    let mut v = Validator::new(ID, c1.root, 4, 0);
    assert!(!v.validate(&t1(1)));
    let mut v = Validator::new(ID, c1.root, 4, 1);
    assert!(v.validate(&t1(2)) && v.validate(&t1(3)) && !v.validate(&t1(1)));
}

#[test]
fn chain_encoding_is_88_bytes_for_version_0_and_89_for_version_1() {
    let (c0, c1) = (chain(0), chain(1));
    let (w0, w1) = (encode_chain(&c0), encode_chain(&c1));
    assert_eq!((w0.len(), w1.len()), (CHAIN_WIRE_SIZE, CHAIN_WIRE_SIZE_V1));
    assert_eq!((CHAIN_WIRE_SIZE, CHAIN_WIRE_SIZE_V1), (88, 89));
    assert_eq!(&w1[..88], {
        let mut v = c1.clone();
        v.version = 0;
        encode_chain(&v)
    }
    .as_slice());
    assert_eq!(w1[88], 1);
    // Version 0 is the exact old layout: id, seed, root0, length, next index.
    let mut want0 = Vec::new();
    want0.extend_from_slice(&[1; 16]);
    want0.extend_from_slice(&[2; 32]);
    want0.extend_from_slice(&unhex(ROOT0));
    want0.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 1]);
    assert_eq!(w0, want0);
    let mut want1 = want0.clone();
    want1[48..80].copy_from_slice(&unhex(ROOT1));
    want1.push(1);
    assert_eq!(w1, want1);

    assert_eq!(decode_chain(&w0), Some(c0.clone()));
    assert_eq!(decode_chain(&w1), Some(c1.clone()));
    assert_eq!(encode_chain(&decode_chain(&w0).unwrap()), w0, "round trip, version 0");
    assert_eq!(encode_chain(&decode_chain(&w1).unwrap()), w1, "round trip, version 1");

    for bad in [0u8, 2, 0xff] {
        let mut w = w1.clone();
        w[88] = bad;
        assert!(decode_chain(&w).is_none(), "89 bytes ending in {bad}");
        assert!(decode_seed_delivery(&w).is_none());
    }
    for len in [0usize, 87, 90, 96] {
        let mut w = w1.clone();
        w.resize(len, 1);
        assert!(decode_chain(&w).is_none(), "{len} bytes");
    }
}

#[test]
fn a_seed_delivery_must_carry_the_root_of_its_own_version() {
    let (w0, w1) = (encode_chain(&chain(0)), encode_chain(&chain(1)));
    assert_eq!(decode_seed_delivery(&w0), Some(chain(0)));
    assert_eq!(decode_seed_delivery(&w1), Some(chain(1)));
    // root0 claimed as version 1 and root1 claimed as version 0.
    let mut forged = w1.clone();
    forged[48..80].copy_from_slice(&unhex(ROOT0));
    assert!(decode_seed_delivery(&forged).is_none(), "root0 with version 1");
    let mut forged = w0.clone();
    forged[48..80].copy_from_slice(&unhex(ROOT1));
    assert!(decode_seed_delivery(&forged).is_none(), "root1 with version 0");
}

#[test]
fn register_chain_has_one_encoding_per_version() {
    let reg = |version: u8| Frame::RegisterChain { chain_id: ID, root: h32(if version == 0 { ROOT0 } else { ROOT1 }), length: 4, version };
    let p0 = reg(0).encode(4).unwrap();
    assert_eq!((p0.len(), p0[0]), (1 + 52, 0x0c), "version 0 keeps the 52 byte body");
    let p1 = reg(1).encode(4).unwrap();
    let mut want = vec![0x0c];
    want.extend_from_slice(&[1; 16]);
    want.extend_from_slice(&unhex(ROOT1));
    want.extend_from_slice(&[0, 0, 0, 4, 1]);
    assert_eq!(p1, want);
    assert_eq!(p1.len(), 54);
    assert_eq!(encode_framed(&p1).unwrap()[..4], [0, 0, 0, 54]);
    for (p, f) in [(p0, reg(0)), (p1, reg(1))] {
        assert_eq!(Frame::decode(Direction::ToRelay, 4, &p).unwrap(), f);
    }
    // 53 bytes ending in 0 or 2, and anything longer, are not a REGISTER_CHAIN.
    for tail in [vec![0u8], vec![2], vec![1, 0]] {
        let mut p = reg(0).encode(4).unwrap();
        p.extend_from_slice(&tail);
        assert!(Frame::decode(Direction::ToRelay, 4, &p).is_err(), "tail {tail:?}");
    }
    assert!(matches!(reg(2).encode(4), Err(WireError::BadVersion(2))));
}

#[test]
fn deregister_chain_and_chain_notice_have_the_fixed_wire_form() {
    let id: [u8; 16] = std::array::from_fn(|i| i as u8 + 1);
    let id_hex = "0102030405060708090a0b0c0d0e0f10";
    for mode in [0u8, 1] {
        let f = Frame::DeregisterChain { chain_id: id, mode };
        let p = f.encode(3).unwrap();
        assert_eq!(p, unhex(&format!("0f{id_hex}0{mode}")));
        assert_eq!(p.len(), 18);
        assert_eq!(encode_framed(&p).unwrap()[..4], [0, 0, 0, 0x12]);
        assert_eq!(Frame::decode(Direction::ToRelay, 3, &p).unwrap(), f);
        assert_eq!(Frame::decode(Direction::ToRelay, 4, &p).unwrap(), f, "no device byte in version 4 either");
    }
    // One mode byte, 0 or 1, and nothing else: another mode, a short body and a long body are all refused.
    assert!(Frame::DeregisterChain { chain_id: id, mode: 2 }.encode(3).is_err());
    for bad in [format!("0f{id_hex}02"), format!("0f{id_hex}"), format!("0f{id_hex}0000"), "0f00".to_string()] {
        assert!(Frame::decode(Direction::ToRelay, 3, &unhex(&bad)).is_err(), "{bad}");
    }
    // The relay never sends a DEREGISTER_CHAIN and a client never sends a CHAIN_NOTICE.
    assert!(matches!(Frame::decode(Direction::FromRelay, 3, &unhex(&format!("0f{id_hex}00"))), Err(WireError::UnexpectedType(15))));
    let notice_hex = format!("1001{id_hex}");
    assert!(matches!(Frame::decode(Direction::ToRelay, 3, &unhex(&notice_hex)), Err(WireError::UnexpectedType(16))));

    // CHAIN_NOTICE: reason, then the relay scoped id; exactly 18 bytes.
    let p = unhex(&notice_hex);
    assert_eq!(p.len(), 18);
    assert_eq!(Frame::ChainNotice { reason: 1, chain_id: id }.encode(3).unwrap(), p);
    assert_eq!(Frame::decode(Direction::FromRelay, 3, &p).unwrap(), Frame::ChainNotice { reason: 1, chain_id: id });
    for v in [3u8, 4] {
        assert_eq!(parse_incoming(v, &p), Some(Incoming::ChainNotice { reason: 1, chain_id: id }));
    }
    for r in [17u8, 18, 19] {
        assert_eq!(parse_incoming(3, &unhex(&format!("10{r:02x}{id_hex}"))), Some(Incoming::ChainNotice { reason: r, chain_id: id }));
    }
    // A malformed notice is dropped like any unknown frame, the connection stays up.
    for bad in [format!("1001{id_hex}00"), format!("1001{}", &id_hex[..30]), "10".to_string(), "1001".to_string()] {
        assert_eq!(parse_incoming(3, &unhex(&bad)), None, "{bad}");
    }
}

#[test]
fn a_chain_of_the_old_store_keeps_its_fingerprint_bytes() {
    // A version 0 contact is stored as the same 88 bytes as before, so its stored form does not change.
    let w = encode_chain(&Chain { chain_id: [7; 16], seed: [8; 32], length: 100, root: [9; 32], next_index: 7, version: 0 });
    assert_eq!(w.len(), 88);
    assert_eq!(decode_chain(&w).unwrap().version, 0);
}

// ---------------------------------------------------------------------
// A chain of version 0 is asked to be replaced, once a day
// ---------------------------------------------------------------------

struct MapConnector(HashMap<String, u16>);

impl Connector for MapConnector {
    fn connect<'a>(&'a self, relay: &'a RelayDescriptor) -> ConnectFuture<'a> {
        Box::pin(async move {
            let port = self
                .0
                .get(&relay.host)
                .copied()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unknown test relay"))?;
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

struct Peer {
    m: Messenger,
    rx: mpsc::Receiver<MessengerEvent>,
    client: Arc<Client>,
    clock: Arc<AtomicU64>,
    id: Vec<u8>,
}

fn make_peer(relays: &[(String, u16)]) -> Peer {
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
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let clock = Arc::new(AtomicU64::new(now));
    let c2 = clock.clone();
    let clk: Clock = Arc::new(move || c2.load(Ordering::SeqCst) as f64);
    let cfg = MessengerConfig {
        clock: clk,
        tick_interval: None,
        decoy_delay: (Duration::from_millis(50), Duration::from_millis(80)),
        ..MessengerConfig::default()
    };
    let (m, rx) = Messenger::start(client.clone(), events, store, Arc::new(Snap), cfg).expect("messenger");
    Peer { m, rx, client, clock, id }
}

impl Peer {
    async fn wait<T>(&mut self, secs: u64, what: &str, mut pick: impl FnMut(&MessengerEvent) -> Option<T>) -> T {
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

    /// Register a chain of version 0 for this peer on every relay under the scoped id, as an old build would.
    async fn register_legacy(&mut self, c: &Chain) {
        for l in self.client.links().to_vec() {
            let id = relay_scoped_chain_id(&c.chain_id, &l.delivery_token_namespace()).unwrap();
            l.register_chain(id, c.root, c.length, 0).await;
            l.request_status().await;
        }
        self.connected().await;
    }
}

#[tokio::test]
async fn a_legacy_chain_triggers_one_rotation_request_per_day() {
    let (r1, r2) = (Relay::start(), Relay::start());
    let relays = vec![("relay-a.test".to_string(), r1.port), ("relay-b.test".to_string(), r2.port)];
    let mut a = make_peer(&relays);
    let mut b = make_peer(&relays);
    a.connected().await;
    b.connected().await;
    b.m.add_contact(&a.id).await.unwrap();
    a.m.add_contact(&b.id).await.unwrap();
    let (aid, bid) = (a.id.clone(), b.id.clone());
    a.wait(60, "A: chain from B", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == bid).then_some(())).await;
    b.wait(60, "B: chain from A", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == aid).then_some(())).await;
    assert_eq!(a.m.contact(&b.id).unwrap().outbound_chain.unwrap().version, MINT_CHAIN_VERSION);

    // A holds a version 0 chain of B, as left over from an old build. B stands in for that old build.
    let base = a.clock.load(Ordering::SeqCst);
    for (round, delta) in [0u64, 100, 100 + 86_400].into_iter().enumerate() {
        a.clock.store(base + delta, Ordering::SeqCst);
        b.clock.store(base + delta, Ordering::SeqCst);
        let legacy = chain_from_parts([round as u8 + 40; 16], [round as u8 + 90; 32], 64, 0).unwrap();
        b.register_legacy(&legacy).await;
        let mut contact = a.m.contact(&b.id).unwrap();
        contact.outbound_chain = Some(legacy);
        a.m.import_contact(contact).unwrap();
        a.m.send_text(&b.id, "hello").await.unwrap();
        // Round 0: the chain is old, B is asked. Round 1: a day has not passed, nobody is asked. Round 2: a day has.
        let asked = a.chain_arrives(&bid, if round == 1 { 2_000 } else { 20_000 }).await;
        assert_eq!(asked, round != 1, "round {round}");
        if asked {
            assert_eq!(a.m.contact(&b.id).unwrap().outbound_chain.unwrap().version, MINT_CHAIN_VERSION, "replaced by a tagged chain");
        }
    }
}
