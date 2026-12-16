//! The largest frame of every type that the core puts on the wire, measured against the per type read limits of the relay.
//!
//! The relay refuses a frame whose 4 byte length prefix (the type byte and everything after it) is above the limit of its
//! type, before it reads the body. A client that builds a frame above such a limit would be cut off and the user would see
//! a connection that never works, so the limits are held in this file as a copy of the relay's table and every frame the
//! core really builds is checked against it. A measurement above a limit is a reason to raise the relay's limit before it is
//! rolled out; this test is not adjusted to fit.
//!
//! The frames come from two sources. The addressed types (SEND, BUNDLE_RESPONSE, CHAIN_SEED_DELIVERY, BUNDLE_REQUEST,
//! REGISTER_CHAIN, HELLO) are measured as they leave real messengers on their way to a real relay process: a connector
//! records the length prefix and type of every frame the client writes. The scenario covers a first contact between accounts
//! that both carry a post-quantum identity and a device list (the biggest envelope the first message of a session can carry),
//! the biggest attachment chunk with the longest file name and media type (which fills the biggest padding bucket), the same
//! chunk as a group message, and a plain message that fills the biggest padding bucket to the last byte. HELLO version 5 only
//! travels inside the post-quantum channel, where the recording connector sees ciphertext, so it is encoded here from the
//! largest values its fields can take. The small fixed types are encoded from their largest legal fields.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use common::{fast_timing, Identity, Relay};
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{Clock, Messenger, MessengerConfig, MessengerEvent, Persister, StoreSigner};
use pizzini_client_core::wire::{
    frame_type as ft, BundleRequest, Frame, Hello, COVER_PAYLOAD_LEN, HELLO_NONCE_LEN, HELLO_SIG_LEN, KEY_LEN, MAX_LIST_BYTES, MAX_PEER_ID_BYTES,
    MAX_PUSH_TOKEN_BYTES, MAX_UNIFIED_PUSH_ENDPOINT_BYTES, Q_CERT_LEN, Q_SIG_LEN,
};
use pizzini_crypto_core::DeviceStore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The relay's read limit per frame type: the length prefix value, so the type byte counts and the prefix itself does not.
/// A copy of the relay's table (`max_frame_len`); the two must change together.
fn relay_limit(frame_type: u8) -> Option<usize> {
    match frame_type {
        ft::SEND | ft::ACK => Some(262_144 + 16_384),
        ft::CHAIN_SEED_DELIVERY => Some(32_768),
        ft::BUNDLE_RESPONSE | ft::HELLO => Some(16_384),
        ft::BUNDLE_REQUEST | ft::REGISTER_PUSH => Some(1024),
        ft::REGISTER_CHAIN => Some(128),
        ft::DEREGISTER_PUSH => Some(8),
        ft::STATUS_REQUEST => Some(64),
        ft::COVER => Some(1 + COVER_PAYLOAD_LEN),
        _ => None,
    }
}

/// How much room a measurement must leave below the limit, so that a modest growth of the envelope does not end in a refused
/// frame: a SEND stays 4096 bytes below, the seed delivery a quarter, the rest has to fit.
fn required_headroom(frame_type: u8) -> usize {
    match frame_type {
        ft::SEND | ft::ACK => 4096,
        ft::CHAIN_SEED_DELIVERY => 32_768 / 4,
        _ => 0,
    }
}

fn type_name(t: u8) -> &'static str {
    match t {
        ft::HELLO => "HELLO",
        ft::SEND => "SEND",
        ft::BUNDLE_REQUEST => "BUNDLE_REQUEST",
        ft::BUNDLE_RESPONSE => "BUNDLE_RESPONSE",
        ft::REGISTER_PUSH => "REGISTER_PUSH",
        ft::ACK => "ACK",
        ft::STATUS_REQUEST => "STATUS_REQUEST",
        ft::COVER => "COVER",
        ft::DEREGISTER_PUSH => "DEREGISTER_PUSH",
        ft::REGISTER_CHAIN => "REGISTER_CHAIN",
        ft::CHAIN_SEED_DELIVERY => "CHAIN_SEED_DELIVERY",
        _ => "other",
    }
}

// ---------------------------------------------------------------------
// The recording connector
// ---------------------------------------------------------------------

/// The largest length prefix seen per phase of the scenario and frame type, and how many frames there were.
#[derive(Default)]
struct Recorder {
    phase: Mutex<String>,
    seen: Mutex<BTreeMap<(String, u8), (usize, usize)>>,
    /// Every distinct length per phase and type with its count, to show which envelope sizes really occur.
    lengths: Mutex<BTreeMap<(String, u8, usize), usize>>,
}

impl Recorder {
    fn set_phase(&self, p: &str) {
        *self.phase.lock().unwrap() = p.to_string();
    }

    fn note(&self, frame_type: u8, len: usize) {
        let phase = self.phase.lock().unwrap().clone();
        *self.lengths.lock().unwrap().entry((phase.clone(), frame_type, len)).or_insert(0) += 1;
        let mut g = self.seen.lock().unwrap();
        let e = g.entry((phase, frame_type)).or_insert((0, 0));
        e.0 = e.0.max(len);
        e.1 += 1;
    }

    fn max_of(&self, phase: &str, frame_type: u8) -> Option<usize> {
        self.seen.lock().unwrap().get(&(phase.to_string(), frame_type)).map(|e| e.0)
    }
}

/// Reads the framing of the bytes the client writes: 4 byte length, then that many bytes, the first one being the type.
#[derive(Default)]
struct Framing {
    head: Vec<u8>,
    len: usize,
    left: usize,
    ty: Option<u8>,
}

impl Framing {
    fn feed(&mut self, mut bytes: &[u8], rec: &Recorder) {
        while !bytes.is_empty() {
            if self.left == 0 && self.head.len() < 4 {
                let take = (4 - self.head.len()).min(bytes.len());
                self.head.extend_from_slice(&bytes[..take]);
                bytes = &bytes[take..];
                if self.head.len() == 4 {
                    self.len = u32::from_be_bytes(self.head[..4].try_into().unwrap()) as usize;
                    self.left = self.len;
                    self.ty = None;
                    self.head.clear();
                    if self.len == 0 {
                        self.left = 0;
                    }
                }
                continue;
            }
            if self.ty.is_none() && self.left > 0 {
                self.ty = Some(bytes[0]);
                rec.note(bytes[0], self.len);
            }
            let take = self.left.min(bytes.len());
            self.left -= take;
            bytes = &bytes[take..];
        }
    }
}

struct Recording {
    inner: tokio::net::TcpStream,
    framing: Framing,
    rec: Arc<Recorder>,
}

impl AsyncRead for Recording {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Recording {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            let me = &mut *self;
            me.framing.feed(&buf[..*n], &me.rec);
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct RecordingConnector {
    ports: HashMap<String, u16>,
    rec: Arc<Recorder>,
}

impl Connector for RecordingConnector {
    fn connect<'a>(&'a self, relay: &'a RelayDescriptor) -> ConnectFuture<'a> {
        Box::pin(async move {
            let port = self.ports.get(&relay.host).copied().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unknown test relay"))?;
            let s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
            s.set_nodelay(true)?;
            Ok(Box::new(Recording { inner: s, framing: Framing::default(), rec: self.rec.clone() }) as BoxStream)
        })
    }
}

// ---------------------------------------------------------------------
// Peers
// ---------------------------------------------------------------------

struct Snap;
impl Persister for Snap {
    fn persist(&self, snapshot: &[u8]) -> bool {
        !snapshot.is_empty()
    }
}

type Events = Arc<Mutex<Vec<MessengerEvent>>>;

struct Peer {
    m: Messenger,
    client: Arc<Client>,
    id: Vec<u8>,
    events: Events,
    store: Arc<Mutex<DeviceStore>>,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

async fn make_peer(relays: &[(String, u16)], rec: &Arc<Recorder>) -> Peer {
    let store = Arc::new(Mutex::new(DeviceStore::fresh().unwrap()));
    let (id, vk) = {
        let s = store.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap())
    };
    let ports: HashMap<String, u16> = relays.iter().cloned().collect();
    let (client, ev_in) = Client::new(ClientConfig {
        peer_id: id.clone(),
        verify_key: vk,
        device_id: 1,
        hello_version: 3,
        signer: Arc::new(StoreSigner::new(store.clone())),
        relays: relays.iter().map(|(h, p)| RelayDescriptor::new(h, h, *p)).collect(),
        connector: Arc::new(RecordingConnector { ports, rec: rec.clone() }),
        timing: fast_timing(),
        event_capacity: 64,
    })
    .expect("client config");
    let client = Arc::new(client);
    client.connect();
    let clock = Arc::new(AtomicU64::new(now_secs()));
    let c2 = clock.clone();
    let clk: Clock = Arc::new(move || c2.load(Ordering::SeqCst) as f64);
    let cfg = MessengerConfig {
        clock: clk,
        tick_interval: None,
        decoy_delay: (Duration::from_millis(50), Duration::from_millis(80)),
        group_fanout_jitter_cap: Duration::ZERO,
        event_capacity: 4096,
        ..MessengerConfig::default()
    };
    let (m, mut rx) = Messenger::start(client.clone(), ev_in, store.clone(), Arc::new(Snap), cfg).expect("messenger");
    let events: Events = Arc::new(Mutex::new(Vec::new()));
    let (m2, e2) = (m.clone(), events.clone());
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            if let MessengerEvent::Received { receipt, needs_ack: true, .. } = &ev {
                let _ = m2.confirm_received(*receipt).await;
            }
            e2.lock().unwrap().push(ev);
        }
    });
    let p = Peer { m, client, id, events, store };
    p.barrier().await;
    p
}

impl Peer {
    async fn barrier(&self) {
        let t = Instant::now() + Duration::from_secs(30);
        while self.client.connected_links().len() < self.client.links().len() {
            assert!(Instant::now() < t, "relays did not connect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // A STATUS answer proves the relay registered the route.
        let n = self.client.links().len();
        for link in self.client.links() {
            link.request_status().await;
        }
        let mut answered = std::collections::HashSet::new();
        while answered.len() < n {
            assert!(Instant::now() < t, "no relay status");
            for e in self.events.lock().unwrap().iter() {
                if let MessengerEvent::RelayStatus { relay, .. } = e {
                    answered.insert(relay.clone());
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn count(&self, pick: impl Fn(&MessengerEvent) -> bool) -> usize {
        self.events.lock().unwrap().iter().filter(|e| pick(e)).count()
    }

    fn fingerprint(&self) -> [u8; 32] {
        self.store.lock().unwrap().own_pq_fingerprint().expect("a post-quantum identity")
    }
}

async fn until(secs: u64, what: &str, mut cond: impl FnMut() -> bool) {
    let t = Instant::now() + Duration::from_secs(secs);
    while !cond() {
        assert!(Instant::now() < t, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Both sides scanned the other's card: session, chains and device lists in place, nothing sent yet beyond that.
async fn pair_cards(a: &Peer, b: &Peer) {
    a.m.ensure_own_device_list().await;
    b.m.ensure_own_device_list().await;
    b.m.add_contact_with_pq(&a.id, Some(a.fingerprint())).await.unwrap();
    a.m.add_contact_with_pq(&b.id, Some(b.fingerprint())).await.unwrap();
    let (aid, bid) = (a.id.clone(), b.id.clone());
    until(90, "chains installed", || {
        a.m.contact(&bid).is_some_and(|c| c.session_established && c.outbound_chain.is_some()) && b.m.contact(&aid).is_some_and(|c| c.session_established && c.outbound_chain.is_some())
    })
    .await;
}

/// The same without cards: the certificate then travels where the contact has not seen it yet (the biggest envelope of a first
/// message), with or without device lists.
async fn pair_plain(a: &Peer, b: &Peer, with_lists: bool) {
    if with_lists {
        a.m.ensure_own_device_list().await;
        b.m.ensure_own_device_list().await;
    }
    b.m.add_contact(&a.id).await.unwrap();
    a.m.add_contact(&b.id).await.unwrap();
    let (aid, bid) = (a.id.clone(), b.id.clone());
    until(90, "chains installed", || {
        a.m.contact(&bid).is_some_and(|c| c.session_established && c.outbound_chain.is_some()) && b.m.contact(&aid).is_some_and(|c| c.session_established && c.outbound_chain.is_some())
    })
    .await;
}

// ---------------------------------------------------------------------
// The frames that are not built by a running messenger
// ---------------------------------------------------------------------

/// What one measurement says: the frame type, the largest length found, where it came from.
struct Measure {
    frame_type: u8,
    len: usize,
    what: String,
}

/// HELLO version 5 with every field at the largest value it can take: peer id and keys of real length, the longest
/// device list the wire allows, a device list of five real devices for the real length, and the post-quantum certificate and
/// signature at their fixed lengths.
fn hello_v5_measures() -> Vec<Measure> {
    let id = Identity::new();
    let real_list = id.list(&[1, 2, 3, 4, 5], 1);
    assert!(real_list.len() <= MAX_LIST_BYTES, "a list of five devices must fit the wire bound");
    let mk = |list: Vec<u8>| Hello {
        version: 5,
        peer_id: id.id.clone(),
        verify_key: id.verify_key(),
        timestamp: u64::MAX,
        nonce: vec![0xAA; HELLO_NONCE_LEN],
        device_id: 5,
        device_pub: id.dev_pub(5),
        list,
        signature: vec![0x11; HELLO_SIG_LEN],
        device_signature: vec![0x22; HELLO_SIG_LEN],
        q_cert: vec![0x33; Q_CERT_LEN],
        q_signature: vec![0x44; Q_SIG_LEN],
    };
    assert_eq!(id.dev_pub(5).len(), KEY_LEN);
    vec![
        Measure { frame_type: ft::HELLO, len: Frame::Hello(mk(real_list.clone())).encode(5).unwrap().len(), what: format!("HELLO v5, device 5, real list of five devices ({} bytes)", real_list.len()) },
        Measure { frame_type: ft::HELLO, len: Frame::Hello(mk(vec![0x55; MAX_LIST_BYTES])).encode(5).unwrap().len(), what: format!("HELLO v5, device 5, list at the wire bound ({MAX_LIST_BYTES} bytes)") },
    ]
}

/// The fixed and small types with their largest legal fields (peer ids at the wire maximum, not only the usual 33 bytes).
fn small_type_measures() -> Vec<Measure> {
    let big_id = vec![0x42; MAX_PEER_ID_BYTES];
    let enc = |f: Frame| f.encode(4).unwrap().len();
    vec![
        Measure {
            frame_type: ft::BUNDLE_REQUEST,
            len: enc(Frame::BundleRequest(BundleRequest { to: big_id.clone(), to_device: 5, from: big_id.clone(), from_device: 5, hashcash_nonce: u64::MAX })),
            what: "BUNDLE_REQUEST, both peer ids at 64 bytes".into(),
        },
        Measure { frame_type: ft::REGISTER_PUSH, len: enc(Frame::RegisterPush { token: vec![0x07; MAX_PUSH_TOKEN_BYTES] }), what: "REGISTER_PUSH, device token at 64 bytes".into() },
        Measure {
            frame_type: ft::REGISTER_PUSH,
            len: enc(Frame::RegisterPushUnified { endpoint: format!("https://{}", "a".repeat(MAX_UNIFIED_PUSH_ENDPOINT_BYTES - 8)) }),
            what: "REGISTER_PUSH, UnifiedPush endpoint at 512 bytes".into(),
        },
        // The tagged form (version 1) is one byte longer than the legacy form, so it is the one to measure.
        Measure { frame_type: ft::REGISTER_CHAIN, len: enc(Frame::RegisterChain { chain_id: [9; 16], root: [8; 32], length: u32::MAX, version: 1 }), what: "REGISTER_CHAIN".into() },
        Measure { frame_type: ft::DEREGISTER_PUSH, len: enc(Frame::DeregisterPush), what: "DEREGISTER_PUSH, legacy form".into() },
        Measure {
            frame_type: ft::DEREGISTER_PUSH,
            len: enc(Frame::DeregisterPushKind { kind: pizzini_client_core::wire::PushKind::UnifiedPush }),
            what: "DEREGISTER_PUSH, with kind".into(),
        },
        Measure { frame_type: ft::STATUS_REQUEST, len: enc(Frame::StatusRequest), what: "STATUS_REQUEST".into() },
        Measure { frame_type: ft::COVER, len: enc(Frame::Cover { body: vec![0; COVER_PAYLOAD_LEN] }), what: "COVER".into() },
    ]
}

fn check(report: &mut Vec<String>, failures: &mut Vec<String>, m: &Measure) {
    let limit = relay_limit(m.frame_type).unwrap_or_else(|| panic!("the client builds a frame of type {} that the relay does not read", m.frame_type));
    let need = required_headroom(m.frame_type);
    let name = type_name(m.frame_type);
    let line = format!("{name:<20} {:>8} bytes  limit {limit:>8}  gap {:>8}  ({})", m.len, limit as i64 - m.len as i64, m.what);
    println!("{line}");
    report.push(line.clone());
    if m.len + need > limit {
        failures.push(format!("{line}  needs a gap of {need}"));
    }
    if m.frame_type == ft::COVER {
        assert_eq!(m.len, limit, "a cover frame is exactly {limit} bytes");
    }
}

#[tokio::test]
async fn the_biggest_frame_of_every_type_stays_under_the_relays_limit() {
    let rec = Arc::new(Recorder::default());
    let relay = Relay::start();
    let relays = vec![("relay-a.test".to_string(), relay.port)];
    let a = make_peer(&relays, &rec).await;
    let b = make_peer(&relays, &rec).await;
    let c = make_peer(&relays, &rec).await;

    // First contact between accounts with post-quantum identities and device lists: bundles, seeds, chain registrations.
    rec.set_phase("first contact");
    pair_cards(&a, &b).await;
    pair_cards(&a, &c).await;
    pair_cards(&b, &c).await;

    // Contacts made without cards, with and without device lists, and a first message right after (the certificate and the
    // device proof then ride inside the first PreKey envelope).
    rec.set_phase("plain contact");
    let (d, e, f, g) = (make_peer(&relays, &rec).await, make_peer(&relays, &rec).await, make_peer(&relays, &rec).await, make_peer(&relays, &rec).await);
    pair_plain(&d, &e, true).await;
    pair_plain(&f, &g, false).await;
    for (x, y) in [(&d, &e), (&f, &g)] {
        x.m.send_text(&y.id, "hello").await.expect("first text");
        until(60, "the first text arrives", || y.m.rows(&x.id).iter().any(|r| r.text == "hello")).await;
    }

    // The biggest attachment chunk (64 KiB of file bytes, longest name and media type) as the FIRST message of the session,
    // so the envelope still carries the PreKey message, the Kyber ciphertext and the post-quantum initiation proof.
    rec.set_phase("first chunk");
    let name = format!("{}.bin", "n".repeat(1024 - 4));
    let mime = format!("application/{}", "m".repeat(256 - "application/".len()));
    let chunk: Vec<u8> = (0..65_536u32).map(|i| (i % 251) as u8).collect();
    let sent = a.m.send_file(&b.id, &name, Some(&mime), &chunk, Some("caption")).await.expect("first chunk");
    assert_eq!(sent.chunks, 1, "64 KiB is one chunk");
    until(60, "B has the first chunk", || b.count(|e| matches!(e, MessengerEvent::AttachmentComplete { .. })) == 1).await;

    // The same, as an ordinary envelope inside an established session (B answers first, so A is past its PreKey message).
    rec.set_phase("later chunk");
    b.m.send_text(&a.id, "answer").await.expect("answer");
    until(60, "A reads the answer", || a.m.rows(&b.id).iter().any(|r| r.text == "answer")).await;
    a.m.send_file(&b.id, &name, Some(&mime), &chunk, None).await.expect("later chunk");
    until(60, "B has the second chunk", || b.count(|e| matches!(e, MessengerEvent::AttachmentComplete { .. })) == 2).await;

    // A plain message that fills the biggest padding bucket to the last byte (a bucket holds 4 bytes of length prefix).
    rec.set_phase("bucket full");
    let mut inner = vec![0x01u8];
    inner.resize(262_144 - 4, b'x');
    a.m.send_raw_inner_for_test(&b.id, &inner).await.expect("a message that fills the biggest bucket");

    // The same chunk as a group message (sender key box inside the pairwise envelope).
    rec.set_phase("group");
    let gid = a.m.create_group("Frames", &[b.id.clone(), c.id.clone()]).await.expect("create");
    until(30, "invitations", || b.m.group(&gid).is_some_and(|g| g.pending_invitation) && c.m.group(&gid).is_some_and(|g| g.pending_invitation)).await;
    b.m.accept_group_invitation(&gid).await.unwrap();
    c.m.accept_group_invitation(&gid).await.unwrap();
    until(90, "everyone holds everyone's sender key", || {
        [&a, &b, &c].iter().all(|p| {
            let g = p.m.group(&gid).unwrap();
            [&a, &b, &c].iter().all(|q| q.id == p.id || g.current_dist_id(&<[u8; 33]>::try_from(q.id.as_slice()).unwrap(), 1).is_some())
        })
    })
    .await;
    a.m.send_file(&gid, &name, Some(&mime), &chunk, None).await.expect("group chunk");
    until(60, "B and C have the group chunk", || b.count(|e| matches!(e, MessengerEvent::AttachmentComplete { .. })) == 3 && c.count(|e| matches!(e, MessengerEvent::AttachmentComplete { .. })) == 1).await;
    let text = "t".repeat(32 * 1024);
    a.m.send_group_text(&gid, &text, None).await.expect("longest group text");
    until(60, "C reads the longest group text", || c.m.rows(&gid).iter().any(|r| r.text.len() == text.len())).await;

    // Every frame type a client writes, in every phase, against the relay's table.
    let mut report = Vec::new();
    let mut failures = Vec::new();
    let mut measures: Vec<Measure> = Vec::new();
    {
        let seen = rec.seen.lock().unwrap();
        // The largest per type over the whole run, and which phase made it.
        let mut best: BTreeMap<u8, (usize, String)> = BTreeMap::new();
        for ((phase, t), (len, _)) in seen.iter() {
            let e = best.entry(*t).or_insert((0, String::new()));
            if *len > e.0 {
                *e = (*len, phase.clone());
            }
        }
        for (t, (len, phase)) in best {
            measures.push(Measure { frame_type: t, len, what: format!("measured at a real relay connection, phase \"{phase}\"") });
        }
    }
    measures.extend(hello_v5_measures());
    measures.extend(small_type_measures());
    for m in &measures {
        check(&mut report, &mut failures, m);
    }
    // Per phase, for the types whose size depends on the situation.
    for phase in ["first contact", "plain contact", "first chunk", "later chunk", "bucket full", "group"] {
        for t in [ft::SEND, ft::BUNDLE_RESPONSE, ft::CHAIN_SEED_DELIVERY] {
            if let Some(len) = rec.max_of(phase, t) {
                println!("phase {phase:<14} {:<20} {len:>8} bytes", type_name(t));
            }
        }
    }

    for ((phase, t, len), n) in rec.lengths.lock().unwrap().iter() {
        if matches!(*t, ft::SEND | ft::CHAIN_SEED_DELIVERY | ft::BUNDLE_RESPONSE) {
            println!("size {phase:<14} {:<20} {len:>8} x{n}", type_name(*t));
        }
    }

    // The scenario must have produced the types it is about, otherwise the test would pass without measuring them.
    for t in [ft::SEND, ft::BUNDLE_REQUEST, ft::BUNDLE_RESPONSE, ft::CHAIN_SEED_DELIVERY, ft::REGISTER_CHAIN, ft::HELLO] {
        assert!(measures.iter().any(|m| m.frame_type == t && m.what.starts_with("measured")), "no {} frame was recorded", type_name(t));
    }
    // The biggest bucket really was used: a SEND of at least 262144 bytes of ciphertext.
    let biggest_send = rec.max_of("bucket full", ft::SEND).expect("the bucket filling message was sent");
    assert!(biggest_send > 262_144, "the message that fills the biggest bucket made a frame of {biggest_send} bytes");
    let chunk_send = rec.max_of("first chunk", ft::SEND).expect("the first chunk was sent");
    assert!(chunk_send > 262_144, "an attachment chunk lands in the biggest bucket, got a frame of {chunk_send} bytes");

    assert!(failures.is_empty(), "frames above the relay's limit (raise the relay's limit before the rollout, not this test):\n{}", failures.join("\n"));
}
