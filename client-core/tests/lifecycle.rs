//! Connection lifecycle against a scripted in-memory relay: every rule of
//! `RelayClient.swift` that the real relay cannot show (cover frames, push
//! re-registration, oversize frames, ignored frames, the v4 probe event,
//! dial retries and budget, backoff, back pressure, timeouts).

mod common;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{fast_timing, Identity, TestSigner};
use libsignal_protocol::IdentityKey;
use pizzini_client_core::client::{run_supervised, Client, ClientConfig, Event, LinkState, Timing};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::fleet::{RelayDescriptor, RelayOutcome, SendVerdict};
use pizzini_client_core::wire::{
    encode_framed, frame_type, hello_signing_message, Direction, Frame, FrameReader, Hello, Incoming,
};
use tokio::io::{AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::mpsc;

// ---------------------------------------------------------------------
// The scripted relay
// ---------------------------------------------------------------------

#[derive(Clone)]
struct MemConnector {
    /// Server ends of the connections the client opened.
    out: mpsc::UnboundedSender<(String, DuplexStream)>,
    /// Number of upcoming connects that fail with ConnectionRefused.
    fail: Arc<AtomicUsize>,
    /// Hosts whose connects fail forever.
    dead: Arc<Mutex<Vec<String>>>,
    hang: Arc<AtomicBool>,
    stamps: Arc<Mutex<Vec<Instant>>>,
    buffer: usize,
}

impl MemConnector {
    fn new(buffer: usize) -> (MemConnector, mpsc::UnboundedReceiver<(String, DuplexStream)>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (
            MemConnector {
                out: tx,
                fail: Arc::new(AtomicUsize::new(0)),
                dead: Arc::new(Mutex::new(Vec::new())),
                hang: Arc::new(AtomicBool::new(false)),
                stamps: Arc::new(Mutex::new(Vec::new())),
                buffer,
            },
            rx,
        )
    }
}

impl Connector for MemConnector {
    fn connect<'a>(&'a self, relay: &'a RelayDescriptor) -> ConnectFuture<'a> {
        Box::pin(async move {
            self.stamps.lock().unwrap().push(Instant::now());
            if self.hang.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if self.dead.lock().unwrap().contains(&relay.host) {
                return Err(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "dead"));
            }
            if self.fail.load(Ordering::SeqCst) > 0 {
                self.fail.fetch_sub(1, Ordering::SeqCst);
                return Err(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused"));
            }
            let (client_end, server_end) = tokio::io::duplex(self.buffer);
            let _ = self.out.send((relay.host.clone(), server_end));
            Ok(Box::new(client_end) as BoxStream)
        })
    }
}

struct Server {
    host: String,
    reader: FrameReader<ReadHalf<DuplexStream>>,
    writer: WriteHalf<DuplexStream>,
}

impl Server {
    fn new(host: String, s: DuplexStream) -> Server {
        let (r, w) = tokio::io::split(s);
        Server { host, reader: FrameReader::new(r), writer: w }
    }

    /// Next frame payload the client wrote.
    async fn raw(&mut self) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(10), self.reader.next_frame())
            .await
            .expect("no frame from the client")
            .expect("read error")
            .expect("client closed")
    }

    async fn frame(&mut self, version: u8) -> Frame {
        let p = self.raw().await;
        Frame::decode(Direction::ToRelay, version, &p).unwrap_or_else(|e| panic!("relay would reject {p:?}: {e}"))
    }

    async fn push(&mut self, payload: &[u8]) {
        let f = encode_framed(payload).unwrap();
        self.writer.write_all(&f).await.unwrap();
    }

    async fn push_raw(&mut self, bytes: &[u8]) {
        self.writer.write_all(bytes).await.unwrap();
    }
}

fn sealed_send(to: &[u8], version: u8, sealed: &[u8]) -> Vec<u8> {
    Frame::Send(pizzini_client_core::wire::Routed { to: to.to_vec(), to_device: 1, ttl: 60, token: vec![0; 52], sealed: sealed.to_vec() })
        .encode(version)
        .unwrap()
}

struct Rig {
    client: Client,
    events: mpsc::Receiver<Event>,
    conn: MemConnector,
    servers: mpsc::UnboundedReceiver<(String, DuplexStream)>,
    id: Arc<Identity>,
}

fn rig(hosts: &[&str], version: u8, device: u8, timing: Timing, buffer: usize, event_capacity: usize) -> Rig {
    let (conn, servers) = MemConnector::new(buffer);
    let id = Identity::new();
    let list = if device == 1 { Vec::new() } else { id.list(&[1, device], 5) };
    let (client, events) = Client::new(ClientConfig {
        peer_id: id.id.clone(),
        verify_key: id.verify_key(),
        device_id: device,
        hello_version: version,
        signer: Arc::new(TestSigner { identity: id.clone(), device, list }),
        relays: hosts.iter().map(|h| RelayDescriptor::new(h, h, 7777)).collect(),
        connector: Arc::new(conn.clone()),
        timing,
        event_capacity,
    })
    .unwrap();
    Rig { client, events, conn, servers, id }
}

impl Rig {
    async fn server(&mut self) -> Server {
        let (h, s) = tokio::time::timeout(Duration::from_secs(10), self.servers.recv()).await.expect("no connection").unwrap();
        Server::new(h, s)
    }

    async fn state(&mut self, want: LinkState) {
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(10), self.events.recv()).await.expect("no event").expect("closed");
            if let Event::State { state, .. } = ev {
                if state == want {
                    return;
                }
            }
        }
    }

    async fn failed(&mut self) -> String {
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(10), self.events.recv()).await.expect("no event").expect("closed");
            if let Event::State { state: LinkState::Failed(m), .. } = ev {
                return m;
            }
        }
    }

    async fn next_frame_event(&mut self) -> Incoming {
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(10), self.events.recv()).await.expect("no event").expect("closed");
            if let Event::Frame { frame, .. } = ev {
                return frame;
            }
        }
    }
}

// ---------------------------------------------------------------------
// HELLO
// ---------------------------------------------------------------------

fn verify_identity(h: &Hello, msg: &[u8]) -> bool {
    let key = IdentityKey::decode(&h.peer_id).expect("peer id is an identity key");
    key.public_key().verify_signature(msg, &h.signature)
}

#[tokio::test]
async fn hello_v3_is_signed_the_way_the_relay_verifies() {
    let mut r = rig(&["r1"], 3, 1, fast_timing(), 1 << 20, 16);
    r.client.connect();
    let mut s = r.server().await;
    let Frame::Hello(h) = s.frame(3).await else { panic!("first frame must be HELLO") };
    assert_eq!((h.version, h.device_id), (3, 1));
    assert_eq!(h.peer_id, r.id.id);
    assert_eq!(h.nonce.len(), 16);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    assert!(h.timestamp.abs_diff(now) <= 2);
    let msg = hello_signing_message(3, &h.peer_id, &h.verify_key, h.timestamp, &h.nonce, 1, &[], &[]).unwrap();
    assert!(verify_identity(&h, &msg), "the identity signature must verify over u16(16)||tag||fields");
    r.state(LinkState::Connected).await;
    // Connected is set after the HELLO went out and no push token is cached: the next frame is not REGISTER_PUSH.
    assert!(r.client.links()[0].wire_version() == Some(3));
}

#[tokio::test]
async fn hello_v4_carries_device_key_list_and_two_valid_signatures() {
    let mut r = rig(&["r1"], 4, 2, fast_timing(), 1 << 20, 16);
    r.client.connect();
    let mut s = r.server().await;
    let Frame::Hello(h) = s.frame(4).await else { panic!() };
    assert_eq!((h.version, h.device_id), (4, 2));
    assert_eq!(h.device_pub, r.id.dev_pub(2));
    assert!(!h.list.is_empty() && pizzini_device_list::verify_signed(&h.peer_id, &h.list, 5).is_ok(), "the list the signer holds is presented verbatim");
    let msg = hello_signing_message(4, &h.peer_id, &h.verify_key, h.timestamp, &h.nonce, 2, &h.device_pub, &h.list).unwrap();
    assert!(verify_identity(&h, &msg));
    let dev = libsignal_protocol::PublicKey::deserialize(&h.device_pub).unwrap();
    assert!(dev.verify_signature(&msg, &h.device_signature), "device signature over the same bytes");
    // The version 3 message is a different byte string: a v3 signature must not verify as v4.
    let v3 = hello_signing_message(3, &h.peer_id, &h.verify_key, h.timestamp, &h.nonce, 2, &[], &[]).unwrap();
    assert!(!verify_identity(&h, &v3));
}

#[tokio::test]
async fn unsignable_hello_fails_without_sending_anything() {
    struct NoKeys;
    impl pizzini_client_core::client::HelloSigner for NoKeys {
        fn sign_identity(&self, _: &[u8]) -> Option<Vec<u8>> {
            None
        }
    }
    let (conn, mut servers) = MemConnector::new(1 << 16);
    let id = Identity::new();
    let (client, mut events) = Client::new(ClientConfig {
        peer_id: id.id.clone(),
        verify_key: id.verify_key(),
        device_id: 1,
        hello_version: 3,
        signer: Arc::new(NoKeys),
        relays: vec![RelayDescriptor::new("r", "r", 7777)],
        connector: Arc::new(conn),
        timing: fast_timing(),
        event_capacity: 8,
    })
    .unwrap();
    client.connect();
    let m = loop {
        if let Some(Event::State { state: LinkState::Failed(m), .. }) = events.recv().await {
            break m;
        }
    };
    assert_eq!(m, "Couldn't sign in to this relay (identity key unavailable).");
    // The dial happened (Swift signs after the socket is up) but nothing was written.
    if let Ok(Some((_, s))) = tokio::time::timeout(Duration::from_millis(200), servers.recv()).await {
        let mut srv = Server::new("r".into(), s);
        let got = tokio::time::timeout(Duration::from_millis(150), srv.reader.next_frame()).await;
        assert!(matches!(got, Err(_) | Ok(Ok(None))), "no byte may be written without a HELLO");
    }
}

// ---------------------------------------------------------------------
// Cover traffic, push registration
// ---------------------------------------------------------------------

#[tokio::test]
async fn cover_frames_fill_silence_and_stay_away_while_sending() {
    let mut r = rig(&["r1"], 4, 1, fast_timing(), 1 << 20, 16);
    r.client.connect();
    let mut s = r.server().await;
    let _hello = s.frame(4).await;
    // Silence: COVER of exactly 1 + 256 bytes, type 10.
    let first = s.raw().await;
    assert_eq!((first[0], first.len()), (frame_type::COVER, 257));
    let second = s.raw().await;
    assert_eq!(second[0], frame_type::COVER);
    assert_ne!(first, second, "cover bodies are random");
    // Activity: a real frame every 100 ms (cover interval 300 ms) means no cover at all.
    let l = r.client.links()[0].clone();
    let mut kinds = Vec::new();
    let reader = tokio::spawn(async move {
        let mut out = Vec::new();
        // Only the window in which the test sends steadily counts (covers resume afterwards).
        let end = Instant::now() + Duration::from_millis(850);
        while let Ok(Ok(Some(p))) = tokio::time::timeout(end.saturating_duration_since(Instant::now()), s.reader.next_frame()).await {
            out.push(p[0]);
        }
        out
    });
    // Drain a possibly already queued cover first, then send steadily.
    for _ in 0..7 {
        assert_eq!(l.request_status().await, RelayOutcome::Ack);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    kinds.extend(reader.await.unwrap());
    let covers = kinds.iter().filter(|k| **k == frame_type::COVER).count();
    assert!(covers <= 1, "at most the one cover that was already due: {kinds:?}");
    assert!(kinds.iter().filter(|k| **k == frame_type::STATUS_REQUEST).count() >= 6);
}

#[tokio::test]
async fn push_token_is_cached_and_registered_after_every_hello() {
    let mut r = rig(&["r1"], 4, 1, fast_timing(), 1 << 20, 32);
    let token: Vec<u8> = (1..=32).collect();
    // Offline: cached, nothing sent.
    let l = r.client.links()[0].clone();
    assert_eq!(l.register_push(&token).await, RelayOutcome::NotAttempted);
    r.client.connect();
    let mut s = r.server().await;
    assert!(matches!(s.frame(4).await, Frame::Hello(_)));
    // Swift order: HELLO, REGISTER_PUSH, then connected.
    assert_eq!(s.frame(4).await, Frame::RegisterPush { token: token.clone() });
    r.state(LinkState::Connected).await;

    // The relay's connection dies: the link reconnects and registers again.
    drop(s);
    let mut s2 = r.server().await;
    assert!(matches!(s2.frame(4).await, Frame::Hello(_)));
    assert_eq!(s2.frame(4).await, Frame::RegisterPush { token });
    r.state(LinkState::Connected).await;

    // Deregister clears the cache: the next connection sends no REGISTER_PUSH.
    assert_eq!(l.deregister_push().await, RelayOutcome::Ack);
    assert_eq!(s2.frame(4).await, Frame::DeregisterPush);
    drop(s2);
    let mut s3 = r.server().await;
    assert!(matches!(s3.frame(4).await, Frame::Hello(_)));
    r.state(LinkState::Connected).await;
    assert_eq!(l.request_status().await, RelayOutcome::Ack);
    assert_eq!(s3.frame(4).await, Frame::StatusRequest, "no REGISTER_PUSH between HELLO and the status request");
}

#[tokio::test]
async fn unified_push_endpoint_is_cached_and_registered_after_every_hello() {
    let mut r = rig(&["r1"], 4, 1, fast_timing(), 1 << 20, 32);
    let endpoint = "https://ntfy.example.org/upAbCdEf?up=1";
    let l = r.client.links()[0].clone();
    // A refused endpoint is a Nack and is not cached.
    assert!(matches!(l.register_push_unified("http://ntfy.example.org/up").await, RelayOutcome::Nack { .. }));
    // Offline: cached, nothing sent.
    assert_eq!(l.register_push_unified(endpoint).await, RelayOutcome::NotAttempted);
    r.client.connect();
    let mut s = r.server().await;
    assert!(matches!(s.frame(4).await, Frame::Hello(_)));
    assert_eq!(s.frame(4).await, Frame::RegisterPushUnified { endpoint: endpoint.to_string() });
    r.state(LinkState::Connected).await;

    drop(s);
    let mut s2 = r.server().await;
    assert!(matches!(s2.frame(4).await, Frame::Hello(_)));
    assert_eq!(s2.frame(4).await, Frame::RegisterPushUnified { endpoint: endpoint.to_string() });
    r.state(LinkState::Connected).await;

    // Switching to an APNs token replaces the cached registration.
    let token: Vec<u8> = (1..=32).collect();
    assert_eq!(l.register_push(&token).await, RelayOutcome::Ack);
    assert_eq!(s2.frame(4).await, Frame::RegisterPush { token: token.clone() });
    drop(s2);
    let mut s3 = r.server().await;
    assert!(matches!(s3.frame(4).await, Frame::Hello(_)));
    assert_eq!(s3.frame(4).await, Frame::RegisterPush { token });
    r.state(LinkState::Connected).await;

    // deregister_push clears whichever kind is cached.
    assert_eq!(l.register_push_unified(endpoint).await, RelayOutcome::Ack);
    assert_eq!(s3.frame(4).await, Frame::RegisterPushUnified { endpoint: endpoint.to_string() });
    assert_eq!(l.deregister_push().await, RelayOutcome::Ack);
    assert_eq!(s3.frame(4).await, Frame::DeregisterPush);
    drop(s3);
    let mut s4 = r.server().await;
    assert!(matches!(s4.frame(4).await, Frame::Hello(_)));
    r.state(LinkState::Connected).await;
    assert_eq!(l.request_status().await, RelayOutcome::Ack);
    assert_eq!(s4.frame(4).await, Frame::StatusRequest);
}

// ---------------------------------------------------------------------
// Receive path rules
// ---------------------------------------------------------------------

#[tokio::test]
async fn oversize_frame_fails_the_link_and_it_reconnects() {
    let mut r = rig(&["r1"], 4, 1, fast_timing(), 1 << 20, 16);
    r.client.connect();
    let mut s = r.server().await;
    let _ = s.frame(4).await;
    r.state(LinkState::Connected).await;
    // A length of MAX_FRAME_BYTES + 1: refused as soon as the four bytes are in.
    s.push_raw(&(1024u32 * 1024 + 1).to_be_bytes()).await;
    assert_eq!(r.failed().await, "This relay sent a frame larger than Pizzini accepts.");
    // A frame of exactly the limit is fine.
    let mut s2 = r.server().await;
    let _ = s2.frame(4).await;
    r.state(LinkState::Connected).await;
    let mut big = sealed_send(&r.id.id, 4, &vec![7u8; 1024 * 1024 - 100]);
    big.truncate(1024 * 1024);
    s2.push(&big).await;
    match r.next_frame_event().await {
        Incoming::Send { sealed } => assert!(sealed.len() > 1000 * 1000),
        o => panic!("{o:?}"),
    }
}

#[tokio::test]
async fn empty_unknown_and_malformed_frames_are_ignored() {
    let mut r = rig(&["r1"], 4, 1, fast_timing(), 1 << 20, 16);
    r.client.connect();
    let mut s = r.server().await;
    let _ = s.frame(4).await;
    r.state(LinkState::Connected).await;
    s.push_raw(&0u32.to_be_bytes()).await; // zero length frame
    s.push(&[99, 1, 2, 3]).await; // unknown type
    s.push(&[frame_type::SEND, 0x00]).await; // truncated SEND
    s.push(&[frame_type::HELLO, 4]).await; // a type a relay never sends
    s.push(&sealed_send(&r.id.id, 4, b"real")).await;
    assert_eq!(r.next_frame_event().await, Incoming::Send { sealed: b"real".to_vec() });
    assert_eq!(r.client.links()[0].state(), LinkState::Connected);
}

#[tokio::test]
async fn v4_hello_ended_without_any_frame_is_reported_once_and_only_then() {
    // 1. v4, relay closes silently: the event.
    let mut r = rig(&["r1"], 4, 1, fast_timing(), 1 << 20, 16);
    r.client.connect();
    let mut s = r.server().await;
    let _ = s.frame(4).await;
    r.state(LinkState::Connected).await;
    drop(s);
    let mut saw = false;
    loop {
        match tokio::time::timeout(Duration::from_secs(10), r.events.recv()).await.unwrap().unwrap() {
            Event::HelloV4EndedWithoutAnyFrame { relay } => {
                assert_eq!(relay, "r1");
                saw = true;
            }
            Event::State { state: LinkState::Idle, .. } if saw => break,
            _ => {}
        }
    }
    // 2. after that attempt the relay answers with an unknown frame: counted, so no event.
    let mut s2 = r.server().await;
    let _ = s2.frame(4).await;
    r.state(LinkState::Connected).await;
    s2.push(&[99]).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(s2);
    let mut got = false;
    let end = Instant::now() + Duration::from_millis(600);
    while Instant::now() < end {
        if let Ok(Some(Event::HelloV4EndedWithoutAnyFrame { .. })) = tokio::time::timeout(Duration::from_millis(100), r.events.recv()).await {
            got = true;
        }
    }
    assert!(!got, "a connection that received a frame is not 'unanswered'");

    // 3. version 3 never raises it.
    let mut r3 = rig(&["r1"], 3, 1, fast_timing(), 1 << 20, 16);
    r3.client.connect();
    let mut s3 = r3.server().await;
    let _ = s3.frame(3).await;
    r3.state(LinkState::Connected).await;
    drop(s3);
    let end = Instant::now() + Duration::from_millis(500);
    while Instant::now() < end {
        if let Ok(Some(Event::HelloV4EndedWithoutAnyFrame { .. })) = tokio::time::timeout(Duration::from_millis(100), r3.events.recv()).await {
            panic!("version 3 must not report a v4 probe");
        }
    }
}

#[tokio::test]
async fn events_apply_back_pressure_and_nothing_is_lost() {
    // Capacity 2 and 200 frames: the link must stop reading, not drop.
    let mut r = rig(&["r1"], 4, 1, fast_timing(), 1 << 20, 2);
    r.client.connect();
    let mut s = r.server().await;
    let _ = s.frame(4).await;
    r.state(LinkState::Connected).await;
    let id = r.id.id.clone();
    let pump = tokio::spawn(async move {
        for i in 0..200u32 {
            s.push(&sealed_send(&id, 4, &i.to_be_bytes())).await;
        }
        s
    });
    tokio::time::sleep(Duration::from_millis(200)).await; // consumer is slow to start
    for i in 0..200u32 {
        match r.next_frame_event().await {
            Incoming::Send { sealed } => assert_eq!(sealed, i.to_be_bytes()),
            o => panic!("{o:?}"),
        }
    }
    let _ = pump.await;
}

// ---------------------------------------------------------------------
// Dial, backoff, outcomes
// ---------------------------------------------------------------------

#[tokio::test]
async fn dial_retries_then_connects_and_the_budget_ends_a_stuck_dial() {
    let mut t = fast_timing();
    t.dial_retries = 4;
    t.dial_retry_delay = Duration::from_millis(30);
    let mut r = rig(&["r1"], 4, 1, t.clone(), 1 << 20, 16);
    r.conn.fail.store(3, Ordering::SeqCst);
    r.client.connect();
    let _s = r.server().await;
    r.state(LinkState::Connected).await;
    assert_eq!(r.conn.stamps.lock().unwrap().len(), 4, "three refusals and the fourth attempt");

    // Budget: a dial that never completes ends in Failed with the Swift wording.
    let mut t2 = fast_timing();
    t2.dial_budget = Duration::from_secs(1);
    let mut r2 = rig(&["r1"], 4, 1, t2, 1 << 20, 16);
    r2.conn.hang.store(true, Ordering::SeqCst);
    r2.client.connect();
    assert_eq!(r2.failed().await, "Couldn't reach this relay within 1s — network might be blocking Tor.");
}

#[tokio::test]
async fn reconnect_backoff_doubles_to_the_ceiling_and_resets_after_a_connection() {
    let mut r = rig(&["r1"], 4, 1, fast_timing(), 1 << 20, 64); // floor 100 ms, ceiling 400 ms
    r.conn.fail.store(1000, Ordering::SeqCst);
    r.client.connect();
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let st: Vec<Instant> = r.conn.stamps.lock().unwrap().clone();
    let gaps: Vec<u128> = st.windows(2).map(|w| w[1].duration_since(w[0]).as_millis()).collect();
    // 100, 200, 400, 400, 400 ...
    assert!(gaps.len() >= 5, "{gaps:?}");
    for (g, want) in gaps.iter().zip([100u128, 200, 400, 400, 400]) {
        assert!(*g >= want - 5 && *g < want + 300, "gap {g} ms, wanted about {want}: {gaps:?}");
    }
    // The first connection that succeeds resets the schedule to the floor.
    r.conn.fail.store(0, Ordering::SeqCst);
    let mut s = r.server().await;
    let _ = s.frame(4).await;
    r.state(LinkState::Connected).await;
    r.conn.stamps.lock().unwrap().clear();
    drop(s);
    let _s2 = r.server().await;
    let st = r.conn.stamps.lock().unwrap().clone();
    assert_eq!(st.len(), 1, "one reconnect, after about the floor");
}

#[tokio::test]
async fn outcomes_not_attempted_timeout_network_error_and_fanout_verdicts() {
    let mut r = rig(&["up", "down"], 4, 1, fast_timing(), 1 << 20, 64);
    r.conn.dead.lock().unwrap().push("down".into());
    r.client.connect();
    let mut s = r.server().await;
    assert_eq!(s.host, "up");
    let _ = s.frame(4).await;
    r.state(LinkState::Connected).await;
    let to = vec![5u8; 33];

    // One relay up, one down: delivered (one acceptance suffices), the dead one is NotAttempted.
    let res = r.client.fanout_send(&to, 1, b"x", 60, &Default::default()).await;
    assert_eq!(res.verdict, SendVerdict::Delivered);
    assert_eq!(res.outcomes[0], ("up".to_string(), RelayOutcome::Ack));
    assert_eq!(res.outcomes[1], ("down".to_string(), RelayOutcome::NotAttempted));
    assert!(matches!(s.frame(4).await, Frame::Send(_)));

    // A device outside what the connection can address: NotAttempted, nothing written.
    let up = r.client.link("up").unwrap().clone();
    assert!(up.can_address(5));
    assert_eq!(up.send_sealed(&to, 6, b"x", 60, &[]).await, RelayOutcome::NotAttempted);
    // An unencodable frame is a hard refusal of the caller's input, not a network problem.
    let huge = vec![0u8; 1024 * 1024];
    assert!(matches!(up.send_sealed(&to, 1, &huge, 60, &[]).await, RelayOutcome::Nack { .. }));

    // TTL is clamped to 7 days before it is written.
    up.send_sealed(&to, 1, b"ttl", u32::MAX, &[]).await;
    match s.frame(4).await {
        Frame::Send(f) => assert_eq!(f.ttl, 7 * 24 * 3600),
        o => panic!("{o:?}"),
    }

    // Nobody connected: Pending (retry later), as the Swift verdict says.
    r.client.disconnect();
    r.state(LinkState::Idle).await;
    let res = r.client.fanout_send(&to, 1, b"x", 60, &Default::default()).await;
    assert!(matches!(res.verdict, SendVerdict::Pending { .. }));

    // Stalled peer: a tiny pipe that nobody reads makes the write wait and the outcome Timeout.
    let mut t = fast_timing();
    t.send_timeout = Duration::from_millis(300);
    let mut r2 = rig(&["slow"], 4, 1, t, 512, 16);
    r2.client.connect();
    let mut s2 = r2.server().await;
    let _ = s2.frame(4).await;
    r2.state(LinkState::Connected).await;
    let l = r2.client.links()[0].clone();
    let out = l.send_sealed(&to, 1, &vec![1u8; 4000], 60, &[]).await;
    assert_eq!(out, RelayOutcome::Timeout);
    // Peer vanishes: the queued frame's writer fails or the connection is gone; never an Ack.
    drop(s2);
    let out = l.send_sealed(&to, 1, b"y", 60, &[]).await;
    assert!(matches!(out, RelayOutcome::NetworkError { .. } | RelayOutcome::NotAttempted | RelayOutcome::Timeout), "{out:?}");
}

#[tokio::test]
async fn hello_version_can_change_for_the_next_connection() {
    let mut r = rig(&["r1"], 4, 1, fast_timing(), 1 << 20, 16);
    r.client.connect();
    let mut s = r.server().await;
    assert!(matches!(s.frame(4).await, Frame::Hello(h) if h.version == 4));
    r.state(LinkState::Connected).await;
    r.client.set_hello_version(3);
    r.client.set_hello_version(9); // ignored
    drop(s);
    let mut s2 = r.server().await;
    assert!(matches!(s2.frame(3).await, Frame::Hello(h) if h.version == 3));
}

#[tokio::test]
async fn config_is_validated() {
    use pizzini_client_core::client::ConfigError;
    let (conn, _rx) = MemConnector::new(1024);
    let id = Identity::new();
    let mk = |peer: Vec<u8>, vk: Vec<u8>, dev: u8, ver: u8, relays: Vec<RelayDescriptor>| {
        Client::new(ClientConfig {
            peer_id: peer,
            verify_key: vk,
            device_id: dev,
            hello_version: ver,
            signer: Arc::new(TestSigner { identity: id.clone(), device: 1, list: vec![] }),
            relays,
            connector: Arc::new(conn.clone()),
            timing: fast_timing(),
            event_capacity: 4,
        })
        .map(|_| ())
        .unwrap_err()
    };
    let r = vec![RelayDescriptor::new("a", "a", 1)];
    assert_eq!(mk(vec![], id.verify_key(), 1, 4, r.clone()), ConfigError::PeerId);
    assert_eq!(mk(vec![1; 65], id.verify_key(), 1, 4, r.clone()), ConfigError::PeerId);
    assert_eq!(mk(id.id.clone(), vec![1; 32], 1, 4, r.clone()), ConfigError::VerifyKey);
    assert_eq!(mk(id.id.clone(), id.verify_key(), 0, 4, r.clone()), ConfigError::Device);
    assert_eq!(mk(id.id.clone(), id.verify_key(), 6, 4, r.clone()), ConfigError::Device);
    // 5 is valid since the post-quantum channel (PROTOCOL 7.14.5), 6 is not.
    assert_eq!(mk(id.id.clone(), id.verify_key(), 1, 6, r.clone()), ConfigError::HelloVersion);
    assert_eq!(mk(id.id.clone(), id.verify_key(), 1, 4, vec![]), ConfigError::NoRelays);
}

// ---------------------------------------------------------------------
// Supervision (docs/ANDROID.md 3.3 point 2)
// ---------------------------------------------------------------------

#[tokio::test]
async fn a_panicking_task_is_restarted_when_panics_unwind() {
    // The test harness always unwinds (cargo ignores `panic = "abort"` for tests),
    // which is what a build with `panic = "unwind"` would do too.
    let counter = Arc::new(AtomicUsize::new(0));
    let c = counter.clone();
    let restarts = run_supervised(
        move |n| {
            let c = c.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                if n < 2 {
                    panic!("injected fault {n}");
                }
            }
        },
        Duration::from_millis(5),
    )
    .await;
    assert_eq!(restarts, 2);
    assert_eq!(counter.load(Ordering::SeqCst), 3);
}
