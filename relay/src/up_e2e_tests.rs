//! UnifiedPush end to end tests (docs/PROTOCOL.md 7.10a, 10.1).
//!
//! These run the real connection handler over loopback TCP with a recipient
//! that registers a UnifiedPush endpoint and a sender whose message arrives
//! while the recipient is offline. The endpoint is served by a local HTTPS
//! server whose certificate is signed by the test CA in
//! `relay/tests/fixtures/up-tls`. Only `UnifiedPushClient::for_tests` trusts
//! that CA and relaxes the address guard (loopback, a non-443 port); a normal
//! build has neither. The guard itself is covered by the tables in
//! `unified_push.rs`.

use super::*;

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Mutex as StdMutex;

use libsignal_protocol::IdentityKeyPair;
use rand::TryRngCore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_rustls::TlsAcceptor;

const TEST_CA: &[u8] = include_bytes!("../tests/fixtures/up-tls/test-ca.crt");
const TEST_LEAF: &[u8] = include_bytes!("../tests/fixtures/up-tls/test-leaf.crt");
const TEST_LEAF_KEY: &[u8] = include_bytes!("../tests/fixtures/up-tls/test-leaf-pkcs8.der");

// ---------------------------------------------------------------------
// Local HTTPS "distributor"
// ---------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Received {
    request_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    raw: Vec<u8>,
}

impl Received {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct PushServer {
    port: u16,
    hits: Arc<StdMutex<Vec<Received>>>,
}

impl PushServer {
    async fn start(status: u16) -> PushServer {
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(TEST_LEAF).collect::<Result<_, _>>().unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_LEAF_KEY.to_vec()));
        let cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(StdMutex::new(Vec::new()));
        let status = Arc::new(AtomicU16::new(status));
        let (h, st) = (hits.clone(), status.clone());
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                let (acceptor, hits, status) = (acceptor.clone(), h.clone(), st.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    let head_end = loop {
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p + 4;
                        }
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let mut lines = head.split("\r\n");
                    let request_line = lines.next().unwrap_or("").to_string();
                    let headers: Vec<(String, String)> = lines
                        .filter(|l| !l.is_empty())
                        .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())))
                        .collect();
                    let want: usize = headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.parse().ok())
                        .unwrap_or(0);
                    while buf.len() < head_end + want {
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let body = buf[head_end..].to_vec();
                    hits.lock().unwrap().push(Received { request_line, headers, body, raw: buf.clone() });
                    let code = status.load(Ordering::SeqCst);
                    let extra = if code == 302 { "Location: /redirected\r\n" } else { "" };
                    let resp = format!("HTTP/1.1 {code} X\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n");
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        PushServer { port, hits }
    }

    fn endpoint(&self, path: &str) -> String {
        format!("https://127.0.0.1:{}{path}", self.port)
    }

    fn hits(&self) -> Vec<Received> {
        self.hits.lock().unwrap().clone()
    }

    fn client(&self, retry_delays: Vec<Duration>) -> UnifiedPushClient {
        UnifiedPushClient::for_tests(self.port, TEST_CA, retry_delays)
    }
}

// ---------------------------------------------------------------------
// In-process relay
// ---------------------------------------------------------------------

struct Harness {
    addr: SocketAddr,
    push_tokens: PushTokens,
    routes: Routes,
    pending: Pending,
    device_auth: DeviceAuth,
    pq_pins: PqPins,
    conns: Arc<ConnRegistry>,
    _dir: tempfile::TempDir,
}

impl Harness {
    async fn start(unified: Option<UnifiedPushClient>) -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path();
        let push_tokens: PushTokens = Arc::new(Mutex::new(PushTokenStore::load_or_create(state_dir).unwrap()));
        let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
        let pending: Pending = Arc::new(Mutex::new(
            PendingStore::load_or_create(
                state_dir,
                MAX_PENDING_PER_PEER,
                MAX_PENDING_TOTAL_FRAMES,
                MAX_PENDING_TOTAL_BYTES,
            )
            .unwrap(),
        ));
        let verify_keys: VerifyKeys = Arc::new(Mutex::new(HashMap::new()));
        let hello_replays: HelloReplays = Arc::new(Mutex::new(HelloReplaySet::default()));
        let send_dedupes: SendDedupes = Arc::new(Mutex::new(HashMap::new()));
        let bundle_req_rate: BundleReqRate =
            Arc::new(Mutex::new(BundleReqRateStore::load_or_create(state_dir, current_hour_bucket()).unwrap()));
        let chain_seed_rate: ChainSeedRate = Arc::new(Mutex::new(HashMap::new()));
        let chain_validators: ChainValidators = Arc::new(Mutex::new(
            chain_validator_store::ChainValidatorStore::load_or_create(state_dir, CHAIN_VALIDATOR_IDLE_TTL).unwrap(),
        ));
        let device_auth: DeviceAuth =
            Arc::new(Mutex::new(device_auth_store::DeviceAuthStore::load_or_create(state_dir).unwrap()));
        let pq_pins: PqPins = Arc::new(Mutex::new(pq_pin_store::PqPinStore::in_memory()));
        let channel = Arc::new(ChannelConfig { keys: Vec::new(), require: false });
        let senders = PushSenders { apns: None, unified: unified.map(Arc::new), jitter_max: Duration::ZERO, stats: Arc::default() };
        let push_gate = PushGate::new(MAX_INFLIGHT_PUSH);
        let status = Arc::new(RelayStatus::capture().unwrap());

        let out_pool = OutPool::new(out_queue::OutLimits::from_env());
        let conns = crate::conn_registry::ConnRegistry::new(crate::conn_registry::ConnLimits::new(4096));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (r, pt) = (routes.clone(), push_tokens.clone());
        let pending_handle = pending.clone();
        let device_auth_handle = device_auth.clone();
        let (pq_pins_handle, conns_handle) = (pq_pins.clone(), conns.clone());
        tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else { return };
                let args = (
                    r.clone(),
                    pt.clone(),
                    pending.clone(),
                    verify_keys.clone(),
                    chain_validators.clone(),
                    hello_replays.clone(),
                    bundle_req_rate.clone(),
                    chain_seed_rate.clone(),
                    send_dedupes.clone(),
                    device_auth.clone(),
                    pq_pins.clone(),
                    channel.clone(),
                    senders.clone(),
                    push_gate.clone(),
                    status.clone(),
                    out_pool.clone(),
                    conns.clone(),
                );
                let admitted = args.16.admit_unbound();
                tokio::spawn(async move {
                    let _ = handle_connection(
                        stream, args.0, args.1, args.2, args.3, args.4, args.5, args.6, args.7, args.8, args.9, args.10,
                        args.11, args.12, args.13, args.14, args.15, args.16, admitted, false, peer,
                    )
                    .await;
                });
            }
        });
        Harness { addr, push_tokens, routes, pending: pending_handle, device_auth: device_auth_handle, pq_pins: pq_pins_handle, conns: conns_handle, _dir: dir }
    }

    async fn connect(&self, who: &Who) -> Conn {
        let mut c = Conn { s: TcpStream::connect(self.addr).await.unwrap() };
        c.send(&who.hello_v3()).await;
        c
    }

    async fn registered(&self, who: &Who) -> Option<PushTarget> {
        self.push_tokens.lock().await.get_target(&devices::store_key(&who.id, 1))
    }

    async fn wait_offline(&self) {
        eventually(|| async { self.routes.lock().await.is_empty() }).await;
    }
}

async fn eventually<F, Fut>(mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..100 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("condition not reached in time");
}

struct Who {
    id: Vec<u8>,
    kp: IdentityKeyPair,
}

impl Who {
    fn new() -> Who {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let kp = IdentityKeyPair::generate(&mut rng);
        Who { id: kp.identity_key().serialize().to_vec(), kp }
    }

    fn hello_v3(&self) -> Vec<u8> {
        let vk = [7u8; 33];
        let nonce: [u8; HELLO_NONCE_LEN] = rand::random();
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let payload = build_hello_signing_payload(&self.id, &vk, ts, &nonce);
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let sig = self.kp.private_key().calculate_signature(&payload, &mut rng).unwrap();
        let mut f = vec![FRAME_TYPE_HELLO, 3];
        blob(&mut f, &self.id);
        blob(&mut f, &vk);
        f.extend_from_slice(&ts.to_be_bytes());
        blob(&mut f, &nonce);
        blob(&mut f, &sig);
        f
    }
}

fn blob(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    out.extend_from_slice(b);
}

struct Chain {
    id: [u8; 16],
    positions: Vec<[u8; 32]>,
    length: u32,
}

impl Chain {
    fn new(tag: u8, length: u32) -> Chain {
        let mut positions = vec![[tag; 32]];
        for _ in 0..length {
            let last = *positions.last().unwrap();
            positions.push(*blake3::hash(&last).as_bytes());
        }
        Chain { id: [tag; 16], positions, length }
    }

    fn register_frame(&self) -> Vec<u8> {
        let mut f = vec![FRAME_TYPE_REGISTER_CHAIN];
        f.extend_from_slice(&self.id);
        f.extend_from_slice(&self.positions[self.length as usize]);
        f.extend_from_slice(&self.length.to_be_bytes());
        f
    }

    fn token(&self, i: u32) -> Vec<u8> {
        let mut t = Vec::with_capacity(52);
        t.extend_from_slice(&self.id);
        t.extend_from_slice(&i.to_be_bytes());
        t.extend_from_slice(&self.positions[(self.length - i) as usize]);
        t
    }
}

fn send_frame(to: &[u8], token: &[u8], sealed: &[u8]) -> Vec<u8> {
    let mut f = vec![FRAME_TYPE_SEND];
    blob(&mut f, to);
    f.extend_from_slice(&3600u32.to_be_bytes());
    blob(&mut f, token);
    f.extend_from_slice(sealed);
    f
}

fn register_unified(url: &str) -> Vec<u8> {
    let mut f = vec![FRAME_TYPE_REGISTER_PUSH];
    blob(&mut f, url.as_bytes());
    f.push(PUSH_KIND_UNIFIED_PUSH);
    f
}

fn register_apns(token: &[u8]) -> Vec<u8> {
    let mut f = vec![FRAME_TYPE_REGISTER_PUSH];
    blob(&mut f, token);
    f
}

struct Conn {
    s: TcpStream,
}

impl Conn {
    async fn send(&mut self, payload: &[u8]) {
        let mut buf = (payload.len() as u32).to_be_bytes().to_vec();
        buf.extend_from_slice(payload);
        self.s.write_all(&buf).await.unwrap();
    }

    /// The relay handles one connection's frames in order: the answer to a
    /// STATUS_REQUEST proves everything sent before it has been processed.
    async fn barrier(&mut self) {
        self.send(&[FRAME_TYPE_STATUS_REQUEST]).await;
        loop {
            let mut len = [0u8; 4];
            tokio::time::timeout(Duration::from_secs(5), self.s.read_exact(&mut len)).await.unwrap().unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            self.s.read_exact(&mut body).await.unwrap();
            if body[0] == FRAME_TYPE_STATUS_RESPONSE {
                return;
            }
        }
    }
}

const UP_PATH: &str = "/up/AbCdEf1234?up=1";

/// Recipient registers `endpoint` (and a hash chain so it can be addressed),
/// then goes offline.
async fn offline_recipient_with_endpoint(h: &Harness, endpoint: &str) -> (Who, Chain) {
    let b = Who::new();
    let chain = Chain::new(0xB1, 32);
    let mut cb = h.connect(&b).await;
    cb.send(&chain.register_frame()).await;
    cb.send(&register_unified(endpoint)).await;
    cb.barrier().await;
    drop(cb);
    h.wait_offline().await;
    (b, chain)
}

#[tokio::test]
async fn offline_message_triggers_exactly_one_content_free_post() {
    let server = PushServer::start(201).await;
    let h = Harness::start(Some(server.client(vec![]))).await;
    let (b, chain) = offline_recipient_with_endpoint(&h, &server.endpoint(UP_PATH)).await;
    assert_eq!(
        h.registered(&b).await,
        Some(PushTarget::UnifiedPush(server.endpoint(UP_PATH))),
        "stored normalised"
    );

    let a = Who::new();
    let mut ca = h.connect(&a).await;
    ca.send(&send_frame(&b.id, &chain.token(1), b"sealed bytes that must never reach the distributor")).await;
    ca.barrier().await;
    eventually(|| async { !server.hits().is_empty() }).await;
    // Nothing more arrives for this one message.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let hits = server.hits();
    assert_eq!(hits.len(), 1, "exactly one POST");
    let r = &hits[0];
    assert!(r.request_line.starts_with(&format!("POST {UP_PATH} HTTP/1.1")), "{}", r.request_line);
    assert_eq!(r.body, b"wake", "constant body");
    assert_eq!(r.header("content-length"), Some("4"));
    assert_eq!(r.header("ttl"), Some("300"));
    assert_eq!(r.header("urgency"), Some("high"));
    assert_eq!(r.header("content-type"), Some("application/octet-stream"));
    for forbidden in ["user-agent", "authorization", "cookie", "referer", "x-forwarded-for"] {
        assert_eq!(r.header(forbidden), None, "{forbidden} must not be sent");
    }
    // The wire bytes carry neither identity nor the message.
    let raw = String::from_utf8_lossy(&r.raw).to_string();
    assert!(!raw.contains("sealed bytes"));
    for id in [&a.id, &b.id] {
        assert!(!r.raw.windows(id.len()).any(|w| w == id.as_slice()), "peer id on the wire");
    }
    assert!(!raw.contains(&hex(&a.id[..4])) && !raw.contains(&hex(&b.id[..4])));
    // The registration survives a delivered wake-up.
    assert!(h.registered(&b).await.is_some());
}

/// A frame the offline queue has no room for is neither announced to the
/// recipient (nothing is there to fetch) nor remembered as accepted: the
/// sender's retry of the very same ciphertext is taken afresh.
#[tokio::test]
async fn a_frame_the_offline_queue_refused_gets_no_wake_up_and_no_dedupe_entry() {
    let server = PushServer::start(201).await;
    let h = Harness::start(Some(server.client(vec![]))).await;
    let (b, chain) = offline_recipient_with_endpoint(&h, &server.endpoint(UP_PATH)).await;
    let recipient_key = devices::store_key(&b.id, 1);

    // A queue that cannot hold the frame refuses it.
    h.pending.lock().await.set_queue_bytes(100);
    let a = Who::new();
    let mut ca = h.connect(&a).await;
    let sealed = vec![0x42u8; 400];
    ca.send(&send_frame(&b.id, &chain.token(1), &sealed)).await;
    ca.barrier().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(server.hits().is_empty(), "no wake-up for a frame that is not queued");
    assert!(!h.pending.lock().await.has_queue(&recipient_key));

    // Room again: the same ciphertext (a retry, with the next token) is queued
    // and announced, not dropped as a duplicate of the refused one.
    h.pending.lock().await.set_queue_bytes(1 << 20);
    ca.send(&send_frame(&b.id, &chain.token(2), &sealed)).await;
    ca.barrier().await;
    eventually(|| async { server.hits().len() == 1 }).await;
    assert!(h.pending.lock().await.has_queue(&recipient_key));

    // And now that it is stored, one more retry is a duplicate.
    ca.send(&send_frame(&b.id, &chain.token(3), &sealed)).await;
    ca.barrier().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(server.hits().len(), 1);
}

#[tokio::test]
async fn gone_endpoints_drop_the_registration() {
    for status in [404u16, 410] {
        let server = PushServer::start(status).await;
        let h = Harness::start(Some(server.client(vec![Duration::from_millis(20), Duration::from_millis(20)]))).await;
        let (b, chain) = offline_recipient_with_endpoint(&h, &server.endpoint(UP_PATH)).await;
        let mut ca = h.connect(&Who::new()).await;
        ca.send(&send_frame(&b.id, &chain.token(1), b"x")).await;
        ca.barrier().await;
        eventually(|| async { h.registered(&b).await.is_none() }).await;
        assert_eq!(server.hits().len(), 1, "{status} is final, no retry");
    }
}

#[tokio::test]
async fn transient_errors_are_retried_then_kept_and_other_answers_are_final() {
    // 503: three attempts in total, registration kept.
    let server = PushServer::start(503).await;
    let h = Harness::start(Some(server.client(vec![Duration::from_millis(30), Duration::from_millis(30)]))).await;
    let (b, chain) = offline_recipient_with_endpoint(&h, &server.endpoint(UP_PATH)).await;
    let mut ca = h.connect(&Who::new()).await;
    ca.send(&send_frame(&b.id, &chain.token(1), b"x")).await;
    eventually(|| async { server.hits().len() == 3 }).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(server.hits().len(), 3);
    assert!(h.registered(&b).await.is_some());

    // 400: final, one attempt, kept.
    // 302: a redirect is never followed, one attempt, kept.
    for status in [400u16, 302] {
        let server = PushServer::start(status).await;
        let h = Harness::start(Some(server.client(vec![Duration::from_millis(30)]))).await;
        let (b, chain) = offline_recipient_with_endpoint(&h, &server.endpoint(UP_PATH)).await;
        let mut ca = h.connect(&Who::new()).await;
        ca.send(&send_frame(&b.id, &chain.token(1), b"x")).await;
        eventually(|| async { !server.hits().is_empty() }).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(server.hits().len(), 1, "status {status}");
        assert!(h.registered(&b).await.is_some());
    }
}

#[tokio::test]
async fn a_newer_endpoint_survives_a_gone_answer_for_the_older_one() {
    let server = PushServer::start(410).await;
    let client = server.client(vec![]);
    let h = Harness::start(Some(client)).await;
    let (b, chain) = offline_recipient_with_endpoint(&h, &server.endpoint("/old")).await;
    // The old endpoint answers 410 slowly relative to a re-registration is hard
    // to stage; check the rule the task relies on directly.
    let key = devices::store_key(&b.id, 1);
    {
        let mut store = h.push_tokens.lock().await;
        store.insert_unified_push(key.clone(), server.endpoint("/new")).unwrap();
        assert!(!store.remove_unified_push_if(&key, &server.endpoint("/old")));
    }
    let mut ca = h.connect(&Who::new()).await;
    ca.send(&send_frame(&b.id, &chain.token(1), b"x")).await;
    eventually(|| async { h.registered(&b).await.is_none() }).await;
    assert!(server.hits()[0].request_line.contains("/new"));
}

#[tokio::test]
async fn untrusted_certificate_is_a_failure_not_a_delivery() {
    // A production-trust client (no test CA) must refuse the test server's
    // certificate even though the guard is relaxed to reach loopback.
    let server = PushServer::start(201).await;
    let mut c = UnifiedPushClient::for_tests(server.port, TEST_CA, vec![]);
    // Replace the roots with none: only the built-in public roots remain.
    c = c.without_test_roots();
    let out = c.send_wakeup(&server.endpoint("/x")).await;
    assert!(matches!(out, unified_push::WakeOutcome::Failed(_)), "{out:?}");
    assert!(server.hits().is_empty());
}

#[tokio::test]
async fn private_and_malformed_endpoints_are_refused_at_registration() {
    // Production policy: the guard is the real one.
    let h = Harness::start(Some(UnifiedPushClient::new())).await;
    let b = Who::new();
    let mut cb = h.connect(&b).await;
    for url in [
        "https://127.0.0.1/up",
        "https://localhost/up",
        "http://ntfy.example.org/up",
        "https://ntfy.example.org:8443/up",
        "https://user:pw@ntfy.example.org/up",
        "https://169.254.169.254/latest",
        "https://[::ffff:10.0.0.1]/x",
    ] {
        cb.send(&register_unified(url)).await;
        cb.barrier().await;
        assert_eq!(h.registered(&b).await, None, "{url}");
    }
    // A good one is accepted.
    cb.send(&register_unified("https://ntfy.example.org/upAbC")).await;
    cb.barrier().await;
    assert_eq!(
        h.registered(&b).await,
        Some(PushTarget::UnifiedPush("https://ntfy.example.org/upAbC".into()))
    );
}

/// Every connection of this harness is a new identity (HELLO v3). A flood of
/// them, each with a registration of its own, cannot grow the table past its
/// limit and cannot take the registrations of established identities.
#[tokio::test]
async fn a_flood_of_new_identities_cannot_grow_or_empty_the_push_table() {
    let h = Harness::start(Some(UnifiedPushClient::new())).await;
    h.push_tokens.lock().await.set_max_entries(20);
    let old: Vec<Who> = (0..3).map(|_| Who::new()).collect();
    {
        let mut store = h.push_tokens.lock().await;
        for (i, w) in old.iter().enumerate() {
            store
                .insert_unified_push(devices::store_key(&w.id, 1), format!("https://ntfy.example.org/old{i}"))
                .unwrap();
        }
    }
    let mut conns = Vec::new();
    for i in 0..60 {
        let w = Who::new();
        let mut c = h.connect(&w).await;
        c.send(&register_unified(&format!("https://ntfy.example.org/flood{i}"))).await;
        c.barrier().await;
        conns.push(c);
        assert!(h.push_tokens.lock().await.len() <= 20);
    }
    let store = h.push_tokens.lock().await;
    assert_eq!(store.len(), 20);
    assert!(store.evicted() > 0);
    for w in &old {
        assert!(store.get_target(&devices::store_key(&w.id, 1)).is_some(), "an established registration stays");
    }
}

/// Once the table holds nothing but established registrations, a new identity
/// is not registered, and the connection is not harmed by it.
#[tokio::test]
async fn a_new_identity_finds_no_room_in_a_table_of_established_ones() {
    let h = Harness::start(Some(UnifiedPushClient::new())).await;
    h.push_tokens.lock().await.set_max_entries(5);
    {
        let mut store = h.push_tokens.lock().await;
        for i in 0..5u8 {
            store
                .insert_unified_push(devices::store_key(&[0x60 + i; 33], 1), format!("https://ntfy.example.org/old{i}"))
                .unwrap();
        }
    }
    let b = Who::new();
    let mut cb = h.connect(&b).await;
    cb.send(&register_unified("https://ntfy.example.org/new")).await;
    cb.barrier().await;
    assert_eq!(h.registered(&b).await, None);
    assert_eq!(h.push_tokens.lock().await.len(), 5);
    assert_eq!(h.push_tokens.lock().await.refused(), 1);
}

/// A connection is charged to the outbound budget by the standing of its
/// identity: an established one to the whole budget, a new one to the quarter
/// reserved for new identities, so a crowd of new ones cannot take the room of
/// the others.
#[tokio::test]
async fn a_connection_is_charged_to_the_outbound_budget_by_its_standing() {
    let h = Harness::start(None).await;
    let (old_hand, newcomer) = (Who::new(), Who::new());
    h.device_auth.lock().await.insert_established(&old_hand.id);
    let mut co = h.connect(&old_hand).await;
    let mut cn = h.connect(&newcomer).await;
    co.barrier().await;
    cn.barrier().await;
    let routes = h.routes.lock().await;
    let tier_of = |who: &Who| routes.get(&devices::store_key(&who.id, 1)).expect("route").out.tier();
    assert_eq!(tier_of(&old_hand), Tier::Established);
    assert_eq!(tier_of(&newcomer), Tier::New);
}

/// One connection lands a burst of registrations and then only one every ten
/// seconds: the later ones are dropped, the earlier registration stays.
#[tokio::test]
async fn a_connection_cannot_register_faster_than_its_budget() {
    let h = Harness::start(Some(UnifiedPushClient::new())).await;
    let b = Who::new();
    let mut cb = h.connect(&b).await;
    for i in 0..14 {
        cb.send(&register_unified(&format!("https://ntfy.example.org/up{i}"))).await;
    }
    cb.barrier().await;
    assert_eq!(
        h.registered(&b).await,
        Some(PushTarget::UnifiedPush("https://ntfy.example.org/up7".into())),
        "the eighth registration is the last one this connection could make"
    );
    // The connection is still in good order.
    cb.barrier().await;
}

#[tokio::test]
async fn legacy_apns_frames_and_deregister_variants() {
    let h = Harness::start(Some(UnifiedPushClient::new())).await;
    let b = Who::new();
    let mut cb = h.connect(&b).await;
    let token: Vec<u8> = (1..=32).collect();
    // Legacy layout, byte for byte as an iOS client sends it.
    cb.send(&register_apns(&token)).await;
    cb.barrier().await;
    assert_eq!(h.registered(&b).await, Some(PushTarget::Apns(token.clone())));
    // DEREGISTER of the other kind leaves it.
    cb.send(&[FRAME_TYPE_DEREGISTER_PUSH, PUSH_KIND_UNIFIED_PUSH]).await;
    cb.barrier().await;
    assert_eq!(h.registered(&b).await, Some(PushTarget::Apns(token.clone())));
    // Unknown kind and trailing bytes are dropped.
    cb.send(&[FRAME_TYPE_DEREGISTER_PUSH, 9]).await;
    cb.send(&[FRAME_TYPE_DEREGISTER_PUSH, 1, 1]).await;
    cb.barrier().await;
    assert_eq!(h.registered(&b).await, Some(PushTarget::Apns(token.clone())));
    // Same kind removes; the one byte layout removes whatever is there.
    cb.send(&[FRAME_TYPE_DEREGISTER_PUSH, PUSH_KIND_APNS]).await;
    cb.barrier().await;
    assert_eq!(h.registered(&b).await, None);
    cb.send(&register_unified("https://ntfy.example.org/upAbC")).await;
    cb.send(&[FRAME_TYPE_DEREGISTER_PUSH]).await;
    cb.barrier().await;
    assert_eq!(h.registered(&b).await, None);
    // Registering the other kind replaces.
    cb.send(&register_apns(&token)).await;
    cb.send(&register_unified("https://ntfy.example.org/upAbC")).await;
    cb.barrier().await;
    assert_eq!(
        h.registered(&b).await,
        Some(PushTarget::UnifiedPush("https://ntfy.example.org/upAbC".into()))
    );
}

#[tokio::test]
async fn a_relay_with_unified_push_off_refuses_the_registration() {
    let h = Harness::start(None).await;
    let b = Who::new();
    let mut cb = h.connect(&b).await;
    cb.send(&register_unified("https://ntfy.example.org/upAbC")).await;
    cb.barrier().await;
    assert_eq!(h.registered(&b).await, None);
}

// ---------------------------------------------------------------------
// Codec of the relay side
// ---------------------------------------------------------------------

#[test]
fn register_push_parse_table() {
    let up = UnifiedPushClient::new();
    let token: Vec<u8> = (1..=32).collect();
    let mut legacy = Vec::new();
    blob(&mut legacy, &token);
    // Legacy layout and its explicit kind 1 form.
    assert_eq!(parse_register_push(&legacy, Some(&up)).unwrap(), PushRegistration::Apns(token.clone()));
    assert_eq!(parse_register_push(&legacy, None).unwrap(), PushRegistration::Apns(token.clone()));
    let mut explicit = legacy.clone();
    explicit.push(PUSH_KIND_APNS);
    assert_eq!(parse_register_push(&explicit, Some(&up)).unwrap(), PushRegistration::Apns(token.clone()));
    // Legacy validation is unchanged.
    for bad in [vec![0u8; 32], vec![7u8; 32], vec![1u8; 15], (0..65).collect::<Vec<u8>>(), vec![]] {
        let mut f = Vec::new();
        blob(&mut f, &bad);
        assert!(parse_register_push(&f, Some(&up)).is_err());
    }
    // Trailing bytes after the kind, an unknown kind (FCM 2 is reserved) and a
    // truncated body.
    let mut trailing = explicit.clone();
    trailing.push(0);
    assert!(parse_register_push(&trailing, Some(&up)).is_err());
    for kind in [0u8, 2, 4, 255] {
        let mut f = legacy.clone();
        f.push(kind);
        assert!(parse_register_push(&f, Some(&up)).is_err(), "kind {kind}");
    }
    assert!(parse_register_push(&legacy[..legacy.len() - 1], Some(&up)).is_err());
    // UnifiedPush: normalised, bounded, UTF-8 checked, and off without a sender.
    let mut f = Vec::new();
    blob(&mut f, b"HTTPS://Ntfy.Example.ORG:443/up?x=1");
    f.push(PUSH_KIND_UNIFIED_PUSH);
    assert_eq!(
        parse_register_push(&f, Some(&up)).unwrap(),
        PushRegistration::UnifiedPush("https://ntfy.example.org/up?x=1".into())
    );
    assert!(parse_register_push(&f, None).is_err());
    let mut f = Vec::new();
    blob(&mut f, &[0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5, 0xf4]);
    f.push(PUSH_KIND_UNIFIED_PUSH);
    assert!(parse_register_push(&f, Some(&up)).is_err());
    let mut f = Vec::new();
    blob(&mut f, format!("https://ntfy.example.org/{}", "a".repeat(600)).as_bytes());
    f.push(PUSH_KIND_UNIFIED_PUSH);
    assert!(parse_register_push(&f, Some(&up)).is_err());
}

#[test]
fn register_push_parser_never_panics() {
    let up = UnifiedPushClient::new();
    let mut seed = 0x9e37_79b9u32;
    for _ in 0..5000 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let n = (seed >> 24) as usize % 80;
        let body: Vec<u8> = (0..n)
            .map(|_| {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                (seed >> 24) as u8
            })
            .collect();
        let _ = parse_register_push(&body, Some(&up));
        let _ = parse_register_push(&body, None);
    }
}

// ---------------------------------------------------------------------
// Budget of wake-ups per push target
// ---------------------------------------------------------------------

/// A push store with one registration, a gate and a sender whose wake-ups
/// stay in flight for long (large jitter), so nothing reaches the server and
/// the coalescing per recipient stays in effect while the test looks.
async fn gate_fixture(url: &str) -> (PushTokens, PushSenders, Arc<PushGate>, Vec<u8>, PushServer, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let server = PushServer::start(201).await;
    let push_tokens: PushTokens = Arc::new(Mutex::new(PushTokenStore::load_or_create(dir.path()).unwrap()));
    let recipient = devices::store_key(&Who::new().id, 1);
    push_tokens.lock().await.insert_unified_push(recipient.clone(), url.to_string()).unwrap();
    let senders = PushSenders {
        apns: None,
        unified: Some(Arc::new(server.client(vec![]))),
        jitter_max: Duration::from_secs(3600),
        stats: Arc::default(),
    };
    (push_tokens, senders, PushGate::new(MAX_INFLIGHT_PUSH), recipient, server, dir)
}

const CHAIN_A: [u8; 16] = [0xA1; 16];
const CHAIN_B: [u8; 16] = [0xB2; 16];

fn target_of(url: &str) -> PushTarget {
    PushTarget::UnifiedPush(url.to_string())
}

/// A burst of messages for one device is coalesced into one wake-up; the
/// coalesced ones must not use up the budget of the target, or the next real
/// wake-up of the same minute would be skipped.
#[tokio::test]
async fn coalesced_messages_do_not_spend_the_target_budget() {
    let url = "https://ntfy.example.org/budget-burst";
    let (tokens, senders, gate, recipient, _server, _dir) = gate_fixture(url).await;
    for _ in 0..25 {
        maybe_send_push(&recipient, &CHAIN_A, &tokens, &senders, &gate).await;
    }
    assert_eq!(gate.in_flight_len(), 1, "one wake-up in flight, the rest coalesced");
    let now = std::time::Instant::now();
    // One unit went to the wake-up above; nine are left, the tenth refused.
    for i in 0..9 {
        assert!(gate.allow_target(&target_of(url), now), "unit {i} left over");
    }
    assert!(!gate.allow_target(&target_of(url), now), "the budget is 10, not more and not less");
}

/// A wake-up the budget turns away gives its admission back and leaves the
/// message queued; it does not leave the recipient marked as in flight.
#[tokio::test]
async fn a_wakeup_over_the_target_budget_releases_its_admission() {
    let url = "https://ntfy.example.org/budget-spent";
    let (tokens, senders, gate, recipient, server, _dir) = gate_fixture(url).await;
    let now = std::time::Instant::now();
    for _ in 0..wake_limit::WAKES_PER_WINDOW {
        assert!(gate.allow_target(&target_of(url), now));
    }
    let permits = gate.available_permits();
    maybe_send_push(&recipient, &CHAIN_A, &tokens, &senders, &gate).await;
    assert_eq!(gate.in_flight_len(), 0, "the recipient is not left in flight");
    assert_eq!(gate.available_permits(), permits, "the place in the ceiling is free again");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(server.hits().is_empty());
}

/// The same target registered under three identities is woken at most ten
/// times a minute in all, however much offline traffic the three receive.
#[tokio::test]
async fn one_target_under_three_identities_gets_at_most_ten_wakeups() {
    let server = PushServer::start(201).await;
    let h = Harness::start(Some(server.client(vec![]))).await;
    let endpoint = server.endpoint(UP_PATH);
    let mut targets = Vec::new();
    for tag in [0xC1u8, 0xC2, 0xC3] {
        let w = Who::new();
        let chain = Chain::new(tag, 32);
        let mut c = h.connect(&w).await;
        c.send(&chain.register_frame()).await;
        c.send(&register_unified(&endpoint)).await;
        c.barrier().await;
        drop(c);
        targets.push((w, chain));
    }
    h.wait_offline().await;
    let a = Who::new();
    let mut ca = h.connect(&a).await;
    for i in 1..=10u32 {
        for (n, (w, chain)) in targets.iter().enumerate() {
            let sealed = vec![(i as u8) ^ (n as u8 * 16); 64 + n];
            ca.send(&send_frame(&w.id, &chain.token(i), &sealed)).await;
            // Let each wake-up finish before the next message, so the
            // coalescing per recipient does not hide the budget.
            ca.barrier().await;
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(800)).await;
    let n = server.hits().len();
    assert!(n >= 2, "wake-ups do go out ({n})");
    assert!(n <= 10, "at most 10 wake-ups for one target in a window, got {n}");
}

// ---------------------------------------------------------------------
// Time limits per chain and per recipient, and the catch-up wake-up
// ---------------------------------------------------------------------

/// Like `gate_fixture`, but the wake-ups go out at once (no jitter), so that
/// they reach the server and finish, and the gate is the caller's.
async fn quick_fixture(
    path: &str,
    buckets: wake_buckets::WakeBuckets,
) -> (PushTokens, PushSenders, Arc<PushGate>, Vec<u8>, PushServer, tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let server = PushServer::start(201).await;
    let url = server.endpoint(path);
    let push_tokens: PushTokens = Arc::new(Mutex::new(PushTokenStore::load_or_create(dir.path()).unwrap()));
    let recipient = devices::store_key(&Who::new().id, 1);
    push_tokens.lock().await.insert_unified_push(recipient.clone(), url.clone()).unwrap();
    let senders =
        PushSenders { apns: None, unified: Some(Arc::new(server.client(vec![]))), jitter_max: Duration::ZERO, stats: Arc::default() };
    (push_tokens, senders, PushGate::with_buckets(MAX_INFLIGHT_PUSH, buckets), recipient, server, dir, url)
}

/// Waits until no wake-up of the gate is in flight, so that the next call is
/// not coalesced.
async fn quiet(gate: &Arc<PushGate>) {
    eventually(|| async { gate.in_flight_len() == 0 }).await;
}

fn buckets(chain_burst: u64, chain_ms: u64, recipient_burst: u64, recipient_ms: u64) -> wake_buckets::WakeBuckets {
    wake_buckets::WakeBuckets::with_params(
        chain_burst,
        Duration::from_millis(chain_ms),
        recipient_burst,
        Duration::from_millis(recipient_ms),
        1000,
    )
}

/// A chain that has used its burst wakes the device no more; another chain
/// of the same recipient still does.
#[tokio::test]
async fn a_chain_over_its_limit_wakes_nothing_while_another_chain_does() {
    let (tokens, senders, gate, recipient, server, _dir, _url) = quick_fixture("/chain-limit", buckets(2, 600_000, 40, 600_000)).await;
    for _ in 0..2 {
        assert_eq!(maybe_send_push(&recipient, &CHAIN_A, &tokens, &senders, &gate).await, WakeOutcome::Started);
        quiet(&gate).await;
    }
    assert_eq!(maybe_send_push(&recipient, &CHAIN_A, &tokens, &senders, &gate).await, WakeOutcome::Limited(PushKind::UnifiedPush));
    assert_eq!(gate.in_flight_len(), 0, "a refused wake-up does not stay in flight");
    assert_eq!(maybe_send_push(&recipient, &CHAIN_B, &tokens, &senders, &gate).await, WakeOutcome::Started);
    quiet(&gate).await;
    assert_eq!(server.hits().len(), 3);
}

/// Many chains of one recipient share its bucket.
#[tokio::test]
async fn the_recipient_bucket_holds_however_many_chains_there_are() {
    let (tokens, senders, gate, recipient, server, _dir, _url) = quick_fixture("/recipient-limit", buckets(10, 600_000, 3, 600_000)).await;
    for n in 0..3u8 {
        assert_eq!(maybe_send_push(&recipient, &[n; 16], &tokens, &senders, &gate).await, WakeOutcome::Started);
        quiet(&gate).await;
    }
    assert_eq!(maybe_send_push(&recipient, &[9; 16], &tokens, &senders, &gate).await, WakeOutcome::Limited(PushKind::UnifiedPush));
    assert_eq!(server.hits().len(), 3);
}

/// Coalesced messages use no time limit: only the wake-up that starts counts.
#[tokio::test]
async fn coalesced_messages_do_not_spend_the_time_limits() {
    let url = "https://ntfy.example.org/limit-burst";
    let (tokens, senders, _g, recipient, _server, _dir) = gate_fixture(url).await;
    let gate = PushGate::with_buckets(MAX_INFLIGHT_PUSH, buckets(2, 600_000, 40, 600_000));
    assert_eq!(maybe_send_push(&recipient, &CHAIN_A, &tokens, &senders, &gate).await, WakeOutcome::Started);
    for _ in 0..25 {
        assert_eq!(maybe_send_push(&recipient, &CHAIN_A, &tokens, &senders, &gate).await, WakeOutcome::Skipped);
    }
    // One unit used of two: one more wake-up is still possible later.
    let now = std::time::Instant::now();
    assert_eq!(gate.take_buckets(&recipient, &CHAIN_A, now), wake_buckets::Take::Granted);
    assert_eq!(gate.take_buckets(&recipient, &CHAIN_A, now), wake_buckets::Take::ChainEmpty);
}

/// The stricter of the limit per target and the time limits decides, and a
/// wake-up refused by the time limits leaves the budget of the target alone.
#[tokio::test]
async fn the_stricter_of_target_budget_and_time_limits_decides() {
    let (tokens, senders, gate, recipient, server, _dir, _url) = quick_fixture("/both-limits", buckets(100, 600_000, 100, 600_000)).await;
    for i in 0..10 {
        assert_eq!(
            maybe_send_push(&recipient, &[i; 16], &tokens, &senders, &gate).await,
            WakeOutcome::Started,
            "wake-up {i}"
        );
        quiet(&gate).await;
    }
    assert_eq!(maybe_send_push(&recipient, &[99; 16], &tokens, &senders, &gate).await, WakeOutcome::Skipped);
    assert_eq!(server.hits().len(), 10);

    // Target budget wide, chain limit tight: the chain limit stops it and the
    // refused wake-ups cost the target nothing.
    let (tokens, senders, gate, recipient, server, _dir, url2) =
        quick_fixture("/both-limits-2", buckets(1, 600_000, 100, 600_000)).await;
    assert_eq!(maybe_send_push(&recipient, &CHAIN_A, &tokens, &senders, &gate).await, WakeOutcome::Started);
    quiet(&gate).await;
    for _ in 0..30 {
        assert_eq!(maybe_send_push(&recipient, &CHAIN_A, &tokens, &senders, &gate).await, WakeOutcome::Limited(PushKind::UnifiedPush));
    }
    let now = std::time::Instant::now();
    for i in 0..9 {
        assert!(gate.allow_target(&target_of(&url2), now), "unit {i} of the target is still there");
    }
    assert!(!gate.allow_target(&target_of(&url2), now));
    assert_eq!(server.hits().len(), 1);
}

fn queued_frame() -> PendingFrame {
    PendingFrame::new(vec![7u8; 40], encrypted_file::unix_now() + 3600)
}

struct Offline {
    routes: Routes,
    pending: Pending,
    _dir: tempfile::TempDir,
}

/// A routing table without the recipient and a queue that holds a frame for
/// it (or none).
fn offline(recipient: &[u8], queued: bool) -> Offline {
    let dir = tempfile::tempdir().unwrap();
    let mut store =
        PendingStore::load_or_create(dir.path(), MAX_PENDING_PER_PEER, MAX_PENDING_TOTAL_FRAMES, MAX_PENDING_TOTAL_BYTES)
            .unwrap();
    if queued {
        store
            .enqueue(recipient.to_vec(), queued_frame(), pending_store::Origin::Chain([1; 16]), Tier::Established)
            .unwrap();
    }
    Offline { routes: Arc::new(Mutex::new(HashMap::new())), pending: Arc::new(Mutex::new(store)), _dir: dir }
}

/// Put one message of a series out of reach of the limit and the last
/// message still gets its wake-up, once, when the limit has refilled.
#[tokio::test]
async fn a_held_back_wakeup_is_made_up_for_exactly_once() {
    let (tokens, senders, gate, recipient, server, _dir, _url) = quick_fixture("/owed", buckets(1, 300, 40, 600_000)).await;
    let off = offline(&recipient, true);
    assert_eq!(maybe_send_push(&recipient, &CHAIN_A, &tokens, &senders, &gate).await, WakeOutcome::Started);
    quiet(&gate).await;
    assert_eq!(server.hits().len(), 1);

    // Held back by the chain limit: owed one wake-up. Five more messages in
    // the meantime owe nothing more: one task per recipient.
    for _ in 0..5 {
        if maybe_send_push(&recipient, &CHAIN_A, &tokens, &senders, &gate).await == WakeOutcome::Limited(PushKind::UnifiedPush) {
            defer_wake(&recipient, CHAIN_A, PushKind::UnifiedPush, &tokens, &senders, &gate, &off.routes, &off.pending);
        }
    }
    assert_eq!(server.hits().len(), 1, "nothing goes out before the refill");
    eventually(|| async { server.hits().len() == 2 }).await;
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(server.hits().len(), 2, "made up for once, not repeatedly");
    assert!(gate.unified.owed.lock().unwrap().is_empty(), "the owed note is cleared");
}

/// No catch-up when the recipient has connected in the meantime or has
/// nothing queued any more.
#[tokio::test]
async fn the_catch_up_is_skipped_for_a_connected_recipient_or_an_empty_queue() {
    let (tokens, senders, gate, recipient, server, _dir, _url) = quick_fixture("/owed-skip", buckets(1, 200, 40, 600_000)).await;
    maybe_send_push(&recipient, &CHAIN_A, &tokens, &senders, &gate).await;
    quiet(&gate).await;
    assert_eq!(server.hits().len(), 1);

    // Empty queue.
    let empty = offline(&recipient, false);
    assert_eq!(maybe_send_push(&recipient, &CHAIN_A, &tokens, &senders, &gate).await, WakeOutcome::Limited(PushKind::UnifiedPush));
    defer_wake(&recipient, CHAIN_A, PushKind::UnifiedPush, &tokens, &senders, &gate, &empty.routes, &empty.pending);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(server.hits().len(), 1, "nothing queued, nothing to announce");

    // Connected recipient. The limit has refilled meanwhile: use it up again.
    assert_eq!(gate.take_buckets(&recipient, &CHAIN_A, std::time::Instant::now()), wake_buckets::Take::Granted);
    let live = offline(&recipient, true);
    let pool = OutPool::new(out_queue::OutLimits::new(
        4 * 1024 * 1024,
        out_queue::OUT_QUEUE_FRAMES,
        96 * 1024 * 1024,
        Duration::from_secs(5),
    ));
    let (out, _rx) = pool.channel(false, PROTOCOL_VERSION_V4);
    let route = Route { out, kill: None };
    live.routes.lock().await.insert(recipient.clone(), route);
    assert_eq!(maybe_send_push(&recipient, &CHAIN_A, &tokens, &senders, &gate).await, WakeOutcome::Limited(PushKind::UnifiedPush));
    defer_wake(&recipient, CHAIN_A, PushKind::UnifiedPush, &tokens, &senders, &gate, &live.routes, &live.pending);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(server.hits().len(), 1, "a connected recipient fetches its queue itself");
}

/// A catch-up that is held back again does not schedule another one.
#[tokio::test]
async fn a_catch_up_held_back_again_starts_no_further_catch_up() {
    let (tokens, senders, gate, recipient, server, _dir, _url) = quick_fixture("/owed-twice", buckets(1, 300, 40, 600_000)).await;
    let off = offline(&recipient, true);
    maybe_send_push(&recipient, &CHAIN_A, &tokens, &senders, &gate).await;
    quiet(&gate).await;
    assert_eq!(maybe_send_push(&recipient, &CHAIN_A, &tokens, &senders, &gate).await, WakeOutcome::Limited(PushKind::UnifiedPush));
    defer_wake(&recipient, CHAIN_A, PushKind::UnifiedPush, &tokens, &senders, &gate, &off.routes, &off.pending);
    // Somebody takes the refilled unit first (a clock ahead of the task).
    let ahead = std::time::Instant::now() + Duration::from_millis(300);
    assert_eq!(gate.take_buckets(&recipient, &CHAIN_A, ahead), wake_buckets::Take::Granted);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(server.hits().len(), 1, "the retry was refused");
    assert!(gate.unified.owed.lock().unwrap().is_empty(), "and left nothing scheduled");
}

#[tokio::test]
async fn at_most_4096_recipients_are_owed_a_wakeup() {
    let gate = PushGate::new(8);
    for n in 0..MAX_OWED_WAKEUPS as u32 {
        assert!(gate.owe(&n.to_be_bytes(), PushKind::UnifiedPush), "recipient {n}");
    }
    assert!(!gate.owe(&u32::MAX.to_be_bytes(), PushKind::UnifiedPush), "the set is full");
    assert!(!gate.owe(&0u32.to_be_bytes(), PushKind::UnifiedPush), "and a recipient is owed once");
    gate.settle_owed(&0u32.to_be_bytes(), PushKind::UnifiedPush);
    assert!(gate.owe(&u32::MAX.to_be_bytes(), PushKind::UnifiedPush), "room again");
}

/// Revocation end to end with a registered wake-up target: after the owner
/// deregisters the chain (mode 0) a token of it neither queues the frame nor
/// wakes the device, while a second chain still does.
#[tokio::test]
async fn a_revoked_chain_neither_queues_nor_wakes_the_device() {
    let server = PushServer::start(201).await;
    let h = Harness::start(Some(server.client(vec![]))).await;
    let b = Who::new();
    let (revoked, kept) = (Chain::new(0xD1, 32), Chain::new(0xD2, 32));
    let mut cb = h.connect(&b).await;
    cb.send(&revoked.register_frame()).await;
    cb.send(&kept.register_frame()).await;
    cb.send(&register_unified(&server.endpoint(UP_PATH))).await;
    let mut dereg = vec![FRAME_TYPE_DEREGISTER_CHAIN];
    dereg.extend_from_slice(&revoked.id);
    dereg.push(0);
    cb.send(&dereg).await;
    cb.barrier().await;
    drop(cb);
    h.wait_offline().await;
    let a = Who::new();
    let mut ca = h.connect(&a).await;
    ca.send(&send_frame(&b.id, &revoked.token(1), b"from the blocked contact")).await;
    ca.barrier().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(server.hits().is_empty(), "no wake-up for a revoked chain");
    assert!(!h.pending.lock().await.has_queue(&devices::store_key(&b.id, 1)), "nothing queued");
    ca.send(&send_frame(&b.id, &kept.token(1), b"from a contact")).await;
    ca.barrier().await;
    eventually(|| async { server.hits().len() == 1 }).await;
}

// ---------------------------------------------------------------------
// APNs answers
// ---------------------------------------------------------------------

/// A local stand-in for one APNs environment: answers the requests with
/// `answers` in turn (the last one repeats) and counts them.
async fn apns_server(answers: Vec<(u16, &'static str, Option<u64>)>) -> (String, Arc<StdMutex<usize>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(StdMutex::new(0));
    let counted = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { return };
            let (hits, answers) = (counted.clone(), answers.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                // One connection may carry several requests; one read each is
                // enough for requests this small.
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                    let n = {
                        let mut hits = hits.lock().unwrap();
                        *hits += 1;
                        *hits - 1
                    };
                    let (code, reason, retry_after) = answers[n.min(answers.len() - 1)];
                    let body = if reason.is_empty() { String::new() } else { format!("{{\"reason\":\"{reason}\"}}") };
                    let extra = retry_after.map_or(String::new(), |s| format!("retry-after: {s}\r\n"));
                    let resp = format!("HTTP/1.1 {code} X\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                    return;
                }
            });
        }
    });
    (url, hits)
}

const OK: (u16, &str, Option<u64>) = (200, "", None);
const BAD_TOKEN: (u16, &str, Option<u64>) = (400, "BadDeviceToken", None);

async fn apns_wakeup(
    mode: apns::ApnsEndpoint,
    production: Vec<(u16, &'static str, Option<u64>)>,
    sandbox: Vec<(u16, &'static str, Option<u64>)>,
) -> (apns::ApnsOutcome, usize, usize) {
    let (p, p_hits) = apns_server(production).await;
    let (s, s_hits) = apns_server(sandbox).await;
    let client = ApnsClient::for_tests(mode, p, s, vec![Duration::from_millis(5); 2]);
    let out = client.send_wakeup(&[7; 32]).await;
    let hits = (*p_hits.lock().unwrap(), *s_hits.lock().unwrap());
    (out, hits.0, hits.1)
}

#[tokio::test]
async fn apns_answers_are_told_apart() {
    use apns::ApnsEndpoint::{Auto, Production};
    use apns::ApnsOutcome::*;
    assert_eq!(apns_wakeup(Auto, vec![OK], vec![OK]).await, (Delivered, 1, 0));
    assert_eq!(apns_wakeup(Auto, vec![(410, "Unregistered", None)], vec![OK]).await, (Gone, 1, 0));
    // A token is dead once both environments say it is not theirs.
    assert_eq!(apns_wakeup(Auto, vec![BAD_TOKEN], vec![OK]).await, (Delivered, 1, 1));
    assert_eq!(apns_wakeup(Auto, vec![BAD_TOKEN], vec![BAD_TOKEN]).await, (Gone, 1, 1));
    // One environment alone cannot tell.
    assert!(matches!(apns_wakeup(Production, vec![BAD_TOKEN], vec![OK]).await, (Failed(_), 1, 0)));
    for status in [401, 403] {
        let (out, p, _) = apns_wakeup(Auto, vec![(status, "InvalidProviderToken", None)], vec![OK]).await;
        assert_eq!((out, p), (AuthRejected("InvalidProviderToken".into()), 1));
    }
    assert!(matches!(apns_wakeup(Auto, vec![(413, "PayloadTooLarge", None)], vec![OK]).await, (Failed(_), 1, 0)));
    // Transient answers are tried three times at most.
    for status in [429, 500, 503] {
        assert_eq!(apns_wakeup(Auto, vec![(status, "Busy", None), OK], vec![OK]).await, (Delivered, 2, 0));
        assert!(matches!(apns_wakeup(Auto, vec![(status, "Busy", None)], vec![OK]).await, (Failed(_), 3, 0)));
    }
}

#[tokio::test]
async fn apns_retry_after_is_waited_for_and_a_transport_failure_is_retried() {
    let started = std::time::Instant::now();
    let (out, hits, _) = apns_wakeup(apns::ApnsEndpoint::Production, vec![(429, "TooManyRequests", Some(1)), OK], vec![OK]).await;
    assert_eq!((out, hits), (apns::ApnsOutcome::Delivered, 2));
    assert!(started.elapsed() >= Duration::from_secs(1), "{:?}", started.elapsed());

    let gone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", gone.local_addr().unwrap());
    drop(gone);
    let client = ApnsClient::for_tests(apns::ApnsEndpoint::Production, url.clone(), url, vec![Duration::from_millis(5); 2]);
    let apns::ApnsOutcome::Failed(why) = client.send_wakeup(&[7; 32]).await else { panic!("no server") };
    assert!(!why.contains("0707"), "the device token must not be in the error: {why}");
}

/// A dead token loses its registration; one that was replaced in the meantime
/// stays, and the outcomes are counted.
#[tokio::test]
async fn a_dead_apns_token_is_dropped_and_counted() {
    let dir = tempfile::tempdir().unwrap();
    let push_tokens: PushTokens = Arc::new(Mutex::new(PushTokenStore::load_or_create(dir.path()).unwrap()));
    let recipient = devices::store_key(&Who::new().id, 1);
    push_tokens.lock().await.insert(recipient.clone(), vec![7; 32]).unwrap();
    assert!(!push_tokens.lock().await.remove_apns_if(&recipient, &[8; 32]), "a newer token stays");
    let (p, _) = apns_server(vec![(410, "Unregistered", None)]).await;
    let client = ApnsClient::for_tests(apns::ApnsEndpoint::Production, p.clone(), p, vec![]);
    let stats = Arc::new(PushStats::default());
    let senders = PushSenders { apns: Some(Arc::new(client)), unified: None, jitter_max: Duration::ZERO, stats: stats.clone() };
    let gate = PushGate::new(8);
    maybe_send_push(&recipient, &CHAIN_A, &push_tokens, &senders, &gate).await;
    quiet(&gate).await;
    assert_eq!(push_tokens.lock().await.len(), 0);
    assert_eq!(stats.removed.load(Ordering::Relaxed), 1);
}

#[test]
fn a_rejected_apns_key_is_logged_once_an_hour() {
    let stats = PushStats::default();
    let t = std::time::Instant::now();
    assert!(stats.note_auth_rejected(t));
    assert!(!stats.note_auth_rejected(t + Duration::from_secs(59 * 60)));
    assert!(stats.note_auth_rejected(t + Duration::from_secs(60 * 60)));
    assert_eq!(stats.auth_rejected.load(Ordering::Relaxed), 3);
}

/// Each kind of push service has its own places: filling those of one leaves
/// the other as it was.
#[test]
fn a_full_lane_of_one_push_service_leaves_the_other_open() {
    let gate = PushGate::new(1);
    let _held = gate.try_admit(b"a", Tier::Established, PushKind::UnifiedPush).expect("first");
    assert!(gate.try_admit(b"b", Tier::Established, PushKind::UnifiedPush).is_none());
    assert!(gate.try_admit(b"c", Tier::Established, PushKind::Apns).is_some());
    for n in 0..MAX_OWED_WAKEUPS as u32 {
        assert!(gate.owe(&n.to_be_bytes(), PushKind::UnifiedPush));
    }
    assert!(gate.owe(b"c", PushKind::Apns));
}

// ---------------------------------------------------------------------
// The counters of the report line
// ---------------------------------------------------------------------

async fn reaches(counter: &std::sync::atomic::AtomicU64, want: u64) {
    eventually(|| async { counter.load(std::sync::atomic::Ordering::Relaxed) == want }).await;
}

fn bundle_request(to: &[u8], from: &[u8], nonce: u64) -> Vec<u8> {
    let mut f = vec![FRAME_TYPE_BUNDLE_REQUEST];
    blob(&mut f, to);
    blob(&mut f, from);
    f.extend_from_slice(&nonce.to_be_bytes());
    f
}

fn mine(meets: impl Fn(u64) -> bool) -> u64 {
    (0..).find(|n| meets(*n)).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_streams_and_hellos_are_counted_by_reason() {
    let h = Harness::start(None).await;
    let stats = &h.conns.stats;

    drop(TcpStream::connect(h.addr).await.unwrap());
    reaches(&stats.closed_before_first_byte, 1).await;

    let mut s = TcpStream::connect(h.addr).await.unwrap();
    s.write_all(&[0x42]).await.unwrap();
    reaches(&stats.hello_refused_other, 1).await;

    let mut hello = Who::new().hello_v3();
    *hello.last_mut().unwrap() ^= 1;
    let mut c = Conn { s: TcpStream::connect(h.addr).await.unwrap() };
    c.send(&hello).await;
    reaches(&stats.hello_refused_proof, 1).await;

    let pinned = Who::new();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    h.pq_pins.lock().await.admit_v5(&pinned.id, &[1u8; 32], now).unwrap();
    let _c = h.connect(&pinned).await;
    reaches(&stats.hello_refused_pin, 1).await;

    let with_device_key = Who::new();
    h.device_auth.lock().await.admit_v4(&with_device_key.id, 1, &[5u8; 33], None, now).unwrap();
    let _c = h.connect(&with_device_key).await;
    reaches(&stats.hello_refused_device, 1).await;

    assert_eq!(stats.hello_refused_other.load(std::sync::atomic::Ordering::Relaxed), 1, "each refusal is counted once");
    assert_eq!(stats.connection_errors.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_frames_are_counted_by_reason() {
    let h = Harness::start(None).await;
    let stats = &h.conns.stats;
    let (me, other) = (Who::new(), Who::new());
    let mut c = h.connect(&me).await;

    c.send(&[FRAME_TYPE_SEND, 0]).await;
    c.send(&bundle_request(&me.id, &other.id, 0)).await;

    let chain = Chain::new(0xC7, 16);
    c.send(&chain.register_frame()).await;
    let mut contradicting = Chain::new(0xC7, 8).register_frame();
    c.send(&contradicting).await;
    let end = contradicting.len();
    contradicting[1] ^= 1;
    contradicting[end - 4..].copy_from_slice(&0u32.to_be_bytes());
    c.send(&contradicting).await;

    let hour = current_hour_bucket();
    let proof = |nonce: u64, challenge: [u8; 32]| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&challenge);
        hasher.update(&nonce.to_be_bytes());
        leading_zero_bits(hasher.finalize().as_bytes()) >= HASHCASH_BITS
    };
    let v1 = mine(|n| proof(n, build_hashcash_challenge_v1(&other.id, hour)));
    let v2 = mine(|n| proof(n, build_hashcash_challenge(&other.id, &me.id, hour)));
    let mut bad = 0;
    while verify_hashcash(&other.id, &me.id, bad, true).is_some() {
        bad += 1;
    }
    c.send(&bundle_request(&other.id, &me.id, bad)).await;
    c.send(&bundle_request(&other.id, &me.id, v1)).await;
    for _ in 0..=BUNDLE_REQ_PER_REQUESTER_PER_HOUR {
        c.send(&bundle_request(&other.id, &me.id, v2)).await;
    }
    c.barrier().await;
    let g = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(g(&stats.malformed_frames), 1);
    assert_eq!(g(&stats.spoofed_from), 1);
    assert_eq!(g(&stats.register_conflict), 1);
    assert_eq!(g(&stats.register_refused), 1);
    assert_eq!(g(&stats.hashcash_invalid), 1);
    assert_eq!(g(&stats.hashcash_v1_refused), 1);
    assert_eq!(g(&stats.hourly_limited), 1);
    assert_eq!(g(&stats.connection_errors), 0);

    // A second HELLO ends the connection with an error.
    c.send(&me.hello_v3()).await;
    reaches(&stats.connection_errors, 1).await;
}

/// Takes the HELLO time limit (30 s) once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_two_hello_timeouts_are_told_apart() {
    let h = Harness::start(None).await;
    let _silent = TcpStream::connect(h.addr).await.unwrap();
    let mut started = TcpStream::connect(h.addr).await.unwrap();
    started.write_all(&[0]).await.unwrap();
    tokio::time::sleep(HELLO_READ_TIMEOUT + Duration::from_secs(1)).await;
    reaches(&h.conns.stats.first_byte_timeouts, 1).await;
    reaches(&h.conns.stats.hello_timeouts, 1).await;
}
