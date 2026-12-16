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
        let senders = PushSenders { apns: None, unified: unified.map(Arc::new), jitter_max: Duration::ZERO };
        let push_gate = PushGate::new(MAX_INFLIGHT_PUSH);
        let status = Arc::new(RelayStatus::capture().unwrap());

        let out_pool = OutPool::new(out_queue::OutLimits::from_env());
        let conns = crate::conn_registry::ConnRegistry::new(crate::conn_registry::ConnLimits::new(4096));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (r, pt) = (routes.clone(), push_tokens.clone());
        let pending_handle = pending.clone();
        let device_auth_handle = device_auth.clone();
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
                        args.11, args.12, args.13, args.14, args.15, args.16, admitted, peer,
                    )
                    .await;
                });
            }
        });
        Harness { addr, push_tokens, routes, pending: pending_handle, device_auth: device_auth_handle, _dir: dir }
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
