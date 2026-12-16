//! Overload behaviour of the relay binary: a peer that does not read, or reads
//! slowly, must not make the relay hold unbounded data for it, and must not
//! lose frames that fit. Each test starts a real relay process on a loopback
//! port with its own state directory and talks to it over TCP with hand-built
//! frames, the way tests/linked_devices.rs does.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use libsignal_protocol::IdentityKeyPair;
use rand::TryRngCore;

const T_HELLO: u8 = 1;
const T_SEND: u8 = 2;
const T_STATUS_REQUEST: u8 = 8;
const T_STATUS_RESPONSE: u8 = 9;
const T_REGISTER_CHAIN: u8 = 12;
const T_COVER: u8 = 10;
const T_CHAIN_SEED_DELIVERY: u8 = 13;

/// A sealed envelope as large as the biggest padding bucket (262,144 bytes)
/// with some of the sealing around it; the relay takes SEND frames up to
/// 278,528 bytes.
const LARGEST_SEALED: usize = 262_144 + 4_096;

// ---------------------------------------------------------------------
// Relay process
// ---------------------------------------------------------------------

struct Relay {
    child: Option<Child>,
    port: u16,
    _state_dir: tempfile::TempDir,
}

impl Relay {
    /// Start the relay with extra environment (limits lowered for the test).
    /// The port is picked by binding port 0 and releasing it, so a parallel
    /// test can take it first: wait for this child's own "listening on" line
    /// and retry on a fresh port if the child exits before.
    fn start(env: &[(&str, &str)]) -> Relay {
        Relay::start_with_fd_limit(env, None)
    }

    /// Like `start`, with the descriptor limit of the relay process lowered
    /// to `fd_limit` (through the shell, which then replaces itself with the
    /// relay), to make the host run out of descriptors.
    fn start_with_fd_limit(env: &[(&str, &str)], fd_limit: Option<u32>) -> Relay {
        let state_dir = tempfile::tempdir().unwrap();
        for _ in 0..5 {
            let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let bin = env!("CARGO_BIN_EXE_pizzini-relay");
            let mut cmd = match fd_limit {
                None => Command::new(bin),
                Some(n) => {
                    let mut c = Command::new("sh");
                    c.args(["-c", "ulimit -n \"$0\" && exec \"$1\"", &n.to_string(), bin]);
                    c
                }
            };
            cmd.env("PIZZINI_RELAY_BIND", format!("127.0.0.1:{port}"))
                .env("PIZZINI_RELAY_HEALTH_BIND", "off")
                .env("PIZZINI_RELAY_STATE_DIR", state_dir.path())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            for (k, v) in env {
                cmd.env(k, v);
            }
            let mut child = cmd.spawn().expect("spawn relay");
            let stdout = child.stdout.take().expect("relay stdout");
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                use std::io::BufRead;
                let mut tx = Some(tx);
                for line in std::io::BufReader::new(stdout).lines() {
                    let Ok(line) = line else { break };
                    if line.contains(" listening on ") {
                        if let Some(tx) = tx.take() {
                            let _ = tx.send(());
                        }
                    }
                    // Keep draining so the relay never blocks on a full pipe.
                }
            });
            if rx.recv_timeout(Duration::from_secs(20)).is_ok() {
                return Relay { child: Some(child), port, _state_dir: state_dir };
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        panic!("relay did not start listening");
    }

    fn connect(&self) -> TcpStream {
        let s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.set_nodelay(true).unwrap();
        s
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

// ---------------------------------------------------------------------
// Frame helpers
// ---------------------------------------------------------------------

fn blob(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    out.extend_from_slice(b);
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

struct Identity {
    kp: IdentityKeyPair,
    id: Vec<u8>,
}

impl Identity {
    fn new() -> Identity {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let kp = IdentityKeyPair::generate(&mut rng);
        let id = kp.identity_key().serialize().to_vec();
        Identity { kp, id }
    }

    /// HELLO v3 (docs/PROTOCOL.md 7.4).
    fn hello_v3(&self) -> Vec<u8> {
        let vk = [7u8; 33];
        let nonce: [u8; 16] = rand::random();
        let ts = now_secs();
        let mut signed = Vec::new();
        signed.extend_from_slice(&16u16.to_be_bytes());
        signed.extend_from_slice(b"pizzini.hello.v3");
        signed.extend_from_slice(&self.id);
        signed.extend_from_slice(&vk);
        signed.extend_from_slice(&ts.to_be_bytes());
        signed.extend_from_slice(&nonce);
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let sig = self.kp.private_key().calculate_signature(&signed, &mut rng).unwrap().to_vec();
        let mut f = vec![T_HELLO, 3];
        blob(&mut f, &self.id);
        blob(&mut f, &vk);
        f.extend_from_slice(&ts.to_be_bytes());
        blob(&mut f, &nonce);
        blob(&mut f, &sig);
        f
    }
}

/// A delivery-token chain (docs/PROTOCOL.md 8.2), minted by the recipient.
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
        let mut f = vec![T_REGISTER_CHAIN];
        f.extend_from_slice(&self.id);
        f.extend_from_slice(&self.positions[self.length as usize]);
        f.extend_from_slice(&self.length.to_be_bytes());
        f
    }

    /// 52-byte wire token for sender index `i` (1-based).
    fn token(&self, i: u32) -> Vec<u8> {
        let mut t = Vec::with_capacity(52);
        t.extend_from_slice(&self.id);
        t.extend_from_slice(&i.to_be_bytes());
        t.extend_from_slice(&self.positions[(self.length - i) as usize]);
        t
    }
}

fn send_v3(to: &[u8], ttl: u32, token: &[u8], sealed: &[u8]) -> Vec<u8> {
    let mut f = vec![T_SEND];
    blob(&mut f, to);
    f.extend_from_slice(&ttl.to_be_bytes());
    blob(&mut f, token);
    f.extend_from_slice(sealed);
    f
}

// ---------------------------------------------------------------------
// Client connection
// ---------------------------------------------------------------------

struct Client {
    s: TcpStream,
}

impl Client {
    fn open(relay: &Relay, hello: &[u8]) -> Client {
        let mut c = Client { s: relay.connect() };
        c.send(hello);
        c
    }

    fn send(&mut self, payload: &[u8]) {
        let mut buf = (payload.len() as u32).to_be_bytes().to_vec();
        buf.extend_from_slice(payload);
        self.s.write_all(&buf).unwrap();
    }

    /// Write one frame; false if the relay has closed the connection.
    fn try_send(&mut self, payload: &[u8]) -> bool {
        let mut buf = (payload.len() as u32).to_be_bytes().to_vec();
        buf.extend_from_slice(payload);
        self.s.write_all(&buf).is_ok()
    }

    /// Read one frame, waiting at most `ms`. `None` on timeout or close.
    fn read_frame(&mut self, ms: u64) -> Option<Vec<u8>> {
        self.s.set_read_timeout(Some(Duration::from_millis(ms))).unwrap();
        let mut len = [0u8; 4];
        self.s.read_exact(&mut len).ok()?;
        self.s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
        self.s.read_exact(&mut buf).ok()?;
        Some(buf)
    }

    /// Round trip a STATUS_REQUEST: the relay handles the frames of one
    /// connection in order, so the response proves everything sent before it
    /// has been processed. Other frames that arrive first are returned too.
    fn barrier(&mut self) -> Vec<Vec<u8>> {
        self.send(&[T_STATUS_REQUEST]);
        let mut others = Vec::new();
        loop {
            let f = self.read_frame(60_000).expect("STATUS_RESPONSE");
            if f[0] == T_STATUS_RESPONSE {
                return others;
            }
            others.push(f);
        }
    }

    /// True if the relay ended this connection within `secs`, found out by
    /// writing (a read would drain the relay's queue and hide the problem):
    /// after the relay has closed its side, a write fails within a few tries.
    fn ended_within(&mut self, secs: u64) -> bool {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < deadline {
            if !self.try_send(&[T_STATUS_REQUEST]) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        false
    }
}

impl Client {
    /// True if the relay has closed this connection. Reads what is there
    /// (status responses and the like) until the socket is quiet; a clean end
    /// or a reset means closed. Only for tests that are not about the relay's
    /// outbound queue.
    fn closed(&mut self) -> bool {
        self.s.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let mut buf = [0u8; 4096];
        loop {
            match self.s.read(&mut buf) {
                Ok(0) => return true,
                Ok(_) => continue,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return false,
                Err(_) => return true,
            }
        }
    }

    /// Wait up to `secs` for the relay to close this connection.
    fn closed_within(&mut self, secs: u64) -> bool {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < deadline {
            if self.closed() {
                return true;
            }
        }
        false
    }
}

/// True if the relay ends this raw connection within `secs` (an end or a
/// reset), false if it is still open (silence) after that.
fn raw_ended(s: &mut TcpStream, secs: u64) -> bool {
    s.set_read_timeout(Some(Duration::from_secs(secs))).unwrap();
    let mut buf = [0u8; 8];
    match s.read(&mut buf) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
    }
}

/// A COVER frame as the clients send it: the type and 256 bytes.
fn cover() -> Vec<u8> {
    let mut f = vec![T_COVER];
    f.extend_from_slice(&[0x11u8; 256]);
    f
}

/// Connect, say HELLO and wait until the relay has processed it.
fn online(relay: &Relay, hello: &[u8]) -> Client {
    let mut c = Client::open(relay, hello);
    c.barrier();
    c
}

// =====================================================================

/// An identity with its own delivery chain sends itself large frames and never
/// reads. The relay may hold only a bounded amount for the connection, ends it
/// once a frame cannot be written for the stall limit, and keeps serving
/// everybody else meanwhile.
#[test]
fn unread_outbox_stays_bounded_and_the_connection_is_ended() {
    let relay = Relay::start(&[("PIZZINI_RELAY_WRITE_STALL_SECS", "3")]);
    let x = Identity::new();
    let chain = Chain::new(0xE1, 300);
    let mut c = online(&relay, &x.hello_v3());
    c.send(&chain.register_frame());
    c.barrier();

    let mut sealed = vec![0x5au8; LARGEST_SEALED];
    let mut sent = 0u32;
    for i in 1..=120u32 {
        sealed[..4].copy_from_slice(&i.to_be_bytes());
        if !c.try_send(&send_v3(&x.id, 600, &chain.token(i), &sealed)) {
            break;
        }
        sent += 1;
    }
    assert!(sent > 0);

    // Another identity is served while the first one is stuck.
    let h = Identity::new();
    let mut hc = online(&relay, &h.hello_v3());
    hc.send(&[T_STATUS_REQUEST]);
    assert_eq!(hc.read_frame(10_000).expect("status for the honest client")[0], T_STATUS_RESPONSE);

    // The stuck connection is ended by the relay.
    assert!(c.ended_within(20), "the relay must end a connection whose peer does not read");

    // And the relay still answers new connections afterwards.
    let mut again = online(&relay, &Identity::new().hello_v3());
    again.barrier();
}

/// A reader that starts reading late gets every frame, in order: what did not
/// fit into the connection's queue waited in the offline queue and was handed
/// over as the writer made room.
#[test]
fn slow_reader_gets_everything_in_order() {
    let relay = Relay::start(&[]);
    let x = Identity::new();
    let chain = Chain::new(0xE2, 100);
    let mut c = online(&relay, &x.hello_v3());
    c.send(&chain.register_frame());
    c.barrier();

    let count = 40u32;
    let mut sealed = vec![0x5au8; 200 * 1024];
    for i in 1..=count {
        sealed[..4].copy_from_slice(&i.to_be_bytes());
        c.send(&send_v3(&x.id, 600, &chain.token(i), &sealed));
    }
    std::thread::sleep(Duration::from_secs(2));

    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    while seen.len() < count as usize && Instant::now() < deadline {
        let Some(f) = c.read_frame(10_000) else { break };
        if f[0] != T_SEND {
            continue;
        }
        // The sealed part is the tail of the frame; its first four bytes are the index.
        let tail = &f[f.len() - sealed.len()..];
        seen.push(u32::from_be_bytes(tail[..4].try_into().unwrap()));
    }
    assert_eq!(seen, (1..=count).collect::<Vec<_>>());
}

/// When the relay ends a connection because its peer does not read, the frames
/// still queued for it are not lost: what the old connection delivered plus
/// what arrives after a reconnect is every frame, in order, without a gap.
#[test]
fn frames_queued_when_a_stalled_connection_ends_arrive_after_reconnect() {
    let relay = Relay::start(&[("PIZZINI_RELAY_WRITE_STALL_SECS", "3"), ("PIZZINI_RELAY_OUT_QUEUE_BYTES", "2097152")]);
    let x = Identity::new();
    let chain = Chain::new(0xE3, 100);
    let mut c = online(&relay, &x.hello_v3());
    c.send(&chain.register_frame());
    c.barrier();

    let count = 24u32;
    let mut sealed = vec![0x5au8; LARGEST_SEALED];
    for i in 1..=count {
        sealed[..4].copy_from_slice(&i.to_be_bytes());
        c.send(&send_v3(&x.id, 600, &chain.token(i), &sealed));
    }
    // Let the stall limit pass without touching the socket, then read what the
    // old connection had written before it was ended.
    std::thread::sleep(Duration::from_secs(8));
    let index = |f: &[u8]| u32::from_be_bytes(f[f.len() - sealed.len()..][..4].try_into().unwrap());
    let mut seen = Vec::new();
    while let Some(f) = c.read_frame(3_000) {
        if f[0] == T_SEND && f.len() > sealed.len() {
            seen.push(index(&f));
        }
    }
    drop(c);
    let delivered_before = seen.len();

    // The barrier hands back frames that arrived before its answer.
    let mut again = Client::open(&relay, &x.hello_v3());
    for f in again.barrier() {
        if f[0] == T_SEND {
            seen.push(index(&f));
        }
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        let Some(f) = again.read_frame(6_000) else { break };
        if f[0] == T_SEND {
            seen.push(index(&f));
        }
    }
    // How many frames the first connection managed to read depends on socket
    // buffers and load; only completeness and order are guaranteed.
    assert!(delivered_before <= count as usize, "{delivered_before} before the reconnect");
    assert_eq!(seen, (1..=count).collect::<Vec<_>>());
}

// =====================================================================
// Offline queue: bounds and who pays for them
// =====================================================================

fn seed_v3(to: &[u8], from: &[u8], total_len: usize) -> Vec<u8> {
    let mut f = vec![T_CHAIN_SEED_DELIVERY];
    blob(&mut f, to);
    blob(&mut f, from);
    assert!(f.len() <= total_len);
    f.resize(total_len, 0x33);
    f
}

/// A recipient that registers a delivery chain and goes away.
fn offline_recipient(relay: &Relay, tag: u8, length: u32) -> (Identity, Chain) {
    let who = Identity::new();
    let chain = Chain::new(tag, length);
    let mut c = online(relay, &who.hello_v3());
    c.send(&chain.register_frame());
    c.barrier();
    drop(c);
    // Let the relay see the connection end before anybody sends to it.
    std::thread::sleep(Duration::from_millis(300));
    (who, chain)
}

/// How many SEND frames reach `who` when it connects next.
fn delivered_on_reconnect(relay: &Relay, who: &Identity) -> usize {
    let mut c = Client::open(relay, &who.hello_v3());
    let mut n = c.barrier().iter().filter(|f| f[0] == T_SEND).count();
    while let Some(f) = c.read_frame(700) {
        if f[0] == T_SEND {
            n += 1;
        }
    }
    n
}

/// One honest message of `sealed_len` bytes for an offline recipient, sent
/// over its own connection.
fn send_one(relay: &Relay, to: &Identity, chain: &Chain, index: u32, sealed_len: usize) {
    let sender = Identity::new();
    let mut c = online(relay, &sender.hello_v3());
    c.send(&send_v3(&to.id, 600, &chain.token(index), &vec![0x42u8; sealed_len]));
    c.barrier();
}

/// One identity with a delivery chain of its own for each of three offline
/// recipients fills more than the whole pool with large frames. The pool is
/// made small so that the test is quick (the relay rewrites its queue file
/// every few seconds, which is slow in a debug build at the full size). The
/// frames of an honest recipient that has nothing queued yet still get
/// stored, because the recipients holding the most give way.
#[test]
fn offline_queue_survives_a_flood_of_token_frames() {
    let relay = Relay::start(&[("PIZZINI_RELAY_POOL_BYTES", "3145728")]);
    let (honest, honest_chain) = offline_recipient(&relay, 0xA1, 10);
    let victims: Vec<(Identity, Chain)> = (0..3u8).map(|i| offline_recipient(&relay, 0xB0 + i, 100)).collect();

    let attacker = Identity::new();
    let mut c = online(&relay, &attacker.hello_v3());
    let mut sealed = vec![0x5au8; 200_000];
    for i in 1..=12u32 {
        for (v, (who, chain)) in victims.iter().enumerate() {
            sealed[..4].copy_from_slice(&(((v as u32) << 16) | i).to_be_bytes());
            c.send(&send_v3(&who.id, 604_800, &chain.token(i), &sealed));
        }
    }
    c.barrier();

    // A chunk as large as the flood's frames: more than the few bytes the
    // flood leaves free, so only giving up the flood's frames makes room.
    send_one(&relay, &honest, &honest_chain, 1, 200_000);
    assert_eq!(delivered_on_reconnect(&relay, &honest), 1);
}

/// Identities cost nothing, so a crowd of them registers more chains than the
/// register holds. The registration of an honest recipient still lands: the
/// crowd gives up its own chains. (The register is lowered to 40 chains for
/// the test, the logic is the same at 100,000.)
#[test]
fn a_crowd_of_made_up_identities_cannot_fill_the_chain_register() {
    let relay = Relay::start(&[("PIZZINI_RELAY_CHAIN_MAX_TOTAL", "40")]);
    for _ in 0..30 {
        let who = Identity::new();
        let mut c = online(&relay, &who.hello_v3());
        for tag in 1..=4u8 {
            c.send(&Chain::new(tag, 8).register_frame());
        }
        c.barrier();
    }
    let (honest, honest_chain) = offline_recipient(&relay, 0xC3, 10);
    send_one(&relay, &honest, &honest_chain, 1, 1_000);
    assert_eq!(delivered_on_reconnect(&relay, &honest), 1);
}

/// One identity over its own bound loses its own oldest chain that was never
/// used and keeps the newest, so it cannot lock itself out either, and the
/// chains of the others stay.
#[test]
fn an_identity_over_its_bound_gives_up_its_oldest_chain() {
    let relay = Relay::start(&[]);
    let (other, other_chain) = offline_recipient(&relay, 0xC4, 10);
    let who = Identity::new();
    let mut c = online(&relay, &who.hello_v3());
    for tag in 1..=70u8 {
        c.send(&Chain::new(tag, 8).register_frame());
    }
    c.barrier();
    drop(c);
    std::thread::sleep(Duration::from_millis(300));
    send_one(&relay, &who, &Chain::new(1, 8), 1, 1_000);
    assert_eq!(delivered_on_reconnect(&relay, &who), 0, "the oldest chain was given up");
    send_one(&relay, &who, &Chain::new(70, 8), 1, 1_000);
    assert_eq!(delivered_on_reconnect(&relay, &who), 1, "the newest chain is known");
    send_one(&relay, &other, &other_chain, 1, 1_000);
    assert_eq!(delivered_on_reconnect(&relay, &other), 1);
}

/// A sender that holds a token of its own can only push out its own frames
/// from the queue of a recipient it shares with others.
#[test]
fn a_token_holder_cannot_push_other_senders_out_of_a_queue() {
    let relay = Relay::start(&[]);
    let (to, chain_a) = offline_recipient(&relay, 0xC1, 10);
    // A second chain for the same recipient, registered by the recipient.
    let chain_b = Chain::new(0xC2, 200);
    let mut rc = online(&relay, &to.hello_v3());
    rc.send(&chain_b.register_frame());
    rc.barrier();
    drop(rc);
    std::thread::sleep(Duration::from_millis(300));

    send_one(&relay, &to, &chain_a, 1, 1500);
    let flooder = Identity::new();
    let mut fc = online(&relay, &flooder.hello_v3());
    for i in 1..=150u32 {
        let mut sealed = vec![0x61u8; 1500];
        sealed[..4].copy_from_slice(&i.to_be_bytes());
        fc.send(&send_v3(&to.id, 600, &chain_b.token(i), &sealed));
    }
    fc.barrier();

    let mut c = Client::open(&relay, &to.hello_v3());
    let mut got: Vec<Vec<u8>> = c.barrier().into_iter().filter(|f| f[0] == T_SEND).collect();
    while let Some(f) = c.read_frame(700) {
        if f[0] == T_SEND {
            got.push(f);
        }
    }
    let honest = got.iter().filter(|f| f.ends_with(&[0x42u8; 64])).count();
    assert_eq!(honest, 1, "the frame of the other sender is still there");
    assert_eq!(got.len(), 100, "and the queue holds the 99 newest of the flood");
}

/// Seeds are small by construction; one past the limit ends the connection
/// instead of being queued for a week.
#[test]
fn an_oversized_seed_ends_the_connection() {
    let relay = Relay::start(&[]);
    let (honest, honest_chain) = offline_recipient(&relay, 0xA2, 10);
    let attacker = Identity::new();
    let mut c = online(&relay, &attacker.hello_v3());
    let to = [5u8; 33];
    let mut ended = false;
    for _ in 0..70 {
        if !c.try_send(&seed_v3(&to, &attacker.id, 700_000)) {
            ended = true;
            break;
        }
    }
    assert!(ended || c.ended_within(10), "a 700,000 byte seed must end the connection");
    send_one(&relay, &honest, &honest_chain, 1, 1500);
    assert_eq!(delivered_on_reconnect(&relay, &honest), 1);
}

/// Seeds of the largest allowed size to made-up recipients fill their own
/// small pool and nothing else.
#[test]
fn seeds_to_made_up_recipients_leave_the_offline_queue_usable() {
    let relay = Relay::start(&[]);
    let (honest, honest_chain) = offline_recipient(&relay, 0xA3, 10);
    let attacker = Identity::new();
    let mut c = online(&relay, &attacker.hello_v3());
    for i in 0..250u32 {
        let mut to = [5u8; 33];
        to[1..5].copy_from_slice(&i.to_be_bytes());
        c.send(&seed_v3(&to, &attacker.id, 92_160));
    }
    c.barrier();
    send_one(&relay, &honest, &honest_chain, 1, 1500);
    assert_eq!(delivered_on_reconnect(&relay, &honest), 1);
}

/// Seeds to made-up recipients fill the table that rate-limits seed pairs. A
/// first contact between honest users must still get through afterwards: the
/// table makes room instead of turning new pairs away.
#[test]
fn a_full_seed_rate_table_does_not_lock_out_honest_first_contact() {
    // The default bound (16384 pairs) is filled on purpose: 64 connections
    // with 256 invented recipients each, then one honest pair on top.
    let relay = Relay::start(&[]);
    let (known, _chain) = offline_recipient(&relay, 0xA8, 10);
    let mut attackers = Vec::new();
    for a in 0..64u8 {
        let attacker = Identity::new();
        let mut c = online(&relay, &attacker.hello_v3());
        for i in 0..256u32 {
            let mut to = [0x70 + a; 33];
            to[1..5].copy_from_slice(&i.to_be_bytes());
            c.send(&seed_v3(&to, &attacker.id, 100));
        }
        c.barrier();
        attackers.push(c);
    }
    let sender = Identity::new();
    let mut c = online(&relay, &sender.hello_v3());
    c.send(&seed_v3(&known.id, &sender.id, 2_000));
    c.barrier();

    let mut kc = Client::open(&relay, &known.hello_v3());
    let mut got = kc.barrier().iter().filter(|f| f[0] == T_CHAIN_SEED_DELIVERY).count();
    while let Some(f) = kc.read_frame(700) {
        if f[0] == T_CHAIN_SEED_DELIVERY {
            got += 1;
        }
    }
    assert_eq!(got, 1, "the honest seed must pass although the table is full");
}

/// What a frame of each type may weigh: exactly the limit passes, one byte
/// more ends the connection before the body is read.
#[test]
fn frame_length_limits_hold_per_type() {
    let relay = Relay::start(&[]);
    let x = Identity::new();

    // SEND: 94 bytes of header with a 52 byte token, then the sealed part.
    let mut c = online(&relay, &x.hello_v3());
    let header = send_v3(&[7u8; 33], 600, &[0u8; 52], &[]).len();
    c.send(&send_v3(&[7u8; 33], 600, &[0u8; 52], &vec![1u8; 278_528 - header]));
    c.barrier();
    assert!(!c.try_send(&send_v3(&[7u8; 33], 600, &[0u8; 52], &vec![1u8; 278_529 - header])) || c.ended_within(10));

    // CHAIN_SEED_DELIVERY.
    let mut c = online(&relay, &x.hello_v3());
    c.send(&seed_v3(&[5u8; 33], &x.id, 92_160));
    c.barrier();
    assert!(!c.try_send(&seed_v3(&[5u8; 33], &x.id, 92_161)) || c.ended_within(10));

    // REGISTER_CHAIN carries 53 bytes; 129 is over the limit.
    let mut c = online(&relay, &x.hello_v3());
    let mut f = Chain::new(0xD1, 4).register_frame();
    f.resize(129, 0);
    assert!(!c.try_send(&f) || c.ended_within(10));

    // A type clients never send.
    let mut c = online(&relay, &x.hello_v3());
    assert!(!c.try_send(&[99u8, 1, 2, 3]) || c.ended_within(10));
}

// ---------------------------------------------------------------------
// Connection pools
// ---------------------------------------------------------------------

/// One identity that says HELLO again and again holds one connection, not
/// all of them: a newer HELLO for the same identity and device ends the older
/// connection, so the places stay free for everybody else.
#[test]
fn one_identity_cannot_hold_many_connections() {
    let relay = Relay::start(&[("PIZZINI_RELAY_MAX_CONNS", "64")]);
    let attacker = Identity::new();
    let mut held: Vec<Client> = Vec::new();
    for _ in 0..64 {
        held.push(online(&relay, &attacker.hello_v3()));
    }
    let mut ended = 0;
    for c in held.iter_mut().take(63) {
        if c.closed_within(5) {
            ended += 1;
        }
    }
    assert_eq!(ended, 63, "the older connections of the identity are closed");
    assert!(!held[63].closed(), "the newest one is open");
    // An honest client is served.
    let h = Identity::new();
    online(&relay, &h.hello_v3()).barrier();
}

/// A crowd of different identities fills the share of new identities; an
/// honest newcomer still gets in, and exactly one connection of the crowd
/// pays for it: the one that has been quiet the longest.
#[test]
fn honest_client_connects_while_attacker_fills_pool() {
    let relay = Relay::start(&[("PIZZINI_RELAY_MAX_CONNS", "64")]);
    // Every v3 identity is new; three quarters of 64 places are for new ones.
    let mut crowd: Vec<Client> = (0..48).map(|_| online(&relay, &Identity::new().hello_v3())).collect();
    let honest = Identity::new();
    let mut hc = online(&relay, &honest.hello_v3());
    hc.barrier();
    assert!(crowd[0].closed_within(5), "the oldest quiet one");
    let closed = crowd.iter_mut().map(|c| c.closed()).filter(|c| *c).count();
    assert_eq!(closed, 1, "one connection made room");
}

/// A relay whose pools are full still sees SIGTERM: the accept loop never
/// waits for a free place.
#[test]
fn sigterm_while_pool_full() {
    let mut relay = Relay::start(&[("PIZZINI_RELAY_MAX_CONNS", "8")]);
    let _held: Vec<Client> = (0..8).map(|_| online(&relay, &Identity::new().hello_v3())).collect();
    // One more connection than the pool has places for.
    let _extra = Client::open(&relay, &Identity::new().hello_v3());
    std::thread::sleep(Duration::from_millis(300));
    let pid = relay.child.as_ref().unwrap().id();
    let status = Command::new("kill").arg("-TERM").arg(pid.to_string()).status().unwrap();
    assert!(status.success());
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut exited = false;
    while Instant::now() < deadline {
        if relay.child.as_mut().unwrap().try_wait().unwrap().is_some() {
            exited = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(exited, "the relay must end within three seconds of SIGTERM");
}

/// A connection that says HELLO and then goes silent is closed after the idle
/// time; one that sends cover traffic as the clients do is not.
#[test]
fn a_silent_connection_is_closed_after_the_idle_time() {
    let relay = Relay::start(&[("PIZZINI_RELAY_IDLE_SECS", "3")]);
    let mut silent = online(&relay, &Identity::new().hello_v3());
    let mut alive = online(&relay, &Identity::new().hello_v3());
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(8) {
        assert!(alive.try_send(&cover()));
        std::thread::sleep(Duration::from_secs(1));
    }
    assert!(silent.closed(), "no frame for longer than the idle time");
    assert!(!alive.closed(), "cover traffic keeps a connection alive");
}

/// When the pool has to give up a connection it takes the one that has not
/// done anything for the longest, and cover traffic is not doing something.
#[test]
fn cover_traffic_does_not_protect_a_connection_from_making_room() {
    let relay = Relay::start(&[("PIZZINI_RELAY_MAX_CONNS", "8")]);
    // New identities may hold 6 of the 8 places.
    let mut conns: Vec<Client> = (0..6).map(|_| online(&relay, &Identity::new().hello_v3())).collect();
    std::thread::sleep(Duration::from_millis(1_200));
    // The oldest sends cover traffic, the third a frame that is used for something.
    assert!(conns[0].try_send(&cover()));
    conns[2].send(&Chain::new(0xF1, 4).register_frame());
    conns[2].barrier();
    let _newcomer = online(&relay, &Identity::new().hello_v3());
    assert!(conns[0].closed_within(3), "cover traffic does not make a connection count");
    for i in 1..6 {
        assert!(!conns[i].closed(), "connection {i} stays");
    }
}

/// Connections that have not said HELLO are limited too, and the oldest of them
/// gives way: sockets that stall do not keep an honest client out.
#[test]
fn stalled_connections_make_room_for_new_ones() {
    let relay = Relay::start(&[("PIZZINI_RELAY_MAX_UNBOUND", "4")]);
    let mut stalled: Vec<TcpStream> = (0..4).map(|_| relay.connect()).collect();
    std::thread::sleep(Duration::from_millis(300));
    let _fifth = relay.connect();
    assert!(raw_ended(&mut stalled[0], 10), "the oldest silent connection is closed");
    assert!(!raw_ended(&mut stalled[1], 1), "the next one is still waiting");
    online(&relay, &Identity::new().hello_v3()).barrier();
}

/// The first frame must be a HELLO of at most 16 KiB; anything else ends the
/// connection from its header, before a body is read.
#[test]
fn the_first_frame_is_limited_before_the_hello() {
    let relay = Relay::start(&[]);
    for (len, frame_type) in [(16_385u32, 1u8), (100, T_SEND), (200_000, T_SEND), (5, 99)] {
        let mut s = relay.connect();
        s.write_all(&len.to_be_bytes()).unwrap();
        s.write_all(&[frame_type]).unwrap();
        assert!(raw_ended(&mut s, 10), "first frame {len} bytes of type {frame_type}");
    }
}

/// A frame that is begun and not finished ends the connection after the body
/// time, however patient the idle time is.
#[test]
fn a_frame_that_is_never_finished_ends_the_connection() {
    let relay = Relay::start(&[("PIZZINI_RELAY_BODY_SECS", "2")]);
    let mut c = online(&relay, &Identity::new().hello_v3());
    let mut header = 200_000u32.to_be_bytes().to_vec();
    header.push(T_SEND);
    header.extend_from_slice(&[0u8; 100]);
    c.s.write_all(&header).unwrap();
    assert!(c.closed_within(8), "stalled in the middle of a frame");
    // The relay did not keep anything for it: a new connection is served at once.
    online(&relay, &Identity::new().hello_v3()).barrier();
}

/// A seed for an identity this relay has never heard of is not queued: it
/// costs the offline pool nothing. A seed for one that registered a chain here
/// is queued and reaches it.
#[test]
fn seeds_are_only_queued_for_recipients_the_relay_knows() {
    let relay = Relay::start(&[]);
    let (known, _chain) = offline_recipient(&relay, 0xA7, 10);
    let stranger = Identity::new();
    let sender = Identity::new();
    let mut c = online(&relay, &sender.hello_v3());
    c.send(&seed_v3(&known.id, &sender.id, 2_000));
    c.send(&seed_v3(&stranger.id, &sender.id, 2_000));
    c.barrier();

    let mut kc = Client::open(&relay, &known.hello_v3());
    let mut got = kc.barrier().iter().filter(|f| f[0] == T_CHAIN_SEED_DELIVERY).count();
    while let Some(f) = kc.read_frame(700) {
        if f[0] == T_CHAIN_SEED_DELIVERY {
            got += 1;
        }
    }
    assert_eq!(got, 1, "the known recipient gets its seed");

    let mut sc = Client::open(&relay, &stranger.hello_v3());
    let mut other = sc.barrier().iter().filter(|f| f[0] == T_CHAIN_SEED_DELIVERY).count();
    while let Some(f) = sc.read_frame(700) {
        if f[0] == T_CHAIN_SEED_DELIVERY {
            other += 1;
        }
    }
    assert_eq!(other, 0, "nothing was kept for the stranger");
}

/// The richest first envelope of a session the clients were measured to build
/// (67,850 bytes with the attestation of a five device list attached) must
/// reach its recipient, not end the connection of the sender.
#[test]
fn the_richest_measured_seed_reaches_its_recipient() {
    let relay = Relay::start(&[]);
    let (known, _chain) = offline_recipient(&relay, 0xA9, 10);
    let sender = Identity::new();
    let mut c = online(&relay, &sender.hello_v3());
    assert!(c.try_send(&seed_v3(&known.id, &sender.id, 67_850)));
    c.barrier();

    let mut kc = Client::open(&relay, &known.hello_v3());
    let mut sizes: Vec<usize> = kc.barrier().iter().filter(|f| f[0] == T_CHAIN_SEED_DELIVERY).map(Vec::len).collect();
    while let Some(f) = kc.read_frame(700) {
        if f[0] == T_CHAIN_SEED_DELIVERY {
            sizes.push(f.len());
        }
    }
    assert_eq!(sizes, [67_850]);
}

/// Start the relay with the given listen addresses and report whether it
/// came up (printed its listening line) or ended with an error before.
fn start_outcome(bind: &str, health: &str, extra: &[(&str, &str)]) -> (bool, Option<String>) {
    let state_dir = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pizzini-relay"));
    cmd.env("PIZZINI_RELAY_BIND", bind)
        .env("PIZZINI_RELAY_HEALTH_BIND", health)
        .env("PIZZINI_RELAY_STATE_DIR", state_dir.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn relay");
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead;
        let mut tx = Some(tx);
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if line.contains(" listening on ") {
                if let Some(tx) = tx.take() {
                    let _ = tx.send(());
                }
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut came_up = false;
    let mut failure = None;
    while Instant::now() < deadline {
        if rx.try_recv().is_ok() {
            came_up = true;
            break;
        }
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success());
            let mut text = String::new();
            let _ = child.stderr.take().unwrap().read_to_string(&mut text);
            failure = Some(text);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    (came_up, failure)
}

/// The relay is meant to be reachable only through the local Tor service: a
/// listen address on other interfaces, for the relay or for its health port,
/// is refused at the start unless the operator allows it on purpose.
#[test]
fn listening_beyond_loopback_needs_the_switch() {
    let free = || TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    for bind in ["0.0.0.0", "[::]"] {
        let (up, failure) = start_outcome(&format!("{bind}:{}", free()), "off", &[]);
        assert!(!up, "{bind} must be refused");
        let failure = failure.expect("the relay ended");
        assert!(failure.contains("PIZZINI_RELAY_ALLOW_NONLOOPBACK"), "{failure}");
    }
    let (up, failure) = start_outcome(&format!("127.0.0.1:{}", free()), &format!("0.0.0.0:{}", free()), &[]);
    assert!(!up, "a health port on all interfaces must be refused");
    assert!(failure.expect("the relay ended").contains("PIZZINI_RELAY_HEALTH_BIND"));
    // With the switch, both come up; loopback needs none.
    let (up, _) = start_outcome(&format!("0.0.0.0:{}", free()), &format!("0.0.0.0:{}", free()), &[("PIZZINI_RELAY_ALLOW_NONLOOPBACK", "1")]);
    assert!(up, "the switch allows it");
    let (up, _) = start_outcome(&format!("[::1]:{}", free()), "off", &[]);
    assert!(up || !std::net::TcpListener::bind("[::1]:0").is_ok(), "an IPv6 loopback address needs no switch");
}

/// The host runs out of descriptors: `accept()` fails until connections are
/// closed. The relay must stay up, keep the connections it has, and take new
/// ones once there is room again.
#[test]
fn survives_fd_exhaustion() {
    // Low enough that a hundred connections cannot all be held, high enough
    // for the relay to start (stdio, listener, state files, runtime).
    let mut relay = Relay::start_with_fd_limit(&[], Some(48));
    let veteran = Identity::new();
    let mut kept = online(&relay, &veteran.hello_v3());
    // The test process has its own, larger limit, so these connect; the
    // relay's side of those it can no longer accept stays in the kernel queue.
    let flood: Vec<TcpStream> = (0..120).filter_map(|_| TcpStream::connect(("127.0.0.1", relay.port)).ok()).collect();
    assert!(flood.len() > 100);
    std::thread::sleep(Duration::from_secs(2));
    assert!(relay.child.as_mut().unwrap().try_wait().unwrap().is_none(), "the relay is still running");
    drop(flood);
    // Room again: a new client is served, and the earlier connection never
    // noticed.
    let mut fresh = None;
    for _ in 0..20 {
        let s = relay.connect();
        let mut c = Client { s };
        c.send(&Identity::new().hello_v3());
        c.send(&[T_STATUS_REQUEST]);
        if c.read_frame(3_000).is_some_and(|f| f[0] == T_STATUS_RESPONSE) {
            fresh = Some(c);
            break;
        }
    }
    assert!(fresh.is_some(), "new connections are accepted after the shortage");
    assert!(relay.child.as_mut().unwrap().try_wait().unwrap().is_none());
    kept.barrier();
}

/// The health endpoint answers a probe, drops one that says nothing, and
/// keeps answering afterwards.
#[test]
fn health_endpoint_drops_silent_probes() {
    let health_port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let health = format!("127.0.0.1:{health_port}");
    let relay = Relay::start(&[("PIZZINI_RELAY_HEALTH_BIND", health.as_str())]);
    // Wait for the endpoint, which binds just after the main listener.
    let mut silent = None;
    for _ in 0..50 {
        match TcpStream::connect(("127.0.0.1", health_port)) {
            Ok(s) => {
                silent = Some(s);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    let mut silent = silent.expect("health endpoint");
    let started = Instant::now();
    assert!(raw_ended(&mut silent, 10), "a probe that sends nothing is closed");
    let waited = started.elapsed();
    assert!(waited >= Duration::from_secs(4) && waited < Duration::from_secs(9), "{waited:?}");
    let mut probe = TcpStream::connect(("127.0.0.1", health_port)).unwrap();
    probe.write_all(b"GET /healthz HTTP/1.1\r\n\r\n").unwrap();
    let mut reply = String::new();
    probe.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    drop(relay);
}
