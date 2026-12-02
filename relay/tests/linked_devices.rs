//! End-to-end tests of the relay binary: protocol version 3 compatibility and
//! protocol version 4 linked devices. Each test starts a real relay process on
//! a loopback port with its own state directory and talks to it over TCP with
//! hand-built frames, the way an app would.
//!
//! Frame layouts under test are specified in docs/PROTOCOL.md sections 7.4a to
//! 7.12a.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use libsignal_protocol::IdentityKeyPair;
use rand::TryRngCore;

const T_HELLO: u8 = 1;
const T_SEND: u8 = 2;
const T_BUNDLE_REQUEST: u8 = 3;
const T_BUNDLE_RESPONSE: u8 = 4;
const T_REGISTER_PUSH: u8 = 5;
const T_ACK: u8 = 6;
const T_STATUS_REQUEST: u8 = 8;
const T_STATUS_RESPONSE: u8 = 9;
const T_DEREGISTER_PUSH: u8 = 11;
const T_REGISTER_CHAIN: u8 = 12;
const T_CHAIN_SEED_DELIVERY: u8 = 13;

// ---------------------------------------------------------------------
// Relay process
// ---------------------------------------------------------------------

struct Relay {
    child: Option<Child>,
    port: u16,
    state_dir: tempfile::TempDir,
}

impl Relay {
    fn start() -> Relay {
        Self::start_in(tempfile::tempdir().unwrap())
    }

    fn start_in(state_dir: tempfile::TempDir) -> Relay {
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut r = Relay { child: None, port, state_dir };
        r.spawn();
        r
    }

    fn spawn(&mut self) {
        let child = Command::new(env!("CARGO_BIN_EXE_pizzini-relay"))
            .env("PIZZINI_RELAY_BIND", format!("127.0.0.1:{}", self.port))
            .env("PIZZINI_RELAY_HEALTH_BIND", "off")
            .env("PIZZINI_RELAY_STATE_DIR", self.state_dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn relay");
        self.child = Some(child);
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if TcpStream::connect(("127.0.0.1", self.port)).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("relay did not start listening");
    }

    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    /// Stop the process and start it again on the same state directory.
    fn restart(&mut self) {
        self.kill();
        self.spawn();
    }

    fn connect(&self) -> TcpStream {
        let s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.set_nodelay(true).unwrap();
        s
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.kill();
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

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        self.kp.private_key().calculate_signature(msg, &mut rng).unwrap().to_vec()
    }

    /// HELLO v3, section 7.4.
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
        let mut f = vec![T_HELLO, 3];
        blob(&mut f, &self.id);
        blob(&mut f, &vk);
        f.extend_from_slice(&ts.to_be_bytes());
        blob(&mut f, &nonce);
        blob(&mut f, &self.sign(&signed));
        f
    }

    /// HELLO v4, section 7.4a. `tag` and `signed_device` are parameters so
    /// tests can produce deliberately wrong signatures.
    fn hello_v4_custom(
        &self,
        device: u8,
        tag: &[u8],
        signed_device: u8,
        ts: u64,
        nonce: [u8; 16],
    ) -> Vec<u8> {
        let vk = [7u8; 33];
        let mut signed = Vec::new();
        signed.extend_from_slice(&(tag.len() as u16).to_be_bytes());
        signed.extend_from_slice(tag);
        signed.extend_from_slice(&self.id);
        signed.extend_from_slice(&vk);
        signed.extend_from_slice(&ts.to_be_bytes());
        signed.extend_from_slice(&nonce);
        signed.push(signed_device);
        let mut f = vec![T_HELLO, 4];
        blob(&mut f, &self.id);
        blob(&mut f, &vk);
        f.extend_from_slice(&ts.to_be_bytes());
        blob(&mut f, &nonce);
        f.push(device);
        blob(&mut f, &self.sign(&signed));
        f
    }

    fn hello_v4(&self, device: u8) -> Vec<u8> {
        self.hello_v4_custom(device, b"pizzini.hello.v4", device, now_secs(), rand::random())
    }
}

/// A delivery-token chain (section 8.2), minted by the recipient device.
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

fn send_v3(typ: u8, to: &[u8], ttl: u32, token: &[u8], sealed: &[u8]) -> Vec<u8> {
    let mut f = vec![typ];
    blob(&mut f, to);
    f.extend_from_slice(&ttl.to_be_bytes());
    blob(&mut f, token);
    f.extend_from_slice(sealed);
    f
}

fn send_v4(typ: u8, to: &[u8], to_dev: u8, ttl: u32, token: &[u8], sealed: &[u8]) -> Vec<u8> {
    let mut f = vec![typ];
    blob(&mut f, to);
    f.push(to_dev);
    f.extend_from_slice(&ttl.to_be_bytes());
    blob(&mut f, token);
    f.extend_from_slice(sealed);
    f
}

fn routed_v3(typ: u8, to: &[u8], from: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut f = vec![typ];
    blob(&mut f, to);
    blob(&mut f, from);
    f.extend_from_slice(rest);
    f
}

fn routed_v4(typ: u8, to: &[u8], to_dev: u8, from: &[u8], from_dev: u8, rest: &[u8]) -> Vec<u8> {
    let mut f = vec![typ];
    blob(&mut f, to);
    f.push(to_dev);
    blob(&mut f, from);
    f.push(from_dev);
    f.extend_from_slice(rest);
    f
}

fn unique(label: &str) -> Vec<u8> {
    let n: [u8; 8] = rand::random();
    let mut v = label.as_bytes().to_vec();
    v.extend_from_slice(&n);
    v
}

// ---------------------------------------------------------------------
// Client connection
// ---------------------------------------------------------------------

struct Client {
    s: TcpStream,
    inbox: Vec<Vec<u8>>,
}

impl Client {
    fn open(relay: &Relay, hello: &[u8]) -> Client {
        let mut c = Client { s: relay.connect(), inbox: Vec::new() };
        c.send(hello);
        c
    }

    fn send(&mut self, payload: &[u8]) {
        let mut buf = (payload.len() as u32).to_be_bytes().to_vec();
        buf.extend_from_slice(payload);
        self.s.write_all(&buf).unwrap();
    }

    /// Read one frame, waiting at most `ms`. `None` on timeout or close.
    fn read_frame(&mut self, ms: u64) -> Option<Vec<u8>> {
        self.s.set_read_timeout(Some(Duration::from_millis(ms))).unwrap();
        let mut len = [0u8; 4];
        match self.s.read_exact(&mut len) {
            Ok(()) => {}
            Err(_) => return None,
        }
        let n = u32::from_be_bytes(len) as usize;
        self.s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = vec![0u8; n];
        self.s.read_exact(&mut buf).ok()?;
        Some(buf)
    }

    /// Round trip a STATUS_REQUEST. The relay handles frames of one
    /// connection in order, so the response proves everything this client sent
    /// before it has been processed. Frames that arrive first land in the
    /// inbox. Returns the STATUS_RESPONSE payload.
    fn barrier(&mut self) -> Vec<u8> {
        self.send(&[T_STATUS_REQUEST]);
        loop {
            let f = self.read_frame(60_000).expect("STATUS_RESPONSE");
            if f[0] == T_STATUS_RESPONSE {
                return f;
            }
            self.inbox.push(f);
        }
    }

    /// Everything delivered so far (after a barrier), oldest first.
    fn take(&mut self) -> Vec<Vec<u8>> {
        while let Some(f) = self.read_frame(150) {
            if f[0] != T_STATUS_RESPONSE {
                self.inbox.push(f);
            }
        }
        std::mem::take(&mut self.inbox)
    }

    /// True if the relay closed this connection (EOF or reset) within 2 s.
    /// Frames still in flight are read and ignored.
    fn is_closed(&mut self) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        self.s.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let mut buf = [0u8; 4096];
        while Instant::now() < deadline {
            match self.s.read(&mut buf) {
                Ok(0) => return true,
                Ok(_) => continue,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    continue
                }
                Err(_) => return true,
            }
        }
        false
    }
}

/// Connect, say HELLO and wait until the relay has processed it.
fn online(relay: &Relay, hello: &[u8]) -> Client {
    let mut c = Client::open(relay, hello);
    c.barrier();
    c
}

// =====================================================================
// Version 3 compatibility
// =====================================================================

/// A complete version 3 exchange: every frame a v3 client can send reaches a
/// v3 recipient as exactly the bytes the sender wrote, online and after a
/// queue drain. This is the compatibility guarantee for apps that have not
/// been updated.
#[test]
fn v3_flow_is_unchanged_byte_for_byte() {
    let relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let chain_b = Chain::new(0xB1, 32);

    let mut cb = online(&relay, &b.hello_v3());
    cb.send(&chain_b.register_frame());
    cb.barrier();
    let mut ca = online(&relay, &a.hello_v3());

    // SEND while B is online.
    let send1 = send_v3(T_SEND, &b.id, 3600, &chain_b.token(1), &unique("one"));
    ca.send(&send1);
    // ACK shares the layout.
    let ack = send_v3(T_ACK, &b.id, 3600, &chain_b.token(2), &unique("ack"));
    ca.send(&ack);
    // BUNDLE_RESPONSE and CHAIN_SEED_DELIVERY carry from_id.
    let bundle = routed_v3(T_BUNDLE_RESPONSE, &b.id, &a.id, &unique("bundle"));
    ca.send(&bundle);
    let seed = routed_v3(T_CHAIN_SEED_DELIVERY, &b.id, &a.id, &unique("seed"));
    ca.send(&seed);
    ca.barrier();
    assert_eq!(cb.take(), vec![send1.clone(), ack.clone(), bundle.clone(), seed.clone()]);

    // B goes offline; the same kinds are queued and drained on the next HELLO.
    drop(cb);
    std::thread::sleep(Duration::from_millis(300));
    let send2 = send_v3(T_SEND, &b.id, 3600, &chain_b.token(3), &unique("two"));
    let seed2 = routed_v3(T_CHAIN_SEED_DELIVERY, &b.id, &a.id, &unique("seed2"));
    ca.send(&send2);
    ca.send(&seed2);
    ca.barrier();
    let mut cb = online(&relay, &b.hello_v3());
    assert_eq!(cb.take(), vec![send2, seed2], "queue drain returns the original bytes in order");

    // Replaying an already used token index is still dropped.
    ca.send(&send_v3(T_SEND, &b.id, 3600, &chain_b.token(3), &unique("replay")));
    ca.barrier();
    assert!(cb.take().is_empty());
}

/// STATUS_RESPONSE carries the protocol version of the asking connection, so a
/// v3 client sees the byte it always saw.
#[test]
fn status_response_reports_the_connection_version() {
    let relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let mut c3 = online(&relay, &a.hello_v3());
    let mut c4 = online(&relay, &b.hello_v4(1));
    assert_eq!(c3.barrier()[1], 3);
    assert_eq!(c4.barrier()[1], 4);
}

/// A v3 peer and a v4 peer talk through device 1: the relay renders each frame
/// in the layout of the connection that receives it.
#[test]
fn v3_and_v4_peers_interoperate_on_device_one() {
    let relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let chain_b = Chain::new(0xB1, 16);
    let chain_a = Chain::new(0xA1, 16);

    // v3 sender A to v4 receiver B/1.
    let mut cb = online(&relay, &b.hello_v4(1));
    cb.send(&chain_b.register_frame());
    let mut ca = online(&relay, &a.hello_v3());
    ca.send(&chain_a.register_frame());
    ca.barrier();
    cb.barrier();

    let sealed = unique("from-v3");
    ca.send(&send_v3(T_SEND, &b.id, 600, &chain_b.token(1), &sealed));
    ca.send(&routed_v3(T_CHAIN_SEED_DELIVERY, &b.id, &a.id, b"seed"));
    ca.send(&routed_v3(T_BUNDLE_RESPONSE, &b.id, &a.id, b"bundle"));
    ca.barrier();
    assert_eq!(
        cb.take(),
        vec![
            send_v4(T_SEND, &b.id, 1, 600, &chain_b.token(1), &sealed),
            routed_v4(T_CHAIN_SEED_DELIVERY, &b.id, 1, &a.id, 1, b"seed"),
            routed_v4(T_BUNDLE_RESPONSE, &b.id, 1, &a.id, 1, b"bundle"),
        ],
        "a v4 receiver gets the v4 layout with device 1 on both sides",
    );

    // v4 sender B/1 to v3 receiver A.
    let sealed = unique("from-v4");
    cb.send(&send_v4(T_ACK, &a.id, 1, 600, &chain_a.token(1), &sealed));
    cb.send(&routed_v4(T_CHAIN_SEED_DELIVERY, &a.id, 1, &b.id, 1, b"seed2"));
    cb.barrier();
    assert_eq!(
        ca.take(),
        vec![
            send_v3(T_ACK, &a.id, 600, &chain_a.token(1), &sealed),
            routed_v3(T_CHAIN_SEED_DELIVERY, &a.id, &b.id, b"seed2"),
        ],
        "a v3 receiver gets the v3 layout, no device bytes",
    );

    // A v3 receiver that is offline gets a v4 frame queued in canonical form
    // and rendered back to v3 on drain.
    drop(ca);
    std::thread::sleep(Duration::from_millis(300));
    let sealed = unique("queued-for-v3");
    cb.send(&send_v4(T_SEND, &a.id, 1, 600, &chain_a.token(2), &sealed));
    cb.barrier();
    let mut ca = online(&relay, &a.hello_v3());
    assert_eq!(ca.take(), vec![send_v3(T_SEND, &a.id, 600, &chain_a.token(2), &sealed)]);
}

// =====================================================================
// Version 4: HELLO
// =====================================================================

#[test]
fn v4_hello_rejects_bad_device_ids_tags_and_replays() {
    let relay = Relay::start();
    let a = Identity::new();

    // Device ids outside 1..=5 close the connection.
    for bad in [0u8, 6, 255] {
        let mut c = Client::open(&relay, &a.hello_v4_custom(bad, b"pizzini.hello.v4", bad, now_secs(), rand::random()));
        assert!(c.is_closed(), "device id {bad} must be refused");
    }
    // Signed under the v3 tag: does not verify as v4.
    let mut c = Client::open(&relay, &a.hello_v4_custom(2, b"pizzini.hello.v3", 2, now_secs(), rand::random()));
    assert!(c.is_closed(), "v3 tag on a v4 HELLO");
    // Signature made over another device id than the one sent.
    let mut c = Client::open(&relay, &a.hello_v4_custom(3, b"pizzini.hello.v4", 2, now_secs(), rand::random()));
    assert!(c.is_closed(), "device id is covered by the signature");
    // Stale timestamp.
    let mut c = Client::open(&relay, &a.hello_v4_custom(1, b"pizzini.hello.v4", 1, now_secs() - 600, rand::random()));
    assert!(c.is_closed(), "stale timestamp");
    // Truncated: no device byte.
    let mut h = a.hello_v4(1);
    let sig_len = 2 + 64;
    let dev_pos = h.len() - sig_len - 1;
    h.remove(dev_pos);
    let mut c = Client::open(&relay, &h);
    assert!(c.is_closed(), "missing device byte");
    // Unknown version.
    let mut h = a.hello_v4(1);
    h[1] = 5;
    let mut c = Client::open(&relay, &h);
    assert!(c.is_closed(), "version 5");

    // An honest HELLO works, and an exact replay of it does not.
    let hello = a.hello_v4(2);
    let mut ok = online(&relay, &hello);
    ok.barrier();
    let mut replay = Client::open(&relay, &hello);
    assert!(replay.is_closed(), "replayed (peer_id, nonce)");
}

/// A v3 HELLO signature cannot be reused as a v4 one, nor the other way
/// round: the signed bytes differ by tag, and v4 also signs the device.
#[test]
fn hello_signatures_do_not_cross_versions() {
    let relay = Relay::start();
    let a = Identity::new();
    let v3 = a.hello_v3();
    // Re-label the v3 HELLO as v4 by changing the version byte and inserting a
    // device byte before the signature.
    let mut as_v4 = v3.clone();
    as_v4[1] = 4;
    let at = as_v4.len() - 66;
    as_v4.insert(at, 1);
    let mut c = Client::open(&relay, &as_v4);
    assert!(c.is_closed());
}

// =====================================================================
// Version 4: routing, queues, limits
// =====================================================================

#[test]
fn v4_routes_to_the_addressed_device_only() {
    let relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let (chain_b1, chain_b2) = (Chain::new(0xC1, 16), Chain::new(0xC2, 16));

    let mut b1 = online(&relay, &b.hello_v4(1));
    let mut b2 = online(&relay, &b.hello_v4(2));
    b1.send(&chain_b1.register_frame());
    b2.send(&chain_b2.register_frame());
    b1.barrier();
    b2.barrier();
    let mut a1 = online(&relay, &a.hello_v4(1));

    let s_to_1 = send_v4(T_SEND, &b.id, 1, 600, &chain_b1.token(1), &unique("to1"));
    let s_to_2 = send_v4(T_SEND, &b.id, 2, 600, &chain_b2.token(1), &unique("to2"));
    a1.send(&s_to_1);
    a1.send(&s_to_2);
    a1.barrier();
    assert_eq!(b1.take(), vec![s_to_1]);
    assert_eq!(b2.take(), vec![s_to_2]);

    // The chain registered by device 2 does not authorize frames for device 1.
    let wrong = send_v4(T_SEND, &b.id, 1, 600, &chain_b2.token(2), &unique("wrong-chain"));
    a1.send(&wrong);
    // Device 3 never registered a chain and is not connected.
    let none = send_v4(T_SEND, &b.id, 3, 600, &chain_b1.token(2), &unique("no-such-device"));
    a1.send(&none);
    a1.barrier();
    assert!(b1.take().is_empty());
    assert!(b2.take().is_empty());

    // Device 2's chain index 2 was not consumed by the refused frame above.
    let again = send_v4(T_SEND, &b.id, 2, 600, &chain_b2.token(2), &unique("still-valid"));
    a1.send(&again);
    a1.barrier();
    assert_eq!(b2.take(), vec![again]);

    // Frames for the second device are not delivered to a sender's own other
    // devices either: an account's devices are separate routes.
    let mut a2 = online(&relay, &a.hello_v4(2));
    a2.barrier();
    assert!(a2.take().is_empty());
}

#[test]
fn v4_offline_queue_is_per_device() {
    let relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let (chain_b1, chain_b2) = (Chain::new(0xD1, 16), Chain::new(0xD2, 16));

    // Device 1 online registers, device 2 registers and goes away.
    let mut b1 = online(&relay, &b.hello_v4(1));
    b1.send(&chain_b1.register_frame());
    let mut b2 = online(&relay, &b.hello_v4(2));
    b2.send(&chain_b2.register_frame());
    b1.barrier();
    b2.barrier();
    drop(b2);
    std::thread::sleep(Duration::from_millis(300));

    let mut a1 = online(&relay, &a.hello_v4(1));
    let f_online = send_v4(T_SEND, &b.id, 1, 600, &chain_b1.token(1), &unique("online-to-1"));
    let f_q1 = send_v4(T_SEND, &b.id, 2, 600, &chain_b2.token(1), &unique("queued-1"));
    let f_q2 = routed_v4(T_CHAIN_SEED_DELIVERY, &b.id, 2, &a.id, 1, b"seed-for-2");
    let f_q3 = send_v4(T_ACK, &b.id, 2, 600, &chain_b2.token(2), &unique("queued-2"));
    for f in [&f_online, &f_q1, &f_q2, &f_q3] {
        a1.send(f);
    }
    a1.barrier();
    assert_eq!(b1.take(), vec![f_online], "device 1 sees only its own frame");

    // Device 2 comes back: its queue drains, in order, and only to it.
    let mut b2 = online(&relay, &b.hello_v4(2));
    assert_eq!(b2.take(), vec![f_q1, f_q2, f_q3]);
    // Device 1 reconnecting finds nothing left that belongs to device 2.
    drop(b1);
    std::thread::sleep(Duration::from_millis(300));
    let mut b1 = online(&relay, &b.hello_v4(1));
    assert!(b1.take().is_empty());
}

#[test]
fn queues_survive_a_restart_per_device() {
    let mut relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let (chain_b1, chain_b2) = (Chain::new(0xE1, 16), Chain::new(0xE2, 16));
    {
        let mut b1 = online(&relay, &b.hello_v4(1));
        b1.send(&chain_b1.register_frame());
        let mut b2 = online(&relay, &b.hello_v4(2));
        b2.send(&chain_b2.register_frame());
        b1.barrier();
        b2.barrier();
    }
    std::thread::sleep(Duration::from_millis(300));
    let mut a1 = online(&relay, &a.hello_v4(1));
    let f1 = send_v4(T_SEND, &b.id, 1, 3600, &chain_b1.token(1), &unique("q1"));
    let f2 = send_v4(T_SEND, &b.id, 2, 3600, &chain_b2.token(1), &unique("q2"));
    a1.send(&f1);
    a1.send(&f2);
    a1.barrier();
    drop(a1);
    // The queue file is written by a task every 5 seconds.
    std::thread::sleep(Duration::from_secs(7));
    relay.restart();

    let mut b2 = online(&relay, &b.hello_v4(2));
    assert_eq!(b2.take(), vec![f2]);
    let mut b1 = online(&relay, &b.hello_v4(1));
    assert_eq!(b1.take(), vec![f1]);
    // Chain state survived too: index 2 of device 2's chain is next.
    let mut a1 = online(&relay, &a.hello_v4(1));
    let next = send_v4(T_SEND, &b.id, 2, 600, &chain_b2.token(2), &unique("after-restart"));
    a1.send(&next);
    a1.barrier();
    assert_eq!(b2.take(), vec![next]);
}

#[test]
fn new_hello_replaces_only_the_same_device() {
    let relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let (chain_b1, chain_b2) = (Chain::new(0xF1, 16), Chain::new(0xF2, 16));

    let mut b1_old = online(&relay, &b.hello_v4(1));
    b1_old.send(&chain_b1.register_frame());
    let mut b2 = online(&relay, &b.hello_v4(2));
    b2.send(&chain_b2.register_frame());
    b1_old.barrier();
    b2.barrier();

    // A second HELLO for (b, 1) takes the route. The old connection is no
    // longer routed to: frames go to the new one only.
    let mut b1_new = online(&relay, &b.hello_v4(1));

    let mut a1 = online(&relay, &a.hello_v4(1));
    let f1 = send_v4(T_SEND, &b.id, 1, 600, &chain_b1.token(1), &unique("n1"));
    let f2 = send_v4(T_SEND, &b.id, 2, 600, &chain_b2.token(1), &unique("n2"));
    a1.send(&f1);
    a1.send(&f2);
    a1.barrier();
    assert_eq!(b1_new.take(), vec![f1]);
    assert!(b1_old.take().is_empty(), "the replaced connection receives nothing");
    assert_eq!(b2.take(), vec![f2], "device 2 was not disturbed");

    // A v3 HELLO is device 1 as well and replaces the v4 connection.
    let mut b1_v3 = online(&relay, &b.hello_v3());
    let sealed = unique("n3");
    a1.send(&send_v4(T_SEND, &b.id, 1, 600, &chain_b1.token(2), &sealed));
    a1.barrier();
    // Rendered for the v3 connection: no device byte.
    assert_eq!(
        b1_v3.take(),
        vec![send_v3(T_SEND, &b.id, 600, &chain_b1.token(2), &sealed)],
    );
    assert!(b1_new.take().is_empty());
}

#[test]
fn five_devices_connect_at_once_and_a_sixth_is_refused() {
    let relay = Relay::start();
    let b = Identity::new();
    let mut conns: Vec<Client> = (1..=5).map(|d| online(&relay, &b.hello_v4(d))).collect();
    for c in conns.iter_mut() {
        c.barrier();
    }
    let mut sixth = Client::open(&relay, &b.hello_v4_custom(6, b"pizzini.hello.v4", 6, now_secs(), rand::random()));
    assert!(sixth.is_closed());
    // The five are still up.
    for c in conns.iter_mut() {
        assert_eq!(c.barrier()[0], T_STATUS_RESPONSE);
    }
}

#[test]
fn addressing_rules_drop_bad_frames() {
    let relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let chain_b = Chain::new(0xA7, 16);
    let mut b1 = online(&relay, &b.hello_v4(1));
    b1.send(&chain_b.register_frame());
    b1.barrier();
    let mut a2 = online(&relay, &a.hello_v4(2));

    // Destination device out of range: dropped (no queue can ever exist for it).
    for bad in [0u8, 6, 200] {
        a2.send(&send_v4(T_SEND, &b.id, bad, 600, &chain_b.token(1), &unique("range")));
        a2.send(&routed_v4(T_CHAIN_SEED_DELIVERY, &b.id, bad, &a.id, 2, b"x"));
        a2.send(&routed_v4(T_BUNDLE_RESPONSE, &b.id, bad, &a.id, 2, b"x"));
    }
    // Sender device in the frame is not the connection's device: dropped.
    a2.send(&routed_v4(T_CHAIN_SEED_DELIVERY, &b.id, 1, &a.id, 3, b"spoof"));
    a2.send(&routed_v4(T_BUNDLE_RESPONSE, &b.id, 1, &a.id, 1, b"spoof"));
    // from_id of someone else: dropped (unchanged rule).
    a2.send(&routed_v4(T_BUNDLE_RESPONSE, &b.id, 1, &b.id, 2, b"spoof"));
    a2.barrier();
    assert!(b1.take().is_empty());
    // The token index was not consumed by the refused frames.
    let ok = send_v4(T_SEND, &b.id, 1, 600, &chain_b.token(1), &unique("ok"));
    a2.send(&ok);
    // And the correct from_device is delivered.
    let seed = routed_v4(T_CHAIN_SEED_DELIVERY, &b.id, 1, &a.id, 2, b"good");
    a2.send(&seed);
    a2.barrier();
    assert_eq!(b1.take(), vec![ok, seed]);
}

#[test]
fn bundle_request_is_routed_and_limited_per_device() {
    let relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let nonce = mine_hashcash(&b.id);

    let mut b1 = online(&relay, &b.hello_v4(1));
    let mut b2 = online(&relay, &b.hello_v4(2));
    let mut a1 = online(&relay, &a.hello_v4(1));

    // Eight requests per hour reach device 1; the ninth is dropped.
    let req = |to_dev: u8, from_dev: u8| {
        let mut f = vec![T_BUNDLE_REQUEST];
        blob(&mut f, &b.id);
        f.push(to_dev);
        blob(&mut f, &a.id);
        f.push(from_dev);
        f.extend_from_slice(&nonce.to_be_bytes());
        f
    };
    for _ in 0..9 {
        a1.send(&req(1, 1));
    }
    // The cap is per device: device 2 still gets its own budget.
    a1.send(&req(2, 1));
    // from_device that is not the connection's device is dropped.
    a1.send(&req(2, 4));
    a1.barrier();
    assert_eq!(b1.take().len(), 8, "per (recipient, device, hour) cap of 8");
    assert_eq!(b2.take(), vec![req(2, 1)]);
}

/// Find a nonce that satisfies the 22-bit first-contact proof of section 8.1
/// for `recipient`. Uses all cores; takes a few seconds.
fn mine_hashcash(recipient: &[u8]) -> u64 {
    let hour = now_secs() / 3600;
    let mut chal = blake3::Hasher::new();
    chal.update(b"pizzini.hashcash.bundle.v1");
    chal.update(&(recipient.len() as u16).to_be_bytes());
    chal.update(recipient);
    chal.update(&hour.to_be_bytes());
    let challenge = *chal.finalize().as_bytes();
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4) as u64;
    let found = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let found = found.clone();
            std::thread::spawn(move || {
                let mut n = t;
                loop {
                    if found.load(std::sync::atomic::Ordering::Relaxed) != u64::MAX {
                        return;
                    }
                    let mut h = blake3::Hasher::new();
                    h.update(&challenge);
                    h.update(&n.to_be_bytes());
                    let out = *h.finalize().as_bytes();
                    let zeros = {
                        let mut z = 0u32;
                        for b in out {
                            if b == 0 {
                                z += 8;
                            } else {
                                z += b.leading_zeros();
                                break;
                            }
                        }
                        z
                    };
                    if zeros >= 22 {
                        found.fetch_min(n, std::sync::atomic::Ordering::Relaxed);
                        return;
                    }
                    n += threads;
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    found.load(std::sync::atomic::Ordering::Relaxed)
}

/// REGISTER_PUSH and DEREGISTER_PUSH act on the connection's own device. The
/// relay has no APNs configured here, so the observable part is that the
/// frames are accepted from every device without closing the connection and
/// that a one-byte DEREGISTER_PUSH for one device does not disturb another.
/// The per-device storage itself is covered by the store unit tests.
#[test]
fn push_frames_are_accepted_per_device() {
    let relay = Relay::start();
    let b = Identity::new();
    let mut b1 = online(&relay, &b.hello_v4(1));
    let mut b2 = online(&relay, &b.hello_v4(2));
    let mut reg = vec![T_REGISTER_PUSH];
    blob(&mut reg, &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x01, 0x02]);
    b1.send(&reg);
    b2.send(&reg);
    b2.send(&[T_DEREGISTER_PUSH]);
    assert_eq!(b1.barrier()[0], T_STATUS_RESPONSE);
    assert_eq!(b2.barrier()[0], T_STATUS_RESPONSE);
}
