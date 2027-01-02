//! End-to-end tests of the delivery-token chain frames of the relay binary:
//! DEREGISTER_CHAIN (type 15) and the CHAIN_NOTICE hints (type 16) a relay
//! sends back for refused registrations and refused delivery tokens. Each test starts a real relay process
//! on a loopback port with its own state directory and talks to it over TCP
//! with hand-built frames, the way an app would.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use libsignal_protocol::IdentityKeyPair;
use rand::TryRngCore;

const T_HELLO: u8 = 1;
const T_SEND: u8 = 2;
const T_ACK: u8 = 6;
const T_STATUS_REQUEST: u8 = 8;
const T_STATUS_RESPONSE: u8 = 9;
const T_REGISTER_CHAIN: u8 = 12;
const T_DEREGISTER_CHAIN: u8 = 15;
const T_CHAIN_NOTICE: u8 = 16;

const UNKNOWN_CHAIN: u8 = 1;
const STALE_TOKEN: u8 = 2;
const BAD_VALUE: u8 = 3;
const THROTTLED: u8 = 4;
const REG_CONFLICT: u8 = 17;
const REG_BAD_LENGTH: u8 = 18;
const REG_BAD_VERSION: u8 = 19;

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

    /// Start the relay and wait until THIS process has bound its port.
    ///
    /// The port is picked by binding port 0 and releasing it, so another test
    /// running in parallel can take it before our relay binds. A plain
    /// "can I connect?" probe then succeeds against the other test's relay
    /// while ours has already exited, and the test fails later with
    /// "connection refused" once that other relay stops. So we wait for our
    /// own child's "listening on" line (printed only after a successful
    /// bind) and, if the child exits first, retry on a fresh port. A restart
    /// keeps the port as long as it is still free.
    fn spawn(&mut self) {
        for attempt in 0..5 {
            if attempt > 0 {
                let l = TcpListener::bind("127.0.0.1:0").unwrap();
                self.port = l.local_addr().unwrap().port();
            }
            let mut child = Command::new(env!("CARGO_BIN_EXE_pizzini-relay"))
                .env("PIZZINI_RELAY_BIND", format!("127.0.0.1:{}", self.port))
                .env("PIZZINI_RELAY_HEALTH_BIND", "off")
                .env("PIZZINI_RELAY_STATE_DIR", self.state_dir.path())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn relay");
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
            match rx.recv_timeout(Duration::from_secs(20)) {
                Ok(()) => {
                    self.child = Some(child);
                    return;
                }
                Err(_) => {
                    // EOF before the line (bind failed) or no line in time.
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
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

    /// HELLO version 3: one device, the old layout.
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
}


/// A delivery-token chain (section 8.2), minted by the recipient device.
struct Chain {
    id: [u8; 16],
    positions: Vec<[u8; 32]>,
    length: u32,
    /// Chain step version: 0 is BLAKE3(x), 1 is BLAKE3(tag || x).
    version: u8,
}

impl Chain {
    fn new(tag: u8, length: u32) -> Chain {
        Self::versioned(tag, length, 0)
    }

    fn versioned(tag: u8, length: u32, version: u8) -> Chain {
        let mut positions = vec![[tag; 32]];
        for _ in 0..length {
            let last = *positions.last().unwrap();
            let next = if version == 0 {
                *blake3::hash(&last).as_bytes()
            } else {
                let mut h = blake3::Hasher::new();
                h.update(b"pizzini.chain-step.v1");
                h.update(&last);
                *h.finalize().as_bytes()
            };
            positions.push(next);
        }
        Chain { id: [tag; 16], positions, length, version }
    }

    /// 52 bytes for version 0, 53 with the version byte otherwise.
    fn register_frame(&self) -> Vec<u8> {
        let mut f = self.register_frame_v0_form();
        if self.version != 0 {
            f.push(self.version);
        }
        f
    }

    /// The 52 byte body whatever the chain's version.
    fn register_frame_v0_form(&self) -> Vec<u8> {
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
// Frames under test
// =====================================================================

/// DEREGISTER_CHAIN: type, chain id, mode.
fn deregister(id: &[u8; 16], mode: u8) -> Vec<u8> {
    let mut f = vec![T_DEREGISTER_CHAIN];
    f.extend_from_slice(id);
    f.push(mode);
    f
}

/// CHAIN_NOTICE as the relay sends it: type, reason, chain id.
fn notice(reason: u8, id: &[u8; 16]) -> Vec<u8> {
    let mut f = vec![T_CHAIN_NOTICE, reason];
    f.extend_from_slice(id);
    f
}

/// A registration frame of `chain` with another root: same id, other values.
fn conflicting(chain: &Chain) -> Vec<u8> {
    let mut f = chain.register_frame_v0_form();
    f[17] ^= 0xFF;
    f
}

/// Send one SEND with token `i` of `chain` to `to` and return the frame.
fn send_with(from: &mut Client, to: &Identity, chain: &Chain, i: u32, label: &str) -> Vec<u8> {
    let frame = send_v3(T_SEND, &to.id, 3600, &chain.token(i), &unique(label));
    from.send(&frame);
    from.barrier();
    frame
}

/// DEREGISTER_CHAIN with mode 0 ends the chain at once, for good: a token of
/// it no longer delivers, also after the relay was restarted.
#[test]
fn deregister_mode_0_removes_the_chain_and_the_removal_survives_a_restart() {
    let mut relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let chain = Chain::new(0x51, 16);
    {
        let mut cb = online(&relay, &b.hello_v3());
        cb.send(&chain.register_frame());
        cb.barrier();
        let mut ca = online(&relay, &a.hello_v3());
        let one = send_with(&mut ca, &b, &chain, 1, "before");
        cb.barrier();
        assert_eq!(cb.take(), vec![one]);
        cb.send(&deregister(&chain.id, 0));
        cb.barrier();
        send_with(&mut ca, &b, &chain, 2, "after");
        cb.barrier();
        assert!(cb.take().is_empty(), "a removed chain does not deliver");
    }
    relay.restart();
    let mut cb = online(&relay, &b.hello_v3());
    let mut ca = online(&relay, &a.hello_v3());
    send_with(&mut ca, &b, &chain, 3, "after restart");
    cb.barrier();
    assert!(cb.take().is_empty(), "the removal was not undone by the restart");
    // The chain id is free again: registering it afresh works.
    cb.send(&chain.register_frame());
    cb.barrier();
    let again = send_with(&mut ca, &b, &chain, 4, "again");
    cb.barrier();
    assert_eq!(cb.take(), vec![again]);
}

/// Mode 1 lets the chain run out: it keeps delivering (the seed of its
/// successor may still be in a queue). The end after seven days is covered by
/// the clock-driven tests of the register.
#[test]
fn deregister_mode_1_leaves_the_chain_valid() {
    let relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let chain = Chain::new(0x52, 16);
    let mut cb = online(&relay, &b.hello_v3());
    cb.send(&chain.register_frame());
    cb.send(&deregister(&chain.id, 1));
    cb.send(&deregister(&chain.id, 1));
    cb.barrier();
    let mut ca = online(&relay, &a.hello_v3());
    let one = send_with(&mut ca, &b, &chain, 1, "running out");
    cb.barrier();
    assert_eq!(cb.take(), vec![one]);
}

/// Another identity, an unknown chain and a chain of another owner change
/// nothing and get no answer.
#[test]
fn deregister_of_a_foreign_or_unknown_chain_does_nothing_and_says_nothing() {
    let relay = Relay::start();
    let (a, b, mallory) = (Identity::new(), Identity::new(), Identity::new());
    let chain = Chain::new(0x53, 16);
    let mut cb = online(&relay, &b.hello_v3());
    cb.send(&chain.register_frame());
    cb.barrier();
    let mut cm = online(&relay, &mallory.hello_v3());
    cm.send(&deregister(&chain.id, 0));
    cm.send(&deregister(&[0x99; 16], 0));
    cm.barrier();
    assert!(cm.take().is_empty(), "no answer, so no way to probe");
    let mut ca = online(&relay, &a.hello_v3());
    let one = send_with(&mut ca, &b, &chain, 1, "still there");
    cb.barrier();
    assert_eq!(cb.take(), vec![one]);
}

/// A body of the wrong length or with an unknown mode is dropped and the
/// connection stays; a frame longer than the limit for the type ends it; a
/// client may not send CHAIN_NOTICE.
#[test]
fn malformed_deregister_frames_are_dropped_and_clients_cannot_send_notices() {
    let relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let chain = Chain::new(0x54, 16);
    let mut cb = online(&relay, &b.hello_v3());
    cb.send(&chain.register_frame());
    cb.barrier();
    // Short bodies, an empty body and unknown modes.
    let mut short = vec![T_DEREGISTER_CHAIN];
    short.extend_from_slice(&chain.id);
    cb.send(&short);
    cb.send(&[T_DEREGISTER_CHAIN]);
    cb.send(&short[..9]);
    cb.send(&deregister(&chain.id, 2));
    cb.send(&deregister(&chain.id, 0xFF));
    cb.barrier();
    assert!(cb.take().is_empty());
    let mut ca = online(&relay, &a.hello_v3());
    let one = send_with(&mut ca, &b, &chain, 1, "survived");
    cb.barrier();
    assert_eq!(cb.take(), vec![one], "none of the malformed frames removed the chain");
    assert!(!cb.is_closed(), "the connection stays");
    // One byte over the limit for the type ends the connection.
    let mut long = deregister(&chain.id, 0);
    long.push(0);
    cb.send(&long);
    assert!(cb.is_closed());
    // A client that sends the relay's hint is in error.
    let mut cc = online(&relay, &Identity::new().hello_v3());
    cc.send(&notice(REG_CONFLICT, &[1; 16]));
    assert!(cc.is_closed());
}

/// A registration with a 53rd byte that is no step version is answered with a
/// hint that names the chain; nothing is stored. A client that does not know
/// the hint (here: one that ignores it) stays connected.
#[test]
fn a_bad_version_byte_gets_hint_19_and_the_connection_stays() {
    let relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let chain = Chain::versioned(0x55, 16, 1);
    let mut cb = online(&relay, &b.hello_v3());
    for (k, v) in [0u8, 2, 0xFF].into_iter().enumerate() {
        let mut f = chain.register_frame_v0_form();
        f.push(v);
        cb.send(&f);
        cb.barrier();
        let got = cb.take();
        assert_eq!(got, vec![notice(REG_BAD_VERSION, &chain.id)], "version byte {v} (round {k})");
    }
    let mut ca = online(&relay, &a.hello_v3());
    send_with(&mut ca, &b, &chain, 1, "nothing stored");
    cb.barrier();
    assert!(cb.take().is_empty());
    assert!(!cb.is_closed());
}

/// A body that is not of the right shape gets no hint: there is no chain to
/// name, and a hint for every garbage frame would be a free amplifier.
#[test]
fn a_malformed_registration_gets_no_hint() {
    let relay = Relay::start();
    let b = Identity::new();
    let chain = Chain::versioned(0x56, 16, 1);
    let mut cb = online(&relay, &b.hello_v3());
    let mut long = chain.register_frame_v0_form();
    long.extend_from_slice(&[1, 0]);
    cb.send(&long);
    cb.send(&chain.register_frame_v0_form()[..51]);
    cb.barrier();
    assert!(cb.take().is_empty());
}

/// The same chain id with other values is refused with hint 17, a length of 0
/// or over the limit with hint 18. An identical repeat is no conflict and
/// gets no hint.
#[test]
fn conflict_and_bad_length_get_hints_17_and_18() {
    let relay = Relay::start();
    let b = Identity::new();
    let chain = Chain::new(0x57, 16);
    let mut cb = online(&relay, &b.hello_v3());
    cb.send(&chain.register_frame());
    cb.send(&chain.register_frame());
    cb.barrier();
    assert!(cb.take().is_empty(), "a repeat is idempotent and silent");
    cb.send(&conflicting(&chain));
    cb.barrier();
    assert_eq!(cb.take(), vec![notice(REG_CONFLICT, &chain.id)]);
    // Length 0 and 32769 (the limit is 32768), as raw bodies.
    for (tag, length) in [(0x58u8, 0u32), (0x59, 32_769), (0x5A, u32::MAX)] {
        let mut f = vec![T_REGISTER_CHAIN];
        f.extend_from_slice(&[tag; 16]);
        f.extend_from_slice(&[0x77; 32]);
        f.extend_from_slice(&length.to_be_bytes());
        cb.send(&f);
        cb.barrier();
        assert_eq!(cb.take(), vec![notice(REG_BAD_LENGTH, &[tag; 16])], "length {length}");
    }
    // The limit itself registers.
    let mut ok = vec![T_REGISTER_CHAIN];
    ok.extend_from_slice(&[0x5B; 16]);
    ok.extend_from_slice(&[0x77; 32]);
    ok.extend_from_slice(&32_768u32.to_be_bytes());
    cb.send(&ok);
    cb.barrier();
    assert!(cb.take().is_empty());
}

/// A client that reads nothing and sends refused registrations at full speed
/// gets the burst and then two a second, far fewer than it sent, and its
/// connection stays up. (The cap of 4096 for the life of a connection is
/// tested at the unit of the hints, which cannot be reached here at two a
/// second.)
#[test]
fn a_client_that_reads_nothing_gets_a_paced_handful_of_hints() {
    let relay = Relay::start();
    let b = Identity::new();
    let chain = Chain::new(0x5C, 16);
    let mut cb = online(&relay, &b.hello_v3());
    cb.send(&chain.register_frame());
    cb.barrier();
    let started = Instant::now();
    let bad = conflicting(&chain);
    let mut burst = Vec::new();
    for _ in 0..600 {
        burst.extend_from_slice(&(bad.len() as u32).to_be_bytes());
        burst.extend_from_slice(&bad);
    }
    cb.s.write_all(&burst).unwrap();
    cb.barrier();
    let secs = started.elapsed().as_secs_f64();
    let hints = cb.take();
    assert!(hints.iter().all(|h| h == &notice(REG_CONFLICT, &chain.id)));
    assert!(hints.len() >= 32, "the burst is answered, got {}", hints.len());
    assert!(
        (hints.len() as f64) <= 32.0 + 2.0 * secs + 2.0,
        "{} hints in {secs:.1} s for 600 refused frames",
        hints.len()
    );
    assert!(!cb.is_closed());
}

/// A token with the wrong value for index `i` of `chain`.
fn token_with_wrong_value(chain: &Chain, i: u32) -> Vec<u8> {
    let mut t = chain.token(i);
    t[20] ^= 0xFF;
    t
}

/// Send one SEND with `token` to `to` and wait until the relay has handled it.
fn send_token(from: &mut Client, to: &Identity, token: &[u8], label: &str) -> Vec<u8> {
    let frame = send_v3(T_SEND, &to.id, 3600, token, &unique(label));
    from.send(&frame);
    from.barrier();
    frame
}

/// A SEND or ACK with a refused token tells the sender why, on its own
/// connection and naming the chain of the token: unknown chain, a replay or a
/// token out of range, a value that does not lead to the chain. A token of the
/// wrong length gets no hint, there is no chain to name. Nothing is
/// delivered, and the recipient hears nothing of it.
#[test]
fn a_refused_token_gets_hint_1_2_or_3_on_the_senders_connection() {
    let relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let chain = Chain::new(0x61, 16);
    let other = Chain::new(0x62, 16);
    let mut cb = online(&relay, &b.hello_v3());
    cb.send(&chain.register_frame());
    cb.barrier();
    let mut ca = online(&relay, &a.hello_v3());

    // A chain the recipient never registered.
    send_with(&mut ca, &b, &other, 1, "unknown");
    assert_eq!(ca.take(), vec![notice(UNKNOWN_CHAIN, &other.id)]);

    // The same for an ACK.
    let ack = send_v3(T_ACK, &b.id, 3600, &other.token(1), &unique("ack"));
    ca.send(&ack);
    ca.barrier();
    assert_eq!(ca.take(), vec![notice(UNKNOWN_CHAIN, &other.id)]);

    // A good token, then its replay and one far past the end of the chain.
    let one = send_with(&mut ca, &b, &chain, 1, "good");
    assert!(ca.take().is_empty(), "an accepted token gets no hint");
    send_with(&mut ca, &b, &chain, 1, "replay");
    assert_eq!(ca.take(), vec![notice(STALE_TOKEN, &chain.id)]);
    let mut past_end = chain.token(2);
    past_end[16..20].copy_from_slice(&17u32.to_be_bytes());
    send_token(&mut ca, &b, &past_end, "past the end");
    assert_eq!(ca.take(), vec![notice(STALE_TOKEN, &chain.id)]);

    // A value that is not on the chain.
    send_token(&mut ca, &b, &token_with_wrong_value(&chain, 2), "wrong value");
    assert_eq!(ca.take(), vec![notice(BAD_VALUE, &chain.id)]);

    // A token of the wrong length: refused, no hint.
    send_token(&mut ca, &b, &chain.token(2)[..51], "short");
    assert!(ca.take().is_empty());

    cb.barrier();
    assert_eq!(cb.take(), vec![one], "only the good token was delivered");
    assert!(!ca.is_closed());
}

/// A relay that lost its state (here: a new one with an empty state
/// directory) refuses the first token with hint 1. Once the recipient has
/// registered the chain again, the sender's next token is far above the new
/// counter, and it is accepted all the same, by catching up.
#[test]
fn a_relay_that_lost_its_state_takes_the_chain_again_at_a_high_index() {
    let relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let chain = Chain::new(0x63, 16_384);
    let mut cb = online(&relay, &b.hello_v3());
    let mut ca = online(&relay, &a.hello_v3());

    send_with(&mut ca, &b, &chain, 5000, "before the registration");
    assert_eq!(ca.take(), vec![notice(UNKNOWN_CHAIN, &chain.id)]);
    cb.barrier();
    assert!(cb.take().is_empty());

    cb.send(&chain.register_frame());
    cb.barrier();
    let at_5000 = send_with(&mut ca, &b, &chain, 5000, "after the registration");
    let next = send_with(&mut ca, &b, &chain, 5001, "one step on");
    assert!(ca.take().is_empty());
    cb.barrier();
    assert_eq!(cb.take(), vec![at_5000, next]);
}

/// The budget for catching up is two walks per chain. The third finds it
/// empty, nothing is delivered and the sender is told (hint 4); the counter
/// has not moved, so a small step goes through. A wrong value on a catch-up
/// uses the budget too, so repeating it is no way round the limit.
#[test]
fn catching_up_beyond_the_budget_gets_hint_4_and_wrong_values_spend_it() {
    let relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let chain = Chain::new(0x64, 16_384);
    let mut cb = online(&relay, &b.hello_v3());
    cb.send(&chain.register_frame());
    cb.barrier();
    let mut ca = online(&relay, &a.hello_v3());

    let first = send_with(&mut ca, &b, &chain, 1000, "first catch-up");
    let second = send_with(&mut ca, &b, &chain, 2000, "second catch-up");
    assert!(ca.take().is_empty());
    send_with(&mut ca, &b, &chain, 3000, "third catch-up");
    assert_eq!(ca.take(), vec![notice(THROTTLED, &chain.id)]);
    let small = send_with(&mut ca, &b, &chain, 2001, "small step");
    assert!(ca.take().is_empty(), "the counter stayed at 2000");
    cb.barrier();
    assert_eq!(cb.take(), vec![first, second, small]);

    let wrong = Chain::new(0x65, 16_384);
    cb.send(&wrong.register_frame());
    cb.barrier();
    for round in 0..2 {
        send_token(&mut ca, &b, &token_with_wrong_value(&wrong, 500), "wrong catch-up");
        assert_eq!(ca.take(), vec![notice(BAD_VALUE, &wrong.id)], "round {round}");
    }
    send_with(&mut ca, &b, &wrong, 500, "right value, budget gone");
    assert_eq!(ca.take(), vec![notice(THROTTLED, &wrong.id)]);
    cb.barrier();
    assert!(cb.take().is_empty());
}

/// The sender of a revoked chain hears hint 1 on every SEND, nothing reaches
/// the recipient and nothing is queued for it, and a relay restart does not
/// bring the chain back.
#[test]
fn a_sender_of_a_revoked_chain_gets_hint_1_and_delivers_nothing_also_after_a_restart() {
    let mut relay = Relay::start();
    let (a, b) = (Identity::new(), Identity::new());
    let chain = Chain::new(0x71, 64);
    {
        let mut cb = online(&relay, &b.hello_v3());
        cb.send(&chain.register_frame());
        cb.barrier();
        let mut ca = online(&relay, &a.hello_v3());
        let one = send_with(&mut ca, &b, &chain, 1, "before the block");
        cb.barrier();
        assert_eq!(cb.take(), vec![one]);
        assert!(ca.take().is_empty());
        cb.send(&deregister(&chain.id, 0));
        cb.barrier();
        for i in 2..6 {
            send_with(&mut ca, &b, &chain, i, "after the block");
            assert_eq!(ca.take(), vec![notice(UNKNOWN_CHAIN, &chain.id)], "token {i}");
        }
        cb.barrier();
        assert!(cb.take().is_empty());
    }
    relay.restart();
    let mut ca = online(&relay, &a.hello_v3());
    send_with(&mut ca, &b, &chain, 6, "after the restart");
    assert_eq!(ca.take(), vec![notice(UNKNOWN_CHAIN, &chain.id)]);
    // The recipient comes back and finds nothing queued for it.
    let mut cb = online(&relay, &b.hello_v3());
    cb.barrier();
    assert!(cb.take().is_empty(), "the refused frames were not queued");
}
