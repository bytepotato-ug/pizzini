//! End-to-end tests of the post-quantum channel and HELLO v5 against the real relay binary (docs/PROTOCOL.md 7.14): the keys are
//! made by the binary's own `channel-keygen`, a client speaks the handshake and the records the way the app does, and an
//! old client (plain HELLO v3 and v4) still works next to it.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libsignal_protocol::{IdentityKeyPair, KeyPair};
use pizzini_relay_channel::{client_start, ClientRandom, Opener, PinnedKey, Sealer};
use rand::TryRngCore;

/// The signing side of `crypto-core/src/pq.rs`, rebuilt here from the primitive so that this test does not link the crypto
/// core (the relay does not either). `client-core/tests/pq_channel_e2e.rs` checks the relay against the real thing.
mod pq {
    use libcrux_ml_dsa::ml_dsa_65;
    use sha2::{Digest, Sha256};

    pub const CTX_CERT: &[u8] = b"pizzini.pq.cert.v1";

    pub fn new_seed() -> [u8; 32] {
        rand::random()
    }
    pub fn public_key(seed: &[u8; 32]) -> Vec<u8> {
        ml_dsa_65::generate_key_pair(*seed).verification_key.as_ref().to_vec()
    }
    pub fn sign(seed: &[u8; 32], msg: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
        let kp = ml_dsa_65::generate_key_pair(*seed);
        ml_dsa_65::sign(&kp.signing_key, msg, ctx, rand::random()).ok().map(|s| s.as_ref().to_vec())
    }
    pub fn cert_body_for(identity: &[u8], pk: &[u8], created_at: u64) -> Vec<u8> {
        let mut b = vec![1u8];
        b.extend_from_slice(identity);
        b.extend_from_slice(pk);
        b.extend_from_slice(&created_at.to_be_bytes());
        b
    }
    pub fn cert_classic_input(body: &[u8]) -> Vec<u8> {
        [&b"pizzini.pq-cert.v1"[..], body].concat()
    }
    pub fn cert_assemble(body: &[u8], classic: &[u8], pq: &[u8]) -> Vec<u8> {
        let mut out = body.to_vec();
        out.extend_from_slice(&(classic.len() as u16).to_be_bytes());
        out.extend_from_slice(classic);
        out.extend_from_slice(&(pq.len() as u16).to_be_bytes());
        out.extend_from_slice(pq);
        out
    }
    pub fn fingerprint_of_body(body: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"pizzini.pq-id-fp.v1");
        h.update(body);
        h.finalize().into()
    }
}

const T_HELLO: u8 = 1;
const T_STATUS_REQUEST: u8 = 8;
const T_STATUS_RESPONSE: u8 = 9;
const T_CHAIN_SEED_DELIVERY: u8 = 13;

// ───── relay process ─────────────────────────────────────────────────────────────────────────────────────────────────

struct Relay {
    child: Option<Child>,
    port: u16,
    state_dir: tempfile::TempDir,
    keys_dir: tempfile::TempDir,
    env: Vec<(String, String)>,
}

fn keygen(dir: &std::path::Path) -> (PinnedKey, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pizzini-relay")).args(["channel-keygen", dir.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    let line = |label: &str| text.lines().find_map(|l| l.strip_prefix(label)).unwrap().trim().to_string();
    (PinnedKey::from_hex(&line("pinned key")).unwrap(), line("fingerprint"))
}

impl Relay {
    /// `with_keys`: make one channel key and tell the relay where it is. `extra`: more environment.
    fn start(with_keys: bool, extra: &[(&str, &str)]) -> (Relay, Option<PinnedKey>) {
        let keys_dir = tempfile::tempdir().unwrap();
        let pinned = with_keys.then(|| keygen(keys_dir.path()).0);
        let mut env: Vec<(String, String)> = extra.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        if with_keys {
            env.push(("PIZZINI_RELAY_CHANNEL_KEYS".into(), keys_dir.path().to_str().unwrap().into()));
        }
        let mut r = Relay { child: None, port: 0, state_dir: tempfile::tempdir().unwrap(), keys_dir, env };
        r.spawn();
        (r, pinned)
    }

    fn spawn(&mut self) {
        for attempt in 0..5 {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            self.port = l.local_addr().unwrap().port();
            drop(l);
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_pizzini-relay"));
            cmd.env("PIZZINI_RELAY_BIND", format!("127.0.0.1:{}", self.port))
                .env("PIZZINI_RELAY_HEALTH_BIND", "off")
                .env("PIZZINI_RELAY_STATE_DIR", self.state_dir.path())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            for (k, v) in &self.env {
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
            match rx.recv_timeout(Duration::from_secs(20)) {
                Ok(()) => {
                    self.child = Some(child);
                    return;
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = attempt;
                }
            }
        }
        panic!("relay did not start listening");
    }

    /// The relay exits at startup (a fatal configuration): true when it did within the time.
    fn exits_at_startup(env: &[(&str, &str)]) -> bool {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let state = tempfile::tempdir().unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_pizzini-relay"));
        cmd.env("PIZZINI_RELAY_BIND", format!("127.0.0.1:{port}")).env("PIZZINI_RELAY_HEALTH_BIND", "off").env("PIZZINI_RELAY_STATE_DIR", state.path());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        for _ in 0..100 {
            if let Some(st) = child.try_wait().unwrap() {
                return !st.success();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        false
    }

    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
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
        let _ = &self.keys_dir;
    }
}

// ───── identities and HELLOs ─────────────────────────────────────────────────────────────────────────────────────────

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
    dev: KeyPair,
}

struct PqId {
    seed: [u8; 32],
    cert: Vec<u8>,
    fp: [u8; 32],
}

impl Identity {
    fn new() -> Identity {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let kp = IdentityKeyPair::generate(&mut rng);
        let id = kp.identity_key().serialize().to_vec();
        Identity { kp, id, dev: KeyPair::generate(&mut rng) }
    }

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        self.kp.private_key().calculate_signature(msg, &mut rng).unwrap().to_vec()
    }

    /// A `Q_id` and its certificate, made the way `DeviceStore::pq_certificate` does.
    fn pq(&self) -> PqId {
        let seed = pq::new_seed();
        let pk = pq::public_key(&seed);
        let body = pq::cert_body_for(&self.id, &pk, 1_800_000_000_000);
        let classic = self.sign(&pq::cert_classic_input(&body));
        let sig = pq::sign(&seed, &body, pq::CTX_CERT).unwrap();
        PqId { seed, cert: pq::cert_assemble(&body, &classic, &sig), fp: pq::fingerprint_of_body(&body) }
    }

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

    fn v4_signed(&self, tag: &[u8], ts: u64, nonce: &[u8; 16], vk: &[u8], extra: &[u8]) -> Vec<u8> {
        let device_pub = self.dev.public_key.serialize().to_vec();
        let mut signed = Vec::new();
        signed.extend_from_slice(&(tag.len() as u16).to_be_bytes());
        signed.extend_from_slice(tag);
        signed.extend_from_slice(&self.id);
        signed.extend_from_slice(vk);
        signed.extend_from_slice(&ts.to_be_bytes());
        signed.extend_from_slice(nonce);
        signed.push(1);
        signed.extend_from_slice(&device_pub);
        signed.extend_from_slice(&0u16.to_be_bytes()); // no list
        signed.extend_from_slice(extra);
        signed
    }

    fn v4_frame(&self, version: u8, ts: u64, nonce: &[u8; 16], vk: &[u8], signed: &[u8], tail: &[&[u8]]) -> Vec<u8> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let dsig = self.dev.private_key.calculate_signature(signed, &mut rng).unwrap().to_vec();
        let mut f = vec![T_HELLO, version];
        blob(&mut f, &self.id);
        blob(&mut f, vk);
        f.extend_from_slice(&ts.to_be_bytes());
        blob(&mut f, nonce);
        f.push(1);
        blob(&mut f, &self.dev.public_key.serialize());
        blob(&mut f, &[]);
        blob(&mut f, &self.sign(signed));
        blob(&mut f, &dsig);
        for t in tail {
            blob(&mut f, t);
        }
        f
    }

    fn hello_v4(&self) -> Vec<u8> {
        let (vk, nonce, ts) = ([7u8; 33], rand::random::<[u8; 16]>(), now_secs());
        let signed = self.v4_signed(b"pizzini.hello.v4", ts, &nonce, &vk, &[]);
        self.v4_frame(4, ts, &nonce, &vk, &signed, &[])
    }

    /// HELLO v5 for this channel binding.
    fn hello_v5(&self, q: &PqId, binding: &[u8; 32]) -> Vec<u8> {
        self.hello_v5_with(q, binding, &q.fp, &q.seed)
    }

    /// `signed_fp` and `signing_seed` can be wrong on purpose.
    fn hello_v5_with(&self, q: &PqId, binding: &[u8; 32], signed_fp: &[u8; 32], signing_seed: &[u8; 32]) -> Vec<u8> {
        let (vk, nonce, ts) = ([7u8; 33], rand::random::<[u8; 16]>(), now_secs());
        let mut extra = binding.to_vec();
        extra.extend_from_slice(signed_fp);
        let signed = self.v4_signed(b"pizzini.hello.v5", ts, &nonce, &vk, &extra);
        let qsig = pq::sign(signing_seed, &signed, b"pizzini.pq.hello.v1").unwrap();
        self.v4_frame(5, ts, &nonce, &vk, &signed, &[&q.cert, &qsig])
    }
}

// ───── clients ───────────────────────────────────────────────────────────────────────────────────────────────────────

struct Client {
    s: TcpStream,
    chan: Option<(Sealer, Opener, [u8; 32])>,
    plain: Vec<u8>,
}

impl Client {
    fn plain(relay: &Relay) -> Client {
        Client { s: relay.connect(), chan: None, plain: Vec::new() }
    }

    /// Handshake against `pinned`. `None` when the relay closed instead of answering.
    fn channel(relay: &Relay, pinned: &PinnedKey) -> Option<Client> {
        let mut s = relay.connect();
        let (hs, msg1) = client_start(pinned, &ClientRandom::fresh()).unwrap();
        s.write_all(&msg1).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut msg2 = vec![0u8; pizzini_relay_channel::MSG2_LEN];
        s.read_exact(&mut msg2).ok()?;
        let session = hs.finish(&msg2).ok()?;
        let binding = session.binding();
        let (sealer, opener) = session.split();
        Some(Client { s, chan: Some((sealer, opener, binding)), plain: Vec::new() })
    }

    fn binding(&self) -> [u8; 32] {
        self.chan.as_ref().unwrap().2
    }

    fn send(&mut self, payload: &[u8]) {
        let mut buf = (payload.len() as u32).to_be_bytes().to_vec();
        buf.extend_from_slice(payload);
        let wire = match &mut self.chan {
            Some((sealer, _, _)) => sealer.seal(&buf).unwrap(),
            None => buf,
        };
        let _ = self.s.write_all(&wire);
    }

    fn read_frame(&mut self, ms: u64) -> Option<Vec<u8>> {
        let deadline = std::time::Instant::now() + Duration::from_millis(ms);
        loop {
            if self.plain.len() >= 4 {
                let n = u32::from_be_bytes(self.plain[..4].try_into().unwrap()) as usize;
                if self.plain.len() >= 4 + n {
                    let f = self.plain[4..4 + n].to_vec();
                    self.plain.drain(..4 + n);
                    return Some(f);
                }
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return None;
            }
            if self.s.set_read_timeout(Some(left)).is_err() {
                return None;
            }
            let mut buf = [0u8; 4096];
            match self.s.read(&mut buf) {
                Ok(0) | Err(_) => return None,
                Ok(n) => match &mut self.chan {
                    Some((_, opener, _)) => match opener.push(&buf[..n]) {
                        Ok(p) => self.plain.extend_from_slice(&p),
                        Err(_) => return None,
                    },
                    None => self.plain.extend_from_slice(&buf[..n]),
                },
            }
        }
    }

    /// The refusal notice (frame 14: reason, whole days until the pin lapses), then the close. `None`: no notice.
    fn refused(&mut self) -> Option<(u8, u8)> {
        let f = self.read_frame(5_000)?;
        if f.len() == 3 && f[0] == 14 {
            // After the notice the relay closes the connection.
            assert!(self.read_frame(2_000).is_none(), "the relay closes after the notice");
            Some((f[1], f[2]))
        } else {
            None
        }
    }

    /// Did the relay accept the HELLO? A STATUS round trip answers yes; a close answers no.
    fn alive(&mut self) -> bool {
        self.send(&[T_STATUS_REQUEST]);
        matches!(self.read_frame(5_000), Some(f) if f[0] == T_STATUS_RESPONSE)
    }
}

fn routed_v3(typ: u8, to: &[u8], from: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut f = vec![typ];
    blob(&mut f, to);
    blob(&mut f, from);
    f.extend_from_slice(rest);
    f
}

/// Version 4 layout between device 1 and device 1.
fn routed_v4(typ: u8, to: &[u8], from: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut f = vec![typ];
    blob(&mut f, to);
    f.push(1);
    blob(&mut f, from);
    f.push(1);
    f.extend_from_slice(rest);
    f
}

// ───── tests ─────────────────────────────────────────────────────────────────────────────────────────────────────────

#[test]
fn keygen_prints_the_public_half_and_the_key_file_is_private() {
    let dir = tempfile::tempdir().unwrap();
    let (pinned, fp) = keygen(dir.path());
    assert_eq!(fp, pizzini_relay_channel::hex(&pinned.fingerprint()));
    let f = std::fs::read_dir(dir.path()).unwrap().next().unwrap().unwrap().path();
    assert!(f.file_name().unwrap().to_str().unwrap().starts_with("pizzini-channel-"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o400);
    }
    // channel-pub prints the same public key from the secret file.
    let out = Command::new(env!("CARGO_BIN_EXE_pizzini-relay")).args(["channel-pub", dir.path().to_str().unwrap()]).output().unwrap();
    assert!(String::from_utf8(out.stdout).unwrap().contains(&pinned.to_hex()));
}

#[test]
fn old_clients_and_channel_clients_both_get_in_and_talk_to_each_other() {
    let (relay, pinned) = Relay::start(true, &[]);
    let pinned = pinned.unwrap();
    let (a, b) = (Identity::new(), Identity::new());
    // B is an old client: plain HELLO v3.
    let mut cb = Client::plain(&relay);
    cb.send(&b.hello_v3());
    assert!(cb.alive());
    // A is a new client: channel, then a plain HELLO v4 inside it (a channel does not need Q_id).
    let mut ca = Client::channel(&relay, &pinned).expect("handshake");
    ca.send(&a.hello_v4());
    assert!(ca.alive());
    // A frame crosses from the channel client to the plain one and back.
    // (A speaks the version 4 layout of addressed frames, B the version 3 one; the relay renders each in the layout of the
    // receiving connection.)
    ca.send(&routed_v4(T_CHAIN_SEED_DELIVERY, &b.id, &a.id, b"from a over the channel"));
    let got = cb.read_frame(5_000).expect("delivered to the old client");
    assert_eq!(got, routed_v3(T_CHAIN_SEED_DELIVERY, &b.id, &a.id, b"from a over the channel"));
    cb.send(&routed_v3(T_CHAIN_SEED_DELIVERY, &a.id, &b.id, b"back"));
    let got = ca.read_frame(5_000).expect("delivered through the channel");
    assert_eq!(got, routed_v4(T_CHAIN_SEED_DELIVERY, &a.id, &b.id, b"back"));
    // A big frame (several records of 16 KiB; the most a seed frame may weigh is 32,768 bytes) survives.
    let big = vec![0x5a; 32_000];
    ca.send(&routed_v4(T_CHAIN_SEED_DELIVERY, &b.id, &a.id, &big));
    let got = cb.read_frame(10_000).expect("big frame");
    assert_eq!(got.len(), 1 + 2 + 33 + 2 + 33 + big.len());
}

#[test]
fn hello_v5_pins_the_post_quantum_identity_and_the_downgrades_are_refused() {
    let (relay, pinned) = Relay::start(true, &[]);
    let pinned = pinned.unwrap();
    let a = Identity::new();
    let q = a.pq();

    // The first v5 HELLO pins F.
    let mut c = Client::channel(&relay, &pinned).unwrap();
    let hello = a.hello_v5(&q, &c.binding());
    c.send(&hello);
    assert!(c.alive(), "a valid v5 HELLO is admitted");
    // A reconnect with the same F is fine.
    let mut c2 = Client::channel(&relay, &pinned).unwrap();
    c2.send(&a.hello_v5(&q, &c2.binding()));
    assert!(c2.alive());

    // The same identity key with ANOTHER Q_id (an attacker with a broken curve): refused.
    let evil = a.pq();
    assert_ne!(evil.fp, q.fp);
    let mut c3 = Client::channel(&relay, &pinned).unwrap();
    c3.send(&a.hello_v5(&evil, &c3.binding()));
    assert_eq!(c3.refused(), Some((1, 7)), "another post-quantum identity for a pinned peer: reason 1, 7 days");

    // A plain v4 or v3 HELLO for the pinned peer: refused, in a channel and outside.
    let mut c4 = Client::channel(&relay, &pinned).unwrap();
    c4.send(&a.hello_v4());
    assert_eq!(c4.refused(), Some((2, 7)), "v4 inside the channel for a pinned peer: reason 2");
    let mut c5 = Client::plain(&relay);
    c5.send(&a.hello_v3());
    assert_eq!(c5.refused(), Some((2, 7)), "v3 outside the channel for a pinned peer (an old app also gets the notice, and ignores an unknown frame)");

    // Another peer is unaffected.
    let other = Identity::new();
    let mut c6 = Client::plain(&relay);
    c6.send(&other.hello_v3());
    assert!(c6.alive());
}

#[test]
fn hello_v5_is_bound_to_its_channel_and_to_its_own_key() {
    let (relay, pinned) = Relay::start(true, &[]);
    let pinned = pinned.unwrap();
    let a = Identity::new();
    let q = a.pq();

    // A HELLO built for channel 1 does not work on channel 2.
    let ch1 = Client::channel(&relay, &pinned).unwrap();
    let hello_for_1 = a.hello_v5(&q, &ch1.binding());
    let mut ch2 = Client::channel(&relay, &pinned).unwrap();
    ch2.send(&hello_for_1);
    assert!(!ch2.alive(), "a HELLO is not replayable on another channel");

    // A v5 HELLO outside a channel is refused (it cannot even name a binding).
    let mut plain = Client::plain(&relay);
    plain.send(&a.hello_v5(&q, &[0u8; 32]));
    assert!(!plain.alive());

    // The signature of another Q_id under the right certificate, and a signed F that is not the certificate's.
    let mut c = Client::channel(&relay, &pinned).unwrap();
    let wrong_seed = pq::new_seed();
    let h = a.hello_v5_with(&q, &c.binding(), &q.fp, &wrong_seed);
    c.send(&h);
    assert!(!c.alive(), "the ML-DSA signature must come from the certified key");
    let mut c = Client::channel(&relay, &pinned).unwrap();
    let h = a.hello_v5_with(&q, &c.binding(), &[9u8; 32], &q.seed);
    c.send(&h);
    assert!(!c.alive(), "the signed fingerprint must be the certificate's");

    // A certificate for another identity.
    let b = Identity::new();
    let qb = b.pq();
    let mut c = Client::channel(&relay, &pinned).unwrap();
    let h = a.hello_v5(&qb, &c.binding());
    c.send(&h);
    assert!(!c.alive(), "a certificate must speak for the connecting peer id");

    // A tampered certificate (one byte of the ML-DSA key).
    let mut bad = a.pq();
    bad.cert[40] ^= 1;
    let mut c = Client::channel(&relay, &pinned).unwrap();
    let h = a.hello_v5(&bad, &c.binding());
    c.send(&h);
    assert!(!c.alive());

    // None of those pinned anything: the honest HELLO still works and pins.
    let mut c = Client::channel(&relay, &pinned).unwrap();
    let h = a.hello_v5(&q, &c.binding());
    c.send(&h);
    assert!(c.alive());
}

#[test]
fn a_wrong_pinned_key_never_gets_an_answer() {
    let (relay, _real) = Relay::start(true, &[]);
    let other = pizzini_relay_channel::RelayKeys::generate();
    assert!(Client::channel(&relay, other.public()).is_none(), "an unknown key id is closed on");
}

#[test]
fn a_relay_without_a_key_closes_on_a_channel_client_and_serves_plain_ones() {
    let (relay, _) = Relay::start(false, &[]);
    let other = pizzini_relay_channel::RelayKeys::generate();
    assert!(Client::channel(&relay, other.public()).is_none());
    let a = Identity::new();
    let mut c = Client::plain(&relay);
    c.send(&a.hello_v3());
    assert!(c.alive());
}

#[test]
fn a_relay_that_requires_the_channel_refuses_plain_connections() {
    let (relay, pinned) = Relay::start(true, &[("PIZZINI_RELAY_REQUIRE_CHANNEL", "1")]);
    let pinned = pinned.unwrap();
    let a = Identity::new();
    let q = a.pq();
    let mut c = Client::plain(&relay);
    c.send(&a.hello_v3());
    assert!(!c.alive());
    // Inside a channel only v5 gets in; the others are told why.
    for hello in [a.hello_v3(), a.hello_v4()] {
        let mut c = Client::channel(&relay, &pinned).unwrap();
        c.send(&hello);
        assert_eq!(c.read_frame(5000), Some(vec![14, 4, 0]));
        assert!(!c.alive());
    }
    let mut c = Client::channel(&relay, &pinned).unwrap();
    let hello = a.hello_v5(&q, &c.binding());
    c.send(&hello);
    assert!(c.alive());
    // With a pin in force the reason is still this one, not "wait for the pin".
    let mut c = Client::channel(&relay, &pinned).unwrap();
    c.send(&a.hello_v4());
    assert_eq!(c.read_frame(5000), Some(vec![14, 4, 0]));
}

#[test]
fn a_plain_hello_seen_at_one_relay_is_useless_at_a_requiring_relay() {
    let (open, _) = Relay::start(true, &[]);
    let (requiring, pinned) = Relay::start(true, &[("PIZZINI_RELAY_REQUIRE_CHANNEL", "1")]);
    let hello = Identity::new().hello_v4();
    let mut c = Client::plain(&open);
    c.send(&hello);
    assert!(c.alive());
    let mut c = Client::channel(&requiring, &pinned.unwrap()).unwrap();
    c.send(&hello);
    assert_eq!(c.read_frame(5000), Some(vec![14, 4, 0]));
    assert!(!c.alive());
}

#[test]
fn the_v5_notice_is_only_written_after_the_possession_proof() {
    let (relay, pinned) = Relay::start(true, &[("PIZZINI_RELAY_REQUIRE_CHANNEL", "1")]);
    let mut hello = Identity::new().hello_v4();
    let last = hello.len() - 1;
    hello[last] ^= 1;
    let mut c = Client::channel(&relay, &pinned.unwrap()).unwrap();
    c.send(&hello);
    assert_eq!(c.read_frame(5000), None);
}

#[test]
fn a_garbled_first_byte_and_a_cut_handshake_are_closed() {
    let (relay, _) = Relay::start(true, &[]);
    let mut s = relay.connect();
    s.write_all(&[0x42, 1, 2, 3]).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut b = [0u8; 1];
    assert!(matches!(s.read(&mut b), Ok(0) | Err(_)));
    // A truncated msg1 is closed by the relay once the client stops (EOF), not served.
    let mut s = relay.connect();
    s.write_all(&[pizzini_relay_channel::MAGIC, 0, 0, 0]).unwrap();
    s.shutdown(std::net::Shutdown::Write).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert!(matches!(s.read(&mut b), Ok(0) | Err(_)));
}

#[test]
fn a_named_but_unusable_key_directory_stops_the_relay() {
    let empty = tempfile::tempdir().unwrap();
    assert!(Relay::exits_at_startup(&[("PIZZINI_RELAY_CHANNEL_KEYS", empty.path().to_str().unwrap())]));
    assert!(Relay::exits_at_startup(&[("PIZZINI_RELAY_REQUIRE_CHANNEL", "1")]));
}

#[test]
fn the_pin_survives_a_restart() {
    let (mut relay, pinned) = Relay::start(true, &[]);
    let pinned = pinned.unwrap();
    let a = Identity::new();
    let q = a.pq();
    let mut c = Client::channel(&relay, &pinned).unwrap();
    c.send(&a.hello_v5(&q, &c.binding()));
    assert!(c.alive());
    std::thread::sleep(Duration::from_secs(7)); // the stores flush every 5 seconds
    relay.kill();
    relay.spawn();
    let mut c = Client::plain(&relay);
    c.send(&a.hello_v3());
    assert!(!c.alive(), "the pin is persisted");
}

#[test]
fn pin_table_full_does_not_lock_out_new_accounts() {
    // The tables hold 30 identities. Forty throwaway identities fill both of them (device keys and post-quantum pins)
    // and go on; an account that comes after them is admitted all the same, and keeps its pin.
    let (relay, pinned) = Relay::start(true, &[("PIZZINI_RELAY_MAX_PEERS", "30")]);
    let pinned = pinned.unwrap();
    for i in 0..40 {
        let a = Identity::new();
        let q = a.pq();
        let mut c = Client::channel(&relay, &pinned).unwrap();
        c.send(&a.hello_v5(&q, &c.binding()));
        assert!(c.alive(), "throwaway identity {i} is admitted");
    }
    let honest = Identity::new();
    let q = honest.pq();
    let mut c = Client::channel(&relay, &pinned).unwrap();
    c.send(&honest.hello_v5(&q, &c.binding()));
    assert!(c.alive(), "a new account is admitted although the tables are full");
    assert_eq!(c.refused(), None, "and gets no refusal notice");
    // Its pin holds: a plain HELLO for the same peer is refused with the pin reason, not with a full table.
    let mut plain = Client::plain(&relay);
    plain.send(&honest.hello_v3());
    assert_eq!(plain.refused().map(|(reason, _)| reason), Some(2));
}

/// The APNs signing key must not be readable by others or writable by the
/// group; the relay refuses to start with such a file. A file with the right
/// mode but unusable content only switches push off.
#[cfg(unix)]
#[test]
fn an_apns_key_file_open_to_others_stops_the_relay_at_startup() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("AuthKey_TEST.p8");
    std::fs::write(&key, b"not a pem").unwrap();
    let path = key.to_str().unwrap().to_string();
    let run = |mode: u32| -> bool {
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
        Relay::exits_at_startup(&[
            ("APNS_AUTH_KEY_PATH", path.as_str()),
            ("APNS_TEAM_ID", "TEAMID1234"),
            ("APNS_KEY_ID", "KEYID12345"),
            ("APNS_ENDPOINT", "sandbox"),
        ])
    };
    assert!(run(0o644), "a key readable by others stops the relay");
    assert!(run(0o660), "a key writable by the group stops the relay");
    assert!(!run(0o640), "0640 starts; the unusable PEM only turns push off");
}
