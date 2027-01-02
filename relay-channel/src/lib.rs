//! The post-quantum channel inside the Tor stream to a relay (docs/PROTOCOL.md 7.14).
//!
//! # Why this exists
//!
//! The client reaches a relay through a Tor onion service. A v3 onion address IS an Ed25519 public key and the circuit
//! crypto is X25519, so (a) a recording of that traffic is readable once a quantum computer breaks Curve25519 (the HELLO with
//! the peer id, the delivery tokens, sizes and timing), and (b) with a broken curve anyone can publish a descriptor for the
//! onion and be "the relay". This channel runs INSIDE the Tor stream and rests on keys the app pins itself.
//!
//! # Construction
//!
//! A Noise `NK`-shaped one round trip handshake with a hybrid key exchange and a KEM based authentication of the relay (the
//! relay proves it holds the static ML-KEM decapsulation key by deriving a key only that holder can derive, as in KEMTLS):
//!
//! ```text
//! pinned (client knows, 1217 bytes):  version(1) || S_x (X25519, 32) || S_ek (ML-KEM-768 encapsulation key, 1184)
//!
//! msg1  client -> relay (2313 bytes)
//!       0x91 || key_id (8) || e_c (X25519 ephemeral, 32) || ek_c (ML-KEM-768 ephemeral, 1184) || ct_s (1088)
//!       ct_s = Encaps(S_ek)                         -> ss_s
//! msg2  relay -> client (1152 bytes)
//!       e_r (X25519 ephemeral, 32) || ct_c (1088) || confirm (32)
//!       ct_c = Encaps(ek_c)                         -> ss_c
//!
//! dh_es = X25519(e_c, S_x)    dh_ee = X25519(e_c, e_r)
//! h1    = SHA-256("pizzini.relay-chan.v1.transcript" || pinned || msg1)       (the pinned keys are in the transcript)
//! h2    = SHA-256(h1 || e_r || ct_c)
//! prk   = HKDF-Extract(salt = h2, ikm = dh_es || dh_ee || ss_s || ss_c)
//! k_c2s, k_s2c, k_confirm, binding = HKDF-Expand(prk, label, 32)
//! confirm = HMAC-SHA-256(k_confirm, "pizzini.relay-chan.confirm" || h2)
//! ```
//!
//! After msg2 every byte in both directions is a record: `u16 len || ChaCha20-Poly1305(key per direction, nonce = 4 zero bytes
//! || u64 counter, aad = the two length bytes)`, at most 16 KiB of plaintext per record. The plaintext stream carries the
//! ordinary relay frames (`u32 len || type || body`, docs/PROTOCOL.md 7.2), unchanged.
//!
//! Why this and not a TLS or a library Noise: the three secrets cover different attackers. `dh_es` and `ss_s` depend on the
//! relay's STATIC keys and authenticate it: an attacker needs BOTH the X25519 static secret and the ML-KEM decapsulation key,
//! so a Curve25519 break alone (or a lattice break alone) cannot impersonate the relay. `dh_ee` and `ss_c` depend only on
//! EPHEMERAL keys and give forward secrecy against both: recording the traffic and later stealing the relay's static keys
//! reveals nothing unless the ephemeral ML-KEM is also broken. The client stays anonymous at this layer (its identity travels
//! inside the first encrypted record, the HELLO, bound to `binding`). One round trip, no certificates, no signatures (an
//! ML-DSA signature of the relay would add 3.3 KB and a second long term key for nothing the KEM does not already prove).
//! Key confirmation is the `confirm` tag: ML-KEM decapsulation of a wrong ciphertext does not fail (implicit rejection), it
//! derives a different secret, and the tag is how the client notices.
//!
//! The first byte `0x91` cannot start a legacy stream: a legacy stream begins with the u32 length of the HELLO frame, at
//! most 1 MiB, so its first byte is `0x00`. A relay that predates this channel reads `0x91......` as a frame longer than
//! 1 MiB and closes: a client that knows the pinned key therefore fails closed against such a relay, it never falls back.
//!
//! No unsafe code, no panics on malformed input (every length is checked before the primitives see it).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use libcrux_ml_kem::mlkem768;
use sha2::{Digest, Sha256};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};
use zeroize::{Zeroize, Zeroizing};

#[cfg(feature = "tokio-stream")]
pub mod stream;

// ───── constants ─────────────────────────────────────────────────────────────────────────────────────────────────────

/// First byte of a channel stream. A legacy stream starts with 0x00 (the high byte of a frame length of at most 1 MiB).
pub const MAGIC: u8 = 0x91;
pub const KEY_BLOB_VERSION: u8 = 1;
pub const X_LEN: usize = 32;
pub const EK_LEN: usize = 1184;
pub const CT_LEN: usize = 1088;
pub const SK_LEN: usize = 2400;
pub const KEM_SEED_LEN: usize = 64;
pub const KEY_ID_LEN: usize = 8;
/// `version || S_x || S_ek`.
pub const PINNED_LEN: usize = 1 + X_LEN + EK_LEN;
pub const MSG1_LEN: usize = 1 + KEY_ID_LEN + X_LEN + EK_LEN + CT_LEN;
pub const MSG2_LEN: usize = X_LEN + CT_LEN + 32;
/// `version || x25519 secret || ML-KEM seed (d || z)`.
pub const SECRET_LEN: usize = 1 + X_LEN + KEM_SEED_LEN;
pub const MAX_RECORD_PLAINTEXT: usize = 16 * 1024;
const TAG_LEN: usize = 16;
const MAX_RECORD_BODY: usize = MAX_RECORD_PLAINTEXT + TAG_LEN;

const L_TRANSCRIPT: &[u8] = b"pizzini.relay-chan.v1.transcript";
const L_KEY_ID: &[u8] = b"pizzini.relay-chan.v1.key-id";
const L_FINGERPRINT: &[u8] = b"pizzini.relay-chan.v1.fingerprint";
const L_C2S: &[u8] = b"pizzini.relay-chan.v1.c2s";
const L_S2C: &[u8] = b"pizzini.relay-chan.v1.s2c";
const L_CONFIRM_KEY: &[u8] = b"pizzini.relay-chan.v1.confirm-key";
const L_BINDING: &[u8] = b"pizzini.relay-chan.v1.binding";
const L_CONFIRM: &[u8] = b"pizzini.relay-chan.v1.confirm";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelError {
    /// A message or key of the wrong size or version.
    Length,
    /// The first byte is not `MAGIC`.
    Magic,
    /// The relay holds no key with that id (msg1 names a key it does not have).
    UnknownKey,
    /// A public key that does not validate (ML-KEM encapsulation key out of range).
    BadKey,
    /// An X25519 result of all zero bytes: a low order point.
    LowOrder,
    /// The relay's confirmation tag does not verify: it does not hold the pinned keys (or the message was altered).
    Confirm,
    /// A record that does not authenticate, is too short or too long.
    Record,
    /// 2^64 records on one direction.
    Exhausted,
    /// The OS random source failed.
    Random,
}

impl std::fmt::Display for ChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            ChannelError::Length => "wrong length",
            ChannelError::Magic => "not a channel stream",
            ChannelError::UnknownKey => "unknown relay key id",
            ChannelError::BadKey => "invalid public key",
            ChannelError::LowOrder => "low order X25519 point",
            ChannelError::Confirm => "relay key confirmation failed",
            ChannelError::Record => "bad record",
            ChannelError::Exhausted => "record counter exhausted",
            ChannelError::Random => "the OS random source failed",
        };
        f.write_str(s)
    }
}
impl std::error::Error for ChannelError {}

// ───── primitives ────────────────────────────────────────────────────────────────────────────────────────────────────

fn x_public(secret: &[u8; 32]) -> [u8; 32] {
    x25519(*secret, X25519_BASEPOINT_BYTES)
}

/// X25519 agreement; an all zero result (a low order point) is refused.
fn x_agree(secret: &[u8; 32], public: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, ChannelError> {
    let out = Zeroizing::new(x25519(*secret, *public));
    if out.iter().all(|b| *b == 0) {
        return Err(ChannelError::LowOrder);
    }
    Ok(out)
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn hmac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut d = 0u8;
    for i in 0..32 {
        d |= a[i] ^ b[i];
    }
    d == 0
}

fn ek_valid(ek: &[u8]) -> Option<mlkem768::MlKem768PublicKey> {
    let arr: [u8; EK_LEN] = ek.try_into().ok()?;
    let pk = mlkem768::MlKem768PublicKey::from(arr);
    mlkem768::validate_public_key(&pk).then_some(pk)
}

// ───── keys ──────────────────────────────────────────────────────────────────────────────────────────────────────────

/// What the app pins for a relay: the public halves of its static keys (docs/PROTOCOL.md 7.14.1).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PinnedKey {
    x: [u8; X_LEN],
    ek: Vec<u8>,
}

impl std::fmt::Debug for PinnedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PinnedKey({})", hex(&self.fingerprint()[..8]))
    }
}

impl PinnedKey {
    /// Parse and validate `version || S_x || S_ek` (1217 bytes). The ML-KEM key must pass FIPS 203 input validation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ChannelError> {
        if bytes.len() != PINNED_LEN || bytes[0] != KEY_BLOB_VERSION {
            return Err(ChannelError::Length);
        }
        ek_valid(&bytes[1 + X_LEN..]).ok_or(ChannelError::BadKey)?;
        let mut x = [0u8; X_LEN];
        x.copy_from_slice(&bytes[1..1 + X_LEN]);
        Ok(Self { x, ek: bytes[1 + X_LEN..].to_vec() })
    }

    pub fn from_hex(s: &str) -> Result<Self, ChannelError> {
        Self::from_bytes(&unhex(s.trim()).ok_or(ChannelError::Length)?)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PINNED_LEN);
        out.push(KEY_BLOB_VERSION);
        out.extend_from_slice(&self.x);
        out.extend_from_slice(&self.ek);
        out
    }

    pub fn to_hex(&self) -> String {
        hex(&self.to_bytes())
    }

    /// The 8 bytes msg1 names the key by (so a relay can hold two keys during a rotation).
    pub fn key_id(&self) -> [u8; KEY_ID_LEN] {
        let h = sha256(&[L_KEY_ID, &self.to_bytes()]);
        let mut id = [0u8; KEY_ID_LEN];
        id.copy_from_slice(&h[..KEY_ID_LEN]);
        id
    }

    /// The full SHA-256 fingerprint the transparency log entry of a relay build carries and an operator reads aloud.
    pub fn fingerprint(&self) -> [u8; 32] {
        sha256(&[L_FINGERPRINT, &self.to_bytes()])
    }
}

/// The relay's static keys: an X25519 secret and an ML-KEM-768 seed. Generated on the relay host, never in a repository.
pub struct RelayKeys {
    x_secret: Zeroizing<[u8; X_LEN]>,
    kem_seed: Zeroizing<[u8; KEM_SEED_LEN]>,
    dk: Zeroizing<Vec<u8>>,
    public: PinnedKey,
}

impl RelayKeys {
    pub fn from_parts(x_secret: [u8; X_LEN], kem_seed: [u8; KEM_SEED_LEN]) -> Self {
        let kp = mlkem768::generate_key_pair(kem_seed);
        let public = PinnedKey { x: x_public(&x_secret), ek: kp.public_key().as_slice().to_vec() };
        Self { x_secret: Zeroizing::new(x_secret), kem_seed: Zeroizing::new(kem_seed), dk: Zeroizing::new(kp.private_key().as_slice().to_vec()), public }
    }

    /// A fresh key pair from the OS random source.
    pub fn generate() -> Self {
        use rand::TryRngCore as _;
        let mut x = [0u8; X_LEN];
        let mut seed = [0u8; KEM_SEED_LEN];
        rand::rngs::OsRng.try_fill_bytes(&mut x).expect("the OS random source works");
        rand::rngs::OsRng.try_fill_bytes(&mut seed).expect("the OS random source works");
        let k = Self::from_parts(x, seed);
        x.zeroize();
        seed.zeroize();
        k
    }

    pub fn from_secret_bytes(b: &[u8]) -> Result<Self, ChannelError> {
        if b.len() != SECRET_LEN || b[0] != KEY_BLOB_VERSION {
            return Err(ChannelError::Length);
        }
        let mut x = [0u8; X_LEN];
        let mut seed = [0u8; KEM_SEED_LEN];
        x.copy_from_slice(&b[1..1 + X_LEN]);
        seed.copy_from_slice(&b[1 + X_LEN..]);
        let k = Self::from_parts(x, seed);
        x.zeroize();
        seed.zeroize();
        Ok(k)
    }

    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(SECRET_LEN));
        out.push(KEY_BLOB_VERSION);
        out.extend_from_slice(&*self.x_secret);
        out.extend_from_slice(&*self.kem_seed);
        out
    }

    pub fn public(&self) -> &PinnedKey {
        &self.public
    }
}

// ───── randomness (explicit, so the vectors are reproducible) ────────────────────────────────────────────────────────

pub struct ClientRandom {
    pub x25519_secret: [u8; 32],
    pub kem_seed: [u8; KEM_SEED_LEN],
    pub encaps: [u8; 32],
}

impl ClientRandom {
    /// Panics if the OS random source fails; see [`Self::try_fresh`].
    pub fn fresh() -> Self {
        Self::try_fresh().expect("the OS random source works")
    }

    pub fn try_fresh() -> Result<Self, ChannelError> {
        Self::draw(&mut rand::rngs::OsRng)
    }

    fn draw(g: &mut impl rand::TryRngCore) -> Result<Self, ChannelError> {
        let mut r = Self { x25519_secret: [0; 32], kem_seed: [0; KEM_SEED_LEN], encaps: [0; 32] };
        g.try_fill_bytes(&mut r.x25519_secret).map_err(|_| ChannelError::Random)?;
        g.try_fill_bytes(&mut r.kem_seed).map_err(|_| ChannelError::Random)?;
        g.try_fill_bytes(&mut r.encaps).map_err(|_| ChannelError::Random)?;
        Ok(r)
    }
}

impl Drop for ClientRandom {
    fn drop(&mut self) {
        self.x25519_secret.zeroize();
        self.kem_seed.zeroize();
        self.encaps.zeroize();
    }
}

pub struct ServerRandom {
    pub x25519_secret: [u8; 32],
    pub encaps: [u8; 32],
}

impl ServerRandom {
    /// Panics if the OS random source fails; see [`Self::try_fresh`].
    pub fn fresh() -> Self {
        Self::try_fresh().expect("the OS random source works")
    }

    pub fn try_fresh() -> Result<Self, ChannelError> {
        Self::draw(&mut rand::rngs::OsRng)
    }

    fn draw(g: &mut impl rand::TryRngCore) -> Result<Self, ChannelError> {
        let mut r = Self { x25519_secret: [0; 32], encaps: [0; 32] };
        g.try_fill_bytes(&mut r.x25519_secret).map_err(|_| ChannelError::Random)?;
        g.try_fill_bytes(&mut r.encaps).map_err(|_| ChannelError::Random)?;
        Ok(r)
    }
}

impl Drop for ServerRandom {
    fn drop(&mut self) {
        self.x25519_secret.zeroize();
        self.encaps.zeroize();
    }
}

// ───── key schedule ──────────────────────────────────────────────────────────────────────────────────────────────────

struct Schedule {
    c2s: Zeroizing<[u8; 32]>,
    s2c: Zeroizing<[u8; 32]>,
    confirm_key: Zeroizing<[u8; 32]>,
    binding: [u8; 32],
}

fn schedule(h2: &[u8; 32], dh_es: &[u8; 32], dh_ee: &[u8; 32], ss_s: &[u8; 32], ss_c: &[u8; 32]) -> Schedule {
    let mut ikm = Zeroizing::new(Vec::with_capacity(128));
    ikm.extend_from_slice(dh_es);
    ikm.extend_from_slice(dh_ee);
    ikm.extend_from_slice(ss_s);
    ikm.extend_from_slice(ss_c);
    let hk = Hkdf::<Sha256>::new(Some(h2), &ikm);
    let expand = |label: &[u8]| {
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(label, &mut *out).expect("32 bytes is a valid HKDF-SHA-256 output length");
        out
    };
    let c2s = expand(L_C2S);
    let s2c = expand(L_S2C);
    let confirm_key = expand(L_CONFIRM_KEY);
    let binding = *expand(L_BINDING);
    Schedule { c2s, s2c, confirm_key, binding }
}

fn confirm_tag(key: &[u8; 32], h2: &[u8; 32]) -> [u8; 32] {
    hmac(key, &[L_CONFIRM, h2])
}

// ───── handshake ─────────────────────────────────────────────────────────────────────────────────────────────────────

/// The client's state between msg1 and msg2.
pub struct ClientHandshake {
    e_secret: Zeroizing<[u8; 32]>,
    kem_sk: Zeroizing<Vec<u8>>,
    h1: [u8; 32],
    dh_es: Zeroizing<[u8; 32]>,
    ss_s: Zeroizing<[u8; 32]>,
}

/// Start a handshake against the pinned key. Returns the state and msg1 (`MSG1_LEN` bytes).
pub fn client_start(pinned: &PinnedKey, rnd: &ClientRandom) -> Result<(ClientHandshake, Vec<u8>), ChannelError> {
    let e_pub = x_public(&rnd.x25519_secret);
    let dh_es = x_agree(&rnd.x25519_secret, &pinned.x)?;
    let s_ek = ek_valid(&pinned.ek).ok_or(ChannelError::BadKey)?;
    let (ct_s, ss_s) = mlkem768::encapsulate(&s_ek, rnd.encaps);
    let kp = mlkem768::generate_key_pair(rnd.kem_seed);

    let mut msg1 = Vec::with_capacity(MSG1_LEN);
    msg1.push(MAGIC);
    msg1.extend_from_slice(&pinned.key_id());
    msg1.extend_from_slice(&e_pub);
    msg1.extend_from_slice(kp.public_key().as_slice());
    msg1.extend_from_slice(ct_s.as_slice());
    debug_assert_eq!(msg1.len(), MSG1_LEN);
    let h1 = sha256(&[L_TRANSCRIPT, &pinned.to_bytes(), &msg1]);
    Ok((
        ClientHandshake {
            e_secret: Zeroizing::new(rnd.x25519_secret),
            kem_sk: Zeroizing::new(kp.private_key().as_slice().to_vec()),
            h1,
            dh_es,
            ss_s: Zeroizing::new(ss_s),
        },
        msg1,
    ))
}

impl ClientHandshake {
    /// Process msg2. Any failure (a wrong length, a bad confirmation tag) is final: the connection is to be closed, never
    /// retried in the clear.
    pub fn finish(self, msg2: &[u8]) -> Result<Session, ChannelError> {
        if msg2.len() != MSG2_LEN {
            return Err(ChannelError::Length);
        }
        let mut e_r = [0u8; 32];
        e_r.copy_from_slice(&msg2[..32]);
        let ct_c_bytes: [u8; CT_LEN] = msg2[32..32 + CT_LEN].try_into().map_err(|_| ChannelError::Length)?;
        let tag: [u8; 32] = msg2[32 + CT_LEN..].try_into().map_err(|_| ChannelError::Length)?;
        let dh_ee = x_agree(&self.e_secret, &e_r)?;
        let sk_arr: [u8; SK_LEN] = self.kem_sk.as_slice().try_into().map_err(|_| ChannelError::Length)?;
        let sk = mlkem768::MlKem768PrivateKey::from(sk_arr);
        let ss_c = Zeroizing::new(mlkem768::decapsulate(&sk, &mlkem768::MlKem768Ciphertext::from(ct_c_bytes)));
        let h2 = sha256(&[&self.h1, &e_r, &ct_c_bytes]);
        let s = schedule(&h2, &self.dh_es, &dh_ee, &self.ss_s, &ss_c);
        if !ct_eq(&confirm_tag(&s.confirm_key, &h2), &tag) {
            return Err(ChannelError::Confirm);
        }
        Ok(Session::new(&s, true))
    }
}

/// The relay side: validate msg1 against the keys it holds, answer with msg2.
pub fn server_accept(keys: &[RelayKeys], msg1: &[u8], rnd: &ServerRandom) -> Result<(Vec<u8>, Session, [u8; KEY_ID_LEN]), ChannelError> {
    if msg1.len() != MSG1_LEN {
        return Err(ChannelError::Length);
    }
    if msg1[0] != MAGIC {
        return Err(ChannelError::Magic);
    }
    let key_id: [u8; KEY_ID_LEN] = msg1[1..1 + KEY_ID_LEN].try_into().map_err(|_| ChannelError::Length)?;
    let key = keys.iter().find(|k| k.public.key_id() == key_id).ok_or(ChannelError::UnknownKey)?;
    let mut at = 1 + KEY_ID_LEN;
    let mut e_c = [0u8; 32];
    e_c.copy_from_slice(&msg1[at..at + 32]);
    at += 32;
    let ek_c = ek_valid(&msg1[at..at + EK_LEN]).ok_or(ChannelError::BadKey)?;
    at += EK_LEN;
    let ct_s_bytes: [u8; CT_LEN] = msg1[at..at + CT_LEN].try_into().map_err(|_| ChannelError::Length)?;

    let dh_es = x_agree(&key.x_secret, &e_c)?;
    // The copy made to build the key is wiped when this function ends.
    let dk_arr: Zeroizing<[u8; SK_LEN]> = Zeroizing::new(key.dk.as_slice().try_into().map_err(|_| ChannelError::Length)?);
    let dk = mlkem768::MlKem768PrivateKey::from(*dk_arr);
    let ss_s = Zeroizing::new(mlkem768::decapsulate(&dk, &mlkem768::MlKem768Ciphertext::from(ct_s_bytes)));

    let e_r = x_public(&rnd.x25519_secret);
    let dh_ee = x_agree(&rnd.x25519_secret, &e_c)?;
    let (ct_c, ss_c) = mlkem768::encapsulate(&ek_c, rnd.encaps);
    let ss_c = Zeroizing::new(ss_c);

    let h1 = sha256(&[L_TRANSCRIPT, &key.public.to_bytes(), msg1]);
    let h2 = sha256(&[&h1, &e_r, ct_c.as_slice()]);
    let s = schedule(&h2, &dh_es, &dh_ee, &ss_s, &ss_c);
    let tag = confirm_tag(&s.confirm_key, &h2);

    let mut msg2 = Vec::with_capacity(MSG2_LEN);
    msg2.extend_from_slice(&e_r);
    msg2.extend_from_slice(ct_c.as_slice());
    msg2.extend_from_slice(&tag);
    Ok((msg2, Session::new(&s, false), key_id))
}

// ───── records ───────────────────────────────────────────────────────────────────────────────────────────────────────

fn nonce_for(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n
}

/// Encrypts the outgoing direction.
pub struct Sealer {
    key: Zeroizing<[u8; 32]>,
    counter: u64,
}

impl Sealer {
    /// Seal `data` into records (at most `MAX_RECORD_PLAINTEXT` bytes of plaintext each, none for empty input).
    pub fn seal(&mut self, data: &[u8]) -> Result<Vec<u8>, ChannelError> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*self.key));
        let mut out = Vec::with_capacity(data.len() + (data.len() / MAX_RECORD_PLAINTEXT + 1) * (2 + TAG_LEN));
        for chunk in data.chunks(MAX_RECORD_PLAINTEXT) {
            let len = (chunk.len() + TAG_LEN) as u16;
            let aad = len.to_be_bytes();
            let nonce = nonce_for(self.counter);
            let ct = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: chunk, aad: &aad }).map_err(|_| ChannelError::Record)?;
            self.counter = self.counter.checked_add(1).ok_or(ChannelError::Exhausted)?;
            out.extend_from_slice(&aad);
            out.extend_from_slice(&ct);
        }
        Ok(out)
    }
}

/// Decrypts the incoming direction from arbitrary byte chunks.
pub struct Opener {
    key: Zeroizing<[u8; 32]>,
    counter: u64,
    buf: Vec<u8>,
}

impl Opener {
    /// Feed bytes from the socket; returns the plaintext of every record that is now complete. An error is final.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<u8>, ChannelError> {
        self.buf.extend_from_slice(bytes);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*self.key));
        let mut out = Vec::new();
        let mut at = 0usize;
        loop {
            if self.buf.len() - at < 2 {
                break;
            }
            let len = u16::from_be_bytes([self.buf[at], self.buf[at + 1]]) as usize;
            if !(TAG_LEN..=MAX_RECORD_BODY).contains(&len) {
                return Err(ChannelError::Record);
            }
            if self.buf.len() - at < 2 + len {
                break;
            }
            let aad = [self.buf[at], self.buf[at + 1]];
            let nonce = nonce_for(self.counter);
            let pt = cipher
                .decrypt(Nonce::from_slice(&nonce), Payload { msg: &self.buf[at + 2..at + 2 + len], aad: &aad })
                .map_err(|_| ChannelError::Record)?;
            self.counter = self.counter.checked_add(1).ok_or(ChannelError::Exhausted)?;
            out.extend_from_slice(&pt);
            at += 2 + len;
        }
        self.buf.drain(..at);
        Ok(out)
    }
}

/// An established channel: one sealer, one opener and the channel binding the HELLO signs.
pub struct Session {
    pub sealer: Sealer,
    pub opener: Opener,
    binding: [u8; 32],
}

impl Session {
    fn new(s: &Schedule, client: bool) -> Self {
        let (send, recv) = if client { (&s.c2s, &s.s2c) } else { (&s.s2c, &s.c2s) };
        Self {
            sealer: Sealer { key: Zeroizing::new(**send), counter: 0 },
            opener: Opener { key: Zeroizing::new(**recv), counter: 0, buf: Vec::new() },
            binding: s.binding,
        }
    }

    /// 32 bytes both sides derive and no one else can: what HELLO v5 signs so it cannot be replayed on another channel.
    pub fn binding(&self) -> [u8; 32] {
        self.binding
    }

    pub fn split(self) -> (Sealer, Opener) {
        (self.sealer, self.opener)
    }
}

// ───── hex ───────────────────────────────────────────────────────────────────────────────────────────────────────────

pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

// ───── tests ─────────────────────────────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn seq(from: u8, n: usize) -> Vec<u8> {
        (0..n).map(|i| from.wrapping_add(i as u8)).collect()
    }

    pub(crate) fn relay_keys() -> RelayKeys {
        RelayKeys::from_parts(seq(1, 32).try_into().unwrap(), seq(40, 64).try_into().unwrap())
    }

    fn crand() -> ClientRandom {
        ClientRandom { x25519_secret: seq(100, 32).try_into().unwrap(), kem_seed: seq(140, 64).try_into().unwrap(), encaps: seq(210, 32).try_into().unwrap() }
    }

    fn srand() -> ServerRandom {
        ServerRandom { x25519_secret: seq(60, 32).try_into().unwrap(), encaps: seq(170, 32).try_into().unwrap() }
    }

    fn handshake(keys: &[RelayKeys], pinned: &PinnedKey) -> Result<(Session, Session), ChannelError> {
        let (cs, msg1) = client_start(pinned, &crand())?;
        let (msg2, server, _) = server_accept(keys, &msg1, &srand())?;
        Ok((cs.finish(&msg2)?, server))
    }

    #[test]
    fn a_failing_random_source_is_an_error_not_a_panic() {
        struct Broken;
        impl rand::TryRngCore for Broken {
            type Error = std::fmt::Error;
            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                Err(std::fmt::Error)
            }
            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                Err(std::fmt::Error)
            }
            fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
                Err(std::fmt::Error)
            }
        }
        assert_eq!(ClientRandom::draw(&mut Broken).err(), Some(ChannelError::Random));
        assert_eq!(ServerRandom::draw(&mut Broken).err(), Some(ChannelError::Random));
        assert!(ClientRandom::try_fresh().is_ok() && ServerRandom::try_fresh().is_ok());
    }

    #[test]
    fn sizes_are_what_the_protocol_document_says() {
        assert_eq!(PINNED_LEN, 1217);
        assert_eq!(MSG1_LEN, 2313);
        assert_eq!(MSG2_LEN, 1152);
        let k = relay_keys();
        assert_eq!(k.public().to_bytes().len(), PINNED_LEN);
        let (_, msg1) = client_start(k.public(), &crand()).unwrap();
        assert_eq!(msg1.len(), MSG1_LEN);
        assert_eq!(msg1[0], 0x91);
    }

    #[test]
    fn both_sides_agree_and_records_flow_both_ways() {
        let keys = [relay_keys()];
        let (mut c, mut s) = handshake(&keys, keys[0].public()).unwrap();
        assert_eq!(c.binding(), s.binding());
        let wire = c.sealer.seal(b"hello relay").unwrap();
        assert_eq!(s.opener.push(&wire).unwrap(), b"hello relay");
        let wire = s.sealer.seal(b"hello client").unwrap();
        assert_eq!(c.opener.push(&wire).unwrap(), b"hello client");
        // Keys differ per direction: a record cannot be reflected.
        let wire = c.sealer.seal(b"x").unwrap();
        assert!(c.opener.push(&wire).is_err());
    }

    #[test]
    fn records_are_chunked_and_reassembled_from_any_split() {
        let keys = [relay_keys()];
        let (mut c, mut s) = handshake(&keys, keys[0].public()).unwrap();
        let data = seq(3, 40_000);
        let wire = c.sealer.seal(&data).unwrap();
        // 40,000 = 2 full records + 7,232, each with 2 + 16 bytes overhead.
        assert_eq!(wire.len(), 40_000 + 3 * 18);
        let mut got = Vec::new();
        for piece in wire.chunks(7) {
            got.extend(s.opener.push(piece).unwrap());
        }
        assert_eq!(got, data);
        assert!(c.sealer.seal(&[]).unwrap().is_empty());
    }

    #[test]
    fn tampering_with_msg1_breaks_the_confirmation_or_is_refused() {
        let keys = [relay_keys()];
        let (cs, msg1) = client_start(keys[0].public(), &crand()).unwrap();
        let _ = cs;
        // Flip one byte in each region of msg1: the relay either refuses or derives different keys, and then the client's
        // confirmation check fails. No flipped msg1 ever yields an established session.
        for pos in [0usize, 1, 5, 9, 20, 41, 600, 1225, 1300, 2000, MSG1_LEN - 1] {
            let (cs, msg1_ok) = client_start(keys[0].public(), &crand()).unwrap();
            let mut bad = msg1_ok.clone();
            bad[pos] ^= 0x01;
            match server_accept(&keys, &bad, &srand()) {
                Err(_) => {}
                Ok((msg2, _, _)) => assert!(cs.finish(&msg2).is_err(), "flip at {pos} must not give a session"),
            }
        }
        assert_eq!(msg1.len(), MSG1_LEN);
    }

    #[test]
    fn tampering_with_msg2_is_refused() {
        let keys = [relay_keys()];
        for pos in [0usize, 31, 32, 500, 1119, 1120, MSG2_LEN - 1] {
            let (cs, msg1) = client_start(keys[0].public(), &crand()).unwrap();
            let (mut msg2, _, _) = server_accept(&keys, &msg1, &srand()).unwrap();
            msg2[pos] ^= 0x80;
            assert!(cs.finish(&msg2).is_err(), "flip at {pos}");
        }
        let (cs, msg1) = client_start(keys[0].public(), &crand()).unwrap();
        let (msg2, _, _) = server_accept(&keys, &msg1, &srand()).unwrap();
        assert_eq!(cs.finish(&msg2[..MSG2_LEN - 1]).err(), Some(ChannelError::Length));
    }

    #[test]
    fn a_relay_that_does_not_hold_the_pinned_keys_cannot_complete() {
        // An impostor with its own keys, answering to the id of the pinned key (as an attacker who broke Curve25519 and
        // recovered the onion key would): it is not even able to find the key; with the right id and wrong secrets the
        // confirmation fails.
        let real = relay_keys();
        let fake = RelayKeys::from_parts([7u8; 32], [9u8; 64]);
        let (cs, msg1) = client_start(real.public(), &crand()).unwrap();
        assert_eq!(server_accept(std::slice::from_ref(&fake), &msg1, &srand()).err(), Some(ChannelError::UnknownKey));
        // Same id, different secrets: the impostor knows the pinned PUBLIC key only, and the X25519 secret of the pinned key
        // but not the ML-KEM decapsulation key (a pure Curve25519 break).
        let half = RelayKeys::from_parts(seq(1, 32).try_into().unwrap(), [9u8; 64]);
        let mut forged = RelayKeys::from_parts(seq(1, 32).try_into().unwrap(), [9u8; 64]);
        forged.public = real.public().clone();
        let _ = half;
        let (msg2, _, _) = server_accept(std::slice::from_ref(&forged), &msg1, &srand()).unwrap();
        assert_eq!(cs.finish(&msg2).err(), Some(ChannelError::Confirm), "knowing the X25519 secret is not enough");
        // And the other half: ML-KEM key right, X25519 secret wrong (a lattice only break).
        let (cs, msg1) = client_start(real.public(), &crand()).unwrap();
        let mut forged2 = RelayKeys::from_parts([3u8; 32], seq(40, 64).try_into().unwrap());
        forged2.public = real.public().clone();
        let (msg2, _, _) = server_accept(std::slice::from_ref(&forged2), &msg1, &srand()).unwrap();
        assert_eq!(cs.finish(&msg2).err(), Some(ChannelError::Confirm), "knowing the ML-KEM key is not enough");
    }

    #[test]
    fn the_wrong_pinned_key_never_connects() {
        let keys = [relay_keys()];
        let other = RelayKeys::from_parts([5u8; 32], [6u8; 64]);
        // The client pins another key: its msg1 names a key id the relay does not hold.
        let (_, msg1) = client_start(other.public(), &crand()).unwrap();
        assert_eq!(server_accept(&keys, &msg1, &srand()).err(), Some(ChannelError::UnknownKey));
    }

    #[test]
    fn a_legacy_or_garbled_first_message_is_refused() {
        let keys = [relay_keys()];
        let (_, mut msg1) = client_start(keys[0].public(), &crand()).unwrap();
        msg1[0] = 0x00;
        assert_eq!(server_accept(&keys, &msg1, &srand()).err(), Some(ChannelError::Magic));
        assert_eq!(server_accept(&keys, &msg1[..100], &srand()).err(), Some(ChannelError::Length));
        assert_eq!(server_accept(&keys, &[], &srand()).err(), Some(ChannelError::Length));
    }

    #[test]
    fn a_replayed_msg1_gives_the_replayer_nothing() {
        let keys = [relay_keys()];
        let (mut c, _) = handshake(&keys, keys[0].public()).unwrap();
        let (_, msg1) = client_start(keys[0].public(), &crand()).unwrap();
        // The attacker replays the recorded msg1 to the relay: the relay answers with fresh ephemeral keys (other random).
        let other = ServerRandom { x25519_secret: seq(90, 32).try_into().unwrap(), encaps: seq(7, 32).try_into().unwrap() };
        let (_, mut replay_server, _) = server_accept(&keys, &msg1, &other).unwrap();
        // The recorded first record of the real client does not open under the replay's keys.
        let recorded = c.sealer.seal(b"HELLO of the real client").unwrap();
        assert!(replay_server.opener.push(&recorded).is_err());
    }

    #[test]
    fn records_reject_tampering_truncation_reordering_and_oversize() {
        let keys = [relay_keys()];
        let (mut c, mut s) = handshake(&keys, keys[0].public()).unwrap();
        let r1 = c.sealer.seal(b"one").unwrap();
        let r2 = c.sealer.seal(b"two").unwrap();
        // Reordering: record 2 first.
        assert!(s.opener.push(&r2).is_err());
        let (mut c, mut s) = handshake(&keys, keys[0].public()).unwrap();
        let r1b = c.sealer.seal(b"one").unwrap();
        let mut bad = r1b.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(s.opener.push(&bad).is_err());
        let (_, mut s) = handshake(&keys, keys[0].public()).unwrap();
        // Oversize and undersize length fields.
        assert!(s.opener.push(&[0x40, 0x11]).is_err());
        let (_, mut s) = handshake(&keys, keys[0].public()).unwrap();
        assert!(s.opener.push(&[0x00, 0x05]).is_err());
        // A truncated record yields nothing (it is incomplete), and the rest completes it.
        let (mut c, mut s) = handshake(&keys, keys[0].public()).unwrap();
        let w = c.sealer.seal(b"abcdef").unwrap();
        assert!(s.opener.push(&w[..w.len() - 1]).unwrap().is_empty());
        assert_eq!(s.opener.push(&w[w.len() - 1..]).unwrap(), b"abcdef");
        let _ = r1;
    }

    #[test]
    fn low_order_points_are_refused() {
        let keys = [relay_keys()];
        let (_, mut msg1) = client_start(keys[0].public(), &crand()).unwrap();
        for b in &mut msg1[9..41] {
            *b = 0;
        }
        assert_eq!(server_accept(&keys, &msg1, &srand()).err(), Some(ChannelError::LowOrder));
    }

    #[test]
    fn a_client_ml_kem_key_that_does_not_validate_is_refused() {
        let keys = [relay_keys()];
        let (_, mut msg1) = client_start(keys[0].public(), &crand()).unwrap();
        // 0xFF coefficients are out of range for ML-KEM (modulus check of FIPS 203 6.2).
        for b in &mut msg1[41..41 + 600] {
            *b = 0xff;
        }
        assert_eq!(server_accept(&keys, &msg1, &srand()).err(), Some(ChannelError::BadKey));
    }

    #[test]
    fn pinned_key_blob_roundtrips_and_validates() {
        let k = relay_keys();
        let hexs = k.public().to_hex();
        assert_eq!(hexs.len(), PINNED_LEN * 2);
        assert_eq!(PinnedKey::from_hex(&hexs).unwrap(), *k.public());
        assert!(PinnedKey::from_bytes(&k.public().to_bytes()[..PINNED_LEN - 1]).is_err());
        let mut v = k.public().to_bytes();
        v[0] = 2;
        assert!(PinnedKey::from_bytes(&v).is_err());
        let mut v = k.public().to_bytes();
        for b in &mut v[40..640] {
            *b = 0xff;
        }
        assert_eq!(PinnedKey::from_bytes(&v).err(), Some(ChannelError::BadKey));
        // Secret blob roundtrip.
        let again = RelayKeys::from_secret_bytes(&k.to_secret_bytes()).unwrap();
        assert_eq!(again.public(), k.public());
        assert_ne!(k.public().key_id(), RelayKeys::from_parts([1; 32], [2; 64]).public().key_id());
    }

    #[test]
    fn a_relay_holding_two_keys_serves_both() {
        let a = relay_keys();
        let b = RelayKeys::from_parts([11u8; 32], [12u8; 64]);
        let keys = [a, b];
        assert!(handshake(&keys, keys[0].public()).is_ok());
        assert!(handshake(&keys, keys[1].public()).is_ok());
    }

    /// Changing any primitive, label or order changes the transcript: the fixed inputs give these exact sizes and a stable binding
    /// between the two sides. The byte level known answers are `client-core/tests/vectors/relay_channel_rust.json` (replayed by
    /// the Swift tests through the C ABI).
    #[test]
    fn a_fixed_handshake_gives_both_sides_the_same_binding() {
        let keys = [relay_keys()];
        let (cs, msg1) = client_start(keys[0].public(), &crand()).unwrap();
        let (msg2, mut server, _) = server_accept(&keys, &msg1, &srand()).unwrap();
        let mut client = cs.finish(&msg2).unwrap();
        let rec = client.sealer.seal(b"vector").unwrap();
        assert_eq!(server.opener.push(&rec).unwrap(), b"vector");
        assert_eq!(msg2.len(), MSG2_LEN);
        assert_eq!(client.binding(), server.binding());
    }

    /// Cost of one handshake, per side, in microseconds: `cargo test --release -p pizzini-relay-channel -- --ignored --nocapture
    /// measure_handshake_cost`. Not an assertion.
    #[test]
    #[ignore]
    fn measure_handshake_cost() {
        use std::time::Instant;
        const N: u32 = 200;
        let keys = [relay_keys()];
        let (mut t_start, mut t_accept, mut t_finish) = (0u128, 0u128, 0u128);
        for _ in 0..N {
            let rnd = ClientRandom::fresh();
            let t = Instant::now();
            let (cs, msg1) = client_start(keys[0].public(), &rnd).unwrap();
            t_start += t.elapsed().as_micros();
            let t = Instant::now();
            let (msg2, _, _) = server_accept(&keys, &msg1, &ServerRandom::fresh()).unwrap();
            t_accept += t.elapsed().as_micros();
            let t = Instant::now();
            cs.finish(&msg2).unwrap();
            t_finish += t.elapsed().as_micros();
        }
        println!(
            "per handshake: client start {} us, relay accept {} us, client finish {} us; msg1 {} bytes, msg2 {} bytes",
            t_start / N as u128,
            t_accept / N as u128,
            t_finish / N as u128,
            MSG1_LEN,
            MSG2_LEN
        );
    }
}
