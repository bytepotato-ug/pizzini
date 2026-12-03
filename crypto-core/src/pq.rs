//! The post-quantum identity of an account: docs/PROTOCOL.md 11.11.
//!
//! ML-DSA-65 (FIPS 204) through `libcrux-ml-dsa`, with one FIPS 204 context string per use and hedged signing (32 fresh
//! random bytes per signature). Everything here is pure: the store (`store.rs`) calls these functions, the C ABI exposes
//! them for the golden vectors the Swift tests record and the Rust tests replay.
//!
//! A key is its 32 byte seed (FIPS 204 `xi`). The 4032 byte signing key is derived whenever it is needed (about 0.1 ms)
//! and wiped afterwards; only the seed is ever stored, and CryptoKit's `MLDSA65.PrivateKey(seedRepresentation:)` takes the
//! same seed, so a key made by either side is usable by the other.

use libcrux_ml_dsa::ml_dsa_65::{self, MLDSA65Signature, MLDSA65SigningKey, MLDSA65VerificationKey};
use rand::TryRngCore as _;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const SEED_LEN: usize = 32;
pub const PK_LEN: usize = 1952;
pub const SIG_LEN: usize = 3309;
#[cfg(test)]
const SK_LEN: usize = 4032;

/// FIPS 204 context strings (at most 255 bytes each). One per use, so a signature made for one purpose never verifies
/// for another.
pub const CTX_CERT: &[u8] = b"pizzini.pq.cert.v1";
pub const CTX_BUNDLE: &[u8] = b"pizzini.pq.bundle.v1";
pub const CTX_INIT: &[u8] = b"pizzini.pq.init.v1";
/// `Q_id` over a relay HELLO v5 (docs/PROTOCOL.md 7.14.5).
pub const CTX_RELAY_HELLO: &[u8] = b"pizzini.pq.hello.v1";

/// The classical half of the certificate: XEd25519 under the identity key over `CERT_CLASSIC_LABEL || body`.
pub const CERT_CLASSIC_LABEL: &[u8] = b"pizzini.pq-cert.v1";
const FP_LABEL: &[u8] = b"pizzini.pq-id-fp.v1";

pub const CERT_VERSION: u8 = 1;
pub const IDENTITY_LEN: usize = 33;
/// `u8 version || [33] identity || [1952] Q_id public key || u64 created_at (ms)`.
pub const CERT_BODY_LEN: usize = 1 + IDENTITY_LEN + PK_LEN + 8;
pub const CLASSIC_SIG_LEN: usize = 64;
/// The whole certificate on the wire: `body || u16 64 || XEd25519 || u16 3309 || ML-DSA`.
pub const CERT_LEN: usize = CERT_BODY_LEN + 2 + CLASSIC_SIG_LEN + 2 + SIG_LEN;

/// Version of the block a bundle carries and of the initiation proof record.
pub const BLOCK_VERSION: u8 = 1;
/// Marker of the bundle trailer (`... || block || u32 block length || MAGIC`).
pub const BUNDLE_MAGIC: &[u8; 4] = b"pqb1";
/// The bundle trailer: `u8 version || u32 cert length || cert || u16 3309 || signature`, then length and magic.
pub const BUNDLE_BLOCK_LEN: usize = 1 + 4 + CERT_LEN + 2 + SIG_LEN;
pub const BUNDLE_TRAILER_LEN: usize = BUNDLE_BLOCK_LEN + 4 + BUNDLE_MAGIC.len();

/// The tail record of a PreKey message: `u8 version || u8 flags (bit 0: certificate follows) || u16 3309 || signature
/// [|| u32 cert length || cert]`.
pub const INIT_RECORD_MIN: usize = 1 + 1 + 2 + SIG_LEN;

/// A key made from `seed`: `(public key, signing key)`.
fn expand(seed: &[u8; SEED_LEN]) -> (MLDSA65VerificationKey, MLDSA65SigningKey) {
    let kp = ml_dsa_65::generate_key_pair(*seed);
    (kp.verification_key, kp.signing_key)
}

/// The public key of `seed`.
pub fn public_key(seed: &[u8; SEED_LEN]) -> Vec<u8> {
    expand(seed).0.as_ref().to_vec()
}

/// A fresh random seed.
pub fn new_seed() -> [u8; SEED_LEN] {
    let mut s = [0u8; SEED_LEN];
    OsRng.try_fill_bytes(&mut s).expect("the OS random source works");
    s
}

/// Hedged ML-DSA-65 signature under `context`: 32 fresh random bytes go into every signature, so a fault or a bad random
/// source on one signing call does not expose the key and two signatures over one message differ.
pub fn sign(seed: &[u8; SEED_LEN], message: &[u8], context: &[u8]) -> Option<Vec<u8>> {
    let mut rnd = [0u8; 32];
    OsRng.try_fill_bytes(&mut rnd).ok()?;
    sign_with(seed, message, context, rnd)
}

/// `sign` with the 32 bytes of randomness given (the known-answer tests; never call it with a fixed value in the app).
pub fn sign_with(seed: &[u8; SEED_LEN], message: &[u8], context: &[u8], randomness: [u8; 32]) -> Option<Vec<u8>> {
    if context.len() > 255 {
        return None;
    }
    let (_, mut sk) = expand(seed);
    let out = ml_dsa_65::sign(&sk, message, context, randomness).ok().map(|s| s.as_ref().to_vec());
    // `MLDSA65SigningKey` is a plain byte array: wipe our copy.
    sk.as_ref_mut().zeroize();
    out
}

/// Verify. Lengths are checked before anything reaches the library, never panics on malformed input.
pub fn verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != PK_LEN || signature.len() != SIG_LEN || context.len() > 255 {
        return false;
    }
    let mut pk = [0u8; PK_LEN];
    pk.copy_from_slice(public_key);
    let mut sig = [0u8; SIG_LEN];
    sig.copy_from_slice(signature);
    ml_dsa_65::verify(&MLDSA65VerificationKey::new(pk), message, context, &MLDSA65Signature::new(sig)).is_ok()
}

// ───── certificate ───────────────────────────────────────────────────────────────────────────────────────────────────

/// A verified certificate: the identity it speaks for, the public key of its `Q_id`, its fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cert {
    pub identity: [u8; IDENTITY_LEN],
    pub public_key: Vec<u8>,
    pub created_at: u64,
    pub fingerprint: [u8; 32],
}

fn cert_body(identity: &[u8], public_key: &[u8], created_at: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(CERT_BODY_LEN);
    b.push(CERT_VERSION);
    b.extend_from_slice(identity);
    b.extend_from_slice(public_key);
    b.extend_from_slice(&created_at.to_be_bytes());
    b
}

/// `F = SHA-256("pizzini.pq-id-fp.v1" || body)`: the full 32 bytes, nothing truncated. It does not depend on the
/// signatures (the classical one is randomised), only on the identity, `Q_id` and the creation time.
pub fn fingerprint_of_body(body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(FP_LABEL);
    h.update(body);
    h.finalize().into()
}

/// The classical signing input of a certificate body (the caller signs it with the identity key).
pub fn cert_classic_input(body: &[u8]) -> Vec<u8> {
    [CERT_CLASSIC_LABEL, body].concat()
}

/// Assemble a certificate from the body, the classical signature and `Q_id`'s signature over the body.
pub fn cert_assemble(body: &[u8], classic_sig: &[u8], pq_sig: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CERT_LEN);
    out.extend_from_slice(body);
    out.extend_from_slice(&(classic_sig.len() as u16).to_be_bytes());
    out.extend_from_slice(classic_sig);
    out.extend_from_slice(&(pq_sig.len() as u16).to_be_bytes());
    out.extend_from_slice(pq_sig);
    out
}

/// The body of a certificate for the `Q_id` public key `public_key`.
pub fn cert_body_for(identity: &[u8], public_key: &[u8], created_at: u64) -> Vec<u8> {
    cert_body(identity, public_key, created_at)
}

/// Parse and verify a certificate: strict layout, both signatures, and that it speaks for `expected_identity`. The
/// classical signature is checked by `classic_ok`, the caller's XEd25519 verification under that identity key.
pub fn verify_cert(wire: &[u8], expected_identity: &[u8], classic_ok: impl Fn(&[u8], &[u8]) -> bool) -> Option<Cert> {
    if wire.len() != CERT_LEN || wire[0] != CERT_VERSION {
        return None;
    }
    let body = &wire[..CERT_BODY_LEN];
    if &body[1..1 + IDENTITY_LEN] != expected_identity {
        return None;
    }
    let mut at = CERT_BODY_LEN;
    let classic_len = u16::from_be_bytes([wire[at], wire[at + 1]]) as usize;
    at += 2;
    if classic_len != CLASSIC_SIG_LEN {
        return None;
    }
    let classic = &wire[at..at + classic_len];
    at += classic_len;
    let pq_len = u16::from_be_bytes([wire[at], wire[at + 1]]) as usize;
    at += 2;
    if pq_len != SIG_LEN || at + pq_len != wire.len() {
        return None;
    }
    let pq = &wire[at..];
    let pk = &body[1 + IDENTITY_LEN..1 + IDENTITY_LEN + PK_LEN];
    if !classic_ok(&cert_classic_input(body), classic) || !verify(pk, body, CTX_CERT, pq) {
        return None;
    }
    let mut identity = [0u8; IDENTITY_LEN];
    identity.copy_from_slice(expected_identity);
    Some(Cert {
        identity,
        public_key: pk.to_vec(),
        created_at: u64::from_be_bytes(body[CERT_BODY_LEN - 8..].try_into().ok()?),
        fingerprint: fingerprint_of_body(body),
    })
}

// ───── what is signed ────────────────────────────────────────────────────────────────────────────────────────────────

/// What `Q_id` signs on a bundle: the fingerprint of the signer (so the signature names the key it belongs to) and the
/// bundle exactly as `publish_bundle` made it, which includes the signed pre-key, the ML-KEM pre-key and its XEd25519
/// signature, the identity key and the delivery token verify key.
pub fn bundle_input(fingerprint: &[u8; 32], bundle: &[u8]) -> Vec<u8> {
    [&fingerprint[..], bundle].concat()
}

fn push_blob(out: &mut Vec<u8>, blob: &[u8]) {
    out.extend_from_slice(&(blob.len() as u16).to_be_bytes());
    out.extend_from_slice(blob);
}

/// What `Q_id` signs on the first PreKey message of a session: the same facts the phase 1 initiation tag binds
/// (sender, recipient, both devices, the pre-keys it names, the base key, the KEM ciphertext), the fingerprint of the
/// signer. The recipient's identity is in the facts; the recipient's fingerprint is not (the sender may not know one).
pub fn init_input(fingerprint: &[u8; 32], facts: &crate::pair::InitiationFacts) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(fingerprint);
    out.extend_from_slice(&crate::pair::init_tag_input(facts));
    out
}

// ───── bundle trailer and PreKey record ──────────────────────────────────────────────────────────────────────────────

/// `block || u32 length || magic`, appended after everything else a served bundle carries.
pub fn bundle_trailer(cert: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut block = Vec::with_capacity(BUNDLE_BLOCK_LEN);
    block.push(BLOCK_VERSION);
    block.extend_from_slice(&(cert.len() as u32).to_be_bytes());
    block.extend_from_slice(cert);
    push_blob(&mut block, signature);
    let mut out = block;
    let n = out.len() as u32;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(BUNDLE_MAGIC);
    out
}

/// Split a served bundle into what precedes the PQ trailer and the block, if one is there.
pub fn split_bundle_trailer(bytes: &[u8]) -> (&[u8], Option<&[u8]>) {
    let n = bytes.len();
    if n < 8 || &bytes[n - 4..] != BUNDLE_MAGIC {
        return (bytes, None);
    }
    let len = u32::from_be_bytes([bytes[n - 8], bytes[n - 7], bytes[n - 6], bytes[n - 5]]) as usize;
    if len == 0 || len > n - 8 {
        return (bytes, None);
    }
    (&bytes[..n - 8 - len], Some(&bytes[n - 8 - len..n - 8]))
}

/// Parse a block into `(certificate, signature)`.
pub fn parse_bundle_block(block: &[u8]) -> Option<(&[u8], &[u8])> {
    if block.len() != BUNDLE_BLOCK_LEN || block[0] != BLOCK_VERSION {
        return None;
    }
    let cert_len = u32::from_be_bytes(block[1..5].try_into().ok()?) as usize;
    if cert_len != CERT_LEN {
        return None;
    }
    let cert = &block[5..5 + cert_len];
    let at = 5 + cert_len;
    if u16::from_be_bytes([block[at], block[at + 1]]) as usize != SIG_LEN {
        return None;
    }
    Some((cert, &block[at + 2..]))
}

/// The body of the initiation proof record.
pub fn init_record_body(signature: &[u8], cert: Option<&[u8]>) -> Vec<u8> {
    let mut b = Vec::with_capacity(INIT_RECORD_MIN + cert.map_or(0, |c| 4 + c.len()));
    b.push(BLOCK_VERSION);
    b.push(u8::from(cert.is_some()));
    push_blob(&mut b, signature);
    if let Some(c) = cert {
        b.extend_from_slice(&(c.len() as u32).to_be_bytes());
        b.extend_from_slice(c);
    }
    b
}

/// A decoded initiation proof record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitRecord {
    pub signature: Vec<u8>,
    pub cert: Option<Vec<u8>>,
}

pub fn decode_init_record(body: &[u8]) -> Option<InitRecord> {
    if body.len() < INIT_RECORD_MIN || body[0] != BLOCK_VERSION || body[1] > 1 {
        return None;
    }
    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if sig_len != SIG_LEN || body.len() < 4 + sig_len {
        return None;
    }
    let signature = body[4..4 + sig_len].to_vec();
    let rest = &body[4 + sig_len..];
    let cert = if body[1] == 1 {
        if rest.len() < 4 {
            return None;
        }
        let n = u32::from_be_bytes(rest[..4].try_into().ok()?) as usize;
        if n != CERT_LEN || rest.len() != 4 + n {
            return None;
        }
        Some(rest[4..].to_vec())
    } else if rest.is_empty() {
        None
    } else {
        return None;
    };
    Some(InitRecord { signature, cert })
}

/// Domain tag of safety number v2 (docs/PROTOCOL.md 14): the v1 input plus the post-quantum fingerprint of each side.
pub const SAFETY_NUMBER_V2_TAG: &[u8] = b"pizzini.safety-number.v2";

/// Safety number v2: 60 decimal digits from `BLAKE3(tag || 0x21 0x21 0x20 0x20 || lo || hi || F_lo || F_hi)`, `lo` and `hi`
/// the two identity keys in byte order and `F_lo`, `F_hi` the fingerprints that belong to them. Same digit extraction as v1.
pub fn safety_number_v2(a: &[u8; IDENTITY_LEN], fp_a: &[u8; 32], b: &[u8; IDENTITY_LEN], fp_b: &[u8; 32]) -> [u8; 60] {
    let ((lo, f_lo), (hi, f_hi)) = if a <= b { ((a, fp_a), (b, fp_b)) } else { ((b, fp_b), (a, fp_a)) };
    let mut h = blake3::Hasher::new();
    h.update(SAFETY_NUMBER_V2_TAG);
    h.update(&[IDENTITY_LEN as u8, IDENTITY_LEN as u8, 32, 32]);
    h.update(lo);
    h.update(hi);
    h.update(f_lo);
    h.update(f_hi);
    let mut xof = [0u8; 48];
    h.finalize_xof().fill(&mut xof);
    let mut out = [0u8; 60];
    for i in 0..12 {
        let word = u32::from_be_bytes(xof[i * 4..i * 4 + 4].try_into().expect("4 bytes"));
        let mut n = word % 100_000;
        for j in (0..5).rev() {
            out[i * 5 + j] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_those_of_fips_204_ml_dsa_65() {
        let seed = [7u8; 32];
        assert_eq!(public_key(&seed).len(), PK_LEN);
        assert_eq!(sign(&seed, b"m", b"c").unwrap().len(), SIG_LEN);
        assert_eq!(SK_LEN, 4032);
    }

    #[test]
    fn a_signature_verifies_only_for_its_message_context_and_key() {
        let seed = [1u8; 32];
        let pk = public_key(&seed);
        let sig = sign(&seed, b"message", CTX_BUNDLE).unwrap();
        assert!(verify(&pk, b"message", CTX_BUNDLE, &sig));
        assert!(!verify(&pk, b"messagE", CTX_BUNDLE, &sig));
        assert!(!verify(&pk, b"message", CTX_INIT, &sig));
        assert!(!verify(&public_key(&[2u8; 32]), b"message", CTX_BUNDLE, &sig));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!verify(&pk, b"message", CTX_BUNDLE, &bad));
    }

    #[test]
    fn signing_is_hedged_two_signatures_over_one_message_differ() {
        let seed = [3u8; 32];
        let pk = public_key(&seed);
        let a = sign(&seed, b"same", CTX_INIT).unwrap();
        let b = sign(&seed, b"same", CTX_INIT).unwrap();
        assert_ne!(a, b);
        assert!(verify(&pk, b"same", CTX_INIT, &a) && verify(&pk, b"same", CTX_INIT, &b));
    }

    #[test]
    fn safety_number_v2_is_symmetric_and_binds_both_fingerprints() {
        let (a, b) = ([5u8; 33], [6u8; 33]);
        let (fa, fb) = ([1u8; 32], [2u8; 32]);
        let n = safety_number_v2(&a, &fa, &b, &fb);
        assert_eq!(n, safety_number_v2(&b, &fb, &a, &fa));
        assert_ne!(n, safety_number_v2(&a, &[9u8; 32], &b, &fb));
        assert_ne!(n, safety_number_v2(&a, &fa, &b, &[9u8; 32]));
        assert_ne!(n, safety_number_v2(&a, &fb, &b, &fa), "a fingerprint belongs to its identity");
        assert!(n.iter().all(u8::is_ascii_digit));
    }

    #[test]
    fn malformed_lengths_never_panic() {
        let seed = [4u8; 32];
        let pk = public_key(&seed);
        let sig = sign(&seed, b"x", CTX_CERT).unwrap();
        assert!(!verify(&pk[..10], b"x", CTX_CERT, &sig));
        assert!(!verify(&pk, b"x", CTX_CERT, &sig[..10]));
        assert!(!verify(&pk, b"x", &[0u8; 256], &sig));
        assert!(sign(&seed, b"x", &[0u8; 256]).is_none());
        assert!(parse_bundle_block(&[]).is_none());
        assert!(decode_init_record(&[1, 0, 0, 0]).is_none());
        assert_eq!(split_bundle_trailer(b"pqb1").0, b"pqb1");
    }

    #[test]
    fn arbitrary_bytes_never_panic_any_parser_of_this_module() {
        // A cheap xorshift stream: lengths around every boundary, content random, plus the magic and plausible lengths.
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for round in 0..600usize {
            let len = match round % 6 {
                0 => (next() % 64) as usize,
                1 => BUNDLE_BLOCK_LEN - 3 + (next() % 7) as usize,
                2 => INIT_RECORD_MIN - 3 + (next() % 7) as usize,
                3 => CERT_LEN - 3 + (next() % 7) as usize,
                4 => 8000 + (next() % 3000) as usize,
                _ => (next() % 12000) as usize,
            };
            let mut buf: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if round % 3 == 0 && buf.len() >= 8 {
                let n = buf.len();
                buf[n - 4..].copy_from_slice(BUNDLE_MAGIC);
                let l = (next() % (n as u64)) as u32;
                buf[n - 8..n - 4].copy_from_slice(&l.to_be_bytes());
            }
            let (_, block) = split_bundle_trailer(&buf);
            if let Some(b) = block {
                let _ = parse_bundle_block(b);
            }
            let _ = parse_bundle_block(&buf);
            let _ = decode_init_record(&buf);
            let identity = [5u8; IDENTITY_LEN];
            assert!(verify_cert(&buf, &identity, |_, _| true).is_none() || buf.len() == CERT_LEN);
        }
    }

    #[test]
    fn the_bundle_trailer_and_the_init_record_round_trip_and_refuse_odd_shapes() {
        let cert = vec![9u8; CERT_LEN];
        let sig = vec![5u8; SIG_LEN];
        let t = bundle_trailer(&cert, &sig);
        assert_eq!(t.len(), BUNDLE_TRAILER_LEN);
        let framed = [b"BUNDLE".as_slice(), &t].concat();
        let (rest, block) = split_bundle_trailer(&framed);
        assert_eq!(rest, b"BUNDLE");
        let (c, s) = parse_bundle_block(block.unwrap()).unwrap();
        assert_eq!((c, s), (&cert[..], &sig[..]));
        // A length that does not fit is not a trailer.
        let mut odd = framed.clone();
        let n = odd.len();
        odd[n - 8..n - 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(split_bundle_trailer(&odd).1.is_none());

        let with = init_record_body(&sig, Some(&cert));
        assert_eq!(decode_init_record(&with), Some(InitRecord { signature: sig.clone(), cert: Some(cert.clone()) }));
        let without = init_record_body(&sig, None);
        assert_eq!(decode_init_record(&without), Some(InitRecord { signature: sig.clone(), cert: None }));
        let mut trailing = without.clone();
        trailing.push(0);
        assert!(decode_init_record(&trailing).is_none());
        assert!(decode_init_record(&with[..with.len() - 1]).is_none());
    }
}
