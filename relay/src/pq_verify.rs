//! Verification of a post-quantum identity certificate and of an ML-DSA-65 signature (docs/PROTOCOL.md 11.11, 7.14.5).
//!
//! This is the verify-only half of `crypto-core/src/pq.rs`, kept byte for byte equal in format (certificate layout,
//! fingerprint label, context strings) and exercised against certificates the crypto core makes by
//! `client-core/tests/pq_channel_e2e.rs`. It lives here and not behind a dependency on `pizzini-crypto-core` because that crate is
//! a static library, a dynamic library and a Rust library at once, and linking it into a binary that also builds integration
//! tests makes Cargo build it twice under one file name.

use libcrux_ml_dsa::ml_dsa_65::{self, MLDSA65Signature, MLDSA65VerificationKey};
use sha2::{Digest, Sha256};

pub const PK_LEN: usize = 1952;
pub const SIG_LEN: usize = 3309;
pub const IDENTITY_LEN: usize = 33;
pub const CERT_VERSION: u8 = 1;
/// `u8 version || [33] identity || [1952] Q_id public key || u64 created_at (ms)`.
pub const CERT_BODY_LEN: usize = 1 + IDENTITY_LEN + PK_LEN + 8;
pub const CLASSIC_SIG_LEN: usize = 64;
/// The whole certificate: `body || u16 64 || XEd25519 || u16 3309 || ML-DSA`.
pub const CERT_LEN: usize = CERT_BODY_LEN + 2 + CLASSIC_SIG_LEN + 2 + SIG_LEN;
/// ML-DSA context of the proof of possession inside the certificate.
pub const CTX_CERT: &[u8] = b"pizzini.pq.cert.v1";
const CERT_CLASSIC_LABEL: &[u8] = b"pizzini.pq-cert.v1";
const FP_LABEL: &[u8] = b"pizzini.pq-id-fp.v1";

/// A verified certificate.
pub struct Cert {
    pub public_key: Vec<u8>,
    /// `SHA-256("pizzini.pq-id-fp.v1" || body)`.
    pub fingerprint: [u8; 32],
}

/// ML-DSA-65 verification. Lengths are checked before anything reaches the library.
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

/// Parse and verify a certificate: strict layout, both signatures, and that it speaks for `expected_identity`. The classical
/// signature is checked by `classic_ok` (the caller's XEd25519 verification under that identity key).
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
    let classic_input = [CERT_CLASSIC_LABEL, body].concat();
    if !classic_ok(&classic_input, classic) || !verify(pk, body, CTX_CERT, pq) {
        return None;
    }
    let mut h = Sha256::new();
    h.update(FP_LABEL);
    h.update(body);
    Some(Cert { public_key: pk.to_vec(), fingerprint: h.finalize().into() })
}
