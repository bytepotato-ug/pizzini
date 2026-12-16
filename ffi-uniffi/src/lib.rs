//! UniFFI bindings for the Pizzini cryptographic core.
//!
//! This crate is additive. It exposes the capabilities the hand-written C ABI
//! of `pizzini-crypto-core` offers to the iOS app, but as objects with methods,
//! records and typed errors (no integer error codes, no out-pointers). The iOS
//! app keeps using the C ABI; moving it to these bindings is a separate step
//! (docs/ANDROID.md).
//!
//! One implementation, not two. Every function that has a C ABI twin with
//! non-trivial logic (safety number, Argon2id with its DoS ceilings, SLH-DSA,
//! delivery-token and identity-signature verify, BLAKE3) calls that twin, so
//! the iOS and Android clients cannot drift apart. Everything stateful goes
//! through `DeviceStore` itself.
//!
//! Secrets. Buffers this crate owns and that carry key material (passphrases
//! handed in, intermediate copies) are zeroized when dropped, as in
//! crypto-core. What UniFFI hands across the boundary is a copy in a
//! `RustBuffer` that is freed, not wiped, once Kotlin has read it, and the
//! Kotlin `ByteArray` itself is outside Rust's reach. Callers on the JVM side
//! should `fill(0)` arrays that held secrets as soon as they are done
//! (docs/ANDROID.md, "What Rust cannot wipe").
//!
//! Panics. The workspace profiles build with `panic = "abort"`, so a Rust panic
//! ends the process instead of unwinding into the JVM. That is the same rule as
//! for the C ABI. The Android library is built with the `android-release`
//! profile (`panic = "unwind"`) so the client core's supervisor can restart a
//! relay link instead; see docs/ANDROID.md 3.3.

use std::fmt;
use std::sync::{Mutex, MutexGuard};

use libsignal_protocol::SignalProtocolError;
use pizzini_crypto_core as core;
use pizzini_crypto_core::DeviceStore;
use pizzini_device_list as dl;
use zeroize::Zeroizing;

mod client;
mod devices;
pub use client::*;
pub use devices::*;
pub use messaging::*;
mod backup;
pub use backup::*;
mod messaging;
mod persist;
mod storage;
mod store;
pub mod transparency;
pub mod transparency_rules;

uniffi::setup_scaffolding!();

// ───── Errors ──────────────────────────────────────────────────────────

/// Typed errors. They mirror the `PIZZINI_ERR_*` codes of the C ABI one to
/// one, and carry no secret material and no libsignal message text (an
/// attacker-attributable failure must not become an oracle).
#[derive(Debug, uniffi::Error)]
pub enum PizziniError {
    /// A length, range or format precondition of the caller was violated.
    InvalidArgument { reason: String },
    /// A signature, a sender certificate or the contact gate rejected the bytes.
    BadSignature,
    /// The capability is not compiled in (Tor without the `arti` feature).
    Unsupported,
    /// The libsignal layer refused the operation.
    Protocol,
    /// The outer sealed-sender layer verified but the ratchet could not
    /// decrypt. `sender` is the verified, device-qualified peer reference; the
    /// host may answer with a session refresh (docs/PROTOCOL.md 11.8).
    Ratchet { sender: Vec<u8> },
    /// The envelope names a device the receive gate does not accept, or lacks
    /// the device proof. Nothing was decrypted.
    DeviceGate,
    /// The envelope is a PreKey message that would replace a session the peer has acknowledged, outside every window
    /// that allows it (docs/PROTOCOL.md 11.8, "Session replacement"). Nothing was decrypted and nothing changed.
    SessionReplacement { sender: Vec<u8> },
    /// A bundle from a contact that proved it holds the pair key (docs/PROTOCOL.md 11.10) carried no valid bundle tag.
    /// Nothing changed; the contact must be paired again in person.
    PairAuth,
    /// A bundle from a contact whose post-quantum identity is pinned (or that showed one once) carried no valid proof
    /// (docs/PROTOCOL.md 11.11). Nothing changed; the contact's card has to be scanned again in person.
    PqAuth,
    /// A device list that is not newer than the accepted one.
    ListStale,
    /// A device list signed by a list key other than the pinned one.
    ListKeyMismatch,
    /// A device list whose counter is further in the future than allowed.
    ListFuture,
    /// The database key does not open the file (or it is not a database, or its first page is damaged).
    StorageWrongKey,
    /// The database opened, but a page or the structure is damaged.
    StorageCorrupt,
    /// The database was written by a newer build (`on_disk` is its schema version, `code` this build's). Nothing was
    /// changed; the user must install the current version.
    StorageNewer { on_disk: i32, code: i32 },
    /// Anything else, including a poisoned lock.
    Internal,
}

impl fmt::Display for PizziniError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument { reason } => write!(f, "invalid argument: {reason}"),
            Self::BadSignature => f.write_str("bad signature"),
            Self::Unsupported => f.write_str("unsupported"),
            Self::Protocol => f.write_str("protocol error"),
            Self::Ratchet { .. } => f.write_str("ratchet could not decrypt"),
            Self::DeviceGate => f.write_str("device gate"),
            Self::SessionReplacement { .. } => f.write_str("session replacement held"),
            Self::PairAuth => f.write_str("bundle without a valid pair tag"),
            Self::PqAuth => f.write_str("bundle without a valid post-quantum identity proof"),
            Self::ListStale => f.write_str("device list is stale"),
            Self::ListKeyMismatch => f.write_str("device list key mismatch"),
            Self::ListFuture => f.write_str("device list counter too far ahead"),
            Self::StorageWrongKey => f.write_str("the database key does not open this file"),
            Self::StorageCorrupt => f.write_str("the database is damaged"),
            Self::StorageNewer { on_disk, code } => write!(f, "the database is newer than this build ({on_disk} > {code})"),
            Self::Internal => f.write_str("internal error"),
        }
    }
}

impl std::error::Error for PizziniError {}

fn invalid(reason: &str) -> PizziniError {
    PizziniError::InvalidArgument {
        reason: reason.to_string(),
    }
}

impl From<SignalProtocolError> for PizziniError {
    fn from(e: SignalProtocolError) -> Self {
        match e {
            SignalProtocolError::InvalidArgument(m) if m == pizzini_crypto_core::PAIR_AUTH_ERROR => PizziniError::PairAuth,
            SignalProtocolError::InvalidArgument(m) if m == pizzini_crypto_core::PQ_AUTH_ERROR => PizziniError::PqAuth,
            _ => PizziniError::Protocol,
        }
    }
}

impl From<dl::ListError> for PizziniError {
    fn from(e: dl::ListError) -> Self {
        use dl::ListError::*;
        match e {
            Malformed | UnknownOwner | CannotSign => {
                invalid("device list is malformed or its owner is unknown")
            }
            BadIdentitySignature | BadListSignature => PizziniError::BadSignature,
            Stale => PizziniError::ListStale,
            ListKeyMismatch => PizziniError::ListKeyMismatch,
            CounterTooFar => PizziniError::ListFuture,
        }
    }
}

/// Map a `PIZZINI_*` status code of a C ABI twin to the typed error.
fn code(rc: i32) -> Result<(), PizziniError> {
    match rc {
        core::PIZZINI_OK => Ok(()),
        core::PIZZINI_ERR_INVALID_ARG | core::PIZZINI_ERR_BUFFER_TOO_SMALL => {
            Err(invalid("rejected by the core"))
        }
        core::PIZZINI_ERR_BAD_SIGNATURE => Err(PizziniError::BadSignature),
        core::PIZZINI_ERR_UNSUPPORTED => Err(PizziniError::Unsupported),
        core::PIZZINI_ERR_DEVICE_GATE => Err(PizziniError::DeviceGate),
        core::PIZZINI_ERR_LIST_STALE => Err(PizziniError::ListStale),
        core::PIZZINI_ERR_LIST_KEY => Err(PizziniError::ListKeyMismatch),
        core::PIZZINI_ERR_LIST_FUTURE => Err(PizziniError::ListFuture),
        _ => Err(PizziniError::Internal),
    }
}

fn fixed<const N: usize>(b: &[u8], what: &str) -> Result<[u8; N], PizziniError> {
    b.try_into().map_err(|_| PizziniError::InvalidArgument {
        reason: format!("{what} must be {N} bytes"),
    })
}

// ───── Records ─────────────────────────────────────────────────────────

/// One device of an account as listed in a signed device list.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DeviceListEntry {
    pub id: u8,
    pub added_at: u64,
    pub device_public: Vec<u8>,
}

/// The body of a device list.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DeviceListBody {
    pub counter: u32,
    pub list_public: Vec<u8>,
    pub entries: Vec<DeviceListEntry>,
}

/// A decoded signed device list: body, the exact signed bytes, both signatures.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SignedDeviceList {
    pub body: DeviceListBody,
    pub body_bytes: Vec<u8>,
    pub identity_signature: Vec<u8>,
    pub list_signature: Vec<u8>,
}

/// What `PizziniStore::seal_receive` returns.
#[derive(Clone, Debug, uniffi::Record)]
pub struct ReceivedMessage {
    /// Verified sender as a device-qualified peer reference (33 bytes for
    /// device 1, else 34: identity then device).
    pub sender: Vec<u8>,
    /// The 16-byte message id from the sealed envelope (the host dedups on it).
    pub message_id: Vec<u8>,
    /// Empty when `is_duplicate`.
    pub plaintext: Vec<u8>,
    /// The ratchet saw this counter before; re-ACK without displaying again.
    pub is_duplicate: bool,
    /// The inner message was a PreKey message (docs/PROTOCOL.md 11.8).
    pub was_prekey: bool,
}

/// Fingerprint of a contact's list key and whether it was pinned at scan time.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ListFingerprint {
    pub fingerprint: Vec<u8>,
    pub pinned: bool,
}

/// Where a contact stands on the post-quantum identity (docs/PROTOCOL.md 11.11): 0 nothing known, 1 announced, 2 fingerprint
/// pinned and certificate not seen, 3 certificate verified against the pinned fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PqStatus {
    pub status: u8,
    /// Its bundles and PreKey messages must prove it.
    pub required: bool,
    /// The pin came from a card the user scanned.
    pub from_card: bool,
    /// The pinned fingerprint, 32 bytes, or empty.
    pub fingerprint: Vec<u8>,
}

/// Progress of the embedded Tor client.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct TorStatus {
    pub percent: u8,
    pub ready: bool,
    pub blocked: bool,
    /// `starting`, `conn`, `loading_status`, `done`, `blocked` or `failed`.
    pub label: String,
}

/// A transparency-log entry whose two signatures verified.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct TransparencyEntry {
    pub binary_sha256: String,
    pub binary_size: u64,
    pub git_sha: String,
    pub signed_at: String,
}

fn body_to_record(b: dl::ListBody) -> DeviceListBody {
    DeviceListBody {
        counter: b.counter,
        list_public: b.list_pub,
        entries: b
            .entries
            .into_iter()
            .map(|e| DeviceListEntry {
                id: e.id,
                added_at: e.added_at,
                device_public: e.device_pub,
            })
            .collect(),
    }
}

fn record_to_body(b: &DeviceListBody) -> dl::ListBody {
    dl::ListBody {
        counter: b.counter,
        list_pub: b.list_public.clone(),
        entries: b
            .entries
            .iter()
            .map(|e| dl::ListEntry {
                id: e.id,
                added_at: e.added_at,
                device_pub: e.device_public.clone(),
            })
            .collect(),
    }
}

// ───── Constants ───────────────────────────────────────────────────────

/// Most devices one account may link (`MAX_DEVICES` of crypto-core).
#[uniffi::export]
pub fn max_devices() -> u8 {
    core::MAX_DEVICES
}

/// Length of an issued delivery token in bytes.
#[uniffi::export]
pub fn delivery_token_len() -> u32 {
    core::DELIVERY_TOKEN_LEN as u32
}

/// Version string of the Rust core this library was built from.
#[uniffi::export]
pub fn crypto_core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

// ───── Stateless helpers ───────────────────────────────────────────────

/// A fresh long-term identity key pair, serialized (private and public).
#[uniffi::export]
pub fn generate_identity_keypair() -> Result<Vec<u8>, PizziniError> {
    Ok(DeviceStore::fresh()?.identity_keypair_bytes())
}

/// BLAKE3-256 of `input` (the hashcash challenge derivation uses it).
#[uniffi::export]
pub fn blake3_hash(input: Vec<u8>) -> Result<Vec<u8>, PizziniError> {
    let mut out = [0u8; 32];
    // SAFETY: both slices are valid for the lengths passed; `out` is 32 bytes.
    code(unsafe { core::pizzini_blake3_hash(input.as_ptr(), input.len(), out.as_mut_ptr()) })?;
    Ok(out.to_vec())
}

/// The 60-digit safety number of two identity keys (33 bytes each). Symmetric.
#[uniffi::export]
pub fn safety_number(identity_a: Vec<u8>, identity_b: Vec<u8>) -> Result<String, PizziniError> {
    let mut out = [0u8; core::SAFETY_NUMBER_DIGIT_LEN];
    // SAFETY: slices valid for their lengths, `out` has SAFETY_NUMBER_DIGIT_LEN bytes.
    code(unsafe {
        core::pizzini_safety_number_derive(
            identity_a.as_ptr(),
            identity_a.len(),
            identity_b.as_ptr(),
            identity_b.len(),
            out.as_mut_ptr(),
            out.len(),
        )
    })?;
    String::from_utf8(out.to_vec()).map_err(|_| PizziniError::Internal)
}

/// Safety number v2 (docs/PROTOCOL.md 14): the 60 digits of two identity keys (33 bytes) and their post-quantum fingerprints
/// (32 bytes each, `fp_a` belongs to `identity_a`). Symmetric.
#[uniffi::export]
pub fn safety_number_v2(identity_a: Vec<u8>, fp_a: Vec<u8>, identity_b: Vec<u8>, fp_b: Vec<u8>) -> Result<String, PizziniError> {
    let mut out = [0u8; core::SAFETY_NUMBER_DIGIT_LEN];
    if fp_a.len() != 32 || fp_b.len() != 32 {
        return Err(invalid("a fingerprint is 32 bytes"));
    }
    // SAFETY: slices valid for their lengths, `out` has SAFETY_NUMBER_DIGIT_LEN bytes.
    code(unsafe {
        core::pizzini_safety_number_derive_v2(
            identity_a.as_ptr(),
            identity_a.len(),
            fp_a.as_ptr(),
            identity_b.as_ptr(),
            identity_b.len(),
            fp_b.as_ptr(),
            out.as_mut_ptr(),
            out.len(),
        )
    })?;
    String::from_utf8(out.to_vec()).map_err(|_| PizziniError::Internal)
}

/// Default number of leading zero bits the relay asks for.
#[uniffi::export]
pub fn hashcash_default_bits() -> u32 {
    core::HASHCASH_DEFAULT_BITS
}

/// BLAKE3 hashcash prover: a nonce so that `BLAKE3(challenge || nonce_be)` has
/// at least `bits` leading zero bits. `bits` above 26 is refused (DoS guard
/// for untrusted callers, same ceiling as the C ABI). Blocks; call it off the
/// main thread.
#[uniffi::export]
pub fn hashcash_compute(challenge: Vec<u8>, bits: u32) -> Result<u64, PizziniError> {
    if bits > core::HASHCASH_FFI_MAX_BITS {
        return Err(invalid("hashcash bits above the ceiling"));
    }
    Ok(core::hashcash_compute(&challenge, bits))
}

/// Check a hashcash nonce with one hash.
#[uniffi::export]
pub fn hashcash_verify(challenge: Vec<u8>, nonce: u64, bits: u32) -> bool {
    core::hashcash_verify(&challenge, nonce, bits)
}

/// Argon2id (RFC 9106, version 0x13) with the DoS ceilings of the C ABI:
/// salt at least 16 bytes, output at least 16, memory at most 256 MiB, time at
/// most 100, lanes at most 16. The passphrase is wiped when this returns.
#[uniffi::export]
pub fn argon2id_derive(
    salt: Vec<u8>,
    passphrase: Vec<u8>,
    memory_kib: u32,
    time_cost: u32,
    parallelism: u32,
    output_len: u32,
) -> Result<Vec<u8>, PizziniError> {
    let passphrase = Zeroizing::new(passphrase);
    let mut out = Zeroizing::new(vec![0u8; output_len as usize]);
    if output_len as usize > 1024 {
        return Err(invalid("argon2id output above 1024 bytes"));
    }
    // SAFETY: slices valid for the lengths passed; `out` has `output_len` bytes.
    code(unsafe {
        core::pizzini_argon2id_derive(
            salt.as_ptr(),
            salt.len(),
            passphrase.as_ptr(),
            passphrase.len(),
            memory_kib,
            time_cost,
            parallelism,
            out.as_mut_ptr(),
            out.len(),
        )
    })?;
    Ok(std::mem::take(&mut *out))
}

/// Verify a delivery token (`nonce16 || expiry_be_u32 || sig64`, 84 bytes)
/// against the 33-byte verify key of the issuing peer.
#[uniffi::export]
pub fn verify_delivery_token(verify_key: Vec<u8>, token: Vec<u8>) -> Result<(), PizziniError> {
    // SAFETY: slices valid for the lengths passed.
    code(unsafe {
        core::pizzini_verify_delivery_token(
            verify_key.as_ptr(),
            verify_key.len(),
            token.as_ptr(),
            token.len(),
        )
    })
}

/// Verify an XEd25519 identity signature with domain separation: the signed
/// bytes are `u16_be(len(context_tag)) || context_tag || message`.
#[uniffi::export]
pub fn verify_identity_signature(
    identity_public: Vec<u8>,
    context_tag: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<(), PizziniError> {
    // SAFETY: slices valid for the lengths passed. `as_ptr` of an empty Vec is
    // non-null (dangling, never read), which the C ABI requires.
    code(unsafe {
        core::pizzini_verify_identity_signature_v2(
            identity_public.as_ptr(),
            identity_public.len(),
            context_tag.as_ptr(),
            context_tag.len(),
            message.as_ptr(),
            message.len(),
            signature.as_ptr(),
            signature.len(),
        )
    })
}

/// Verify a FIPS 205 SLH-DSA-SHA2-128s signature (pure, with a non-empty
/// context string of at most 255 bytes).
#[uniffi::export]
pub fn slh_dsa_sha2_128s_verify(
    public_key: Vec<u8>,
    context: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<(), PizziniError> {
    // SAFETY: slices valid for the lengths passed.
    code(unsafe {
        core::pizzini_slh_dsa_sha2_128s_verify(
            public_key.as_ptr(),
            public_key.len(),
            context.as_ptr(),
            context.len(),
            message.as_ptr(),
            message.len(),
            signature.as_ptr(),
            signature.len(),
        )
    })
}

/// Verify a plain RFC 8032 Ed25519 signature (strict: no malleable encodings).
#[uniffi::export]
pub fn ed25519_verify(
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<(), PizziniError> {
    let pk: [u8; 32] = fixed(&public_key, "ed25519 public key")?;
    let sig: [u8; 64] = fixed(&signature, "ed25519 signature")?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&pk)
        .map_err(|_| invalid("ed25519 public key is not a point"))?;
    let sig = ed25519_dalek::Signature::from_bytes(&sig);
    key.verify_strict(&message, &sig)
        .map_err(|_| PizziniError::BadSignature)
}

/// The 32 raw key bytes inside a `-----BEGIN PUBLIC KEY-----` PEM of an
/// Ed25519 or SLH-DSA-SHA2-128s key (the format of `operator-key.pub.pem` and
/// `operator-key-slh-dsa.pub.pem`). Anything else is refused.
#[uniffi::export]
pub fn public_key_from_pem(pem: String) -> Result<Vec<u8>, PizziniError> {
    use base64::Engine as _;
    // SubjectPublicKeyInfo prefixes up to the 32 key bytes.
    const ED25519: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    const SLH_DSA_SHA2_128S: [u8; 18] = [
        0x30, 0x30, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14,
        0x03, 0x21, 0x00,
    ];
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|_| invalid("PEM body is not base64"))?;
    for prefix in [&ED25519[..], &SLH_DSA_SHA2_128S[..]] {
        if der.len() == prefix.len() + 32 && der.starts_with(prefix) {
            return Ok(der[prefix.len()..].to_vec());
        }
    }
    Err(invalid(
        "PEM is not an Ed25519 or SLH-DSA-SHA2-128s public key",
    ))
}

/// FIPS 205 context string of the second transparency-log signature.
const TRANSPARENCY_SLH_CONTEXT: &[u8] = b"pizzini-transparency-log-v1";

/// Verify one line of `transparency-log.ndjson` with both operator keys, with
/// the rule of scripts/verify-transparency-log.sh and the app: the signed
/// message is the entry as compact JSON with sorted keys (`jq -cS`), a
/// newline, then the `signed_at` string; BOTH the Ed25519 signature
/// (`sig_b64`) and the SLH-DSA signature (`sig_slh_dsa_b64`) must verify, and a
/// missing second signature fails. Keys are the raw 32 bytes (see
/// `public_key_from_pem`).
#[uniffi::export]
pub fn transparency_verify_entry(
    line: String,
    ed25519_public_key: Vec<u8>,
    slh_dsa_public_key: Vec<u8>,
) -> Result<TransparencyEntry, PizziniError> {
    use base64::Engine as _;
    use serde_json::Value;
    let v: Value = serde_json::from_str(&line).map_err(|_| invalid("log line is not JSON"))?;
    let entry = v
        .get("entry")
        .ok_or_else(|| invalid("log line has no entry"))?;
    let signed_at = v
        .get("signed_at")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("log line has no signed_at"))?;
    let b64 = |key: &str| -> Result<Vec<u8>, PizziniError> {
        let s = v
            .get(key)
            .and_then(Value::as_str)
            .ok_or(PizziniError::BadSignature)?;
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .map_err(|_| PizziniError::BadSignature)
    };
    let ed_sig = b64("sig_b64")?;
    let slh_sig = b64("sig_slh_dsa_b64")?;

    let mut msg = String::new();
    canonical_json(entry, &mut msg)?;
    msg.push('\n');
    msg.push_str(signed_at);

    ed25519_verify(ed25519_public_key, msg.clone().into_bytes(), ed_sig)?;
    slh_dsa_sha2_128s_verify(
        slh_dsa_public_key,
        TRANSPARENCY_SLH_CONTEXT.to_vec(),
        msg.into_bytes(),
        slh_sig,
    )?;

    let text = |k: &str| {
        entry
            .get(k)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| invalid("entry field missing"))
    };
    Ok(TransparencyEntry {
        binary_sha256: text("binary_sha256")?,
        binary_size: entry
            .get("binary_size")
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid("entry field missing"))?,
        git_sha: text("git_sha")?,
        signed_at: signed_at.to_string(),
    })
}

/// `jq -cS`: compact output, object keys sorted. Written out instead of
/// relying on serde_json's map order, which a feature elsewhere in the
/// workspace (`preserve_order`) can change.
fn canonical_json(v: &serde_json::Value, out: &mut String) -> Result<(), PizziniError> {
    use serde_json::Value;
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).map_err(|_| PizziniError::Internal)?);
                out.push(':');
                canonical_json(&m[*k], out)?;
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_json(x, out)?;
            }
            out.push(']');
        }
        other => out.push_str(&serde_json::to_string(other).map_err(|_| PizziniError::Internal)?),
    }
    Ok(())
}

// ───── Device list (stateless half) ────────────────────────────────────

/// Encode a device-list body (the bytes that both signatures cover).
#[uniffi::export]
pub fn device_list_encode_body(body: DeviceListBody) -> Vec<u8> {
    record_to_body(&body).encode()
}

/// Decode a signed list strictly, WITHOUT checking signatures.
#[uniffi::export]
pub fn device_list_decode_signed(
    signed: Vec<u8>,
    max_devices: u8,
) -> Result<SignedDeviceList, PizziniError> {
    let l = dl::decode_signed(&signed, max_devices)?;
    Ok(SignedDeviceList {
        body: body_to_record(l.body),
        body_bytes: l.body_bytes,
        identity_signature: l.identity_sig,
        list_signature: l.list_sig,
    })
}

/// Decode a signed list and verify BOTH signatures (identity key of `owner`,
/// and the list key the list names). Pinning and counter rules are the
/// store's (`PizziniStore::apply_device_list`).
#[uniffi::export]
pub fn device_list_verify(
    owner_identity: Vec<u8>,
    signed: Vec<u8>,
    max_devices: u8,
) -> Result<SignedDeviceList, PizziniError> {
    let l = dl::verify_signed(&owner_identity, &signed, max_devices)?;
    Ok(SignedDeviceList {
        body: body_to_record(l.body),
        body_bytes: l.body_bytes,
        identity_signature: l.identity_sig,
        list_signature: l.list_sig,
    })
}

/// `max(last_published + 1, now_secs)`, saturating at `u32::MAX`.
#[uniffi::export]
pub fn device_list_next_counter(last_published: Option<u32>, now_secs: u64) -> u32 {
    dl::next_counter(last_published, now_secs)
}

/// 16-byte fingerprint of a list public key, as in a contact card.
#[uniffi::export]
pub fn device_list_key_fingerprint(list_public: Vec<u8>) -> Vec<u8> {
    dl::list_key_fingerprint(&list_public).to_vec()
}

// ───── Tor ─────────────────────────────────────────────────────────────

/// Start the embedded Arti client and its SOCKS5 server on a Unix domain
/// socket (idempotent). Blocks only until the client exists and the socket is
/// bound, not until bootstrap finished: poll `tor_status`. Without the `arti`
/// feature: `Unsupported`.
#[uniffi::export]
pub fn tor_start(
    state_dir: String,
    cache_dir: String,
    socks_socket_path: String,
) -> Result<(), PizziniError> {
    #[cfg(feature = "arti")]
    {
        use std::path::Path;
        core::tor::start(
            Path::new(&state_dir),
            Path::new(&cache_dir),
            Path::new(&socks_socket_path),
        )
        .map_err(|e| match e {
            core::tor::StartError::InvalidArg => invalid("tor directories or socket path rejected"),
            core::tor::StartError::Internal => PizziniError::Internal,
        })
    }
    #[cfg(not(feature = "arti"))]
    {
        let _ = (state_dir, cache_dir, socks_socket_path);
        Err(PizziniError::Unsupported)
    }
}

/// Bootstrap progress. Without the `arti` feature: `Unsupported`.
#[uniffi::export]
pub fn tor_status() -> Result<TorStatus, PizziniError> {
    #[cfg(feature = "arti")]
    {
        let s = core::tor::status();
        Ok(TorStatus {
            percent: s.percent,
            ready: s.ready,
            blocked: s.blocked,
            label: s.label.to_string(),
        })
    }
    #[cfg(not(feature = "arti"))]
    {
        Err(PizziniError::Unsupported)
    }
}

/// Retire the circuits in use (new circuits for new connections).
#[uniffi::export]
pub fn tor_retire_circuits() -> Result<(), PizziniError> {
    #[cfg(feature = "arti")]
    {
        core::tor::retire_circuits().map_err(|_| PizziniError::Internal)
    }
    #[cfg(not(feature = "arti"))]
    {
        Err(PizziniError::Unsupported)
    }
}

/// Stop the Tor client and remove its socket. A no-op when it is not running.
#[uniffi::export]
pub fn tor_stop() -> Result<(), PizziniError> {
    #[cfg(feature = "arti")]
    {
        core::tor::stop();
        Ok(())
    }
    #[cfg(not(feature = "arti"))]
    {
        Err(PizziniError::Unsupported)
    }
}

// ───── The device store ────────────────────────────────────────────────

/// One Pizzini install: identity, pre-keys, ratchet sessions, sender keys,
/// device keys and device lists. All libsignal state lives on the Rust side
/// behind a lock; the object is safe to share between threads, calls are
/// serialized. Call `destroy()` (or use `.use { }` in Kotlin) when done.
#[derive(uniffi::Object)]
pub struct PizziniStore {
    /// Shared with the messenger (`PizziniMessenger`), which runs the one to one protocol on the same keys and sessions.
    inner: std::sync::Arc<Mutex<DeviceStore>>,
}

impl PizziniStore {
    fn lock(&self) -> Result<MutexGuard<'_, DeviceStore>, PizziniError> {
        self.inner.lock().map_err(|_| PizziniError::Internal)
    }
    fn wrap(s: DeviceStore) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            inner: std::sync::Arc::new(Mutex::new(s)),
        })
    }
}

#[uniffi::export]
impl PizziniStore {
    /// A new install with a fresh identity, device key and list key.
    #[uniffi::constructor]
    pub fn create() -> Result<std::sync::Arc<Self>, PizziniError> {
        Ok(Self::wrap(DeviceStore::fresh()?))
    }

    /// Rehydrate the identity only (the bytes of `identity_keypair`); sessions
    /// and pre-keys are lost, no list key is made (`generate_list_key`).
    #[uniffi::constructor]
    pub fn from_identity(identity_keypair: Vec<u8>) -> Result<std::sync::Arc<Self>, PizziniError> {
        let identity_keypair = Zeroizing::new(identity_keypair);
        Ok(Self::wrap(DeviceStore::from_identity(&identity_keypair)?))
    }

    /// Restore from a snapshot (`snapshot` or `snapshot_export`): sessions,
    /// pre-keys, sender keys, device lists. Malformed or newer-than-known
    /// blobs are refused.
    #[uniffi::constructor]
    pub fn from_snapshot(snapshot: Vec<u8>) -> Result<std::sync::Arc<Self>, PizziniError> {
        let snapshot = Zeroizing::new(snapshot);
        Ok(Self::wrap(DeviceStore::from_serialized(&snapshot)?))
    }
}
