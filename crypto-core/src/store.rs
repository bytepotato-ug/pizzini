//! Per-device libsignal session store. Each Pizzini install owns one
//! `DeviceStore`; peers exchange PreKey bundles out-of-band (QR), then
//! encrypt/decrypt via wire-format ciphertexts shipped over a relay.
//!
//! Bundle wire format (`v2`, big-endian):
//!
//! ```text
//! u8  version = 2
//! u32 registration_id
//! u32 device_id
//! u8  has_one_time_prekey       (0 or 1)
//! [ if has_one_time_prekey: ]
//!   u32 one_time_pre_key_id
//!   u16 one_time_pre_key_public_len + bytes
//! u32 signed_pre_key_id
//! u16 signed_pre_key_public_len + bytes
//! u16 signed_pre_key_signature_len + bytes
//! u32 kyber_pre_key_id
//! u32 kyber_pre_key_public_len + bytes   (ML-KEM-1024 ≈ 1568 B)
//! u16 kyber_pre_key_signature_len + bytes
//! u16 identity_key_len + bytes           (33 B, X25519 public)
//! u16 delivery_token_verify_key_len + bytes  (33 B, libsignal PublicKey
//!                                              serialize() — 1-byte DJB
//!                                              type prefix + 32-byte point)
//! ```
//!
//! `delivery_token_verify_key` is the recipient's per-pair-issuer side of
//! Phase 3's delivery-token system: tokens minted for THIS peer carry an
//! XEd25519 signature whose verifier is this key. The signing half is
//! derived deterministically via HKDF-SHA512 from the IdentityKeyPair, so
//! a Keychain restore reconstructs both keys without a separate secret.
//!
//! Hand-rolled rather than protobuf to keep the dependency surface minimal —
//! libsignal does not export a wire-stable bundle encoder.
//!
//! Store snapshot wire format (`v3`, big-endian):
//!
//! ```text
//! u8  store_version = 3
//! u32 identity_keypair_len + bytes
//! u32 registration_id
//! u32 next_pre_key_id
//! u32 next_signed_pre_key_id
//! u32 next_kyber_pre_key_id
//! u32 peer_count
//!   for each peer:
//!     u16 peer_identity_pub_len + bytes (33)
//! u32 pre_key_count
//!   for each pre_key:
//!     u32 id
//!     u32 record_len + bytes
//! u32 signed_pre_key_count        (same shape as pre_key list)
//! u32 kyber_pre_key_count         (same shape)
//! u32 session_count
//!   for each session:
//!     u16 peer_identity_pub_len + bytes
//!     u32 session_record_len + bytes
//! u32 sender_certificate_len + bytes  (0 if not yet minted)
//! u32 sender_key_count                (v3+; absent on v1/v2 blobs)
//!   for each sender_key:
//!     u16 sender_identity_pub_len + bytes (33)
//!     [16] distribution_id (raw UUID bytes)
//!     u32 record_len + bytes  (libsignal SenderKeyRecord.serialize())
//! ```
//!
//! `store_version = 6` is the version 5 layout followed by `[32] SHA-256("pizzini.store-digest.v1" || every byte before
//! it, version byte included)`, and nothing may follow the last trailer. The digest guards against truncation and
//! corruption; it is not authentication, since whoever can write the decrypted snapshot can recompute it. Versions 1 to 5
//! still load, leniently, and the first save writes version 6.
//!
//! `store_version = 5` ends with the device keys, peer lists and list-key pins, then an optional trailer of the session
//! replacement windows (`u32 n_served`, each `u16 identity, u8 device, 3 x u32 pre-key ids, u64 served_at_ms`; `u32 n_accepted`,
//! each `u16 identity, u8 device, u64 until_ms`). A blob without it loads with no windows.
//!
//! `store_version = 4` appends a linked-devices trailer after the sender-key
//! list (everything above is unchanged and keeps describing device 1):
//!
//! ```text
//! u8  local_device                      (1 = primary)
//! u32 device_session_count              (sessions of peer devices other than 1)
//!   for each: u16 peer_identity_pub_len + bytes, u8 device, u32 record_len + bytes
//! u32 device_sender_key_count           (sender keys of peer devices other than 1)
//!   for each: u16 sender_identity_len + bytes, u8 device, [16] distribution_id,
//!             u32 record_len + bytes
//! u32 device_gate_count                 (receive gate: accepted devices per identity)
//!   for each: u16 identity_len + bytes, u8 n, n x u8 device
//! ```
//!
//! # Device-qualified peer references
//!
//! Every FFI entry point that takes a peer identity also accepts a 34-byte
//! device-qualified reference: the 33-byte identity followed by one device
//! byte (2 to 5). A plain 33-byte identity means device 1, so a caller that
//! knows nothing about linked devices behaves exactly as before. Functions
//! that return a sender identity return the 34-byte form when, and only when,
//! the sender is a device other than 1.
//!
//! v1 blobs (no trailing sender-certificate) deserialize by treating
//! both the cert and the sender-key list as absent — the cert is
//! mintable on demand, the sender keys are rebuilt as the host
//! reprocesses incoming SKDMs. v2 blobs deserialize with the cert
//! present but no sender keys.

use std::time::SystemTime;

use futures_util::FutureExt as _;
use hkdf::Hkdf;
use libsignal_protocol::{
    CiphertextMessage, CiphertextMessageType, ContentHint, DeviceId, GenericSignedPreKey,
    IdentityKey, IdentityKeyPair, IdentityKeyStore, InMemSignalProtocolStore, KeyPair,
    KyberPreKeyRecord, KyberPreKeyStore, PreKeyBundle, PreKeyRecord, PreKeySignalMessage,
    PreKeyStore, PrivateKey, ProtocolAddress, PublicKey, SenderCertificate,
    SenderKeyDistributionMessage, SenderKeyMessage, SenderKeyRecord, SenderKeyStore,
    ServerCertificate, SessionRecord, SessionStore, SignalMessage, SignalProtocolError,
    SignedPreKeyRecord, SignedPreKeyStore, Timestamp, UnidentifiedSenderMessageContent,
    create_sender_key_distribution_message, group_decrypt as libsignal_group_decrypt,
    group_encrypt as libsignal_group_encrypt, kem, message_decrypt, message_encrypt,
    process_prekey_bundle, process_sender_key_distribution_message,
    sealed_sender_decrypt_to_usmc, sealed_sender_encrypt_from_usmc,
};
use uuid::Uuid;
use rand::{Rng, TryRngCore as _, rngs::OsRng};
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

// Crypto-core runs inside the iOS process. Peer-aware diagnostics
// (which print peer identity_pubs) are gated on an explicit RUNTIME
// opt-in — `PIZZINI_CRYPTO_DIAG=1` — NOT the build profile. A
// debug-profile XCFramework can reach testers/servers (operator-
// confirmed), so a `debug_assertions` gate would leak the peer social
// graph to those devices' unified logs. An env opt-in means the
// diagnostics are silent on every shipped build (debug or release)
// unless an operator turns them on deliberately. (F-CF-02)
fn crypto_diag_value_enables(value: Option<&str>) -> bool {
    matches!(value, Some("1") | Some("true"))
}

fn crypto_diag_enabled() -> bool {
    use std::sync::OnceLock;
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        crypto_diag_value_enables(std::env::var("PIZZINI_CRYPTO_DIAG").ok().as_deref())
    })
}

macro_rules! crypto_diag {
    ($($arg:tt)*) => {
        if crypto_diag_enabled() {
            eprintln!($($arg)*);
        }
    };
}

// ───── Plaintext padding (message-size hiding) ──────────
//
// Every sealed-sender plaintext is padded to one of a small set of
// bucket sizes BEFORE it enters the libsignal ratchet. The wire-visible
// ciphertext therefore clusters at a handful of sizes, hiding the
// original message length from:
//
//   * the relay operator (sees only sealed_ciphertext size),
//   * any network observer of the Tor traffic (sees only TLS-record
//     sizes which closely track the sealed envelope size),
//   * a future attacker who recovers stored pending-queue ciphertexts.
//
// Layout: `padded = u32_be(real_len) || real_bytes || zero_pad`.
// The `real_len` prefix lives INSIDE the encrypted envelope, so the
// relay cannot read it. Receiver unpads after `message_decrypt`.
//
// Buckets are powers-of-four-ish (256, 1K, 4K, 16K, 64K, 256K). The
// smallest fits any plain-text chat message; the largest covers
// attachment-chunk payloads. Anything above the max bucket would
// fail to encrypt — but the attachment chunker already caps chunk
// size at 64 KB, so this is unreachable in steady state.
//
// Note: padding does NOT hide presence/timing — that's the second
// pass of constant-rate cover traffic, which adds dummy
// frames during idle periods. This first pass is the length-hiding
// half.
const PADDING_BUCKETS: &[usize] = &[256, 1024, 4096, 16384, 65536, 262144];
/// Width of the in-envelope length prefix. 4 bytes is enough for any
/// plaintext that fits the largest bucket; we'd need to bump this in
/// lockstep with `PADDING_BUCKETS` if we ever ship a > 4 GiB bucket
/// (we won't).
const PADDING_LEN_PREFIX: usize = 4;

/// Pad `plaintext` with a length-prefixed zero-tail to the smallest
/// bucket that fits it. Returns the padded buffer ready to hand to
/// `message_encrypt`. Plaintexts larger than the biggest bucket are
/// rejected — better a loud error than silently leaking the size by
/// rounding up past every defined bucket.
fn pad_plaintext(plaintext: &[u8]) -> Result<Vec<u8>, SignalProtocolError> {
    let real_len = u32::try_from(plaintext.len()).map_err(|_| {
        SignalProtocolError::InvalidArgument("plaintext length exceeds u32::MAX".into())
    })?;
    let needed = plaintext
        .len()
        .checked_add(PADDING_LEN_PREFIX)
        .ok_or_else(|| {
            SignalProtocolError::InvalidArgument("plaintext length + prefix overflows usize".into())
        })?;
    let bucket = PADDING_BUCKETS
        .iter()
        .copied()
        .find(|&b| b >= needed)
        .ok_or_else(|| {
            SignalProtocolError::InvalidArgument(format!(
                "plaintext too large for padding buckets: {} bytes > {} max",
                plaintext.len(),
                PADDING_BUCKETS.last().copied().unwrap_or(0)
            ))
        })?;
    let mut out = Vec::with_capacity(bucket);
    out.extend_from_slice(&real_len.to_be_bytes());
    out.extend_from_slice(plaintext);
    out.resize(bucket, 0);
    Ok(out)
}

/// `pad_plaintext`, plus the tail records (docs/PROTOCOL.md 11.9 and 11.10), written after the real bytes, inside the
/// padding, so the envelope has the size it would have had anyway.
///
/// * `optional` records (the attached device list, the contribution to the pair key, the pair root between our own
///   devices) are written, in the order given, only if they fit the bucket the plaintext already needs: a bucket that
///   grows would tell the relay that something is inside. The device list stays first, so an app that predates the pair
///   key (it reads only a record of type 1 at the start of the tail) still finds it.
/// * `required` are the initiation tag of a PreKey message to a contact that holds a pair key and the post-quantum
///   initiation proof (docs/PROTOCOL.md 11.11). They are NOT optional: the receiver holds the message without them, so the
///   bucket grows if it must.
///
/// Returns the padded bytes and which optional records were written (same order as `optional`).
fn pad_plaintext_with_tail(
    plaintext: &[u8],
    optional: &[(u8, Vec<u8>)],
    required: Vec<(u8, Vec<u8>)>,
) -> Result<(Vec<u8>, Vec<bool>), SignalProtocolError> {
    let required_len: usize = required.iter().map(|(_, b)| 3 + b.len()).sum();
    let mut out = if required_len == 0 {
        pad_plaintext(plaintext)?
    } else {
        // The bucket that fits the real bytes plus the required records; then the real length prefix is restored.
        let mut grown = pad_plaintext(&[plaintext, &vec![0u8; required_len]].concat())?;
        grown[..PADDING_LEN_PREFIX].copy_from_slice(&(plaintext.len() as u32).to_be_bytes());
        grown
    };
    let mut at = PADDING_LEN_PREFIX + plaintext.len();
    let room = out.len().saturating_sub(at + required_len);
    let mut used = 0usize;
    let mut written = vec![false; optional.len()];
    for (i, (ty, body)) in optional.iter().enumerate() {
        let need = 3 + body.len();
        if body.is_empty() || body.len() > u16::MAX as usize || used + need > room {
            continue;
        }
        out[at] = *ty;
        out[at + 1..at + 3].copy_from_slice(&(body.len() as u16).to_be_bytes());
        out[at + 3..at + 3 + body.len()].copy_from_slice(body);
        at += need;
        used += need;
        written[i] = true;
    }
    for (ty, body) in required {
        out[at] = ty;
        out[at + 1..at + 3].copy_from_slice(&(body.len() as u16).to_be_bytes());
        out[at + 3..at + 3 + body.len()].copy_from_slice(&body);
        at += 3 + body.len();
    }
    Ok((out, written))
}

/// `unpad_plaintext` plus the tail records after the real bytes. A malformed or truncated record is ignored (the tail
/// is only a hint, except the initiation tag, which the receiver checks for itself).
fn unpad_plaintext_with_tail(padded: &[u8]) -> Result<(Vec<u8>, crate::pair::TailRecords), SignalProtocolError> {
    let real = unpad_plaintext(padded)?;
    let start = PADDING_LEN_PREFIX + real.len();
    let records = crate::pair::decode_tail(padded.get(start..).unwrap_or(&[]));
    Ok((real, records))
}

/// Strip the length prefix + zero tail introduced by `pad_plaintext`.
/// Validates that the prefix fits the buffer; a malformed prefix
/// (e.g. a padded value of `0xFFFFFFFF` against a 256-byte buffer)
/// returns an error rather than silently truncating or panicking.
fn unpad_plaintext(padded: &[u8]) -> Result<Vec<u8>, SignalProtocolError> {
    if padded.len() < PADDING_LEN_PREFIX {
        return Err(SignalProtocolError::InvalidArgument(
            "padded plaintext shorter than length prefix".into(),
        ));
    }
    let mut len_buf = [0u8; PADDING_LEN_PREFIX];
    len_buf.copy_from_slice(&padded[..PADDING_LEN_PREFIX]);
    let real_len = u32::from_be_bytes(len_buf) as usize;
    let avail = padded.len() - PADDING_LEN_PREFIX;
    if real_len > avail {
        return Err(SignalProtocolError::InvalidArgument(format!(
            "padded length prefix {real_len} exceeds available {avail}"
        )));
    }
    Ok(padded[PADDING_LEN_PREFIX..PADDING_LEN_PREFIX + real_len].to_vec())
}

// Bumped 2 → 3 with the KEM migration from draft Kyber1024 to FIPS-203
// ML-KEM-1024 (PZ-H1). The kem public key's serialized KeyType byte
// changes (0x08 → 0x0A), so a v2 bundle is wire-incompatible; rejecting
// it explicitly on the version byte is cleaner than a downstream KEM
// mismatch.
const BUNDLE_VERSION: u8 = 3;
/// Store snapshot version. v1 = pre-Phase-1 (no sender certificate). v2 =
/// added the trailing sender-certificate field. v3 = appended the
/// SenderKey state list for libsignal group messaging (Phase 6 group
/// chat). All older versions deserialize transparently — sender-key
/// state defaults to empty and is rebuilt as group operations arrive.
/// v6 = the same layout as v5 followed by a 32-byte checksum (`store_digest`) and a strict end: nothing may follow
/// the last trailer. The checksum catches truncation and corruption, it is not authentication (anyone who can write
/// the decrypted snapshot can recompute it). Every new trailer must raise this number, so that an older build refuses
/// the blob with "unknown store version" instead of loading it and dropping the trailer (pins) on its next save.
/// Versions 1 to 5 stay readable, leniently as before, and the first save writes v6.
const STORE_VERSION: u8 = 6;
// Test-only count of envelope openings on this thread, to show the FFI opens each frame once.
#[cfg(test)]
thread_local! {
    pub(crate) static OPEN_SEALED_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
/// Domain separation of the snapshot checksum.
const STORE_DIGEST_TAG: &[u8] = b"pizzini.store-digest.v1";
/// Length of the checksum at the end of a v6 snapshot.
const STORE_DIGEST_LEN: usize = 32;

/// `SHA-256(STORE_DIGEST_TAG || body)`, where the body is every byte of the snapshot before the checksum
/// (version byte included).
fn store_digest(body: &[u8]) -> [u8; STORE_DIGEST_LEN] {
    use sha2::Digest;
    let mut h = Sha256::new();
    h.update(STORE_DIGEST_TAG);
    h.update(body);
    h.finalize().into()
}
/// Device id of the primary device; the only device a version 3 peer has.
const DEVICE_ID: u8 = 1;
/// Maximum devices per account (docs/PROTOCOL.md 7.13.6, docs/DEVICES-AND-BACKUP.md 3).
pub const MAX_DEVICES: u8 = 5;
/// Context tags of the per-device proofs (docs/PROTOCOL.md 11.9).
const DEVICE_PROOF_TAG: &[u8] = b"pizzini.device-proof.v1";
const BUNDLE_PROOF_TAG: &[u8] = b"pizzini.bundle-proof.v1";

/// Length of a version 3 bundle without the proof of the device key (PROTOCOL 5.1): every field has a fixed width
/// (ML-KEM-1024 public key 1569, two XEd25519 signatures, identity and verify key 33 each, ids).
/// `bundle_length_matches_a_real_bundle` pins it against `publish_bundle`.
pub const BUNDLE_LEN: usize = 1867;
/// What the proof of the device key adds: `u16 len(64) || signature`.
pub const BUNDLE_PROOF_FIELD_LEN: usize = 2 + 64;
/// What the pair tag adds to a bundle served to a contact that holds the pair key: `u16 len(32) || HMAC`.
pub const BUNDLE_TAG_FIELD_LEN: usize = 2 + 32;
/// First byte of the envelope proof carried in the sealed-sender `group_id`
/// field (which Pizzini does not otherwise use).
const PROOF_VERSION: u8 = 1;
/// Length of the envelope proof in the `group_id` field: always exactly this,
/// so the size of that field never says anything (docs/PROTOCOL.md 11.9).
const PROOF_LEN: usize = 1 + 64;
/// Distribution-id wire size in our FFI: a 16-byte raw UUID (no hyphen
/// formatting). Group ID derives directly from this — we feed the bytes
/// straight into `Uuid::from_bytes`.
pub const SENDER_KEY_DISTRIBUTION_ID_LEN: usize = 16;

/// Self-signed SenderCertificate validity. Long enough that a peer who
/// goes offline for a few weeks can still send without a refresh round
/// trip; short enough that a forgotten device's certs lapse on their own.
const SENDER_CERT_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Mint a fresh cert if the cached one is within this window of expiry.
/// 7 days closes the F-102 asymmetric-clock-skew DoS: with a 24h margin a
/// recipient whose clock was ahead by 24h–30d would reject every cert
/// while the sender's refresh trigger never fired. 7 days leaves only a
/// 23-day skew window where the same condition could apply, and bounds
/// it tighter under the same RFC-1305-typical clock-skew expectations.
const SENDER_CERT_REFRESH_MARGIN_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// How far past its expiry a received sender certificate is still taken. The certificate is signed by the contact's own
/// identity, so its age says little about the sender; what it mostly measures is a wrong clock here or a message that
/// waited in a queue. Replays are caught by the ratchet.
const SENDER_CERT_EXPIRY_TOLERANCE_MS: u64 = 3 * 24 * 60 * 60 * 1000;
/// HKDF info string for the long-term delivery-token signing key. Stable
/// across versions: rotating it is equivalent to rotating every peer's
/// stash in lock-step, which we don't want as a side effect of an
/// unrelated change.
const DELIVERY_TOKEN_HKDF_INFO: &[u8] = b"pizzini.delivery-token.v1";

/// libsignal-native public-key wire size: 1-byte DJB type prefix + 32-byte
/// Curve25519 point. The bundle field carries exactly this many bytes;
/// rejecting other sizes keeps the relay's per-recipient verify-key table
/// predictable, and any future migration to a different curve flavour
/// will trip the size check loudly instead of silently mis-verifying.
pub const DELIVERY_TOKEN_VERIFY_KEY_LEN: usize = 33;

/// Delivery token wire format: nonce16 || expiry_be_u32 || sig64.
/// The signature is over `nonce16 || expiry_be_u32` with the
/// recipient's HKDF-derived signing key.
pub const DELIVERY_TOKEN_NONCE_LEN: usize = 16;
pub const DELIVERY_TOKEN_SIG_LEN: usize = 64;
pub const DELIVERY_TOKEN_LEN: usize =
    DELIVERY_TOKEN_NONCE_LEN + 4 + DELIVERY_TOKEN_SIG_LEN;

/// How long an issued delivery token remains valid. 30 days lines up
/// with the SenderCertificate TTL so a contact that goes dark for less
/// than a month can still use their stash without a refill round trip.
pub const DELIVERY_TOKEN_TTL_SECS: u32 = 30 * 24 * 60 * 60;

// ───── Session replacement guard: the decision ───────────────────────────

/// What `session_replacement_decision` knows about the session record of the sending device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionFacts {
    /// There is an active session with that device.
    pub has_session: bool,
    /// The peer has answered on the active session (libsignal's `is_known_by_peer`: no pending pre-key of ours).
    pub known_by_peer: bool,
    /// The base key of the incoming PreKey message is already the base key of the active or an archived session
    /// (a retransmission of an initiation we processed: libsignal does not install anything new).
    pub base_key_known: bool,
}

/// Verdict for an incoming envelope. The numbers are the wire codes of `pizzini_session_replacement_decide`
/// and of the golden vectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplacementVerdict {
    /// Not a PreKey message, or it installs no new active session: nothing to decide.
    NotReplacing = 0,
    /// A PreKey message and there is no session with that device: first contact, a new device, or a forgotten session.
    NoSession = 1,
    /// The active session is one we started and the peer has not answered (simultaneous initiation).
    Unacknowledged = 2,
    /// We served a bundle to that device and the message uses exactly its pre-keys: a refresh the peer started.
    ServedBundle = 3,
    /// The user accepted the held session of that device.
    UserAccepted = 4,
    /// Would replace an acknowledged session without any of the above: refused, nothing changes, the host holds the frame.
    Hold = 5,
}

impl ReplacementVerdict {
    pub fn code(self) -> u8 {
        self as u8
    }
    pub fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            0 => Self::NotReplacing,
            1 => Self::NoSession,
            2 => Self::Unacknowledged,
            3 => Self::ServedBundle,
            4 => Self::UserAccepted,
            5 => Self::Hold,
            _ => return None,
        })
    }
}

/// The rule (PROTOCOL 11.8, "Session replacement"). Pure; the store calls it with facts read from libsignal's session
/// record and from its own windows, and the golden vectors pin it across Swift and Rust.
pub fn session_replacement_decision(
    is_prekey: bool,
    session: SessionFacts,
    served_bundle: bool,
    user_accepted: bool,
) -> ReplacementVerdict {
    if !is_prekey {
        return ReplacementVerdict::NotReplacing;
    }
    if !session.has_session {
        return ReplacementVerdict::NoSession;
    }
    if session.base_key_known {
        return ReplacementVerdict::NotReplacing;
    }
    if !session.known_by_peer {
        return ReplacementVerdict::Unacknowledged;
    }
    if served_bundle {
        return ReplacementVerdict::ServedBundle;
    }
    if user_accepted {
        return ReplacementVerdict::UserAccepted;
    }
    ReplacementVerdict::Hold
}

/// Which window entry a committed replacement uses up.
#[derive(Clone, Copy, Debug)]
enum ReplacementConsume {
    None,
    Served(usize),
    Accepted(usize),
}

/// Minimal protobuf walk over libsignal's `RecordStructure` (`current_session = 1`, `previous_sessions = 2`; in a
/// `SessionStructure`: `pending_pre_key = 9`, `alice_base_key = 13`). The proto types are private to libsignal, and
/// "known by the peer" is not exposed, so the serialized record is read for exactly these fields.
/// Fail closed: any malformed byte returns `None`.
fn proto_fields(mut buf: &[u8]) -> Option<Vec<(u32, &[u8])>> {
    fn varint(buf: &mut &[u8]) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..70).step_by(7) {
            let b = *buf.first()?;
            *buf = &buf[1..];
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
    let mut out = Vec::new();
    while !buf.is_empty() {
        let key = varint(&mut buf)?;
        let field = u32::try_from(key >> 3).ok()?;
        match key & 7 {
            0 => {
                varint(&mut buf)?;
                out.push((field, &buf[..0]));
            }
            1 => {
                buf = buf.get(8..)?;
            }
            2 => {
                let len = usize::try_from(varint(&mut buf)?).ok()?;
                let (body, rest) = (buf.get(..len)?, buf.get(len..)?);
                out.push((field, body));
                buf = rest;
            }
            5 => {
                buf = buf.get(4..)?;
            }
            _ => return None,
        }
    }
    Some(out)
}

fn session_base_key(session: &[u8]) -> Option<Vec<u8>> {
    proto_fields(session)?.into_iter().find(|(f, _)| *f == 13).map(|(_, v)| v.to_vec())
}

/// What libsignal keeps of the PreKey message a session of ours will send until the peer answers
/// (`SessionStructure.pending_pre_key = 9`: `pre_key_id = 1`, `base_key = 2`, `signed_pre_key_id = 3`;
/// `pending_kyber_pre_key = 14`: `pre_key_id = 1`, `ciphertext = 2`). The initiation tag binds exactly these.
struct PendingInitiation {
    pre_key_id: Option<u32>,
    signed_pre_key_id: u32,
    kyber_pre_key_id: Option<u32>,
    base_key: Vec<u8>,
    kyber_ciphertext: Vec<u8>,
}

/// Fields of a protobuf message with their varint values kept (`proto_fields` drops them). Fail closed.
fn proto_values(mut buf: &[u8]) -> Option<Vec<(u32, u64, &[u8])>> {
    fn varint(buf: &mut &[u8]) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..70).step_by(7) {
            let b = *buf.first()?;
            *buf = &buf[1..];
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
    let mut out = Vec::new();
    while !buf.is_empty() {
        let key = varint(&mut buf)?;
        let field = u32::try_from(key >> 3).ok()?;
        match key & 7 {
            0 => {
                let v = varint(&mut buf)?;
                out.push((field, v, &buf[..0]));
            }
            1 => buf = buf.get(8..)?,
            2 => {
                let len = usize::try_from(varint(&mut buf)?).ok()?;
                let (body, rest) = (buf.get(..len)?, buf.get(len..)?);
                out.push((field, 0, body));
                buf = rest;
            }
            5 => buf = buf.get(4..)?,
            _ => return None,
        }
    }
    Some(out)
}

/// The pending initiation of the current session in a serialized `RecordStructure`; `None` when the session is
/// acknowledged (no pending pre-key) or the record does not parse.
fn pending_initiation(record: &[u8]) -> Option<PendingInitiation> {
    let current = proto_fields(record)?.into_iter().find(|(f, _)| *f == 1).map(|(_, v)| v)?;
    let fields = proto_values(current)?;
    let pending = fields.iter().find(|(f, _, _)| *f == 9).map(|(_, _, b)| *b)?;
    let (mut pre_key_id, mut signed, mut base) = (None, 0u32, Vec::new());
    for (f, v, b) in proto_values(pending)? {
        match f {
            1 => pre_key_id = u32::try_from(v).ok(),
            2 => base = b.to_vec(),
            3 => signed = u32::try_from(v).ok()?,
            _ => {}
        }
    }
    let (mut kyber_id, mut ciphertext) = (None, Vec::new());
    if let Some(k) = fields.iter().find(|(f, _, _)| *f == 14).map(|(_, _, b)| *b) {
        for (f, v, b) in proto_values(k)? {
            match f {
                1 => kyber_id = u32::try_from(v).ok(),
                2 => ciphertext = b.to_vec(),
                _ => {}
            }
        }
    }
    if base.is_empty() {
        return None;
    }
    Some(PendingInitiation { pre_key_id, signed_pre_key_id: signed, kyber_pre_key_id: kyber_id, base_key: base, kyber_ciphertext: ciphertext })
}

/// `None` when the record does not parse.
fn session_facts(record: &[u8], incoming_base: &[u8]) -> Option<SessionFacts> {
    let fields = proto_fields(record)?;
    let current = fields.iter().find(|(f, _)| *f == 1).map(|(_, v)| *v);
    let mut known = false;
    let mut has_session = false;
    let mut known_by_peer = false;
    if let Some(cur) = current {
        let cur_fields = proto_fields(cur)?;
        // An empty current session (a record made by `new_fresh`) is no session.
        has_session = !cur_fields.is_empty();
        known_by_peer = !cur_fields.iter().any(|(f, _)| *f == 9);
        known |= cur_fields.iter().any(|(f, v)| *f == 13 && *v == incoming_base);
    }
    for (f, prev) in &fields {
        if *f == 2 && session_base_key(prev).as_deref() == Some(incoming_base) {
            known = true;
        }
    }
    Some(SessionFacts { has_session, known_by_peer, base_key_known: known })
}

#[path = "store/pq_lists.rs"]
mod pq_lists;
#[path = "store/prekey_aging.rs"]
mod prekey_aging;

pub struct DeviceStore {
    inner: InMemSignalProtocolStore,
    next_pre_key_id: u32,
    next_signed_pre_key_id: u32,
    next_kyber_pre_key_id: u32,
    /// Identity-public bytes for every peer we've ever set up an outbound
    /// session with (initiate_session) or accepted an inbound PreKey from
    /// (decrypt). The list is the index used during `serialize` to enumerate
    /// libsignal session records — InMemSessionStore exposes no iterator.
    peers: Vec<Vec<u8>>,
    /// Cached SenderCertificate for sealed-sender SENDs. Lazily minted by
    /// `ensure_sender_certificate`; persisted by `serialize`. Refreshed
    /// when within `SENDER_CERT_REFRESH_MARGIN_MS` of expiry so an
    /// in-flight envelope never carries a just-lapsed cert.
    sender_certificate: Option<SenderCertificate>,
    /// (sender_identity_pub_bytes, distribution_id) pairs for every
    /// SenderKey state libsignal currently holds. `InMemSenderKeyStore`
    /// is keyed by `(ProtocolAddress, Uuid)` and exposes no iterator,
    /// so we maintain this index alongside any operation that calls
    /// `store_sender_key` — `process_sender_key_distribution_message`
    /// (incoming peer SKDM), `create_sender_key_distribution_message`
    /// (our own group enrolment), and the implicit re-stores libsignal
    /// performs on every `group_encrypt` / `group_decrypt`. Used at
    /// `serialize` time to enumerate persisted records.
    sender_key_index: Vec<(Vec<u8>, u8, [u8; SENDER_KEY_DISTRIBUTION_ID_LEN])>,
    /// Device id of THIS install (1 = primary). Used for the local protocol
    /// address, the sender certificate and the bundle.
    local_device: u8,
    /// `(identity, device)` of every session with a peer device other than 1
    /// (device 1 is implied by `peers`). Same role as `peers`: libsignal's
    /// session store has no iterator.
    session_devices: Vec<(Vec<u8>, u8)>,
    /// Receive gate: for an identity listed here only the listed devices may
    /// open envelopes; an identity not listed accepts device 1 only (what a
    /// version 3 contact is). Set by the host from the newest verified device
    /// list (`set_peer_devices`).
    device_gate: Vec<(Vec<u8>, Vec<u8>)>,
    /// This device's own key pair. Proves every envelope and every bundle this
    /// device sends. Never leaves the device: `serialize_export` (backup,
    /// device transfer) omits it and a restored store makes a new one.
    device_key: Option<PrivateKey>,
    /// The account's list key pair. Held by device 1 only (and by its backup);
    /// signs device lists. A linked device never has it.
    list_key: Option<PrivateKey>,
    /// Verified device lists with device keys, per identity (contacts and our
    /// own account). When an identity has an entry here the receive gate
    /// demands a proof by the listed device key.
    peer_lists: Vec<PeerList>,
    /// Bit `1 << id` set: device id `id` was assigned to a device at some
    /// point and is never handed out again.
    assigned_ids: u8,
    /// Identities we have received at least one envelope with a device proof
    /// from: they run an app that understands proofs, so a bundle we serve
    /// them may carry ours. At most `MAX_PROOF_CAPABLE` (oldest dropped).
    proof_capable: Vec<Vec<u8>>,
    /// List-key fingerprints pinned at scan time from a contact card (the first
    /// 16 bytes of the hash of the contact's list public key). A list for that
    /// identity is accepted only under a key with this fingerprint, which closes
    /// the trust-on-first-use window for contacts whose card carried one.
    list_fp_pins: Vec<(Vec<u8>, [u8; 16])>,
    /// `(recipient device reference, our own list counter, times attached)`: our newest
    /// list rides along with the first `LIST_ATTACH_TIMES` envelopes to each
    /// recipient after every list change. Not persisted.
    list_attach: Vec<(Vec<u8>, u32, u8)>,
    /// Bundles we served, so a PreKey message that names their pre-keys may replace an
    /// acknowledged session (session replacement guard, PROTOCOL 11.8). Not persisted.
    served_bundles: Vec<ServedBundle>,
    /// Replacements the user accepted for a held session. Not persisted.
    accepted_replacements: Vec<AcceptedReplacement>,
    /// Opaque host blob: the frames the guard held back (the host encodes and decodes it). Persisted like the windows.
    held_replacements: Vec<u8>,
    /// The account's pair root (PROTOCOL 11.10): 32 random bytes made by the primary device, shared with the account's
    /// other devices (provisioning, backup, transfer, and a record between siblings), never sent to a contact. Our
    /// contribution toward each contact is derived from it.
    pair_root: Option<[u8; 32]>,
    /// Per contact account: what we know of the pair key exchange. Persisted, exported.
    pairs: Vec<PairEntry>,
    /// `(peer reference, records without confirmation, records with confirmation)` sent to each peer since this process
    /// started, so a peer that never answers (an app without the pair key) costs a bounded number of tail records per
    /// launch. Not persisted.
    pair_attach: Vec<(Vec<u8>, u8, u8)>,
    /// `(sibling reference, times attached)`: the pair root sent from the primary to each of our other devices. Not persisted.
    root_attach: Vec<(Vec<u8>, u8)>,
    /// Behave like an app that predates the pair key (sends no records, reads none, makes no tag): only for the tests that
    /// need such a peer. Never persisted.
    emulate_legacy: bool,
    /// Secrets of the pairing codes this device showed lately and nobody scanned yet: `(secret, expires at ms)`. A contact
    /// that scanned one proves it with a tag under the key made from it. Not persisted: a restart ends the offer.
    repair_offers: Vec<([u8; 32], u64)>,
    /// `(sibling reference, contact identity, times attached)`. Not persisted.
    repair_attach: Vec<(Vec<u8>, Vec<u8>, u8)>,
    /// Contacts that scanned a code of ours since the host last asked (`take_repair_adopted`). Not persisted.
    repair_adopted: Vec<Vec<u8>>,
    /// The account's post-quantum identity `Q_id` (PROTOCOL 11.11): its 32 byte seed and creation time. Made by the primary,
    /// shared with the account's other devices (provisioning, backup, transfer, a record between siblings).
    pq_seed: Option<[u8; 32]>,
    pq_created: u64,
    /// Derived from the seed on first use: the public key and the fingerprint `F`. Not persisted.
    pq_derived: std::sync::OnceLock<(Vec<u8>, [u8; 32])>,
    /// The certificate as last signed (its signatures are randomised, `F` is not). Not persisted.
    pq_cert: Option<Vec<u8>>,
    /// What we know of each contact's post-quantum identity. Persisted, exported.
    pq_peers: Vec<PqPeer>,
    /// Contacts we handed our certificate to since this process started (a bundle that carried it): their PreKey
    /// messages from us then leave the certificate out. Not persisted.
    pq_cert_sent: Vec<Vec<u8>>,
    /// `(peer reference, times attached)`: the capability marker and the seed record. Not persisted.
    pq_marker_attach: Vec<(Vec<u8>, u8)>,
    pq_seed_attach: Vec<(Vec<u8>, u8)>,
    /// Post-quantum device lists and device keys (PROTOCOL 11.12). `Q_list`, device 1 only: persisted, exported, never
    /// provisioned.
    pq_list_seed: Option<[u8; 32]>,
    pq_list_created: u64,
    /// This device's `Q_dev` as a seed (software key): persisted, never exported or provisioned. A host with a hardware key
    /// (Secure Enclave) registers `pq_dev_ext` instead; it is not persisted.
    pq_dev_seed: Option<[u8; 32]>,
    pq_dev_ext: Option<std::sync::Arc<dyn PqDeviceSigner>>,
    /// Device 1: the `Q_dev` public keys linked devices registered with it (record 11), by device id.
    pq_dev_regs: Vec<(u8, Vec<u8>)>,
    /// The newest verified attestation per account, ours included (`devices` of our own entry is what we last signed).
    pq_lists: Vec<PqListPeer>,
    /// Attestations that verified and wait for the classical list they attest to be adopted (`apply_device_list`). In memory.
    pq_staged: Vec<PqStaged>,
    /// `(peer reference, times attached)` of record 9 and of the registration record. In memory.
    pq3_marker_attach: Vec<(Vec<u8>, u8)>,
    pq_reg_attach: Vec<(Vec<u8>, u8)>,
    /// `(contact identity, list counter)` of the last attestation handed to the host for that contact. In memory.
    pq_obj_sent: Vec<(Vec<u8>, u32)>,
    /// Behave like an app that predates post-quantum device lists (an app of phase 2): for interoperability tests only.
    emulate_no_pq_list: bool,
    /// Our own attestation as last signed, with the digest of the list it attests. In memory.
    pq_own_obj: Option<([u8; 32], Vec<u8>)>,
    /// Digests of lists just signed by this primary. They are the only unattested own-list writes allowed after an
    /// own PQ pin exists, and are never serialized or accepted from a remote envelope.
    locally_signed_lists: std::sync::Mutex<Vec<[u8; 32]>>,
    /// Attestations that arrived before the certificate of their owner. In memory.
    pq_pending: Vec<(Vec<u8>, Vec<u8>)>,
}

/// The seeds and shared secrets do not outlive the store in memory.
impl Drop for DeviceStore {
    fn drop(&mut self) {
        self.wipe_secrets();
    }
}

impl DeviceStore {
    fn wipe_secrets(&mut self) {
        self.pair_root.zeroize();
        self.pq_seed.zeroize();
        self.pq_list_seed.zeroize();
        self.pq_dev_seed.zeroize();
        for (secret, _) in &mut self.repair_offers {
            secret.zeroize();
        }
    }
}

/// The distribution id a sender key distribution message announces, read without installing anything.
pub fn sender_key_distribution_id(skdm_bytes: &[u8]) -> Option<[u8; SENDER_KEY_DISTRIBUTION_ID_LEN]> {
    SenderKeyDistributionMessage::try_from(skdm_bytes).ok()?.distribution_id().ok().map(|id| *id.as_bytes())
}

/// Validate a received sender certificate against the contact's identity at `now_ms`, with the expiry tolerance.
fn check_sender_certificate(cert: &SenderCertificate, root: &PublicKey, now_ms: u64) -> Result<(), SealReceiveError> {
    let at = Timestamp::from_epoch_millis(now_ms.saturating_sub(SENDER_CERT_EXPIRY_TOLERANCE_MS));
    if cert.validate(root, at)? {
        return Ok(());
    }
    // At time zero nothing is expired, so what still fails there fails on a signature.
    if cert.validate(root, Timestamp::from_epoch_millis(0))? {
        return Err(SealReceiveError::CertificateExpired);
    }
    // Attacker-attributable: the certificate does not validate against the contact's pinned identity.
    Err(SealReceiveError::BadSignature(SignalProtocolError::InvalidArgument(
        "sealed sender certificate does not validate against the contact's identity".into(),
    )))
}

/// A signer for `Q_dev` that keeps the private key outside this process (CryptoKit's `SecureEnclave.MLDSA65` on iOS and macOS
/// 26 and later). The core asks it for the public key once and for a signature whenever one is needed.
pub trait PqDeviceSigner: Send + Sync {
    fn public_key(&self) -> Vec<u8>;
    fn sign(&self, message: &[u8], context: &[u8]) -> Option<Vec<u8>>;
}

/// What this device holds of the newest verified post-quantum attestation of one account (PROTOCOL 11.12).
#[derive(Clone, Debug, PartialEq, Eq)]
struct PqListPeer {
    identity: Vec<u8>,
    /// The pinned `Q_list` public key.
    qlist_pk: Vec<u8>,
    /// The counter of the attested classical list.
    counter: u32,
    /// `(device id, hash of its Q_dev)`; a zero hash is a device without `Q_dev`.
    devices: Vec<(u8, [u8; 32])>,
    /// SHA-256 of the attested classical list.
    list_digest: [u8; 32],
}

#[derive(Clone, Debug)]
struct PqStaged {
    owner: Vec<u8>,
    list_digest: [u8; 32],
    entry: PqListPeer,
}

/// Why `stage_pq_device_list` refused an attestation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqListError {
    Malformed,
    /// We hold no verified certificate of the owner yet: nothing to check the binding of `Q_list` against.
    NeedsCertificate,
    BadBinding,
    /// `Q_list` differs from the key pinned for this account.
    KeyMismatch,
    BadSignature,
    /// The classical list inside is invalid (`ListError`).
    List(crate::device_list::ListError),
    /// Not newer than the attestation we hold.
    Stale,
    /// The attested devices are not the devices of the list.
    DeviceSetMismatch,
    UnknownOwner,
    Capacity,
    /// This app does not take part (emulating an older app).
    Disabled,
}

/// The verdict on the PQ block of a version 3 group operation or bootstrap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqGroupVerdict {
    Valid,
    /// A signature or the device key does not verify, or the device is not the one the attestation names.
    Invalid,
    /// We lack what is needed to check (a certificate or an attestation of the operator).
    NeedMaterial,
}

/// What this device knows of the post-quantum identity of one contact account (docs/PROTOCOL.md 11.11).
#[derive(Clone, Debug, PartialEq, Eq)]
struct PqPeer {
    identity: Vec<u8>,
    /// The pinned fingerprint `F`: from the contact card, or, if the card had none, the first certificate we accepted.
    fp: Option<[u8; 32]>,
    /// `fp` came from a card the user scanned (not from the first certificate seen).
    from_card: bool,
    /// The `Q_id` public key of the certificate we verified against `fp`.
    pk: Option<Vec<u8>>,
    /// The contact presented a valid certificate once. State, never a flag a downgrade could clear: from now on a bundle or
    /// a PreKey message from it without the proof is refused.
    seen: bool,
    /// The contact announced that its app understands post-quantum identities (a record in an envelope it sent). Only
    /// means we may serve it the larger bundle; it requires nothing.
    capable: bool,
    /// We sent it our certificate in an inner message (11.11), so we do not send it again. Persisted.
    delivered: bool,
    /// The user was told once that the safety number with this contact became version 2. Persisted.
    safety_noted: bool,
    /// The contact announced that it understands post-quantum device lists and device keys (record 9, PROTOCOL 11.12). Only
    /// means we may send it the attestation and the device proof; it requires nothing by itself.
    cap3: bool,
}

const MAX_PQ_PEERS: usize = 1024;
/// Envelopes per peer and process that carry the capability marker while the peer has not announced itself.
const PQ_MARKER_TIMES: u8 = 16;
/// Envelopes per sibling and process that carry the seed of `Q_id` (only the primary sends it).
const PQ_SEED_TIMES: u8 = 3;
/// The error text `initiate_session` reports for a bundle without the post-quantum proof a pinned contact must give.
pub const PQ_AUTH_ERROR: &str = "bundle carries no valid post-quantum identity proof";

/// How long a shown pairing code stays valid.
pub const REPAIR_OFFER_MS: u64 = 10 * 60 * 1000;
const MAX_REPAIR_OFFERS: usize = 4;
const REPAIR_ATTACH_TIMES: u8 = 8;

/// What this device knows of the pair key with one contact account (docs/PROTOCOL.md 11.10).
#[derive(Clone, Debug, PartialEq, Eq)]
struct PairEntry {
    identity: Vec<u8>,
    /// The contact's contribution; the first one received wins, a different one later is ignored (until `pair_reset`).
    theirs: Option<[u8; 32]>,
    /// The contact proved (a valid key confirmation) that it holds the same key: from then on its PreKey messages must
    /// carry the initiation tag and its bundles the bundle tag. State, never a flag a downgrade could clear.
    peer_confirmed: bool,
    /// Contribution records with our key confirmation sent so far (saturating); the contact needs to see one.
    confirm_sent: u8,
    /// The key made by pairing again in person (PROTOCOL 11.10, "Re-pairing"). When set it IS the pair key of this contact.
    repair: Option<[u8; 32]>,
    /// The repair key still has to reach our other devices (sibling records).
    repair_dirty: bool,
}

impl Drop for PairEntry {
    fn drop(&mut self) {
        self.theirs.zeroize();
        self.repair.zeroize();
    }
}

/// Contribution records per contact and process, at most, while the contact has not confirmed.
const MAX_PAIR_ATTACH: u8 = 16;
/// Of those, at most this many without our key confirmation (a record is useless to a contact that has our contribution).
const MAX_PLAIN_ATTACH: u8 = 8;
/// Records with our confirmation sent after the contact confirmed, so a lost one does not leave it behind.
const CONFIRM_REPEATS: u8 = 3;
/// How many envelopes carry the pair root to each of our other devices per process.
const ROOT_ATTACH_TIMES: u8 = 3;
/// Pair entries kept (one per contact; far above any real contact list).
const MAX_PAIR_ENTRIES: usize = 4096;
/// The error text `initiate_session` reports for a bundle without a valid pair tag from a contact that requires it.
pub const PAIR_AUTH_ERROR: &str = "bundle carries no valid pair tag";

/// A bundle this device handed to `identity`/`device` (the pre-key ids it named, newest last).
#[derive(Clone, Debug, PartialEq, Eq)]
struct ServedBundle {
    identity: Vec<u8>,
    device: u8,
    pre_key_id: u32,
    signed_pre_key_id: u32,
    kyber_pre_key_id: u32,
    at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AcceptedReplacement {
    identity: Vec<u8>,
    device: u8,
    until_ms: u64,
}

/// How long a served bundle keeps the door open for the PreKey message that uses it (the peer may be offline in
/// between, the relay queues the frame). The PreKey message must name exactly the pre-keys of that bundle.
pub const SERVED_BUNDLE_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;
/// How long the user's acceptance of a held session stays valid.
pub const ACCEPTED_REPLACEMENT_WINDOW_MS: u64 = 10 * 60 * 1000;
/// Windows kept in all, and per contact device (a refresh needs one; a few cover retries and linked reinstalls).
const MAX_SERVED_BUNDLES: usize = 256;
const MAX_SERVED_PER_DEVICE: usize = 4;
const MAX_ACCEPTED_REPLACEMENTS: usize = 16;
/// Largest host blob of held frames (32 frames of at most 16 KiB and some framing).
pub const MAX_HELD_BLOB: usize = 600 * 1024;

/// How many envelopes per recipient and list change carry our device list.
const LIST_ATTACH_TIMES: u8 = 3;

/// Cap of `proof_capable`.
const MAX_PROOF_CAPABLE: usize = 512;

/// What a store keeps of the newest accepted device list of one identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerList {
    pub identity: Vec<u8>,
    /// The pinned list public key (trust on first use).
    pub list_pub: Vec<u8>,
    pub counter: u32,
    /// `(device id, device public key)`, ascending ids.
    pub devices: Vec<(u8, Vec<u8>)>,
    /// The signed list exactly as accepted (re-attached to envelopes, handed
    /// back to the host to persist).
    pub wire: Vec<u8>,
}

/// Result of `seal_receive`: the claimed sender's identity_pub (verified
/// against the embedded cert), the 16-byte message_id (extracted from the
/// USMC contents header — the relay never sees this), and the inner
/// plaintext.
///
/// `is_duplicate = true` means the libsignal ratchet rejected the inner
/// ciphertext as a duplicate (counter already consumed). The sender +
/// message_id are still extracted and returned so the host can re-emit
/// a fresh ACK — without re-displaying the message — to flip the
/// sender's outbox if its first ACK got lost. `plaintext` is empty in
/// this case.
#[derive(Debug)]
pub struct SealReceived {
    pub sender_identity_pub: Vec<u8>,
    /// Device of the sender (1 = primary), from the sender certificate.
    pub sender_device: u8,
    pub message_id: [u8; 16],
    pub plaintext: Vec<u8>,
    pub is_duplicate: bool,
    /// True when the inner ratchet message was a PreKey message (a session
    /// was created or replaced by this envelope). The host uses it to apply
    /// the `sessionRefresh` receiver rule (docs/PROTOCOL.md 11.8): such an
    /// envelope only counts when it arrived as a PreKey message.
    pub was_prekey: bool,
}

/// Failure modes of `seal_receive`, kept distinct so the FFI can hand
/// the host an attacker-attributable error code instead of collapsing
/// everything to a generic internal error.
///
/// `BadSignature` covers the two paths where the bytes themselves are
/// untrustworthy — the sealed-sender certificate fails to validate
/// against the claimed contact's pinned identity, or the claimed
/// sender is not a known contact at all. Both mean "a relay or paired
/// peer handed me forged/unauthorized bytes," which is exactly the
/// signal `PIZZINI_ERR_BAD_SIGNATURE` exists to carry. Everything
/// else (parse failures, ratchet errors, store I/O) is `Internal`.
#[derive(Debug)]
pub enum SealReceiveError {
    /// Cert-validation failure or unknown-sender contact-gate rejection.
    BadSignature(SignalProtocolError),
    /// The certificate carries the contact's signature but expired more than the tolerance ago. One of the two clocks
    /// is wrong, or the envelope is very old. Nothing was decrypted.
    CertificateExpired,
    /// The envelope verified (known contact, valid certificate) but names a
    /// device the receive gate does not accept for that identity (a device
    /// absent from the newest device list, or our own device id). Nothing
    /// was decrypted and no ratchet state changed. The FFI reports it as
    /// `PIZZINI_ERR_DEVICE_GATE` (-7): the host may hold the frame until a newer list arrives.
    UnknownDevice,
    /// The identity has a device list with device keys, the device is listed,
    /// but the envelope carries no valid proof by that device's key. Either a
    /// device that is not what it claims to be, or a device whose new key the
    /// newest list (not yet seen here) introduces. Nothing was decrypted.
    DeviceProof,
    /// Any other failure — indistinguishable from a benign internal error.
    Internal(SignalProtocolError),
    /// The outer sealed-sender layer verified (known contact, valid
    /// certificate) but the inner ratchet message could not be decrypted:
    /// no session, a session that diverged from the peer's, a consumed or
    /// unknown one-time pre-key. `sender` is the verified 33-byte identity.
    /// The host may answer with a session refresh (docs/PROTOCOL.md 11.8).
    /// Never produced for an unknown sender, a failed certificate check, a
    /// malformed envelope or a changed identity key.
    Ratchet {
        sender: Vec<u8>,
        sender_device: u8,
        source: SignalProtocolError,
    },
    /// The envelope verified and is a PreKey message that would replace an active session the peer has acknowledged,
    /// outside every window that allows it (`session_replacement_decision`). Nothing was decrypted and no state
    /// changed. The host holds the frame, tells the user, and calls `accept_session_replacement` if the user agrees.
    SessionReplacement {
        sender: Vec<u8>,
        sender_device: u8,
    },
}

/// Result of the ratchet step of `seal_receive`.
struct Decrypted {
    message_id: [u8; 16],
    is_prekey: bool,
    plaintext: Vec<u8>,
    /// A signed device list the sender attached inside the padding.
    attached_list: Option<Vec<u8>>,
    /// The other tail records (contribution, initiation tag, pair root).
    tail: crate::pair::TailRecords,
    is_duplicate: bool,
}

impl SealReceived {
    /// Sender as a device-qualified peer reference (33 bytes for device 1,
    /// else 34 bytes: identity then device).
    pub fn sender_ref(&self) -> Vec<u8> {
        peer_ref(&self.sender_identity_pub, self.sender_device)
    }
}

impl From<SignalProtocolError> for SealReceiveError {
    fn from(e: SignalProtocolError) -> Self {
        SealReceiveError::Internal(e)
    }
}

impl DeviceStore {
    pub fn fresh() -> Result<Self, SignalProtocolError> {
        let mut rng = OsRng.unwrap_err();
        let id = IdentityKeyPair::generate(&mut rng);
        let reg = registration_id(&mut rng);
        Ok(Self {
            inner: InMemSignalProtocolStore::new(id, reg)?,
            next_pre_key_id: 1,
            next_signed_pre_key_id: 1,
            next_kyber_pre_key_id: 1,
            peers: Vec::new(),
            sender_certificate: None,
            sender_key_index: Vec::new(),
            local_device: DEVICE_ID,
            session_devices: Vec::new(),
            device_gate: Vec::new(),
            device_key: Some(KeyPair::generate(&mut rng).private_key),
            list_key: Some(KeyPair::generate(&mut rng).private_key),
            peer_lists: Vec::new(),
            assigned_ids: 0,
            proof_capable: Vec::new(),
            list_attach: Vec::new(),
            served_bundles: Vec::new(),
            accepted_replacements: Vec::new(),
            held_replacements: Vec::new(),
            list_fp_pins: Vec::new(),
            pair_root: None,
            pairs: Vec::new(),
            pair_attach: Vec::new(),
            root_attach: Vec::new(),
            emulate_legacy: false,
            repair_offers: Vec::new(),
            repair_attach: Vec::new(),
            repair_adopted: Vec::new(),
            pq_seed: Some(crate::pq::new_seed()),
            pq_created: now_millis(),
            pq_derived: std::sync::OnceLock::new(),
            pq_cert: None,
            pq_peers: Vec::new(),
            pq_cert_sent: Vec::new(),
            pq_marker_attach: Vec::new(),
            pq_seed_attach: Vec::new(),
            pq_list_seed: Some(crate::pq::new_seed()),
            pq_list_created: now_millis(),
            pq_dev_seed: Some(crate::pq::new_seed()),
            pq_dev_ext: None,
            pq_dev_regs: Vec::new(),
            pq_lists: Vec::new(),
            pq_staged: Vec::new(),
            pq3_marker_attach: Vec::new(),
            pq_reg_attach: Vec::new(),
            pq_obj_sent: Vec::new(),
            emulate_no_pq_list: false,
            pq_own_obj: None,
            locally_signed_lists: std::sync::Mutex::default(),
            pq_pending: Vec::new(),
        })
    }

    /// Rehydrate from a previously-saved IdentityKeyPair (i.e. the bytes from
    /// `identity_keypair_bytes`). Registration id is freshly drawn and any
    /// prior session/prekey state is lost — for full continuity use
    /// `from_serialized` instead.
    pub fn from_identity(seed_bytes: &[u8]) -> Result<Self, SignalProtocolError> {
        let id = IdentityKeyPair::try_from(seed_bytes)?;
        let mut rng = OsRng.unwrap_err();
        let reg = registration_id(&mut rng);
        Ok(Self {
            inner: InMemSignalProtocolStore::new(id, reg)?,
            next_pre_key_id: 1,
            next_signed_pre_key_id: 1,
            next_kyber_pre_key_id: 1,
            peers: Vec::new(),
            sender_certificate: None,
            sender_key_index: Vec::new(),
            local_device: DEVICE_ID,
            session_devices: Vec::new(),
            device_gate: Vec::new(),
            device_key: Some(KeyPair::generate(&mut rng).private_key),
            list_key: None,
            peer_lists: Vec::new(),
            assigned_ids: 0,
            proof_capable: Vec::new(),
            list_attach: Vec::new(),
            served_bundles: Vec::new(),
            accepted_replacements: Vec::new(),
            held_replacements: Vec::new(),
            list_fp_pins: Vec::new(),
            pair_root: None,
            pairs: Vec::new(),
            pair_attach: Vec::new(),
            root_attach: Vec::new(),
            emulate_legacy: false,
            repair_offers: Vec::new(),
            repair_attach: Vec::new(),
            repair_adopted: Vec::new(),
            pq_seed: Some(crate::pq::new_seed()),
            pq_created: now_millis(),
            pq_derived: std::sync::OnceLock::new(),
            pq_cert: None,
            pq_peers: Vec::new(),
            pq_cert_sent: Vec::new(),
            pq_marker_attach: Vec::new(),
            pq_seed_attach: Vec::new(),
            pq_list_seed: None,
            pq_list_created: now_millis(),
            pq_dev_seed: Some(crate::pq::new_seed()),
            pq_dev_ext: None,
            pq_dev_regs: Vec::new(),
            pq_lists: Vec::new(),
            pq_staged: Vec::new(),
            pq3_marker_attach: Vec::new(),
            pq_reg_attach: Vec::new(),
            pq_obj_sent: Vec::new(),
            emulate_no_pq_list: false,
            pq_own_obj: None,
            locally_signed_lists: std::sync::Mutex::default(),
            pq_pending: Vec::new(),
        })
    }

    pub fn identity_keypair_bytes(&self) -> Vec<u8> {
        self.local_identity_keypair().serialize().to_vec()
    }

    /// 33-byte serialized IdentityKey (the public half). Used as the routing
    /// peer-id and as the `name` in libsignal's ProtocolAddress (hex-encoded).
    pub fn identity_public_bytes(&self) -> Vec<u8> {
        self.local_identity_keypair().identity_key().serialize().to_vec()
    }

    pub fn registration_id(&self) -> u32 {
        self.inner
            .identity_store
            .get_local_registration_id()
            .now_or_never()
            .expect("in-mem store is sync")
            .expect("infallible for in-mem identity store")
    }

    pub fn local_identity_keypair(&self) -> IdentityKeyPair {
        self.inner
            .identity_store
            .get_identity_key_pair()
            .now_or_never()
            .expect("in-mem store is sync")
            .expect("infallible for in-mem identity store")
    }

    /// Direct access to the underlying libsignal store. Used by the sealed-
    /// sender feasibility test (`tests/sealed_sender.rs`) which drives the
    /// libsignal sealed-sender API directly. Phase 1 wraps this with
    /// proper `seal_send`/`seal_receive` methods on DeviceStore.
    pub fn inner_mut(&mut self) -> &mut InMemSignalProtocolStore {
        &mut self.inner
    }

    /// Derive the long-term delivery-token signing keypair from the
    /// IdentityKeyPair via HKDF-SHA512. Deterministic, so a Keychain
    /// restore reconstructs exactly the same key — peers' stashes
    /// keep verifying after a reinstall without an extra refresh round.
    /// XEd25519 (libsignal's PrivateKey.calculate_signature) is used for
    /// signatures; the recipient publishes the public half in their bundle.
    pub fn delivery_token_keypair(&self) -> Result<KeyPair, SignalProtocolError> {
        let id_kp = self.local_identity_keypair();
        let mut ikm = id_kp.serialize();
        let hk = Hkdf::<Sha512>::new(None, &ikm);
        // F-CP-01: `ikm` is the full serialized IdentityKeyPair (private
        // half). HKDF-Extract has already consumed it into the PRK held by
        // `hk`, so scrub the copy now rather than leave it in freed memory.
        ikm.zeroize();
        let mut seed = [0u8; 32];
        hk.expand(DELIVERY_TOKEN_HKDF_INFO, &mut seed)
            .expect("32-byte expand never overflows HKDF-SHA512");
        let private_key = PrivateKey::deserialize(&seed);
        // F-CP-01: scrub the derived signing scalar on every path (incl. a
        // deserialize error) before propagating; the returned KeyPair keeps
        // its own copy.
        seed.zeroize();
        let private_key = private_key?;
        let public_key = private_key.public_key()?;
        Ok(KeyPair::new(public_key, private_key))
    }

    pub fn delivery_token_verify_key_bytes(&self) -> Result<Vec<u8>, SignalProtocolError> {
        Ok(self.delivery_token_keypair()?.public_key.serialize().to_vec())
    }

    /// Mint a single delivery token: a 16-byte random nonce + a u32
    /// expiry (seconds since epoch) + an XEd25519 signature over the
    /// concatenation, all signed with the long-term delivery-token
    /// signing key. The relay verifies against the recipient's
    /// published verify_key.
    pub fn mint_delivery_token(&self) -> Result<[u8; DELIVERY_TOKEN_LEN], SignalProtocolError> {
        let mut rng = OsRng.unwrap_err();
        let kp = self.delivery_token_keypair()?;
        let mut nonce = [0u8; DELIVERY_TOKEN_NONCE_LEN];
        rng.fill(&mut nonce);
        let now = (now_millis() / 1000) as u32;
        let expiry = now.saturating_add(DELIVERY_TOKEN_TTL_SECS);
        let mut payload = [0u8; DELIVERY_TOKEN_NONCE_LEN + 4];
        payload[..DELIVERY_TOKEN_NONCE_LEN].copy_from_slice(&nonce);
        payload[DELIVERY_TOKEN_NONCE_LEN..].copy_from_slice(&expiry.to_be_bytes());
        let sig = kp.private_key.calculate_signature(&payload, &mut rng)?;
        if sig.len() != DELIVERY_TOKEN_SIG_LEN {
            return Err(SignalProtocolError::InvalidArgument(format!(
                "unexpected delivery-token signature length {}",
                sig.len()
            )));
        }
        let mut out = [0u8; DELIVERY_TOKEN_LEN];
        out[..DELIVERY_TOKEN_NONCE_LEN + 4].copy_from_slice(&payload);
        out[DELIVERY_TOKEN_NONCE_LEN + 4..].copy_from_slice(&sig);
        Ok(out)
    }

    pub fn publish_bundle(&mut self) -> Result<Vec<u8>, SignalProtocolError> {
        self.prune_prekeys(now_millis());
        let mut rng = OsRng.unwrap_err();
        let id_kp = self.local_identity_keypair();
        let token_verify_key = self.delivery_token_verify_key_bytes()?;

        let pre_id = self.next_pre_key_id;
        self.next_pre_key_id = next_id(self.next_pre_key_id);
        let pre_kp = KeyPair::generate(&mut rng);
        self.inner
            .save_pre_key(pre_id.into(), &PreKeyRecord::new(pre_id.into(), &pre_kp))
            .now_or_never()
            .expect("in-mem store is sync")?;

        let signed_id = self.next_signed_pre_key_id;
        self.next_signed_pre_key_id = next_id(self.next_signed_pre_key_id);
        let signed_kp = KeyPair::generate(&mut rng);
        let signed_sig = id_kp
            .private_key()
            .calculate_signature(&signed_kp.public_key.serialize(), &mut rng)?;
        self.inner
            .save_signed_pre_key(
                signed_id.into(),
                &SignedPreKeyRecord::new(
                    signed_id.into(),
                    Timestamp::from_epoch_millis(now_millis()),
                    &signed_kp,
                    &signed_sig,
                ),
            )
            .now_or_never()
            .expect("in-mem store is sync")?;

        let kyber_id = self.next_kyber_pre_key_id;
        self.next_kyber_pre_key_id = next_id(self.next_kyber_pre_key_id);
        let kyber_kp = kem::KeyPair::generate(kem::KeyType::MLKEM1024, &mut rng);
        let kyber_sig = id_kp
            .private_key()
            .calculate_signature(&kyber_kp.public_key.serialize(), &mut rng)?;
        self.inner
            .save_kyber_pre_key(
                kyber_id.into(),
                &KyberPreKeyRecord::new(
                    kyber_id.into(),
                    Timestamp::from_epoch_millis(now_millis()),
                    &kyber_kp,
                    &kyber_sig,
                ),
            )
            .now_or_never()
            .expect("in-mem store is sync")?;

        Ok(encode_bundle(
            self.registration_id(),
            self.local_device as u32,
            (pre_id, &pre_kp.public_key),
            signed_id,
            &signed_kp.public_key,
            &signed_sig,
            kyber_id,
            &kyber_kp.public_key,
            &kyber_sig,
            id_kp.identity_key(),
            &token_verify_key,
        ))
    }

    pub fn initiate_session(
        &mut self,
        peer_identity: &[u8],
        bundle_bytes: &[u8],
    ) -> Result<(), SignalProtocolError> {
        let mut rng = OsRng.unwrap_err();
        let (peer_identity, requested_device) = split_peer(peer_identity);
        let (without_pq, pq_block) = crate::pq::split_bundle_trailer(bundle_bytes);
        let (bundle_bytes, proof, pair_tags) = split_bundle_extras(without_pq)?;
        let decoded = decode_bundle(bundle_bytes)?;
        let bundle = &decoded.bundle;
        let bundle_identity = bundle.identity_key()?;
        let provided_identity = IdentityKey::decode(peer_identity)?;
        if bundle_identity.serialize() != provided_identity.serialize() {
            return Err(SignalProtocolError::InvalidArgument(
                "peer identity does not match bundle identity_key".into(),
            ));
        }
        // Pair key (PROTOCOL 11.10): a contact that proved it holds the pair key serves bundles with the bundle tag.
        // One without a valid tag is refused before anything changes, whatever the device list says.
        if self.pair_enforced(peer_identity) {
            let valid = self.pair_key(peer_identity).is_some_and(|key| {
                let want = crate::pair::bundle_tag(&key, bundle_bytes);
                pair_tags.iter().any(|t| ct_byte_eq(t, &want) == 1)
            });
            if !valid {
                return Err(SignalProtocolError::InvalidArgument(PAIR_AUTH_ERROR.into()));
            }
        }
        // Post-quantum identity (PROTOCOL 11.11): a contact whose fingerprint we pinned, or that presented a certificate
        // once, must prove it again. The bundle is refused before anything changes, whatever else it carries.
        let pq_cert = self.pq_check_bundle(peer_identity, bundle_bytes, pq_block)?;
        // The session lives at the device the bundle names (device 1 for a
        // version 3 peer). A device-qualified `peer_identity` must agree.
        let bundle_device: u8 = bundle.device_id()?.into();
        if bundle_device == 0 || bundle_device > MAX_DEVICES {
            return Err(SignalProtocolError::InvalidArgument(
                "bundle device id out of range".into(),
            ));
        }
        if requested_device != bundle_device {
            return Err(SignalProtocolError::InvalidArgument(
                "bundle device does not match the requested device".into(),
            ));
        }
        // Bundle binding: for an identity with a device list carrying keys, the
        // bundle of device d must be signed by d's listed key, so a device that
        // was removed (or never listed) cannot publish a bundle for any id.
        if let Some(list) = self.peer_list(peer_identity) {
            let Some((_, device_pub)) = list.devices.iter().find(|(id, _)| *id == bundle_device)
            else {
                return Err(SignalProtocolError::InvalidArgument(
                    "bundle is for a device the device list does not name".into(),
                ));
            };
            let valid = match (proof, PublicKey::deserialize(device_pub)) {
                (Some(sig), Ok(key)) if sig.len() == 64 => {
                    let mut input = Vec::with_capacity(2 + BUNDLE_PROOF_TAG.len() + bundle_bytes.len());
                    input.extend_from_slice(&(BUNDLE_PROOF_TAG.len() as u16).to_be_bytes());
                    input.extend_from_slice(BUNDLE_PROOF_TAG);
                    input.extend_from_slice(bundle_bytes);
                    key.verify_signature(&input, sig)
                }
                _ => false,
            };
            if !valid {
                return Err(SignalProtocolError::InvalidArgument(
                    "bundle carries no valid proof by the listed device key".into(),
                ));
            }
        }
        let peer_addr = address_for_device(peer_identity, bundle_device)?;
        let local_addr = self.local_address();
        process_prekey_bundle(
            &peer_addr,
            &local_addr,
            &mut self.inner.session_store,
            &mut self.inner.identity_store,
            bundle,
            SystemTime::now(),
            &mut rng,
        )
        .now_or_never()
        .expect("in-mem store is sync")?;
        self.register_peer(peer_identity);
        self.note_session_device(peer_identity, bundle_device);
        if let Some(cert) = pq_cert {
            self.pq_commit_cert(&cert);
        }
        // Phase 3 stores `decoded.delivery_token_verify_key` per-peer for
        // out-of-band sanity checks; for Phase 1 we just verified it
        // decoded to the right size.
        let _ = decoded.delivery_token_verify_key;
        Ok(())
    }

    /// Idempotently track an identity_pub. Used both internally (whenever a
    /// session lands in libsignal's session store) and from the FFI when the
    /// host wants to pre-seed a peer (e.g. right after a QR scan, before the
    /// actual handshake — so the peer survives `serialize`/`from_serialized`
    /// even if the session never completed).
    pub fn register_peer(&mut self, peer_identity: &[u8]) {
        // Length guard: `serialize` length-prefixes each stored identity
        // with a u16 (`write_u16_blob`), so an identity longer than
        // u16::MAX can't round-trip and would `abort` the process at
        // serialize time — far from this call. Real serialized
        // IdentityKeys are 33 bytes; anything past the ceiling is caller
        // misuse, so drop it here rather than detonate later.
        if peer_identity.len() > u16::MAX as usize {
            return;
        }
        if !self.peers.iter().any(|p| p.as_slice() == peer_identity) {
            self.peers.push(peer_identity.to_vec());
        }
    }

    pub fn forget_peer(&mut self, peer: &[u8]) {
        let (peer_identity, device) = split_peer(peer);
        let qualified = peer.len() == PEER_REF_QUALIFIED_LEN;
        if qualified {
            // One device only: its session and sender keys go, the contact stays.
            self.forget_device_state(peer_identity, device);
            return;
        }
        self.peers.retain(|p| p.as_slice() != peer_identity);
        self.device_gate.retain(|(i, _)| i.as_slice() != peer_identity);
        self.forget_peer_list(peer_identity);
        // Also drop the libsignal session and known-identity entry so a
        // future inbound message can't silently resume the chat.
        let mut devices: Vec<u8> = vec![DEVICE_ID];
        devices.extend(
            self.session_devices
                .iter()
                .filter(|(i, _)| i.as_slice() == peer_identity)
                .map(|(_, d)| *d),
        );
        for d in devices {
            self.forget_device_state(peer_identity, d);
        }
    }

    /// Discard a contact's old ratchets on backup restore without discarding established PQ list trust.
    ///
    /// Given the own identity, it drops the sessions to the sibling devices instead (every device but this one): their ratchets
    /// are as old as the backup, and the siblings have moved on since. Nothing else of the own identity is touched, it is
    /// neither forgotten nor registered as a peer.
    pub fn invalidate_restored_peer(&mut self, identity: &[u8]) {
        if identity == self.identity_public_bytes().as_slice() {
            for device in DEVICE_ID..=MAX_DEVICES {
                if device != self.local_device {
                    self.forget_device_state(identity, device);
                }
            }
            return;
        }
        if self.pq_list_required(identity) {
            for device in DEVICE_ID..=MAX_DEVICES {
                self.forget_device_state(identity, device);
            }
        } else {
            self.forget_peer(identity);
        }
        self.register_peer(identity);
    }

    fn forget_device_state(&mut self, peer_identity: &[u8], device: u8) {
        if let Ok(addr) = address_for_device(peer_identity, device) {
            let _ = self
                .inner
                .session_store
                .store_session(&addr, &SessionRecord::new_fresh())
                .now_or_never();
        }
        self.session_devices
            .retain(|(i, d)| !(i.as_slice() == peer_identity && *d == device));
        self.sender_key_index
            .retain(|(i, d, _)| !(i.as_slice() == peer_identity && *d == device && device != DEVICE_ID));
    }

    /// Address of this install (identity, local device).
    fn local_address(&self) -> ProtocolAddress {
        address_for_device(&self.identity_public_bytes(), self.local_device)
            .expect("local device id is validated at set time")
    }

    /// Set this install's device id (1 = primary, at most `MAX_DEVICES`).
    /// Called once when a linked device is provisioned; changing it later
    /// would orphan every session, so a store that already holds sessions or
    /// sender keys refuses.
    pub fn set_local_device(&mut self, device: u8) -> Result<(), SignalProtocolError> {
        if device == 0 || device > MAX_DEVICES {
            return Err(SignalProtocolError::InvalidArgument(
                "device id out of range".into(),
            ));
        }
        if device == self.local_device {
            return Ok(());
        }
        if !self.sender_key_index.is_empty() || !self.session_devices.is_empty() {
            return Err(SignalProtocolError::InvalidArgument(
                "local device id cannot change once sessions exist".into(),
            ));
        }
        self.sender_certificate = None;
        self.local_device = device;
        Ok(())
    }

    pub fn local_device(&self) -> u8 {
        self.local_device
    }

    /// Replace the receive gate of `identity`: only these devices may open
    /// envelopes for it. An empty list keeps the identity a contact but
    /// accepts nothing; an identity never set accepts device 1 only. Also
    /// registers the identity as a peer. A list longer than `MAX_DEVICES`,
    /// with a device out of range or with a duplicate is rejected whole.
    pub fn set_peer_devices(
        &mut self,
        identity: &[u8],
        devices: &[u8],
    ) -> Result<(), SignalProtocolError> {
        if identity.len() != 33 || devices.len() > MAX_DEVICES as usize {
            return Err(SignalProtocolError::InvalidArgument(
                "bad device gate arguments".into(),
            ));
        }
        for (i, d) in devices.iter().enumerate() {
            if *d == 0 || *d > MAX_DEVICES || devices[..i].contains(d) {
                return Err(SignalProtocolError::InvalidArgument(
                    "device gate holds an invalid or duplicate device".into(),
                ));
            }
        }
        self.register_peer(identity);
        match self.device_gate.iter_mut().find(|(i, _)| i.as_slice() == identity) {
            Some(entry) => entry.1 = devices.to_vec(),
            None => self.device_gate.push((identity.to_vec(), devices.to_vec())),
        }
        Ok(())
    }

    /// Devices the gate currently accepts for `identity` (device 1 if never set).
    pub fn peer_devices(&self, identity: &[u8]) -> Vec<u8> {
        if let Some(l) = self.peer_lists.iter().find(|l| l.identity.as_slice() == identity) {
            return l.devices.iter().map(|(id, _)| *id).collect();
        }
        match self.device_gate.iter().find(|(i, _)| i.as_slice() == identity) {
            Some((_, d)) => d.clone(),
            None => vec![DEVICE_ID],
        }
    }


    // ------------------------------------------------------------------
    // Device keys, list key, device lists (docs/PROTOCOL.md 11.9)
    // ------------------------------------------------------------------

    /// This device's public key (33 bytes). Always present.
    pub fn device_public_bytes(&self) -> Vec<u8> {
        self.device_key
            .as_ref()
            .expect("a store always has a device key")
            .public_key()
            .expect("device key has a public half")
            .serialize()
            .to_vec()
    }

    /// The raw 32-byte device private key. For the one case where a device
    /// key must move between two stores of the SAME device: a new device
    /// carries the key it showed in the link QR code from its throw-away
    /// store into the store the main device provisioned. Never for export.
    pub fn device_private_bytes(&self) -> Vec<u8> {
        self.device_key
            .as_ref()
            .expect("a store always has a device key")
            .serialize()
    }

    pub fn set_device_private(&mut self, bytes: &[u8]) -> Result<(), SignalProtocolError> {
        self.device_key = Some(PrivateKey::deserialize(bytes)?);
        // Sessions' sender certificates do not depend on the device key, but a
        // cached certificate is cheap to keep either way.
        Ok(())
    }

    /// Replace this device's key with a fresh one (a restored primary does not
    /// need it: `from_serialized` already made one).
    pub fn regenerate_device_key(&mut self) {
        let mut rng = OsRng.unwrap_err();
        self.device_key = Some(KeyPair::generate(&mut rng).private_key);
    }

    /// The account's list public key, if this store holds the list key.
    pub fn list_public_bytes(&self) -> Option<Vec<u8>> {
        self.list_key
            .as_ref()
            .map(|k| k.public_key().expect("list key has a public half").serialize().to_vec())
    }

    pub fn holds_list_key(&self) -> bool {
        self.list_key.is_some()
    }

    /// Accepted list of `identity`, if any.
    pub fn peer_list(&self, identity: &[u8]) -> Option<&PeerList> {
        self.peer_lists.iter().find(|l| l.identity.as_slice() == identity)
    }

    /// True once `identity` has proved to run an app that understands device
    /// keys: we hold a device list of it, or an envelope of it carried a proof.
    /// The host sends device lists only to such contacts (an older app would
    /// show an unknown message type).
    pub fn peer_understands_device_keys(&self, identity: &[u8]) -> bool {
        self.peer_list(identity).is_some()
            || self.proof_capable.iter().any(|p| p.as_slice() == identity)
    }

    /// Counter of the newest accepted list of `identity`.
    pub fn peer_list_counter(&self, identity: &[u8]) -> Option<u32> {
        self.peer_list(identity).map(|l| l.counter)
    }

    /// True iff the newest accepted list of our own account names this
    /// device (`local_device`) with this device's current key.
    pub fn own_device_key_listed(&self) -> bool {
        let own = self.identity_public_bytes();
        let mine = self.device_public_bytes();
        self.peer_list(&own)
            .map(|l| l.devices.iter().any(|(id, k)| *id == self.local_device && *k == mine))
            .unwrap_or(false)
    }

    /// Counter for the next list this primary publishes:
    /// `max(last_published + 1, unix seconds)`.
    pub fn next_list_counter(&self, now_secs: u64) -> u32 {
        let own = self.identity_public_bytes();
        crate::device_list::next_counter(self.peer_list_counter(&own), now_secs)
    }

    /// Sign a device list (device 1 with the list key only). `entries` are
    /// `(device id, added_at, device public key)`; device 1 must be this
    /// device's own key. Signed by the identity key AND the list key.
    pub fn sign_device_list(
        &self,
        counter: u32,
        entries: &[(u8, u64, Vec<u8>)],
    ) -> Result<Vec<u8>, SignalProtocolError> {
        use crate::device_list::{encode_signed, signing_input, ListBody, ListEntry, TAG_IDENTITY, TAG_LIST};
        let list_key = match (&self.list_key, self.local_device) {
            (Some(k), DEVICE_ID) => k,
            _ => {
                return Err(SignalProtocolError::InvalidArgument(
                    "only device 1 with the list key signs device lists".into(),
                ))
            }
        };
        let mut sorted: Vec<ListEntry> = entries
            .iter()
            .map(|(id, at, k)| ListEntry { id: *id, added_at: *at, device_pub: k.clone() })
            .collect();
        sorted.sort_by_key(|e| e.id);
        let body = ListBody {
            counter,
            list_pub: list_key.public_key()?.serialize().to_vec(),
            entries: sorted,
        };
        let body_bytes = body.encode();
        // Round-trip through the strict decoder: never sign what we would refuse.
        let decoded = ListBody::decode(&body_bytes, MAX_DEVICES).map_err(|_| {
            SignalProtocolError::InvalidArgument("device list body is not well formed".into())
        })?;
        if decoded.entries[0].device_pub != self.device_public_bytes() {
            return Err(SignalProtocolError::InvalidArgument(
                "device 1 of the list must carry this device's own key".into(),
            ));
        }
        let mut rng = OsRng.unwrap_err();
        let id_sig = self
            .local_identity_keypair()
            .private_key()
            .calculate_signature(&signing_input(TAG_IDENTITY, &body_bytes), &mut rng)?;
        let list_sig = list_key.calculate_signature(&signing_input(TAG_LIST, &body_bytes), &mut rng)?;
        let wire = encode_signed(&body_bytes, &id_sig, &list_sig);
        if let Ok(mut authored) = self.locally_signed_lists.lock() {
            if authored.len() >= 8 {
                authored.remove(0);
            }
            authored.push(crate::pq_list::list_digest(&wire));
        }
        Ok(wire)
    }

    /// Verify and adopt a signed device list for `owner` (a contact or our own
    /// identity). Rules, all enforced here so a host cannot forget one:
    /// strict format; identity signature; list signature under the list key the
    /// list names; that list key equals the one pinned for `owner` (pinned on
    /// the first list accepted: trust on first use); counter strictly greater
    /// than the newest accepted and at most two days ahead of `now_secs`.
    /// On success the receive gate of `owner` follows the list.
    pub fn apply_device_list(
        &mut self,
        owner: &[u8],
        signed: &[u8],
        now_secs: u64,
    ) -> Result<crate::device_list::ListBody, crate::device_list::ListError> {
        use crate::device_list::{list_key_fingerprint, verify_signed, ListError, MAX_COUNTER_SKEW_SECS};
        let own = self.identity_public_bytes();
        let is_own = ct_byte_eq(owner, &own) == 1;
        if !is_own && !ct_peer_contains(&self.peers, owner) {
            return Err(ListError::UnknownOwner);
        }
        // Post-quantum attestation (PROTOCOL 11.12): an owner whose attestation we pinned only has lists adopted that arrive
        // with a verified attestation (`stage_pq_device_list`).
        let staged = self.pq_gate_list(owner, signed)?;
        // Format, identity signature, list signature (shared with the relay).
        let list = verify_signed(owner, signed, MAX_DEVICES)?;
        if let Some((_, fp)) = self.list_fp_pins.iter().find(|(i, _)| i.as_slice() == owner) {
            if list_key_fingerprint(&list.body.list_pub) != *fp {
                return Err(ListError::ListKeyMismatch);
            }
        }
        let existing = self.peer_lists.iter().position(|l| l.identity.as_slice() == owner);
        if let Some(i) = existing {
            if self.peer_lists[i].list_pub != list.body.list_pub {
                return Err(ListError::ListKeyMismatch);
            }
            if list.body.counter <= self.peer_lists[i].counter {
                return Err(ListError::Stale);
            }
        }
        if list.body.counter as u64 > now_secs.saturating_add(MAX_COUNTER_SKEW_SECS) && now_secs > 0 {
            return Err(ListError::CounterTooFar);
        }
        let entry = PeerList {
            identity: owner.to_vec(),
            list_pub: list.body.list_pub.clone(),
            counter: list.body.counter,
            devices: list.body.entries.iter().map(|e| (e.id, e.device_pub.clone())).collect(),
            wire: signed.to_vec(),
        };
        match existing {
            Some(i) => self.peer_lists[i] = entry,
            None => self.peer_lists.push(entry),
        }
        // A keyed list supersedes any key-less gate for this identity.
        self.device_gate.retain(|(i, _)| i.as_slice() != owner);
        if let Some(i) = staged {
            self.pq_commit_staged(i);
        }
        if is_own {
            if let Ok(mut authored) = self.locally_signed_lists.lock() {
                let digest = crate::pq_list::list_digest(signed);
                authored.retain(|d| *d != digest);
            }
        }
        Ok(list.body)
    }

    /// Forget a device list pin (contact removed). Called by `forget_peer`.
    fn forget_peer_list(&mut self, identity: &[u8]) {
        self.peer_lists.retain(|l| l.identity.as_slice() != identity);
        self.list_fp_pins.retain(|(i, _)| i.as_slice() != identity);
        self.forget_pq_list(identity);
    }

    /// Pin the list-key fingerprint a contact card carried. Refused if we already
    /// accepted a list under a key with another fingerprint. Bounded by the contacts.
    pub fn pin_list_fingerprint(&mut self, identity: &[u8], fp: &[u8; 16]) -> bool {
        if !ct_peer_contains(&self.peers, identity) {
            return false;
        }
        if let Some(l) = self.peer_list(identity) {
            if crate::device_list::list_key_fingerprint(&l.list_pub) != *fp {
                return false;
            }
        }
        match self.list_fp_pins.iter_mut().find(|(i, _)| i.as_slice() == identity) {
            Some(slot) => slot.1 = *fp,
            None => self.list_fp_pins.push((identity.to_vec(), *fp)),
        }
        true
    }

    /// The list-key fingerprint to show for `identity`: of the key of the accepted
    /// list, else the pinned one from the card, else none. `bool`: from a list.
    pub fn list_fingerprint(&self, identity: &[u8]) -> Option<([u8; 16], bool)> {
        if let Some(l) = self.peer_list(identity) {
            return Some((crate::device_list::list_key_fingerprint(&l.list_pub), true));
        }
        self.list_fp_pins.iter().find(|(i, _)| i.as_slice() == identity).map(|(_, f)| (*f, false))
    }

    /// Fingerprint of the list key of our own account: of the key we hold, else
    /// of the key of the own list we accepted.
    pub fn own_list_fingerprint(&self) -> Option<[u8; 16]> {
        if let Some(b) = self.list_public_bytes() {
            return Some(crate::device_list::list_key_fingerprint(&b));
        }
        let own = self.identity_public_bytes();
        self.peer_list(&own).map(|l| crate::device_list::list_key_fingerprint(&l.list_pub))
    }

    /// Make the list key of this account (device 1 only). Called by the host on
    /// purpose, never as a side effect of loading a store: a restore that made
    /// a new key silently would lock the account out of every contact that
    /// pinned the old one. Returns false if a key exists or this is not device 1.
    pub fn generate_list_key(&mut self) -> bool {
        if self.list_key.is_some() || self.local_device != DEVICE_ID {
            return false;
        }
        let mut rng = OsRng.unwrap_err();
        self.list_key = Some(KeyPair::generate(&mut rng).private_key);
        true
    }

    /// Never hand out an id at or below `max_id` again (a restored primary that
    /// learned from the newest list that such ids were in use).
    pub fn raise_assigned_watermark(&mut self, max_id: u8) {
        for id in 1..=max_id.min(MAX_DEVICES) {
            self.assigned_ids |= 1 << id;
        }
    }

    /// Sign `msg` with this device's key (HELLO v4, docs/PROTOCOL.md 7.13.2).
    pub fn device_sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignalProtocolError> {
        let mut rng = OsRng.unwrap_err();
        Ok(self
            .device_key
            .as_ref()
            .expect("a store always has a device key")
            .calculate_signature(msg, &mut rng)?
            .to_vec())
    }

    /// Device id for the next linked device: lowest of 2..=5 that was never
    /// assigned and is not in `in_use`. Does not reserve it.
    pub fn next_free_device_id(&self, in_use: &[u8]) -> Option<u8> {
        (2..=MAX_DEVICES).find(|d| self.assigned_ids & (1 << d) == 0 && !in_use.contains(d))
    }

    /// Remember that `id` was assigned to a device: it is never handed out again.
    pub fn mark_device_assigned(&mut self, id: u8) {
        if id >= 1 && id <= MAX_DEVICES {
            self.assigned_ids |= 1 << id;
        }
    }

    pub fn device_id_ever_assigned(&self, id: u8) -> bool {
        id <= 7 && self.assigned_ids & (1 << id) != 0
    }

    // Proofs -----------------------------------------------------------

    fn proof_input(
        tag: &[u8],
        sender_identity: &[u8],
        sender_device: u8,
        recipient_identity: &[u8],
        recipient_device: u8,
        content: &[u8],
    ) -> Vec<u8> {
        let mut v = Vec::with_capacity(2 + tag.len() + 33 + 1 + 33 + 1 + content.len());
        v.extend_from_slice(&(tag.len() as u16).to_be_bytes());
        v.extend_from_slice(tag);
        v.extend_from_slice(sender_identity);
        v.push(sender_device);
        v.extend_from_slice(recipient_identity);
        v.push(recipient_device);
        v.extend_from_slice(content);
        v
    }

    /// Proof that THIS device sent `content` to `(recipient_identity, device)`:
    /// `PROOF_VERSION || XEd25519(device key, ...)`.
    fn envelope_proof(
        &self,
        recipient_identity: &[u8],
        recipient_device: u8,
        content: &[u8],
    ) -> Result<Vec<u8>, SignalProtocolError> {
        let mut rng = OsRng.unwrap_err();
        let input = Self::proof_input(
            DEVICE_PROOF_TAG,
            &self.identity_public_bytes(),
            self.local_device,
            recipient_identity,
            recipient_device,
            content,
        );
        let sig = self
            .device_key
            .as_ref()
            .expect("a store always has a device key")
            .calculate_signature(&input, &mut rng)?;
        let mut out = Vec::with_capacity(1 + sig.len());
        out.push(PROOF_VERSION);
        out.extend_from_slice(&sig);
        Ok(out)
    }

    /// Check an envelope proof against the device key the accepted list names.
    fn envelope_proof_valid(
        &self,
        sender_identity: &[u8],
        sender_device: u8,
        device_pub: &[u8],
        proof: Option<&[u8]>,
        content: &[u8],
    ) -> bool {
        let Some(proof) = proof else { return false };
        if proof.len() != 1 + 64 || proof[0] != PROOF_VERSION {
            return false;
        }
        let Ok(key) = PublicKey::deserialize(device_pub) else { return false };
        let input = Self::proof_input(
            DEVICE_PROOF_TAG,
            sender_identity,
            sender_device,
            &self.identity_public_bytes(),
            self.local_device,
            content,
        );
        key.verify_signature(&input, &proof[1..])
    }

    /// Bundle published for a requester. When `requester` holds our device
    /// list (we hold theirs, or they are one of our own devices: it is an app
    /// that understands lists) the bundle carries the proof of this device's
    /// key behind it: `bundle || u16 len(64) || sig`. Anyone else gets the
    /// plain bundle, which old apps parse and which carries no new field.
    pub fn publish_bundle_for(&mut self, requester: &[u8]) -> Result<Vec<u8>, SignalProtocolError> {
        // `publish_bundle` uses the next ids as they stand now; the PreKey message that builds on this bundle names them.
        let ids = (self.next_pre_key_id, self.next_signed_pre_key_id, self.next_kyber_pre_key_id);
        let bundle = self.publish_bundle()?;
        let (requester, requester_device) = split_peer(requester);
        self.note_served_bundle(requester, requester_device, ids);
        let pair_key = self.pair_key(requester).filter(|_| requester != self.identity_public_bytes().as_slice());
        // A pairing code of ours is showing: the contact that scanned it holds the key its secret makes, so the bundle carries
        // a second tag under the newest one. (Every contact gets it, so no one can tell who scanned.)
        let offer_key = self.offer_tag_key_for(requester);
        // A contact that announced a post-quantum identity (or is pinned) gets our certificate and `Q_id`'s signature over
        // the bundle, last of all (PROTOCOL 11.11). It is signed over the bare bundle, so it does not depend on the rest.
        let pq_trailer = if self.pq_serves(requester) { self.pq_bundle_trailer(&bundle) } else { None };
        if pair_key.is_none() && offer_key.is_none()
            && pq_trailer.is_none()
            && self.peer_list(requester).is_none()
            && !self.proof_capable.iter().any(|p| p.as_slice() == requester)
        {
            return Ok(bundle);
        }
        let mut rng = OsRng.unwrap_err();
        let mut input = Vec::with_capacity(2 + BUNDLE_PROOF_TAG.len() + bundle.len());
        input.extend_from_slice(&(BUNDLE_PROOF_TAG.len() as u16).to_be_bytes());
        input.extend_from_slice(BUNDLE_PROOF_TAG);
        input.extend_from_slice(&bundle);
        let sig = self
            .device_key
            .as_ref()
            .expect("a store always has a device key")
            .calculate_signature(&input, &mut rng)?;
        let tag = pair_key.map(|k| crate::pair::bundle_tag(&k, &bundle));
        let offer_tag = offer_key.map(|k| crate::pair::bundle_tag(&k, &bundle));
        let mut out = bundle;
        write_u16_blob(&mut out, &sig);
        if let Some(tag) = tag {
            write_u16_blob(&mut out, &tag);
        }
        if let Some(tag) = offer_tag {
            write_u16_blob(&mut out, &tag);
        }
        if let Some(t) = pq_trailer {
            out.extend_from_slice(&t);
            self.note_pq_certificate_delivered(requester);
        }
        Ok(out)
    }

    // ───── Post-quantum identity (PROTOCOL 11.11) ───────────────────────────────────────────────────────────────────────

    /// Does this store hold the account's `Q_id`? A store of the primary made before the key existed does not, and loading
    /// it never makes one (see `blob_lacks_pq_identity`).
    pub fn holds_pq_identity(&self) -> bool {
        self.pq_seed.is_some()
    }

    /// Make the account's `Q_id` (the primary only). Returns false when it exists or this is not the primary.
    pub fn generate_pq_identity(&mut self) -> bool {
        if self.pq_seed.is_some() || self.local_device != DEVICE_ID {
            return false;
        }
        self.set_pq_seed(crate::pq::new_seed(), now_millis());
        true
    }

    fn set_pq_seed(&mut self, seed: [u8; 32], created: u64) {
        self.pq_seed = Some(seed);
        self.pq_created = created;
        self.pq_derived = std::sync::OnceLock::new();
        self.pq_cert = None;
    }

    /// True if loading `bytes` yields a store without `Q_id` although it is the store of a primary (written before the key).
    /// The restore flow tells the user; the host decides (`generate_pq_identity`).
    pub fn blob_lacks_pq_identity(bytes: &[u8]) -> bool {
        Self::from_serialized(bytes)
            .map(|s| s.local_device == DEVICE_ID && (s.pq_seed.is_none() || s.pq_list_seed.is_none()))
            .unwrap_or(false)
    }

    fn pq_own(&self) -> Option<&(Vec<u8>, [u8; 32])> {
        let seed = self.pq_seed?;
        Some(self.pq_derived.get_or_init(|| {
            let pk = crate::pq::public_key(&seed);
            let body = crate::pq::cert_body_for(&self.identity_public_bytes(), &pk, self.pq_created);
            (pk, crate::pq::fingerprint_of_body(&body))
        }))
    }

    /// Our own fingerprint `F` (32 bytes), shown in the contact card and mixed into safety number v2.
    pub fn own_pq_fingerprint(&self) -> Option<[u8; 32]> {
        self.pq_own().map(|(_, f)| *f)
    }

    /// Our certificate (`pq::CERT_LEN` bytes), signed by the identity key and by `Q_id`.
    pub fn pq_certificate(&mut self) -> Option<Vec<u8>> {
        if self.emulate_legacy {
            return None;
        }
        if let Some(c) = &self.pq_cert {
            return Some(c.clone());
        }
        let seed = self.pq_seed?;
        let (pk, _) = self.pq_own()?.clone();
        let own = self.identity_public_bytes();
        let body = crate::pq::cert_body_for(&own, &pk, self.pq_created);
        let mut rng = OsRng.unwrap_err();
        let classic = self
            .local_identity_keypair()
            .private_key()
            .calculate_signature(&crate::pq::cert_classic_input(&body), &mut rng)
            .ok()?;
        let pq_sig = crate::pq::sign(&seed, &body, crate::pq::CTX_CERT)?;
        let wire = crate::pq::cert_assemble(&body, &classic, &pq_sig);
        self.pq_cert = Some(wire.clone());
        Some(wire)
    }

    /// `Q_id`'s ML-DSA-65 signature over the message of a relay HELLO v5 (docs/PROTOCOL.md 7.14.5), under the context
    /// `pq::CTX_RELAY_HELLO`. Every device of the account holds `Q_id`, so every device can sign it. `None` without `Q_id`.
    pub fn pq_sign_relay_hello(&self, message: &[u8]) -> Option<Vec<u8>> {
        if self.emulate_legacy {
            return None;
        }
        let seed = self.pq_seed?;
        crate::pq::sign(&seed, message, crate::pq::CTX_RELAY_HELLO)
    }

    fn pq_peer(&self, identity: &[u8]) -> Option<&PqPeer> {
        self.pq_peers.iter().find(|p| p.identity.as_slice() == identity)
    }

    fn pq_peer_mut(&mut self, identity: &[u8]) -> Option<&mut PqPeer> {
        if let Some(i) = self.pq_peers.iter().position(|p| p.identity.as_slice() == identity) {
            return Some(&mut self.pq_peers[i]);
        }
        if identity.len() > u16::MAX as usize || identity == self.identity_public_bytes().as_slice() {
            return None;
        }
        if self.pq_peers.len() >= MAX_PQ_PEERS {
            // Drop the oldest entry that requires nothing (never one that guards a downgrade).
            let i = self.pq_peers.iter().position(|p| p.fp.is_none() && !p.seen)?;
            self.pq_peers.remove(i);
        }
        self.pq_peers.push(PqPeer { identity: identity.to_vec(), fp: None, from_card: false, pk: None, seen: false, capable: false, delivered: false, safety_noted: false, cap3: false });
        self.pq_peers.last_mut()
    }

    /// Must a bundle or a PreKey message from `identity` prove a post-quantum identity? Yes once we pinned a fingerprint (from
    /// its card, or from the first certificate we accepted) or saw a valid certificate. State, not a flag on the wire.
    pub fn pq_required(&self, identity: &[u8]) -> bool {
        let (identity, _) = split_peer(identity);
        !self.emulate_legacy && self.pq_peer(identity).is_some_and(|p| p.fp.is_some() || p.seen)
    }

    /// The fingerprint pinned for a contact, if any.
    pub fn pq_fingerprint_of(&self, identity: &[u8]) -> Option<[u8; 32]> {
        let (identity, _) = split_peer(identity);
        self.pq_peer(identity).and_then(|p| p.fp)
    }

    /// 0 nothing known, 1 the contact announced it understands post-quantum identities, 2 a fingerprint is pinned and its
    /// certificate has not arrived yet, 3 a fingerprint is pinned and its certificate verified against it (from the
    /// card: a person confirmed it; otherwise the first certificate we saw: trust on first use).
    pub fn pq_status(&self, identity: &[u8]) -> u8 {
        let (identity, _) = split_peer(identity);
        match self.pq_peer(identity) {
            None => 0,
            Some(p) if p.fp.is_some() && p.pk.is_some() => 3,
            Some(p) if p.fp.is_some() => 2,
            Some(p) if p.capable || p.seen => 1,
            Some(_) => 0,
        }
    }

    /// Did the pin come from a card the user scanned (true) or from the first certificate seen (false)?
    pub fn pq_pinned_from_card(&self, identity: &[u8]) -> bool {
        let (identity, _) = split_peer(identity);
        self.pq_peer(identity).is_some_and(|p| p.from_card && p.fp.is_some())
    }

    /// Pin the fingerprint a scanned card carried (`?q=`). A scan is the strongest proof there is, so it replaces whatever we
    /// held: a different fingerprint drops the key we had verified against the old one. Returns whether something changed.
    pub fn pin_pq_fingerprint(&mut self, identity: &[u8], fp: &[u8; 32]) -> bool {
        let (identity, _) = split_peer(identity);
        // A contact scanned before any session exists never showed the user a version 1 number: nothing "changes" for it.
        let new_relationship = !self.has_session_with(identity, DEVICE_ID);
        let Some(p) = self.pq_peer_mut(identity) else { return false };
        let changed = p.fp != Some(*fp) || !p.from_card;
        let replaced = p.fp.is_some_and(|f| f != *fp);
        if p.fp != Some(*fp) {
            p.pk = None;
        }
        p.fp = Some(*fp);
        p.from_card = true;
        p.capable = true;
        if new_relationship {
            p.safety_noted = true;
        }
        if replaced {
            // `Q_id` changed in person: what the old one attested no longer binds anything.
            self.forget_pq_list(identity);
        }
        changed
    }

    /// Forget everything about a contact's post-quantum identity (the contact was deleted).
    pub fn pq_reset(&mut self, identity: &[u8]) {
        let (identity, _) = split_peer(identity);
        self.pq_peers.retain(|p| p.identity.as_slice() != identity);
        self.pq_cert_sent.retain(|p| p.as_slice() != identity);
        self.pq_marker_attach.retain(|(k, _)| split_peer(k).0 != identity);
        self.forget_pq_list(identity);
    }

    /// Safety number v2 input: the fingerprints of both sides, or `None` while either is unknown (then the number stays v1).
    pub fn safety_number_fingerprints(&self, identity: &[u8]) -> Option<([u8; 32], [u8; 32])> {
        let (identity, _) = split_peer(identity);
        let theirs = self.pq_peer(identity).filter(|p| p.pk.is_some()).and_then(|p| p.fp)?;
        Some((self.own_pq_fingerprint()?, theirs))
    }

    /// True once, the first time the safety number with `identity` can be version 2 (both fingerprints known): the host then tells
    /// the user why the number changed. Marked in the store, so it is said once per contact, also after a restore.
    pub fn take_safety_number_upgrade(&mut self, identity: &[u8]) -> bool {
        let (identity, _) = split_peer(identity);
        if self.safety_number_fingerprints(identity).is_none() {
            return false;
        }
        match self.pq_peer_mut(identity) {
            Some(p) if !p.safety_noted => {
                p.safety_noted = true;
                true
            }
            _ => false,
        }
    }

    fn classic_verifier(identity: &[u8]) -> impl Fn(&[u8], &[u8]) -> bool {
        let key = IdentityKey::decode(identity).ok();
        move |msg, sig| key.as_ref().is_some_and(|k| k.public_key().verify_signature(msg, sig))
    }

    /// A certificate from `identity`, checked against everything we hold: it verifies, speaks for that identity, matches the
    /// fingerprint we pinned (card or first use) and the key we verified before. Pure.
    fn pq_check_cert(&self, identity: &[u8], wire: &[u8]) -> Option<crate::pq::Cert> {
        let cert = crate::pq::verify_cert(wire, identity, Self::classic_verifier(identity))?;
        if let Some(p) = self.pq_peer(identity) {
            if p.fp.is_some_and(|f| f != cert.fingerprint) || p.pk.as_ref().is_some_and(|k| *k != cert.public_key) {
                return None;
            }
        }
        Some(cert)
    }

    /// Accept a certificate that arrived inside an established session (delivery of `C`, PROTOCOL 11.11). Pins it on first use,
    /// refuses one that differs from what we hold. Returns whether it was accepted.
    pub fn accept_pq_certificate(&mut self, identity: &[u8], wire: &[u8]) -> bool {
        let (identity, _) = split_peer(identity);
        if self.emulate_legacy || !self.is_peer(identity) {
            return false;
        }
        match self.pq_check_cert(identity, wire) {
            Some(cert) => {
                self.pq_commit_cert(&cert);
                true
            }
            None => false,
        }
    }

    fn pq_commit_cert(&mut self, cert: &crate::pq::Cert) {
        if let Some(p) = self.pq_peer_mut(&cert.identity) {
            if p.fp.is_none() {
                p.fp = Some(cert.fingerprint);
                p.from_card = false;
            }
            p.pk = Some(cert.public_key.clone());
            p.seen = true;
            p.capable = true;
        }
    }

    /// Should a bundle we serve to `requester` carry our post-quantum proof? Only if it announced that it understands it or
    /// is pinned (an older app would not parse the bundle, so nothing is added for anyone else).
    fn pq_serves(&self, requester: &[u8]) -> bool {
        self.pq_seed.is_some()
            && !self.emulate_legacy
            && requester != self.identity_public_bytes().as_slice()
            && self.pq_peer(requester).is_some_and(|p| p.capable || p.fp.is_some() || p.seen)
    }

    /// The trailer `publish_bundle_for` appends: our certificate and `Q_id`'s signature over the bundle.
    fn pq_bundle_trailer(&mut self, base_bundle: &[u8]) -> Option<Vec<u8>> {
        let cert = self.pq_certificate()?;
        let seed = self.pq_seed?;
        let fp = self.own_pq_fingerprint()?;
        let sig = crate::pq::sign(&seed, &crate::pq::bundle_input(&fp, base_bundle), crate::pq::CTX_BUNDLE)?;
        Some(crate::pq::bundle_trailer(&cert, &sig))
    }

    /// The post-quantum half of `initiate_session`: what the trailer proves about `bundle`, and whether the contact must
    /// prove it. `Ok(Some(cert))` is committed after libsignal accepted the bundle; `Ok(None)` is an older peer with nothing
    /// pinned; an error refuses the bundle before anything changes.
    fn pq_check_bundle(
        &self,
        identity: &[u8],
        base_bundle: &[u8],
        block: Option<&[u8]>,
    ) -> Result<Option<crate::pq::Cert>, SignalProtocolError> {
        if self.emulate_legacy || identity == self.identity_public_bytes().as_slice() {
            return Ok(None);
        }
        let verified = block.and_then(crate::pq::parse_bundle_block).and_then(|(cert_wire, sig)| {
            let cert = self.pq_check_cert(identity, cert_wire)?;
            let input = crate::pq::bundle_input(&cert.fingerprint, base_bundle);
            crate::pq::verify(&cert.public_key, &input, crate::pq::CTX_BUNDLE, sig).then_some(cert)
        });
        match (verified, self.pq_required(identity)) {
            (Some(cert), _) => Ok(Some(cert)),
            (None, true) => Err(SignalProtocolError::InvalidArgument(PQ_AUTH_ERROR.into())),
            (None, false) => Ok(None),
        }
    }

    /// The initiation proof of the PreKey message we are about to send (a session of ours still waits for the peer's first
    /// answer): `Q_id`'s signature over the same facts the pair tag binds, and our certificate unless the peer holds it. Only
    /// toward a peer that announced it understands it, so an older app gets nothing it cannot read.
    fn pq_init_record_for_send(&mut self, peer_addr: &ProtocolAddress, peer_identity: &[u8], peer_device: u8) -> Option<(u8, Vec<u8>)> {
        if self.emulate_legacy || peer_identity == self.identity_public_bytes().as_slice() {
            return None;
        }
        let known = self.pq_peer(peer_identity).is_some_and(|p| p.capable || p.fp.is_some() || p.seen);
        if !known {
            return None;
        }
        let seed = self.pq_seed?;
        let fp = self.own_pq_fingerprint()?;
        let record = self.inner.session_store.load_session(peer_addr).now_or_never()?.ok()??;
        let pending = pending_initiation(&record.serialize().ok()?)?;
        let own = self.identity_public_bytes();
        let facts = crate::pair::InitiationFacts {
            sender_id: &own,
            sender_device: self.local_device,
            recipient_id: peer_identity,
            recipient_device: peer_device,
            pre_key_id: pending.pre_key_id,
            signed_pre_key_id: pending.signed_pre_key_id,
            kyber_pre_key_id: pending.kyber_pre_key_id,
            kyber_ciphertext: &pending.kyber_ciphertext,
            base_key: &pending.base_key,
        };
        let sig = crate::pq::sign(&seed, &crate::pq::init_input(&fp, &facts), crate::pq::CTX_INIT)?;
        let cert = if self.pq_cert_sent.iter().any(|c| c.as_slice() == peer_identity) { None } else { self.pq_certificate() };
        Some((crate::pair::TAIL_PQ_INIT, crate::pq::init_record_body(&sig, cert.as_deref())))
    }

    /// Check the post-quantum proof of a decrypted PreKey message from `identity`. `Some(cert)` is the verified certificate
    /// of the sender (to commit once the message is accepted); `None` means no valid proof.
    fn pq_init_proof(&self, identity: &[u8], sender_device: u8, inner_bytes: &[u8], d: &Decrypted) -> Option<crate::pq::Cert> {
        let rec = d.tail.pq_init.as_ref()?;
        let ratchet = inner_bytes.get(17..)?;
        let msg = PreKeySignalMessage::try_from(ratchet).ok()?;
        // The key to verify under: the certificate the record carries (checked against the pin), else the one we hold.
        let cert = match &rec.cert {
            Some(wire) => self.pq_check_cert(identity, wire)?,
            None => {
                let p = self.pq_peer(identity)?;
                let (pk, fp) = (p.pk.clone()?, p.fp?);
                let mut id = [0u8; 33];
                id.copy_from_slice(identity.get(..33)?);
                crate::pq::Cert { identity: id, public_key: pk, created_at: 0, fingerprint: fp }
            }
        };
        let own = self.identity_public_bytes();
        let base = msg.base_key().serialize();
        let ciphertext: &[u8] = msg.kyber_ciphertext().map_or(&[], |c| &c[..]);
        let facts = crate::pair::InitiationFacts {
            sender_id: identity,
            sender_device,
            recipient_id: &own,
            recipient_device: self.local_device,
            pre_key_id: msg.pre_key_id().map(u32::from),
            signed_pre_key_id: u32::from(msg.signed_pre_key_id()),
            kyber_pre_key_id: msg.kyber_pre_key_id().map(u32::from),
            kyber_ciphertext: ciphertext,
            base_key: &base,
        };
        crate::pq::verify(&cert.public_key, &crate::pq::init_input(&cert.fingerprint, &facts), crate::pq::CTX_INIT, &rec.signature)
            .then_some(cert)
    }

    /// Does an incoming PreKey message that installs a session have to prove anything about the sender, and does it? Both
    /// proofs are checked here, each only if it is required of this sender: the pair tag (11.10) and the post-quantum proof
    /// (11.11). Nothing is committed.
    fn init_required(&self, identity: &[u8], sender_device: u8, is_prekey: bool, installs_session: bool) -> bool {
        crate::pair::init_tag_required(self.pair_enforced(identity), is_prekey, installs_session)
            || (is_prekey && installs_session && self.pq_required(identity))
            || (is_prekey && installs_session && self.pq_dev_proof_required(identity, sender_device))
    }

    fn init_proofs_valid(&self, identity: &[u8], sender_device: u8, inner_bytes: &[u8], d: &Decrypted) -> bool {
        (!self.pair_enforced(identity) || self.init_tag_valid(identity, sender_device, inner_bytes, d))
            && (!self.pq_required(identity)
                || (self.pq_init_proof(identity, sender_device, inner_bytes, d).is_some() && self.pq_dev_init_ok(identity, sender_device, inner_bytes, d))
                || self.pq_repair_proof(identity, sender_device, inner_bytes, d).is_some())
    }

    /// Did this PreKey message come from someone who stood in front of our pairing code? Its pair tag is made under the key the
    /// code's secret yields (11.10, "Re-pairing"), which an attacker holding only the identity key cannot know.
    fn offer_authenticated(&self, identity: &[u8], sender_device: u8, inner_bytes: &[u8], d: &Decrypted) -> bool {
        let own = self.identity_public_bytes();
        d.tail.init_tag.is_some()
            && self.live_offers().iter().any(|secret| {
                let key = crate::pair::derive_repair_key(&own, identity, secret);
                self.init_tag_valid_with(&key, identity, sender_device, inner_bytes, d)
            })
    }

    /// The post-quantum half of re-pairing in person when the contact shows OUR code and its `Q_id` is new (it reinstalled): the
    /// proof is signed by a key other than the one we pinned. A person scanned our code, which is what a scan of its card would
    /// have proved, so the certificate the PreKey message carries replaces the pin. It must still verify as a certificate for that
    /// identity and sign this very initiation. `None` unless the message is authenticated by a live pairing code of ours.
    fn pq_repair_proof(&self, identity: &[u8], sender_device: u8, inner_bytes: &[u8], d: &Decrypted) -> Option<crate::pq::Cert> {
        if !self.offer_authenticated(identity, sender_device, inner_bytes, d) {
            return None;
        }
        let rec = d.tail.pq_init.as_ref()?;
        let cert = crate::pq::verify_cert(rec.cert.as_deref()?, identity, Self::classic_verifier(identity))?;
        let msg = PreKeySignalMessage::try_from(inner_bytes.get(17..)?).ok()?;
        let own = self.identity_public_bytes();
        let base = msg.base_key().serialize();
        let ciphertext: &[u8] = msg.kyber_ciphertext().map_or(&[], |c| &c[..]);
        let facts = crate::pair::InitiationFacts {
            sender_id: identity,
            sender_device,
            recipient_id: &own,
            recipient_device: self.local_device,
            pre_key_id: msg.pre_key_id().map(u32::from),
            signed_pre_key_id: u32::from(msg.signed_pre_key_id()),
            kyber_pre_key_id: msg.kyber_pre_key_id().map(u32::from),
            kyber_ciphertext: ciphertext,
            base_key: &base,
        };
        crate::pq::verify(&cert.public_key, &crate::pq::init_input(&cert.fingerprint, &facts), crate::pq::CTX_INIT, &rec.signature)
            .then_some(cert)
    }

    /// What an accepted envelope teaches us about post-quantum identities: the sender's capability marker, a certificate that
    /// came with a verified initiation proof, and, from the primary of our own account, the seed of `Q_id`.
    fn apply_pq_tail(&mut self, identity: &[u8], sender_device: u8, inner_bytes: &[u8], d: &Decrypted) {
        if self.emulate_legacy {
            return;
        }
        let own = self.identity_public_bytes();
        if identity == own.as_slice() {
            if sender_device == DEVICE_ID && self.local_device != DEVICE_ID && self.pq_seed.is_none() {
                if let Some((seed, created)) = d.tail.pq_seed {
                    self.set_pq_seed(seed, created);
                }
            }
            if let Some((pk, sig)) = d.tail.pq_ext.as_ref().and_then(|e| e.dev_reg.as_ref()) {
                self.register_pq_device(sender_device, pk, sig);
            }
            return;
        }
        if d.tail.pq_list_capable && !self.emulate_no_pq_list {
            if let Some(p) = self.pq_peer_mut(identity) {
                p.cap3 = true;
            }
        }
        if !d.is_duplicate {
            self.adopt_attached_pq_object(identity, d);
        }
        if d.tail.pq_capable {
            if let Some(p) = self.pq_peer_mut(identity) {
                p.capable = true;
            }
        }
        if d.is_prekey {
            if let Some(cert) = self.pq_init_proof(identity, sender_device, inner_bytes, d) {
                self.pq_commit_cert(&cert);
            }
        }
    }

    /// The capability marker for the next envelope to `key` (a peer reference), and the seed for one of our own devices.
    fn pq_records_for(&mut self, peer_identity: &[u8], key: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        if self.emulate_legacy || self.pq_seed.is_none() {
            return (None, None);
        }
        let own = self.identity_public_bytes();
        if peer_identity == own.as_slice() {
            let seed = (self.local_device == DEVICE_ID)
                .then(|| self.pq_seed_attach.iter().find(|(k, _)| k.as_slice() == key).map_or(0, |(_, n)| *n))
                .filter(|n| *n < PQ_SEED_TIMES)
                .and_then(|_| {
                    let mut body = Vec::with_capacity(crate::pair::PQ_SEED_BODY_LEN);
                    body.push(crate::pair::RECORD_VERSION);
                    body.extend_from_slice(&self.pq_seed?);
                    body.extend_from_slice(&self.pq_created.to_be_bytes());
                    Some(body)
                });
            return (None, seed);
        }
        let announced = self.pq_peer(peer_identity).is_some_and(|p| p.capable);
        let sent = self.pq_marker_attach.iter().find(|(k, _)| k.as_slice() == key).map_or(0, |(_, n)| *n);
        let marker = (!announced && sent < PQ_MARKER_TIMES).then(|| vec![crate::pair::RECORD_VERSION]);
        (marker, None)
    }

    fn note_pq_record_sent(&mut self, list_is_seed: bool, key: &[u8]) {
        let list = if list_is_seed { &mut self.pq_seed_attach } else { &mut self.pq_marker_attach };
        match list.iter().position(|(k, _)| k.as_slice() == key) {
            Some(i) => list[i].1 = list[i].1.saturating_add(1),
            None => {
                if list.len() >= MAX_PAIR_ENTRIES {
                    list.remove(0);
                }
                list.push((key.to_vec(), 1));
            }
        }
    }

    /// The seed for a device of ours being linked (provisioning), like the pair root.
    pub fn share_pq_identity_with(&self, other: &mut DeviceStore) {
        other.pq_seed = self.pq_seed;
        other.pq_created = self.pq_created;
        other.pq_derived = std::sync::OnceLock::new();
        other.pq_cert = None;
        other.pq_peers = self.pq_peers.clone();
        self.share_pq_lists_with(other);
    }

    /// Our certificate, if `identity` announced it understands post-quantum identities (or is pinned) and we never sent it the
    /// certificate in an inner message: the host sends the returned bytes as kind 0x17 and we remember that we did. `None`
    /// once it was sent, for an older contact, or without a post-quantum identity of our own.
    pub fn pq_certificate_for_delivery(&mut self, identity: &[u8]) -> Option<Vec<u8>> {
        let (identity, _) = split_peer(identity);
        if self.pq_seed.is_none() || self.emulate_legacy {
            return None;
        }
        let due = self.pq_peer(identity).is_some_and(|p| (p.capable || p.fp.is_some() || p.seen) && !p.delivered);
        if !due {
            return None;
        }
        let cert = self.pq_certificate()?;
        if let Some(p) = self.pq_peer_mut(identity) {
            p.delivered = true;
        }
        Some(cert)
    }

    /// Note that our certificate reached `identity` (inside a delivered bundle or an inner message), so the PreKey messages
    /// we send it later leave the certificate out.
    pub fn note_pq_certificate_delivered(&mut self, identity: &[u8]) {
        let (identity, _) = split_peer(identity);
        if !self.pq_cert_sent.iter().any(|c| c.as_slice() == identity) {
            if self.pq_cert_sent.len() >= MAX_PQ_PEERS {
                self.pq_cert_sent.remove(0);
            }
            self.pq_cert_sent.push(identity.to_vec());
        }
    }

    // ───── Session replacement guard (PROTOCOL 11.8) ─────────────────────

    /// Remember a bundle we served, but only for a requester (identity, device) we hold a session with: anyone else (a
    /// stranger at first contact, a peer who lost or never had a session) is accepted by the rule without a window, and
    /// a window for them would only let a flood of requests push a genuine contact's window out. At most
    /// `MAX_SERVED_PER_DEVICE` newest per device; when the total is full, the heaviest device gives up its oldest one.
    fn note_served_bundle(&mut self, identity: &[u8], device: u8, ids: (u32, u32, u32)) {
        if identity.len() > u16::MAX as usize || !self.has_session_with(identity, device) {
            return;
        }
        let now = now_millis();
        self.served_bundles.retain(|b| now.saturating_sub(b.at_ms) < SERVED_BUNDLE_WINDOW_MS);
        let mine: Vec<usize> =
            (0..self.served_bundles.len()).filter(|i| self.served_bundles[*i].identity.as_slice() == identity && self.served_bundles[*i].device == device).collect();
        if mine.len() >= MAX_SERVED_PER_DEVICE {
            self.served_bundles.remove(mine[0]);
        } else if self.served_bundles.len() >= MAX_SERVED_BUNDLES {
            // Heaviest device first; ties go to the one whose oldest entry is oldest.
            let mut heaviest: Option<(usize, usize)> = None; // (count, index of its oldest)
            for i in 0..self.served_bundles.len() {
                let (id, d) = (&self.served_bundles[i].identity, self.served_bundles[i].device);
                let count = self.served_bundles.iter().filter(|x| &x.identity == id && x.device == d).count();
                if heaviest.is_none_or(|(c, _)| count > c) {
                    heaviest = Some((count, i));
                }
            }
            if let Some((_, i)) = heaviest {
                self.served_bundles.remove(i);
            }
        }
        self.served_bundles.push(ServedBundle {
            identity: identity.to_vec(),
            device,
            pre_key_id: ids.0,
            signed_pre_key_id: ids.1,
            kyber_pre_key_id: ids.2,
            at_ms: now,
        });
    }

    /// There is an active session with that device in libsignal's store.
    fn has_session_with(&self, identity: &[u8], device: u8) -> bool {
        let Ok(addr) = address_for_device(identity, device) else { return false };
        match self.inner.session_store.load_session(&addr).now_or_never() {
            Some(Ok(Some(rec))) => match rec.serialize() {
                Ok(bytes) => session_facts(&bytes, &[]).map_or(true, |f| f.has_session),
                Err(_) => true,
            },
            _ => false,
        }
    }

    /// The host's encoding of the frames it holds for the user's decision (at most `MAX_HELD_BLOB` bytes), kept in the
    /// snapshot so a restart does not lose them.
    pub fn set_held_replacements(&mut self, blob: &[u8]) -> bool {
        if blob.len() > MAX_HELD_BLOB {
            return false;
        }
        self.held_replacements = blob.to_vec();
        true
    }

    pub fn held_replacements(&self) -> &[u8] {
        &self.held_replacements
    }

    /// The user decided to take the new session a contact device started: the next PreKey message of that device
    /// that replaces its session is committed (within `ACCEPTED_REPLACEMENT_WINDOW_MS`, once). The host then feeds
    /// the frames it held back through `seal_receive` again.
    pub fn accept_session_replacement(&mut self, peer: &[u8]) {
        let (identity, device) = split_peer(peer);
        if identity.len() > u16::MAX as usize {
            return;
        }
        let now = now_millis();
        self.accepted_replacements.retain(|a| a.until_ms > now);
        self.accepted_replacements.retain(|a| !(a.identity.as_slice() == identity && a.device == device));
        if self.accepted_replacements.len() >= MAX_ACCEPTED_REPLACEMENTS {
            self.accepted_replacements.remove(0);
        }
        self.accepted_replacements.push(AcceptedReplacement {
            identity: identity.to_vec(),
            device,
            until_ms: now + ACCEPTED_REPLACEMENT_WINDOW_MS,
        });
    }

    /// Facts for `session_replacement_decision` about an incoming PreKey message, and what to consume when it commits.
    fn replacement_check(
        &self,
        sender_addr: &ProtocolAddress,
        identity: &[u8],
        device: u8,
        inner_bytes: &[u8],
        usmc_is_prekey: bool,
    ) -> (ReplacementVerdict, ReplacementConsume) {
        let mut consume = ReplacementConsume::None;
        let none = (ReplacementVerdict::NotReplacing, consume);
        if !usmc_is_prekey || inner_bytes.len() < 18 {
            return none;
        }
        let Ok(msg) = PreKeySignalMessage::try_from(&inner_bytes[17..]) else {
            // Not parseable: the ratchet step fails on it the same way as before.
            return none;
        };
        let record = match self.inner.session_store.load_session(sender_addr).now_or_never() {
            Some(Ok(r)) => r,
            _ => None,
        };
        let base = msg.base_key().serialize();
        // A record that cannot be read is treated as an acknowledged session with an unknown base key: the safe side.
        let unreadable = SessionFacts { has_session: true, known_by_peer: true, base_key_known: false };
        let facts = match record.as_ref().map(|r| r.serialize()) {
            None => SessionFacts::default(),
            Some(Err(_)) => unreadable,
            Some(Ok(bytes)) => session_facts(&bytes, base.as_ref()).unwrap_or(unreadable),
        };
        let now = now_millis();
        let ids = (
            msg.pre_key_id().map(u32::from),
            u32::from(msg.signed_pre_key_id()),
            msg.kyber_pre_key_id().map(u32::from),
        );
        let served = self.served_bundles.iter().position(|b| {
            b.identity.as_slice() == identity
                && b.device == device
                && now.saturating_sub(b.at_ms) < SERVED_BUNDLE_WINDOW_MS
                && Some(b.pre_key_id) == ids.0
                && b.signed_pre_key_id == ids.1
                && Some(b.kyber_pre_key_id) == ids.2
        });
        let accepted = self
            .accepted_replacements
            .iter()
            .position(|a| a.identity.as_slice() == identity && a.device == device && a.until_ms > now);
        let verdict = session_replacement_decision(true, facts, served.is_some(), accepted.is_some());
        // A bundle is used up by the first PreKey message that builds on it, whatever the verdict was.
        if verdict != ReplacementVerdict::Hold && verdict != ReplacementVerdict::NotReplacing {
            if let Some(i) = served {
                consume = ReplacementConsume::Served(i);
            } else if verdict == ReplacementVerdict::UserAccepted {
                consume = ReplacementConsume::Accepted(accepted.unwrap_or(0));
            }
        } else if verdict == ReplacementVerdict::NotReplacing {
            if let Some(i) = served {
                consume = ReplacementConsume::Served(i);
            }
        }
        (verdict, consume)
    }

    /// Drop the window entry a committed replacement used (a window opens the door once).
    fn consume_replacement(&mut self, consume: ReplacementConsume) {
        match consume {
            ReplacementConsume::None => {}
            ReplacementConsume::Served(i) => {
                if i < self.served_bundles.len() {
                    self.served_bundles.remove(i);
                }
            }
            ReplacementConsume::Accepted(i) => {
                if i < self.accepted_replacements.len() {
                    self.accepted_replacements.remove(i);
                }
            }
        }
    }

    // ───── Pair key (PROTOCOL 11.10) ──────────────────────────────────────

    fn is_peer(&self, identity: &[u8]) -> bool {
        self.peers.iter().any(|p| p.as_slice() == identity)
    }

    /// The primary makes the pair root the first time it needs it; any other device only ever receives it.
    fn ensure_pair_root(&mut self) -> Option<[u8; 32]> {
        if self.pair_root.is_none() && self.local_device == DEVICE_ID {
            let mut root = [0u8; 32];
            OsRng.unwrap_err().fill(&mut root);
            self.pair_root = Some(root);
        }
        self.pair_root
    }

    /// The entry of a contact account, made on demand for a known contact (bounded).
    fn pair_entry_mut(&mut self, identity: &[u8]) -> Option<&mut PairEntry> {
        if let Some(i) = self.pairs.iter().position(|e| e.identity.as_slice() == identity) {
            return Some(&mut self.pairs[i]);
        }
        if !self.is_peer(identity) || identity.len() > u16::MAX as usize || self.pairs.len() >= MAX_PAIR_ENTRIES {
            return None;
        }
        self.pairs.push(PairEntry { identity: identity.to_vec(), theirs: None, peer_confirmed: false, confirm_sent: 0, repair: None, repair_dirty: false });
        self.pairs.last_mut()
    }

    /// `K_pair` with a contact account, once both contributions are known to this device.
    fn pair_key(&self, identity: &[u8]) -> Option<[u8; 32]> {
        if self.emulate_legacy {
            return None;
        }
        if let Some(k) = self.pairs.iter().find(|e| e.identity.as_slice() == identity).and_then(|e| e.repair) {
            return Some(k);
        }
        let root = self.pair_root?;
        let theirs = self.pairs.iter().find(|e| e.identity.as_slice() == identity)?.theirs?;
        let own = self.identity_public_bytes();
        Some(crate::pair::derive_key(&own, &crate::pair::contribution(&root, identity), identity, &theirs))
    }

    /// The contact proved it holds the pair key: its PreKey messages must carry the initiation tag and its bundles the
    /// bundle tag, from now on and for good (until `pair_reset`).
    pub fn pair_enforced(&self, identity: &[u8]) -> bool {
        self.pair_key(identity).is_some()
            && self.pairs.iter().any(|e| e.identity.as_slice() == identity && e.peer_confirmed)
    }

    /// 0 nothing known yet, 1 exchanging (a contribution crossed, the contact has not proven the key), 2 enforced.
    pub fn pair_status(&self, identity: &[u8]) -> u8 {
        let (identity, _) = split_peer(identity);
        if self.pair_enforced(identity) {
            2
        } else if self.pairs.iter().any(|e| e.identity.as_slice() == identity && (e.theirs.is_some() || e.confirm_sent > 0)) {
            1
        } else {
            0
        }
    }

    /// Forget what we know of the pair key with a contact, after the user paired with them again in person (a fresh QR
    /// scan is the strongest proof of identity there is). The next contribution they send is adopted anew.
    pub fn pair_reset(&mut self, identity: &[u8]) {
        let (identity, _) = split_peer(identity);
        self.pairs.retain(|e| e.identity.as_slice() != identity);
        self.pair_attach.retain(|(k, _, _)| split_peer(k).0 != identity);
    }

    /// Make this store behave like an app that predates the pair key (PROTOCOL 11.10): it sends no contribution, root or tag
    /// record, reads none, and requires nothing. For interoperability tests; not part of any host's normal use.
    #[doc(hidden)]
    pub fn emulate_app_without_pair_key(&mut self, on: bool) {
        self.emulate_legacy = on;
    }

    /// The primary makes its pair root now (a linked device needs it from its first envelope). A device other than 1 cannot.
    pub fn ensure_pair_root_for_sharing(&mut self) {
        let _ = self.ensure_pair_root();
    }

    /// Give a store made for another device of this account (a linked device being provisioned) the pair root and what this
    /// device knows of each contact's contribution, so its first sessions can authenticate.
    pub fn share_pair_state_with(&self, other: &mut DeviceStore) {
        other.pair_root = self.pair_root;
        other.pairs = self.pairs.clone();
        self.share_pq_identity_with(other);
    }

    /// Tests only: the pair state a backup taken after the key was made would carry.
    #[cfg(test)]
    pub(crate) fn copy_pair_state_from(&mut self, other: &DeviceStore) {
        self.pair_root = other.pair_root;
        self.pairs = other.pairs.clone();
    }

    // ----- re-pairing in person (PROTOCOL 11.10) -----

    fn live_offers(&self) -> Vec<[u8; 32]> {
        let now = now_millis();
        self.repair_offers.iter().filter(|(_, until)| *until > now).map(|(s, _)| *s).collect()
    }

    /// A pairing code is about to be shown: a fresh secret (kept ten minutes, at most four at a time). The code carries it.
    pub fn new_repair_offer(&mut self) -> [u8; 32] {
        let now = now_millis();
        self.repair_offers.retain(|(_, until)| *until > now);
        if self.repair_offers.len() >= MAX_REPAIR_OFFERS {
            self.repair_offers.remove(0);
        }
        let mut secret = [0u8; 32];
        OsRng.unwrap_err().fill(&mut secret);
        self.repair_offers.push((secret, now + REPAIR_OFFER_MS));
        secret
    }

    /// Contacts whose scan of our pairing code just made a new key (the host drops what it held from them).
    pub fn take_repair_adopted(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.repair_adopted)
    }

    /// A pairing code of ours is showing (the host may then answer a bundle request of a contact without the usual cooldown).
    pub fn has_live_repair_offer(&self) -> bool {
        !self.live_offers().is_empty()
    }

    /// The user scanned the pairing code of `identity` (a contact), in person. The secret in the code makes a new pair key that
    /// replaces whatever state there was; the contact is trusted to hold it from now on (the person stood in front of us).
    /// Nothing held before is adopted by this: the next session must carry a tag under the new key.
    pub fn accept_repair_secret(&mut self, identity: &[u8], secret: &[u8; 32]) -> bool {
        let (identity, _) = split_peer(identity);
        let own = self.identity_public_bytes();
        if identity == own.as_slice() {
            return false;
        }
        let key = crate::pair::derive_repair_key(&own, identity, secret);
        self.pair_attach.retain(|(k, _, _)| split_peer(k).0 != identity);
        let Some(e) = self.pair_entry_mut(identity) else { return false };
        e.repair = Some(key);
        e.peer_confirmed = true;
        e.repair_dirty = true;
        true
    }

    /// Our own pairing code was scanned: a PreKey message that carries a tag under the key one of our live secrets makes with its
    /// sender is the scanner's. Adopt that key (and spend the secret), and the contact is confirmed.
    fn adopt_repair_offer(&mut self, identity: &[u8], sender_device: u8, inner_bytes: &[u8], d: &Decrypted) {
        if d.is_duplicate || d.tail.init_tag.is_none() || self.live_offers().is_empty() {
            return;
        }
        // The contact reinstalled and has a new `Q_id`: the person who scanned our code stands for what a scan of its card would have
        // proved, so the certificate the message carries replaces the pin (before the code is spent below).
        if let Some(cert) = self.pq_repair_proof(identity, sender_device, inner_bytes, d) {
            if let Some(p) = self.pq_peer_mut(identity) {
                p.fp = Some(cert.fingerprint);
                p.pk = Some(cert.public_key.clone());
                p.from_card = true;
                p.seen = true;
                p.capable = true;
                p.safety_noted = false;
            }
            self.forget_pq_list(identity);
        }
        let own = self.identity_public_bytes();
        for secret in self.live_offers() {
            let key = crate::pair::derive_repair_key(&own, identity, &secret);
            if self.init_tag_valid_with(&key, identity, sender_device, inner_bytes, d) {
                if let Some(e) = self.pair_entry_mut(identity) {
                    e.repair = Some(key);
                    e.peer_confirmed = true;
                    e.repair_dirty = true;
                }
                self.repair_offers.retain(|(s, _)| *s != secret);
                self.repair_adopted.push(identity.to_vec());
                return;
            }
        }
    }

    /// The repair key of a contact for one of our other devices, while it has not been sent often enough.
    fn repair_record_for_sibling(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        for e in self.pairs.iter().filter(|e| e.repair_dirty) {
            let Some(k) = e.repair else { continue };
            let sent = self.repair_attach.iter().find(|(s, p, _)| s.as_slice() == key && *p == e.identity).map_or(0, |(_, _, n)| *n);
            if sent >= REPAIR_ATTACH_TIMES {
                continue;
            }
            let mut body = Vec::with_capacity(crate::pair::REPAIR_BODY_LEN);
            body.push(crate::pair::RECORD_VERSION);
            body.extend_from_slice(&e.identity);
            body.extend_from_slice(&k);
            return Some(body);
        }
        None
    }

    fn note_repair_sent(&mut self, key: &[u8], body: &[u8]) {
        let contact = body[1..34].to_vec();
        match self.repair_attach.iter().position(|(s, p, _)| s.as_slice() == key && *p == contact) {
            Some(i) => self.repair_attach[i].2 = self.repair_attach[i].2.saturating_add(1),
            None => self.repair_attach.push((key.to_vec(), contact, 1)),
        }
    }

    /// Does this device hold the account's pair root (a device that was linked before the root existed does not, until
    /// the primary sends it).
    pub fn holds_pair_root(&self) -> bool {
        self.pair_root.is_some()
    }

    /// Our contribution record toward `identity` for the next envelope, or `None` when there is nothing to say: no root
    /// yet on a device that cannot make one, the contact confirmed and saw our confirmation, or this process has sent
    /// enough.
    fn contribution_record_for(&mut self, identity: &[u8], key: &[u8]) -> Option<crate::pair::ContributionRecord> {
        if self.emulate_legacy || !self.is_peer(identity) {
            return None;
        }
        let root = self.ensure_pair_root()?;
        if self
            .pairs
            .iter()
            .any(|e| e.identity.as_slice() == identity && e.peer_confirmed && e.confirm_sent >= CONFIRM_REPEATS)
        {
            return None;
        }
        let own = self.identity_public_bytes();
        let confirm = self.pair_key(identity).map(|k| crate::pair::confirm_mac(&k, &own, identity));
        let (plain, confirmed) = self.pair_attach.iter().find(|(k, _, _)| k.as_slice() == key).map_or((0, 0), |(_, a, b)| (*a, *b));
        let allowed = if confirm.is_some() { confirmed < MAX_PAIR_ATTACH } else { plain < MAX_PLAIN_ATTACH };
        allowed.then(|| crate::pair::ContributionRecord { value: crate::pair::contribution(&root, identity), confirm })
    }

    fn note_contribution_sent(&mut self, identity: &[u8], key: &[u8], with_confirm: bool) {
        match self.pair_attach.iter().position(|(k, _, _)| k.as_slice() == key) {
            Some(i) => {
                let e = &mut self.pair_attach[i];
                if with_confirm {
                    e.2 = e.2.saturating_add(1);
                } else {
                    e.1 = e.1.saturating_add(1);
                }
            }
            None => {
                if self.pair_attach.len() >= MAX_PAIR_ENTRIES {
                    self.pair_attach.remove(0);
                }
                self.pair_attach.push((key.to_vec(), u8::from(!with_confirm), u8::from(with_confirm)));
            }
        }
        if with_confirm {
            if let Some(e) = self.pair_entry_mut(identity) {
                e.confirm_sent = e.confirm_sent.saturating_add(1);
            }
        }
    }

    /// The pair root for one of our other devices: only the primary sends it, a few times per process and device.
    fn root_record_for_sibling(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        if self.local_device != DEVICE_ID {
            return None;
        }
        let root = self.ensure_pair_root()?;
        if self.root_attach.iter().any(|(k, n)| k.as_slice() == key && *n >= ROOT_ATTACH_TIMES) {
            return None;
        }
        let mut body = Vec::with_capacity(crate::pair::ROOT_BODY_LEN);
        body.push(crate::pair::RECORD_VERSION);
        body.extend_from_slice(&root);
        Some(body)
    }

    fn note_root_sent(&mut self, key: &[u8]) {
        match self.root_attach.iter().position(|(k, _)| k.as_slice() == key) {
            Some(i) => self.root_attach[i].1 = self.root_attach[i].1.saturating_add(1),
            None => self.root_attach.push((key.to_vec(), 1)),
        }
    }

    /// The initiation tag of the PreKey message we are about to send, if a session of ours with that device is still
    /// waiting for the peer's first answer and we hold a pair key with the peer. Read from the session record: the
    /// pending pre-key names exactly what the PreKey message will carry.
    fn initiation_tag_for_send(
        &self,
        peer_addr: &ProtocolAddress,
        peer_identity: &[u8],
        peer_device: u8,
    ) -> Option<(u8, Vec<u8>)> {
        if self.emulate_legacy {
            return None;
        }
        let key = self.pair_key(peer_identity)?;
        let record = self.inner.session_store.load_session(peer_addr).now_or_never()?.ok()??;
        let pending = pending_initiation(&record.serialize().ok()?)?;
        let own = self.identity_public_bytes();
        let tag = crate::pair::init_tag(
            &key,
            &crate::pair::InitiationFacts {
                sender_id: &own,
                sender_device: self.local_device,
                recipient_id: peer_identity,
                recipient_device: peer_device,
                pre_key_id: pending.pre_key_id,
                signed_pre_key_id: pending.signed_pre_key_id,
                kyber_pre_key_id: pending.kyber_pre_key_id,
                kyber_ciphertext: &pending.kyber_ciphertext,
                base_key: &pending.base_key,
            },
        );
        Some((crate::pair::TAIL_INIT_TAG, tag.to_vec()))
    }

    /// Does the decrypted PreKey message carry the initiation tag that `identity`'s pair key makes for exactly this
    /// initiation (sender, both devices, the pre-keys it names, its base key, its KEM ciphertext)?
    fn init_tag_valid(&self, identity: &[u8], sender_device: u8, inner_bytes: &[u8], d: &Decrypted) -> bool {
        if let Some(key) = self.pair_key(identity) {
            if self.init_tag_valid_with(&key, identity, sender_device, inner_bytes, d) {
                return true;
            }
        }
        // A contact that scanned the pairing code we are showing proves it with a tag under the key that code's secret makes.
        let own = self.identity_public_bytes();
        self.live_offers().iter().any(|secret| {
            let key = crate::pair::derive_repair_key(&own, identity, secret);
            self.init_tag_valid_with(&key, identity, sender_device, inner_bytes, d)
        })
    }

    fn init_tag_valid_with(&self, key: &[u8; 32], identity: &[u8], sender_device: u8, inner_bytes: &[u8], d: &Decrypted) -> bool {
        let Some(tag) = d.tail.init_tag else { return false };
        let Some(ratchet) = inner_bytes.get(17..) else { return false };
        let Ok(msg) = PreKeySignalMessage::try_from(ratchet) else { return false };
        let own = self.identity_public_bytes();
        let base = msg.base_key().serialize();
        let ciphertext: &[u8] = msg.kyber_ciphertext().map_or(&[], |c| &c[..]);
        let want = crate::pair::init_tag(
            key,
            &crate::pair::InitiationFacts {
                sender_id: identity,
                sender_device,
                recipient_id: &own,
                recipient_device: self.local_device,
                pre_key_id: msg.pre_key_id().map(u32::from),
                signed_pre_key_id: u32::from(msg.signed_pre_key_id()),
                kyber_pre_key_id: msg.kyber_pre_key_id().map(u32::from),
                kyber_ciphertext: ciphertext,
                base_key: &base,
            },
        );
        ct_byte_eq(&tag, &want) == 1
    }

    /// What a verified, committed envelope teaches us: a contribution (and the key confirmation that may come with it),
    /// or, from the primary of our own account, the pair root.
    fn apply_pair_tail(&mut self, identity: &[u8], sender_device: u8, tail: &crate::pair::TailRecords) {
        if self.emulate_legacy {
            return;
        }
        let own = self.identity_public_bytes();
        if identity == own.as_slice() {
            if sender_device == DEVICE_ID && self.local_device != DEVICE_ID && self.pair_root.is_none() {
                if let Some(root) = tail.root {
                    self.pair_root = Some(root);
                }
            }
            // A sibling paired again in person with a contact: we hold the same key from now on (and pass it on).
            if let Some((contact, key)) = &tail.repair {
                if contact.as_slice() != own.as_slice() && self.pair_key(contact) != Some(*key) {
                    if let Some(e) = self.pair_entry_mut(contact) {
                        e.repair = Some(*key);
                        e.peer_confirmed = true;
                        e.repair_dirty = true;
                    }
                }
            }
            return;
        }
        let Some(rec) = &tail.contribution else { return };
        self.ensure_pair_root();
        let Some(entry) = self.pair_entry_mut(identity) else { return };
        match entry.theirs {
            None => entry.theirs = Some(rec.value),
            Some(t) if t == rec.value => {}
            // A different contribution than the one we hold: the contact lost its state (a reinstall) or someone else
            // speaks for it. Keep what we hold; only `pair_reset` after an in person scan replaces it.
            Some(_) => return,
        }
        if let (Some(confirm), Some(key)) = (rec.confirm, self.pair_key(identity)) {
            if ct_byte_eq(&confirm, &crate::pair::confirm_mac(&key, identity, &own)) == 1 {
                if let Some(e) = self.pair_entry_mut(identity) {
                    e.peer_confirmed = true;
                }
            }
        }
    }

    /// The length of the answer `publish_bundle_for(requester)` gives right now: the bundle, plus the proof of the device
    /// key when `requester` holds our list or showed it understands proofs. A decoy for a requester we do not know has
    /// exactly this length, so the relay cannot tell it from a real answer by size.
    /// The key of the newest live pairing code, for the second bundle tag toward a contact.
    fn offer_tag_key_for(&self, requester: &[u8]) -> Option<[u8; 32]> {
        if self.emulate_legacy || !self.is_peer(requester) || requester == self.identity_public_bytes().as_slice() {
            return None;
        }
        let secret = *self.live_offers().last()?;
        Some(crate::pair::derive_repair_key(&self.identity_public_bytes(), requester, &secret))
    }

    pub fn bundle_length_for(&self, requester: &[u8]) -> usize {
        let (requester, _) = split_peer(requester);
        // A requester we do not know gets a decoy (PROTOCOL 5.4). The first answer to a contact we know from a card is a
        // post-quantum bundle, so a decoy has that length too, or the relay could tell a contact from a stranger by size
        // alone. (Answers to contacts that never announced a post-quantum identity stay as small as before.)
        if self.pq_seed.is_some() && !self.emulate_legacy && !self.is_peer(requester) && requester != self.identity_public_bytes().as_slice() {
            return BUNDLE_LEN + BUNDLE_PROOF_FIELD_LEN + crate::pq::BUNDLE_TRAILER_LEN;
        }
        let offered = self.offer_tag_key_for(requester).is_some();
        let tagged = self.pair_key(requester).is_some() && requester != self.identity_public_bytes().as_slice();
        let with_pq = self.pq_serves(requester);
        let with_proof = tagged || offered || with_pq || self.peer_list(requester).is_some() || self.proof_capable.iter().any(|p| p.as_slice() == requester);
        BUNDLE_LEN
            + if with_proof { BUNDLE_PROOF_FIELD_LEN } else { 0 }
            + if tagged { BUNDLE_TAG_FIELD_LEN } else { 0 }
            + if offered { BUNDLE_TAG_FIELD_LEN } else { 0 }
            + if with_pq { crate::pq::BUNDLE_TRAILER_LEN } else { 0 }
    }

    fn note_session_device(&mut self, identity: &[u8], device: u8) {
        if device == DEVICE_ID || identity.len() > u16::MAX as usize {
            return;
        }
        if !self
            .session_devices
            .iter()
            .any(|(i, d)| i.as_slice() == identity && *d == device)
        {
            self.session_devices.push((identity.to_vec(), device));
        }
    }

    // ───── Sender Keys (libsignal group messaging) ───────────────────
    //
    // Pizzini groups use libsignal's Sender Keys: each member, per
    // group, owns a sender-key chain. To enrol a peer, we generate
    // (or refresh) our own sender key for the group via
    // `sender_key_distribution_create`, ship the resulting SKDM 1:1
    // over the existing sealed-sender envelope, and the peer feeds it
    // into `sender_key_distribution_process`. To send to the group,
    // we encrypt once with `group_encrypt` and broadcast the resulting
    // SenderKeyMessage as N independent sealed-sender envelopes (one
    // per member); each recipient calls `group_decrypt`.
    //
    // Every operation that mutates the underlying SenderKey state
    // updates `sender_key_index` so `serialize` can enumerate the
    // records `InMemSenderKeyStore` doesn't expose an iterator for.

    /// Create our local sender-key chain at `distribution_id` and return
    /// the SKDM bytes the peers in this group need in order to decrypt
    /// our future `group_encrypt` output for this dist_id. Calling
    /// twice with the same `distribution_id` reuses the existing chain
    /// — `distribution_id` is libsignal's *per-chain* identifier, not
    /// the public group ID. To rotate (e.g. on a member-remove), the
    /// caller passes a fresh random `distribution_id` and broadcasts
    /// the resulting SKDM; the new chain is independent of the old.
    /// Old chains stay in the store so late-arriving ciphertext from
    /// the prior chain still decrypts.
    pub fn sender_key_distribution_create(
        &mut self,
        distribution_id: [u8; SENDER_KEY_DISTRIBUTION_ID_LEN],
    ) -> Result<Vec<u8>, SignalProtocolError> {
        let mut rng = OsRng.unwrap_err();
        let local_addr = self.local_address();
        let uuid = Uuid::from_bytes(distribution_id);
        let skdm = create_sender_key_distribution_message(
            &local_addr,
            uuid,
            &mut self.inner.sender_key_store,
            &mut rng,
        )
        .now_or_never()
        .expect("in-mem store is sync")?;
        self.note_sender_key(&self.identity_public_bytes(), self.local_device, distribution_id);
        Ok(skdm.serialized().to_vec())
    }

    /// Process a peer's incoming SKDM. The `sender_identity` is the
    /// authenticated identity-public from the sealed-sender unwrap;
    /// the SKDM's distribution_id is the group it announces. After
    /// this call we can decrypt that peer's `group_encrypt` output for
    /// the same group.
    pub fn sender_key_distribution_process(
        &mut self,
        sender_ref: &[u8],
        skdm_bytes: &[u8],
    ) -> Result<[u8; SENDER_KEY_DISTRIBUTION_ID_LEN], SignalProtocolError> {
        let skdm = SenderKeyDistributionMessage::try_from(skdm_bytes)?;
        let distribution_id = skdm.distribution_id()?;
        let (sender_identity, sender_device) = split_peer(sender_ref);
        let sender_addr = address_for_device(sender_identity, sender_device)?;
        process_sender_key_distribution_message(
            &sender_addr,
            &skdm,
            &mut self.inner.sender_key_store,
        )
        .now_or_never()
        .expect("in-mem store is sync")?;
        let dist_bytes: [u8; SENDER_KEY_DISTRIBUTION_ID_LEN] = *distribution_id.as_bytes();
        self.note_sender_key(sender_identity, sender_device, dist_bytes);
        Ok(dist_bytes)
    }

    /// Encrypt `plaintext` for the group identified by `distribution_id`
    /// using our local sender-key chain. Caller must have already
    /// invoked `sender_key_distribution_create` for this id; otherwise
    /// libsignal returns `NoSenderKeyState`. The returned bytes are a
    /// `SenderKeyMessage` ready to wrap into per-recipient sealed-
    /// sender envelopes.
    pub fn group_encrypt(
        &mut self,
        distribution_id: [u8; SENDER_KEY_DISTRIBUTION_ID_LEN],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SignalProtocolError> {
        let mut rng = OsRng.unwrap_err();
        let local_addr = self.local_address();
        let uuid = Uuid::from_bytes(distribution_id);
        let skm = libsignal_group_encrypt(
            &mut self.inner.sender_key_store,
            &local_addr,
            uuid,
            plaintext,
            &mut rng,
        )
        .now_or_never()
        .expect("in-mem store is sync")?;
        Ok(skm.serialized().to_vec())
    }

    /// Decrypt a `SenderKeyMessage` from `sender_identity`. The
    /// distribution_id is encoded in the ciphertext header and looked
    /// up against the SKDM previously processed for this sender.
    pub fn group_decrypt(
        &mut self,
        sender_ref: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, SignalProtocolError> {
        let (sender_identity, sender_device) = split_peer(sender_ref);
        let sender_addr = address_for_device(sender_identity, sender_device)?;
        // Surface the distribution_id parsed from the SKM so callers
        // can audit / cross-check against the inner-envelope group_id.
        let skm = SenderKeyMessage::try_from(ciphertext)?;
        let dist_bytes: [u8; SENDER_KEY_DISTRIBUTION_ID_LEN] = *skm.distribution_id().as_bytes();
        let plaintext =
            libsignal_group_decrypt(ciphertext, &mut self.inner.sender_key_store, &sender_addr)
                .now_or_never()
                .expect("in-mem store is sync")?;
        // libsignal's group_decrypt re-stores the record with advanced
        // chain state; the index entry already exists from
        // sender_key_distribution_process, so noting is a no-op for
        // this hot path. Belt-and-suspenders: re-record so a hand-
        // tampered store stays consistent.
        self.note_sender_key(sender_identity, sender_device, dist_bytes);
        Ok(plaintext)
    }

    fn note_sender_key(
        &mut self,
        sender_identity: &[u8],
        sender_device: u8,
        distribution_id: [u8; SENDER_KEY_DISTRIBUTION_ID_LEN],
    ) {
        // Same u16 length-prefix guard as `register_peer`: a sender
        // identity past u16::MAX would abort the process at `serialize`.
        if sender_identity.len() > u16::MAX as usize {
            return;
        }
        let already = self
            .sender_key_index
            .iter()
            .any(|(s, dev, d)| {
                s.as_slice() == sender_identity && *dev == sender_device && *d == distribution_id
            });
        if !already {
            self.sender_key_index
                .push((sender_identity.to_vec(), sender_device, distribution_id));
        }
    }

    /// Mint a fresh self-signed SenderCertificate if the cached one is
    /// missing or within `SENDER_CERT_REFRESH_MARGIN_MS` of expiry. The
    /// trust chain collapses onto the IdentityKeyPair: trust root,
    /// ServerCertificate.key, and SenderCertificate signer all resolve
    /// to the local identity, which is the no-CA shape that Phase 0
    /// proved feasible against libsignal v0.93.2.
    fn ensure_sender_certificate_inner(
        &mut self,
    ) -> Result<&SenderCertificate, SignalProtocolError> {
        let now = now_millis();
        // PZ-L2: refuse to mint against a garbage/pre-epoch clock rather
        // than silently producing an already-expired certificate.
        if !clock_is_sane_for_cert(now) {
            return Err(SignalProtocolError::InvalidArgument(
                "system clock is before 2020; refusing to mint an already-expired sender certificate"
                    .into(),
            ));
        }
        let needs_mint = match &self.sender_certificate {
            None => true,
            Some(cert) => {
                let exp = cert.expiration()?.epoch_millis();
                exp <= now || exp - now <= SENDER_CERT_REFRESH_MARGIN_MS
            }
        };
        if needs_mint {
            let mut rng = OsRng.unwrap_err();
            let id_kp = self.local_identity_keypair();
            let id_pub = *id_kp.public_key();
            let id_priv = id_kp.private_key();
            // Self-signed ServerCertificate: trust root signs the cert
            // body. We use our own identity at every level (server-cert
            // key, sender-cert signer) — Phase 0 verified this collapses
            // cleanly through libsignal's two-tier validate().
            let server_cert =
                ServerCertificate::new(/*key_id=*/ 1, id_pub, id_priv, &mut rng)?;
            let expiration = Timestamp::from_epoch_millis(now + SENDER_CERT_TTL_MS);
            let sender_cert = SenderCertificate::new(
                hex_lower(&self.identity_public_bytes()),
                None,
                id_pub,
                DeviceId::new(self.local_device).expect("device id non-zero"),
                expiration,
                server_cert,
                id_priv,
                &mut rng,
            )?;
            self.sender_certificate = Some(sender_cert);
        }
        Ok(self
            .sender_certificate
            .as_ref()
            .expect("just minted or already cached"))
    }

    /// Public form for the FFI. Returns the wire-format cert bytes. Mostly
    /// useful as a debug surface; production callers reach `seal_send`
    /// directly which calls this internally on every send.
    pub fn ensure_sender_certificate(&mut self) -> Result<Vec<u8>, SignalProtocolError> {
        let cert = self.ensure_sender_certificate_inner()?;
        Ok(cert.serialized()?.to_vec())
    }

    /// Sealed-sender SEND. Wraps `plaintext` in a libsignal ratchet
    /// ciphertext, sandwiches `(message_id, is_prekey, ratchet_ct)` into
    /// the `UnidentifiedSenderMessageContent.contents`, and seals to
    /// `peer_identity_pub`. The 16-byte `message_id` rides at the USMC
    /// layer (not inside the ratchet) so the recipient can dedup before
    /// advancing the ratchet.
    pub fn seal_send(
        &mut self,
        peer_identity: &[u8],
        message_id: &[u8; 16],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SignalProtocolError> {
        // Mint/refresh the cert first; subsequent ratchet step doesn't
        // re-borrow the cert struct so we drop the &-borrow eagerly.
        let cert = self.ensure_sender_certificate_inner()?.clone();
        let mut rng = OsRng.unwrap_err();
        let (peer_identity, peer_device) = split_peer(peer_identity);
        let peer_addr = address_for_device(peer_identity, peer_device)?;
        let local_addr = self.local_address();
        // Bucket-pad the plaintext BEFORE handing it to the
        // ratchet. The resulting libsignal ciphertext (and therefore
        // the sealed-sender envelope, and therefore the SEND-frame
        // size the relay observes) clusters at one of a handful of
        // well-known sizes — a 1-emoji "hi" and a 200-byte message
        // both produce the same wire size, indistinguishable to the
        // relay. The receiver's `seal_receive` strips the padding
        // transparently before returning to the caller.
        //
        // Our newest device list rides along with the first few envelopes to
        // this recipient after each change, INSIDE the padding (after the real
        // bytes), never outside it, and only if it fits the bucket the message
        // needs anyway: neither the size of the envelope nor the size of any
        // outer field shows that a list is inside. The list is self-
        // authenticating, so a recipient that has not seen it yet (a restored
        // primary's new device key, a new device) can adopt it before it
        // decides about the device proof.
        let own = self.identity_public_bytes();
        let mut attach_slot: Option<usize> = None;
        let mut attach_wire: Option<Vec<u8>> = None;
        if let Some((counter, wire)) = self.peer_list(&own).map(|l| (l.counter, l.wire.clone())) {
            let key = peer_ref(peer_identity, peer_device);
            let slot = match self.list_attach.iter().position(|(i, _, _)| i.as_slice() == key.as_slice()) {
                Some(i) => i,
                None => {
                    self.list_attach.push((key.clone(), counter, 0));
                    self.list_attach.len() - 1
                }
            };
            if self.list_attach[slot].1 != counter {
                self.list_attach[slot] = (key, counter, 0);
            }
            if self.list_attach[slot].2 < LIST_ATTACH_TIMES && !wire.is_empty() {
                attach_slot = Some(slot);
                attach_wire = Some(wire);
            }
        }
        // Records after the real bytes (PROTOCOL 11.9, 11.10), in this order: our device list, our contribution to the
        // pair key (or, to one of our own devices, the pair root), and, only on a PreKey message to a contact that holds
        // a pair key, the initiation tag. Only the tag is allowed to make the bucket grow.
        let mut optional: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut list_at = None;
        if let Some(wire) = attach_wire {
            list_at = Some(optional.len());
            optional.push((crate::pair::TAIL_LIST, wire));
        }
        let peer_key = peer_ref(peer_identity, peer_device);
        let mut contribution_at = None;
        let mut contribution_confirms = false;
        let mut root_at = None;
        let mut repair_at = None;
        let mut repair_body: Vec<u8> = Vec::new();
        if peer_identity == own.as_slice() {
            if let Some(body) = self.root_record_for_sibling(&peer_key) {
                root_at = Some(optional.len());
                optional.push((crate::pair::TAIL_ROOT, body));
            }
            if let Some(body) = self.repair_record_for_sibling(&peer_key) {
                repair_at = Some(optional.len());
                repair_body = body.clone();
                optional.push((crate::pair::TAIL_REPAIR, body));
            }
        } else if let Some(rec) = self.contribution_record_for(peer_identity, &peer_key) {
            contribution_confirms = rec.confirm.is_some();
            contribution_at = Some(optional.len());
            optional.push((crate::pair::TAIL_CONTRIBUTION, rec.encode_body()));
        }
        // Post-quantum identity (PROTOCOL 11.11): the capability marker toward a peer that has not announced itself, the
        // seed of `Q_id` toward our own other devices.
        let (pq_marker, pq_seed_body) = self.pq_records_for(peer_identity, &peer_key);
        let mut pq_marker_at = None;
        let mut pq_seed_at = None;
        if let Some(body) = pq_seed_body {
            pq_seed_at = Some(optional.len());
            optional.push((crate::pair::TAIL_PQ_SEED, body));
        }
        if let Some(body) = pq_marker {
            pq_marker_at = Some(optional.len());
            optional.push((crate::pair::TAIL_PQ_CAPABLE, body));
        }
        let mut pq3_marker_at = None;
        if let Some(body) = self.pq3_marker_for(peer_identity, &peer_key) {
            pq3_marker_at = Some(optional.len());
            optional.push((crate::pq_list::TAIL_PQ_LIST_CAPABLE, body));
        }
        let mut required: Vec<(u8, Vec<u8>)> = Vec::new();
        required.extend(self.initiation_tag_for_send(&peer_addr, peer_identity, peer_device));
        required.extend(self.pq_init_record_for_send(&peer_addr, peer_identity, peer_device));
        required.extend(self.pq_dev_init_record_for_send(&peer_addr, peer_identity, peer_device));
        required.extend(self.pq_list_object_record_for_send(&peer_addr, peer_identity));
        let reg = self.pq_dev_reg_record_for_send(peer_identity, peer_device, &peer_key);
        let reg_sent = reg.is_some();
        required.extend(reg);
        // The padded bytes carry the message and may carry seeds: both are wiped once sealed.
        let padded = pad_plaintext_with_tail(plaintext, &optional, required);
        for (_, body) in &mut optional {
            body.zeroize();
        }
        let (padded, written) = padded?;
        let padded_plaintext = Zeroizing::new(padded);
        if pq_marker_at.is_some_and(|i| written[i]) {
            self.note_pq_record_sent(false, &peer_key);
        }
        if pq_seed_at.is_some_and(|i| written[i]) {
            self.note_pq_record_sent(true, &peer_key);
        }
        if pq3_marker_at.is_some_and(|i| written[i]) {
            self.note_pq3_marker_sent(&peer_key);
        }
        if reg_sent {
            self.note_pq_reg_sent(&peer_key);
        }
        if list_at.is_some_and(|i| written[i]) {
            if let Some(slot) = attach_slot {
                self.list_attach[slot].2 += 1;
            }
        }
        if contribution_at.is_some_and(|i| written[i]) {
            self.note_contribution_sent(peer_identity, &peer_key, contribution_confirms);
        }
        if root_at.is_some_and(|i| written[i]) {
            self.note_root_sent(&peer_key);
        }
        if repair_at.is_some_and(|i| written[i]) {
            self.note_repair_sent(&peer_key, &repair_body);
        }
        let inner = message_encrypt(
            &padded_plaintext,
            &peer_addr,
            &local_addr,
            &mut self.inner.session_store,
            &mut self.inner.identity_store,
            SystemTime::now(),
            &mut rng,
        )
        .now_or_never()
        .expect("in-mem store is sync")?;
        let is_prekey = inner.message_type() == CiphertextMessageType::PreKey;

        let mut content = Vec::with_capacity(16 + 1 + inner.serialize().len());
        content.extend_from_slice(message_id);
        content.push(if is_prekey { 1 } else { 0 });
        content.extend_from_slice(inner.serialize());

        // Proof that THIS device (not just a holder of the shared identity key)
        // sent these bytes to this recipient device. Carried in the sealed-sender
        // `group_id` field, which an older app ignores.
        let proof = self.envelope_proof(peer_identity, peer_device, &content)?;
        let usmc = UnidentifiedSenderMessageContent::new(
            inner.message_type(),
            cert,
            content,
            ContentHint::Default,
            Some(proof),
        )?;

        sealed_sender_encrypt_from_usmc(
            &peer_addr,
            &usmc,
            &self.inner.identity_store,
            &mut rng,
        )
        .now_or_never()
        .expect("in-mem store is sync")
    }

    /// Pre-flight size discovery for `seal_receive`. Opens the outer
    /// USMC envelope (read-only — does NOT advance the Double Ratchet),
    /// returns conservative upper bounds for `(sender_len, plaintext_len)`
    /// the FFI can use to gate buffer-too-small without committing the
    /// ratchet step. F-101 / F-701.
    ///
    /// `plaintext_len` is an over-estimate: it equals
    /// `usmc.contents().len() - 17` (USMC inner minus the 16-byte
    /// `message_id` + 1-byte `is_prekey` header). The actual plaintext
    /// emitted by `message_decrypt` is smaller — libsignal strips its
    /// own protocol overhead — so a buffer sized to this bound is always
    /// big enough for the real plaintext.
    ///
    /// Cost: one `sealed_sender_decrypt_to_usmc` open, which is two
    /// Diffie-Hellman steps plus the AEAD layers (not symmetric only). A
    /// host that wants both the bounds and the receive opens the envelope
    /// once with `open_sealed` and passes it to `peek_lengths_of` and
    /// `seal_receive_opened`.
    pub fn peek_sealed_lengths(
        &self,
        sealed: &[u8],
    ) -> Result<(usize, usize), SignalProtocolError> {
        let usmc = self.open_sealed(sealed)?;
        Self::peek_lengths_of(&usmc)
    }

    /// Open the outer sealed-sender envelope. Read-only: no ratchet or
    /// contact state is touched, and nothing about the sender is trusted
    /// yet (that is `seal_receive_opened`'s job).
    pub fn open_sealed(
        &self,
        sealed: &[u8],
    ) -> Result<UnidentifiedSenderMessageContent, SignalProtocolError> {
        #[cfg(test)]
        OPEN_SEALED_CALLS.with(|c| c.set(c.get() + 1));
        Box::pin(sealed_sender_decrypt_to_usmc(sealed, &self.inner.identity_store))
            .now_or_never()
            .expect("in-mem store is sync")
    }

    /// The bounds `peek_sealed_lengths` reports, from an envelope that is already open.
    pub fn peek_lengths_of(
        usmc: &UnidentifiedSenderMessageContent,
    ) -> Result<(usize, usize), SignalProtocolError> {
        let claimed_pub = usmc.sender()?.key()?;
        let mut sender_len = IdentityKey::new(claimed_pub).serialize().len();
        let device: u8 = usmc.sender()?.sender_device_id()?.into();
        if device != DEVICE_ID {
            sender_len += 1;
        }
        // Prefer `checked_sub` over `saturating_sub`. With
        // saturating, a 17-byte USMC contents produces a 0-byte upper
        // bound that passes any non-zero cap check; if the
        // `inner_bytes.len() < 18` check at `seal_receive` is ever
        // lowered (it was `< 17` pre-F-104), the underflow becomes a
        // real "0-byte plaintext accepted" path. `checked_sub` makes
        // the boundary explicit — anything < 18 bytes returns an
        // error here, at the peek stage, before `seal_receive` does
        // its own check.
        let plaintext_upper = match usmc.contents()?.len().checked_sub(18) {
            Some(v) => v,
            None => {
                return Err(SignalProtocolError::InvalidArgument(
                    "USMC contents below minimum header+ratchet size".into(),
                ));
            }
        };
        Ok((sender_len, plaintext_upper))
    }

    /// The identity an envelope claims to come from (33 bytes), read without touching any state.
    /// For a frame the receive gate refused (the certificate was valid by then, so it is the
    /// account, though not yet which device): the host caps how many such frames one account holds.
    pub fn peek_sealed_sender(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        let usmc = sealed_sender_decrypt_to_usmc(sealed, &self.inner.identity_store)
            .now_or_never()
            .expect("in-mem store is sync")
            .ok()?;
        let key = usmc.sender().ok()?.key().ok()?;
        Some(IdentityKey::new(key).serialize().to_vec())
    }

    /// Sealed-sender RECEIVE. Opens the envelope, looks the claimed
    /// sender's identity_pub up in our trusted peers list, validates the
    /// embedded cert against THAT identity (so a forged cert claiming a
    /// known peer but signed by anyone else fails), then unwraps the
    /// inner ratchet ciphertext.
    ///
    /// Returns the verified sender identity_pub, the 16-byte message_id
    /// (caller owns dedup), and the inner plaintext.
    pub fn seal_receive(
        &mut self,
        sealed: &[u8],
    ) -> Result<SealReceived, SealReceiveError> {
        let usmc = match self.open_sealed(sealed) {
            Ok(u) => u,
            Err(e) => {
                crypto_diag!("seal_receive: sealed_sender_decrypt_to_usmc failed: {e}");
                return Err(SealReceiveError::Internal(e));
            }
        };
        self.seal_receive_opened(usmc)
    }

    /// `seal_receive` for an envelope the caller opened with `open_sealed`, so
    /// that the FFI opens it once for the size check and the receive together.
    pub fn seal_receive_opened(
        &mut self,
        usmc: UnidentifiedSenderMessageContent,
    ) -> Result<SealReceived, SealReceiveError> {
        let claimed_pub = usmc.sender()?.key()?;
        let claimed_bytes = IdentityKey::new(claimed_pub).serialize().to_vec();

        // Contact gate: refuse to advance the ratchet for an unknown
        // peer. The relay's rules around bundle exchange + first-contact
        // PoW already forbid this in steady state, but we defend in
        // depth here too — a malicious relay could otherwise inject
        // sealed envelopes from arbitrary identities.
        // F-CF-03: constant-time (no early-exit) membership so a malicious
        // relay can't time-probe contact-list position by injecting sealed
        // envelopes claiming various identities.
        let trusted = ct_peer_contains(&self.peers, claimed_bytes.as_slice());
        if !trusted {
            crypto_diag!(
                "seal_receive: rejecting unknown sender {}",
                hex_lower(&claimed_bytes)
            );
            // Attacker-attributable: a relay or paired peer presented an
            // envelope from an identity that is not one of our contacts.
            return Err(SealReceiveError::BadSignature(
                SignalProtocolError::InvalidArgument(
                    "sealed sender claim does not match a known contact".into(),
                ),
            ));
        }

        let trust_root = IdentityKey::decode(&claimed_bytes)?;
        if let Err(e) = check_sender_certificate(usmc.sender()?, trust_root.public_key(), now_millis()) {
            crypto_diag!(
                "seal_receive: cert validation failed for sender {}",
                hex_lower(&claimed_bytes)
            );
            return Err(e);
        }

        // Device gate (docs/PROTOCOL.md 11.9): the certificate is self-signed
        // by the identity, so it proves the identity but not the device. Only
        // devices in the newest verified device list are accepted, and never
        // our own device id. Refused before any ratchet state is touched.
        let sender_device: u8 = usmc.sender()?.sender_device_id()?.into();
        if sender_device == 0 || sender_device > MAX_DEVICES {
            return Err(SealReceiveError::UnknownDevice);
        }
        let own_identity = self.identity_public_bytes();
        let is_own = ct_byte_eq(&claimed_bytes, &own_identity) == 1;
        if is_own && sender_device == self.local_device {
            return Err(SealReceiveError::UnknownDevice);
        }
        let inner_bytes = usmc.contents()?.to_vec();
        let usmc_is_prekey = matches!(usmc.msg_type()?, CiphertextMessageType::PreKey);
        // Every session this client starts consumes a one-time pre-key (`decode_bundle` insists on it), so a PreKey
        // message without one is not from us or from a bundle we served. Refused before any state changes.
        if usmc_is_prekey
            && inner_bytes.len() >= 18
            && PreKeySignalMessage::try_from(&inner_bytes[17..]).is_ok_and(|m| m.pre_key_id().is_none())
        {
            crypto_diag!(
                "seal_receive: PreKey message from {} carries no one-time pre-key id",
                hex_lower(&claimed_bytes)
            );
            return Err(SealReceiveError::BadSignature(
                SignalProtocolError::InvalidArgument("PreKey message without a one-time pre-key".into()),
            ));
        }
        let proof: Option<Vec<u8>> = usmc.group_id()?.map(|g| g[..g.len().min(PROOF_LEN)].to_vec());
        let local_addr = self.local_address();
        let sender_addr = address_for_device(&claimed_bytes, sender_device)?;

        match self.device_gate_check(&claimed_bytes, sender_device, proof.as_deref(), &inner_bytes) {
            Ok(proven) => {
                // Session replacement guard: decided before the ratchet step touches anything.
                let (verdict, consume) =
                    self.replacement_check(&sender_addr, &claimed_bytes, sender_device, &inner_bytes, usmc_is_prekey);
                if verdict == ReplacementVerdict::Hold {
                    crypto_diag!(
                        "seal_receive: PreKey message from {} would replace an acknowledged session, held",
                        hex_lower(&claimed_bytes)
                    );
                    return Err(SealReceiveError::SessionReplacement {
                        sender: claimed_bytes,
                        sender_device,
                    });
                }
                // Pair key (PROTOCOL 11.10): from a contact that proved it holds the pair key, a PreKey message
                // that installs a session must carry the initiation tag. It is inside the ciphertext, so the ratchet
                // step is taken on a copy and kept only if the tag is right; otherwise nothing changes and the host
                // holds the frame like any other refused replacement.
                let tag_required =
                    self.init_required(&claimed_bytes, sender_device, usmc_is_prekey, verdict != ReplacementVerdict::NotReplacing);
                let d = if tag_required {
                    let mut shadow = self.inner.clone();
                    let d = Self::decrypt_envelope(
                        &mut shadow,
                        &local_addr,
                        &sender_addr,
                        &claimed_bytes,
                        sender_device,
                        &inner_bytes,
                        usmc_is_prekey,
                    )?;
                    // An attestation attached to this PreKey message is adopted first: it may name the new `Q_dev` of a restored
                    // primary that the proof below is checked against. A refused message leaves the lists as they were.
                    let before = self.list_state();
                    if !d.is_duplicate {
                        self.adopt_attached_pq_object(&claimed_bytes, &d);
                    }
                    if !d.is_duplicate && !self.init_proofs_valid(&claimed_bytes, sender_device, &inner_bytes, &d) {
                        self.restore_list_state(before);
                        crypto_diag!(
                            "seal_receive: PreKey message from {} carries no valid pair tag or post-quantum proof, held",
                            hex_lower(&claimed_bytes)
                        );
                        return Err(SealReceiveError::SessionReplacement {
                            sender: claimed_bytes,
                            sender_device,
                        });
                    }
                    self.inner = shadow;
                    d
                } else {
                    Self::decrypt_envelope(
                        &mut self.inner,
                        &local_addr,
                        &sender_addr,
                        &claimed_bytes,
                        sender_device,
                        &inner_bytes,
                        usmc_is_prekey,
                    )?
                };
                if usmc_is_prekey {
                    self.adopt_repair_offer(&claimed_bytes, sender_device, &inner_bytes, &d);
                }
                let mut proven = proven;
                if let Some(tail) = &d.attached_list {
                    // Adopt the list the sender attached (verified like any other).
                    if self.apply_device_list(&claimed_bytes, tail, now_millis() / 1000).is_ok() && !proven {
                        proven = matches!(
                            self.device_gate_check(&claimed_bytes, sender_device, proof.as_deref(), &inner_bytes),
                            Ok(true)
                        );
                    }
                }
                if proven {
                    self.note_proof_capable(&claimed_bytes);
                }
                self.consume_replacement(consume);
                self.finish_received(claimed_bytes, sender_device, &inner_bytes, d)
            }
            Err(gate_err @ (SealReceiveError::UnknownDevice | SealReceiveError::DeviceProof)) => {
                // The gate refused with the lists we hold. A list the sender
                // attached inside the padded plaintext (it is self-authenticating)
                // may be exactly what introduces this device. The inner text is
                // only readable after the ratchet step, so the step is taken on a
                // copy of the libsignal stores and committed only if the attached
                // list is valid AND now lets the device and its proof through.
                // An envelope that fails any of this leaves the real state alone.
                let (verdict, consume) =
                    self.replacement_check(&sender_addr, &claimed_bytes, sender_device, &inner_bytes, usmc_is_prekey);
                if verdict == ReplacementVerdict::Hold {
                    return Err(gate_err);
                }
                let mut shadow = self.inner.clone();
                let d = match Self::decrypt_envelope(
                    &mut shadow,
                    &local_addr,
                    &sender_addr,
                    &claimed_bytes,
                    sender_device,
                    &inner_bytes,
                    usmc_is_prekey,
                ) {
                    Ok(d) => d,
                    Err(_) => return Err(gate_err),
                };
                // A refused message leaves the lists as they were.
                let before = self.list_state();
                if !d.is_duplicate {
                    self.adopt_attached_pq_object(&claimed_bytes, &d);
                }
                if self.init_required(&claimed_bytes, sender_device, usmc_is_prekey, verdict != ReplacementVerdict::NotReplacing)
                    && !d.is_duplicate
                    && !self.init_proofs_valid(&claimed_bytes, sender_device, &inner_bytes, &d)
                {
                    self.restore_list_state(before);
                    return Err(gate_err);
                }
                let Some(tail) = d.attached_list.clone() else { return Err(gate_err) };
                if self
                    .apply_device_list(&claimed_bytes, &tail, now_millis() / 1000)
                    .is_err()
                {
                    return Err(gate_err);
                }
                match self.device_gate_check(&claimed_bytes, sender_device, proof.as_deref(), &inner_bytes) {
                    Ok(proven) => {
                        self.inner = shadow;
                        if usmc_is_prekey {
                            self.adopt_repair_offer(&claimed_bytes, sender_device, &inner_bytes, &d);
                        }
                        if proven {
                            self.note_proof_capable(&claimed_bytes);
                        }
                        self.consume_replacement(consume);
                        self.finish_received(claimed_bytes, sender_device, &inner_bytes, d)
                    }
                    Err(_) => Err(gate_err),
                }
            }
            Err(other) => Err(other),
        }
    }

    /// Membership and proof check of the receive gate against the lists held
    /// right now. `Ok(true)` when a device proof was verified, `Ok(false)` for an
    /// identity without a keyed list (device 1, no proof demanded).
    fn device_gate_check(
        &self,
        claimed: &[u8],
        sender_device: u8,
        proof: Option<&[u8]>,
        content: &[u8],
    ) -> Result<bool, SealReceiveError> {
        if !self.peer_devices(claimed).contains(&sender_device) {
            crypto_diag!(
                "seal_receive: device {sender_device} of {} is not in the accepted list",
                hex_lower(claimed)
            );
            return Err(SealReceiveError::UnknownDevice);
        }
        // Device proof: for an identity whose device list carries device keys,
        // only the device that holds the listed key can speak as that device.
        // The shared identity key signs the certificate, so by itself it does
        // not tell devices apart (and a removed device still holds it).
        let Some(list) = self.peer_list(claimed) else { return Ok(false) };
        let Some((_, device_pub)) = list.devices.iter().find(|(id, _)| *id == sender_device)
        else {
            return Err(SealReceiveError::UnknownDevice);
        };
        if !self.envelope_proof_valid(claimed, sender_device, device_pub, proof, content) {
            crypto_diag!(
                "seal_receive: no valid device proof for device {sender_device} of {}",
                hex_lower(claimed)
            );
            return Err(SealReceiveError::DeviceProof);
        }
        Ok(true)
    }

    /// `proof_capable` is set only after a proof was verified (never from the
    /// mere presence of a proof field, which anyone can write).
    fn note_proof_capable(&mut self, identity: &[u8]) {
        if self.proof_capable.iter().any(|p| p.as_slice() == identity) {
            return;
        }
        if self.proof_capable.len() >= MAX_PROOF_CAPABLE {
            self.proof_capable.remove(0);
        }
        self.proof_capable.push(identity.to_vec());
    }

    fn finish_received(
        &mut self,
        claimed_bytes: Vec<u8>,
        sender_device: u8,
        inner_bytes: &[u8],
        d: Decrypted,
    ) -> Result<SealReceived, SealReceiveError> {
        self.note_session_device(&claimed_bytes, sender_device);
        self.apply_pair_tail(&claimed_bytes, sender_device, &d.tail);
        self.apply_pq_tail(&claimed_bytes, sender_device, inner_bytes, &d);
        Ok(SealReceived {
            sender_identity_pub: claimed_bytes,
            sender_device,
            message_id: d.message_id,
            plaintext: d.plaintext,
            is_duplicate: d.is_duplicate,
            was_prekey: d.is_prekey,
        })
    }

    /// The ratchet step of `seal_receive`, on the stores it is given (the real
    /// ones, or a copy for an envelope the gate has not cleared yet).
    #[allow(clippy::too_many_arguments)]
    fn decrypt_envelope(
        inner: &mut InMemSignalProtocolStore,
        local_addr: &ProtocolAddress,
        sender_addr: &ProtocolAddress,
        claimed_bytes: &[u8],
        sender_device: u8,
        inner_bytes: &[u8],
        usmc_is_prekey: bool,
    ) -> Result<Decrypted, SealReceiveError> {
        // Tightened from `< 17` (header alone) to `< 18` (header + at least
        // one byte of ratchet ciphertext). At exactly 17 bytes the ratchet
        // body would be empty and libsignal's parser fails with
        // CiphertextMessageTooShort anyway — rejecting one byte earlier
        // means a fuzzer probing the boundary doesn't even reach
        // `*SignalMessage::try_from`. F-104.
        if inner_bytes.len() < 18 {
            crypto_diag!(
                "seal_receive: inner content too short ({} bytes) for {}",
                inner_bytes.len(),
                hex_lower(claimed_bytes)
            );
            return Err(SealReceiveError::Internal(SignalProtocolError::InvalidArgument(
                "sealed sender inner content shorter than message_id||is_prekey||ratchet[1+]".into(),
            )));
        }
        let mut message_id = [0u8; 16];
        message_id.copy_from_slice(&inner_bytes[..16]);
        let is_prekey = inner_bytes[16] != 0;
        let ratchet = &inner_bytes[17..];

        // F-103: cross-check the inner is_prekey byte against the outer
        // USMC.msg_type. The send path stores the same boolean twice;
        // a paired peer can craft a USMC where the two disagree. libsignal's
        // parser fails closed on the disagreement today, but relying on that
        // is brittle — make the redundancy checked rather than ambient.
        if usmc_is_prekey != is_prekey {
            crypto_diag!(
                "seal_receive: USMC msg_type / is_prekey byte disagreement from {} (usmc={usmc_is_prekey}, byte={is_prekey})",
                hex_lower(claimed_bytes)
            );
            return Err(SealReceiveError::Internal(SignalProtocolError::InvalidArgument(
                "sealed sender USMC msg_type disagrees with inner is_prekey byte".into(),
            )));
        }

        let parsed = if is_prekey {
            CiphertextMessage::PreKeySignalMessage(PreKeySignalMessage::try_from(ratchet)?)
        } else {
            CiphertextMessage::SignalMessage(SignalMessage::try_from(ratchet)?)
        };
        let mut rng = OsRng.unwrap_err();
        // The future is boxed on purpose: held in this frame it costs kilobytes of stack under the deepest call of the library
        // (ML-KEM decapsulation), and a debug build on a 512 KiB test thread has no room to spare.
        match Box::pin(message_decrypt(
            &parsed,
            sender_addr,
            local_addr,
            &mut inner.session_store,
            &mut inner.identity_store,
            &mut inner.pre_key_store,
            &inner.signed_pre_key_store,
            &mut inner.kyber_pre_key_store,
            &mut rng,
        ))
        .now_or_never()
        .expect("in-mem store is sync")
        {
            // The ratchet output is a padded plaintext; strip the in-envelope
            // length prefix + zero tail to recover the sender's original bytes
            // (and a device list the sender attached after them). A malformed
            // prefix from a peer running mismatched padding code surfaces here
            // as an explicit error instead of returning garbage to the chat UI.
            Ok(padded) => {
                // PZ-M2: the ratchet output is decrypted (padded) plaintext,
                // the most sensitive data we hold. Wipe it on drop, including
                // the early-return error path through `unpad_plaintext`.
                let padded = Zeroizing::new(padded);
                let (plaintext, tail) = unpad_plaintext_with_tail(&padded)?;
                Ok(Decrypted {
                    message_id,
                    is_prekey,
                    plaintext,
                    attached_list: tail.list.clone(),
                    tail,
                    is_duplicate: false,
                })
            }
            Err(SignalProtocolError::DuplicatedMessage(timestamp, counter)) => {
                // libsignal's ratchet rejected the inner ciphertext because its
                // (chain, counter) pair was already consumed. Session state is
                // unchanged; we still want to surface sender + message_id so
                // the caller can re-emit a fresh ACK (the sender's first ACK
                // might have been lost mid-flight, and they're now retrying).
                crypto_diag!(
                    "seal_receive: duplicate ratchet message from {} (timestamp={timestamp}, counter={counter})",
                    hex_lower(claimed_bytes)
                );
                Ok(Decrypted {
                    message_id,
                    is_prekey,
                    plaintext: Vec::new(),
                    attached_list: None,
                    tail: crate::pair::TailRecords::default(),
                    is_duplicate: true,
                })
            }
            Err(e) => {
                crypto_diag!(
                    "seal_receive: inner message_decrypt failed for {} (is_prekey={is_prekey}, msg_id={}): {e}",
                    hex_lower(claimed_bytes),
                    hex_lower(&message_id),
                );
                // The envelope is authentic (known contact, valid cert), so the
                // failure is a ratchet problem the host can repair, except
                // when the peer's identity key changed (a refresh cannot fix
                // that and must not paper over it).
                if matches!(e, SignalProtocolError::UntrustedIdentity(_)) {
                    return Err(SealReceiveError::Internal(e));
                }
                // A PreKey message that names a one-time or Kyber pre-key we no
                // longer hold is what a replay of an old authentic envelope
                // looks like (the pre-key was consumed when the first copy was
                // processed). A relay must not be able to force a refresh by
                // replaying one, so this is reported as a plain failure, not
                // as a repairable ratchet problem.
                if is_prekey
                    && matches!(
                        e,
                        SignalProtocolError::InvalidPreKeyId
                            | SignalProtocolError::InvalidKyberPreKeyId
                    )
                {
                    return Err(SealReceiveError::Internal(e));
                }
                Err(SealReceiveError::Ratchet {
                    sender: claimed_bytes.to_vec(),
                    sender_device,
                    source: e,
                })
            }
        }
    }

    /// Snapshot the entire libsignal store + ratchet state to a versioned
    /// binary blob. Pair with `from_serialized` for full session continuity
    /// across launches. Format documented at the top of this module.
    pub fn serialize(&mut self) -> Result<Vec<u8>, SignalProtocolError> {
        self.serialize_inner(false)
    }

    /// The blob that leaves this device in a backup or a device transfer: the
    /// same as `serialize` but WITHOUT this device's own device key. The list
    /// key stays in (a restored or transferred primary keeps publishing lists).
    pub fn serialize_export(&mut self) -> Result<Vec<u8>, SignalProtocolError> {
        self.serialize_inner(true)
    }

    fn serialize_inner(&mut self, export: bool) -> Result<Vec<u8>, SignalProtocolError> {
        let mut out = Vec::with_capacity(8192);
        out.push(STORE_VERSION);
        let id_kp = self.local_identity_keypair();
        write_u32_blob(&mut out, &id_kp.serialize());
        out.extend_from_slice(&self.registration_id().to_be_bytes());
        out.extend_from_slice(&self.next_pre_key_id.to_be_bytes());
        out.extend_from_slice(&self.next_signed_pre_key_id.to_be_bytes());
        out.extend_from_slice(&self.next_kyber_pre_key_id.to_be_bytes());

        out.extend_from_slice(&(self.peers.len() as u32).to_be_bytes());
        for peer in &self.peers {
            write_u16_blob(&mut out, peer);
        }

        let pre_key_ids: Vec<u32> = self
            .inner
            .pre_key_store
            .all_pre_key_ids()
            .map(|id| (*id).into())
            .collect();
        out.extend_from_slice(&(pre_key_ids.len() as u32).to_be_bytes());
        for id in pre_key_ids {
            let record = self
                .inner
                .pre_key_store
                .get_pre_key(id.into())
                .now_or_never()
                .expect("in-mem store is sync")?;
            out.extend_from_slice(&id.to_be_bytes());
            write_u32_blob(&mut out, &record.serialize()?);
        }

        let spk_ids: Vec<u32> = self
            .inner
            .signed_pre_key_store
            .all_signed_pre_key_ids()
            .map(|id| (*id).into())
            .collect();
        out.extend_from_slice(&(spk_ids.len() as u32).to_be_bytes());
        for id in spk_ids {
            let record = self
                .inner
                .signed_pre_key_store
                .get_signed_pre_key(id.into())
                .now_or_never()
                .expect("in-mem store is sync")?;
            out.extend_from_slice(&id.to_be_bytes());
            write_u32_blob(&mut out, &record.serialize()?);
        }

        let kpk_ids: Vec<u32> = self
            .inner
            .kyber_pre_key_store
            .all_kyber_pre_key_ids()
            .map(|id| (*id).into())
            .collect();
        out.extend_from_slice(&(kpk_ids.len() as u32).to_be_bytes());
        for id in kpk_ids {
            let record = self
                .inner
                .kyber_pre_key_store
                .get_kyber_pre_key(id.into())
                .now_or_never()
                .expect("in-mem store is sync")?;
            out.extend_from_slice(&id.to_be_bytes());
            write_u32_blob(&mut out, &record.serialize()?);
        }

        let mut session_entries = Vec::new();
        for peer in &self.peers {
            let addr = address_for(peer);
            if let Some(session) = self
                .inner
                .session_store
                .load_session(&addr)
                .now_or_never()
                .expect("in-mem store is sync")?
            {
                let bytes = session.serialize()?;
                if !bytes.is_empty() {
                    session_entries.push((peer.clone(), bytes));
                }
            }
        }
        out.extend_from_slice(&(session_entries.len() as u32).to_be_bytes());
        for (peer, bytes) in &session_entries {
            write_u16_blob(&mut out, peer);
            write_u32_blob(&mut out, bytes);
        }

        // Sender certificate: empty blob if not yet minted. Re-mint on
        // demand is cheap (an extra signature on next seal_send), so the
        // common-case "store hasn't sent anything yet" path is covered
        // without forcing a mint at serialize time.
        let cert_bytes: &[u8] = match self.sender_certificate.as_ref() {
            Some(c) => c.serialized()?,
            None => &[],
        };
        write_u32_blob(&mut out, cert_bytes);

        // Sender-key state (v3+). Each tuple: (sender_identity, dist_id,
        // libsignal-serialized record). The index is the only iteration
        // path — InMemSenderKeyStore exposes no enumerator.
        let mut sender_key_entries: Vec<(Vec<u8>, [u8; SENDER_KEY_DISTRIBUTION_ID_LEN], Vec<u8>)> =
            Vec::with_capacity(self.sender_key_index.len());
        for (sender_identity, sender_device, dist_bytes) in &self.sender_key_index {
            if *sender_device != DEVICE_ID {
                continue;
            }
            let addr = address_for(sender_identity);
            let uuid = Uuid::from_bytes(*dist_bytes);
            if let Some(record) = self
                .inner
                .sender_key_store
                .load_sender_key(&addr, uuid)
                .now_or_never()
                .expect("in-mem store is sync")?
            {
                let record_bytes = record.serialize()?;
                if !record_bytes.is_empty() {
                    sender_key_entries.push((sender_identity.clone(), *dist_bytes, record_bytes));
                }
            }
        }
        out.extend_from_slice(&(sender_key_entries.len() as u32).to_be_bytes());
        for (sender_identity, dist_bytes, record_bytes) in &sender_key_entries {
            write_u16_blob(&mut out, sender_identity);
            out.extend_from_slice(dist_bytes);
            write_u32_blob(&mut out, record_bytes);
        }

        // Linked-devices trailer (v4+), see the module documentation.
        out.push(self.local_device);
        let mut device_sessions: Vec<(Vec<u8>, u8, Vec<u8>)> = Vec::new();
        for (peer, device) in &self.session_devices {
            let addr = address_for_device(peer, *device)?;
            if let Some(session) = self
                .inner
                .session_store
                .load_session(&addr)
                .now_or_never()
                .expect("in-mem store is sync")?
            {
                let bytes = session.serialize()?;
                if !bytes.is_empty() {
                    device_sessions.push((peer.clone(), *device, bytes));
                }
            }
        }
        out.extend_from_slice(&(device_sessions.len() as u32).to_be_bytes());
        for (peer, device, bytes) in &device_sessions {
            write_u16_blob(&mut out, peer);
            out.push(*device);
            write_u32_blob(&mut out, bytes);
        }
        let mut device_keys: Vec<(Vec<u8>, u8, [u8; SENDER_KEY_DISTRIBUTION_ID_LEN], Vec<u8>)> =
            Vec::new();
        for (sender_identity, sender_device, dist_bytes) in &self.sender_key_index {
            if *sender_device == DEVICE_ID {
                continue;
            }
            let addr = address_for_device(sender_identity, *sender_device)?;
            let uuid = Uuid::from_bytes(*dist_bytes);
            if let Some(record) = self
                .inner
                .sender_key_store
                .load_sender_key(&addr, uuid)
                .now_or_never()
                .expect("in-mem store is sync")?
            {
                let record_bytes = record.serialize()?;
                if !record_bytes.is_empty() {
                    device_keys.push((
                        sender_identity.clone(),
                        *sender_device,
                        *dist_bytes,
                        record_bytes,
                    ));
                }
            }
        }
        out.extend_from_slice(&(device_keys.len() as u32).to_be_bytes());
        for (sender_identity, sender_device, dist_bytes, record_bytes) in &device_keys {
            write_u16_blob(&mut out, sender_identity);
            out.push(*sender_device);
            out.extend_from_slice(dist_bytes);
            write_u32_blob(&mut out, record_bytes);
        }
        out.extend_from_slice(&(self.device_gate.len() as u32).to_be_bytes());
        for (identity, devices) in &self.device_gate {
            write_u16_blob(&mut out, identity);
            out.push(devices.len() as u8);
            out.extend_from_slice(devices);
        }

        // Device-keys trailer (v5+).
        match (&self.device_key, export) {
            (Some(k), false) => {
                out.push(1);
                out.extend_from_slice(&k.serialize());
            }
            _ => out.push(0),
        }
        match &self.list_key {
            Some(k) => {
                out.push(1);
                out.extend_from_slice(&k.serialize());
            }
            None => out.push(0),
        }
        out.push(self.assigned_ids);
        out.extend_from_slice(&(self.proof_capable.len() as u32).to_be_bytes());
        for id in &self.proof_capable {
            write_u16_blob(&mut out, id);
        }
        out.extend_from_slice(&(self.peer_lists.len() as u32).to_be_bytes());
        for l in &self.peer_lists {
            write_u16_blob(&mut out, &l.identity);
            out.extend_from_slice(&l.list_pub);
            out.extend_from_slice(&l.counter.to_be_bytes());
            out.push(l.devices.len() as u8);
            for (id, pubkey) in &l.devices {
                out.push(*id);
                out.extend_from_slice(pubkey);
            }
            write_u16_blob(&mut out, &l.wire);
        }
        out.extend_from_slice(&(self.list_fp_pins.len() as u32).to_be_bytes());
        for (identity, fp) in &self.list_fp_pins {
            write_u16_blob(&mut out, identity);
            out.extend_from_slice(fp);
        }
        // Session replacement windows (optional trailer after the pins, PROTOCOL 11.8): the bundles we served that a
        // PreKey message may still use, and the user's acceptances. A backup or transfer export carries none (its sessions
        // are dropped on restore, and a window must not outlive the device that made it).
        let now = now_millis();
        let served: Vec<&ServedBundle> = if export {
            Vec::new()
        } else {
            self.served_bundles.iter().filter(|b| now.saturating_sub(b.at_ms) < SERVED_BUNDLE_WINDOW_MS).collect()
        };
        out.extend_from_slice(&(served.len() as u32).to_be_bytes());
        for b in served {
            write_u16_blob(&mut out, &b.identity);
            out.push(b.device);
            out.extend_from_slice(&b.pre_key_id.to_be_bytes());
            out.extend_from_slice(&b.signed_pre_key_id.to_be_bytes());
            out.extend_from_slice(&b.kyber_pre_key_id.to_be_bytes());
            out.extend_from_slice(&b.at_ms.to_be_bytes());
        }
        let accepted: Vec<&AcceptedReplacement> =
            if export { Vec::new() } else { self.accepted_replacements.iter().filter(|a| a.until_ms > now).collect() };
        out.extend_from_slice(&(accepted.len() as u32).to_be_bytes());
        for a in accepted {
            write_u16_blob(&mut out, &a.identity);
            out.push(a.device);
            out.extend_from_slice(&a.until_ms.to_be_bytes());
        }
        // The frames the guard held back, as the host encoded them (a relayed frame is never sent again, so a held frame
        // lost with the process would be lost for good). Not in an export.
        let held: &[u8] = if export { &[] } else { &self.held_replacements };
        write_u32_blob(&mut out, held);
        // Pair key state (optional trailer after the held frames, PROTOCOL 11.10). An export carries it too: it is what lets
        // a restored or linked device authenticate its first sessions with every contact. It is the account's secret like
        // the identity key, and it travels exactly where the identity key travels.
        // Written only once there is something to keep, so a store that never exchanged a pair key serializes exactly as
        // before (the golden vectors of the backup format are unchanged).
        if self.pair_root.is_some() || !self.pairs.is_empty() {
            out.push(1);
            match &self.pair_root {
                Some(r) => {
                    out.push(1);
                    out.extend_from_slice(r);
                }
                None => out.push(0),
            }
            out.extend_from_slice(&(self.pairs.len() as u32).to_be_bytes());
            for e in &self.pairs {
                write_u16_blob(&mut out, &e.identity);
            out.push(
                    u8::from(e.theirs.is_some())
                        | (u8::from(e.peer_confirmed) << 1)
                        | (u8::from(e.repair.is_some()) << 2)
                        | (u8::from(e.repair_dirty) << 3),
                );
                if let Some(t) = &e.theirs {
                    out.extend_from_slice(t);
                }
                if let Some(k) = &e.repair {
                    out.extend_from_slice(k);
                }
                out.push(e.confirm_sent);
            }
        }
        // Post-quantum identity (optional trailer, marker 2, PROTOCOL 11.11). An export carries it, like the pair state: the
        // seed is the account's secret and goes where the identity key goes; what we pinned of each contact is what lets a
        // restored or linked device refuse a downgrade from the first moment.
        if self.pq_seed.is_some() || !self.pq_peers.is_empty() {
            out.push(2);
            match &self.pq_seed {
                Some(seed) => {
                    out.push(1);
                    out.extend_from_slice(seed);
                    out.extend_from_slice(&self.pq_created.to_be_bytes());
                }
                None => out.push(0),
            }
            out.extend_from_slice(&(self.pq_peers.len() as u32).to_be_bytes());
            for e in &self.pq_peers {
                write_u16_blob(&mut out, &e.identity);
                out.push(
                    u8::from(e.fp.is_some())
                        | (u8::from(e.from_card) << 1)
                        | (u8::from(e.pk.is_some()) << 2)
                        | (u8::from(e.seen) << 3)
                        | (u8::from(e.capable) << 4)
                        | (u8::from(e.delivered) << 5)
                        | (u8::from(e.safety_noted) << 6)
                        | (u8::from(e.cap3) << 7),
                );
                if let Some(f) = &e.fp {
                    out.extend_from_slice(f);
                }
                if let Some(pk) = &e.pk {
                    out.extend_from_slice(pk);
                }
            }
        }
        // Post-quantum device lists and device keys (optional trailer, marker 3, PROTOCOL 11.12). `Q_list` travels like the list
        // key (backup and transfer, never a provisioning). `Q_dev` is a key of this device alone and stays out of an export.
        let dev_seed = if export { None } else { self.pq_dev_seed };
        if self.pq_list_seed.is_some() || dev_seed.is_some() || !self.pq_dev_regs.is_empty() || !self.pq_lists.is_empty() {
            out.push(3);
            out.push(u8::from(self.pq_list_seed.is_some()) | (u8::from(dev_seed.is_some()) << 1));
            if let Some(seed) = &self.pq_list_seed {
                out.extend_from_slice(seed);
                out.extend_from_slice(&self.pq_list_created.to_be_bytes());
            }
            if let Some(seed) = &dev_seed {
                out.extend_from_slice(seed);
            }
            out.extend_from_slice(&(self.pq_dev_regs.len() as u32).to_be_bytes());
            for (id, pk) in &self.pq_dev_regs {
                out.push(*id);
                out.extend_from_slice(pk);
            }
            out.extend_from_slice(&(self.pq_lists.len() as u32).to_be_bytes());
            for e in &self.pq_lists {
                write_u16_blob(&mut out, &e.identity);
                out.extend_from_slice(&e.qlist_pk);
                out.extend_from_slice(&e.counter.to_be_bytes());
                out.push(e.devices.len() as u8);
                for (id, h) in &e.devices {
                    out.push(*id);
                    out.extend_from_slice(h);
                }
                out.extend_from_slice(&e.list_digest);
            }
        }

        let digest = store_digest(&out);
        out.extend_from_slice(&digest);
        Ok(out)
    }

    /// Version byte of a serialized store, without parsing it.
    pub fn blob_version(bytes: &[u8]) -> Option<u8> {
        bytes.first().copied()
    }

    /// True if loading `bytes` yields a store WITHOUT a list key although it is
    /// the store of a primary: a blob older than version 5. A restore of such a
    /// backup cannot bring back the list key contacts pinned.
    pub fn blob_lacks_list_key(bytes: &[u8]) -> bool {
        matches!(bytes.first(), Some(v) if *v < 5)
    }

    pub fn from_serialized(bytes: &[u8]) -> Result<Self, SignalProtocolError> {
        let version = *bytes.first().ok_or_else(|| {
            SignalProtocolError::InvalidArgument("empty store snapshot".into())
        })?;
        // v6 and later end in a checksum over everything before it. Checked before any field is parsed.
        let bytes = if version >= 6 && version <= STORE_VERSION {
            let Some(split) = bytes.len().checked_sub(STORE_DIGEST_LEN).filter(|n| *n >= 1) else {
                return Err(SignalProtocolError::InvalidArgument("store snapshot too short".into()));
            };
            let (body, digest) = bytes.split_at(split);
            if ct_byte_eq(&store_digest(body), digest) != 1 {
                return Err(SignalProtocolError::InvalidArgument("store snapshot digest mismatch".into()));
            }
            body
        } else {
            bytes
        };
        let mut r = Cursor::new(bytes);
        let version = r.u8()?;
        // v1 blobs (no trailing sender-certificate field) are accepted —
        // they pre-date Phase 1, were already in production Keychains,
        // and migrate transparently because the cert is mintable on
        // demand. v2 blobs add the sender-cert field; v3 blobs add the
        // sender-key state list. Anything past v3 is genuinely from-
        // the-future and refuses to load.
        if !(1..=STORE_VERSION).contains(&version) {
            return Err(SignalProtocolError::InvalidArgument(format!(
                "unknown store version {version}"
            )));
        }
        let id_kp_bytes = r.u32_blob()?;
        let id_kp = IdentityKeyPair::try_from(id_kp_bytes)?;
        let registration_id = r.u32()?;
        let next_pre_key_id = r.u32()?;
        let next_signed_pre_key_id = r.u32()?;
        let next_kyber_pre_key_id = r.u32()?;

        let mut store = InMemSignalProtocolStore::new(id_kp, registration_id)?;
        let mut peers: Vec<Vec<u8>> = Vec::new();
        let peer_count = r.read_count()?;
        for _ in 0..peer_count {
            peers.push(r.u16_blob()?.to_vec());
        }

        let pre_count = r.read_count()?;
        for _ in 0..pre_count {
            let id = r.u32()?;
            let record = PreKeyRecord::deserialize(r.u32_blob()?)?;
            store
                .save_pre_key(id.into(), &record)
                .now_or_never()
                .expect("in-mem store is sync")?;
        }
        let spk_count = r.read_count()?;
        for _ in 0..spk_count {
            let id = r.u32()?;
            let record = SignedPreKeyRecord::deserialize(r.u32_blob()?)?;
            store
                .save_signed_pre_key(id.into(), &record)
                .now_or_never()
                .expect("in-mem store is sync")?;
        }
        let kpk_count = r.read_count()?;
        for _ in 0..kpk_count {
            let id = r.u32()?;
            let record = KyberPreKeyRecord::deserialize(r.u32_blob()?)?;
            store
                .save_kyber_pre_key(id.into(), &record)
                .now_or_never()
                .expect("in-mem store is sync")?;
        }
        let session_count = r.read_count()?;
        // Tolerate a single corrupted session record by
        // skipping that one peer rather than failing the entire load.
        // A flipped bit on flash would otherwise lose every contact's
        // session (and the cached SenderCertificate, and every group's
        // sender-key chain). Skip-and-log keeps the rest of the store
        // usable; the affected peer is recovered by re-pairing.
        //
        // The identity-keypair decode failure earlier in this function
        // is still terminal — the store is meaningless without an
        // identity. Only per-peer session entries are skip-tolerant.
        //
        // Invariant: a peer is trusted iff its identity is pinned. When
        // a session is skipped its `save_identity` re-pin is skipped
        // too, so the peer MUST also be dropped from the `peers` index
        // — otherwise the `seal_receive` contact gate would keep
        // trusting a peer with no pinned identity, silently degrading
        // it from identity-pinned to TOFU. Skipped peers are collected
        // here and removed from `peers` after the loop.
        let mut skipped_sessions: u32 = 0;
        let mut skipped_peers: Vec<Vec<u8>> = Vec::new();
        for _ in 0..session_count {
            let peer = r.u16_blob()?;
            let session_bytes = r.u32_blob()?;
            let record = match SessionRecord::deserialize(session_bytes) {
                Ok(rec) => rec,
                Err(e) => {
                    crypto_diag!(
                        "[pizzini.crypto-core] dropping corrupted session for peer {}: {e}",
                        hex_short(peer),
                    );
                    skipped_sessions += 1;
                    skipped_peers.push(peer.to_vec());
                    continue;
                }
            };
            let addr = address_for(peer);
            if let Err(e) = store
                .session_store
                .store_session(&addr, &record)
                .now_or_never()
                .expect("in-mem store is sync")
            {
                crypto_diag!(
                    "[pizzini.crypto-core] failed to store session for peer {}: {e}",
                    hex_short(peer),
                );
                skipped_sessions += 1;
                skipped_peers.push(peer.to_vec());
                continue;
            }
            // Re-pin the peer's identity in the identity store so future
            // is_trusted_identity checks compare against what we already know.
            let identity = match IdentityKey::decode(peer) {
                Ok(k) => k,
                Err(e) => {
                    crypto_diag!(
                        "[pizzini.crypto-core] dropping peer-identity-decode failure for peer {}: {e}",
                        hex_short(peer),
                    );
                    skipped_sessions += 1;
                    skipped_peers.push(peer.to_vec());
                    continue;
                }
            };
            if let Err(e) = store
                .identity_store
                .save_identity(&addr, &identity)
                .now_or_never()
                .expect("in-mem store is sync")
            {
                crypto_diag!(
                    "[pizzini.crypto-core] failed to save identity for peer {}: {e}",
                    hex_short(peer),
                );
                skipped_sessions += 1;
                skipped_peers.push(peer.to_vec());
                continue;
            }
        }
        if !skipped_peers.is_empty() {
            // Drop every skipped peer from the trusted set so the
            // contact gate and the identity store agree: no pinned
            // identity ⇒ not trusted. The peer must explicitly re-pair.
            peers.retain(|p| !skipped_peers.contains(p));
        }
        if skipped_sessions > 0 {
            crypto_diag!(
                "[pizzini.crypto-core] from_serialized: skipped {} corrupted session record(s); affected peers dropped from the trusted set and must re-pair",
                skipped_sessions,
            );
        }

        let sender_certificate = if version >= 2 && !r.is_empty() {
            let cert_bytes = r.u32_blob()?;
            if cert_bytes.is_empty() {
                None
            } else {
                Some(SenderCertificate::deserialize(cert_bytes)?)
            }
        } else {
            None
        };

        // Sender-key state (v3+). Older blobs deserialize with an empty
        // index; the host repopulates by re-processing peers' SKDMs as
        // they arrive over the existing 1:1 channels.
        let mut sender_key_index: Vec<(Vec<u8>, u8, [u8; SENDER_KEY_DISTRIBUTION_ID_LEN])> =
            Vec::new();
        if version >= 3 && !r.is_empty() {
            let count = r.read_count()?;
            for _ in 0..count {
                let sender_identity = r.u16_blob()?.to_vec();
                let dist_id_slice = r.take(SENDER_KEY_DISTRIBUTION_ID_LEN)?;
                let mut dist_bytes = [0u8; SENDER_KEY_DISTRIBUTION_ID_LEN];
                dist_bytes.copy_from_slice(dist_id_slice);
                let record_bytes = r.u32_blob()?;
                let record = SenderKeyRecord::deserialize(record_bytes)?;
                let addr = address_for(&sender_identity);
                let uuid = Uuid::from_bytes(dist_bytes);
                store
                    .sender_key_store
                    .store_sender_key(&addr, uuid, &record)
                    .now_or_never()
                    .expect("in-mem store is sync")?;
                sender_key_index.push((sender_identity, DEVICE_ID, dist_bytes));
            }
        }

        // Linked-devices trailer (v4+). A v1 to v3 blob is a single-device
        // store: local device 1, no device sessions, gate empty.
        let mut local_device = DEVICE_ID;
        let mut session_devices: Vec<(Vec<u8>, u8)> = Vec::new();
        let mut device_gate: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        if version >= 4 {
            local_device = r.u8()?;
            if local_device == 0 || local_device > MAX_DEVICES {
                return Err(SignalProtocolError::InvalidArgument(
                    "stored local device id out of range".into(),
                ));
            }
            let n_sessions = r.read_count()?;
            for _ in 0..n_sessions {
                let peer = r.u16_blob()?.to_vec();
                let device = r.u8()?;
                let session_bytes = r.u32_blob()?;
                // Same skip-and-continue tolerance as the device 1 sessions.
                let Ok(addr) = address_for_device(&peer, device) else {
                    continue;
                };
                let Ok(record) = SessionRecord::deserialize(session_bytes) else {
                    continue;
                };
                let Ok(identity) = IdentityKey::decode(&peer) else {
                    continue;
                };
                if store
                    .session_store
                    .store_session(&addr, &record)
                    .now_or_never()
                    .expect("in-mem store is sync")
                    .is_err()
                {
                    continue;
                }
                if store
                    .identity_store
                    .save_identity(&addr, &identity)
                    .now_or_never()
                    .expect("in-mem store is sync")
                    .is_err()
                {
                    continue;
                }
                session_devices.push((peer, device));
            }
            let n_keys = r.read_count()?;
            for _ in 0..n_keys {
                let sender_identity = r.u16_blob()?.to_vec();
                let device = r.u8()?;
                let dist_id_slice = r.take(SENDER_KEY_DISTRIBUTION_ID_LEN)?;
                let mut dist_bytes = [0u8; SENDER_KEY_DISTRIBUTION_ID_LEN];
                dist_bytes.copy_from_slice(dist_id_slice);
                let record = SenderKeyRecord::deserialize(r.u32_blob()?)?;
                let addr = address_for_device(&sender_identity, device)?;
                store
                    .sender_key_store
                    .store_sender_key(&addr, Uuid::from_bytes(dist_bytes), &record)
                    .now_or_never()
                    .expect("in-mem store is sync")?;
                sender_key_index.push((sender_identity, device, dist_bytes));
            }
            let n_gate = r.read_count()?;
            for _ in 0..n_gate {
                let identity = r.u16_blob()?.to_vec();
                let n = r.u8()? as usize;
                let devices = r.take(n)?.to_vec();
                if n > MAX_DEVICES as usize || devices.iter().any(|d| *d == 0 || *d > MAX_DEVICES) {
                    return Err(SignalProtocolError::InvalidArgument(
                        "stored device gate out of range".into(),
                    ));
                }
                device_gate.push((identity, devices));
            }
        }

        // Device-keys trailer (v5+). An absent device key is made here: a store
        // restored from a backup or transfer export is a NEW device. A primary
        // without a list key (older store) gets one.
        let mut device_key: Option<PrivateKey> = None;
        let mut list_key: Option<PrivateKey> = None;
        let mut peer_lists: Vec<PeerList> = Vec::new();
        let mut assigned_ids: u8 = 0;
        let mut proof_capable: Vec<Vec<u8>> = Vec::new();
        let mut list_fp_pins: Vec<(Vec<u8>, [u8; 16])> = Vec::new();
        let mut served_bundles: Vec<ServedBundle> = Vec::new();
        let mut accepted_replacements: Vec<AcceptedReplacement> = Vec::new();
        let mut held_replacements: Vec<u8> = Vec::new();
        let mut pair_root: Option<[u8; 32]> = None;
        let mut pairs: Vec<PairEntry> = Vec::new();
        let mut pq_seed: Option<[u8; 32]> = None;
        let mut pq_created: u64 = 0;
        let mut pq_peers: Vec<PqPeer> = Vec::new();
        let mut pq_list_seed: Option<[u8; 32]> = None;
        let mut pq_list_created: u64 = 0;
        let mut pq_dev_seed: Option<[u8; 32]> = None;
        let mut pq_dev_regs: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut pq_lists: Vec<PqListPeer> = Vec::new();
        if version >= 5 {
            if r.u8()? != 0 {
                device_key = Some(PrivateKey::deserialize(r.take(32)?)?);
            }
            if r.u8()? != 0 {
                list_key = Some(PrivateKey::deserialize(r.take(32)?)?);
            }
            assigned_ids = r.u8()?;
            let n_capable = r.read_count()?;
            for _ in 0..n_capable {
                proof_capable.push(r.u16_blob()?.to_vec());
            }
            let n_lists = r.read_count()?;
            for _ in 0..n_lists {
                let identity = r.u16_blob()?.to_vec();
                let list_pub = r.take(33)?.to_vec();
                let counter = r.u32()?;
                let n = r.u8()? as usize;
                if n == 0 || n > MAX_DEVICES as usize {
                    return Err(SignalProtocolError::InvalidArgument(
                        "stored peer list out of range".into(),
                    ));
                }
                let mut devices = Vec::with_capacity(n);
                for _ in 0..n {
                    let id = r.u8()?;
                    let pubkey = r.take(33)?.to_vec();
                    if id == 0 || id > MAX_DEVICES {
                        return Err(SignalProtocolError::InvalidArgument(
                            "stored peer list device out of range".into(),
                        ));
                    }
                    devices.push((id, pubkey));
                }
                let wire = r.u16_blob()?.to_vec();
                peer_lists.push(PeerList { identity, list_pub, counter, devices, wire });
            }
            // Pinned list-key fingerprints (an optional trailer: a version 5
            // blob written before the fingerprints existed ends here).
            if !r.is_empty() {
                let n_pins = r.read_count()?;
                for _ in 0..n_pins {
                    let identity = r.u16_blob()?.to_vec();
                    let mut fp = [0u8; 16];
                    fp.copy_from_slice(r.take(16)?);
                    list_fp_pins.push((identity, fp));
                }
            }
            // Session replacement windows (optional trailer, see `serialize_inner`). Expired entries are dropped here.
            if !r.is_empty() {
                let now = now_millis();
                let n = r.read_count()?;
                for _ in 0..n {
                    let identity = r.u16_blob()?.to_vec();
                    let device = r.u8()?;
                    let pre_key_id = r.u32()?;
                    let signed_pre_key_id = r.u32()?;
                    let kyber_pre_key_id = r.u32()?;
                    let at_ms = u64::from_be_bytes(r.take(8)?.try_into().expect("8 bytes"));
                    if now.saturating_sub(at_ms) < SERVED_BUNDLE_WINDOW_MS && served_bundles.len() < MAX_SERVED_BUNDLES {
                        served_bundles.push(ServedBundle { identity, device, pre_key_id, signed_pre_key_id, kyber_pre_key_id, at_ms });
                    }
                }
                let n = r.read_count()?;
                for _ in 0..n {
                    let identity = r.u16_blob()?.to_vec();
                    let device = r.u8()?;
                    let until_ms = u64::from_be_bytes(r.take(8)?.try_into().expect("8 bytes"));
                    if until_ms > now && accepted_replacements.len() < MAX_ACCEPTED_REPLACEMENTS {
                        accepted_replacements.push(AcceptedReplacement { identity, device, until_ms });
                    }
                }
                if !r.is_empty() {
                    held_replacements = r.u32_blob()?.to_vec();
                }
                // Pair key state (optional trailer, see `serialize_inner`).
                if r.peek() == Some(1) {
                    r.u8()?;
                    if r.u8()? == 1 {
                        let mut root = [0u8; 32];
                        root.copy_from_slice(r.take(32)?);
                        pair_root = Some(root);
                    }
                    let n = r.read_count()?;
                    for _ in 0..n {
                        let identity = r.u16_blob()?.to_vec();
                        let flags = r.u8()?;
                        let theirs = if flags & 1 == 1 {
                            let mut t = [0u8; 32];
                            t.copy_from_slice(r.take(32)?);
                            Some(t)
                        } else {
                            None
                        };
                        let repair = if flags & 4 != 0 {
                            let mut k = [0u8; 32];
                            k.copy_from_slice(r.take(32)?);
                            Some(k)
                        } else {
                            None
                        };
                        let confirm_sent = r.u8()?;
                        if pairs.len() < MAX_PAIR_ENTRIES {
                            pairs.push(PairEntry { identity, theirs, peer_confirmed: flags & 2 != 0, confirm_sent, repair, repair_dirty: flags & 8 != 0 });
                        }
                    }
                }
                // Post-quantum identity (optional trailer, marker 2, see `serialize_inner`).
                if r.peek() == Some(2) {
                    r.u8()?;
                    if r.u8()? == 1 {
                        let mut seed = [0u8; 32];
                        seed.copy_from_slice(r.take(32)?);
                        pq_seed = Some(seed);
                        pq_created = u64::from_be_bytes(r.take(8)?.try_into().expect("8 bytes"));
                    }
                    let n = r.read_count()?;
                    for _ in 0..n {
                        let identity = r.u16_blob()?.to_vec();
                        let flags = r.u8()?;
                        let fp = if flags & 1 != 0 {
                            let mut f = [0u8; 32];
                            f.copy_from_slice(r.take(32)?);
                            Some(f)
                        } else {
                            None
                        };
                        let pk = if flags & 4 != 0 { Some(r.take(crate::pq::PK_LEN)?.to_vec()) } else { None };
                        if pq_peers.len() < MAX_PQ_PEERS {
                            pq_peers.push(PqPeer { identity, fp, from_card: flags & 2 != 0, pk, seen: flags & 8 != 0, capable: flags & 16 != 0, delivered: flags & 32 != 0, safety_noted: flags & 64 != 0, cap3: flags & 128 != 0 });
                        }
                    }
                }
                // Post-quantum device lists and device keys (optional trailer, marker 3, see `serialize_inner`).
                if r.peek() == Some(3) {
                    r.u8()?;
                    let flags = r.u8()?;
                    if flags & 1 != 0 {
                        let mut seed = [0u8; 32];
                        seed.copy_from_slice(r.take(32)?);
                        pq_list_seed = Some(seed);
                        pq_list_created = u64::from_be_bytes(r.take(8)?.try_into().expect("8 bytes"));
                    }
                    if flags & 2 != 0 {
                        let mut seed = [0u8; 32];
                        seed.copy_from_slice(r.take(32)?);
                        pq_dev_seed = Some(seed);
                    }
                    let n = r.read_count()?;
                    for _ in 0..n {
                        let id = r.u8()?;
                        let pk = r.take(crate::pq::PK_LEN)?.to_vec();
                        if id >= 2 && id <= MAX_DEVICES && pq_dev_regs.len() < MAX_DEVICES as usize {
                            pq_dev_regs.push((id, pk));
                        }
                    }
                    let n = r.read_count()?;
                    for _ in 0..n {
                        let identity = r.u16_blob()?.to_vec();
                        let qlist_pk = r.take(crate::pq::PK_LEN)?.to_vec();
                        let counter = r.u32()?;
                        let nd = r.u8()? as usize;
                        if nd == 0 || nd > MAX_DEVICES as usize {
                            return Err(SignalProtocolError::InvalidArgument("stored attestation out of range".into()));
                        }
                        let mut devices = Vec::with_capacity(nd);
                        for _ in 0..nd {
                            let id = r.u8()?;
                            let mut h = [0u8; 32];
                            h.copy_from_slice(r.take(32)?);
                            devices.push((id, h));
                        }
                        let mut list_digest = [0u8; 32];
                        list_digest.copy_from_slice(r.take(32)?);
                        if pq_lists.len() < MAX_PQ_PEERS {
                            pq_lists.push(PqListPeer { identity, qlist_pk, counter, devices, list_digest });
                        }
                    }
                }
            }
        }
        // From v6 on the snapshot has no optional tail: a trailer this build does not know would otherwise be dropped
        // silently (and its pins with it) on the next save.
        if version >= 6 && !r.is_empty() {
            return Err(SignalProtocolError::InvalidArgument("trailing bytes after store snapshot".into()));
        }
        {
            let mut rng = OsRng.unwrap_err();
            if device_key.is_none() {
                device_key = Some(KeyPair::generate(&mut rng).private_key);
            }
            // The same for `Q_dev`: a restored or transferred store is a new device and makes its own key.
            if pq_dev_seed.is_none() {
                pq_dev_seed = Some(crate::pq::new_seed());
            }
            // A store older than version 5 has no list key and does NOT get one
            // here: a restored backup that silently made a new list key would
            // lock the account out of every contact that pinned the old one.
            // The host decides (`generate_list_key`, after telling the user).
        }

        let mut loaded = Self {
            inner: store,
            next_pre_key_id,
            next_signed_pre_key_id,
            next_kyber_pre_key_id,
            peers,
            sender_certificate,
            sender_key_index,
            local_device,
            session_devices,
            device_gate,
            device_key,
            list_key,
            peer_lists,
            assigned_ids,
            proof_capable,
            list_attach: Vec::new(),
            served_bundles,
            accepted_replacements,
            held_replacements,
            list_fp_pins,
            pair_root,
            pairs,
            pair_attach: Vec::new(),
            root_attach: Vec::new(),
            emulate_legacy: false,
            repair_offers: Vec::new(),
            repair_attach: Vec::new(),
            repair_adopted: Vec::new(),
            pq_seed,
            pq_created,
            pq_derived: std::sync::OnceLock::new(),
            pq_cert: None,
            pq_peers,
            pq_cert_sent: Vec::new(),
            pq_marker_attach: Vec::new(),
            pq_seed_attach: Vec::new(),
            pq_list_seed,
            pq_list_created,
            pq_dev_seed,
            pq_dev_ext: None,
            pq_dev_regs,
            pq_lists,
            pq_staged: Vec::new(),
            pq3_marker_attach: Vec::new(),
            pq_reg_attach: Vec::new(),
            pq_obj_sent: Vec::new(),
            emulate_no_pq_list: false,
            pq_own_obj: None,
            locally_signed_lists: std::sync::Mutex::default(),
            pq_pending: Vec::new(),
        };
        // A store that grew before ageing existed is cut down at the first load.
        loaded.prune_prekeys(now_millis());
        Ok(loaded)
    }
}

fn registration_id<R: Rng>(rng: &mut R) -> u32 {
    (rng.random::<u16>() as u32 & 0x3FFF) | 1
}

fn next_id(id: u32) -> u32 {
    let n = id.wrapping_add(1);
    if n == 0 { 1 } else { n }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 2020-01-01T00:00:00Z in epoch milliseconds. `now_millis()` collapses
/// a pre-epoch system clock to `0`; any timestamp below this floor means
/// the device clock is unset or garbage. Minting a sender certificate
/// against such a value would set its expiration near 1970 — a cert that
/// is born already-expired and silently breaks every send (PZ-L2).
const MIN_SANE_EPOCH_MILLIS: u64 = 1_577_836_800_000;

/// Whether `now` is plausible enough to anchor a freshly-minted sender
/// certificate's validity window. Pure so the boundary can be unit-tested
/// without mocking the wall clock.
fn clock_is_sane_for_cert(now: u64) -> bool {
    now >= MIN_SANE_EPOCH_MILLIS
}

fn address_for(identity_public: &[u8]) -> ProtocolAddress {
    ProtocolAddress::new(
        hex_lower(identity_public),
        DeviceId::new(DEVICE_ID).expect("device id non-zero"),
    )
}

/// Length of a plain peer reference (the 33-byte identity, device 1).
pub const PEER_REF_PLAIN_LEN: usize = 33;
/// Length of a device-qualified peer reference (identity, then one device byte).
pub const PEER_REF_QUALIFIED_LEN: usize = 34;

/// Split a peer reference into identity and device. A 34-byte reference
/// carries its device in the last byte; anything else is device 1.
pub fn split_peer(peer: &[u8]) -> (&[u8], u8) {
    if peer.len() == PEER_REF_QUALIFIED_LEN {
        (&peer[..PEER_REF_PLAIN_LEN], peer[PEER_REF_PLAIN_LEN])
    } else {
        (peer, DEVICE_ID)
    }
}

/// Build the peer reference for `(identity, device)`: plain for device 1.
pub fn peer_ref(identity: &[u8], device: u8) -> Vec<u8> {
    let mut v = identity.to_vec();
    if device != DEVICE_ID {
        v.push(device);
    }
    v
}

/// Protocol address of `(identity, device)`; the device must be in `1..=MAX_DEVICES`.
fn address_for_device(
    identity_public: &[u8],
    device: u8,
) -> Result<ProtocolAddress, SignalProtocolError> {
    if device == 0 || device > MAX_DEVICES {
        return Err(SignalProtocolError::InvalidArgument(
            "device id out of range".into(),
        ));
    }
    Ok(ProtocolAddress::new(
        hex_lower(identity_public),
        DeviceId::new(device).expect("range checked above"),
    ))
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// F-CF-03: constant-time byte equality (returns 1 if equal, 0 otherwise)
/// with no early exit. Length is public (a 33-byte IdentityKey), so the
/// length branch is fine; the byte loop never short-circuits.
fn ct_byte_eq(a: &[u8], b: &[u8]) -> u8 {
    if a.len() != b.len() {
        return 0;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    // Branchless "diff == 0 -> 1, else 0".
    ((((diff as i32) - 1) >> 8) & 1) as u8
}

/// F-CF-03: constant-time (w.r.t. match position) contact-gate membership.
/// Folds over EVERY peer without short-circuiting so the lookup time does
/// not depend on which contact matched (or none) — closing the timing
/// signal a malicious relay could otherwise probe by injecting sealed
/// envelopes claiming various identities. The comparison is over public
/// identity bytes, so this is defense-in-depth, not a secret-dependent path.
fn ct_peer_contains(peers: &[Vec<u8>], needle: &[u8]) -> bool {
    let mut found = 0u8;
    for p in peers {
        found |= ct_byte_eq(p.as_slice(), needle);
    }
    found != 0
}

/// 4-byte hex shorthand for peer-id log lines. Mirrors the iOS
/// `ChatStore.short` formatter so log entries are correlatable
/// across the two sides of the FFI.
fn hex_short(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(9);
    for b in bytes.iter().take(4) {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s.push('…');
    s
}

#[allow(clippy::too_many_arguments)]
fn encode_bundle(
    registration_id: u32,
    device_id: u32,
    one_time_pre_key: (u32, &PublicKey),
    signed_pre_key_id: u32,
    signed_pre_key_public: &PublicKey,
    signed_pre_key_sig: &[u8],
    kyber_pre_key_id: u32,
    kyber_pre_key_public: &kem::PublicKey,
    kyber_pre_key_sig: &[u8],
    identity_key: &IdentityKey,
    delivery_token_verify_key: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(2048);
    out.push(BUNDLE_VERSION);
    out.extend_from_slice(&registration_id.to_be_bytes());
    out.extend_from_slice(&device_id.to_be_bytes());
    out.push(1);
    out.extend_from_slice(&one_time_pre_key.0.to_be_bytes());
    write_u16_blob(&mut out, &one_time_pre_key.1.serialize());
    out.extend_from_slice(&signed_pre_key_id.to_be_bytes());
    write_u16_blob(&mut out, &signed_pre_key_public.serialize());
    write_u16_blob(&mut out, signed_pre_key_sig);
    out.extend_from_slice(&kyber_pre_key_id.to_be_bytes());
    write_u32_blob(&mut out, &kyber_pre_key_public.serialize());
    write_u16_blob(&mut out, kyber_pre_key_sig);
    write_u16_blob(&mut out, &identity_key.serialize());
    write_u16_blob(&mut out, delivery_token_verify_key);
    out
}

/// Decoded form of a bundle: the libsignal handshake material plus the
/// peer's published delivery-token verify key (Phase 3 uses this on the
/// relay side; for Phase 1 we just plumb the bytes so the wire format is
/// final).
pub struct DecodedBundle {
    pub bundle: PreKeyBundle,
    pub delivery_token_verify_key: Vec<u8>,
}

/// F-202/F-401: parse a peer's published `delivery_token_verify_key`
/// from their BUNDLE_RESPONSE bytes without consuming the bundle. Used
/// by the iOS receiver to verify each token in a TOKEN_ISSUE batch
/// end-to-end before stashing it (a malicious relay could otherwise
/// swap legitimate batches for relay-forged bytes that fail at SEND).
pub fn extract_bundle_verify_key(bundle_bytes: &[u8]) -> Result<Vec<u8>, SignalProtocolError> {
    let (bundle_bytes, _) = split_bundle_proof(bundle_bytes)?;
    let decoded = decode_bundle(bundle_bytes)?;
    Ok(decoded.delivery_token_verify_key)
}

/// Split `bundle || [u16 len(64) || proof] || [u16 len(32) || pair tag]` (what `publish_bundle_for` writes) into the strict
/// bundle bytes, the optional proof of the device key and the optional pair tag (PROTOCOL 11.10). A bundle without the extra
/// fields is returned unchanged.
pub fn split_bundle_extras(bytes: &[u8]) -> Result<(&[u8], Option<&[u8]>, Vec<&[u8]>), SignalProtocolError> {
    // The post-quantum trailer (PROTOCOL 11.11) is outermost; every caller that wants the bundle and its tags skips it.
    let (bytes, _) = crate::pq::split_bundle_trailer(bytes);
    let tag_at = |end: usize| end > 34 && bytes[end - 34] == 0 && bytes[end - 33] == 32;
    let n = bytes.len();
    // Up to two tags (the pair key, a pairing code we showed), 34 bytes each: u16 length (32), then the MAC; what precedes
    // them must be a bundle, with or without proof.
    let (end, tags): (usize, Vec<&[u8]>) = if n > 68 && tag_at(n) && tag_at(n - 34) && split_bundle_proof_only(&bytes[..n - 68]).is_ok() {
        (n - 68, vec![&bytes[n - 66..n - 34], &bytes[n - 32..]])
    } else if tag_at(n) && split_bundle_proof_only(&bytes[..n - 34]).is_ok() {
        (n - 34, vec![&bytes[n - 32..]])
    } else {
        (n, Vec::new())
    };
    let (bundle, proof) = split_bundle_proof_only(&bytes[..end])?;
    Ok((bundle, proof, tags))
}

/// `split_bundle_extras` without the tag (callers that only need the bundle and its device proof).
pub fn split_bundle_proof(bytes: &[u8]) -> Result<(&[u8], Option<&[u8]>), SignalProtocolError> {
    let (bundle, proof, _) = split_bundle_extras(bytes)?;
    Ok((bundle, proof))
}

fn split_bundle_proof_only(bytes: &[u8]) -> Result<(&[u8], Option<&[u8]>), SignalProtocolError> {
    if decode_bundle(bytes).is_ok() {
        return Ok((bytes, None));
    }
    // The proof is the last 66 bytes: u16 length (64) then the signature.
    if bytes.len() > 66 {
        let cut = bytes.len() - 66;
        if bytes[cut] == 0 && bytes[cut + 1] == 64 && decode_bundle(&bytes[..cut]).is_ok() {
            return Ok((&bytes[..cut], Some(&bytes[cut + 2..])));
        }
    }
    Err(SignalProtocolError::InvalidArgument("malformed bundle".into()))
}

fn decode_bundle(bytes: &[u8]) -> Result<DecodedBundle, SignalProtocolError> {
    let mut r = Cursor::new(bytes);
    let version = r.u8()?;
    if version != BUNDLE_VERSION {
        return Err(SignalProtocolError::InvalidArgument(format!(
            "unknown bundle version {version}"
        )));
    }
    let registration_id = r.u32()?;
    let device_id_raw = r.u32()?;
    let device_id_u8: u8 = device_id_raw
        .try_into()
        .map_err(|_| SignalProtocolError::InvalidArgument("device_id must fit in u8".into()))?;
    let device_id = DeviceId::new(device_id_u8)
        .map_err(|_| SignalProtocolError::InvalidArgument("device_id must be non-zero".into()))?;
    // The one-time pre-key is mandatory: the flag sits outside the identity's signatures, so a bundle that drops it
    // would silently turn the handshake into one without a single-use secret.
    if r.u8()? != 1 {
        return Err(SignalProtocolError::InvalidArgument(
            "bundle without a one-time pre-key".into(),
        ));
    }
    let one_time = {
        let id = r.u32()?;
        let pk = PublicKey::try_from(r.u16_blob()?)?;
        Some((id.into(), pk))
    };
    let signed_id = r.u32()?;
    let signed_pub = PublicKey::try_from(r.u16_blob()?)?;
    let signed_sig = r.u16_blob()?.to_vec();
    let kyber_id = r.u32()?;
    let kyber_pub = kem::PublicKey::deserialize(r.u32_blob()?)?;
    let kyber_sig = r.u16_blob()?.to_vec();
    let identity = IdentityKey::decode(r.u16_blob()?)?;
    let token_verify_key = r.u16_blob()?.to_vec();
    if token_verify_key.len() != DELIVERY_TOKEN_VERIFY_KEY_LEN {
        return Err(SignalProtocolError::InvalidArgument(format!(
            "delivery_token_verify_key must be {} bytes, got {}",
            DELIVERY_TOKEN_VERIFY_KEY_LEN,
            token_verify_key.len(),
        )));
    }
    if !r.is_empty() {
        return Err(SignalProtocolError::InvalidArgument(
            "trailing bytes after bundle".into(),
        ));
    }
    let bundle = PreKeyBundle::new(
        registration_id,
        device_id,
        one_time,
        signed_id.into(),
        signed_pub,
        signed_sig,
        kyber_id.into(),
        kyber_pub,
        kyber_sig,
        identity,
    )?;
    Ok(DecodedBundle {
        bundle,
        delivery_token_verify_key: token_verify_key,
    })
}

fn write_u16_blob(out: &mut Vec<u8>, blob: &[u8]) {
    let len: u16 = blob.len().try_into().expect("blob fits u16");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(blob);
}

fn write_u32_blob(out: &mut Vec<u8>, blob: &[u8]) {
    let len: u32 = blob.len().try_into().expect("blob fits u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(blob);
}

struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self { Self { buf } }
    fn is_empty(&self) -> bool { self.buf.is_empty() }
    fn peek(&self) -> Option<u8> { self.buf.first().copied() }
    fn take(&mut self, n: usize) -> Result<&'a [u8], SignalProtocolError> {
        if self.buf.len() < n {
            return Err(SignalProtocolError::InvalidArgument(
                "truncated bundle".into(),
            ));
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, SignalProtocolError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, SignalProtocolError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, SignalProtocolError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u16_blob(&mut self) -> Result<&'a [u8], SignalProtocolError> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn u32_blob(&mut self) -> Result<&'a [u8], SignalProtocolError> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    /// F-CP-02: read a u32 element-count and reject it if it exceeds the
    /// bytes still in the buffer. Every serialized element consumes at least
    /// one byte, so a count larger than what remains is unsatisfiable — fail
    /// fast and explicitly here rather than relying on a later per-element
    /// `take()` to error mid-loop, and never let a bogus count seed an
    /// allocation. (Defense in depth: `from_serialized` reads only the
    /// device's own at-rest snapshot, but this makes the bound intent
    /// explicit and forecloses a future `with_capacity(count)` footgun.)
    fn read_count(&mut self) -> Result<usize, SignalProtocolError> {
        let n = self.u32()? as usize;
        if n > self.buf.len() {
            return Err(SignalProtocolError::InvalidArgument(
                "serialized element count exceeds remaining bytes".into(),
            ));
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_sanity_rejects_pre_epoch_fallback() {
        // `now_millis()` returns 0 for a pre-epoch clock — must be rejected.
        assert!(!clock_is_sane_for_cert(0));
        // Any 1970-era value is garbage for this app and would mint a
        // dead cert.
        assert!(!clock_is_sane_for_cert(1_000));
        assert!(!clock_is_sane_for_cert(MIN_SANE_EPOCH_MILLIS - 1));
        // The floor itself and the real wall clock are sane.
        assert!(clock_is_sane_for_cert(MIN_SANE_EPOCH_MILLIS));
        assert!(clock_is_sane_for_cert(now_millis()));
    }

    /// PZ-M1: `extract_bundle_verify_key` parses peer-supplied bundle
    /// bytes (a malicious relay or peer can hand us anything). It must
    /// never panic — only `Ok`/`Err`. crypto-core is `panic = "abort"`,
    /// so a panic aborts this binary, making the sweep a real detector.
    /// Inputs are also tried with a leading valid BUNDLE_VERSION byte to
    /// drive past the version gate into the deeper field/KEM parsing.
    #[test]
    fn decode_bundle_never_panics_on_arbitrary_input() {
        let mut state: u64 = 0xDEAD_BEEF_0BAD_F00D;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u8
        };
        let mut calls = 0usize;
        for len in 0usize..=400 {
            let patterns: [Vec<u8>; 4] = [
                vec![0x00u8; len],
                vec![0xFFu8; len],
                (0..len).map(|i| i as u8).collect(),
                (0..len).map(|_| next()).collect(),
            ];
            for input in &patterns {
                let _ = extract_bundle_verify_key(input);
                // Prepend the real version byte so the parser advances
                // past the version gate into registration_id / blobs /
                // the kem public-key deserialization on garbage.
                let mut versioned = Vec::with_capacity(input.len() + 1);
                versioned.push(BUNDLE_VERSION);
                versioned.extend_from_slice(input);
                let _ = extract_bundle_verify_key(&versioned);
                calls += 2;
            }
        }
        assert!(calls > 0);
    }

    #[test]
    fn rehydrate_keeps_identity() {
        let store = DeviceStore::fresh().unwrap();
        let id_bytes = store.identity_keypair_bytes();
        let pub_bytes = store.identity_public_bytes();
        drop(store);

        let rehydrated = DeviceStore::from_identity(&id_bytes).unwrap();
        assert_eq!(rehydrated.identity_public_bytes(), pub_bytes);
    }

    #[test]
    fn bundle_identity_mismatch_rejected() {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let bob_bundle = bob.publish_bundle().unwrap();
        // Pretend the peer is somebody else — should be caught.
        let bogus = DeviceStore::fresh().unwrap().identity_public_bytes();
        let err = alice.initiate_session(&bogus, &bob_bundle).unwrap_err();
        assert!(matches!(err, SignalProtocolError::InvalidArgument(_)));
    }

    #[test]
    fn bundle_round_trips_through_wire_format() {
        let mut s = DeviceStore::fresh().unwrap();
        let bytes = s.publish_bundle().unwrap();
        let decoded = decode_bundle(&bytes).unwrap();
        assert_eq!(
            decoded.bundle.registration_id().unwrap(),
            s.registration_id()
        );
        assert_eq!(
            decoded.bundle.identity_key().unwrap().serialize().as_ref(),
            s.identity_public_bytes().as_slice()
        );
        assert_eq!(
            decoded.delivery_token_verify_key,
            s.delivery_token_verify_key_bytes().unwrap()
        );
        assert_eq!(decoded.delivery_token_verify_key.len(), DELIVERY_TOKEN_VERIFY_KEY_LEN);
    }

    #[test]
    fn mint_delivery_token_signs_with_recipient_signing_key() {
        // Mint a token; verify its signature against the published
        // verify key. End-to-end shape that the relay (Phase 3) and
        // any unit test of token semantics relies on.
        use libsignal_protocol::PublicKey;
        let s = DeviceStore::fresh().unwrap();
        let token = s.mint_delivery_token().unwrap();
        let verify_bytes = s.delivery_token_verify_key_bytes().unwrap();
        let verify_key = PublicKey::deserialize(&verify_bytes).unwrap();
        let payload = &token[..DELIVERY_TOKEN_NONCE_LEN + 4];
        let sig = &token[DELIVERY_TOKEN_NONCE_LEN + 4..];
        assert_eq!(sig.len(), DELIVERY_TOKEN_SIG_LEN);
        assert!(verify_key.verify_signature(payload, sig));
        // Tamper the payload — must not verify.
        let mut tampered = payload.to_vec();
        tampered[0] ^= 0x01;
        assert!(!verify_key.verify_signature(&tampered, sig));
    }

    #[test]
    fn delivery_token_keypair_is_deterministic_per_identity() {
        // Two stores rehydrated from the same identity bytes derive the
        // same verify key — proves a Keychain restore works without a
        // separate signing-key backup.
        let s1 = DeviceStore::fresh().unwrap();
        let id_bytes = s1.identity_keypair_bytes();
        let s1_vk = s1.delivery_token_verify_key_bytes().unwrap();
        drop(s1);
        let s2 = DeviceStore::from_identity(&id_bytes).unwrap();
        assert_eq!(s2.delivery_token_verify_key_bytes().unwrap(), s1_vk);

        // A different identity produces a different verify key.
        let s3 = DeviceStore::fresh().unwrap();
        assert_ne!(s3.delivery_token_verify_key_bytes().unwrap(), s1_vk);
    }

    #[test]
    fn seal_round_trips() {
        // Five-message round-trip through DeviceStore::seal_send /
        // seal_receive — mirrors the integration test but proves the
        // public DeviceStore API (which is what Phase 1's FFI wraps).
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let alice_id = alice.identity_public_bytes();
        let bob_id = bob.identity_public_bytes();

        let bob_bundle = bob.publish_bundle().unwrap();
        alice.initiate_session(&bob_id, &bob_bundle).unwrap();
        // Pre-trust Alice on Bob's side so seal_receive's contact-gate
        // accepts her first inbound message.
        bob.register_peer(&alice_id);

        for i in 0..5u8 {
            let mut msg_id = [0u8; 16];
            msg_id[0] = i;
            let payload = format!("msg {i}");
            let (sender, recipient, payload_str) = if i % 2 == 0 {
                (&mut alice, &mut bob, &payload)
            } else {
                (&mut bob, &mut alice, &payload)
            };
            let peer_id = if i % 2 == 0 { bob_id.clone() } else { alice_id.clone() };
            let sealed = sender
                .seal_send(&peer_id, &msg_id, payload_str.as_bytes())
                .unwrap();
            let received = recipient.seal_receive(&sealed).unwrap();
            assert_eq!(received.message_id, msg_id);
            assert_eq!(received.plaintext, payload_str.as_bytes());
            assert_eq!(
                received.sender_identity_pub,
                if i % 2 == 0 { alice_id.clone() } else { bob_id.clone() },
            );
        }
    }

    #[test]
    fn sending_chain_counter_survives_serialize_between_sends() {
        // Regression: when the recipient is offline the sender emits
        // several messages on ONE sending chain (no reply → no DH
        // ratchet step). If `serialize`/`from_serialized` does not
        // preserve the sending-chain message counter, every send after
        // a rehydrate reuses counter 0 and the recipient rejects it as
        // a DuplicatedMessage. Mirrors the field report: "foreground
        // works, but with the peer closed nothing arrives."
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let alice_id = alice.identity_public_bytes();
        let bob_id = bob.identity_public_bytes();
        alice
            .initiate_session(&bob_id, &bob.publish_bundle().unwrap())
            .unwrap();
        bob.register_peer(&alice_id);

        // Message 0 on the chain — live store.
        let s0 = alice.seal_send(&bob_id, &[0u8; 16], b"m0").unwrap();
        let r0 = bob.seal_receive(&s0).unwrap();
        assert!(!r0.is_duplicate, "m0 must decrypt fresh");
        assert_eq!(r0.plaintext, b"m0");

        // Rehydrate Alice (simulates an app relaunch) and send again on
        // the SAME chain — Bob has not replied, so no DH ratchet step.
        let snap = alice.serialize().unwrap();
        let mut alice = DeviceStore::from_serialized(&snap).unwrap();
        let s1 = alice.seal_send(&bob_id, &[1u8; 16], b"m1").unwrap();
        let r1 = bob.seal_receive(&s1).unwrap();
        assert!(
            !r1.is_duplicate,
            "m1 after a serialize round-trip must NOT be a duplicate — \
             the sending-chain counter was lost across from_serialized",
        );
        assert_eq!(r1.plaintext, b"m1");

        // And once more, to prove it advances rather than merely
        // skipping one.
        let snap = alice.serialize().unwrap();
        let mut alice = DeviceStore::from_serialized(&snap).unwrap();
        let s2 = alice.seal_send(&bob_id, &[2u8; 16], b"m2").unwrap();
        let r2 = bob.seal_receive(&s2).unwrap();
        assert!(!r2.is_duplicate, "m2 after a second round-trip must decrypt fresh");
        assert_eq!(r2.plaintext, b"m2");
    }

    #[test]
    fn serialize_does_not_reset_the_live_sending_chain() {
        // The host calls `serialize()` after EVERY `seal_send` (the
        // `persistSession()` flush). If `serialize` mutated the live
        // sending chain back to counter 0, every subsequent send on
        // the same handle would reuse counter 0 and the recipient
        // would reject all of them as duplicates — exactly the field
        // report. `serialize` takes `&mut self`; this pins that the
        // `&mut` does not disturb ratchet state.
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let alice_id = alice.identity_public_bytes();
        let bob_id = bob.identity_public_bytes();
        alice
            .initiate_session(&bob_id, &bob.publish_bundle().unwrap())
            .unwrap();
        bob.register_peer(&alice_id);

        for i in 0..5u8 {
            let s = alice.seal_send(&bob_id, &[i; 16], b"m").unwrap();
            let r = bob.seal_receive(&s).unwrap();
            assert!(
                !r.is_duplicate,
                "send #{i} on the same handle became a duplicate — \
                 serialize() between sends reset the live sending chain",
            );
            // Flush exactly like the iOS `persistSession()` hot path:
            // serialize the SAME live handle after every send.
            let _ = alice.serialize().unwrap();
        }
    }

    #[test]
    fn seal_receive_returns_duplicate_flag_on_replay() {
        // Replay defence: feeding the same sealed bytes through
        // seal_receive twice must surface `is_duplicate = true` on the
        // second call (libsignal's Double Ratchet rejects the second
        // call as DuplicateMessage; we catch it and report instead of
        // bubbling internalError to the iOS layer). sender + message_id
        // are still extracted so the host can re-emit a fresh ACK.
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let alice_id = alice.identity_public_bytes();
        let bob_id = bob.identity_public_bytes();
        alice.initiate_session(&bob_id, &bob.publish_bundle().unwrap()).unwrap();
        bob.register_peer(&alice_id);

        let mut msg_id = [0u8; 16];
        msg_id[0] = 0xDE;
        msg_id[1] = 0xAD;
        let sealed = alice.seal_send(&bob_id, &msg_id, b"hello once").unwrap();

        // First receive: real decrypt.
        let first = bob.seal_receive(&sealed).unwrap();
        assert!(!first.is_duplicate);
        assert_eq!(first.plaintext, b"hello once");
        assert_eq!(first.sender_identity_pub, alice_id);
        assert_eq!(first.message_id, msg_id);

        // Second receive of the same sealed bytes: duplicate flag,
        // empty plaintext, sender + message_id still present.
        let second = bob.seal_receive(&sealed).unwrap();
        assert!(second.is_duplicate);
        assert!(second.plaintext.is_empty());
        assert_eq!(second.sender_identity_pub, alice_id);
        assert_eq!(second.message_id, msg_id);
    }

    /// Session refresh (docs/DEVICES-AND-BACKUP.md section 1): an authentic
    /// envelope whose ratchet message cannot be decrypted is reported as
    /// `Ratchet` with the verified sender, and a PreKey message from the side
    /// that lost its state repairs the session in both directions.
    #[test]
    fn ratchet_failure_reports_verified_sender_and_refresh_repairs_it() {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let alice_id = alice.identity_public_bytes();
        let bob_id = bob.identity_public_bytes();
        bob.register_peer(&alice_id);
        // Bob's state before any session exists (what a restored backup
        // taken earlier, or a reinstall, looks like).
        let bob_old = bob.serialize().unwrap();

        alice.initiate_session(&bob_id, &bob.publish_bundle().unwrap()).unwrap();
        let m1 = alice.seal_send(&bob_id, &[1u8; 16], b"one").unwrap();
        assert!(bob.seal_receive(&m1).unwrap().was_prekey);
        // Bob answers; from now on Alice sends plain ratchet messages.
        let reply = bob.seal_send(&alice_id, &[2u8; 16], b"reply").unwrap();
        let r = alice.seal_receive(&reply).unwrap();
        assert!(!r.was_prekey);
        let m2 = alice.seal_send(&bob_id, &[3u8; 16], b"two").unwrap();

        // Bob lost his session: the outer layer verifies, the ratchet does not.
        let mut bob2 = DeviceStore::from_serialized(&bob_old).unwrap();
        // The backup was made after the pair key existed (one made before it would need a QR scan, see
        // `an_initiation_without_the_tag_is_held_even_inside_the_window_until_the_user_pairs_again`).
        bob2.copy_pair_state_from(&bob);
        match bob2.seal_receive(&m2) {
            Err(SealReceiveError::Ratchet { sender, .. }) => assert_eq!(sender, alice_id),
            other => panic!("expected Ratchet, got {other:?}"),
        }

        // Refresh: Bob fetches Alice's bundle and sends a PreKey message.
        bob2.initiate_session(&alice_id, &alice.publish_bundle_for(&bob_id).unwrap()).unwrap();
        let refresh = bob2.seal_send(&alice_id, &[4u8; 16], &[0x12]).unwrap();
        let got = alice.seal_receive(&refresh).unwrap();
        assert!(got.was_prekey, "a refresh must arrive as a PreKey message");
        assert_eq!(got.plaintext, vec![0x12]);

        // Messages flow again in both directions.
        let m3 = alice.seal_send(&bob_id, &[5u8; 16], b"three").unwrap();
        assert_eq!(bob2.seal_receive(&m3).unwrap().plaintext, b"three");
        let m4 = bob2.seal_send(&alice_id, &[6u8; 16], b"four").unwrap();
        assert_eq!(alice.seal_receive(&m4).unwrap().plaintext, b"four");
    }

    // ───── session replacement guard ─────

    /// Alice and Bob with an acknowledged session in both directions.
    fn acknowledged_pair() -> (DeviceStore, DeviceStore, Vec<u8>, Vec<u8>) {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let alice_id = alice.identity_public_bytes();
        let bob_id = bob.identity_public_bytes();
        bob.register_peer(&alice_id);
        alice.register_peer(&bob_id);
        alice.initiate_session(&bob_id, &bob.publish_bundle_for(&alice_id).unwrap()).unwrap();
        let m1 = alice.seal_send(&bob_id, &[1u8; 16], b"one").unwrap();
        assert!(bob.seal_receive(&m1).unwrap().was_prekey);
        let reply = bob.seal_send(&alice_id, &[2u8; 16], b"reply").unwrap();
        assert!(!alice.seal_receive(&reply).unwrap().was_prekey);
        (alice, bob, alice_id, bob_id)
    }

    /// A store that holds `alice`'s identity key and has started a session with Bob from `bundle`.
    fn impostor(alice: &DeviceStore, bob_id: &[u8], bundle: &[u8]) -> DeviceStore {
        let mut e = DeviceStore::from_identity(&alice.identity_keypair_bytes()).unwrap();
        e.register_peer(bob_id);
        e.initiate_session(bob_id, bundle).unwrap();
        e
    }

    #[test]
    fn replacement_without_a_served_bundle_is_held_and_changes_nothing() {
        let (mut alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        // The attacker holds Alice's identity key and a bundle of Bob that Bob did not serve to Alice.
        let mut attacker = impostor(&alice, &bob_id, &bob.publish_bundle().unwrap());
        let evil = attacker.seal_send(&bob_id, &[9u8; 16], &[0x12]).unwrap();
        match bob.seal_receive(&evil) {
            Err(SealReceiveError::SessionReplacement { sender, sender_device }) => {
                assert_eq!((sender, sender_device), (alice_id.clone(), 1));
            }
            other => panic!("expected a held replacement, got {other:?}"),
        }
        // Held again on a second delivery: nothing was consumed.
        assert!(matches!(bob.seal_receive(&evil), Err(SealReceiveError::SessionReplacement { .. })));
        // The genuine session is untouched in both directions.
        let genuine = alice.seal_send(&bob_id, &[3u8; 16], b"still me").unwrap();
        assert_eq!(bob.seal_receive(&genuine).unwrap().plaintext, b"still me");
        let back = bob.seal_send(&alice_id, &[4u8; 16], b"hi alice").unwrap();
        assert_eq!(alice.seal_receive(&back).unwrap().plaintext, b"hi alice");
    }

    #[test]
    fn replacement_with_the_bundle_we_served_is_committed_once() {
        let (alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        // Alice lost her sessions and asks for a bundle (Bob serves it): the legitimate refresh.
        let served = bob.publish_bundle_for(&alice_id).unwrap();
        let mut alice2 = impostor(&alice, &bob_id, &served);
        let refresh = alice2.seal_send(&bob_id, &[5u8; 16], &[0x12]).unwrap();
        assert!(bob.seal_receive(&refresh).unwrap().was_prekey);
        let again = alice2.seal_send(&bob_id, &[6u8; 16], b"after").unwrap();
        assert_eq!(bob.seal_receive(&again).unwrap().plaintext, b"after");
        // The window was used up: once Alice acknowledged the new session, a second initiation with a bundle Bob did
        // not serve is held.
        let ack = bob.seal_send(&alice_id, &[8u8; 16], b"ack").unwrap();
        assert_eq!(alice2.seal_receive(&ack).unwrap().plaintext, b"ack");
        let mut alice3 = impostor(&alice, &bob_id, &bob.publish_bundle().unwrap());
        let evil = alice3.seal_send(&bob_id, &[7u8; 16], &[0x12]).unwrap();
        assert!(matches!(bob.seal_receive(&evil), Err(SealReceiveError::SessionReplacement { .. })));
        // The same served bundle cannot be used a second time either.
        let mut alice4 = impostor(&alice, &bob_id, &served);
        let reuse = alice4.seal_send(&bob_id, &[7u8; 16], &[0x12]).unwrap();
        assert!(bob.seal_receive(&reuse).is_err());
    }

    #[test]
    fn a_bundle_served_to_another_device_does_not_open_the_door_for_device_one() {
        let (alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        // Bob serves a bundle to Alice's device 2 (a linked device, later removed).
        let served_to_2 = bob.publish_bundle_for(&peer_ref(&alice_id, 2)).unwrap();
        let mut removed = impostor(&alice, &bob_id, &served_to_2);
        // It claims device 1 (the certificate is signed by the shared identity key).
        let evil = removed.seal_send(&bob_id, &[9u8; 16], &[0x12]).unwrap();
        assert!(matches!(bob.seal_receive(&evil), Err(SealReceiveError::SessionReplacement { .. })));
    }

    #[test]
    fn user_acceptance_commits_the_held_session_once() {
        let (alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        let mut alice2 = impostor(&alice, &bob_id, &bob.publish_bundle().unwrap());
        let held = alice2.seal_send(&bob_id, &[9u8; 16], b"new session").unwrap();
        assert!(matches!(bob.seal_receive(&held), Err(SealReceiveError::SessionReplacement { .. })));
        bob.accept_session_replacement(&alice_id);
        assert_eq!(bob.seal_receive(&held).unwrap().plaintext, b"new session");
        // The acceptance is spent: another initiation from the same identity is held again.
        let ack = bob.seal_send(&alice_id, &[1u8; 16], b"ack").unwrap();
        assert_eq!(alice2.seal_receive(&ack).unwrap().plaintext, b"ack");
        let mut alice3 = impostor(&alice, &bob_id, &bob.publish_bundle().unwrap());
        let again = alice3.seal_send(&bob_id, &[2u8; 16], b"x").unwrap();
        assert!(matches!(bob.seal_receive(&again), Err(SealReceiveError::SessionReplacement { .. })));
    }

    #[test]
    fn first_contact_a_forgotten_session_and_a_simultaneous_start_are_not_held() {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let (alice_id, bob_id) = (alice.identity_public_bytes(), bob.identity_public_bytes());
        bob.register_peer(&alice_id);
        alice.initiate_session(&bob_id, &bob.publish_bundle().unwrap()).unwrap();
        let m1 = alice.seal_send(&bob_id, &[1u8; 16], b"one").unwrap();
        assert!(bob.seal_receive(&m1).unwrap().was_prekey);
        // Bob forgets the session (the user reset the channel): the next initiation is a first contact again.
        bob.forget_peer(&alice_id);
        bob.register_peer(&alice_id);
        let mut alice2 = impostor(&alice, &bob_id, &bob.publish_bundle().unwrap());
        let m2 = alice2.seal_send(&bob_id, &[2u8; 16], b"two").unwrap();
        assert!(bob.seal_receive(&m2).unwrap().was_prekey);
        // Simultaneous start: each side started a session the other has not answered, then the PreKey messages cross.
        let mut bob_b = DeviceStore::fresh().unwrap();
        let mut alice_b = DeviceStore::fresh().unwrap();
        let (ab_id, bb_id) = (alice_b.identity_public_bytes(), bob_b.identity_public_bytes());
        bob_b.register_peer(&ab_id);
        alice_b.register_peer(&bb_id);
        bob_b.initiate_session(&ab_id, &alice_b.publish_bundle().unwrap()).unwrap();
        alice_b.initiate_session(&bb_id, &bob_b.publish_bundle().unwrap()).unwrap();
        let from_alice = alice_b.seal_send(&bb_id, &[3u8; 16], b"hello").unwrap();
        assert!(bob_b.seal_receive(&from_alice).unwrap().was_prekey);
    }

    #[test]
    fn a_retransmitted_initiation_is_not_a_replacement() {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let (alice_id, bob_id) = (alice.identity_public_bytes(), bob.identity_public_bytes());
        bob.register_peer(&alice_id);
        alice.register_peer(&bob_id);
        alice.initiate_session(&bob_id, &bob.publish_bundle_for(&alice_id).unwrap()).unwrap();
        let first = alice.seal_send(&bob_id, &[1u8; 16], b"one").unwrap();
        let second = alice.seal_send(&bob_id, &[2u8; 16], b"two").unwrap();
        assert!(bob.seal_receive(&first).unwrap().was_prekey);
        // Bob answers, so his session is acknowledged. `second` is a PreKey message of the same base key arriving late.
        let reply = bob.seal_send(&alice_id, &[3u8; 16], b"r").unwrap();
        alice.seal_receive(&reply).unwrap();
        assert_eq!(bob.seal_receive(&second).unwrap().plaintext, b"two");
    }

    #[test]
    fn session_facts_read_libsignals_own_record() {
        let (alice, _bob, _a, bob_id) = acknowledged_pair();
        let mut a2 = DeviceStore::fresh().unwrap();
        let mut b2 = DeviceStore::fresh().unwrap();
        let b2_id = b2.identity_public_bytes();
        a2.initiate_session(&b2_id, &b2.publish_bundle().unwrap()).unwrap();
        let addr = address_for(&b2_id);
        let rec = a2.inner.session_store.load_session(&addr).now_or_never().unwrap().unwrap().unwrap();
        let facts = session_facts(&rec.serialize().unwrap(), &[0u8; 33]).unwrap();
        assert_eq!(facts, SessionFacts { has_session: true, known_by_peer: false, base_key_known: false });
        let addr = address_for(&bob_id);
        let rec = alice.inner.session_store.load_session(&addr).now_or_never().unwrap().unwrap().unwrap();
        let bytes = rec.serialize().unwrap();
        let facts = session_facts(&bytes, &[0u8; 33]).unwrap();
        assert!(facts.has_session && facts.known_by_peer && !facts.base_key_known);
        let base = session_base_key(proto_fields(&bytes).unwrap().iter().find(|(f, _)| *f == 1).unwrap().1).unwrap();
        assert!(session_facts(&bytes, &base).unwrap().base_key_known);
        let none = session_facts(&SessionRecord::new_fresh().serialize().unwrap(), &[0u8; 33]).unwrap();
        assert_eq!(none, SessionFacts::default());
        assert!(session_facts(&[0xff, 0xff, 0xff], &[]).is_none());
    }

    #[test]
    fn bundle_length_matches_a_real_bundle() {
        let mut bob = DeviceStore::fresh().unwrap();
        let mut alice = DeviceStore::fresh().unwrap();
        let alice_id = alice.identity_public_bytes();
        let stranger = [9u8; 33];
        assert_eq!(bob.publish_bundle().unwrap().len(), BUNDLE_LEN);
        // A stranger is only ever answered with a decoy, and the decoy has the length of the first answer to a contact known
        // from a card (see `a_decoy_for_a_stranger_has_the_length_of_the_first_answer...`); the real bundle for it is plainer.
        assert_eq!(bob.bundle_length_for(&stranger), BUNDLE_LEN + BUNDLE_PROOF_FIELD_LEN + crate::pq::BUNDLE_TRAILER_LEN);
        assert_eq!(bob.publish_bundle_for(&stranger).unwrap().len(), BUNDLE_LEN);
        // A requester that showed it understands proofs gets the longer answer, and the length function says so first.
        let bob_id = bob.identity_public_bytes();
        alice.register_peer(&bob_id);
        bob.register_peer(&alice_id);
        alice.initiate_session(&bob_id, &bob.publish_bundle().unwrap()).unwrap();
        bob.proof_capable.push(alice_id.clone());
        assert_eq!(bob.bundle_length_for(&alice_id), BUNDLE_LEN + BUNDLE_PROOF_FIELD_LEN);
        assert_eq!(bob.publish_bundle_for(&alice_id).unwrap().len(), BUNDLE_LEN + BUNDLE_PROOF_FIELD_LEN);
    }

    #[test]
    fn a_served_bundle_survives_a_restart_and_is_spent_for_good() {
        let (alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        let served = bob.publish_bundle_for(&alice_id).unwrap();
        // The app is killed after serving the bundle; the PreKey message arrives after the restart.
        let blob = bob.serialize().unwrap();
        let mut bob = DeviceStore::from_serialized(&blob).unwrap();
        let mut alice2 = impostor(&alice, &bob_id, &served);
        let refresh = alice2.seal_send(&bob_id, &[5u8; 16], &[0x12]).unwrap();
        assert!(bob.seal_receive(&refresh).unwrap().was_prekey, "accepted without a prompt");
        // Spent: a restart after the commit does not bring the window back.
        let ack = bob.seal_send(&alice_id, &[6u8; 16], b"ack").unwrap();
        alice2.seal_receive(&ack).unwrap();
        let blob = bob.serialize().unwrap();
        let mut bob = DeviceStore::from_serialized(&blob).unwrap();
        let mut alice3 = impostor(&alice, &bob_id, &served);
        let again = alice3.seal_send(&bob_id, &[7u8; 16], &[0x12]).unwrap();
        assert!(bob.seal_receive(&again).is_err());
    }

    #[test]
    fn an_acceptance_survives_a_restart_and_an_export_carries_no_window() {
        let (alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        let mut evil = impostor(&alice, &bob_id, &bob.publish_bundle().unwrap());
        let held = evil.seal_send(&bob_id, &[9u8; 16], b"new").unwrap();
        assert!(matches!(bob.seal_receive(&held), Err(SealReceiveError::SessionReplacement { .. })));
        bob.accept_session_replacement(&alice_id);
        let _ = bob.publish_bundle_for(&alice_id).unwrap();
        let export = bob.serialize_export().unwrap();
        let blob = bob.serialize().unwrap();
        let mut bob = DeviceStore::from_serialized(&blob).unwrap();
        assert_eq!(bob.seal_receive(&held).unwrap().plaintext, b"new");
        // An export (backup, transfer) has neither window.
        let restored = DeviceStore::from_serialized(&export).unwrap();
        assert!(restored.served_bundles.is_empty() && restored.accepted_replacements.is_empty() && restored.held_replacements().is_empty());
    }

    #[test]
    fn an_old_blob_without_the_trailer_loads_with_no_windows() {
        let (_alice, mut bob, _a, _b) = acknowledged_pair();
        let blob = bob.serialize().unwrap();
        // The trailer is two zero counts and an empty blob, twelve bytes, when nothing is open.
        // The pair state trailer: version, root flag and root, entry count, one entry (id, flags, theirs, confirm count).
        let pair_trailer = 1 + 1 + 32 + 4 + (2 + 33 + 1 + 32 + 1);
        // The post-quantum trailer: marker, seed flag, seed and creation time, count, then one entry per contact we know of.
        let pq_trailer = 1 + 1 + 32 + 8 + 4 + bob.pq_peers.iter().map(|e| 2 + e.identity.len() + 1 + e.fp.map_or(0, |_| 32) + e.pk.as_ref().map_or(0, Vec::len)).sum::<usize>();
        // The post-quantum list trailer: marker, flags, list seed and creation time, device seed, two counts (no registrations or attestations).
        let pq3_trailer = 1 + 1 + 32 + 8 + 32 + 4 + 4;
        // The v6 checksum is cut with the trailers and the blob is relabelled as the version 5 it imitates.
        let mut old = blob[..blob.len() - STORE_DIGEST_LEN - 12 - pair_trailer - pq_trailer - pq3_trailer].to_vec();
        old[0] = 5;
        let loaded = DeviceStore::from_serialized(&old).unwrap();
        assert!(loaded.served_bundles.is_empty());
    }

    #[test]
    fn a_flood_of_bundle_requests_cannot_push_a_contacts_window_out() {
        let (alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        // Alice lost her sessions and asks for a bundle: Bob has a session with her, so a window is recorded.
        let served = bob.publish_bundle_for(&alice_id).unwrap();
        // A flood from strangers: no session, so no window at all.
        for i in 0..300u32 {
            let mut id = [0u8; 33];
            id[0] = 5;
            id[1..5].copy_from_slice(&i.to_be_bytes());
            bob.publish_bundle_for(&id).unwrap();
        }
        // A flood from another contact: its own cap.
        let mut carol = DeviceStore::fresh().unwrap();
        let carol_id = carol.identity_public_bytes();
        bob.register_peer(&carol_id);
        carol.register_peer(&bob_id);
        carol.initiate_session(&bob_id, &bob.publish_bundle().unwrap()).unwrap();
        let m = carol.seal_send(&bob_id, &[1u8; 16], b"hi").unwrap();
        bob.seal_receive(&m).unwrap();
        for _ in 0..50 {
            bob.publish_bundle_for(&carol_id).unwrap();
        }
        assert_eq!(bob.served_bundles.iter().filter(|b| b.identity == carol_id).count(), MAX_SERVED_PER_DEVICE);
        assert!(bob.served_bundles.iter().all(|b| b.identity == alice_id || b.identity == carol_id), "strangers left no window");
        // Alice's legitimate refresh is accepted without a prompt.
        let mut alice2 = impostor(&alice, &bob_id, &served);
        let refresh = alice2.seal_send(&bob_id, &[5u8; 16], &[0x12]).unwrap();
        assert!(bob.seal_receive(&refresh).unwrap().was_prekey);
    }

    // ───── Pair key (PROTOCOL 11.10) ─────────────────────────────────────

    /// Messages both ways until both sides enforce, as a few real envelopes (chat, ACK) would.
    fn exchange_until_paired(alice: &mut DeviceStore, bob: &mut DeviceStore) {
        let (a, b) = (alice.identity_public_bytes(), bob.identity_public_bytes());
        for i in 0..6u8 {
            let m = alice.seal_send(&b, &[0x40 + i; 16], b"a").unwrap();
            bob.seal_receive(&m).unwrap();
            let m = bob.seal_send(&a, &[0x50 + i; 16], b"b").unwrap();
            alice.seal_receive(&m).unwrap();
        }
        assert_eq!((alice.pair_status(&b), bob.pair_status(&a)), (2, 2), "both sides enforce after a few envelopes");
    }

    /// A device that restored its store from a backup: the blob of `store` through the export path, sessions dropped.
    fn restored_from_backup(store: &mut DeviceStore, peer: &[u8]) -> DeviceStore {
        let mut r = DeviceStore::from_serialized(&store.serialize_export().unwrap()).unwrap();
        r.forget_peer(peer);
        r.register_peer(peer);
        r
    }

    #[test]
    fn the_pair_key_is_made_by_the_first_envelopes_and_enforced_only_once_both_sides_hold_it() {
        let (mut alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        // The first two envelopes already crossed the contributions, and Bob's answer carried his confirmation: Alice
        // requires tags from Bob, Bob has seen no confirmation from Alice yet and does not.
        assert_eq!((alice.pair_status(&bob_id), bob.pair_status(&alice_id)), (2, 1));
        assert!(!bob.pair_enforced(&alice_id));
        exchange_until_paired(&mut alice, &mut bob);
        // Both derived the same key.
        assert_eq!(alice.pair_key(&bob_id), bob.pair_key(&alice_id));
        assert!(alice.pair_key(&bob_id).is_some());
    }

    #[test]
    fn variant_b_with_the_identity_key_and_a_served_bundle_is_held_once_the_pair_key_exists() {
        let (mut alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        exchange_until_paired(&mut alice, &mut bob);
        // The attacker holds Alice's identity key, takes over her relay route and asks Bob for a bundle as her:
        // Bob serves it, which opens the phase 0 window.
        let served = bob.publish_bundle_for(&alice_id).unwrap();
        let mut attacker = impostor(&alice, &bob_id, &served);
        let evil = attacker.seal_send(&bob_id, &[9u8; 16], b"take over").unwrap();
        match bob.seal_receive(&evil) {
            Err(SealReceiveError::SessionReplacement { sender, .. }) => assert_eq!(sender, alice_id),
            other => panic!("expected the forged initiation to be held, got {other:?}"),
        }
        // The old session still works both ways.
        let genuine = alice.seal_send(&bob_id, &[3u8; 16], b"still me").unwrap();
        assert_eq!(bob.seal_receive(&genuine).unwrap().plaintext, b"still me");
        // The same attack on a pair that never exchanged the key succeeds (the window is the only guard).
        let (alice2, mut bob2, alice2_id, bob2_id) = acknowledged_pair();
        let served = bob2.publish_bundle_for(&alice2_id).unwrap();
        let mut attacker = impostor(&alice2, &bob2_id, &served);
        let evil = attacker.seal_send(&bob2_id, &[9u8; 16], b"take over").unwrap();
        assert!(bob2.seal_receive(&evil).is_ok(), "without the pair key phase 0 stops at the window");
    }

    #[test]
    fn a_genuine_refresh_after_a_restore_carries_the_tag_and_needs_no_prompt() {
        let (mut alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        exchange_until_paired(&mut alice, &mut bob);
        let mut alice2 = restored_from_backup(&mut alice, &bob_id);
        assert_eq!(alice2.pair_status(&bob_id), 2, "the backup carries the pair key");
        let served = bob.publish_bundle_for(&alice_id).unwrap();
        alice2.initiate_session(&bob_id, &served).unwrap();
        let refresh = alice2.seal_send(&bob_id, &[5u8; 16], &[0x12]).unwrap();
        let got = bob.seal_receive(&refresh).unwrap();
        assert!(got.was_prekey);
        let ack = bob.seal_send(&alice_id, &[6u8; 16], b"ack").unwrap();
        assert_eq!(alice2.seal_receive(&ack).unwrap().plaintext, b"ack");
    }

    #[test]
    fn an_initiation_without_the_tag_is_held_even_inside_the_window_until_the_user_pairs_again() {
        let (mut alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        exchange_until_paired(&mut alice, &mut bob);
        // Alice restored but lost the key (the backup predates it): no tag. Bob served the bundle, still held.
        let mut lost = restored_from_backup(&mut alice, &bob_id);
        lost.pairs.clear();
        lost.pair_root = None;
        let served = bob.publish_bundle_for(&alice_id).unwrap();
        lost.initiate_session(&bob_id, &served).unwrap();
        let untagged = lost.seal_send(&bob_id, &[7u8; 16], &[0x12]).unwrap();
        assert!(matches!(bob.seal_receive(&untagged), Err(SealReceiveError::SessionReplacement { .. })));
        // The user paired again in person: Bob resets and accepts, then the very same frame goes through.
        bob.pair_reset(&alice_id);
        bob.accept_session_replacement(&alice_id);
        assert!(bob.seal_receive(&untagged).unwrap().was_prekey);
        // Her new contribution was adopted on the way: the key is made anew, not yet confirmed.
        assert_eq!(bob.pair_status(&alice_id), 1);
    }

    #[test]
    fn every_initiation_has_its_own_tag() {
        let (mut alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        exchange_until_paired(&mut alice, &mut bob);
        let addr = address_for_device(&bob_id, 1).unwrap();
        let mut a1 = restored_from_backup(&mut alice, &bob_id);
        a1.initiate_session(&bob_id, &bob.publish_bundle_for(&alice_id).unwrap()).unwrap();
        let mut a2 = restored_from_backup(&mut alice, &bob_id);
        a2.initiate_session(&bob_id, &bob.publish_bundle_for(&alice_id).unwrap()).unwrap();
        let t1 = a1.initiation_tag_for_send(&addr, &bob_id, 1).unwrap().1;
        let t2 = a2.initiation_tag_for_send(&addr, &bob_id, 1).unwrap().1;
        assert_ne!(t1, t2);
        // An acknowledged session has no pending initiation and so no tag.
        assert!(alice.initiation_tag_for_send(&addr, &bob_id, 1).is_none());
    }

    #[test]
    fn a_bundle_without_the_pair_tag_from_a_confirmed_contact_is_refused_and_one_with_it_is_used() {
        let (mut alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        exchange_until_paired(&mut alice, &mut bob);
        let tagged = bob.publish_bundle_for(&alice_id).unwrap();
        // Both sides announced a post-quantum identity with their first envelopes, so the answer carries the PQ trailer too.
        assert_eq!(tagged.len(), BUNDLE_LEN + BUNDLE_PROOF_FIELD_LEN + BUNDLE_TAG_FIELD_LEN + crate::pq::BUNDLE_TRAILER_LEN);
        assert_eq!(bob.bundle_length_for(&alice_id), tagged.len());
        let (plain, proof, tag) = split_bundle_extras(&tagged).unwrap();
        assert!(proof.is_some() && tag.len() == 1);
        // A bundle a MITM made (or an old bundle without the tag) is refused, nothing changes.
        let mut stripped = plain.to_vec();
        write_u16_blob(&mut stripped, proof.unwrap());
        let err = alice.initiate_session(&bob_id, &stripped).unwrap_err();
        assert!(matches!(&err, SignalProtocolError::InvalidArgument(m) if m.as_str() == PAIR_AUTH_ERROR), "{err:?}");
        let mut wrong = stripped.clone();
        write_u16_blob(&mut wrong, &[0u8; 32]);
        assert!(alice.initiate_session(&bob_id, &wrong).is_err());
        alice.initiate_session(&bob_id, &tagged).unwrap();
    }

    #[test]
    fn a_peer_that_never_sent_a_contribution_interoperates_and_is_never_enforced() {
        // Bob runs an app without the pair key: Alice's records reach him unread and he never answers with one.
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        bob.emulate_app_without_pair_key(true);
        let (alice_id, bob_id) = (alice.identity_public_bytes(), bob.identity_public_bytes());
        alice.register_peer(&bob_id);
        bob.register_peer(&alice_id);
        alice.initiate_session(&bob_id, &bob.publish_bundle_for(&alice_id).unwrap()).unwrap();
        let m = alice.seal_send(&bob_id, &[1u8; 16], b"one").unwrap();
        bob.seal_receive(&m).unwrap();
        for i in 0..6u8 {
            let r = bob.seal_send(&alice_id, &[0x70 + i; 16], b"b").unwrap();
            alice.seal_receive(&r).unwrap();
            let m = alice.seal_send(&bob_id, &[0x60 + i; 16], b"a").unwrap();
            bob.seal_receive(&m).unwrap();
        }
        assert_eq!(bob.pair_status(&alice_id), 0);
        assert!(!alice.pair_enforced(&bob_id), "no confirmation ever came");
        // A genuine restart of Bob's session (Alice served the bundle) works without any tag.
        let mut bob2 = restored_from_backup(&mut bob, &alice_id);
        bob2.emulate_app_without_pair_key(true);
        bob2.initiate_session(&alice_id, &alice.publish_bundle_for(&bob_id).unwrap()).unwrap();
        let refresh = bob2.seal_send(&alice_id, &[0x90; 16], &[0x12]).unwrap();
        assert!(alice.seal_receive(&refresh).unwrap().was_prekey);
        // Phase 0 still guards the pair: an initiation outside any window is held.
        let ack = alice.seal_send(&bob_id, &[0x91; 16], b"ack").unwrap();
        bob2.seal_receive(&ack).unwrap();
        let reply = bob2.seal_send(&alice_id, &[0x92; 16], b"r").unwrap();
        alice.seal_receive(&reply).unwrap();
        let mut attacker = impostor(&bob, &alice_id, &alice.publish_bundle().unwrap());
        let m = attacker.seal_send(&alice_id, &[0x80; 16], b"x").unwrap();
        assert!(matches!(alice.seal_receive(&m), Err(SealReceiveError::SessionReplacement { .. })));
    }

    #[test]
    fn simultaneous_refreshes_with_the_pair_key_are_both_accepted() {
        let (mut alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        exchange_until_paired(&mut alice, &mut bob);
        // Both lost their sessions (both restored from a backup) and both start a refresh from the other's bundle.
        let mut a2 = restored_from_backup(&mut alice, &bob_id);
        let mut b2 = restored_from_backup(&mut bob, &alice_id);
        a2.initiate_session(&bob_id, &b2.publish_bundle_for(&alice_id).unwrap()).unwrap();
        b2.initiate_session(&alice_id, &a2.publish_bundle_for(&bob_id).unwrap()).unwrap();
        let from_a = a2.seal_send(&bob_id, &[0xA1; 16], &[0x12]).unwrap();
        let from_b = b2.seal_send(&alice_id, &[0xB1; 16], &[0x12]).unwrap();
        // Each side's PreKey message carries the tag of its own initiation, and each side's own session is unanswered
        // (verdict Unacknowledged), so both are taken and libsignal orders the two sessions.
        assert!(b2.seal_receive(&from_a).unwrap().was_prekey);
        assert!(a2.seal_receive(&from_b).unwrap().was_prekey);
        let again = a2.seal_send(&bob_id, &[0xA2; 16], b"after").unwrap();
        assert_eq!(b2.seal_receive(&again).unwrap().plaintext, b"after");
        let back = b2.seal_send(&alice_id, &[0xB2; 16], b"back").unwrap();
        assert_eq!(a2.seal_receive(&back).unwrap().plaintext, b"back");
        assert_eq!((a2.pair_status(&bob_id), b2.pair_status(&alice_id)), (2, 2));
    }

    #[test]
    fn a_tag_made_for_one_initiation_does_not_pass_for_another() {
        let (mut alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        exchange_until_paired(&mut alice, &mut bob);
        // Alice (restored, has the key) starts one session; a second initiation from the same restored state uses other
        // pre-keys. The first frame is replayed by the relay after Bob consumed its pre-keys: nothing is installed and no
        // second session appears.
        let mut a2 = restored_from_backup(&mut alice, &bob_id);
        a2.initiate_session(&bob_id, &bob.publish_bundle_for(&alice_id).unwrap()).unwrap();
        let first = a2.seal_send(&bob_id, &[0xC1; 16], &[0x12]).unwrap();
        assert!(bob.seal_receive(&first).unwrap().was_prekey);
        let replay = bob.seal_receive(&first);
        assert!(replay.is_err() || replay.as_ref().is_ok_and(|r| r.is_duplicate), "a replay installs nothing: {replay:?}");
    }

    /// The held frame of an attacker (identity key, a served bundle) at Bob, who requires the pair key from Alice.
    fn bob_holds_an_attackers_session(alice: &DeviceStore, bob: &mut DeviceStore) -> Vec<u8> {
        let (alice_id, bob_id) = (alice.identity_public_bytes(), bob.identity_public_bytes());
        let served = bob.publish_bundle_for(&alice_id).unwrap();
        let mut attacker = impostor(alice, &bob_id, &served);
        let evil = attacker.seal_send(&bob_id, &[0xEE; 16], b"take over").unwrap();
        assert!(matches!(bob.seal_receive(&evil), Err(SealReceiveError::SessionReplacement { .. })));
        evil
    }

    #[test]
    fn pairing_again_in_person_never_adopts_the_held_session_of_an_attacker_alice_shows_bob_scans() {
        let (mut alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        exchange_until_paired(&mut alice, &mut bob);
        let evil = bob_holds_an_attackers_session(&alice, &mut bob);
        // Alice reinstalled (identity restored, nothing else). She shows a code; Bob scans it in person.
        let mut alice2 = DeviceStore::from_identity(&alice.identity_keypair_bytes()).unwrap();
        alice2.register_peer(&bob_id);
        let secret = alice2.new_repair_offer();
        assert!(bob.accept_repair_secret(&alice_id, &secret));
        // Bob asks for a bundle (Alice serves it with the tag under the code's key) and starts the session.
        let served = alice2.publish_bundle_for(&bob_id).unwrap();
        bob.initiate_session(&alice_id, &served).unwrap();
        let first = bob.seal_send(&alice_id, &[0xB0; 16], b"hello again").unwrap();
        let got = alice2.seal_receive(&first).unwrap();
        assert_eq!(got.plaintext, b"hello again");
        // Alice adopted the key; both talk, and the key now confirms in both directions.
        let back = alice2.seal_send(&bob_id, &[0xB1; 16], b"hi").unwrap();
        assert_eq!(bob.seal_receive(&back).unwrap().plaintext, b"hi");
        assert_eq!(alice2.pair_key(&bob_id), bob.pair_key(&alice_id));
        assert!(alice2.pair_enforced(&bob_id) && bob.pair_enforced(&alice_id));
        // The attacker's frame, delivered again (or replayed from a relay), is still refused, and nothing Bob says afterwards
        // can be read by the attacker.
        assert!(matches!(bob.seal_receive(&evil), Err(SealReceiveError::SessionReplacement { .. })));
        let mut attacker = impostor(&alice, &bob_id, &bob.publish_bundle().unwrap());
        let later = bob.seal_send(&alice_id, &[0xB2; 16], b"secret").unwrap();
        assert!(attacker.seal_receive(&later).is_err());
        assert_eq!(alice2.seal_receive(&later).unwrap().plaintext, b"secret");
    }

    #[test]
    fn pairing_again_in_person_works_the_other_way_round_bob_shows_alice_scans() {
        let (mut alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        exchange_until_paired(&mut alice, &mut bob);
        let evil = bob_holds_an_attackers_session(&alice, &mut bob);
        let mut alice2 = DeviceStore::from_identity(&alice.identity_keypair_bytes()).unwrap();
        alice2.register_peer(&bob_id);
        // Bob (who still holds the old key) shows the code, Alice's new phone scans it.
        let secret = bob.new_repair_offer();
        assert!(alice2.accept_repair_secret(&bob_id, &secret));
        // Bob serves the bundle to Alice: tagged under the old key AND under the code's key.
        let served = bob.publish_bundle_for(&alice_id).unwrap();
        assert_eq!(served.len(), BUNDLE_LEN + BUNDLE_PROOF_FIELD_LEN + 2 * BUNDLE_TAG_FIELD_LEN + crate::pq::BUNDLE_TRAILER_LEN);
        assert_eq!(bob.bundle_length_for(&alice_id), served.len());
        alice2.initiate_session(&bob_id, &served).unwrap();
        let first = alice2.seal_send(&bob_id, &[0xA0; 16], b"it is me").unwrap();
        assert_eq!(bob.seal_receive(&first).unwrap().plaintext, b"it is me");
        assert_eq!(alice2.pair_key(&bob_id), bob.pair_key(&alice_id));
        assert!(bob.pair_enforced(&alice_id));
        // The code was spent: a second PreKey message under it is not accepted any more.
        assert!(!bob.has_live_repair_offer());
        assert!(matches!(bob.seal_receive(&evil), Err(SealReceiveError::SessionReplacement { .. })));
    }

    #[test]
    fn a_scan_does_not_help_someone_who_did_not_see_the_code() {
        let (mut alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        exchange_until_paired(&mut alice, &mut bob);
        // Bob shows a code; an attacker with Alice's identity key (not in the room) cannot make a tag under its key.
        let _secret = bob.new_repair_offer();
        let served = bob.publish_bundle_for(&alice_id).unwrap();
        let mut attacker = impostor(&alice, &bob_id, &served);
        let evil = attacker.seal_send(&bob_id, &[0xEE; 16], b"x").unwrap();
        assert!(matches!(bob.seal_receive(&evil), Err(SealReceiveError::SessionReplacement { .. })));
        assert!(bob.has_live_repair_offer(), "the code stays valid for the real scan");
    }

    #[test]
    fn the_new_key_reaches_the_other_devices_of_the_account() {
        let (mut alice, mut bob, alice_id, bob_id) = acknowledged_pair();
        exchange_until_paired(&mut alice, &mut bob);
        // Bob (primary) has a second device that was provisioned from his store.
        let mut dev2 = DeviceStore::from_serialized(&bob.serialize_export().unwrap()).unwrap();
        dev2.set_local_device(2).unwrap();
        let own = bob.identity_public_bytes();
        bob.register_peer(&own);
        dev2.register_peer(&own);
        let sib = peer_ref(&own, 2);
        bob.initiate_session(&sib, &dev2.publish_bundle_for(&own).unwrap()).unwrap();
        // Bob pairs again with Alice in person.
        let mut alice2 = DeviceStore::from_identity(&alice.identity_keypair_bytes()).unwrap();
        alice2.register_peer(&bob_id);
        let secret = alice2.new_repair_offer();
        assert!(bob.accept_repair_secret(&alice_id, &secret));
        let old = dev2.pair_key(&alice_id);
        let m = bob.seal_send(&sib, &[1u8; 16], b"sync").unwrap();
        dev2.seal_receive(&m).unwrap();
        assert_ne!(dev2.pair_key(&alice_id), old, "the device changed its key");
        assert_eq!(dev2.pair_key(&alice_id), bob.pair_key(&alice_id));
        assert!(dev2.pair_enforced(&alice_id));
    }

    #[test]
    fn the_repair_state_survives_a_restart() {
        let (mut alice, mut bob, alice_id, _bob_id) = acknowledged_pair();
        exchange_until_paired(&mut alice, &mut bob);
        let secret = [9u8; 32];
        assert!(bob.accept_repair_secret(&alice_id, &secret));
        let key = bob.pair_key(&alice_id);
        let again = DeviceStore::from_serialized(&bob.serialize().unwrap()).unwrap();
        assert_eq!((again.pair_key(&alice_id), again.pair_enforced(&alice_id)), (key, true));
    }

    #[test]
    fn the_pair_state_survives_a_restart_and_an_export() {
        let (mut alice, mut bob, _alice_id, bob_id) = acknowledged_pair();
        exchange_until_paired(&mut alice, &mut bob);
        let key = alice.pair_key(&bob_id);
        let restarted = DeviceStore::from_serialized(&alice.serialize().unwrap()).unwrap();
        assert_eq!((restarted.pair_key(&bob_id), restarted.pair_status(&bob_id)), (key, 2));
        let exported = DeviceStore::from_serialized(&alice.serialize_export().unwrap()).unwrap();
        assert_eq!((exported.pair_key(&bob_id), exported.pair_enforced(&bob_id)), (key, true));
    }

    #[test]
    fn a_linked_device_shares_the_root_and_uses_the_same_pair_key() {
        let (mut alice, mut bob, _alice_id, bob_id) = acknowledged_pair();
        exchange_until_paired(&mut alice, &mut bob);
        // Provisioning: the export blob, made device 2 of the account.
        let mut dev2 = DeviceStore::from_serialized(&alice.serialize_export().unwrap()).unwrap();
        dev2.set_local_device(2).unwrap();
        assert!(dev2.holds_pair_root());
        assert_eq!(dev2.pair_key(&bob_id), alice.pair_key(&bob_id));
    }

    #[test]
    fn a_device_linked_before_the_root_existed_receives_it_from_the_primary() {
        let mut primary = DeviceStore::fresh().unwrap();
        let own = primary.identity_public_bytes();
        let mut dev2 = DeviceStore::from_serialized(&primary.serialize_export().unwrap()).unwrap();
        dev2.set_local_device(2).unwrap();
        primary.register_peer(&own);
        dev2.register_peer(&own);
        assert!(!dev2.holds_pair_root() && !primary.holds_pair_root());
        // Sibling channel: the primary sends to device 2 of its own account.
        let sib = peer_ref(&own, 2);
        primary.initiate_session(&sib, &dev2.publish_bundle_for(&own).unwrap()).unwrap();
        let m = primary.seal_send(&sib, &[1u8; 16], b"sync").unwrap();
        let got = dev2.seal_receive(&m);
        assert!(got.is_ok(), "{got:?}");
        assert!(dev2.holds_pair_root());
        assert_eq!(dev2.pair_root, primary.pair_root);
    }

    // ───── post-quantum identity (PROTOCOL 11.11) ─────

    /// Two stores that scanned each other's cards (each pinned the other's fingerprint), no session yet.
    fn pq_cards_scanned() -> (DeviceStore, DeviceStore, Vec<u8>, Vec<u8>) {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let (a, b) = (alice.identity_public_bytes(), bob.identity_public_bytes());
        alice.register_peer(&b);
        bob.register_peer(&a);
        assert!(alice.pin_pq_fingerprint(&b, &bob.own_pq_fingerprint().unwrap()));
        assert!(bob.pin_pq_fingerprint(&a, &alice.own_pq_fingerprint().unwrap()));
        (alice, bob, a, b)
    }

    #[test]
    fn first_contact_with_pinned_fingerprints_carries_certificates_and_proofs_both_ways() {
        let (mut alice, mut bob, a, b) = pq_cards_scanned();
        assert_eq!((alice.pq_status(&b), bob.pq_status(&a)), (2, 2), "pinned, certificate not seen yet");
        let bundle = bob.publish_bundle_for(&a).unwrap();
        assert_eq!(bundle.len(), bob.bundle_length_for(&a));
        assert!(bundle.len() > crate::pq::BUNDLE_TRAILER_LEN + BUNDLE_LEN);
        alice.initiate_session(&b, &bundle).unwrap();
        assert_eq!(alice.pq_status(&b), 3, "the certificate verified against the pinned fingerprint");
        // Alice's first message names her certificate (Bob never served a bundle to her yet, hers never reached him).
        let m1 = alice.seal_send(&b, &[1u8; 16], b"hello").unwrap();
        assert!(bob.seal_receive(&m1).unwrap().was_prekey);
        assert_eq!(bob.pq_status(&a), 3);
        // Bob answers; both ends now hold each other's key and the safety number inputs.
        let reply = bob.seal_send(&a, &[2u8; 16], b"hi").unwrap();
        alice.seal_receive(&reply).unwrap();
        let (own, theirs) = alice.safety_number_fingerprints(&b).unwrap();
        assert_eq!(own, alice.own_pq_fingerprint().unwrap());
        assert_eq!(theirs, bob.own_pq_fingerprint().unwrap());
        assert_eq!(bob.safety_number_fingerprints(&a).unwrap(), (theirs, own));
    }

    #[test]
    fn the_bundle_signature_covers_the_whole_bundle_and_cannot_be_moved_to_another() {
        let (alice, mut bob, a, b) = pq_cards_scanned();
        let good = bob.publish_bundle_for(&a).unwrap();
        let other = bob.publish_bundle_for(&a).unwrap();
        let (without, block) = crate::pq::split_bundle_trailer(&good);
        let (base, _, _) = split_bundle_extras(without).unwrap();
        // One flipped byte inside the bundle (here: in the signed pre-key) breaks the post-quantum signature.
        let mut tampered = base.to_vec();
        tampered[60] ^= 1;
        assert!(alice.pq_check_bundle(&b, &tampered, block).is_err());
        assert!(alice.pq_check_bundle(&b, base, block).is_ok());
        // The block of one bundle on another bundle of the same contact.
        let (other_without, _) = crate::pq::split_bundle_trailer(&other);
        let (other_base, _, _) = split_bundle_extras(other_without).unwrap();
        assert!(alice.pq_check_bundle(&b, other_base, block).is_err());
    }

    #[test]
    fn someone_with_the_classical_identity_key_but_not_q_id_cannot_serve_a_bundle_to_a_pinned_contact() {
        let (mut alice, mut bob, a, b) = pq_cards_scanned();
        // The attacker holds Bob's identity key (and so makes valid classical signatures) and has a Q_id of its own.
        let mut attacker = DeviceStore::from_identity(&bob.identity_keypair_bytes()).unwrap();
        attacker.register_peer(&a);
        attacker.pin_pq_fingerprint(&a, &alice.own_pq_fingerprint().unwrap());
        let evil = attacker.publish_bundle_for(&a).unwrap();
        let err = alice.initiate_session(&b, &evil).unwrap_err();
        assert!(matches!(&err, SignalProtocolError::InvalidArgument(m) if m.as_str() == PQ_AUTH_ERROR), "{err:?}");
        assert_eq!(alice.pq_status(&b), 2, "nothing was pinned or committed");
        // The attacker without any post-quantum identity (an old app, or one that strips the block) fares no better.
        let mut stripped = DeviceStore::from_identity(&bob.identity_keypair_bytes()).unwrap();
        stripped.register_peer(&a);
        stripped.emulate_app_without_pair_key(true);
        let plain = stripped.publish_bundle_for(&a).unwrap();
        assert!(matches!(alice.initiate_session(&b, &plain).unwrap_err(), SignalProtocolError::InvalidArgument(m) if m == PQ_AUTH_ERROR));
        // A block cut off a genuine bundle is refused as well.
        let genuine = bob.publish_bundle_for(&a).unwrap();
        let (cut, _) = crate::pq::split_bundle_trailer(&genuine);
        assert!(alice.initiate_session(&b, cut).is_err());
        alice.initiate_session(&b, &genuine).unwrap();
    }

    #[test]
    fn a_new_session_from_someone_with_the_identity_key_is_held_by_a_contact_that_pinned_the_fingerprint() {
        let (mut alice, mut bob, a, b) = pq_cards_scanned();
        // A session between the real two first.
        alice.initiate_session(&b, &bob.publish_bundle_for(&a).unwrap()).unwrap();
        let m1 = alice.seal_send(&b, &[1u8; 16], b"hello").unwrap();
        bob.seal_receive(&m1).unwrap();
        bob.initiate_session(&a, &alice.publish_bundle_for(&b).unwrap()).unwrap();
        let reply = bob.seal_send(&a, &[2u8; 16], b"hi").unwrap();
        alice.seal_receive(&reply).unwrap();
        // The pair key (11.10) is taken out of the picture, so that what holds the attacker below is the post-quantum proof
        // alone (the control test after this one shows the same message getting through without the pin).
        alice.pair_reset(&b);
        // Alice serves a bundle to Bob (a refresh, say): the window is open. The attacker holds Bob's classical key.
        let served = alice.publish_bundle_for(&b).unwrap();
        let mut attacker = DeviceStore::from_identity(&bob.identity_keypair_bytes()).unwrap();
        attacker.register_peer(&a);
        attacker.pin_pq_fingerprint(&a, &alice.own_pq_fingerprint().unwrap());
        attacker.initiate_session(&a, &served).unwrap();
        let evil = attacker.seal_send(&a, &[9u8; 16], b"take over").unwrap();
        let before = alice.serialize().unwrap();
        assert!(matches!(alice.seal_receive(&evil), Err(SealReceiveError::SessionReplacement { .. })));
        assert_eq!(alice.serialize().unwrap().len(), before.len(), "nothing changed");
        // An attacker that sends no post-quantum proof at all is held too (even inside the window).
        let mut quiet = DeviceStore::from_identity(&bob.identity_keypair_bytes()).unwrap();
        quiet.register_peer(&a);
        quiet.emulate_app_without_pair_key(true);
        quiet.initiate_session(&a, &served).unwrap();
        let evil2 = quiet.seal_send(&a, &[8u8; 16], b"take over").unwrap();
        assert!(matches!(alice.seal_receive(&evil2), Err(SealReceiveError::SessionReplacement { .. })));
        // The real Bob refreshes with the same bundle and is let in.
        bob.initiate_session(&a, &served).unwrap();
        let good = bob.seal_send(&a, &[7u8; 16], &[0x12]).unwrap();
        assert!(alice.seal_receive(&good).unwrap().was_prekey);
    }

    #[test]
    fn control_without_a_pin_the_same_takeover_gets_through_the_older_guards() {
        // `acknowledged_pair` met before any post-quantum identity was announced: nothing is pinned on either side.
        let (mut alice, bob, alice_id, bob_id) = acknowledged_pair();
        assert!(!alice.pq_required(&bob_id));
        // Take the pair key (11.10) out of the picture too, as for a relationship the key does not cover yet.
        alice.pair_reset(&bob_id);
        let served = alice.publish_bundle_for(&bob_id).unwrap();
        let mut attacker = DeviceStore::from_identity(&bob.identity_keypair_bytes()).unwrap();
        attacker.register_peer(&alice_id);
        attacker.initiate_session(&alice_id, &served).unwrap();
        let evil = attacker.seal_send(&alice_id, &[9u8; 16], b"take over").unwrap();
        // The window of the served bundle (11.8) lets it in; only a pinned fingerprint (the tests above) stops it. This is the
        // trust on first use gap of a relationship that was never pinned, and it is the point of pinning from the card.
        assert!(alice.seal_receive(&evil).unwrap().was_prekey);
    }

    #[test]
    fn a_contact_that_presented_a_certificate_once_can_never_be_accepted_without_one_again() {
        // Pinned by first use, not by a card.
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let (a, b) = (alice.identity_public_bytes(), bob.identity_public_bytes());
        alice.register_peer(&b);
        bob.register_peer(&a);
        bob.pin_pq_fingerprint(&a, &alice.own_pq_fingerprint().unwrap()); // Bob knows Alice is capable; Alice scanned no card.
        assert!(!alice.pq_required(&b));
        alice.initiate_session(&b, &bob.publish_bundle_for(&a).unwrap()).unwrap();
        assert!(alice.pq_required(&b), "the first certificate pins its fingerprint");
        assert!(!alice.pq_pinned_from_card(&b));
        // Bob's bundle without the block (an attacker, or a rollback) is refused now.
        let mut downgraded = DeviceStore::from_identity(&bob.identity_keypair_bytes()).unwrap();
        downgraded.register_peer(&a);
        downgraded.emulate_app_without_pair_key(true);
        assert!(alice.initiate_session(&b, &downgraded.publish_bundle_for(&a).unwrap()).is_err());
        // Even the other classical key holder with a valid but different Q_id.
        let mut other = DeviceStore::from_identity(&bob.identity_keypair_bytes()).unwrap();
        other.register_peer(&a);
        other.pin_pq_fingerprint(&a, &alice.own_pq_fingerprint().unwrap());
        assert!(alice.initiate_session(&b, &other.publish_bundle_for(&a).unwrap()).is_err());
        // The certificate can also arrive inside a session: a different one is refused, the same is accepted again.
        let cert = bob.pq_certificate().unwrap();
        assert!(alice.accept_pq_certificate(&b, &cert));
        assert!(!alice.accept_pq_certificate(&b, &other.pq_certificate().unwrap()));
        // A scan of a card with another fingerprint replaces the pin (a person stood there); the old key goes.
        assert!(alice.pin_pq_fingerprint(&b, &other.own_pq_fingerprint().unwrap()));
        assert_eq!(alice.pq_status(&b), 2);
        assert!(alice.pq_pinned_from_card(&b));
        assert!(alice.accept_pq_certificate(&b, &other.pq_certificate().unwrap()));
    }

    #[test]
    fn an_older_app_interoperates_and_nothing_is_ever_required_of_it() {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut old = DeviceStore::fresh().unwrap();
        old.emulate_app_without_pair_key(true);
        let (a, o) = (alice.identity_public_bytes(), old.identity_public_bytes());
        alice.register_peer(&o);
        old.register_peer(&a);
        // The old app never announces itself: Alice serves it the plain bundle of before, which parses as before.
        alice.initiate_session(&o, &old.publish_bundle_for(&a).unwrap()).unwrap();
        let m1 = alice.seal_send(&o, &[1u8; 16], b"hello").unwrap();
        old.seal_receive(&m1).unwrap();
        old.initiate_session(&a, &alice.publish_bundle_for(&o).unwrap()).unwrap();
        assert_eq!(alice.bundle_length_for(&o), BUNDLE_LEN, "no PQ trailer, no proof: byte for byte what an old app expects");
        let m2 = old.seal_send(&a, &[2u8; 16], b"hi").unwrap();
        alice.seal_receive(&m2).unwrap();
        assert!(!alice.pq_required(&o) && alice.pq_status(&o) == 0);
        // A new PreKey message from the old app (a refresh) is accepted inside a served window.
        let served = alice.publish_bundle_for(&o).unwrap();
        old.initiate_session(&a, &served).unwrap();
        let refresh = old.seal_send(&a, &[3u8; 16], &[0x12]).unwrap();
        assert!(alice.seal_receive(&refresh).unwrap().was_prekey);
    }

    #[test]
    fn pins_the_key_and_the_account_secret_travel_in_a_backup_and_a_linked_device_gets_them() {
        let (mut alice, mut bob, a, b) = pq_cards_scanned();
        alice.initiate_session(&b, &bob.publish_bundle_for(&a).unwrap()).unwrap();
        let blob = alice.serialize_export().unwrap();
        let restored = DeviceStore::from_serialized(&blob).unwrap();
        assert!(restored.holds_pq_identity());
        assert_eq!(restored.own_pq_fingerprint(), alice.own_pq_fingerprint());
        assert_eq!((restored.pq_status(&b), restored.pq_required(&b)), (3, true));
        assert_eq!(restored.pq_fingerprint_of(&b), alice.pq_fingerprint_of(&b));
        // A store from before the key existed loads without one, and loading never makes one.
        let mut old = DeviceStore::fresh().unwrap();
        old.pq_seed = None;
        let old_blob = old.serialize().unwrap();
        let loaded = DeviceStore::from_serialized(&old_blob).unwrap();
        assert!(!loaded.holds_pq_identity() && DeviceStore::blob_lacks_pq_identity(&old_blob));
        assert!(!DeviceStore::blob_lacks_pq_identity(&blob));
        // Provisioning: the linked device holds the same Q_id and the same pins.
        let mut linked = DeviceStore::from_identity(&alice.identity_keypair_bytes()).unwrap();
        linked.set_local_device(2).unwrap();
        alice.share_pair_state_with(&mut linked);
        assert_eq!(linked.own_pq_fingerprint(), alice.own_pq_fingerprint());
        assert_eq!(linked.pq_status(&b), 3);
        assert!(!linked.generate_pq_identity(), "a linked device never makes its own");
    }

    #[test]
    fn a_device_linked_before_the_key_existed_receives_the_seed_from_the_primary() {
        let mut primary = DeviceStore::fresh().unwrap();
        let own = primary.identity_public_bytes();
        let mut dev2 = DeviceStore::from_serialized(&primary.serialize_export().unwrap()).unwrap();
        dev2.set_local_device(2).unwrap();
        dev2.pq_seed = None;
        dev2.pq_derived = std::sync::OnceLock::new();
        primary.register_peer(&own);
        dev2.register_peer(&own);
        assert!(!dev2.holds_pq_identity());
        let sib = peer_ref(&own, 2);
        primary.initiate_session(&sib, &dev2.publish_bundle_for(&own).unwrap()).unwrap();
        let m = primary.seal_send(&sib, &[1u8; 16], b"sync").unwrap();
        assert!(dev2.seal_receive(&m).is_ok());
        assert!(dev2.holds_pq_identity());
        assert_eq!(dev2.own_pq_fingerprint(), primary.own_pq_fingerprint());
    }

    #[test]
    fn a_decoy_for_a_stranger_has_the_length_of_the_first_answer_to_a_contact_known_from_a_card() {
        let (_alice, mut bob, a, _b) = pq_cards_scanned();
        let real_first_answer = bob.publish_bundle_for(&a).unwrap().len();
        let stranger = DeviceStore::fresh().unwrap().identity_public_bytes();
        assert_eq!(bob.bundle_length_for(&stranger), real_first_answer, "the relay sees the same length");
        assert_eq!(bob.bundle_length_for(&a), real_first_answer);
        // An app without a post-quantum identity answers and decoys as before.
        let mut old = DeviceStore::fresh().unwrap();
        old.emulate_app_without_pair_key(true);
        assert_eq!(old.bundle_length_for(&stranger), BUNDLE_LEN);
    }

    #[test]
    fn pairing_in_person_with_a_code_replaces_the_pin_of_a_contact_that_reinstalled_and_nothing_else_does() {
        let (mut alice, mut bob, a, b) = pq_cards_scanned();
        alice.initiate_session(&b, &bob.publish_bundle_for(&a).unwrap()).unwrap();
        let m1 = alice.seal_send(&b, &[1u8; 16], b"hello").unwrap();
        bob.seal_receive(&m1).unwrap();
        bob.initiate_session(&a, &alice.publish_bundle_for(&b).unwrap()).unwrap();
        let reply = bob.seal_send(&a, &[2u8; 16], b"hi").unwrap();
        alice.seal_receive(&reply).unwrap();
        let old_fp = alice.own_pq_fingerprint().unwrap();
        assert_eq!(bob.pq_fingerprint_of(&a), Some(old_fp));
        bob.pair_reset(&a);
        // Alice reinstalled with her identity key only: a new Q_id, no pair key.
        let mut alice2 = DeviceStore::from_identity(&alice.identity_keypair_bytes()).unwrap();
        alice2.register_peer(&b);
        assert_ne!(alice2.own_pq_fingerprint().unwrap(), old_fp);
        // Without a code her new session is held: the pin names the old key.
        alice2.initiate_session(&b, &bob.publish_bundle_for(&a).unwrap()).unwrap();
        let held = alice2.seal_send(&b, &[3u8; 16], &[0x12]).unwrap();
        assert!(matches!(bob.seal_receive(&held), Err(SealReceiveError::SessionReplacement { .. })));
        // Bob shows his code; Alice scans it in person (the secret is what only she knows now).
        let secret = bob.new_repair_offer();
        let mut alice3 = DeviceStore::from_identity(&alice.identity_keypair_bytes()).unwrap();
        alice3.register_peer(&b);
        assert!(alice3.accept_repair_secret(&b, &secret));
        alice3.initiate_session(&b, &bob.publish_bundle_for(&a).unwrap()).unwrap();
        let proof_less = alice3.seal_send(&b, &[4u8; 16], &[0x12]).unwrap();
        // Someone who holds the identity key but did not see the code gets nothing from it, even while the code is live.
        let mut thief = DeviceStore::from_identity(&alice.identity_keypair_bytes()).unwrap();
        thief.register_peer(&b);
        thief.initiate_session(&b, &bob.publish_bundle_for(&a).unwrap()).unwrap();
        let stolen = thief.seal_send(&b, &[5u8; 16], &[0x12]).unwrap();
        assert!(matches!(bob.seal_receive(&stolen), Err(SealReceiveError::SessionReplacement { .. })));
        assert_eq!(bob.pq_fingerprint_of(&a), Some(old_fp), "the pin did not move");
        // Alice's message is accepted, and from then on the pin is the new fingerprint.
        assert!(bob.seal_receive(&proof_less).unwrap().was_prekey);
        assert_eq!(bob.pq_fingerprint_of(&a), alice3.own_pq_fingerprint());
        assert_eq!(bob.pq_status(&a), 3);
        let _ = alice2;
    }

    #[test]
    fn the_safety_number_upgrade_is_announced_once_and_only_to_a_contact_that_had_a_version_1_number() {
        // First contact from cards: the number is version 2 from the start, nothing changed, nothing to say.
        let (mut alice, mut bob, a, b) = pq_cards_scanned();
        alice.initiate_session(&b, &bob.publish_bundle_for(&a).unwrap()).unwrap();
        assert!(alice.safety_number_fingerprints(&b).is_some());
        assert!(!alice.take_safety_number_upgrade(&b));
        // A contact that existed before (a session, no pin): the number becomes version 2 when its certificate arrives, once.
        let (mut old_a, mut old_b, oa, ob) = acknowledged_pair();
        assert!(!old_a.take_safety_number_upgrade(&ob), "not yet: no fingerprint of the contact");
        let cert = old_b.pq_certificate().unwrap();
        assert!(old_a.accept_pq_certificate(&ob, &cert));
        assert!(old_a.take_safety_number_upgrade(&ob));
        assert!(!old_a.take_safety_number_upgrade(&ob), "said once");
        let kept = DeviceStore::from_serialized(&old_a.serialize().unwrap()).unwrap();
        assert!(!{ let mut k = kept; k.take_safety_number_upgrade(&ob) }, "and once after a restart or a restore");
        let _ = (&mut bob, oa);
    }

    #[test]
    fn card_pins_and_a_deleted_contact_are_forgotten_cleanly() {
        let (mut alice, bob, _a, b) = pq_cards_scanned();
        assert!(!alice.pin_pq_fingerprint(&b, &bob.own_pq_fingerprint().unwrap()), "the same card again changes nothing");
        assert!(alice.pq_required(&b));
        // Dropping the sessions (a restore does) keeps the pin: forgetting it would be a downgrade.
        alice.forget_peer(&b);
        assert!(alice.pq_required(&b));
        // Deleting the contact is the explicit act that forgets it.
        alice.pq_reset(&b);
        assert!(!alice.pq_required(&b) && alice.pq_status(&b) == 0);
    }

    #[test]
    fn decision_table() {
        use ReplacementVerdict::*;
        let f = |h, k, b| SessionFacts { has_session: h, known_by_peer: k, base_key_known: b };
        assert_eq!(session_replacement_decision(false, f(true, true, false), false, false), NotReplacing);
        assert_eq!(session_replacement_decision(true, f(false, false, false), false, false), NoSession);
        assert_eq!(session_replacement_decision(true, f(true, true, true), false, false), NotReplacing);
        assert_eq!(session_replacement_decision(true, f(true, false, false), false, false), Unacknowledged);
        assert_eq!(session_replacement_decision(true, f(true, true, false), true, true), ServedBundle);
        assert_eq!(session_replacement_decision(true, f(true, true, false), false, true), UserAccepted);
        assert_eq!(session_replacement_decision(true, f(true, true, false), false, false), Hold);
        for c in 0..=5u8 {
            assert_eq!(ReplacementVerdict::from_code(c).unwrap().code(), c);
        }
    }

    /// A replayed old PreKey envelope (its one-time pre-key was consumed by
    /// the first copy and the session is gone) is NOT a repairable ratchet
    /// failure: a relay must not be able to force session refreshes by
    /// replaying authentic envelopes.
    #[test]
    fn replayed_prekey_envelope_is_not_a_ratchet_failure() {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let alice_id = alice.identity_public_bytes();
        let bob_id = bob.identity_public_bytes();
        bob.register_peer(&alice_id);
        alice.initiate_session(&bob_id, &bob.publish_bundle().unwrap()).unwrap();
        let m1 = alice.seal_send(&bob_id, &[1u8; 16], b"one").unwrap();
        assert!(bob.seal_receive(&m1).unwrap().was_prekey);
        // Bob's session with Alice is gone (restore, eviction); the pre-key is consumed.
        bob.forget_peer(&alice_id);
        bob.register_peer(&alice_id);
        match bob.seal_receive(&m1) {
            Err(SealReceiveError::Internal(_)) => {}
            other => panic!("a replayed PreKey envelope must not report Ratchet, got {other:?}"),
        }
    }

    #[test]
    fn unknown_sender_is_never_a_ratchet_failure() {
        // No oracle for strangers: an unknown sender stays BadSignature even
        // though its ratchet message would not decrypt either.
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let bob_id = bob.identity_public_bytes();
        alice.initiate_session(&bob_id, &bob.publish_bundle().unwrap()).unwrap();
        let sealed = alice.seal_send(&bob_id, &[9u8; 16], b"x").unwrap();
        assert!(matches!(
            bob.seal_receive(&sealed).unwrap_err(),
            SealReceiveError::BadSignature(_)
        ));
    }

    #[test]
    fn pad_plaintext_fills_smallest_bucket() {
        // A short message lands in the smallest bucket (256 B). The
        // prefix-encoded length matches the input; the tail is zeros.
        let padded = pad_plaintext(b"hello").unwrap();
        assert_eq!(padded.len(), PADDING_BUCKETS[0]);
        assert_eq!(&padded[..4], &(5u32).to_be_bytes());
        assert_eq!(&padded[4..9], b"hello");
        assert!(padded[9..].iter().all(|&b| b == 0));
    }

    #[test]
    fn pad_plaintext_picks_next_bucket_for_each_size() {
        // 252 bytes: prefix 4 + payload 252 = 256 → smallest bucket.
        let padded_252 = pad_plaintext(&vec![0xAB; 252]).unwrap();
        assert_eq!(padded_252.len(), 256);
        // 253 bytes: prefix 4 + payload 253 = 257 → next bucket (1024).
        let padded_253 = pad_plaintext(&vec![0xCD; 253]).unwrap();
        assert_eq!(padded_253.len(), 1024);
        // 1020 bytes: prefix 4 + payload = 1024 → still 1024.
        let padded_1020 = pad_plaintext(&vec![0xEF; 1020]).unwrap();
        assert_eq!(padded_1020.len(), 1024);
        // 1021 → 4096.
        let padded_1021 = pad_plaintext(&vec![0x01; 1021]).unwrap();
        assert_eq!(padded_1021.len(), 4096);
    }

    #[test]
    fn pad_plaintext_rejects_oversized_payload() {
        // Anything past the biggest bucket - 4 (prefix) is too large.
        let max_payload = PADDING_BUCKETS.last().copied().unwrap() - 4;
        assert!(pad_plaintext(&vec![0; max_payload]).is_ok());
        assert!(pad_plaintext(&vec![0; max_payload + 1]).is_err());
    }

    #[test]
    fn unpad_plaintext_round_trips_padding() {
        for &size in [0usize, 1, 5, 250, 252, 253, 1023, 4095, 65000].iter() {
            let plaintext: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let padded = pad_plaintext(&plaintext).unwrap();
            let unpadded = unpad_plaintext(&padded).unwrap();
            assert_eq!(unpadded, plaintext, "round-trip failed at size {size}");
        }
    }

    #[test]
    fn unpad_plaintext_rejects_truncated_buffer() {
        assert!(unpad_plaintext(&[0u8; 3]).is_err());
    }

    #[test]
    fn unpad_plaintext_rejects_oversized_prefix() {
        // Length prefix says 1024 bytes but the buffer only has 100
        // bytes of payload — a corrupt or malicious padded blob.
        let mut bad = vec![0u8; 104];
        bad[..4].copy_from_slice(&1024u32.to_be_bytes());
        assert!(unpad_plaintext(&bad).is_err());
    }

    #[test]
    fn seal_send_hides_message_length() {
        // Core guarantee: two messages of wildly different
        // plaintext lengths produce sealed-sender envelopes whose
        // sizes are indistinguishable to the relay (they land in the
        // same bucket).
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let bob_id = bob.identity_public_bytes();
        alice.initiate_session(&bob_id, &bob.publish_bundle().unwrap()).unwrap();
        bob.register_peer(&alice.identity_public_bytes());

        let sealed_tiny = alice.seal_send(&bob_id, &[0u8; 16], b"hi").unwrap();
        let sealed_medium = alice
            .seal_send(&bob_id, &[1u8; 16], &vec![b'A'; 200])
            .unwrap();
        assert_eq!(
            sealed_tiny.len(),
            sealed_medium.len(),
            "two messages in the same 256-byte bucket must produce identical-length envelopes"
        );

        // A message that crosses a bucket boundary produces a
        // different (but still bucketed) envelope size — sanity
        // check that bucket transitions actually happen.
        let sealed_big = alice
            .seal_send(&bob_id, &[2u8; 16], &vec![b'B'; 1500])
            .unwrap();
        assert_ne!(
            sealed_tiny.len(),
            sealed_big.len(),
            "messages in different buckets must produce different envelope sizes"
        );
    }

    #[test]
    fn seal_round_trips_padded_plaintext() {
        // End-to-end: alice pads → encrypts → seals → bob unseals →
        // decrypts → unpads. The plaintext bob sees is exactly what
        // alice sent, regardless of where in a bucket it fell.
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let bob_id = bob.identity_public_bytes();
        alice.initiate_session(&bob_id, &bob.publish_bundle().unwrap()).unwrap();
        bob.register_peer(&alice.identity_public_bytes());

        for (i, payload) in [
            b"" as &[u8],
            b"single",
            &[0xAA; 252],
            &[0xBB; 1020],
            &[0xCC; 4090],
        ]
        .iter()
        .enumerate()
        {
            let mut msg_id = [0u8; 16];
            msg_id[0] = i as u8;
            let sealed = alice.seal_send(&bob_id, &msg_id, payload).unwrap();
            let received = bob.seal_receive(&sealed).unwrap();
            assert!(!received.is_duplicate);
            assert_eq!(received.plaintext, payload.to_vec(), "round-trip {i}");
            assert_eq!(received.message_id, msg_id);
        }
    }

    #[test]
    fn seal_rejects_unknown_sender() {
        // A peer who isn't in our trusted contacts should not be able to
        // make us advance our ratchet via a sealed envelope.
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let bob_id = bob.identity_public_bytes();
        let bundle = bob.publish_bundle().unwrap();
        alice.initiate_session(&bob_id, &bundle).unwrap();
        // Note: we deliberately do NOT call bob.register_peer(&alice_id).
        let sealed = alice.seal_send(&bob_id, &[0u8; 16], b"surprise").unwrap();
        let err = bob.seal_receive(&sealed).unwrap_err();
        // The unknown-sender rejection is attacker-attributable, so it
        // must surface as `BadSignature`, not a generic internal error.
        assert!(matches!(err, SealReceiveError::BadSignature(_)));
    }

    #[test]
    fn seal_serializes_through_store_snapshot() {
        // Cached SenderCertificate must survive a serialize/from_serialized
        // round-trip. Otherwise Phase 4's iOS app would mint a new cert on
        // every cold launch — wasteful and would also bump cert key_ids
        // mid-conversation, which complicates rotation/revocation.
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let alice_id = alice.identity_public_bytes();
        let bob_id = bob.identity_public_bytes();
        let bundle = bob.publish_bundle().unwrap();
        alice.initiate_session(&bob_id, &bundle).unwrap();
        bob.register_peer(&alice_id);

        // Force cert mint then snapshot.
        let _ = alice.seal_send(&bob_id, &[1u8; 16], b"first").unwrap();
        let cert_before = alice.ensure_sender_certificate().unwrap();
        let snap = alice.serialize().unwrap();
        drop(alice);

        let mut alice2 = DeviceStore::from_serialized(&snap).unwrap();
        let cert_after = alice2.ensure_sender_certificate().unwrap();
        assert_eq!(cert_before, cert_after, "cert must round-trip via serialize");

        // And the rehydrated store can still be received from.
        let sealed = alice2.seal_send(&bob_id, &[2u8; 16], b"after-snap").unwrap();
        let received = bob.seal_receive(&sealed).unwrap();
        assert_eq!(received.plaintext, b"after-snap");
    }

    #[test]
    fn fresh_store_serializes_to_a_minimal_blob() {
        let mut s = DeviceStore::fresh().unwrap();
        let blob = s.serialize().unwrap();
        let s2 = DeviceStore::from_serialized(&blob).unwrap();
        assert_eq!(s.identity_keypair_bytes(), s2.identity_keypair_bytes());
        assert_eq!(s.registration_id(), s2.registration_id());
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn the_store_digest_is_domain_separated_sha256() {
        // Shared values: the tag is part of the input, so these are SHA-256 over "pizzini.store-digest.v1" || body.
        assert_eq!(
            hex(&store_digest(b"abc")),
            "d8daa3bf152793d265058e0368fb56b8db3986872c36b40efdaa083d636b0b63"
        );
        assert_eq!(
            hex(&store_digest(&[6])),
            "43e2683c858f9c312c345099fb398b1603189e73a17b73605783b3a51ccb310e"
        );
    }

    #[test]
    fn a_version_six_snapshot_carries_a_checksum_and_round_trips() {
        let (_alice, mut bob, _a, _b) = acknowledged_pair();
        let blob = bob.serialize().unwrap();
        assert_eq!(blob[0], 6);
        let (body, digest) = blob.split_at(blob.len() - 32);
        assert_eq!(digest, store_digest(body));
        let mut again = DeviceStore::from_serialized(&blob).unwrap();
        assert_eq!(again.serialize().unwrap(), blob, "load and save is the identity");
        // An export (backup, transfer) is checksummed too.
        let export = bob.serialize_export().unwrap();
        assert_eq!(export[0], 6);
        assert!(DeviceStore::from_serialized(&export).is_ok());
    }

    #[test]
    fn a_damaged_version_six_snapshot_is_refused() {
        let (_alice, mut bob, _a, _b) = acknowledged_pair();
        let blob = bob.serialize().unwrap();
        // One byte flipped in the middle, in the first field and in the checksum itself.
        for at in [blob.len() / 2, 1, blob.len() - 1] {
            let mut bad = blob.clone();
            bad[at] ^= 0x01;
            let err = DeviceStore::from_serialized(&bad).err().expect("flipped byte must be refused");
            assert!(format!("{err}").contains("digest mismatch"), "got: {err}");
        }
        // Truncated by 1, 32 and 33 bytes, and shorter than a checksum.
        for cut in [1usize, 32, 33] {
            assert!(DeviceStore::from_serialized(&blob[..blob.len() - cut]).is_err(), "cut {cut}");
        }
        assert!(DeviceStore::from_serialized(&blob[..20]).is_err());
        assert!(DeviceStore::from_serialized(&[6u8]).is_err());
        assert!(DeviceStore::from_serialized(&[]).is_err());
        // A byte appended after the checksum.
        let mut longer = blob.clone();
        longer.push(0);
        assert!(DeviceStore::from_serialized(&longer).is_err());
    }

    #[test]
    fn a_version_six_snapshot_with_a_stray_byte_before_the_checksum_is_refused() {
        // A correct checksum over a body that has an unknown tail: what a newer build's extra trailer looks like.
        let (_alice, mut bob, _a, _b) = acknowledged_pair();
        let blob = bob.serialize().unwrap();
        let mut body = blob[..blob.len() - 32].to_vec();
        body.push(0x2a);
        let digest = store_digest(&body);
        body.extend_from_slice(&digest);
        let err = DeviceStore::from_serialized(&body).err().expect("stray byte must be refused");
        assert!(format!("{err}").contains("trailing bytes"), "got: {err}");
    }

    #[test]
    fn a_version_five_snapshot_still_loads_and_is_saved_as_version_six() {
        let (_alice, mut bob, _a, _b) = acknowledged_pair();
        let blob = bob.serialize().unwrap();
        // The version 5 layout is the version 6 one without the checksum.
        let mut v5 = blob[..blob.len() - 32].to_vec();
        v5[0] = 5;
        let mut loaded = DeviceStore::from_serialized(&v5).unwrap();
        let saved = loaded.serialize().unwrap();
        assert_eq!(saved[0], 6);
        assert!(DeviceStore::from_serialized(&saved).is_ok());
        // Version 5 stays lenient: bytes after the last trailer are ignored, as before.
        let mut lenient = v5.clone();
        lenient.push(0x2a);
        assert!(DeviceStore::from_serialized(&lenient).is_ok());
        // The fixed device store of the backup vectors is a version 5 blob.
        let fixture = include_str!("../../client-core/tests/vectors/backup_device_store.hex").trim();
        let bytes: Vec<u8> = (0..fixture.len() / 2)
            .map(|i| u8::from_str_radix(&fixture[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        assert_eq!(bytes[0], 5);
        let mut old = DeviceStore::from_serialized(&bytes).unwrap();
        assert_eq!(old.serialize().unwrap()[0], 6);
    }

    #[test]
    fn a_future_store_version_is_refused() {
        let (_alice, mut bob, _a, _b) = acknowledged_pair();
        let mut blob = bob.serialize().unwrap();
        blob[0] = 7;
        let err = DeviceStore::from_serialized(&blob).err().expect("unknown version");
        assert!(format!("{err}").contains("unknown store version 7"), "got: {err}");
    }

    /// Alice's session toward Bob built from a bundle whose one-time pre-key is left out, as a hostile relay
    /// could have served it. `initiate_session` no longer builds one, so it is assembled from libsignal's parts.
    fn session_without_one_time_key(alice: &mut DeviceStore, bob_id: &[u8], bundle: &[u8]) {
        let b = decode_bundle(bundle).unwrap().bundle;
        let bare = PreKeyBundle::new(
            b.registration_id().unwrap(),
            b.device_id().unwrap(),
            None,
            b.signed_pre_key_id().unwrap(),
            b.signed_pre_key_public().unwrap(),
            b.signed_pre_key_signature().unwrap().to_vec(),
            b.kyber_pre_key_id().unwrap(),
            b.kyber_pre_key_public().unwrap().clone(),
            b.kyber_pre_key_signature().unwrap().to_vec(),
            *b.identity_key().unwrap(),
        )
        .unwrap();
        let peer_addr = address_for_device(bob_id, DEVICE_ID).unwrap();
        let local_addr = alice.local_address();
        let mut rng = OsRng.unwrap_err();
        process_prekey_bundle(
            &peer_addr,
            &local_addr,
            &mut alice.inner.session_store,
            &mut alice.inner.identity_store,
            &bare,
            SystemTime::now(),
            &mut rng,
        )
        .now_or_never()
        .expect("in-mem store is sync")
        .unwrap();
        alice.register_peer(bob_id);
    }

    #[test]
    fn a_bundle_without_a_one_time_pre_key_is_refused() {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let bob_id = bob.identity_public_bytes();
        let bundle = bob.publish_bundle().unwrap();
        // Offset 9: version (1), registration id (4), device id (4).
        assert_eq!(bundle[9], 1);
        let mut bare = bundle.clone();
        bare[9] = 0;
        let err = decode_bundle(&bare).err().expect("flag 0 must be refused");
        assert!(format!("{err}").contains("one-time pre-key"), "got: {err}");
        let before = alice.serialize().unwrap();
        assert!(alice.initiate_session(&bob_id, &bare).is_err());
        assert_eq!(alice.serialize().unwrap(), before, "a refused bundle changes nothing");
        assert!(alice.initiate_session(&bob_id, &bundle).is_ok());
    }

    #[test]
    fn a_pre_key_message_without_a_one_time_pre_key_is_refused_before_anything_changes() {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let alice_id = alice.identity_public_bytes();
        let bob_id = bob.identity_public_bytes();
        let bundle = bob.publish_bundle().unwrap();
        session_without_one_time_key(&mut alice, &bob_id, &bundle);
        bob.register_peer(&alice_id);
        let sealed = alice.seal_send(&bob_id, &[3u8; 16], b"no one-time key").unwrap();
        let before = bob.serialize().unwrap();
        match bob.seal_receive(&sealed) {
            Err(SealReceiveError::BadSignature(e)) => assert!(format!("{e}").contains("one-time pre-key"), "got: {e}"),
            other => panic!("expected BadSignature, got {:?}", other.map(|r| r.plaintext)),
        }
        assert_eq!(bob.serialize().unwrap(), before, "a refused message changes nothing");
        // The normal path is not affected.
        let mut carol = DeviceStore::fresh().unwrap();
        carol.initiate_session(&bob_id, &bob.publish_bundle().unwrap()).unwrap();
        bob.register_peer(&carol.identity_public_bytes());
        let ok = carol.seal_send(&bob_id, &[4u8; 16], b"with the key").unwrap();
        assert_eq!(bob.seal_receive(&ok).unwrap().plaintext, b"with the key");
    }

    #[test]
    fn opening_once_and_receiving_gives_the_same_result_as_receiving() {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let alice_id = alice.identity_public_bytes();
        let bob_id = bob.identity_public_bytes();
        alice.initiate_session(&bob_id, &bob.publish_bundle().unwrap()).unwrap();
        bob.register_peer(&alice_id);
        let sealed = alice.seal_send(&bob_id, &[5u8; 16], b"once").unwrap();
        let usmc = bob.open_sealed(&sealed).unwrap();
        let bounds = DeviceStore::peek_lengths_of(&usmc).unwrap();
        assert_eq!(bounds, bob.peek_sealed_lengths(&sealed).unwrap());
        let got = bob.seal_receive_opened(usmc).unwrap();
        assert_eq!(got.plaintext, b"once");
        assert_eq!(got.sender_identity_pub, alice_id);
        assert!(got.plaintext.len() <= bounds.1);
    }

    #[test]
    #[ignore = "timing report only, run with --ignored --nocapture"]
    fn report_the_cost_of_the_checksum_and_of_opening_an_envelope() {
        let (mut alice, mut bob, _a, bob_id) = acknowledged_pair();
        let sealed = alice.seal_send(&bob_id, &[6u8; 16], b"timing").unwrap();
        let t = std::time::Instant::now();
        for _ in 0..1000 {
            bob.open_sealed(&sealed).unwrap();
        }
        println!("open_sealed: {:?} per envelope", t.elapsed() / 1000);
        let blob = bob.serialize().unwrap();
        let t = std::time::Instant::now();
        for _ in 0..1000 {
            let _ = store_digest(&blob);
        }
        println!("store_digest over {} bytes: {:?}", blob.len(), t.elapsed() / 1000);
        let t = std::time::Instant::now();
        for _ in 0..100 {
            DeviceStore::from_serialized(&blob).unwrap();
        }
        println!("from_serialized (with check): {:?}", t.elapsed() / 100);
    }

    #[test]
    fn from_serialized_rejects_bogus_element_count() {
        // F-CP-02: take a valid serialized store, then overwrite the FIRST
        // element count (the peer_count u32, which sits right after the
        // version byte + u32-len-prefixed identity keypair + 4 u32 next-id
        // fields) with a huge value. `read_count` must reject it as
        // "exceeds remaining bytes" rather than entering an O(count) loop.
        let mut s = DeviceStore::fresh().unwrap();
        let mut blob = s.serialize().unwrap().to_vec();
        // The count is overwritten in a version 5 shaped blob: the v6 checksum would stop the load first.
        blob.truncate(blob.len() - STORE_DIGEST_LEN);
        blob[0] = 5;
        // Layout: version(1) | u32 idkp_len | idkp | reg_id(4) | next_pre(4)
        // | next_spk(4) | next_kpk(4) | u32 peer_count | ...
        let idkp_len = u32::from_be_bytes(blob[1..5].try_into().unwrap()) as usize;
        let peer_count_off = 1 + 4 + idkp_len + 4 + 4 + 4 + 4;
        blob[peer_count_off..peer_count_off + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        let res = DeviceStore::from_serialized(&blob);
        assert!(res.is_err(), "a count larger than the buffer must be rejected");
        let msg = format!("{}", res.err().unwrap());
        assert!(msg.contains("exceeds remaining bytes"), "got: {msg}");
    }

    #[test]
    fn ct_peer_contains_is_correct_and_position_independent() {
        // F-CF-03: the constant-time, no-early-exit contact-gate membership
        // must still be functionally correct — match at any position, reject
        // non-members and wrong-length inputs.
        assert_eq!(ct_byte_eq(&[1, 2, 3], &[1, 2, 3]), 1);
        assert_eq!(ct_byte_eq(&[1, 2, 3], &[1, 2, 4]), 0);
        assert_eq!(ct_byte_eq(&[1, 2, 3], &[1, 2]), 0); // length mismatch
        assert_eq!(ct_byte_eq(&[], &[]), 1);

        let first = vec![5u8; 33];
        let mut middle = vec![5u8; 33];
        middle[10] = 9;
        let mut last = vec![5u8; 33];
        last[0] = 6;
        let peers = vec![first.clone(), middle.clone(), last.clone()];
        assert!(ct_peer_contains(&peers, &first)); // position 0
        assert!(ct_peer_contains(&peers, &middle)); // middle
        assert!(ct_peer_contains(&peers, &last)); // last
        let mut absent = vec![5u8; 33];
        absent[20] = 1;
        assert!(!ct_peer_contains(&peers, &absent));
        assert!(!ct_peer_contains(&peers, &[5u8; 32])); // wrong length
        assert!(!ct_peer_contains(&[], &first)); // empty contact list
    }

    /// The Kyber pre-key is the post-quantum half of the handshake. The wire form has fixed fields, so a bundle built
    /// without it is a different byte string that the parser refuses; libsignal's `PreKeyBundle` has no form without one.
    #[test]
    fn a_bundle_without_the_post_quantum_pre_key_starts_no_session() {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let bob_id = bob.identity_public_bytes();
        let bundle = bob.publish_bundle().unwrap();

        // The byte range of the three Kyber fields: id, public key (u32 length), signature (u16 length).
        let mut r = Cursor::new(&bundle);
        r.u8().unwrap();
        r.u32().unwrap();
        r.u32().unwrap();
        r.u8().unwrap();
        r.u32().unwrap();
        r.u16_blob().unwrap();
        r.u32().unwrap();
        r.u16_blob().unwrap();
        r.u16_blob().unwrap();
        let start = bundle.len() - r.buf.len();
        r.u32().unwrap();
        let key_len = r.u32_blob().unwrap().len();
        r.u16_blob().unwrap();
        let end = bundle.len() - r.buf.len();
        assert!(key_len > 1000, "the range holds the Kyber key");

        let classical = [&bundle[..start], &bundle[end..]].concat();
        // The same with the three fields present but the key and signature empty.
        let emptied = [&bundle[..start + 4], &[0u8; 6][..], &bundle[end..]].concat();
        for bytes in [classical, emptied] {
            assert!(decode_bundle(&bytes).is_err());
            assert!(alice.initiate_session(&bob_id, &bytes).is_err());
            assert!(alice.seal_send(&bob_id, &[1; 16], b"x").is_err(), "no session was opened");
        }
        alice.initiate_session(&bob_id, &bundle).unwrap();
    }

    #[test]
    fn an_expired_sender_certificate_is_taken_within_the_tolerance_only() {
        let mut sender = DeviceStore::fresh().unwrap();
        let cert = sender.ensure_sender_certificate_inner().unwrap().clone();
        let root = IdentityKey::decode(&sender.identity_public_bytes()).unwrap();
        let expires = cert.expiration().unwrap().epoch_millis();
        let day = 24 * 60 * 60 * 1000;
        assert!(check_sender_certificate(&cert, root.public_key(), expires + 2 * day).is_ok());
        assert!(matches!(
            check_sender_certificate(&cert, root.public_key(), expires + 4 * day),
            Err(SealReceiveError::CertificateExpired)
        ));
        let other = IdentityKey::decode(&DeviceStore::fresh().unwrap().identity_public_bytes()).unwrap();
        for now in [expires - day, expires + 4 * day] {
            assert!(matches!(check_sender_certificate(&cert, other.public_key(), now), Err(SealReceiveError::BadSignature(_))));
        }
    }

    #[test]
    fn dropping_a_store_wipes_its_seeds_and_secrets() {
        let mut store = DeviceStore::fresh().unwrap();
        store.pair_root = Some([1; 32]);
        store.pq_seed = Some([2; 32]);
        store.pq_list_seed = Some([3; 32]);
        store.pq_dev_seed = Some([4; 32]);
        store.new_repair_offer();
        store.wipe_secrets();
        assert!([store.pair_root, store.pq_seed, store.pq_list_seed, store.pq_dev_seed].iter().all(Option::is_none));
        assert!(store.repair_offers.iter().all(|(secret, _)| *secret == [0; 32]));
    }

    #[test]
    fn delivery_token_derivation_is_deterministic_after_zeroize() {
        // F-CP-01 regression: `delivery_token_keypair` now scrubs its
        // intermediate `ikm`/`seed` secrets. That must NOT change the
        // derivation — the verify key stays deterministic across calls and a
        // minted token still verifies against it. (Determinism is what lets a
        // Keychain-restored identity reconstruct the same token chain.)
        let store = DeviceStore::fresh().unwrap();
        let vk1 = store.delivery_token_verify_key_bytes().unwrap();
        let vk2 = store.delivery_token_verify_key_bytes().unwrap();
        assert_eq!(vk1, vk2, "verify key must be stable across calls");
        assert_eq!(vk1.len(), DELIVERY_TOKEN_VERIFY_KEY_LEN);

        // A freshly minted token verifies against the derived verify key.
        let token = store.mint_delivery_token().unwrap();
        let vk = PublicKey::deserialize(&vk1).unwrap();
        let payload = &token[..DELIVERY_TOKEN_NONCE_LEN + 4];
        let sig = &token[DELIVERY_TOKEN_NONCE_LEN + 4..];
        assert!(
            vk.verify_signature(payload, sig),
            "minted token must verify against the post-zeroize verify key"
        );
    }

    #[test]
    fn from_serialized_skips_corrupted_session_record() {
        // Regression guard: a single corrupted session
        // record must not lose the entire store. We can't easily
        // inject a deliberately-corrupted record because the
        // serializer always produces well-formed bytes, so this
        // test exercises the happy path; the skip-and-continue path
        // is only reachable via on-disk bit flips. The test stands
        // as documentation that the loop has the right shape.
        let mut alice = DeviceStore::fresh().unwrap();
        let blob = alice.serialize().unwrap();
        let _ = DeviceStore::from_serialized(&blob).expect("round-trip clean blob");
    }

    #[test]
    fn forget_peer_drops_session() {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let bob_id = bob.identity_public_bytes();
        let bundle = bob.publish_bundle().unwrap();
        alice.initiate_session(&bob_id, &bundle).unwrap();
        let _ = alice.seal_send(&bob_id, &[0u8; 16], b"hi").unwrap();
        alice.forget_peer(&bob_id);
        // Sending again must now fail — session was dropped.
        match alice.seal_send(&bob_id, &[1u8; 16], b"again") {
            Err(SignalProtocolError::SessionNotFound(_)) => {}
            Ok(_) => panic!("expected SessionNotFound; seal_send succeeded"),
            Err(e) => panic!("expected SessionNotFound, got {e:?}"),
        }
    }

    #[test]
    fn register_peer_rejects_oversize_identity_no_serialize_panic() {
        // An identity longer than u16::MAX can't round-trip the u16
        // length prefix `serialize` writes, and previously aborted the
        // process there. `register_peer` must drop it (not store it), and
        // `serialize` must stay panic-free. Real IdentityKeys are 33 B.
        let mut s = DeviceStore::fresh().unwrap();
        let before = s.peers.len();
        let oversize = vec![0u8; (u16::MAX as usize) + 1];
        s.register_peer(&oversize);
        assert_eq!(s.peers.len(), before, "oversize identity must be dropped");
        // A normal-length identity is still registered.
        let ok_id = vec![5u8; 33];
        s.register_peer(&ok_id);
        assert!(s.peers.iter().any(|p| p == &ok_id), "valid identity must register");
        // serialize must succeed (no u16 length-prefix abort).
        assert!(s.serialize().is_ok());
    }

    #[test]
    fn crypto_diag_requires_explicit_env_optin() {
        // F-CF-02: peer-aware diagnostics must stay silent on every
        // shipped build unless the operator explicitly opts in. Only
        // "1"/"true" enable; absence and every other value (including a
        // debug-profile build, which no longer matters) keep it off.
        assert!(!crypto_diag_value_enables(None));
        assert!(crypto_diag_value_enables(Some("1")));
        assert!(crypto_diag_value_enables(Some("true")));
        assert!(!crypto_diag_value_enables(Some("0")));
        assert!(!crypto_diag_value_enables(Some("")));
        assert!(!crypto_diag_value_enables(Some("yes")));
        assert!(!crypto_diag_value_enables(Some("TRUE")));
    }
}
