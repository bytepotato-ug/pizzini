//! The pair key ("continuity key") of two accounts: docs/PROTOCOL.md 11.10.
//!
//! Every function here is pure: the store (`store.rs`) calls them, the C ABI exposes them for the golden vectors the
//! Swift tests record and the Rust tests replay, so both hosts agree byte for byte.
//!
//! Primitives: HKDF-SHA-256 and HMAC-SHA-256, both from crates the core already links (`hkdf`, `sha2`). HMAC is
//! HKDF-Extract with the key as salt (RFC 5869: `PRK = HMAC-Hash(salt, IKM)`), checked against RFC 4231 in the tests.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};

/// Tail records of the padded plaintext (after the real bytes): `u8 type || u16_be len || body`, a zero type ends them.
pub const TAIL_LIST: u8 = 1;
pub const TAIL_CONTRIBUTION: u8 = 2;
pub const TAIL_INIT_TAG: u8 = 3;
pub const TAIL_ROOT: u8 = 4;
/// Between devices of one account: the key two accounts made by pairing again in person (PROTOCOL 11.10, "Re-pairing").
pub const TAIL_REPAIR: u8 = 5;
/// The sender runs an app with a post-quantum identity (docs/PROTOCOL.md 11.11): `u8 version(1)`.
pub const TAIL_PQ_CAPABLE: u8 = 6;
/// The post-quantum proof of a PreKey message: `Q_id`'s signature over the initiation, plus the certificate when the
/// sender does not know the recipient holds it (`pq::init_record_body`).
pub const TAIL_PQ_INIT: u8 = 7;
/// Between devices of one account: the seed of the account's `Q_id` (`u8 version(1) || [32] seed || u64 created_at`).
pub const TAIL_PQ_SEED: u8 = 8;
/// Body of a PQ seed record.
pub const PQ_SEED_BODY_LEN: usize = 1 + 32 + 8;

pub const CONTRIBUTION_LEN: usize = 32;
/// Body of a contribution record: `u8 version(1) || [32] contribution`, plus `[16] confirm` once the sender holds the key.
pub const CONTRIBUTION_BODY_LEN: usize = 1 + CONTRIBUTION_LEN;
pub const CONFIRM_LEN: usize = 16;
pub const TAG_LEN: usize = 32;
/// Body of a root record (only between devices of one account): `u8 version(1) || [32] pair root`.
pub const ROOT_BODY_LEN: usize = 1 + 32;
pub const RECORD_VERSION: u8 = 1;
/// Body of a repair record: `u8 version(1) || [33] contact identity || [32] repair key`.
pub const REPAIR_BODY_LEN: usize = 1 + 33 + 32;
const REPAIR_LABEL: &[u8] = b"pizzini.pair-repair.v1";

const CONTRIBUTION_LABEL: &[u8] = b"pizzini.pair-contribution.v1";
const KEY_LABEL: &[u8] = b"pizzini.pair-key.v1";
const CONFIRM_LABEL: &[u8] = b"pizzini.pair-confirm.v1";
pub const INIT_TAG_LABEL: &[u8] = b"pizzini.init-auth.v1";
pub const BUNDLE_TAG_LABEL: &[u8] = b"pizzini.bundle-auth.v1";

/// HMAC-SHA-256.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(key), msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

/// What account `A` contributes toward account `B`: `HMAC(pair_root_A, label || id_B)`. Deterministic, so every device
/// of the account that holds the root contributes the same 32 bytes without any per contact synchronisation.
pub fn contribution(root: &[u8; 32], peer_identity: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(CONTRIBUTION_LABEL.len() + peer_identity.len());
    msg.extend_from_slice(CONTRIBUTION_LABEL);
    msg.extend_from_slice(peer_identity);
    hmac_sha256(root, &msg)
}

/// `K_pair = HKDF-SHA-256(ikm = c_lo || c_hi, info = label || id_lo || id_hi)`, lo and hi ordered by identity bytes.
pub fn derive_key(own_id: &[u8], own_contribution: &[u8; 32], peer_id: &[u8], peer_contribution: &[u8; 32]) -> [u8; 32] {
    let (lo, c_lo, hi, c_hi) = if own_id <= peer_id {
        (own_id, own_contribution, peer_id, peer_contribution)
    } else {
        (peer_id, peer_contribution, own_id, own_contribution)
    };
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(c_lo);
    ikm[32..].copy_from_slice(c_hi);
    let mut info = Vec::with_capacity(KEY_LABEL.len() + lo.len() + hi.len());
    info.extend_from_slice(KEY_LABEL);
    info.extend_from_slice(lo);
    info.extend_from_slice(hi);
    let mut okm = [0u8; 32];
    Hkdf::<Sha256>::new(None, &ikm).expand(&info, &mut okm).expect("32 bytes is a valid HKDF output length");
    okm
}

/// The pair key two accounts hold after they paired again in person. `secret` is the 32 random bytes the shown QR code carried:
/// only the two people who stood together know it, not someone who merely holds an identity key. Identities in byte order.
pub fn derive_repair_key(id_a: &[u8], id_b: &[u8], secret: &[u8; 32]) -> [u8; 32] {
    let (lo, hi) = if id_a <= id_b { (id_a, id_b) } else { (id_b, id_a) };
    let mut info = Vec::with_capacity(REPAIR_LABEL.len() + lo.len() + hi.len());
    info.extend_from_slice(REPAIR_LABEL);
    info.extend_from_slice(lo);
    info.extend_from_slice(hi);
    let mut okm = [0u8; 32];
    Hkdf::<Sha256>::new(None, secret).expand(&info, &mut okm).expect("32 bytes is a valid HKDF output length");
    okm
}

/// Key confirmation: the first 16 bytes of `HMAC(K, label || sender id || recipient id)`. A valid one proves the sender
/// holds the same key, which is what lets the receiver start to require tags (state, not a flag on the wire).
pub fn confirm_mac(key: &[u8; 32], sender_id: &[u8], recipient_id: &[u8]) -> [u8; CONFIRM_LEN] {
    let mut msg = Vec::with_capacity(CONFIRM_LABEL.len() + sender_id.len() + recipient_id.len());
    msg.extend_from_slice(CONFIRM_LABEL);
    msg.extend_from_slice(sender_id);
    msg.extend_from_slice(recipient_id);
    let full = hmac_sha256(key, &msg);
    let mut out = [0u8; CONFIRM_LEN];
    out.copy_from_slice(&full[..CONFIRM_LEN]);
    out
}

/// What the initiation tag binds. The sender reads the pre-key ids, the base key and the KEM ciphertext from its own
/// session record (they are the pending pre-key of the session it just built), the receiver reads the same from the
/// PreKey message. The KEM ciphertext replaces the plan's hash of the KEM public key: the sender no longer has the
/// public key after it processed the bundle, and the ciphertext binds the very encapsulation the receiver decrypts.
pub struct InitiationFacts<'a> {
    pub sender_id: &'a [u8],
    pub sender_device: u8,
    pub recipient_id: &'a [u8],
    pub recipient_device: u8,
    pub pre_key_id: Option<u32>,
    pub signed_pre_key_id: u32,
    pub kyber_pre_key_id: Option<u32>,
    pub kyber_ciphertext: &'a [u8],
    pub base_key: &'a [u8],
}

fn push_blob(out: &mut Vec<u8>, blob: &[u8]) {
    out.extend_from_slice(&(blob.len() as u16).to_be_bytes());
    out.extend_from_slice(blob);
}

/// The bytes the initiation tag is computed over (the golden vectors pin this layout).
pub fn init_tag_input(f: &InitiationFacts) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + f.kyber_ciphertext.len().min(0));
    push_blob(&mut out, INIT_TAG_LABEL);
    push_blob(&mut out, f.sender_id);
    out.push(f.sender_device);
    push_blob(&mut out, f.recipient_id);
    out.push(f.recipient_device);
    out.push(u8::from(f.pre_key_id.is_some()));
    out.extend_from_slice(&f.pre_key_id.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&f.signed_pre_key_id.to_be_bytes());
    out.push(u8::from(f.kyber_pre_key_id.is_some()));
    out.extend_from_slice(&f.kyber_pre_key_id.unwrap_or(0).to_be_bytes());
    push_blob(&mut out, f.base_key);
    out.extend_from_slice(&Sha256::digest(f.kyber_ciphertext));
    out
}

pub fn init_tag(key: &[u8; 32], f: &InitiationFacts) -> [u8; TAG_LEN] {
    hmac_sha256(key, &init_tag_input(f))
}

/// The tag a bundle carries toward a contact that holds the key: `HMAC(K, label || bundle)`, the bundle exactly as
/// `publish_bundle` made it (without the device proof and without the tag).
pub fn bundle_tag(key: &[u8; 32], bundle: &[u8]) -> [u8; TAG_LEN] {
    let mut msg = Vec::with_capacity(BUNDLE_TAG_LABEL.len() + bundle.len());
    msg.extend_from_slice(BUNDLE_TAG_LABEL);
    msg.extend_from_slice(bundle);
    hmac_sha256(key, &msg)
}

/// Does an incoming envelope have to carry a valid initiation tag? Only a PreKey message that installs (or would install)
/// a session (`verdict` is not `NotReplacing`: a retransmission of an initiation we already processed installs nothing),
/// and only from a contact whose key the peer has confirmed.
pub fn init_tag_required(pair_enforced: bool, is_prekey: bool, installs_session: bool) -> bool {
    pair_enforced && is_prekey && installs_session
}

// ───── tail records ───────────────────────────────────────────────────────────────────────────────────────────────

/// A contribution record as decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContributionRecord {
    pub value: [u8; CONTRIBUTION_LEN],
    pub confirm: Option<[u8; CONFIRM_LEN]>,
}

impl ContributionRecord {
    pub fn encode_body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(CONTRIBUTION_BODY_LEN + CONFIRM_LEN);
        b.push(RECORD_VERSION);
        b.extend_from_slice(&self.value);
        if let Some(c) = &self.confirm {
            b.extend_from_slice(c);
        }
        b
    }

    pub fn decode_body(body: &[u8]) -> Option<Self> {
        if body.first() != Some(&RECORD_VERSION) {
            return None;
        }
        let confirm = match body.len() {
            CONTRIBUTION_BODY_LEN => None,
            n if n == CONTRIBUTION_BODY_LEN + CONFIRM_LEN => {
                let mut c = [0u8; CONFIRM_LEN];
                c.copy_from_slice(&body[CONTRIBUTION_BODY_LEN..]);
                Some(c)
            }
            _ => return None,
        };
        let mut value = [0u8; CONTRIBUTION_LEN];
        value.copy_from_slice(&body[1..CONTRIBUTION_BODY_LEN]);
        Some(Self { value, confirm })
    }
}

/// What the tail of a padded plaintext holds. The first record of each type wins; unknown types are skipped by length;
/// a truncated or malformed record ends the walk (everything read so far stays).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TailRecords {
    pub list: Option<Vec<u8>>,
    pub contribution: Option<ContributionRecord>,
    pub init_tag: Option<[u8; TAG_LEN]>,
    pub root: Option<[u8; 32]>,
    /// `(contact identity, repair key)`.
    pub repair: Option<(Vec<u8>, [u8; 32])>,
    /// The sender announced a post-quantum identity.
    pub pq_capable: bool,
    pub pq_init: Option<crate::pq::InitRecord>,
    /// `(seed, created_at ms)`.
    pub pq_seed: Option<([u8; 32], u64)>,
    /// The sender announced that it understands post-quantum device lists and device keys (record 9, PROTOCOL 11.12).
    pub pq_list_capable: bool,
    /// Records 10 to 12 (PROTOCOL 11.12). Boxed on purpose: `TailRecords` lives inside the receive path, whose stack frame sits under
    /// the deepest call of the library (ML-KEM decapsulation), and a debug build on a 512 KiB test thread has no room to spare.
    pub pq_ext: Option<Box<PqTailExt>>,
}

/// The post-quantum records of a device list and device key that are not the announcement (record 9).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqTailExt {
    /// `(Q_dev public key, signature)` of record 10, the device proof of a PreKey message.
    pub dev_init: Option<(Vec<u8>, Vec<u8>)>,
    /// `(Q_dev public key, signature)` of record 11, a linked device registering its key with device 1.
    pub dev_reg: Option<(Vec<u8>, Vec<u8>)>,
    /// An attestation of the sender's device list attached to a PreKey message (record 12).
    pub list_object: Option<Vec<u8>>,
}

pub fn decode_tail(tail: &[u8]) -> TailRecords {
    let mut out = TailRecords::default();
    let mut at = 0usize;
    while at + 3 <= tail.len() {
        let ty = tail[at];
        if ty == 0 {
            break;
        }
        let len = u16::from_be_bytes([tail[at + 1], tail[at + 2]]) as usize;
        let Some(body) = tail.get(at + 3..at + 3 + len) else { break };
        match ty {
            TAIL_LIST if out.list.is_none() && !body.is_empty() => out.list = Some(body.to_vec()),
            TAIL_CONTRIBUTION if out.contribution.is_none() => out.contribution = ContributionRecord::decode_body(body),
            TAIL_INIT_TAG if out.init_tag.is_none() && body.len() == TAG_LEN => {
                let mut t = [0u8; TAG_LEN];
                t.copy_from_slice(body);
                out.init_tag = Some(t);
            }
            TAIL_ROOT if out.root.is_none() && body.len() == ROOT_BODY_LEN && body[0] == RECORD_VERSION => {
                let mut r = [0u8; 32];
                r.copy_from_slice(&body[1..]);
                out.root = Some(r);
            }
            TAIL_REPAIR if out.repair.is_none() && body.len() == REPAIR_BODY_LEN && body[0] == RECORD_VERSION => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&body[34..]);
                out.repair = Some((body[1..34].to_vec(), k));
            }
            TAIL_PQ_CAPABLE if !out.pq_capable && body == [RECORD_VERSION] => out.pq_capable = true,
            TAIL_PQ_INIT if out.pq_init.is_none() => out.pq_init = crate::pq::decode_init_record(body),
            TAIL_PQ_SEED if out.pq_seed.is_none() && body.len() == PQ_SEED_BODY_LEN && body[0] == RECORD_VERSION => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&body[1..33]);
                out.pq_seed = Some((k, u64::from_be_bytes(body[33..41].try_into().expect("8 bytes"))));
            }
            crate::pq_list::TAIL_PQ_LIST_CAPABLE if !out.pq_list_capable && body == [RECORD_VERSION] => out.pq_list_capable = true,
            crate::pq_list::TAIL_PQ_DEV_INIT if out.pq_ext.as_ref().is_none_or(|e| e.dev_init.is_none()) => {
                if let Some(v) = crate::pq_list::decode_key_and_sig(body) {
                    out.pq_ext.get_or_insert_with(Default::default).dev_init = Some(v);
                }
            }
            crate::pq_list::TAIL_PQ_DEV_REG if out.pq_ext.as_ref().is_none_or(|e| e.dev_reg.is_none()) => {
                if let Some(v) = crate::pq_list::decode_key_and_sig(body) {
                    out.pq_ext.get_or_insert_with(Default::default).dev_reg = Some(v);
                }
            }
            crate::pq_list::TAIL_PQ_LIST_OBJECT
                if out.pq_ext.as_ref().is_none_or(|e| e.list_object.is_none()) && !body.is_empty() && body.len() <= crate::pq_list::MAX_LIST_OBJECT_LEN =>
            {
                out.pq_ext.get_or_insert_with(Default::default).list_object = Some(body.to_vec());
            }
            _ => {}
        }
        at += 3 + len;
    }
    out
}

/// One record in wire form.
pub fn encode_record(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + body.len());
    out.push(ty);
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn hmac_matches_rfc_4231_case_2() {
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hmac_with_a_key_longer_than_the_block_matches_rfc_4231_case_6() {
        let key = [0xaau8; 131];
        assert_eq!(
            hex(&hmac_sha256(&key, b"Test Using Larger Than Block-Size Key - Hash Key First")),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn the_key_is_the_same_from_both_sides() {
        let (a, b) = ([1u8; 33], [2u8; 33]);
        let (ca, cb) = ([7u8; 32], [9u8; 32]);
        assert_eq!(derive_key(&a, &ca, &b, &cb), derive_key(&b, &cb, &a, &ca));
        assert_ne!(derive_key(&a, &ca, &b, &cb), derive_key(&a, &cb, &b, &ca), "contributions are bound to their owner");
    }

    #[test]
    fn the_repair_key_is_symmetric_and_bound_to_the_secret() {
        let (a, b) = ([1u8; 33], [2u8; 33]);
        let r = [7u8; 32];
        assert_eq!(derive_repair_key(&a, &b, &r), derive_repair_key(&b, &a, &r));
        assert_ne!(derive_repair_key(&a, &b, &r), derive_repair_key(&a, &b, &[8u8; 32]));
        assert_ne!(derive_repair_key(&a, &b, &r), derive_repair_key(&a, &[3u8; 33], &r));
    }

    #[test]
    fn a_contribution_depends_on_root_and_peer() {
        let r = [5u8; 32];
        assert_ne!(contribution(&r, &[1u8; 33]), contribution(&r, &[2u8; 33]));
        assert_ne!(contribution(&r, &[1u8; 33]), contribution(&[6u8; 32], &[1u8; 33]));
        assert_eq!(contribution(&r, &[1u8; 33]), contribution(&r, &[1u8; 33]));
    }

    #[test]
    fn tail_records_round_trip_and_ignore_what_they_do_not_know() {
        let rec = ContributionRecord { value: [3u8; 32], confirm: Some([4u8; 16]) };
        let mut tail = Vec::new();
        tail.extend(encode_record(TAIL_LIST, b"list-bytes"));
        tail.extend(encode_record(TAIL_CONTRIBUTION, &rec.encode_body()));
        tail.extend(encode_record(9, b"future"));
        tail.extend(encode_record(TAIL_INIT_TAG, &[8u8; 32]));
        let mut root_body = vec![RECORD_VERSION];
        root_body.extend_from_slice(&[6u8; 32]);
        tail.extend(encode_record(TAIL_ROOT, &root_body));
        tail.extend_from_slice(&[0u8; 40]);
        let d = decode_tail(&tail);
        assert_eq!(d.list.as_deref(), Some(&b"list-bytes"[..]));
        assert_eq!(d.contribution, Some(rec));
        assert_eq!(d.init_tag, Some([8u8; 32]));
        assert_eq!(d.root, Some([6u8; 32]));
    }

    #[test]
    fn a_malformed_or_truncated_record_ends_the_walk_without_panicking() {
        assert_eq!(decode_tail(&[]), TailRecords::default());
        assert_eq!(decode_tail(&[2, 0, 33, 1, 1]), TailRecords::default());
        // A wrong body length is skipped, the record after it still reads.
        let mut t = encode_record(TAIL_CONTRIBUTION, &[1, 2, 3]);
        t.extend(encode_record(TAIL_INIT_TAG, &[1u8; 32]));
        assert_eq!(decode_tail(&t).init_tag, Some([1u8; 32]));
        // A repeated type keeps the first.
        let mut t = encode_record(TAIL_INIT_TAG, &[1u8; 32]);
        t.extend(encode_record(TAIL_INIT_TAG, &[2u8; 32]));
        assert_eq!(decode_tail(&t).init_tag, Some([1u8; 32]));
    }

    #[test]
    fn the_tag_input_binds_every_field() {
        let f = InitiationFacts {
            sender_id: &[1u8; 33],
            sender_device: 1,
            recipient_id: &[2u8; 33],
            recipient_device: 1,
            pre_key_id: Some(5),
            signed_pre_key_id: 6,
            kyber_pre_key_id: Some(7),
            kyber_ciphertext: &[9u8; 40],
            base_key: &[4u8; 33],
        };
        let base = init_tag_input(&f);
        let variants: Vec<Vec<u8>> = vec![
            init_tag_input(&InitiationFacts { sender_device: 2, ..clone_facts(&f) }),
            init_tag_input(&InitiationFacts { recipient_device: 2, ..clone_facts(&f) }),
            init_tag_input(&InitiationFacts { pre_key_id: Some(6), ..clone_facts(&f) }),
            init_tag_input(&InitiationFacts { pre_key_id: None, ..clone_facts(&f) }),
            init_tag_input(&InitiationFacts { signed_pre_key_id: 7, ..clone_facts(&f) }),
            init_tag_input(&InitiationFacts { kyber_pre_key_id: Some(8), ..clone_facts(&f) }),
            init_tag_input(&InitiationFacts { kyber_ciphertext: &[8u8; 40], ..clone_facts(&f) }),
            init_tag_input(&InitiationFacts { base_key: &[5u8; 33], ..clone_facts(&f) }),
            init_tag_input(&InitiationFacts { sender_id: &[3u8; 33], ..clone_facts(&f) }),
            init_tag_input(&InitiationFacts { recipient_id: &[3u8; 33], ..clone_facts(&f) }),
        ];
        for v in variants {
            assert_ne!(v, base);
        }
    }

    fn clone_facts<'a>(f: &InitiationFacts<'a>) -> InitiationFacts<'a> {
        InitiationFacts {
            sender_id: f.sender_id,
            sender_device: f.sender_device,
            recipient_id: f.recipient_id,
            recipient_device: f.recipient_device,
            pre_key_id: f.pre_key_id,
            signed_pre_key_id: f.signed_pre_key_id,
            kyber_pre_key_id: f.kyber_pre_key_id,
            kyber_ciphertext: f.kyber_ciphertext,
            base_key: f.base_key,
        }
    }
}
