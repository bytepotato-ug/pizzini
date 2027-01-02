//! Device list format version 2 (docs/PROTOCOL.md 11.9, docs/DEVICES-AND-BACKUP.md
//! section 3): the list binds every device id to the device's own public key and
//! carries the account's list public key.
//!
//! ```text
//! body   = u8 version(2) || u32_be counter || [33] list_pub || u8 n
//!          || n x (u8 device_id || u64_be added_at || [33] device_pub)
//! signed = body || u16_be 64 || identity_sig || u16_be 64 || list_sig
//! identity_sig = XEd25519(identity key,  u16_be(len(TAG_IDENTITY)) || TAG_IDENTITY || body)
//! list_sig     = XEd25519(list key,      u16_be(len(TAG_LIST))     || TAG_LIST     || body)
//! ```
//!
//! Device ids are strictly ascending, device 1 is present, at most 5 entries.
//! The receiver rules (pin the list key on first use, counter strictly greater,
//! counter not absurdly far in the future) live in `DeviceStore::apply_device_list`.

use libsignal_protocol::PublicKey;

pub const LIST_VERSION: u8 = 2;
pub const TAG_IDENTITY: &[u8] = b"pizzini.device-list.v2.identity";
pub const TAG_LIST: &[u8] = b"pizzini.device-list.v2.list";
pub const SIG_LEN: usize = 64;
pub const KEY_LEN: usize = 33;
/// A list counter more than this many seconds ahead of the receiver's clock is
/// refused. Counters are unix seconds (`max(last + 1, now)`), so a primary
/// whose clock is wrong by days would otherwise pin every contact at a
/// counter nobody can follow.
pub const MAX_COUNTER_SKEW_SECS: u64 = 2 * 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListEntry {
    pub id: u8,
    pub added_at: u64,
    pub device_pub: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListBody {
    pub counter: u32,
    pub list_pub: Vec<u8>,
    pub entries: Vec<ListEntry>,
}

/// Why a list was refused. The FFI maps these to distinct return codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListError {
    Malformed,
    BadIdentitySignature,
    BadListSignature,
    /// The list is signed by a list key other than the one pinned for the account.
    ListKeyMismatch,
    /// Not newer than the list already accepted (replay or reordering).
    Stale,
    /// Counter further in the future than `MAX_COUNTER_SKEW_SECS`.
    CounterTooFar,
    /// The owner is neither a contact nor ourselves.
    UnknownOwner,
    /// This store cannot sign (not device 1, or no list key).
    CannotSign,
}

/// Bytes a signature of the given kind covers.
pub fn signing_input(tag: &[u8], body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + tag.len() + body.len());
    v.extend_from_slice(&(tag.len() as u16).to_be_bytes());
    v.extend_from_slice(tag);
    v.extend_from_slice(body);
    v
}

impl ListBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut d = Vec::with_capacity(39 + self.entries.len() * 42);
        d.push(LIST_VERSION);
        d.extend_from_slice(&self.counter.to_be_bytes());
        d.extend_from_slice(&self.list_pub);
        d.push(self.entries.len() as u8);
        for e in &self.entries {
            d.push(e.id);
            d.extend_from_slice(&e.added_at.to_be_bytes());
            d.extend_from_slice(&e.device_pub);
        }
        d
    }

    /// Strict decoder: exact length, version 2, 1 to `max_devices` entries with
    /// strictly ascending ids in 1..=max_devices, device 1 first, every key a
    /// valid 33-byte public key.
    pub fn decode(b: &[u8], max_devices: u8) -> Result<Self, ListError> {
        if b.len() < 1 + 4 + KEY_LEN + 1 || b[0] != LIST_VERSION {
            return Err(ListError::Malformed);
        }
        let counter = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
        let list_pub = b[5..5 + KEY_LEN].to_vec();
        let n = b[5 + KEY_LEN] as usize;
        let start = 6 + KEY_LEN;
        if n == 0 || n > max_devices as usize || b.len() != start + n * (1 + 8 + KEY_LEN) {
            return Err(ListError::Malformed);
        }
        if PublicKey::deserialize(&list_pub).is_err() {
            return Err(ListError::Malformed);
        }
        let mut entries = Vec::with_capacity(n);
        let mut previous = 0u8;
        for i in 0..n {
            let o = start + i * (1 + 8 + KEY_LEN);
            let id = b[o];
            if id == 0 || id > max_devices || id <= previous {
                return Err(ListError::Malformed);
            }
            previous = id;
            let mut at = [0u8; 8];
            at.copy_from_slice(&b[o + 1..o + 9]);
            let device_pub = b[o + 9..o + 9 + KEY_LEN].to_vec();
            if PublicKey::deserialize(&device_pub).is_err() {
                return Err(ListError::Malformed);
            }
            entries.push(ListEntry { id, added_at: u64::from_be_bytes(at), device_pub });
        }
        if entries[0].id != 1 {
            return Err(ListError::Malformed);
        }
        Ok(ListBody { counter, list_pub, entries })
    }
}

/// A decoded signed list: the body, its exact bytes and both signatures.
#[derive(Clone, Debug)]
pub struct SignedList {
    pub body: ListBody,
    pub body_bytes: Vec<u8>,
    pub identity_sig: Vec<u8>,
    pub list_sig: Vec<u8>,
}

pub fn encode_signed(body_bytes: &[u8], identity_sig: &[u8], list_sig: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(body_bytes.len() + 4 + 2 * SIG_LEN);
    d.extend_from_slice(body_bytes);
    d.extend_from_slice(&(identity_sig.len() as u16).to_be_bytes());
    d.extend_from_slice(identity_sig);
    d.extend_from_slice(&(list_sig.len() as u16).to_be_bytes());
    d.extend_from_slice(list_sig);
    d
}

pub fn decode_signed(bytes: &[u8], max_devices: u8) -> Result<SignedList, ListError> {
    if bytes.len() < 6 + KEY_LEN {
        return Err(ListError::Malformed);
    }
    let n = bytes[5 + KEY_LEN] as usize;
    if n == 0 || n > max_devices as usize {
        return Err(ListError::Malformed);
    }
    let body_len = 6 + KEY_LEN + n * (1 + 8 + KEY_LEN);
    if bytes.len() != body_len + 4 + 2 * SIG_LEN {
        return Err(ListError::Malformed);
    }
    let body = ListBody::decode(&bytes[..body_len], max_devices)?;
    let mut o = body_len;
    let l1 = u16::from_be_bytes([bytes[o], bytes[o + 1]]) as usize;
    o += 2;
    if l1 != SIG_LEN {
        return Err(ListError::Malformed);
    }
    let identity_sig = bytes[o..o + SIG_LEN].to_vec();
    o += SIG_LEN;
    let l2 = u16::from_be_bytes([bytes[o], bytes[o + 1]]) as usize;
    o += 2;
    if l2 != SIG_LEN {
        return Err(ListError::Malformed);
    }
    let list_sig = bytes[o..o + SIG_LEN].to_vec();
    Ok(SignedList { body, body_bytes: bytes[..body_len].to_vec(), identity_sig, list_sig })
}

/// `max(last_published + 1, now_secs)`, saturating at `u32::MAX`.
pub fn next_counter(last_published: Option<u32>, now_secs: u64) -> u32 {
    let from_clock = now_secs.min(u32::MAX as u64) as u32;
    match last_published {
        Some(last) => from_clock.max(last.saturating_add(1)),
        None => from_clock,
    }
}

/// Fingerprint of a list public key as carried in a contact card and shown in
/// the safety-number view: the first 16 bytes of `SHA-256("pizzini.list-key-fp.v1" || list_pub)`.
pub fn list_key_fingerprint(list_pub: &[u8]) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"pizzini.list-key-fp.v1");
    h.update(list_pub);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// Decode `signed` and verify BOTH signatures: the identity signature against
/// `owner_identity` (the 33-byte identity public key of the account) and the list
/// signature against the list key the list names. Format only; whether that list
/// key is the one a receiver has pinned, and whether the counter is newer, are
/// the caller's rules (a client pins per contact, the relay pins per peer id).
pub fn verify_signed(owner_identity: &[u8], signed: &[u8], max_devices: u8) -> Result<SignedList, ListError> {
    let list = decode_signed(signed, max_devices)?;
    let owner_key = PublicKey::deserialize(owner_identity).map_err(|_| ListError::UnknownOwner)?;
    if !owner_key.verify_signature(&signing_input(TAG_IDENTITY, &list.body_bytes), &list.identity_sig) {
        return Err(ListError::BadIdentitySignature);
    }
    let list_key = PublicKey::deserialize(&list.body.list_pub).map_err(|_| ListError::Malformed)?;
    if !list_key.verify_signature(&signing_input(TAG_LIST, &list.body_bytes), &list.list_sig) {
        return Err(ListError::BadListSignature);
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(kind: u8, fill: u8) -> Vec<u8> {
        let mut k = vec![fill; KEY_LEN];
        k[0] = kind;
        k
    }

    fn body(list_pub: Vec<u8>, device_pub: Vec<u8>) -> Vec<u8> {
        ListBody { counter: 1, list_pub, entries: vec![ListEntry { id: 1, added_at: 0, device_pub }] }.encode()
    }

    #[test]
    fn only_keys_of_the_curve25519_type_are_decoded() {
        assert!(ListBody::decode(&body(key(0x05, 9), key(0x05, 1)), 5).is_ok());
        for kind in [0x04, 0x00] {
            assert!(matches!(ListBody::decode(&body(key(kind, 9), key(0x05, 1)), 5), Err(ListError::Malformed)));
            assert!(matches!(ListBody::decode(&body(key(0x05, 9), key(kind, 1)), 5), Err(ListError::Malformed)));
        }
        let mut short = key(0x05, 1);
        short.truncate(KEY_LEN - 1);
        assert!(matches!(ListBody::decode(&body(key(0x05, 9), short), 5), Err(ListError::Malformed)));
    }
}
