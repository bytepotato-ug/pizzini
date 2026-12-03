//! Post-quantum device lists, device keys and group signatures: docs/PROTOCOL.md 11.12.
//!
//! Pure wire codecs and signing inputs; the state and every rule live in `store.rs`. ML-DSA-65 as in `pq.rs`, one FIPS 204
//! context string per use.
//!
//! * `Q_list`: the account's PQ list key, held by device 1 only. It signs the **attestation** of a device list: the digest of
//!   the classical list and, per device, the hash of that device's `Q_dev` public key. The attestation travels as its own
//!   object (`ListObject`, inner kind 0x18) together with the classical list it attests, never through the relay's list store.
//!   `Q_id` signs the binding of `Q_list` to the account (`listkey` input), so a contact that pinned `F` (the card) pins
//!   `Q_list` too.
//! * `Q_dev`: one key per device, never exported. It signs the device proof on a first PreKey message and the co-signature of
//!   a group operation or bootstrap (always device 1, the only device that signs them).

use sha2::{Digest, Sha256};

use crate::pq::{PK_LEN, SIG_LEN};

pub const CTX_LISTKEY: &[u8] = b"pizzini.pq.listkey.v1";
pub const CTX_LIST: &[u8] = b"pizzini.pq.list.v1";
pub const CTX_DEV_INIT: &[u8] = b"pizzini.pq.devinit.v1";
pub const CTX_DEV_REG: &[u8] = b"pizzini.pq.devreg.v1";
pub const CTX_GROUP: &[u8] = b"pizzini.pq.group.v1";
pub const CTX_GROUP_DEV: &[u8] = b"pizzini.pq.group.dev.v1";

pub const OBJECT_VERSION: u8 = 1;
pub const RECORD_VERSION: u8 = 1;
const DEV_HASH_LABEL: &[u8] = b"pizzini.pq-dev-hash.v1";

/// What a group object is (first byte of the signing input).
pub const GROUP_KIND_OP: u8 = 1;
pub const GROUP_KIND_BOOTSTRAP: u8 = 2;

/// `SHA-256("pizzini.pq-dev-hash.v1" || Q_dev public key)`: what an attestation says about a device.
pub fn dev_hash(public_key: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DEV_HASH_LABEL);
    h.update(public_key);
    h.finalize().into()
}

pub fn list_digest(list_wire: &[u8]) -> [u8; 32] {
    Sha256::digest(list_wire).into()
}

fn push_blob(out: &mut Vec<u8>, blob: &[u8]) {
    out.extend_from_slice(&(blob.len() as u16).to_be_bytes());
    out.extend_from_slice(blob);
}

struct Rd<'a>(&'a [u8]);
impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn blob(&mut self) -> Option<&'a [u8]> {
        let n = u16::from_be_bytes(self.take(2)?.try_into().ok()?) as usize;
        self.take(n)
    }
    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

// ───── the attested device list (inner kind 0x18) ────────────────────────────────────────────────────────────────

/// `u8 version(1) || u16 list || list || u8 n || n x (u8 id || [32] H(Q_dev)) || [1952] Q_list || u16 3309 lc_sig ||
/// u16 3309 att_sig`. About 9 KB for two devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListObject {
    /// The classical signed device list (PROTOCOL 11.9), byte for byte.
    pub list_wire: Vec<u8>,
    /// `(device id, hash of its Q_dev public key)`; an all zero hash says the device has no `Q_dev` (an older app).
    pub devices: Vec<(u8, [u8; 32])>,
    pub qlist_pk: Vec<u8>,
    /// `Q_id` over `listkey_input`.
    pub lc_sig: Vec<u8>,
    /// `Q_list` over `att_input`.
    pub att_sig: Vec<u8>,
}

impl ListObject {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.list_wire.len() + 2 + 1 + self.devices.len() * 33 + PK_LEN + 2 * (SIG_LEN + 2) + 4);
        out.push(OBJECT_VERSION);
        push_blob(&mut out, &self.list_wire);
        out.push(self.devices.len() as u8);
        for (id, h) in &self.devices {
            out.push(*id);
            out.extend_from_slice(h);
        }
        out.extend_from_slice(&self.qlist_pk);
        push_blob(&mut out, &self.lc_sig);
        push_blob(&mut out, &self.att_sig);
        out
    }

    /// Strict: exact lengths, ids strictly ascending, at most 5 devices, nothing after the last field.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Rd(bytes);
        if r.u8()? != OBJECT_VERSION {
            return None;
        }
        let list_wire = r.blob()?.to_vec();
        if list_wire.is_empty() || list_wire.len() > 512 {
            return None;
        }
        let n = r.u8()? as usize;
        if n == 0 || n > 5 {
            return None;
        }
        let mut devices = Vec::with_capacity(n);
        let mut last = 0u8;
        for _ in 0..n {
            let id = r.u8()?;
            if id == 0 || id > 5 || id <= last {
                return None;
            }
            last = id;
            let mut h = [0u8; 32];
            h.copy_from_slice(r.take(32)?);
            devices.push((id, h));
        }
        let qlist_pk = r.take(PK_LEN)?.to_vec();
        let lc_sig = r.blob()?.to_vec();
        let att_sig = r.blob()?.to_vec();
        if lc_sig.len() != SIG_LEN || att_sig.len() != SIG_LEN || !r.done() {
            return None;
        }
        Some(Self { list_wire, devices, qlist_pk, lc_sig, att_sig })
    }
}

/// What `Q_id` signs to bind `Q_list` to the account: `F || identity || Q_list public key`.
pub fn listkey_input(fp: &[u8; 32], identity: &[u8], qlist_pk: &[u8]) -> Vec<u8> {
    [&fp[..], identity, qlist_pk].concat()
}

/// What `Q_list` signs: `F || identity || SHA-256(list) || n || n x (id || hash)`. The list counter is inside the list.
pub fn att_input(fp: &[u8; 32], identity: &[u8], list_wire: &[u8], devices: &[(u8, [u8; 32])]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + 33 + 32 + 1 + devices.len() * 33);
    out.extend_from_slice(fp);
    out.extend_from_slice(identity);
    out.extend_from_slice(&list_digest(list_wire));
    out.push(devices.len() as u8);
    for (id, h) in devices {
        out.push(*id);
        out.extend_from_slice(h);
    }
    out
}

// ───── tail records 9 to 11 ──────────────────────────────────────────────────────────────────────────────────────

pub const TAIL_PQ_LIST_CAPABLE: u8 = 9;
pub const TAIL_PQ_DEV_INIT: u8 = 10;
pub const TAIL_PQ_DEV_REG: u8 = 11;
/// The newest attestation of the sender's device list (a `ListObject`), attached to a PreKey message of device 1 when the receiver
/// may not hold it yet (a restored or transferred primary has a new device key and a new `Q_dev`, and the receiver would hold its
/// first message until the attestation that names them arrives, which needs the session this message opens).
pub const TAIL_PQ_LIST_OBJECT: u8 = 12;
pub const MAX_LIST_OBJECT_LEN: usize = 16 * 1024;

/// `u8 version(1) || u16 1952 || Q_dev public key || u16 3309 || signature`: the body of record 10 and of record 11. The
/// signature differs by input and context, the layout is the same.
pub fn key_and_sig_body(public_key: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(1 + 2 + public_key.len() + 2 + signature.len());
    b.push(RECORD_VERSION);
    push_blob(&mut b, public_key);
    push_blob(&mut b, signature);
    b
}

/// `(public key, signature)` of a record 10 or 11 body, exact lengths.
pub fn decode_key_and_sig(body: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut r = Rd(body);
    if r.u8()? != RECORD_VERSION {
        return None;
    }
    let pk = r.blob()?;
    let sig = r.blob()?;
    (pk.len() == PK_LEN && sig.len() == SIG_LEN && r.done()).then(|| (pk.to_vec(), sig.to_vec()))
}

/// What a linked device signs to register its `Q_dev` with device 1 (record 11): `identity || device id || public key`.
pub fn dev_reg_input(identity: &[u8], device: u8, public_key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(identity.len() + 1 + public_key.len());
    out.extend_from_slice(identity);
    out.push(device);
    out.extend_from_slice(public_key);
    out
}

// ───── group operations and bootstraps ───────────────────────────────────────────────────────────────────────────

/// The PQ half of a version 3 group op or bootstrap, after the classical signature: `u16 3309 Q_id signature || u16 1952
/// Q_dev public key (device 1) || u16 3309 Q_dev signature`.
pub const GROUP_BLOCK_LEN: usize = 2 + SIG_LEN + 2 + PK_LEN + 2 + SIG_LEN;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupBlock {
    pub qid_sig: Vec<u8>,
    pub dev_pk: Vec<u8>,
    pub dev_sig: Vec<u8>,
}

impl GroupBlock {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(GROUP_BLOCK_LEN);
        push_blob(&mut out, &self.qid_sig);
        push_blob(&mut out, &self.dev_pk);
        push_blob(&mut out, &self.dev_sig);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Rd(bytes);
        let qid_sig = r.blob()?.to_vec();
        let dev_pk = r.blob()?.to_vec();
        let dev_sig = r.blob()?.to_vec();
        (qid_sig.len() == SIG_LEN && dev_pk.len() == PK_LEN && dev_sig.len() == SIG_LEN && r.done())
            .then_some(Self { qid_sig, dev_pk, dev_sig })
    }
}

/// What both signatures cover: `kind || F || prefix`, where `prefix` is the whole classical encoding of the object, header and
/// classical signature. The device signature also covers the hash of its own key.
pub fn group_input(kind: u8, fp: &[u8; 32], prefix: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + prefix.len());
    out.push(kind);
    out.extend_from_slice(fp);
    out.extend_from_slice(prefix);
    out
}

pub fn group_dev_input(kind: u8, fp: &[u8; 32], prefix: &[u8], dev_pk: &[u8]) -> Vec<u8> {
    let mut out = group_input(kind, fp, prefix);
    out.extend_from_slice(&dev_hash(dev_pk));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_round_trips_and_is_strict() {
        let o = ListObject {
            list_wire: vec![7u8; 200],
            devices: vec![(1, [1u8; 32]), (3, [0u8; 32])],
            qlist_pk: vec![9u8; PK_LEN],
            lc_sig: vec![1u8; SIG_LEN],
            att_sig: vec![2u8; SIG_LEN],
        };
        let b = o.encode();
        assert_eq!(ListObject::decode(&b), Some(o.clone()));
        assert!(ListObject::decode(&b[..b.len() - 1]).is_none());
        let mut longer = b.clone();
        longer.push(0);
        assert!(ListObject::decode(&longer).is_none(), "nothing after the last field");
        let mut unsorted = o.clone();
        unsorted.devices = vec![(3, [0; 32]), (1, [1; 32])];
        assert!(ListObject::decode(&unsorted.encode()).is_none(), "ids ascend");
        let mut v = b;
        v[0] = 2;
        assert!(ListObject::decode(&v).is_none(), "unknown version");
    }

    #[test]
    fn group_block_round_trips_and_has_its_length() {
        let g = GroupBlock { qid_sig: vec![1; SIG_LEN], dev_pk: vec![2; PK_LEN], dev_sig: vec![3; SIG_LEN] };
        let b = g.encode();
        assert_eq!(b.len(), GROUP_BLOCK_LEN);
        assert_eq!(GroupBlock::decode(&b), Some(g));
        assert!(GroupBlock::decode(&b[..b.len() - 1]).is_none());
    }

    #[test]
    fn contexts_and_inputs_differ() {
        let fp = [5u8; 32];
        assert_ne!(group_input(GROUP_KIND_OP, &fp, b"x"), group_input(GROUP_KIND_BOOTSTRAP, &fp, b"x"));
        assert_ne!(group_dev_input(1, &fp, b"x", &[1u8; 4]), group_dev_input(1, &fp, b"x", &[2u8; 4]));
        let c = [CTX_LISTKEY, CTX_LIST, CTX_DEV_INIT, CTX_DEV_REG, CTX_GROUP, CTX_GROUP_DEV, crate::pq::CTX_INIT, crate::pq::CTX_CERT];
        for (i, a) in c.iter().enumerate() {
            for b in &c[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
