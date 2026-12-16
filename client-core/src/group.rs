//! Groups, the pure part (PROTOCOL.md section 13): the signed, hash chained group operation (`GroupOp`, `op_version` 2),
//! the apply state machine (`ChatGroup::apply`), the member set root, the bootstrap snapshot (`GroupBootstrap`,
//! version 2), the sender key bookkeeping of a group and the decisions of `ChatStoreGroups.swift` that only look at this
//! data (who may create, invite, remove, rename, promote; what an arriving Create, bootstrap or SKDM must satisfy; when a
//! sender key rotates). A port of `pizzini/pizzini/Group.swift`, `GroupOp.swift`, `GroupApply.swift`,
//! `GroupBootstrap.swift`, `GroupEnvelope.swift` and the decision parts of `ChatStoreGroups.swift`.
//!
//! Not here, by design: what is sent to whom (the lead's `messenger` orchestration), the sender key ciphers themselves
//! (`pizzini_crypto_core::DeviceStore`), the message log of a group and every UI field of `ChatGroup` (`log`,
//! `lastSeenAt`, `lastMessageAt`). The module does no I/O, reads no clock and has no hidden randomness: time is unix
//! seconds as `f64` (or milliseconds as `u64` where the wire has them) passed in, new random ids are passed in as bytes,
//! and signing goes through the [`GroupSigner`] trait a host supplies. Verification is the pure
//! [`verify_identity_signature_v2`].
//!
//! Persistence is the host's. The only byte codecs are the ones that cross devices: [`GroupOp::encoded`] /
//! [`GroupOp::decode`] and [`GroupBootstrap::encoded`] / [`GroupBootstrap::decode`]. Swift stores a `ChatGroup` as
//! `Codable` JSON with a message log inside it; that is app storage, not protocol, so [`ChatGroup`] is `Clone` and
//! `PartialEq` and has no serialized form here.
//!
//! The Swift code is the specification. Where it was wrong it was fixed first and the fix is named at the place in the
//! Rust code (see the "Swift fix" notes): an op or bootstrap with a string that starts with a byte order mark, and an
//! epoch of `u64::MAX`.

mod apply;
mod bootstrap;
mod head;
mod op;
mod policy;
mod resync;
mod state;

pub use apply::{ApplyOutcome, ApplySideEffects};
pub use resync::{evaluate_incoming_resync, ResyncDrop};
pub use bootstrap::{BootstrapError, GroupBootstrap};
pub use head::{head_verdict, split_head, wrap_head, Head, HeadError, HeadRecord, HeadRecords, HeadVerdict, HEAD_LEN};
pub use op::{GroupOp, GroupOpKind, InitialMember};
pub use policy::*;
pub use state::{
    authorised_in, distribution_id_collides_across_groups, fork_rank, is_admin, member_set_root, seniority, ChatGroup, DeviceChainKey, ForkRank, GroupMember, GroupRole, MemberStatus, UndoLog,
    UNDO_DEPTH,
};

use libsignal_protocol::PublicKey;

/// 16 byte group id (`GroupOp.groupIdSize`, `GroupOp.swift:116`).
pub type GroupId = [u8; 16];
/// 33 byte identity public key, the peer id of a member (`GroupOp.identityKeySize`, `GroupOp.swift:114`).
pub type PeerId = [u8; 33];
/// 32 byte BLAKE3 digest (`GroupOp.parentDigestSize`, `GroupOp.swift:113`).
pub type Digest = [u8; 32];
/// 16 byte sender key distribution id, a `UUID` in Swift (`GroupOp.distributionIdSize`, `GroupOp.swift:116`).
pub type DistId = [u8; 16];
/// 64 byte XEd25519 signature (`GroupOp.signatureSize`, `GroupOp.swift:115`).
pub type Signature = [u8; 64];

/// At most 50 active members (`ChatGroup.maxMembers`, `Group.swift:222`).
pub const MAX_MEMBERS: usize = 50;
/// Rotate the own sender key chain after 7 days (`ChatGroup.rotationTimeThreshold`, `Group.swift:229`), seconds.
pub const ROTATION_TIME_THRESHOLD_SECS: f64 = 7.0 * 24.0 * 60.0 * 60.0;
/// ... or after 256 own messages (`ChatGroup.rotationMessageThreshold`, `Group.swift:232`).
pub const ROTATION_MESSAGE_THRESHOLD: u32 = 256;
/// The highest epoch a group can reach (`ChatGroup.groupEpochMax`): every epoch is one signed operation, so 2^32 is far
/// beyond any real group and still leaves `u64` room for the arithmetic around it.
pub const GROUP_EPOCH_MAX: u64 = 4_294_967_296;
/// The farthest a received snapshot may jump ahead of the epoch a group holds (`ChatGroup.resyncMaxEpochJump`): the
/// digest window, so a snapshot cannot skip history the group could still check.
pub const RESYNC_MAX_EPOCH_JUMP: u64 = 16_384;
/// Cached op digests, a sliding window of epochs (`ChatGroup.recentOpDigestsWindow`, `Group.swift:241`).
pub const RECENT_OP_DIGESTS_WINDOW: usize = 16_384;
/// Queued future epoch ops, all operators (`ChatGroup.pendingOpsCap`, `Group.swift:246`).
pub const PENDING_OPS_CAP: usize = 1024;
/// Queued future epoch ops of one operator (`ChatGroup.pendingOpsPerOperatorCap`, `Group.swift:254`).
pub const PENDING_OPS_PER_OPERATOR_CAP: usize = 64;
/// Of the [`PENDING_OPS_CAP`] slots, those that ops of a key the group does not know may take (PROTOCOL 13.3).
pub const PENDING_UNKNOWN_OPERATOR_OPS_CAP: usize = 16;
/// Queued future epoch ops of one operator the group does not know.
pub const PENDING_UNKNOWN_PER_OPERATOR_CAP: usize = 4;
/// Superseded distribution ids remembered per sender (`ChatGroup.distIdHistoryDepth`, `Group.swift:493`).
pub const DIST_ID_HISTORY_DEPTH: usize = 4;
/// `GroupOp.opVersion` (`GroupOp.swift:112`).
pub const OP_VERSION: u8 = 2;
/// `GroupBootstrap.bootstrapVersion` (`GroupBootstrap.swift:86`).
pub const BOOTSTRAP_VERSION: u8 = 2;
/// Version 3 of an operation and of a bootstrap (docs/PROTOCOL.md 11.12, 13.10): the version 2 bytes with the version byte 3, then
/// the post-quantum block (`Q_id` and the `Q_dev` of device 1). A group is on one version from its Create on and never changes.
pub const OP_VERSION_PQ: u8 = 3;
pub const BOOTSTRAP_VERSION_PQ: u8 = 3;
/// Length of the post-quantum block of a version 3 object.
pub const PQ_BLOCK_LEN: usize = pizzini_crypto_core::pq_list::GROUP_BLOCK_LEN;
/// Signature domain of a group operation (`Session.SignatureContext.groupOp`, PizziniCryptoCore.swift:340).
pub const TAG_GROUP_OP: &[u8] = b"pizzini.group.op.v2";
/// Signature domain of a bootstrap (`Session.SignatureContext.groupBootstrap`, PizziniCryptoCore.swift:348).
pub const TAG_GROUP_BOOTSTRAP: &[u8] = b"pizzini.group.bootstrap.v2";
/// Domain of the member set root (`ChatGroup.memberSetRoot`, `Group.swift:277`).
pub const MEMBER_SET_DOMAIN: &[u8] = b"pizzini.group.member-set.v1";
/// The parent digest of a Create (`GroupOp.zeroParentDigest`, `GroupOp.swift:122`).
pub const ZERO_PARENT_DIGEST: Digest = [0u8; 32];

/// Encoding failures (`GroupOpError.malformed`, `GroupBootstrapError.malformed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupError {
    Malformed(String),
}

impl std::fmt::Display for GroupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GroupError::Malformed(s) => write!(f, "malformed: {s}"),
        }
    }
}

impl std::error::Error for GroupError {}

/// BLAKE3 of `data` (`Blake3.hash`).
pub fn blake3_hash(data: &[u8]) -> Digest {
    *blake3::hash(data).as_bytes()
}

/// `Session.verifyIdentitySignature` (`PizziniCryptoCore.swift:620`, `crypto-core/src/lib.rs:1574-1612`): XEd25519 over
/// `u16_be(len(tag)) || tag || message`. An empty tag, a tag longer than `u16::MAX`, a key that is not 33 bytes of a valid
/// point and a signature that is not 64 bytes are all "not valid" (Swift throws, every caller turns that into a
/// rejection with `try?`).
pub fn verify_identity_signature_v2(identity_pub: &[u8], tag: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if identity_pub.len() != 33 || signature.len() != 64 || tag.is_empty() || tag.len() > u16::MAX as usize {
        return false;
    }
    let Ok(key) = PublicKey::deserialize(identity_pub) else { return false };
    let mut signed = Vec::with_capacity(2 + tag.len() + message.len());
    signed.extend_from_slice(&(tag.len() as u16).to_be_bytes());
    signed.extend_from_slice(tag);
    signed.extend_from_slice(message);
    key.verify_signature(&signed, signature)
}

/// What the group code needs from the key store: the local identity public key and the identity signature over
/// `u16_be(len(tag)) || tag || payload` (`Session.identitySign(_:contextTag:)`, `pizzini_store_identity_sign_v2`). XEd25519
/// signing is randomized, so the signer owns the randomness. `None` is a failure to sign.
pub trait GroupSigner {
    fn identity_public(&self) -> PeerId;
    fn sign_identity_v2(&self, tag: &[u8], payload: &[u8]) -> Option<Signature>;
    /// The post-quantum block of a version 3 object (`pq_list::GROUP_KIND_OP` or `GROUP_KIND_BOOTSTRAP`) over `prefix`, the
    /// classical encoding up to and including the XEd25519 signature. `None`: this signer cannot (not device 1, no keys).
    fn sign_pq_group(&self, _kind: u8, _prefix: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// The messenger's `StoreSigner` signs groups too: one call borrows the identity key of the store, nothing is copied.
impl GroupSigner for crate::messenger::StoreSigner {
    fn identity_public(&self) -> PeerId {
        let kp = self.store.lock().expect("store lock").local_identity_keypair();
        let mut out = [0u8; 33];
        out.copy_from_slice(&kp.public_key().serialize());
        out
    }
    fn sign_identity_v2(&self, tag: &[u8], payload: &[u8]) -> Option<Signature> {
        use rand::TryRngCore as _;
        if tag.is_empty() || tag.len() > u16::MAX as usize {
            return None;
        }
        let kp = self.store.lock().ok()?.local_identity_keypair();
        let mut signed = Vec::with_capacity(2 + tag.len() + payload.len());
        signed.extend_from_slice(&(tag.len() as u16).to_be_bytes());
        signed.extend_from_slice(tag);
        signed.extend_from_slice(payload);
        let mut rng = rand::rngs::OsRng.unwrap_err();
        kp.private_key().calculate_signature(&signed, &mut rng).ok()?.to_vec().try_into().ok()
    }
    fn sign_pq_group(&self, kind: u8, prefix: &[u8]) -> Option<Vec<u8>> {
        self.store.lock().ok()?.pq_sign_group(kind, prefix)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Wire helpers (GroupOp.swift:417-500)
// ---------------------------------------------------------------------------------------------------------------

/// Forward only byte cursor (`ByteCursor`, `GroupOp.swift:469`).
pub(crate) struct Cursor<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, off: 0 }
    }
    pub(crate) fn exhausted(&self) -> bool {
        self.off == self.buf.len()
    }
    pub(crate) fn read(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.off.checked_add(n)?;
        if end > self.buf.len() {
            return None;
        }
        let s = &self.buf[self.off..end];
        self.off = end;
        Some(s)
    }
    pub(crate) fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.read(N)?.try_into().ok()
    }
    pub(crate) fn u8(&mut self) -> Option<u8> {
        Some(self.read(1)?[0])
    }
    pub(crate) fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.arr()?))
    }
    pub(crate) fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.arr()?))
    }
    pub(crate) fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.arr()?))
    }
    /// `readUTF8U16LenBlob` (`GroupOp.swift:443`). Swift fix: the Swift decoder used `String(data:encoding:)`, which drops
    /// a leading byte order mark, so a name that starts with U+FEFF decoded to a different string, re-encoded to other
    /// bytes and failed its own signature at every receiver. It now keeps the bytes exactly (invalid UTF-8 is still
    /// rejected), which is what `String::from_utf8` does here.
    pub(crate) fn string_u16(&mut self) -> Option<String> {
        let len = self.u16()? as usize;
        String::from_utf8(self.read(len)?.to_vec()).ok()
    }
}

/// `writeUTF8U16LenBlob` (`GroupOp.swift:430`): `u16` byte length, then the UTF-8.
pub(crate) fn write_string_u16(out: &mut Vec<u8>, s: &str) -> Result<(), GroupError> {
    if s.len() > u16::MAX as usize {
        return Err(GroupError::Malformed("string exceeds 65535 UTF-8 bytes".into()));
    }
    out.extend_from_slice(&(s.len() as u16).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

/// `byteLexLess` (`Group.swift:672`): bytewise lexicographic, a prefix sorts first. `Ord` on slices is the same order.
pub fn byte_lex_less(a: &[u8], b: &[u8]) -> bool {
    a < b
}

// ---------------------------------------------------------------------------------------------------------------
// GroupEnvelope.swift
// ---------------------------------------------------------------------------------------------------------------

/// `GroupEnvelope.distributionId(fromSenderKeyMessage:)` (`GroupEnvelope.swift:143-158`): the sender key message is
/// `version(1) || 0x0A || 0x10 || uuid(16) ...`; the version byte is not checked here. At least 19 bytes.
pub fn distribution_id_from_sender_key_message(skm: &[u8]) -> Option<DistId> {
    if skm.len() < 19 || skm[1] != 0x0A || skm[2] != 0x10 {
        return None;
    }
    skm[3..19].try_into().ok()
}

/// The `[16] group_id || rest` bodies of the kinds 0x06, 0x07, 0x09, 0x0A and 0x11 (`GroupEnvelope.swift:32-112`): the
/// codec is `envelope::split_group_body` and `envelope::join_group_body`; kept here under the Swift names for the
/// golden vectors.
pub fn encode_group_body(group_id: &GroupId, rest: &[u8]) -> Vec<u8> {
    crate::envelope::join_group_body(group_id, rest)
}

/// See [`encode_group_body`].
pub fn decode_group_body(payload: &[u8]) -> Option<(GroupId, Vec<u8>)> {
    crate::envelope::split_group_body(payload).map(|(g, r)| (g, r.to_vec()))
}
