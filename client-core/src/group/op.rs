//! The signed group operation (`GroupOp.swift`, PROTOCOL.md 13.2).

use super::state::GroupRole;
use super::*;

/// `GroupOpInitialMember` (`GroupOp.swift:177`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialMember {
    pub peer_id: PeerId,
    pub role: GroupRole,
    pub display_name: String,
}

/// `GroupOpKind` (`GroupOp.swift:185`). The payload layouts are in the doc comment of the Swift type (`:43-75`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupOpKind {
    Create { name: String, initial_members: Vec<InitialMember> },
    AddMember { peer_id: PeerId, role: GroupRole, display_name: String },
    RemoveMember { peer_id: PeerId },
    Rename { new_name: String },
    PromoteAdmin { peer_id: PeerId },
    DemoteAdmin { peer_id: PeerId },
    RotateSenderKey { new_distribution_id: DistId },
}

impl GroupOpKind {
    /// `kindByte` (`GroupOp.swift:194`).
    pub fn kind_byte(&self) -> u8 {
        match self {
            GroupOpKind::Create { .. } => 0x01,
            GroupOpKind::AddMember { .. } => 0x02,
            GroupOpKind::RemoveMember { .. } => 0x03,
            GroupOpKind::Rename { .. } => 0x04,
            GroupOpKind::PromoteAdmin { .. } => 0x05,
            GroupOpKind::DemoteAdmin { .. } => 0x06,
            GroupOpKind::RotateSenderKey { .. } => 0x07,
        }
    }

    /// `encodedPayload()` (`GroupOp.swift:206`). Fails for a string over 65535 bytes and a Create over 50 members.
    pub fn encoded_payload(&self) -> Result<Vec<u8>, GroupError> {
        let mut out = Vec::new();
        match self {
            GroupOpKind::Create { name, initial_members } => {
                write_string_u16(&mut out, name)?;
                if initial_members.len() > MAX_MEMBERS {
                    return Err(GroupError::Malformed(format!("Create exceeds maxMembers ({MAX_MEMBERS})")));
                }
                out.push(initial_members.len() as u8);
                for m in initial_members {
                    out.extend_from_slice(&m.peer_id);
                    out.push(m.role.wire_byte());
                    write_string_u16(&mut out, &m.display_name)?;
                }
            }
            GroupOpKind::AddMember { peer_id, role, display_name } => {
                out.extend_from_slice(peer_id);
                out.push(role.wire_byte());
                write_string_u16(&mut out, display_name)?;
            }
            GroupOpKind::RemoveMember { peer_id }
            | GroupOpKind::PromoteAdmin { peer_id }
            | GroupOpKind::DemoteAdmin { peer_id } => out.extend_from_slice(peer_id),
            GroupOpKind::Rename { new_name } => write_string_u16(&mut out, new_name)?,
            GroupOpKind::RotateSenderKey { new_distribution_id } => out.extend_from_slice(new_distribution_id),
        }
        Ok(out)
    }

    /// `decode(kindByte:payload:)` (`GroupOp.swift:250`): `None` for an unknown kind, a short or long payload, an unknown
    /// role byte, invalid UTF-8 and a member count over 50.
    pub fn decode(kind_byte: u8, payload: &[u8]) -> Option<GroupOpKind> {
        let mut c = Cursor::new(payload);
        match kind_byte {
            0x01 => {
                let name = c.string_u16()?;
                let count = c.u8()? as usize;
                if count > MAX_MEMBERS {
                    return None;
                }
                let mut initial_members = Vec::with_capacity(count);
                for _ in 0..count {
                    let peer_id = c.arr()?;
                    let role = GroupRole::from_wire_byte(c.u8()?)?;
                    let display_name = c.string_u16()?;
                    initial_members.push(InitialMember { peer_id, role, display_name });
                }
                c.exhausted().then_some(GroupOpKind::Create { name, initial_members })
            }
            0x02 => {
                let peer_id = c.arr()?;
                let role = GroupRole::from_wire_byte(c.u8()?)?;
                let display_name = c.string_u16()?;
                c.exhausted().then_some(GroupOpKind::AddMember { peer_id, role, display_name })
            }
            0x03 | 0x05 | 0x06 => {
                let peer_id = c.arr()?;
                if !c.exhausted() {
                    return None;
                }
                Some(match kind_byte {
                    0x03 => GroupOpKind::RemoveMember { peer_id },
                    0x05 => GroupOpKind::PromoteAdmin { peer_id },
                    _ => GroupOpKind::DemoteAdmin { peer_id },
                })
            }
            0x04 => {
                let new_name = c.string_u16()?;
                c.exhausted().then_some(GroupOpKind::Rename { new_name })
            }
            0x07 => {
                let new_distribution_id = c.arr()?;
                c.exhausted().then_some(GroupOpKind::RotateSenderKey { new_distribution_id })
            }
            _ => None,
        }
    }

    /// The label of `opKindLabel` (`ChatStoreGroups.swift:1731`).
    pub fn label(&self) -> &'static str {
        match self {
            GroupOpKind::Create { .. } => "Create",
            GroupOpKind::AddMember { .. } => "AddMember",
            GroupOpKind::RemoveMember { .. } => "RemoveMember",
            GroupOpKind::Rename { .. } => "Rename",
            GroupOpKind::PromoteAdmin { .. } => "PromoteAdmin",
            GroupOpKind::DemoteAdmin { .. } => "DemoteAdmin",
            GroupOpKind::RotateSenderKey { .. } => "RotateSenderKey",
        }
    }
}

/// One signed log entry (`GroupOp`, `GroupOp.swift:100`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupOp {
    pub group_id: GroupId,
    pub epoch: u64,
    pub parent_digest: Digest,
    pub operator_identity: PeerId,
    pub timestamp_millis: u64,
    pub prior_member_set_root: Digest,
    pub kind: GroupOpKind,
    pub signature: Signature,
    /// 2, or 3 for a group whose operations carry the post-quantum block (docs/PROTOCOL.md 11.12, 13.10).
    pub version: u8,
    /// The post-quantum block of a version 3 op (`PQ_BLOCK_LEN` bytes), after the classical signature and part of the digest.
    pub pq: Option<Vec<u8>>,
}

impl GroupOp {
    /// Header bytes, the bytes the signature covers (`encodedHeader()`, `GroupOp.swift:152`).
    pub fn encoded_header(&self) -> Result<Vec<u8>, GroupError> {
        let mut out = Vec::with_capacity(256);
        if self.version != OP_VERSION && self.version != OP_VERSION_PQ {
            return Err(GroupError::Malformed("unknown op version".into()));
        }
        out.push(self.version);
        out.extend_from_slice(&self.group_id);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.parent_digest);
        out.extend_from_slice(&self.operator_identity);
        out.extend_from_slice(&self.timestamp_millis.to_be_bytes());
        out.extend_from_slice(&self.prior_member_set_root);
        let payload = self.kind.encoded_payload()?;
        out.push(self.kind.kind_byte());
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Full signed wire bytes, header then signature (`encoded()`, `GroupOp.swift:141`).
    pub fn encoded(&self) -> Result<Vec<u8>, GroupError> {
        let mut out = self.encoded_prefix()?;
        match (self.version, &self.pq) {
            (OP_VERSION, None) => {}
            (OP_VERSION_PQ, Some(b)) if b.len() == PQ_BLOCK_LEN => out.extend_from_slice(b),
            _ => return Err(GroupError::Malformed("op version and post-quantum block do not match".into())),
        }
        Ok(out)
    }

    /// Header and classical signature: what the post-quantum signatures cover.
    pub fn encoded_prefix(&self) -> Result<Vec<u8>, GroupError> {
        let mut out = self.encoded_header()?;
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// BLAKE3 of the signed wire bytes, the parent digest of the next op (`digest()`, `GroupOp.swift:128`).
    pub fn digest(&self) -> Result<Digest, GroupError> {
        Ok(blake3_hash(&self.encoded()?))
    }

    /// `verifySignature()` (`GroupOp.swift:132`): `false` for a bad signature and for an op that cannot be encoded.
    pub fn verify_signature(&self) -> bool {
        match self.encoded_header() {
            Ok(h) => verify_identity_signature_v2(&self.operator_identity, TAG_GROUP_OP, &h, &self.signature),
            Err(_) => false,
        }
    }

    /// `decode(_:)` (`GroupOp.swift:200`): `None` for a version other than 2, any short field, an unknown kind, a bad
    /// payload and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<GroupOp> {
        let mut c = Cursor::new(bytes);
        let version = c.u8()?;
        if version != OP_VERSION && version != OP_VERSION_PQ {
            return None;
        }
        let group_id = c.arr()?;
        let epoch = c.u64()?;
        let parent_digest = c.arr()?;
        let operator_identity = c.arr()?;
        let timestamp_millis = c.u64()?;
        let prior_member_set_root = c.arr()?;
        let kind_byte = c.u8()?;
        let payload_len = c.u32()? as usize;
        let payload = c.read(payload_len)?;
        let kind = GroupOpKind::decode(kind_byte, payload)?;
        let signature = c.arr()?;
        let pq = if version == OP_VERSION_PQ {
            let block = c.read(PQ_BLOCK_LEN)?;
            pizzini_crypto_core::pq_list::GroupBlock::decode(block)?;
            Some(block.to_vec())
        } else {
            None
        };
        c.exhausted().then_some(GroupOp {
            group_id,
            epoch,
            parent_digest,
            operator_identity,
            timestamp_millis,
            prior_member_set_root,
            kind,
            signature,
            version,
            pq,
        })
    }

    /// `ChatStore.signOp` (`ChatStoreGroups.swift:2424`): header with a zero signature, signed under the op tag.
    /// `timestamp_millis` is the caller's clock (`UInt64(Date().timeIntervalSince1970 * 1000)`). `None` when the kind
    /// cannot be encoded or the signer fails.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        signer: &dyn GroupSigner,
        group_id: GroupId,
        epoch: u64,
        parent_digest: Digest,
        operator_identity: PeerId,
        timestamp_millis: u64,
        prior_member_set_root: Digest,
        kind: GroupOpKind,
    ) -> Option<GroupOp> {
        Self::sign_versioned(signer, OP_VERSION, group_id, epoch, parent_digest, operator_identity, timestamp_millis, prior_member_set_root, kind)
    }

    /// [`GroupOp::sign`] for either version. Version 3 adds the post-quantum block over the classical encoding; `None` if the
    /// signer cannot produce it (a group on version 3 is never signed without it).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_versioned(
        signer: &dyn GroupSigner,
        version: u8,
        group_id: GroupId,
        epoch: u64,
        parent_digest: Digest,
        operator_identity: PeerId,
        timestamp_millis: u64,
        prior_member_set_root: Digest,
        kind: GroupOpKind,
    ) -> Option<GroupOp> {
        let mut op = GroupOp {
            group_id,
            epoch,
            parent_digest,
            operator_identity,
            timestamp_millis,
            prior_member_set_root,
            kind,
            signature: [0u8; 64],
            version,
            pq: None,
        };
        let header = op.encoded_header().ok()?;
        op.signature = signer.sign_identity_v2(TAG_GROUP_OP, &header)?;
        if version == OP_VERSION_PQ {
            let block = signer.sign_pq_group(pizzini_crypto_core::pq_list::GROUP_KIND_OP, &op.encoded_prefix().ok()?)?;
            op.pq = Some(block);
        }
        Some(op)
    }
}
