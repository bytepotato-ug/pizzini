//! The bootstrap snapshot, `bootstrap_version = 2` (`GroupBootstrap.swift`, PROTOCOL.md 13.5).

use std::collections::BTreeSet;

use super::state::{GroupRole, MemberStatus};
use super::*;

/// `GroupBootstrapError` is only `malformed`; the encoder reports it as [`GroupError`].
pub type BootstrapError = GroupError;

/// A signed snapshot of the group an admin sends to a newcomer (`GroupBootstrap`, `GroupBootstrap.swift:67`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupBootstrap {
    pub group_id: GroupId,
    pub display_name: String,
    pub members: Vec<GroupMember>,
    pub current_epoch: u64,
    pub last_op_digest: Digest,
    pub operator_identity: PeerId,
    pub timestamp_millis: u64,
    pub member_set_root: Digest,
    pub signature: Signature,
    /// 2, or 3 for a snapshot of a group on version 3 (docs/PROTOCOL.md 13.10).
    pub version: u8,
    pub pq: Option<Vec<u8>>,
}

impl GroupBootstrap {
    /// `encodedHeader()` (`GroupBootstrap.swift:103`), the bytes the signature covers. Fails over 50 members or a string
    /// over 65535 bytes.
    pub fn encoded_header(&self) -> Result<Vec<u8>, GroupError> {
        if self.members.len() > MAX_MEMBERS {
            return Err(GroupError::Malformed(format!("member count exceeds maxMembers ({MAX_MEMBERS})")));
        }
        if self.version != BOOTSTRAP_VERSION && self.version != BOOTSTRAP_VERSION_PQ {
            return Err(GroupError::Malformed("unknown bootstrap version".into()));
        }
        let mut out = Vec::with_capacity(256 + self.members.len() * 90);
        out.push(self.version);
        out.extend_from_slice(&self.group_id);
        out.extend_from_slice(&self.current_epoch.to_be_bytes());
        out.extend_from_slice(&self.last_op_digest);
        out.extend_from_slice(&self.operator_identity);
        out.extend_from_slice(&self.timestamp_millis.to_be_bytes());
        out.extend_from_slice(&self.member_set_root);
        write_string_u16(&mut out, &self.display_name)?;
        out.push(self.members.len() as u8);
        for m in &self.members {
            out.extend_from_slice(&m.peer_id);
            out.push(m.role.wire_byte());
            out.push(m.status.wire_byte());
            out.extend_from_slice(&m.joined_at_epoch.to_be_bytes());
            match m.added_by {
                Some(a) => {
                    out.push(1);
                    out.extend_from_slice(&a);
                }
                None => out.push(0),
            }
            write_string_u16(&mut out, &m.display_name)?;
        }
        Ok(out)
    }

    /// `encoded()` (`GroupBootstrap.swift:90`).
    pub fn encoded(&self) -> Result<Vec<u8>, GroupError> {
        let mut out = self.encoded_prefix()?;
        match (self.version, &self.pq) {
            (BOOTSTRAP_VERSION, None) => {}
            (BOOTSTRAP_VERSION_PQ, Some(b)) if b.len() == PQ_BLOCK_LEN => out.extend_from_slice(b),
            _ => return Err(GroupError::Malformed("bootstrap version and post-quantum block do not match".into())),
        }
        Ok(out)
    }

    /// Header and classical signature: what the post-quantum signatures cover.
    pub fn encoded_prefix(&self) -> Result<Vec<u8>, GroupError> {
        let mut out = self.encoded_header()?;
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// `verifySignature()` (`GroupBootstrap.swift:184`).
    pub fn verify_signature(&self) -> bool {
        match self.encoded_header() {
            Ok(h) => verify_identity_signature_v2(&self.operator_identity, TAG_GROUP_BOOTSTRAP, &h, &self.signature),
            Err(_) => false,
        }
    }

    /// `decode(_:)` (`GroupBootstrap.swift:195`): `None` for a version other than 2, a short field, more than 50
    /// members, an unknown role or status byte, a `has_added_by` other than 0 or 1, bad UTF-8 and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<GroupBootstrap> {
        let mut c = Cursor::new(bytes);
        let version = c.u8()?;
        if version != BOOTSTRAP_VERSION && version != BOOTSTRAP_VERSION_PQ {
            return None;
        }
        let group_id = c.arr()?;
        let current_epoch = c.u64()?;
        let last_op_digest = c.arr()?;
        let operator_identity = c.arr()?;
        let timestamp_millis = c.u64()?;
        let member_set_root = c.arr()?;
        let display_name = c.string_u16()?;
        let count = c.u8()? as usize;
        if count > MAX_MEMBERS {
            return None;
        }
        let mut members = Vec::with_capacity(count);
        for _ in 0..count {
            let peer_id = c.arr()?;
            let role = GroupRole::from_wire_byte(c.u8()?)?;
            let status = MemberStatus::from_wire_byte(c.u8()?)?;
            let joined_at_epoch = c.u64()?;
            let added_by = match c.u8()? {
                0 => None,
                1 => Some(c.arr()?),
                _ => return None,
            };
            let name = c.string_u16()?;
            members.push(GroupMember { peer_id, display_name: name, role, joined_at_epoch, status, added_by });
        }
        let signature = c.arr()?;
        let pq = if version == BOOTSTRAP_VERSION_PQ {
            let block = c.read(PQ_BLOCK_LEN)?;
            pizzini_crypto_core::pq_list::GroupBlock::decode(block)?;
            Some(block.to_vec())
        } else {
            None
        };
        c.exhausted().then_some(GroupBootstrap {
            group_id,
            display_name,
            members,
            current_epoch,
            last_op_digest,
            operator_identity,
            timestamp_millis,
            member_set_root,
            signature,
            version,
            pq,
        })
    }

    /// `verifyMemberSetRoot()` (`GroupBootstrap.swift:262`): the root claimed in the header is the root of the listed rows.
    pub fn verify_member_set_root(&self) -> bool {
        member_set_root(&self.members) == self.member_set_root
    }

    /// `ChatStore.signBootstrap` (`ChatStoreGroups.swift:2464`): a snapshot of `group` as it is now, signed under the
    /// bootstrap tag. `timestamp_millis` is the caller's clock.
    pub fn sign(signer: &dyn GroupSigner, group: &ChatGroup, operator_identity: PeerId, timestamp_millis: u64) -> Option<GroupBootstrap> {
        let mut b = GroupBootstrap {
            version: if group.pq { BOOTSTRAP_VERSION_PQ } else { BOOTSTRAP_VERSION },
            pq: None,
            group_id: group.id,
            display_name: group.display_name.clone(),
            members: group.members.clone(),
            current_epoch: group.current_epoch,
            last_op_digest: group.last_op_digest,
            operator_identity,
            timestamp_millis,
            member_set_root: group.member_set_root(),
            signature: [0u8; 64],
        };
        let header = b.encoded_header().ok()?;
        b.signature = signer.sign_identity_v2(TAG_GROUP_BOOTSTRAP, &header)?;
        if group.pq {
            b.pq = Some(signer.sign_pq_group(pizzini_crypto_core::pq_list::GROUP_KIND_BOOTSTRAP, &b.encoded_prefix().ok()?)?);
        }
        Some(b)
    }

    /// `intoChatGroup(localIdentityPub:)` (`GroupBootstrap.swift:271`): the group a newcomer holds after the snapshot, in
    /// the pending invitation state, epoch and digest from the snapshot, empty queue, no chains, created at the snapshot's
    /// own timestamp. `None` unless the local user is listed.
    ///
    /// Swift fixes (hostile snapshots, both untested before): a peer listed twice is refused (a Create refuses it too,
    /// `GroupApply.swift:644`; with two rows the member set root can never again equal that of the honest members), and a
    /// snapshot beyond [`GROUP_EPOCH_MAX`] is refused (a group parked there takes no further op, see
    /// [`ChatGroup::apply_with`]; the epoch `GROUP_EPOCH_MAX` itself is allowed).
    pub fn into_chat_group(&self, local: &PeerId, now: f64) -> Option<ChatGroup> {
        if !self.members.iter().any(|m| &m.peer_id == local) {
            return None;
        }
        let unique: BTreeSet<&PeerId> = self.members.iter().map(|m| &m.peer_id).collect();
        if unique.len() != self.members.len() || self.current_epoch > GROUP_EPOCH_MAX {
            return None;
        }
        let mut g = ChatGroup::fresh(
            self.group_id,
            crate::text_clean::clean_group_name(&self.display_name),
            self.members.iter().cloned().map(|mut m| { m.display_name = crate::text_clean::clean_member_name(&m.display_name); m }).collect(),
            // Chosen by the operator: clamped to the receiver's clock, as for a Create.
            crate::clock_clamp::foreign_millis_to_secs(self.timestamp_millis, now),
            self.current_epoch,
            self.last_op_digest,
        );
        g.pq = self.version == BOOTSTRAP_VERSION_PQ;
        Some(g)
    }
}
