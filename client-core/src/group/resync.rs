//! The admin resync (PROTOCOL.md 13.5): a signed bootstrap snapshot sent to members who already hold the group. It is the heal
//! path for a group whose operation chain forked (13.3) and the way a member that missed operations catches up. The wire is the
//! bootstrap of a newcomer, unchanged: builds from before this rule ignore a snapshot of a group they hold, so they are neither
//! helped nor harmed.

use std::collections::BTreeSet;

use super::state::{GroupRole, MemberStatus};
use super::*;

/// Why a received snapshot of a group we already hold is not taken, in check order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResyncDrop {
    MalformedBody,
    MalformedBootstrap,
    GroupIdMismatch,
    SenderNotOperator,
    OperatorNotContact,
    BadSignature,
    RootMismatch,
    /// The snapshot does not list its operator as an active admin.
    OperatorNotActiveAdmin,
    LocalNotListed,
    /// A duplicate peer or epoch `u64::MAX`.
    Structural,
    /// The operator is not an active admin in the state WE hold: a removed or never admin cannot overwrite us.
    OperatorNotAdminHere,
    /// Not ahead of what we hold: a lower epoch, or the same epoch with the same or a higher last digest.
    NotNewer,
}

/// Does the snapshot outrank the state we hold? A higher epoch wins; at the same epoch the lower last digest wins (every
/// member picks the same one of two forks).
pub fn snapshot_outranks(g: &ChatGroup, b: &GroupBootstrap) -> bool {
    b.current_epoch > g.current_epoch || (b.current_epoch == g.current_epoch && b.last_op_digest < g.last_op_digest)
}

/// The verdict on a kind `0x09` for a group we hold (`payload` is `group_id || bootstrap bytes`). On `Ok` the group has taken
/// the snapshot's members, name, epoch and digest, and the returned side effects say what the host does next (the same as
/// after an applied op: warn about new members that are no contacts, rotate the own chain when someone was removed, clear it
/// when the local user was).
///
/// Kept from our own state: the invitation flag, our own chain and everything about the chains of members that stay (a
/// member that is listed again with another join epoch, or removed, loses its chains), the queue of future ops (replayed).
/// Dropped: the digest window (it belonged to the old history) and the undo points.
pub fn evaluate_incoming_resync(
    payload: &[u8],
    sender: &PeerId,
    local: &PeerId,
    operator_is_contact: &dyn Fn(&PeerId) -> bool,
    g: &mut ChatGroup,
) -> Result<ApplySideEffects, ResyncDrop> {
    let (envelope_group_id, bootstrap_bytes) = decode_group_body(payload).ok_or(ResyncDrop::MalformedBody)?;
    let b = GroupBootstrap::decode(&bootstrap_bytes).ok_or(ResyncDrop::MalformedBootstrap)?;
    if envelope_group_id != b.group_id || b.group_id != g.id {
        return Err(ResyncDrop::GroupIdMismatch);
    }
    // A snapshot of the other version than the group's is never taken (no upgrade, no downgrade).
    if (b.version == BOOTSTRAP_VERSION_PQ) != g.pq {
        return Err(ResyncDrop::Structural);
    }
    if sender != &b.operator_identity {
        return Err(ResyncDrop::SenderNotOperator);
    }
    if !operator_is_contact(&b.operator_identity) {
        return Err(ResyncDrop::OperatorNotContact);
    }
    if !b.verify_signature() {
        return Err(ResyncDrop::BadSignature);
    }
    if !b.verify_member_set_root() {
        return Err(ResyncDrop::RootMismatch);
    }
    if !b.members.iter().any(|m| m.peer_id == b.operator_identity && m.role == GroupRole::Admin && m.status != MemberStatus::Removed) {
        return Err(ResyncDrop::OperatorNotActiveAdmin);
    }
    if !b.members.iter().any(|m| &m.peer_id == local) {
        return Err(ResyncDrop::LocalNotListed);
    }
    let unique: BTreeSet<&PeerId> = b.members.iter().map(|m| &m.peer_id).collect();
    if unique.len() != b.members.len() || b.current_epoch == u64::MAX {
        return Err(ResyncDrop::Structural);
    }
    if !g.members.iter().any(|m| m.peer_id == b.operator_identity && m.role == GroupRole::Admin && m.status != MemberStatus::Removed) {
        return Err(ResyncDrop::OperatorNotAdminHere);
    }
    if !snapshot_outranks(g, &b) {
        return Err(ResyncDrop::NotNewer);
    }
    Ok(g.adopt_snapshot(&b, local))
}

impl ChatGroup {
    /// Take the members, name, epoch and digest of a verified snapshot (see [`evaluate_incoming_resync`]).
    fn adopt_snapshot(&mut self, b: &GroupBootstrap, local: &PeerId) -> ApplySideEffects {
        let mut sx = ApplySideEffects::new(Some(*local), 1);
        let before_active: BTreeSet<PeerId> = self.active_members().map(|m| m.peer_id).collect();
        let before_roles: Vec<(PeerId, GroupRole)> = self.members.iter().map(|m| (m.peer_id, m.role)).collect();
        let local_was_removed = self.members.iter().any(|m| &m.peer_id == local && m.status == MemberStatus::Removed);

        let mut members = b.members.clone();
        for m in members.iter_mut() {
            let same_row = self.members.iter().find(|o| o.peer_id == m.peer_id).is_some_and(|o| o.joined_at_epoch == m.joined_at_epoch && o.status != MemberStatus::Removed);
            if m.status == MemberStatus::Removed || !same_row {
                // Removed, or a member we did not hold this way: whatever chain we recorded is not his current one.
                self.forget_chains(&m.peer_id);
                self.my_skdm_recipients.remove(&m.peer_id);
            }
            if m.status == MemberStatus::PendingSkdm && self.current_dist_id(&m.peer_id, 1).is_some() {
                m.status = MemberStatus::Active;
            }
        }
        let listed: BTreeSet<PeerId> = members.iter().map(|m| m.peer_id).collect();
        for gone in self.members.iter().map(|m| m.peer_id).filter(|p| !listed.contains(p)).collect::<Vec<_>>() {
            self.forget_chains(&gone);
            self.my_skdm_recipients.remove(&gone);
        }
        self.display_name = b.display_name.clone();
        self.members = members;
        self.current_epoch = b.current_epoch;
        self.last_op_digest = b.last_op_digest;
        self.recent_op_digests.clear();
        self.recent_op_digests.insert(b.current_epoch, b.last_op_digest);
        self.undo.clear();

        let after_active: BTreeSet<PeerId> = self.active_members().map(|m| m.peer_id).collect();
        let local_active = after_active.contains(local);
        sx.new_active_members = after_active.difference(&before_active).filter(|p| *p != local).copied().collect();
        sx.request_self_chain_clear = !local_was_removed && !local_active;
        sx.request_self_rotation = local_active && before_active.iter().any(|p| p != local && !after_active.contains(p));
        sx.roles_changed = self.members.iter().any(|m| before_roles.iter().find(|(p, _)| *p == m.peer_id).map(|(_, r)| *r) != Some(m.role));
        self.replay_pending_with(&mut sx);
        sx
    }
}
