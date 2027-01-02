//! `ChatGroup.apply` (`GroupApply.swift`, PROTOCOL.md 13.3): every signature, ordering, admin and membership rule, replay
//! and conflict handling.

use std::collections::BTreeSet;

use super::state::{authorised_in, fork_rank, ForkRank, GroupRole, MemberStatus, UNDO_DEPTH};
use super::*;

/// `ChatGroup.ApplyOutcome` (`GroupApply.swift:22`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcome {
    Applied { epoch: u64 },
    Queued { epoch: u64 },
    RejectedDuplicate,
    RejectedEquivocation { epoch: u64 },
    RejectedSignature,
    RejectedAuthorization,
    RejectedMalformed(String),
    RejectedMemberSetMismatch { local: Digest, claimed: Digest },
    RejectedPreJoinHistory { epoch: u64 },
    /// A contested epoch (PROTOCOL 13.3, fork rule): the op has the same parent as the one applied here at its epoch and
    /// ranks behind it. Nothing changes and nobody is warned; the author takes it back when he sees the winner.
    RejectedLostFork { epoch: u64 },
}

/// `ChatGroup.ApplySideEffects` (`GroupApply.swift:90`): what the host must do after an op was applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplySideEffects {
    /// Members added by the op, except the local user (the host warns when one is not a 1:1 contact).
    pub new_active_members: BTreeSet<PeerId>,
    /// A RemoveMember of someone else while the local user stays: rotate the own chain.
    pub request_self_rotation: bool,
    /// The local user was removed: clear the own chain.
    pub request_self_chain_clear: bool,
    /// Set on an equivocation (the host shows the warning).
    pub equivocation_epoch: Option<u64>,
    pub roles_changed: bool,
    /// Set when the op took the place of ops applied here before (fork rule): the epoch it was applied at.
    pub reorg_epoch: Option<u64>,
    /// The signed bytes of the ops that were taken back, oldest first. The host re-issues those it authored (13.3).
    pub undone_ops: Vec<Vec<u8>>,
    pub(crate) local_identity_pub: Option<PeerId>,
    pub(crate) local_device: u8,
}

impl Default for ApplySideEffects {
    fn default() -> Self {
        Self::new(None, 1)
    }
}

impl ApplySideEffects {
    /// `ApplySideEffects(localIdentityPub:localDevice:)` (`GroupApply.swift:136`).
    pub fn new(local_identity_pub: Option<PeerId>, local_device: u8) -> Self {
        Self {
            new_active_members: BTreeSet::new(),
            request_self_rotation: false,
            request_self_chain_clear: false,
            equivocation_epoch: None,
            roles_changed: false,
            reorg_epoch: None,
            undone_ops: Vec::new(),
            local_identity_pub,
            local_device,
        }
    }
}

enum Mutation {
    Ok,
    Rejected(String),
}

impl ChatGroup {
    /// `apply(_:)` (`GroupApply.swift:146`): without side effects (and without a local identity, so no pre join check).
    pub fn apply(&mut self, op: &GroupOp) -> ApplyOutcome {
        let mut sx = ApplySideEffects::default();
        self.apply_with(op, &mut sx)
    }

    /// `apply(_:sideEffects:)` (`GroupApply.swift:157`). Checks in this order, each failure rejects: group id,
    /// signature (before any epoch logic), epoch (lower: pre join, equivocation or duplicate; higher: queue), parent
    /// digest, authorization, member set root, then the mutation. A success sets the epoch and digest, records the digest
    /// and drains the queue.
    pub fn apply_with(&mut self, op: &GroupOp, sx: &mut ApplySideEffects) -> ApplyOutcome {
        if op.group_id != self.id {
            return ApplyOutcome::RejectedMalformed("groupId mismatch".into());
        }
        // A group stays on the version of its Create: no operation of the other version is taken, in either direction.
        if (op.version == OP_VERSION_PQ) != self.pq {
            return ApplyOutcome::RejectedMalformed("group version mismatch".into());
        }
        let Ok(signed_bytes) = op.encoded() else {
            return ApplyOutcome::RejectedMalformed("could not encode op".into());
        };
        let op_digest = blake3_hash(&signed_bytes);

        if !op.verify_signature() {
            return ApplyOutcome::RejectedSignature;
        }

        // The epoch range is bounded: an op beyond it is never parked, and a group at the last epoch takes no further op
        // (so `current_epoch + 1` cannot overflow either).
        if op.epoch > GROUP_EPOCH_MAX {
            return ApplyOutcome::RejectedMalformed("epoch out of range".into());
        }
        if self.current_epoch >= GROUP_EPOCH_MAX {
            return ApplyOutcome::RejectedMalformed("group epoch exhausted".into());
        }
        let expected = self.current_epoch + 1;
        if op.epoch < expected {
            if let Some(local) = sx.local_identity_pub {
                if let Some(joined) = self.members.iter().find(|m| m.peer_id == local).map(|m| m.joined_at_epoch) {
                    if op.epoch < joined {
                        return ApplyOutcome::RejectedPreJoinHistory { epoch: op.epoch };
                    }
                }
            }
            if let Some(known) = self.digest_for_epoch(op.epoch) {
                if known != op_digest {
                    return self.contested_epoch(op, op_digest, sx);
                }
            }
            return ApplyOutcome::RejectedDuplicate;
        }
        if op.epoch > expected {
            self.queue_pending(&signed_bytes);
            return ApplyOutcome::Queued { epoch: op.epoch };
        }

        if op.parent_digest != self.last_op_digest {
            if self.undo.lost.contains(&op.parent_digest) {
                // Built on an op that lost a contested epoch: it lost with it.
                self.undo.note_lost(op_digest);
                return ApplyOutcome::RejectedLostFork { epoch: op.epoch };
            }
            if self.is_reissue_of_held_op(op) {
                // The reissue of the op we hold: its operator took the op back at a contested epoch (13.3) and signed it
                // again on top of the winner, whose op has not reached us yet. Park it: when the winner arrives and replaces ours, the parked op applies on top of it; if the parent never
                // shows up it is dropped on the next replay. A parked op changes nothing until its parent is the last digest.
                self.queue_pending(&signed_bytes);
                return ApplyOutcome::Queued { epoch: op.epoch };
            }
            sx.equivocation_epoch = Some(op.epoch);
            return ApplyOutcome::RejectedEquivocation { epoch: op.epoch };
        }
        if !self.is_authorised(&op.operator_identity, &op.kind) {
            return ApplyOutcome::RejectedAuthorization;
        }
        if let Some(mismatch) = self.member_set_root_mismatch(op) {
            return mismatch;
        }
        let before = self.core();
        match self.execute_mutation(op, sx) {
            Mutation::Ok => {
                self.current_epoch = op.epoch;
                self.last_op_digest = op_digest;
                self.record_digest(op_digest, op.epoch);
                self.push_undo(op, op_digest, &signed_bytes, before);
                self.replay_pending_with(sx);
                ApplyOutcome::Applied { epoch: op.epoch }
            }
            Mutation::Rejected(reason) => ApplyOutcome::RejectedMalformed(reason),
        }
    }

    /// Is `op` the reissue of the op we hold at `current_epoch` (PROTOCOL 13.3, "A reissue ahead of the winner")? The same
    /// operator, a kind the host signs again after a take back (AddMember, RemoveMember, PromoteAdmin, DemoteAdmin, Rename), the
    /// same kind with the same target (the peer, or the new name of a rename), and the operator is authorised here now.
    /// Needs the held state (memory only).
    fn is_reissue_of_held_op(&self, op: &GroupOp) -> bool {
        let Some(held) = self
            .undo
            .points
            .last()
            .filter(|u| u.epoch == self.current_epoch)
            .and_then(|u| GroupOp::decode(&u.op_bytes))
        else {
            return false;
        };
        let same_target = match (&held.kind, &op.kind) {
            (GroupOpKind::AddMember { peer_id: a, .. }, GroupOpKind::AddMember { peer_id: b, .. })
            | (GroupOpKind::RemoveMember { peer_id: a }, GroupOpKind::RemoveMember { peer_id: b })
            | (GroupOpKind::PromoteAdmin { peer_id: a }, GroupOpKind::PromoteAdmin { peer_id: b })
            | (GroupOpKind::DemoteAdmin { peer_id: a }, GroupOpKind::DemoteAdmin { peer_id: b }) => a == b,
            (GroupOpKind::Rename { new_name: a }, GroupOpKind::Rename { new_name: b }) => a == b,
            _ => false,
        };
        held.operator_identity == op.operator_identity && same_target && self.is_authorised(&op.operator_identity, &op.kind)
    }

    /// `replayPending()` (`GroupApply.swift:276`).
    pub fn replay_pending(&mut self) {
        let mut sx = ApplySideEffects::default();
        self.replay_pending_with(&mut sx);
    }

    /// `replayPending(sideEffects:)` (`GroupApply.swift:284`): decode and sort the queue by epoch (undecodable entries
    /// are dropped), drop what is at or below the current epoch, apply what is exactly next (a failure drops the op),
    /// keep the rest.
    pub fn replay_pending_with(&mut self, sx: &mut ApplySideEffects) {
        if self.pending_ops.is_empty() {
            return;
        }
        let mut decoded: Vec<(u64, Vec<u8>, GroupOp)> = Vec::with_capacity(self.pending_ops.len());
        for bytes in &self.pending_ops {
            if let Some(op) = GroupOp::decode(bytes) {
                decoded.push((op.epoch, bytes.clone(), op));
            }
        }
        // `sort` is stable like the Swift sort in practice; equal epochs keep queue order.
        decoded.sort_by_key(|e| e.0);
        let mut kept: Vec<Vec<u8>> = Vec::with_capacity(decoded.len());
        for (epoch, bytes, op) in decoded {
            if epoch <= self.current_epoch {
                continue;
            }
            // `current_epoch + 1` cannot overflow here: epoch > current_epoch.
            if epoch == self.current_epoch + 1 {
                let _ = self.apply_already_parked(&op, &bytes, sx);
                continue;
            }
            kept.push(bytes);
        }
        self.pending_ops = kept;
    }

    /// `queuePending` (`GroupApply.swift:344`), two lanes (PROTOCOL 13.3). Ops of somebody the group knows
    /// ([`ChatGroup::operator_may_queue`]) share 1008 slots, at most 64 per operator. Ops of a key the group does not know
    /// (a member added in the gap that is still to close, or a throwaway key) share 16 slots, at most 4 per operator, and
    /// are never allowed to take a slot of the first lane: a flood of ops signed by throwaway keys used to fill all 1024
    /// slots and no genuine op was parked any more. Neither lane evicts: what is parked stays. A copy is not parked twice.
    fn queue_pending(&mut self, signed_bytes: &[u8]) {
        if self.pending_ops.iter().any(|b| b == signed_bytes) {
            return;
        }
        let Some(incoming) = GroupOp::decode(signed_bytes) else { return };
        if matches!(incoming.kind, GroupOpKind::Create { .. }) {
            return;
        }
        let known = self.operator_may_queue(&incoming);
        let parked: Vec<GroupOp> = self.pending_ops.iter().filter_map(|b| GroupOp::decode(b)).collect();
        let (lane_len, lane_owned) = parked.iter().filter(|o| self.operator_may_queue(o) == known).fold((0usize, 0usize), |(n, own), o| {
            (n + 1, own + usize::from(o.operator_identity == incoming.operator_identity))
        });
        let (lane_cap, per_operator) = if known {
            (PENDING_OPS_CAP - PENDING_UNKNOWN_OPERATOR_OPS_CAP, PENDING_OPS_PER_OPERATOR_CAP)
        } else {
            (PENDING_UNKNOWN_OPERATOR_OPS_CAP, PENDING_UNKNOWN_PER_OPERATOR_CAP)
        };
        if lane_len >= lane_cap || lane_owned >= per_operator {
            return;
        }
        self.pending_ops.push(signed_bytes.to_vec());
    }

    /// Is the operator somebody this group knows: a member row (removed rows count, a removed member can be added again), or
    /// a peer that an already parked AddMember of a current admin names.
    pub fn operator_may_queue(&self, op: &GroupOp) -> bool {
        if self.members.iter().any(|m| m.peer_id == op.operator_identity) {
            return true;
        }
        self.pending_ops.iter().filter_map(|b| GroupOp::decode(b)).any(|q| {
            matches!(&q.kind, GroupOpKind::AddMember { peer_id, .. } if *peer_id == op.operator_identity)
                && self.members.iter().any(|m| m.peer_id == q.operator_identity && m.role == GroupRole::Admin && m.status != MemberStatus::Removed)
        })
    }

    fn core(&self) -> super::state::GroupCore {
        super::state::GroupCore {
            display_name: self.display_name.clone(),
            members: self.members.clone(),
            current_epoch: self.current_epoch,
            last_op_digest: self.last_op_digest,
        }
    }

    fn push_undo(&mut self, op: &GroupOp, digest: Digest, signed_bytes: &[u8], before: super::state::GroupCore) {
        self.undo.points.push(super::state::UndoPoint {
            epoch: op.epoch,
            op_bytes: signed_bytes.to_vec(),
            rank: fork_rank(&before.members, op, &digest).unwrap_or(ForkRank::WORST),
            before,
        });
        if self.undo.points.len() > UNDO_DEPTH {
            let excess = self.undo.points.len() - UNDO_DEPTH;
            self.undo.points.drain(0..excess);
        }
    }

    /// An op for an epoch we already applied another op at (PROTOCOL 13.3 step 3, the fork rule). Same parent, so the two
    /// are siblings and both are judged against the state before that epoch: an op its author was not allowed to sign there
    /// is refused and does not count as a lost fork; otherwise every member decides the same way, the better rank
    /// ([`fork_rank`]) wins. If it is the new one and we still hold the state before ours, we take back ours (and everything
    /// above it) and apply the new one on top of the common parent; if ours wins, the new one is dropped. Without the same
    /// parent, or without the state to go back to (after a restart, or past [`UNDO_DEPTH`]), it stays an equivocation and
    /// the group needs a resync (13.5).
    fn contested_epoch(&mut self, op: &GroupOp, op_digest: Digest, sx: &mut ApplySideEffects) -> ApplyOutcome {
        if self.undo.lost.contains(&op.parent_digest) {
            self.undo.note_lost(op_digest);
            return ApplyOutcome::RejectedLostFork { epoch: op.epoch };
        }
        let sibling = op.epoch >= 1 && self.digest_for_epoch(op.epoch - 1) == Some(op.parent_digest);
        let Some(idx) = self.undo.points.iter().position(|u| u.epoch == op.epoch) else {
            sx.equivocation_epoch = Some(op.epoch);
            return ApplyOutcome::RejectedEquivocation { epoch: op.epoch };
        };
        if !sibling || self.undo.points[idx].before.last_op_digest != op.parent_digest {
            sx.equivocation_epoch = Some(op.epoch);
            return ApplyOutcome::RejectedEquivocation { epoch: op.epoch };
        }
        // Authority is judged in the state before the epoch, where an admin who was removed at it still is one: only the
        // rank can stop him, and it can only if his op is not even authorised there. Nothing is remembered for a stranger,
        // so throwaway keys cannot fill the list of lost digests.
        let parent_rows = &self.undo.points[idx].before.members;
        if !authorised_in(parent_rows, &op.operator_identity, &op.kind) {
            return ApplyOutcome::RejectedAuthorization;
        }
        let wins = fork_rank(parent_rows, op, &op_digest).is_some_and(|rank| rank < self.undo.points[idx].rank);
        if !wins {
            self.undo.note_lost(op_digest);
            return ApplyOutcome::RejectedLostFork { epoch: op.epoch };
        }
        // The new op wins. Try it on a copy of the state before ours, so a bad op changes nothing.
        let mut trial = self.clone();
        let undone_points: Vec<_> = trial.undo.points.drain(idx..).collect();
        for u in &undone_points {
            trial.undo.note_lost(blake3_hash(&u.op_bytes));
        }
        let undone: Vec<Vec<u8>> = undone_points.into_iter().map(|u| u.op_bytes).collect();
        let before = self.undo.points[idx].before.clone();
        trial.restore_core(before, op.epoch);
        let mut inner = ApplySideEffects::new(sx.local_identity_pub, sx.local_device);
        let out = trial.apply_with(op, &mut inner);
        if !matches!(out, ApplyOutcome::Applied { .. }) {
            return out;
        }
        *self = trial;
        sx.new_active_members.extend(inner.new_active_members);
        sx.request_self_rotation |= inner.request_self_rotation;
        sx.request_self_chain_clear |= inner.request_self_chain_clear;
        sx.roles_changed |= inner.roles_changed;
        sx.reorg_epoch = Some(op.epoch);
        sx.undone_ops = undone;
        out
    }

    /// Go back to the protocol state before the op at `epoch`. Local chain bookkeeping stays: a member we hold a chain of is
    /// active again, chains of members the restored state no longer lists are forgotten.
    fn restore_core(&mut self, core: super::state::GroupCore, epoch: u64) {
        self.display_name = core.display_name;
        self.current_epoch = core.current_epoch;
        self.last_op_digest = core.last_op_digest;
        let mut members = core.members;
        for m in members.iter_mut() {
            if m.status == MemberStatus::PendingSkdm && self.current_dist_id(&m.peer_id, 1).is_some() {
                m.status = MemberStatus::Active;
            }
        }
        let gone: Vec<PeerId> = self
            .members
            .iter()
            .filter(|m| m.status != MemberStatus::Removed && !members.iter().any(|r| r.peer_id == m.peer_id && r.status != MemberStatus::Removed))
            .map(|m| m.peer_id)
            .collect();
        self.members = members;
        for p in gone {
            self.forget_chains(&p);
            self.my_skdm_recipients.remove(&p);
        }
        self.recent_op_digests.retain(|e, _| *e < epoch);
    }

    /// `applyAlreadyParked` (`GroupApply.swift:372`): the same gates as a fresh op except the group id and the epoch.
    fn apply_already_parked(&mut self, op: &GroupOp, signed_bytes: &[u8], sx: &mut ApplySideEffects) -> ApplyOutcome {
        if op.epoch != self.current_epoch.wrapping_add(1) {
            return ApplyOutcome::RejectedMalformed("applyAlreadyParked invariant: epoch != currentEpoch + 1".into());
        }
        let op_digest = blake3_hash(signed_bytes);
        if !op.verify_signature() {
            return ApplyOutcome::RejectedSignature;
        }
        if op.parent_digest != self.last_op_digest {
            sx.equivocation_epoch = Some(op.epoch);
            return ApplyOutcome::RejectedEquivocation { epoch: op.epoch };
        }
        if !self.is_authorised(&op.operator_identity, &op.kind) {
            return ApplyOutcome::RejectedAuthorization;
        }
        if let Some(mismatch) = self.member_set_root_mismatch(op) {
            return mismatch;
        }
        let before = self.core();
        match self.execute_mutation(op, sx) {
            Mutation::Ok => {
                self.current_epoch = op.epoch;
                self.last_op_digest = op_digest;
                self.record_digest(op_digest, op.epoch);
                self.push_undo(op, op_digest, signed_bytes, before);
                ApplyOutcome::Applied { epoch: op.epoch }
            }
            Mutation::Rejected(reason) => ApplyOutcome::RejectedMalformed(reason),
        }
    }

    /// `isAuthorised` (`GroupApply.swift:409`) against the current member rows, see [`authorised_in`].
    fn is_authorised(&self, operator: &PeerId, kind: &GroupOpKind) -> bool {
        authorised_in(&self.members, operator, kind)
    }

    /// `memberSetRootMismatch` (`GroupApply.swift:429`).
    fn member_set_root_mismatch(&self, op: &GroupOp) -> Option<ApplyOutcome> {
        let local = self.member_set_root();
        (op.prior_member_set_root != local).then_some(ApplyOutcome::RejectedMemberSetMismatch {
            local,
            claimed: op.prior_member_set_root,
        })
    }

    /// `executeMutation` (`GroupApply.swift:435`).
    fn execute_mutation(&mut self, op: &GroupOp, sx: &mut ApplySideEffects) -> Mutation {
        match &op.kind {
            GroupOpKind::Create { .. } => Mutation::Rejected("Create must use ChatGroup.create(fromCreate:...)".into()),
            GroupOpKind::AddMember { peer_id, role, display_name } => {
                self.mutate_add_member(peer_id, *role, display_name, &op.operator_identity, op.epoch, sx)
            }
            GroupOpKind::RemoveMember { peer_id } => self.mutate_remove_member(peer_id, sx),
            GroupOpKind::Rename { new_name } => {
                self.display_name = crate::text_clean::clean_group_name(new_name);
                Mutation::Ok
            }
            GroupOpKind::PromoteAdmin { peer_id } => {
                sx.roles_changed = true;
                self.mutate_promote(peer_id)
            }
            GroupOpKind::DemoteAdmin { peer_id } => {
                sx.roles_changed = true;
                self.mutate_demote(peer_id)
            }
            GroupOpKind::RotateSenderKey { new_distribution_id } => {
                // On a linked device of the operator's own account the op is the chain of device 1, which this device never
                // reads: its own chain stays untouched (GroupApply.swift:470-477).
                let own_other_device = Some(op.operator_identity) == sx.local_identity_pub && sx.local_device != 1;
                if !own_other_device {
                    self.set_member_dist_id(*new_distribution_id, &op.operator_identity);
                }
                Mutation::Ok
            }
        }
    }

    /// `mutateAddMember` (`GroupApply.swift:482`): an active member is refused, the cap of 50 active applies to a
    /// re-add too, a removed member's row is replaced in place (pendingSKDM, joined at the op epoch, added by the
    /// operator, old chains forgotten).
    fn mutate_add_member(
        &mut self,
        peer: &PeerId,
        role: GroupRole,
        display_name: &str,
        added_by: &PeerId,
        epoch: u64,
        sx: &mut ApplySideEffects,
    ) -> Mutation {
        let row = GroupMember {
            peer_id: *peer,
            display_name: crate::text_clean::clean_member_name(display_name),
            role,
            joined_at_epoch: epoch,
            status: MemberStatus::PendingSkdm,
            added_by: Some(*added_by),
        };
        if let Some(idx) = self.members.iter().position(|m| &m.peer_id == peer) {
            if self.members[idx].status != MemberStatus::Removed {
                return Mutation::Rejected("member already active in group".into());
            }
            if self.active_count() >= MAX_MEMBERS {
                return Mutation::Rejected("group at member cap".into());
            }
            self.members[idx] = row;
            self.forget_chains(peer);
            if Some(*peer) != sx.local_identity_pub {
                sx.new_active_members.insert(*peer);
            }
            return Mutation::Ok;
        }
        if self.active_count() >= MAX_MEMBERS {
            return Mutation::Rejected("group at member cap".into());
        }
        self.members.push(row);
        if Some(*peer) != sx.local_identity_pub {
            sx.new_active_members.insert(*peer);
        }
        Mutation::Ok
    }

    fn active_admins(&self) -> Vec<PeerId> {
        self.active_members().filter(|m| m.role == GroupRole::Admin).map(|m| m.peer_id).collect()
    }

    /// `mutateRemoveMember` (`GroupApply.swift:542`): unknown or already removed is refused, the last admin cannot go
    /// (also not by removing oneself), chains are forgotten. Local user removed: clear the own chain; local user stays:
    /// rotate.
    fn mutate_remove_member(&mut self, peer: &PeerId, sx: &mut ApplySideEffects) -> Mutation {
        let Some(idx) = self.members.iter().position(|m| &m.peer_id == peer && m.status != MemberStatus::Removed) else {
            return Mutation::Rejected("member not in group".into());
        };
        let admins = self.active_admins();
        if admins.len() == 1 && &admins[0] == peer {
            return Mutation::Rejected("cannot remove the last admin".into());
        }
        self.members[idx].status = MemberStatus::Removed;
        self.forget_chains(peer);
        self.my_skdm_recipients.remove(peer);
        if let Some(me) = sx.local_identity_pub {
            if &me == peer {
                sx.request_self_chain_clear = true;
            } else if self.members.iter().any(|m| m.peer_id == me && m.status != MemberStatus::Removed) {
                sx.request_self_rotation = true;
            }
        }
        Mutation::Ok
    }

    /// `mutatePromoteAdmin` (`GroupApply.swift:580`).
    fn mutate_promote(&mut self, peer: &PeerId) -> Mutation {
        let Some(idx) = self.members.iter().position(|m| &m.peer_id == peer && m.status != MemberStatus::Removed) else {
            return Mutation::Rejected("target not in group".into());
        };
        self.members[idx].role = GroupRole::Admin;
        Mutation::Ok
    }

    /// `mutateDemoteAdmin` (`GroupApply.swift:590`).
    fn mutate_demote(&mut self, peer: &PeerId) -> Mutation {
        let Some(idx) = self.members.iter().position(|m| &m.peer_id == peer && m.status != MemberStatus::Removed) else {
            return Mutation::Rejected("target not in group".into());
        };
        let admins = self.active_admins();
        if admins.len() == 1 && &admins[0] == peer {
            return Mutation::Rejected("cannot demote the last admin".into());
        }
        self.members[idx].role = GroupRole::Member;
        Mutation::Ok
    }

    /// `ChatGroup.create(fromCreate:signedBytes:localIdentityPub:)` (`GroupApply.swift:627`): the group a Create makes, in
    /// the pending invitation state. `None` unless: a Create, epoch 0, zero parent digest, at most 50 members, the
    /// operator listed, no member twice. The operator's role is forced to admin; every member starts as pendingSKDM
    /// joined at epoch 0 and added by the operator. The signature is NOT checked here (the receiver does that before).
    pub fn create_from_create(op: &GroupOp, signed_bytes: &[u8], now: f64) -> Option<ChatGroup> {
        let GroupOpKind::Create { name, initial_members } = &op.kind else { return None };
        if op.epoch != 0 || op.parent_digest != ZERO_PARENT_DIGEST || initial_members.len() > MAX_MEMBERS {
            return None;
        }
        if !initial_members.iter().any(|m| m.peer_id == op.operator_identity) {
            return None;
        }
        let unique: BTreeSet<&PeerId> = initial_members.iter().map(|m| &m.peer_id).collect();
        if unique.len() != initial_members.len() {
            return None;
        }
        let members = initial_members
            .iter()
            .map(|spec| GroupMember {
                peer_id: spec.peer_id,
                display_name: crate::text_clean::clean_member_name(&spec.display_name),
                role: if spec.peer_id == op.operator_identity { GroupRole::Admin } else { spec.role },
                joined_at_epoch: 0,
                status: MemberStatus::PendingSkdm,
                added_by: Some(op.operator_identity),
            })
            .collect();
        let digest = blake3_hash(signed_bytes);
        // The operator picked the timestamp; the receiver keeps it no later than its own clock.
        let created_at = crate::clock_clamp::foreign_millis_to_secs(op.timestamp_millis, now);
        let mut g = ChatGroup::fresh(op.group_id, crate::text_clean::clean_group_name(name), members, created_at, 0, digest);
        g.pq = op.version == OP_VERSION_PQ;
        Some(g)
    }
}
