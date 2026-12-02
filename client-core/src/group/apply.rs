//! `ChatGroup.apply` (`GroupApply.swift`, PROTOCOL.md 13.3): every signature, ordering, admin and membership rule, replay
//! and conflict handling.

use std::collections::BTreeSet;

use super::state::{GroupRole, MemberStatus};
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
    local_identity_pub: Option<PeerId>,
    local_device: u8,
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
        let Ok(signed_bytes) = op.encoded() else {
            return ApplyOutcome::RejectedMalformed("could not encode op".into());
        };
        let op_digest = blake3_hash(&signed_bytes);

        if !op.verify_signature() {
            return ApplyOutcome::RejectedSignature;
        }

        // Swift fix (GroupApply.swift:186 trapped on `currentEpoch + 1` at u64::MAX, and a bootstrap could set it): a
        // group at the last epoch cannot take another op.
        let Some(expected) = self.current_epoch.checked_add(1) else {
            return ApplyOutcome::RejectedMalformed("group epoch exhausted".into());
        };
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
                    sx.equivocation_epoch = Some(op.epoch);
                    return ApplyOutcome::RejectedEquivocation { epoch: op.epoch };
                }
            }
            return ApplyOutcome::RejectedDuplicate;
        }
        if op.epoch > expected {
            self.queue_pending(&signed_bytes);
            return ApplyOutcome::Queued { epoch: op.epoch };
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
        match self.execute_mutation(op, sx) {
            Mutation::Ok => {
                self.current_epoch = op.epoch;
                self.last_op_digest = op_digest;
                self.record_digest(op_digest, op.epoch);
                self.replay_pending_with(sx);
                ApplyOutcome::Applied { epoch: op.epoch }
            }
            Mutation::Rejected(reason) => ApplyOutcome::RejectedMalformed(reason),
        }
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

    /// `queuePending` (`GroupApply.swift:344`): not when full (1024), not a copy, not when the operator already holds 64
    /// slots.
    fn queue_pending(&mut self, signed_bytes: &[u8]) {
        if self.pending_ops.len() >= PENDING_OPS_CAP {
            return;
        }
        if self.pending_ops.iter().any(|b| b == signed_bytes) {
            return;
        }
        if let Some(incoming) = GroupOp::decode(signed_bytes) {
            let owned = self
                .pending_ops
                .iter()
                .filter_map(|b| GroupOp::decode(b))
                .filter(|o| o.operator_identity == incoming.operator_identity)
                .count();
            if owned >= PENDING_OPS_PER_OPERATOR_CAP {
                return;
            }
        }
        self.pending_ops.push(signed_bytes.to_vec());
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
        match self.execute_mutation(op, sx) {
            Mutation::Ok => {
                self.current_epoch = op.epoch;
                self.last_op_digest = op_digest;
                self.record_digest(op_digest, op.epoch);
                ApplyOutcome::Applied { epoch: op.epoch }
            }
            Mutation::Rejected(reason) => ApplyOutcome::RejectedMalformed(reason),
        }
    }

    /// `isAuthorised` (`GroupApply.swift:409`): a rotation by any non removed member, Create never, everything else by
    /// a non removed admin.
    fn is_authorised(&self, operator: &PeerId, kind: &GroupOpKind) -> bool {
        match kind {
            GroupOpKind::RotateSenderKey { .. } => {
                self.members.iter().any(|m| &m.peer_id == operator && m.status != MemberStatus::Removed)
            }
            GroupOpKind::Create { .. } => false,
            _ => self
                .members
                .iter()
                .any(|m| &m.peer_id == operator && m.role == GroupRole::Admin && m.status != MemberStatus::Removed),
        }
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
                self.display_name = new_name.clone();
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
            display_name: display_name.to_string(),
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
    pub fn create_from_create(op: &GroupOp, signed_bytes: &[u8]) -> Option<ChatGroup> {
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
                display_name: spec.display_name.clone(),
                role: if spec.peer_id == op.operator_identity { GroupRole::Admin } else { spec.role },
                joined_at_epoch: 0,
                status: MemberStatus::PendingSkdm,
                added_by: Some(op.operator_identity),
            })
            .collect();
        let digest = blake3_hash(signed_bytes);
        Some(ChatGroup::fresh(op.group_id, name.clone(), members, op.timestamp_millis as f64 / 1000.0, 0, digest))
    }
}
