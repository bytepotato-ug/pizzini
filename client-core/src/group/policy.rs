//! The decisions of `ChatStoreGroups.swift` that only look at the group types: who may create, invite, remove, rename or
//! change a role, what is checked when an invitation (Create or bootstrap) or an SKDM arrives, accept and decline, the
//! own chain bookkeeping and the rotation triggers. Pure functions: the answer is a verdict or a plan, what is sent to
//! whom stays with the caller. The order of the checks is the order of the Swift code (the first failing check is the
//! reason).

use std::collections::BTreeSet;

use super::state::{GroupRole, MemberStatus};
use super::*;

/// `trimmingCharacters(in: .whitespacesAndNewlines)` as the group code uses it for names
/// (`ChatStoreGroups.swift:79`, `:341`).
pub fn trim_name(s: &str) -> String {
    s.trim_matches(|c: char| c.is_whitespace()).to_string()
}

/// Why `createGroup` returns nil (`ChatStoreGroups.swift:77-91`), in check order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateRefusal {
    EmptyName,
    TooManyMembers,
    NotAContact,
    DuplicateInvitee,
}

/// `createGroup` guards: a non empty trimmed name, `invitees + 1 <= 50`, every invitee a 1:1 contact, no invitee twice.
/// Returns the trimmed name. The creator is not in `invitees`.
pub fn validate_create_group(
    name: &str,
    invitees: &[PeerId],
    is_contact: &dyn Fn(&PeerId) -> bool,
) -> Result<String, CreateRefusal> {
    let trimmed = trim_name(name);
    if trimmed.is_empty() {
        return Err(CreateRefusal::EmptyName);
    }
    if invitees.len() + 1 > MAX_MEMBERS {
        return Err(CreateRefusal::TooManyMembers);
    }
    if !invitees.iter().all(is_contact) {
        return Err(CreateRefusal::NotAContact);
    }
    let unique: BTreeSet<&PeerId> = invitees.iter().collect();
    if unique.len() != invitees.len() {
        return Err(CreateRefusal::DuplicateInvitee);
    }
    Ok(trimmed)
}

/// The Create op of `createGroup` (`ChatStoreGroups.swift:104-132`): the creator first as admin with an EMPTY display
/// name, then every invitee as a member with the contact's name.
pub fn create_kind(local: &PeerId, trimmed_name: &str, invitees: &[(PeerId, String)]) -> GroupOpKind {
    let mut initial_members = vec![InitialMember { peer_id: *local, role: GroupRole::Admin, display_name: String::new() }];
    for (peer, name) in invitees {
        initial_members.push(InitialMember { peer_id: *peer, role: GroupRole::Member, display_name: name.clone() });
    }
    GroupOpKind::Create { name: trimmed_name.to_string(), initial_members }
}

/// Why an admin action is refused before an op is even signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionRefusal {
    NotAdmin,
    NotAContact,
    GroupFull,
    AlreadyMember,
    TargetNotInGroup,
    EmptyName,
    SameName,
    /// Removing or demoting an admin who has been in the group longer than the local admin.
    TargetOutranksYou,
    /// Promoting somebody who has been in the group longer than the local admin.
    CannotPromoteOlder,
}

/// What an admin wants to do to another member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberAction {
    Remove,
    Demote,
    Promote,
}

/// `inviteToGroup` guards (`ChatStoreGroups.swift:207-221`): the local user holds the admin role in its row, the invitee
/// is a 1:1 contact, `active + 1 <= 50`, the invitee is not active already.
pub fn can_invite(g: &ChatGroup, local: &PeerId, invitee: &PeerId, invitee_is_contact: bool) -> Result<(), ActionRefusal> {
    if g.role_of(local) != Some(GroupRole::Admin) {
        return Err(ActionRefusal::NotAdmin);
    }
    if !invitee_is_contact {
        return Err(ActionRefusal::NotAContact);
    }
    if g.active_count() + 1 > MAX_MEMBERS {
        return Err(ActionRefusal::GroupFull);
    }
    if g.members.iter().any(|m| &m.peer_id == invitee && m.status != MemberStatus::Removed) {
        return Err(ActionRefusal::AlreadyMember);
    }
    Ok(())
}

/// `removeFromGroup`, `promoteToAdmin`, `demoteFromAdmin` guards (`ChatStoreGroups.swift:288-296`, `:393-406`): admin, the
/// target is not removed, and the seniority rule of the apply gate (`authorised_in`): only an admin who has been in the
/// group longer can remove or demote an admin, and only somebody who joined later can be promoted. Refusing before the
/// op is signed spares a signature the group would drop anyway. Removing or demoting oneself stays allowed. (The last
/// admin rule is the apply rule, `ChatGroup::apply_with`.)
pub fn can_act_on_member(g: &ChatGroup, local: &PeerId, target: &PeerId, action: MemberAction) -> Result<(), ActionRefusal> {
    if g.role_of(local) != Some(GroupRole::Admin) {
        return Err(ActionRefusal::NotAdmin);
    }
    if !g.members.iter().any(|m| &m.peer_id == target && m.status != MemberStatus::Removed) {
        return Err(ActionRefusal::TargetNotInGroup);
    }
    let peer_id = *target;
    let (kind, refusal) = match action {
        MemberAction::Remove => (GroupOpKind::RemoveMember { peer_id }, ActionRefusal::TargetOutranksYou),
        MemberAction::Demote => (GroupOpKind::DemoteAdmin { peer_id }, ActionRefusal::TargetOutranksYou),
        MemberAction::Promote => (GroupOpKind::PromoteAdmin { peer_id }, ActionRefusal::CannotPromoteOlder),
    };
    if !super::state::authorised_in(&g.members, local, &kind) {
        return Err(refusal);
    }
    Ok(())
}

/// `renameGroup` guards (`ChatStoreGroups.swift:337-348`): the trimmed name is not empty, the local user is an admin, and
/// the name changes. Returns the trimmed name.
pub fn can_rename(g: &ChatGroup, local: &PeerId, new_name: &str) -> Result<String, ActionRefusal> {
    let trimmed = trim_name(new_name);
    if trimmed.is_empty() {
        return Err(ActionRefusal::EmptyName);
    }
    if g.role_of(local) != Some(GroupRole::Admin) {
        return Err(ActionRefusal::NotAdmin);
    }
    if g.display_name == trimmed {
        return Err(ActionRefusal::SameName);
    }
    Ok(trimmed)
}

/// `acceptGroupInvitation` guards (`ChatStoreGroups.swift:449-458`): an invitation is pending and the local user is not
/// removed (an active member, pending ones included).
pub fn can_accept_invitation(g: &ChatGroup, local: &PeerId) -> bool {
    g.pending_invitation && g.active_members().any(|m| &m.peer_id == local)
}

/// `declineGroupInvitation` guard (`ChatStoreGroups.swift:478-481`). Declining deletes the group locally and sends
/// nothing to anyone.
pub fn can_decline_invitation(g: &ChatGroup) -> bool {
    g.pending_invitation
}

impl ChatGroup {
    /// `acceptGroupInvitation` state change (`ChatStoreGroups.swift:459`): the flag goes, then
    /// [`ChatGroup::enrol_own_chain`] runs. `false` (nothing changed) when [`can_accept_invitation`] is false.
    pub fn accept_invitation(&mut self, local: &PeerId, new_dist: DistId) -> Option<Vec<PeerId>> {
        if !can_accept_invitation(self, local) {
            return None;
        }
        self.pending_invitation = false;
        Some(self.enrol_own_chain(local, new_dist).unwrap_or_default())
    }

    /// `enrolMyChainOnFirstJoin` (`ChatStoreGroups.swift:2252`), the data part: nothing when a chain exists; otherwise the
    /// new id becomes `my_current_distribution_id` and the local entry of `member_distribution_ids`, the local row
    /// becomes active, `my_skdm_recipients` is emptied. Returns the members the SKDM goes to (active, not the local
    /// user), or `None` when already enrolled. The creator and a sibling that adopts a Create run the same.
    pub fn enrol_own_chain(&mut self, local: &PeerId, new_dist: DistId) -> Option<Vec<PeerId>> {
        if self.my_current_distribution_id.is_some() {
            return None;
        }
        self.my_current_distribution_id = Some(new_dist);
        self.member_distribution_ids.insert(*local, new_dist);
        if let Some(m) = self.members.iter_mut().find(|m| &m.peer_id == local) {
            m.status = MemberStatus::Active;
        }
        self.my_skdm_recipients.clear();
        Some(self.active_members().filter(|m| &m.peer_id != local).map(|m| m.peer_id).collect())
    }

    /// The data change of `rotateMyGroupChain` after the op applied, or at once for a device other than 1
    /// (`ChatStoreGroups.swift:1421-1429`, `:1456-1461`): a new id, counters and recipients reset. Returns the active
    /// members the new SKDM goes to.
    pub fn record_own_rotation(&mut self, local: &PeerId, new_dist: DistId, now: f64, device: u8) -> Vec<PeerId> {
        self.my_current_distribution_id = Some(new_dist);
        self.member_distribution_ids.insert(*local, new_dist);
        self.sent_since_rotation = 0;
        self.last_rotated_at = now;
        self.my_skdm_recipients.clear();
        if device != 1 {
            self.skdm_device_recipients.clear();
        }
        self.active_members().filter(|m| &m.peer_id != local).map(|m| m.peer_id).collect()
    }

    /// `rotateMyGroupChain` guard (`ChatStoreGroups.swift:1418`): the local user is an active member.
    pub fn can_rotate_own_chain(&self, local: &PeerId) -> bool {
        self.active_members().any(|m| &m.peer_id == local)
    }

    /// `ensureMySKDMReachesActiveMembers` (`ChatStoreGroups.swift:2381`): the active members other than the local user the
    /// own current chain was not sent to yet. Empty without a chain.
    pub fn skdm_needed(&self, local: &PeerId) -> Vec<PeerId> {
        if self.my_current_distribution_id.is_none() {
            return Vec::new();
        }
        self.active_members().map(|m| m.peer_id).filter(|p| p != local && !self.my_skdm_recipients.contains(p)).collect()
    }

    /// `ensureMySKDMReachesDevice` guard (`ChatStoreGroups.swift:1975-1981`): when an SKDM arrives from a device other than
    /// 1 and the answer was not sent yet to that device, record it and return our chain id to send. `None` while an
    /// invitation is pending, without own chain, or when it was sent before.
    pub fn note_chain_sent_to_device(&mut self, peer: &PeerId, device: u8) -> Option<DistId> {
        if self.pending_invitation {
            return None;
        }
        let dist = self.my_current_distribution_id?;
        self.skdm_device_recipients.insert(DeviceChainKey { peer: *peer, device }).then_some(dist)
    }

    /// `applyPostMutationSideEffects` (`ChatStoreGroups.swift:2301`) as a plan. Mutates the data it mutates in Swift (the
    /// self chain clear) and returns what the host does next, in this order.
    pub fn post_mutation_plan(
        &mut self,
        sx: &ApplySideEffects,
        local: &PeerId,
        now: f64,
        fresh_dist: DistId,
        is_contact: &dyn Fn(&PeerId) -> bool,
    ) -> PostMutationPlan {
        let mut plan = PostMutationPlan::default();
        if sx.request_self_chain_clear {
            self.my_current_distribution_id = None;
            self.my_skdm_recipients.clear();
            self.sent_since_rotation = 0;
            if self.active_members().any(|m| &m.peer_id == local) {
                self.my_current_distribution_id = Some(fresh_dist);
                self.last_rotated_at = now;
            } else {
                return plan;
            }
        }
        if self.pending_invitation {
            return plan;
        }
        if sx.request_self_rotation {
            plan.rotate_own_chain = true;
            return plan;
        }
        plan.send_own_chain_to = self.skdm_needed(local);
        plan.warn_unverified = sx.new_active_members.iter().filter(|p| !is_contact(p)).copied().collect();
        plan
    }
}

/// What `applyPostMutationSideEffects` asks for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostMutationPlan {
    /// Run `rotateMyGroupChain` and nothing else.
    pub rotate_own_chain: bool,
    /// Send the own current chain to these members.
    pub send_own_chain_to: Vec<PeerId>,
    /// Members added by the op who are not 1:1 contacts: a warning row each (not when the last row is the same text).
    pub warn_unverified: Vec<PeerId>,
}

// ───── what arrives ─────

/// Why an incoming Create is not turned into a group (`handleGroupOp`, `ChatStoreGroups.swift:1562-1620`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateDrop {
    /// The sender is not the operator: a Create is never forwarded.
    SenderNotOperator,
    OperatorNotContact,
    GroupExists,
    BadSignature,
    LocalNotListed,
    /// `ChatGroup.create(fromCreate:...)` said nil.
    Structural,
}

/// What to do with an incoming Create.
#[derive(Debug, Clone, PartialEq)]
pub enum IncomingCreate {
    Drop(CreateDrop),
    /// Our own Create from another device of this account: joined at once, not an invitation
    /// (`adoptGroupCreatedOnSibling`, `ChatStoreGroups.swift:2001`; the group is `group` with the flag already false).
    AdoptOnSibling(Box<ChatGroup>),
    /// A new group in the pending invitation state.
    Invitation(Box<ChatGroup>),
}

/// The verdict on a received kind 0x08 whose op is a Create, in the order of the Swift code. `op_is_create` is the
/// caller's decode; `group_exists` is whether a group with that id is stored.
pub fn evaluate_incoming_create(
    op: &GroupOp,
    sender: &PeerId,
    local: &PeerId,
    operator_is_contact: bool,
    group_exists: bool,
    now: f64,
) -> IncomingCreate {
    if sender != &op.operator_identity {
        return IncomingCreate::Drop(CreateDrop::SenderNotOperator);
    }
    let from_own_device = sender == local;
    if !(from_own_device || operator_is_contact) {
        return IncomingCreate::Drop(CreateDrop::OperatorNotContact);
    }
    if group_exists {
        return IncomingCreate::Drop(CreateDrop::GroupExists);
    }
    if !op.verify_signature() {
        return IncomingCreate::Drop(CreateDrop::BadSignature);
    }
    let GroupOpKind::Create { initial_members, .. } = &op.kind else {
        return IncomingCreate::Drop(CreateDrop::Structural);
    };
    if !initial_members.iter().any(|m| &m.peer_id == local) {
        return IncomingCreate::Drop(CreateDrop::LocalNotListed);
    }
    let Ok(bytes) = op.encoded() else { return IncomingCreate::Drop(CreateDrop::Structural) };
    let Some(mut group) = ChatGroup::create_from_create(op, &bytes, now) else {
        return IncomingCreate::Drop(CreateDrop::Structural);
    };
    if from_own_device {
        // adoptGroupCreatedOnSibling re-checks the same things and then clears the flag.
        group.pending_invitation = false;
        return IncomingCreate::AdoptOnSibling(Box::new(group));
    }
    IncomingCreate::Invitation(Box::new(group))
}

/// Why a received bootstrap is not taken (`handleGroupBootstrap`, `ChatStoreGroups.swift:1750-1856`), in check order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapDrop {
    MalformedBody,
    MalformedBootstrap,
    GroupIdMismatch,
    SenderNotOperator,
    OperatorNotContact,
    BadSignature,
    RootMismatch,
    OperatorNotActiveAdmin,
    LocalNotListed,
    AlreadyHaveGroup,
    /// `intoChatGroup` said nil (a duplicate peer, an epoch of `u64::MAX`, or the local user missing).
    Structural,
}

/// The verdict on a received kind 0x09 (`payload` is the whole body `group_id || bootstrap bytes`).
pub fn evaluate_incoming_bootstrap(
    payload: &[u8],
    sender: &PeerId,
    local: &PeerId,
    operator_is_contact: &dyn Fn(&PeerId) -> bool,
    group_exists: &dyn Fn(&GroupId) -> bool,
    now: f64,
) -> Result<ChatGroup, BootstrapDrop> {
    let (envelope_group_id, bootstrap_bytes) = decode_group_body(payload).ok_or(BootstrapDrop::MalformedBody)?;
    let b = GroupBootstrap::decode(&bootstrap_bytes).ok_or(BootstrapDrop::MalformedBootstrap)?;
    if envelope_group_id != b.group_id {
        return Err(BootstrapDrop::GroupIdMismatch);
    }
    if sender != &b.operator_identity {
        return Err(BootstrapDrop::SenderNotOperator);
    }
    if !operator_is_contact(&b.operator_identity) {
        return Err(BootstrapDrop::OperatorNotContact);
    }
    if !b.verify_signature() {
        return Err(BootstrapDrop::BadSignature);
    }
    if !b.verify_member_set_root() {
        return Err(BootstrapDrop::RootMismatch);
    }
    if !b.members.iter().any(|m| m.peer_id == b.operator_identity && m.role == GroupRole::Admin && m.status != MemberStatus::Removed) {
        return Err(BootstrapDrop::OperatorNotActiveAdmin);
    }
    if !b.members.iter().any(|m| &m.peer_id == local) {
        return Err(BootstrapDrop::LocalNotListed);
    }
    if group_exists(&b.group_id) {
        return Err(BootstrapDrop::AlreadyHaveGroup);
    }
    b.into_chat_group(local, now).ok_or(BootstrapDrop::Structural)
}

/// Why an incoming SKDM is dropped before it reaches libsignal (`handleGroupKeyDistribution`,
/// `ChatStoreGroups.swift:1884-1924`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkdmDrop {
    MalformedBody,
    /// No local group with that id (CRITICAL-3 gate).
    UnknownGroup,
    /// The sender is not a non removed member (CRITICAL-3 gate).
    SenderNotActiveMember,
    /// The distribution id is already bound to this sender in another group (F-GRP-05).
    DistIdBoundElsewhere,
}

/// The gate before the SKDM is installed: body split, group exists, sender is a non removed member. Returns the index of
/// the group in `groups` and the SKDM bytes.
pub fn evaluate_incoming_skdm(
    payload: &[u8],
    sender: &PeerId,
    groups: &[ChatGroup],
) -> Result<(usize, GroupId, Vec<u8>), SkdmDrop> {
    let (group_id, skdm) = decode_group_body(payload).ok_or(SkdmDrop::MalformedBody)?;
    let idx = groups.iter().position(|g| g.id == group_id).ok_or(SkdmDrop::UnknownGroup)?;
    if !groups[idx].members.iter().any(|m| &m.peer_id == sender && m.status != MemberStatus::Removed) {
        return Err(SkdmDrop::SenderNotActiveMember);
    }
    Ok((idx, group_id, skdm))
}

/// After libsignal installed the chain and returned `dist`: the cross group check, then the id is recorded for the
/// sending device and a pending member becomes active (`ChatStoreGroups.swift:1912-1947`).
pub fn install_incoming_skdm(groups: &mut [ChatGroup], idx: usize, sender: &PeerId, device: u8, dist: DistId) -> Result<(), SkdmDrop> {
    let target = groups[idx].id;
    if distribution_id_collides_across_groups(groups, &target, sender, &dist) {
        return Err(SkdmDrop::DistIdBoundElsewhere);
    }
    groups[idx].install_sender_key(dist, sender, device);
    Ok(())
}

/// Why a received group message (kind 0x06, 0x11, 0x0A) is not decrypted (`receiveGroupSenderKeyPayload`, PROTOCOL.md
/// 13.6): the group exists, the sender is a non removed member, the id in the ciphertext is the recorded or a recently
/// superseded one of the sender and not bound to the sender in another group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupMessageDrop {
    MalformedBody,
    UnknownGroup,
    SenderNotActiveMember,
    NoDistributionId,
    DistIdNotAccepted,
    DistIdBoundElsewhere,
}

/// The gate of a group message. `skm` is the SenderKeyMessage; its distribution id is read with
/// [`distribution_id_from_sender_key_message`]. Returns the group index and whether the message is shown (not while the
/// invitation is pending: then the caller drops it before the decryption, see `receive_group_ciphertext`).
pub fn evaluate_incoming_group_message(
    payload: &[u8],
    sender: &PeerId,
    groups: &[ChatGroup],
) -> Result<(usize, bool), GroupMessageDrop> {
    let (group_id, skm) = decode_group_body(payload).ok_or(GroupMessageDrop::MalformedBody)?;
    let idx = groups.iter().position(|g| g.id == group_id).ok_or(GroupMessageDrop::UnknownGroup)?;
    let g = &groups[idx];
    if !g.accepts_incoming_message(sender) {
        return Err(GroupMessageDrop::SenderNotActiveMember);
    }
    let dist = distribution_id_from_sender_key_message(&skm).ok_or(GroupMessageDrop::NoDistributionId)?;
    if !g.accepts_dist_id(&dist, sender) {
        return Err(GroupMessageDrop::DistIdNotAccepted);
    }
    if distribution_id_collides_across_groups(groups, &g.id, sender, &dist) {
        return Err(GroupMessageDrop::DistIdBoundElsewhere);
    }
    Ok((idx, !g.pending_invitation))
}
