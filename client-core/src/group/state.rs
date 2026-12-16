//! The group model (`Group.swift`): members, roles, states, the member set root and the sender key bookkeeping.

use std::collections::{BTreeMap, BTreeSet};

use super::*;

/// `GroupRole` (`Group.swift:660`); wire bytes `GroupOp.swift:369-383`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupRole {
    Member,
    Admin,
}

impl GroupRole {
    /// 0 member, 1 admin.
    pub fn wire_byte(self) -> u8 {
        match self {
            GroupRole::Member => 0x00,
            GroupRole::Admin => 0x01,
        }
    }
    pub fn from_wire_byte(b: u8) -> Option<Self> {
        match b {
            0x00 => Some(GroupRole::Member),
            0x01 => Some(GroupRole::Admin),
            _ => None,
        }
    }
}

/// `MemberStatus` (`Group.swift:682`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberStatus {
    Active,
    PendingSkdm,
    Removed,
}

impl MemberStatus {
    /// The bootstrap wire byte: 0 active, 1 pendingSKDM, 2 removed (`GroupBootstrap.swift:314-331`).
    pub fn wire_byte(self) -> u8 {
        match self {
            MemberStatus::Active => 0x00,
            MemberStatus::PendingSkdm => 0x01,
            MemberStatus::Removed => 0x02,
        }
    }
    pub fn from_wire_byte(b: u8) -> Option<Self> {
        match b {
            0x00 => Some(MemberStatus::Active),
            0x01 => Some(MemberStatus::PendingSkdm),
            0x02 => Some(MemberStatus::Removed),
            _ => None,
        }
    }
    /// `canonicalRootByte` (`GroupOp.swift:394`): removed 0, active and pendingSKDM 1, so two devices at different
    /// points of the SKDM exchange compute one root.
    pub fn canonical_root_byte(self) -> u8 {
        match self {
            MemberStatus::Removed => 0x00,
            MemberStatus::Active | MemberStatus::PendingSkdm => 0x01,
        }
    }
}

/// `GroupMember` (`Group.swift:596`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMember {
    pub peer_id: PeerId,
    pub display_name: String,
    pub role: GroupRole,
    pub joined_at_epoch: u64,
    pub status: MemberStatus,
    pub added_by: Option<PeerId>,
}

/// `ChatGroup.DeviceChainKey` (`Group.swift:140`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeviceChainKey {
    pub peer: PeerId,
    pub device: u8,
}

/// The member set root (`ChatGroup.memberSetRoot(of:)`, `Group.swift:269-343`, PROTOCOL.md 13.4).
pub fn member_set_root(members: &[GroupMember]) -> Digest {
    let mut sorted: Vec<&GroupMember> = members.iter().collect();
    sorted.sort_by_key(|m| m.peer_id);
    let mut input = Vec::with_capacity(MEMBER_SET_DOMAIN.len() + 4 + sorted.len() * 76);
    input.extend_from_slice(MEMBER_SET_DOMAIN);
    input.extend_from_slice(&(sorted.len() as u32).to_be_bytes());
    for m in sorted {
        input.extend_from_slice(&m.peer_id);
        input.push(m.role.wire_byte());
        input.extend_from_slice(&m.joined_at_epoch.to_be_bytes());
        input.push(m.status.canonical_root_byte());
        input.extend_from_slice(&m.added_by.unwrap_or([0u8; 33]));
    }
    blake3_hash(&input)
}

/// One group as the protocol sees it (`ChatGroup`, `Group.swift:29`). Left out on purpose: `log`, `lastSeenAt` and
/// `lastMessageAt`, which are conversation state of the app. Times are unix seconds.
#[derive(Debug, Clone, PartialEq)]
pub struct ChatGroup {
    pub id: GroupId,
    pub display_name: String,
    /// Added order; display layers may sort.
    pub members: Vec<GroupMember>,
    pub created_at: f64,
    pub current_epoch: u64,
    pub last_op_digest: Digest,
    /// Signed bytes of ops that arrived ahead of their epoch (`pendingOps`).
    pub pending_ops: Vec<Vec<u8>>,
    pub my_current_distribution_id: Option<DistId>,
    /// Current chain of device 1 of each member (`memberDistributionIds`).
    pub member_distribution_ids: BTreeMap<PeerId, DistId>,
    /// Current chains of devices 2 to 5 (`deviceDistributionIds`).
    pub device_distribution_ids: BTreeMap<PeerId, BTreeMap<u8, DistId>>,
    /// Members and devices our current chain was sent to (`skdmDeviceRecipients`, memory only in Swift).
    pub skdm_device_recipients: BTreeSet<DeviceChainKey>,
    /// Superseded ids, oldest first, at most [`DIST_ID_HISTORY_DEPTH`] (`previousMemberDistributionIds`).
    pub previous_member_distribution_ids: BTreeMap<PeerId, Vec<DistId>>,
    pub sent_since_rotation: u32,
    pub last_rotated_at: f64,
    pub my_skdm_recipients: BTreeSet<PeerId>,
    pub pending_invitation: bool,
    /// Digest per epoch, a sliding window of [`RECENT_OP_DIGESTS_WINDOW`] (`recentOpDigests`, keyed by the decimal epoch
    /// in Swift).
    pub recent_op_digests: BTreeMap<u64, Digest>,
    /// Transient, never stored: the state before each of the last [`UNDO_DEPTH`] applied operations, so that a contested
    /// epoch can be decided by the fork rule (PROTOCOL 13.3 step 3). Not part of equality.
    pub undo: UndoLog,
    /// Transient, never stored: what each member's chain heads said recently (PROTOCOL 13.6). Not part of equality.
    pub head_records: super::head::HeadRecords,
    /// The group is on version 3 from its Create on: every operation and bootstrap carries the post-quantum block, and none
    /// without it is taken (docs/PROTOCOL.md 13.10). Never changes.
    pub pq: bool,
}

/// How many applied operations a group can take back (PROTOCOL 13.3, fork rule).
pub const UNDO_DEPTH: usize = 8;

/// The protocol fields an operation changes (what a contested epoch must restore). Chain bookkeeping is local and stays.
#[derive(Debug, Clone)]
pub(crate) struct GroupCore {
    pub display_name: String,
    pub members: Vec<GroupMember>,
    pub current_epoch: u64,
    pub last_op_digest: Digest,
}

/// Seniority of an active member: `(joined_at_epoch, flag, peer_id)`, smaller is older. The flag is 0 for the row whose
/// `added_by` is the member himself (only the founder), 1 for everybody else, so the founder outranks the members he
/// created the group with. The peer id settles the rest (a fixed order nobody can choose later).
pub type Seniority = (u64, u8, PeerId);

/// Rank of an operation at a contested epoch: smaller wins. The fields compare in this order: the tier of the author
/// (admin before member), his seniority in the state before the epoch, the class of the operation (taking authority away
/// before everything else) and last the BLAKE3 digest of the signed bytes. The sender can grind the digest by signing
/// again, so it only decides between two operations of the same author and class; the seniority comes from the member
/// rows every member holds (they are part of the member set root), so the sender cannot change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ForkRank {
    pub tier: u8,
    pub seniority: Seniority,
    pub class: u8,
    pub digest: Digest,
}

impl ForkRank {
    /// Loses against every real rank. Only a guard where no rank can be computed; an applied op always has one.
    pub const WORST: ForkRank = ForkRank { tier: u8::MAX, seniority: (u64::MAX, u8::MAX, [u8::MAX; 33]), class: u8::MAX, digest: [u8::MAX; 32] };
}

/// Seniority of an active member in `rows`, `None` for a removed or unknown peer (pending members count as active).
pub fn seniority(rows: &[GroupMember], peer: &PeerId) -> Option<Seniority> {
    let row = rows.iter().find(|m| &m.peer_id == peer && m.status != MemberStatus::Removed)?;
    let flag = if row.added_by.as_ref() == Some(peer) { 0 } else { 1 };
    Some((row.joined_at_epoch, flag, *peer))
}

/// Is `peer` an active admin in `rows`?
pub fn is_admin(rows: &[GroupMember], peer: &PeerId) -> bool {
    rows.iter().any(|m| &m.peer_id == peer && m.role == GroupRole::Admin && m.status != MemberStatus::Removed)
}

/// May `operator` sign `kind` in the state `rows`? A rotation by any active member, Create never, everything else by an
/// admin. An admin can only remove or demote an admin who has been in the group longer than he has (or himself), and only
/// promote somebody who joined later: a removed admin could otherwise answer with a removal of his own at the same epoch,
/// and which of the two wins would be decided by a digest the sender grinds.
pub fn authorised_in(rows: &[GroupMember], operator: &PeerId, kind: &GroupOpKind) -> bool {
    match kind {
        GroupOpKind::Create { .. } => false,
        GroupOpKind::RotateSenderKey { .. } => seniority(rows, operator).is_some(),
        GroupOpKind::RemoveMember { peer_id: target } | GroupOpKind::DemoteAdmin { peer_id: target } => {
            is_admin(rows, operator)
                && (target == operator || !is_admin(rows, target) || seniority(rows, operator) < seniority(rows, target))
        }
        GroupOpKind::PromoteAdmin { peer_id: target } => {
            // A target who already is an admin, or is not active, is left to the mutation (a no-op or a refusal, as before).
            is_admin(rows, operator)
                && (target == operator
                    || is_admin(rows, target)
                    || seniority(rows, target).is_none()
                    || seniority(rows, operator) < seniority(rows, target))
        }
        _ => is_admin(rows, operator),
    }
}

/// `fork_rank` of an op signed in the state `rows` (PROTOCOL 13.3), `None` if its author is not active there.
pub fn fork_rank(rows: &[GroupMember], op: &GroupOp, digest: &Digest) -> Option<ForkRank> {
    let seniority = seniority(rows, &op.operator_identity)?;
    let class = match op.kind {
        GroupOpKind::RemoveMember { .. } | GroupOpKind::DemoteAdmin { .. } => 0,
        _ => 1,
    };
    Some(ForkRank { tier: if is_admin(rows, &op.operator_identity) { 0 } else { 1 }, seniority, class, digest: *digest })
}

/// One applied operation and the state before it.
#[derive(Debug, Clone)]
pub(crate) struct UndoPoint {
    pub epoch: u64,
    pub op_bytes: Vec<u8>,
    pub rank: ForkRank,
    pub before: GroupCore,
}

/// The undo points of a group, oldest first, and the digests of ops that lost a contested epoch (their descendants lose
/// with them and are dropped without a warning). Compares equal to every other log: memory only, not group state.
#[derive(Debug, Clone, Default)]
pub struct UndoLog {
    pub(crate) points: Vec<UndoPoint>,
    pub(crate) lost: Vec<Digest>,
}

/// Digests of lost ops remembered.
pub(crate) const LOST_DIGESTS_KEPT: usize = 256;

impl PartialEq for UndoLog {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl UndoLog {
    pub fn len(&self) -> usize {
        self.points.len()
    }
    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }
    pub fn clear(&mut self) {
        self.points.clear();
        self.lost.clear();
    }
    /// The epochs of the ops that can still be taken back, oldest first.
    pub fn epochs(&self) -> Vec<u64> {
        self.points.iter().map(|p| p.epoch).collect()
    }
    /// How many digests of lost ops are remembered.
    pub fn lost_count(&self) -> usize {
        self.lost.len()
    }
    /// Remember the digest of an op that lost a contested epoch (the group walks and the shared vectors feed it directly).
    pub fn note_lost(&mut self, d: Digest) {
        if !self.lost.contains(&d) {
            self.lost.push(d);
            if self.lost.len() > LOST_DIGESTS_KEPT {
                self.lost.remove(0);
            }
        }
    }
}

impl ChatGroup {
    /// The `ChatGroup(...)` initializer defaults (`Group.swift:429-470`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn fresh(
        id: GroupId,
        display_name: String,
        members: Vec<GroupMember>,
        created_at: f64,
        current_epoch: u64,
        last_op_digest: Digest,
    ) -> ChatGroup {
        ChatGroup {
            id,
            display_name,
            members,
            created_at,
            current_epoch,
            last_op_digest,
            pending_ops: Vec::new(),
            my_current_distribution_id: None,
            member_distribution_ids: BTreeMap::new(),
            device_distribution_ids: BTreeMap::new(),
            skdm_device_recipients: BTreeSet::new(),
            previous_member_distribution_ids: BTreeMap::new(),
            sent_since_rotation: 0,
            last_rotated_at: created_at,
            my_skdm_recipients: BTreeSet::new(),
            pending_invitation: true,
            recent_op_digests: BTreeMap::from([(current_epoch, last_op_digest)]),
            undo: UndoLog::default(),
            head_records: Default::default(),
            pq: false,
        }
    }

    /// `activeMembers` (`Group.swift:259`): everyone not removed, pending ones included.
    pub fn active_members(&self) -> impl Iterator<Item = &GroupMember> {
        self.members.iter().filter(|m| m.status != MemberStatus::Removed)
    }

    pub fn active_count(&self) -> usize {
        self.active_members().count()
    }

    /// `memberSetRoot` (`Group.swift:263`).
    pub fn member_set_root(&self) -> Digest {
        member_set_root(&self.members)
    }

    /// `role(of:)` (`Group.swift:347`): the role of the first row, removed or not.
    pub fn role_of(&self, identity: &PeerId) -> Option<GroupRole> {
        self.members.iter().find(|m| &m.peer_id == identity).map(|m| m.role)
    }

    /// `acceptsIncomingMessage(from:)` (`Group.swift:356`).
    pub fn accepts_incoming_message(&self, sender: &PeerId) -> bool {
        self.members.iter().any(|m| &m.peer_id == sender && m.status != MemberStatus::Removed)
    }

    /// `canSend(asLocal:)` (`Group.swift:372`): no pending invitation, an own chain, and the local user not removed.
    pub fn can_send(&self, local: &PeerId) -> bool {
        if self.pending_invitation || self.my_current_distribution_id.is_none() {
            return false;
        }
        self.members.iter().any(|m| &m.peer_id == local && m.status != MemberStatus::Removed)
    }

    /// `digest(forEpoch:)` (`Group.swift:196`).
    pub fn digest_for_epoch(&self, epoch: u64) -> Option<Digest> {
        self.recent_op_digests.get(&epoch).copied()
    }

    /// `recordDigest(_:atEpoch:)` (`Group.swift:200`): insert, and when the window is over, keep epochs from
    /// `epoch - window + 1` on (all of them while `epoch < window`).
    pub fn record_digest(&mut self, digest: Digest, epoch: u64) {
        self.recent_op_digests.insert(epoch, digest);
        if self.recent_op_digests.len() > RECENT_OP_DIGESTS_WINDOW {
            let w = RECENT_OP_DIGESTS_WINDOW as u64;
            let cutoff = if epoch >= w { epoch - w + 1 } else { 0 };
            self.recent_op_digests.retain(|e, _| *e >= cutoff);
        }
    }

    /// `shouldRotateBeforeSend` (`ChatStoreGroups.swift:1539`): 256 messages since the last rotation, or 7 days.
    pub fn should_rotate_before_send(&self, now: f64) -> bool {
        self.sent_since_rotation >= ROTATION_MESSAGE_THRESHOLD || now - self.last_rotated_at >= ROTATION_TIME_THRESHOLD_SECS
    }

    // ───── sender key distribution id bookkeeping (Group.swift:480-590) ─────

    /// `recordSupersededDistId` (`Group.swift:496`): appended once, the oldest drop beyond depth 4.
    pub fn record_superseded_dist_id(&mut self, sender: &PeerId, old: DistId) {
        let history = self.previous_member_distribution_ids.entry(*sender).or_default();
        if history.contains(&old) {
            return;
        }
        history.push(old);
        if history.len() > DIST_ID_HISTORY_DEPTH {
            let excess = history.len() - DIST_ID_HISTORY_DEPTH;
            history.drain(0..excess);
        }
    }

    /// `setMemberDistId` (`Group.swift:512`): the replaced id of device 1 is kept as superseded.
    pub fn set_member_dist_id(&mut self, new: DistId, sender: &PeerId) {
        if let Some(prior) = self.member_distribution_ids.get(sender).copied() {
            if prior != new {
                self.record_superseded_dist_id(sender, prior);
            }
        }
        self.member_distribution_ids.insert(*sender, new);
    }

    /// `acceptsDistId` (`Group.swift:530`): the current id of device 1, of any other device, or one of the superseded.
    pub fn accepts_dist_id(&self, dist: &DistId, sender: &PeerId) -> bool {
        if self.member_distribution_ids.get(sender) == Some(dist) {
            return true;
        }
        if self.device_distribution_ids.get(sender).is_some_and(|m| m.values().any(|d| d == dist)) {
            return true;
        }
        self.previous_member_distribution_ids.get(sender).is_some_and(|h| h.contains(dist))
    }

    /// `setDeviceDistId` (`Group.swift:545`): device 1 is `setMemberDistId`; the superseded id of another device goes
    /// into the same per sender history.
    pub fn set_device_dist_id(&mut self, new: DistId, sender: &PeerId, device: u8) {
        if device == 1 {
            self.set_member_dist_id(new, sender);
            return;
        }
        let prior = self.device_distribution_ids.get(sender).and_then(|m| m.get(&device)).copied();
        if let Some(prior) = prior {
            if prior != new {
                self.record_superseded_dist_id(sender, prior);
            }
        }
        self.device_distribution_ids.entry(*sender).or_default().insert(device, new);
    }

    /// `currentDistId(of:device:)` (`Group.swift:561`).
    pub fn current_dist_id(&self, sender: &PeerId, device: u8) -> Option<DistId> {
        if device == 1 {
            self.member_distribution_ids.get(sender).copied()
        } else {
            self.device_distribution_ids.get(sender).and_then(|m| m.get(&device)).copied()
        }
    }

    /// `forgetChains(of:)` (`Group.swift:571`).
    pub fn forget_chains(&mut self, peer: &PeerId) {
        self.member_distribution_ids.remove(peer);
        self.previous_member_distribution_ids.remove(peer);
        self.device_distribution_ids.remove(peer);
        self.skdm_device_recipients.retain(|k| &k.peer != peer);
    }

    /// `forgetDeviceChain(of:device:)` (`Group.swift:584`).
    pub fn forget_device_chain(&mut self, peer: &PeerId, device: u8) {
        if let Some(m) = self.device_distribution_ids.get_mut(peer) {
            m.remove(&device);
            if m.is_empty() {
                self.device_distribution_ids.remove(peer);
            }
        }
        self.skdm_device_recipients.remove(&DeviceChainKey { peer: *peer, device });
    }

    /// The pure part of `handleGroupKeyDistribution` after the chain is installed (`ChatStoreGroups.swift:1928-1947`):
    /// the distribution id is recorded for `(sender, device)` and a pending member becomes active.
    pub fn install_sender_key(&mut self, dist: DistId, sender: &PeerId, device: u8) {
        self.set_device_dist_id(dist, sender, device);
        if let Some(m) = self.members.iter_mut().find(|m| &m.peer_id == sender && m.status == MemberStatus::PendingSkdm) {
            m.status = MemberStatus::Active;
        }
    }
}

/// `distributionIdCollidesAcrossGroups` (`ChatStoreGroups.swift:1857`, F-GRP-05): is `dist` already bound to `sender` in
/// another group, as a current id of any device or a superseded one.
pub fn distribution_id_collides_across_groups(groups: &[ChatGroup], target_group: &GroupId, sender: &PeerId, dist: &DistId) -> bool {
    groups.iter().any(|g| {
        if &g.id == target_group {
            return false;
        }
        g.member_distribution_ids.get(sender) == Some(dist)
            || g.device_distribution_ids.get(sender).is_some_and(|m| m.values().any(|d| d == dist))
            || g.previous_member_distribution_ids.get(sender).is_some_and(|h| h.contains(dist))
    })
}
