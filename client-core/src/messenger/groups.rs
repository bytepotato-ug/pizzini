//! Groups on the messenger: what is sent to whom and when (stage 2 of docs/ANDROID.md). This is the orchestration half
//! of `pizzini/pizzini/ChatStoreGroups.swift`; the rules it applies (who may do what, what an arriving Create, bootstrap,
//! sender key or group message must satisfy, the state machine of operations) live in [`crate::group`] and are replayed
//! against recorded Swift output. Every function cites the Swift function it ports.
//!
//! Locking: the `State` mutex is never held across an `await`. A group is looked up by id every time, so a mutation
//! between two steps (an op arriving while a send is prepared) is seen, not overwritten.
//!
//! Linked devices (stage 4, PROTOCOL 13.9): every device has its own sender key chain per group. A chain of a member's device
//! is recorded per device, group housekeeping (op, SKDM, bootstrap) and group legs go to every device of every member, our
//! own signed operations are mirrored to our other devices, our group messages reach them as transcripts in the clear, a
//! device other than 1 rotates without a signed operation, and accept, decline and leave are `accountSync` `0x07`.
//! Left to the host: the restore holding queue (`holdGroupMessage`, `invalidateRestoredGroupChains`; the host calls
//! [`Messenger::invalidate_restored_chains`] and sends again), localized texts (the system lines here are English
//! diagnostics the host may replace).

use super::*;
use crate::actions::{self, RowKind, Scope, Side};
use crate::devices::rules::backlog_ttl;
use crate::envelope::{AccountChange, AccountSync, decode_group_plaintext_stamped, encode_group_plaintext, group_reference_id, join_group_body, MessageAction};
use crate::group::{
    self, ApplyOutcome, ApplySideEffects, ChatGroup, GroupBootstrap, GroupId, GroupOp, GroupOpKind, GroupRole, IncomingCreate, PeerId,
};

/// `AccountSync.DecodedGroupDecision` raw values.
pub(crate) const GROUP_ACCEPTED: u8 = 1;
pub(crate) const GROUP_DECLINED: u8 = 2;
pub(crate) const GROUP_LEFT: u8 = 3;

pub(crate) fn pid(b: &[u8]) -> Option<PeerId> {
    <PeerId>::try_from(b).ok()
}

/// Is what a request asked for true in the group now (PROTOCOL 13.9)? A Create when the group exists.
fn request_satisfied(g: Option<&ChatGroup>, kind: &GroupOpKind) -> bool {
    let Some(g) = g else { return false };
    let member = |p: &PeerId| g.members.iter().find(|m| &m.peer_id == p);
    match kind {
        GroupOpKind::Create { .. } => true,
        GroupOpKind::AddMember { peer_id, .. } => member(peer_id).is_some_and(|m| m.status != group::MemberStatus::Removed),
        GroupOpKind::RemoveMember { peer_id } => member(peer_id).is_some_and(|m| m.status == group::MemberStatus::Removed),
        GroupOpKind::PromoteAdmin { peer_id } => member(peer_id).is_some_and(|m| m.role == GroupRole::Admin),
        GroupOpKind::DemoteAdmin { peer_id } => member(peer_id).is_some_and(|m| m.role == GroupRole::Member),
        GroupOpKind::Rename { new_name } => &g.display_name == new_name,
        GroupOpKind::RotateSenderKey { .. } => true,
    }
}

/// What became of one housekeeping frame for device 1 of a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HousekeepingResult {
    Sent,
    /// Kept in the backlog; sent when the channel is ready (and again until a relay takes it).
    Queued,
    Dropped,
}

fn gid_of(b: &[u8]) -> Option<GroupId> {
    <GroupId>::try_from(b).ok()
}

/// A group operation this device asked device 1 to sign and has not seen arrive yet (PROTOCOL 13.9).
#[derive(Debug, Clone, PartialEq)]
pub struct PendingGroupRequest {
    pub group_id: GroupId,
    pub request_id: [u8; 16],
    pub kind: GroupOpKind,
    pub created_at: f64,
}

/// Requests of a device other than 1 that wait for device 1, and the ids device 1 already served (so a request that arrives
/// twice, from the backlog, is done once). Memory only.
#[derive(Debug, Default)]
pub(crate) struct GroupRequests {
    pub pending: Vec<PendingGroupRequest>,
    pub served: std::collections::VecDeque<[u8; 16]>,
}

/// A request waits this long for device 1 (the lifetime of its copy in the backlog, `backlog_ttl::ACCOUNT_SYNC`).
const GROUP_REQUEST_LIFETIME_SECS: f64 = 7.0 * 86_400.0;
const SERVED_REQUESTS_KEPT: usize = 256;

/// What a group send leaves behind (ChatStoreGroups.swift:700-701 `lastGroupSendId`, :625 `refId`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSend {
    /// Stamped on every pairwise leg; rolls the delivery state up (`Outbox::group_message_status`).
    pub group_message_id: [u8; 16],
    /// `group_ref` of the message: what a later edit, delete or reaction names (PROTOCOL 11.7).
    pub reference_id: [u8; 16],
    /// The id of the own row that was appended (text and reply only).
    pub row_id: Option<String>,
    /// Members that got no leg (no contact, no token): they cannot read this message yet.
    pub skipped: Vec<Vec<u8>>,
}

impl Messenger {
    fn local_pid(&self) -> PeerId {
        let mut out = [0u8; 33];
        out.copy_from_slice(&self.0.own);
        out
    }

    fn signer(&self) -> StoreSigner {
        StoreSigner::new(self.0.store.clone())
    }

    fn now_ms(&self) -> u64 {
        (self.now() * 1000.0) as u64
    }

    fn is_contact(&self, p: &PeerId) -> bool {
        self.st().contacts.contains_key(p.as_slice())
    }

    // ───── reading ─────────────────────────────────────────────────────

    /// Change the random delay before each leg of a group send (default 25 s, see `MessengerConfig`).
    pub fn set_group_fanout_jitter(&self, cap: Duration) {
        self.st().jitter_cap = cap;
    }

    pub fn groups(&self) -> Vec<ChatGroup> {
        self.st().groups.clone()
    }

    pub fn group(&self, id: &[u8]) -> Option<ChatGroup> {
        self.st().groups.iter().find(|g| g.id.as_slice() == id).cloned()
    }

    /// Load a group the host stored earlier (after a restart or a restore). Nothing is sent.
    pub fn import_group(&self, g: ChatGroup) -> bool {
        let mut st = self.st();
        let was = st.groups.is_dirty();
        match st.groups.iter().position(|x| x.id == g.id) {
            Some(i) if st.groups[i].pq != g.pq => return false,
            Some(i) => st.groups[i] = g,
            None => st.groups.push(g),
        }
        st.groups.set_dirty(was);
        drop(st);
        self.changed();
        true
    }

    /// A restored backup holds the own sender key chain as it was at backup time; the members' copies moved on, so it
    /// must not be used again (ChatStoreGroups.swift:1362 `invalidateRestoredGroupChains`). Each group forgets its own
    /// chain id; [`Messenger::rotate_group_chain`] mints a new one once a pairwise session exists.
    pub fn invalidate_restored_chains(&self) {
        for g in self.st().groups.iter_mut() {
            g.my_current_distribution_id = None;
            g.my_skdm_recipients.clear();
            g.skdm_device_recipients.clear();
            g.sent_since_rotation = 0;
        }
        self.changed();
    }

    // ───── small helpers ───────────────────────────────────────────────

    /// A system row in the log of `scope` and the event for the host (`appendGroupSystem`, :2648).
    pub(crate) fn append_system(&self, scope: &[u8], text: String) {
        let now = self.now();
        let row = Row { id: self.new_row_id(), side: Side::Peer, kind: RowKind::System, text: text.clone(), timestamp: now, ..Row::default() };
        self.st().logs.entry(scope.to_vec()).or_default().rows.push(row);
        let _ = self.0.events.try_send(MessengerEvent::System { scope: scope.to_vec(), text });
        self.changed();
    }

    fn group_changed(&self, id: GroupId) {
        let _ = self.0.events.try_send(MessengerEvent::GroupChanged { group_id: id });
        self.changed();
    }

    /// Sign an op against the group's current epoch, parent and member set root (`signOp`, :2424).
    fn sign_next(&self, id: &GroupId, kind: GroupOpKind) -> Result<GroupOp, MessengerError> {
        let (epoch, parent, root, pq) = {
            let st = self.st();
            let g = st.groups.iter().find(|g| &g.id == id).ok_or(MessengerError::UnknownGroup)?;
            (g.current_epoch.checked_add(1).ok_or_else(|| MessengerError::GroupRefused("group epoch exhausted".into()))?, g.last_op_digest, g.member_set_root(), g.pq)
        };
        // A group on version 3 is signed with the post-quantum block or not at all.
        let version = if pq { group::OP_VERSION_PQ } else { group::OP_VERSION };
        GroupOp::sign_versioned(&self.signer(), version, *id, epoch, parent, self.local_pid(), self.now_ms(), root, kind).ok_or_else(|| MessengerError::Crypto("could not sign the group operation".into()))
    }

    fn apply_own(&self, id: &GroupId, op: &GroupOp) -> Result<(ApplyOutcome, ApplySideEffects), MessengerError> {
        let mut sx = ApplySideEffects::new(Some(self.local_pid()), self.local_device());
        let mut st = self.st();
        let g = st.groups.iter_mut().find(|g| &g.id == id).ok_or(MessengerError::UnknownGroup)?;
        let out = g.apply_with(op, &mut sx);
        Ok((out, sx))
    }

    /// Housekeeping (operation, sender key, bootstrap) to device 1 of a contact: now when the channel is ready, else from the
    /// backlog (`backlog_for(peer, 1)`, saved with the state, 7 days), so a group made right after pairing, or while the
    /// invitee is offline or no relay took the frame, still delivers. The order of the frames to one contact is kept: while
    /// older ones wait, a new one waits behind them.
    async fn send_housekeeping_queued(&self, peer: &[u8], inner: &[u8]) -> HousekeepingResult {
        let Some(ttl) = self.contact(peer).filter(|c| !c.blocked).map(|c| c.ttl_seconds) else {
            self.diag("housekeeping to an unknown contact dropped");
            return HousekeepingResult::Dropped;
        };
        let id: MessageId = rand_bytes();
        if self.channel_ready(peer, 1) && !self.st().dev.dir.backlog_for(peer, 1).is_empty() {
            self.flush_device_backlog(peer, 1).await;
        }
        if !self.st().dev.dir.backlog_for(peer, 1).is_empty() {
            let now = self.now();
            self.st().dev.dir.append_backlog(peer, 1, id, inner.to_vec(), ttl, now);
            self.changed();
            return HousekeepingResult::Queued;
        }
        if self.send_to_device(peer, 1, inner, id, ttl, true).await {
            return HousekeepingResult::Sent;
        }
        if self.st().dev.dir.backlog_for(peer, 1).iter().any(|b| b.message_id == id) {
            HousekeepingResult::Queued
        } else {
            HousekeepingResult::Dropped
        }
    }

    /// Housekeeping to every device of a contact: device 1 as above, the others as companions with the same inner message,
    /// now when the channel is ready and from the backlog otherwise (`sendHousekeepingCompanions`). True when device 1's copy
    /// was sent or is kept for later.
    async fn send_housekeeping_all(&self, peer: &[u8], inner: &[u8]) -> bool {
        let sent = !matches!(self.send_housekeeping_queued(peer, inner).await, HousekeepingResult::Dropped);
        let Some(ttl) = self.contact(peer).filter(|c| !c.blocked).map(|c| c.ttl_seconds) else { return sent };
        let id: MessageId = rand_bytes();
        for d in self.devices_of(peer).into_iter().filter(|d| *d != 1) {
            self.send_to_device(peer, d, inner, id, ttl, true).await;
        }
        sent
    }

    /// A signed operation we made, for our other devices; they apply it like any member does (`mirrorGroupOpToSiblings`).
    async fn mirror_group_op_to_siblings(&self, signed: &[u8]) {
        let siblings = self.siblings();
        if siblings.is_empty() {
            return;
        }
        let mut inner = vec![InnerKind::GroupOp.byte()];
        inner.extend_from_slice(signed);
        let own = self.0.own.clone();
        for d in siblings {
            self.send_to_device(&own, d, &inner, rand_bytes(), crate::devices::rules::backlog_ttl::TRANSCRIPT, true).await;
        }
    }

    async fn broadcast_op(&self, signed: &[u8], peer: &[u8]) -> bool {
        let mut inner = vec![InnerKind::GroupOp.byte()];
        inner.extend_from_slice(signed);
        self.send_housekeeping_all(peer, &inner).await
    }

    /// Our chain to one peer; recorded in `my_skdm_recipients` once a relay took it (Swift records after sealing, :2580;
    /// recording on delivery means a failed send is tried again by the next hook instead of never).
    async fn broadcast_skdm(&self, id: &GroupId, skdm: &[u8], peer: &[u8]) {
        let mut inner = vec![InnerKind::GroupKeyDistribution.byte()];
        inner.extend_from_slice(&join_group_body(id, skdm));
        if self.send_housekeeping_all(peer, &inner).await {
            if let (Some(p), Some(g)) = (pid(peer), self.st().groups.iter_mut().find(|g| &g.id == id)) {
                g.my_skdm_recipients.insert(p);
            }
        }
    }

    async fn broadcast_bootstrap(&self, b: &GroupBootstrap, peer: &[u8]) {
        let Ok(bytes) = b.encoded() else { return };
        let mut inner = vec![InnerKind::GroupBootstrap.byte()];
        inner.extend_from_slice(&join_group_body(&b.group_id, &bytes));
        let _ = self.send_housekeeping_all(peer, &inner).await;
    }

    /// `libsignal` chain for `dist`, as an SKDM; the ratchet state is saved (`senderKeyDistributionCreate` + `persistSession`).
    fn make_skdm(&self, dist: [u8; 16]) -> Option<Vec<u8>> {
        let skdm = self.0.store.lock().ok()?.sender_key_distribution_create(dist).ok()?;
        self.persist().then_some(skdm)
    }

    /// `ensureMySKDMReachesActiveMembers` (:2381): our current chain to everyone who has not got it.
    async fn ensure_my_skdm_reaches(&self, id: &GroupId, needs: Vec<PeerId>) {
        if needs.is_empty() {
            return;
        }
        let dist = self.st().groups.iter().find(|g| &g.id == id).and_then(|g| g.my_current_distribution_id);
        let Some(dist) = dist else { return };
        let Some(skdm) = self.make_skdm(dist) else {
            self.diag("reciprocal SKDM: could not mint the chain message");
            return;
        };
        for p in needs {
            self.broadcast_skdm(id, &skdm, &p).await;
        }
    }

    /// `applyPostMutationSideEffects` (:2301).
    async fn apply_post_mutation(&self, id: &GroupId, sx: &ApplySideEffects) {
        let local = self.local_pid();
        let now = self.now();
        let fresh: [u8; 16] = rand_bytes();
        let plan = {
            let mut st = self.st();
            let contacts: Vec<Vec<u8>> = st.contacts.keys().cloned().collect();
            let Some(g) = st.groups.iter_mut().find(|g| &g.id == id) else { return };
            g.post_mutation_plan(sx, &local, now, fresh, &|p| contacts.iter().any(|c| c.as_slice() == p.as_slice()))
        };
        if plan.rotate_own_chain {
            // Unsigned: every remaining member rotates at once, and signed ops at the same epoch would fork the chain
            // (Swift fix, ChatStoreGroups.swift `rotateMyGroupChain(signed:)`).
            self.rotate_group_chain_with(id, false).await;
            return;
        }
        self.ensure_my_skdm_reaches(id, plan.send_own_chain_to).await;
        for p in plan.warn_unverified {
            let name = self.member_display_name(id, &p);
            let text = format!("{name} was added to this group. You have not personally verified their identity yet, only the admin who added them has.");
            let dup = self.st().logs.get(id.as_slice()).and_then(|l| l.rows.last()).is_some_and(|r| r.kind == RowKind::System && r.text == text);
            if !dup {
                self.append_system(id, text);
            }
        }
    }

    fn member_display_name(&self, id: &GroupId, p: &PeerId) -> String {
        let st = self.st();
        if let Some(c) = st.contacts.get(p.as_slice()) {
            if !c.display_name.is_empty() {
                return c.display_name.clone();
            }
        }
        st.groups
            .iter()
            .find(|g| &g.id == id)
            .and_then(|g| g.members.iter().find(|m| &m.peer_id == p))
            .map(|m| m.display_name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| p[1..5].iter().map(|b| format!("{b:02x}")).collect())
    }

    // ───── outbound: create, invite, remove, rename, roles ─────────────

    /// `createGroup` (:77). The invitees must be 1:1 contacts. Returns the group id.
    pub async fn create_group(&self, name: &str, invitees: &[Vec<u8>]) -> Result<[u8; 16], MessengerError> {
        if self.local_device() != 1 {
            return self.request_create_group(name, invitees).await;
        }
        self.create_group_with_id(rand_bytes(), name, invitees).await
    }

    /// A device other than 1 does not sign (13.9): the same checks, then device 1 is asked. The group id is chosen here, the
    /// group appears when device 1's Create arrives.
    async fn request_create_group(&self, name: &str, invitees: &[Vec<u8>]) -> Result<[u8; 16], MessengerError> {
        let local = self.local_pid();
        let inv: Vec<PeerId> = invitees.iter().map(|b| pid(b)).collect::<Option<_>>().ok_or(MessengerError::BadIdentity)?;
        let trimmed = group::validate_create_group(name, &inv, &|p| self.is_contact(p)).map_err(|e| MessengerError::GroupRefused(format!("{e:?}")))?;
        let named: Vec<(PeerId, String)> = {
            let st = self.st();
            inv.iter().map(|p| (*p, st.contacts.get(p.as_slice()).map(|c| c.display_name.clone()).unwrap_or_default())).collect()
        };
        let id: GroupId = rand_bytes();
        self.forward_group_op(id, group::create_kind(&local, &trimmed, &named)).await?;
        Ok(id)
    }

    /// Ask device 1 of our account to sign a group operation, over the sibling channel (`accountSync` `0x09`). It waits in the
    /// backlog while device 1 is offline; [`Messenger::pending_group_requests`] lists what has not arrived yet.
    async fn forward_group_op(&self, id: GroupId, kind: GroupOpKind) -> Result<(), MessengerError> {
        kind.encoded_payload().map_err(|e| MessengerError::GroupRefused(e.to_string()))?;
        let request_id: [u8; 16] = rand_bytes();
        let sync = AccountSync { stamp_millis: self.now_ms(), change: AccountChange::GroupOpRequest { group_id: id, request_id, kind: kind.clone() } };
        let mut plain = vec![InnerKind::AccountSync.byte()];
        plain.extend_from_slice(&sync.encode());
        let own = self.0.own.clone();
        let created_at = self.now();
        self.st().group_requests.pending.push(PendingGroupRequest { group_id: id, request_id, kind, created_at });
        let _ = self.0.events.try_send(MessengerEvent::GroupOpRequested { group_id: id, request_id });
        self.send_to_device(&own, 1, &plain, rand_bytes(), backlog_ttl::ACCOUNT_SYNC, true).await;
        self.changed();
        Ok(())
    }

    /// What this device asked device 1 for and has not seen come back (memory only, 7 days).
    pub fn pending_group_requests(&self) -> Vec<PendingGroupRequest> {
        self.st().group_requests.pending.clone()
    }

    /// Device 1 serves a request of another device of our account: the same function the user's tap calls, with its own
    /// guards (admin, contact, member rules). A request is done once (a copy from the backlog is ignored).
    pub(crate) async fn serve_group_op_request(&self, group_id: GroupId, request_id: [u8; 16], kind: GroupOpKind) {
        {
            let mut st = self.st();
            if st.group_requests.served.contains(&request_id) {
                return;
            }
            st.group_requests.served.push_back(request_id);
            while st.group_requests.served.len() > SERVED_REQUESTS_KEPT {
                st.group_requests.served.pop_front();
            }
        }
        let local = self.local_pid();
        let res = match kind {
            GroupOpKind::Create { name, initial_members } => {
                if self.st().groups.iter().any(|g| g.id == group_id) {
                    return;
                }
                let invitees: Vec<Vec<u8>> = initial_members.iter().filter(|m| m.peer_id != local).map(|m| m.peer_id.to_vec()).collect();
                self.create_group_with_id(group_id, &name, &invitees).await.map(|_| ())
            }
            GroupOpKind::AddMember { peer_id, .. } => self.invite_to_group(&group_id, &peer_id).await,
            GroupOpKind::RemoveMember { peer_id } => self.remove_from_group(&group_id, &peer_id).await,
            GroupOpKind::PromoteAdmin { peer_id } => self.promote_to_admin(&group_id, &peer_id).await,
            GroupOpKind::DemoteAdmin { peer_id } => self.demote_from_admin(&group_id, &peer_id).await,
            GroupOpKind::Rename { new_name } => self.rename_group(&group_id, &new_name).await,
            GroupOpKind::RotateSenderKey { .. } => Err(MessengerError::GroupRefused("not a request".into())),
        };
        if let Err(e) = res {
            self.diag(format!("group operation request refused: {e:?}"));
        }
    }

    /// Requests whose effect is in the group now are done; requests older than a week are dropped.
    pub(crate) fn settle_group_requests(&self) {
        let now = self.now();
        let settled: Vec<(PendingGroupRequest, bool)> = {
            let mut st = self.st();
            let groups = &st.groups;
            let (done, rest): (Vec<_>, Vec<_>) = st.group_requests.pending.clone().into_iter().partition(|r| request_satisfied(groups.iter().find(|g| g.id == r.group_id), &r.kind));
            let (open, expired): (Vec<_>, Vec<_>) = rest.into_iter().partition(|r| now - r.created_at < GROUP_REQUEST_LIFETIME_SECS);
            st.group_requests.pending = open;
            done.into_iter().map(|r| (r, true)).chain(expired.into_iter().map(|r| (r, false))).collect()
        };
        for (r, done) in settled {
            let _ = self.0.events.try_send(MessengerEvent::GroupOpSettled { group_id: r.group_id, request_id: r.request_id, done });
        }
    }

    /// The ops of ours that a contested epoch took back (13.3) are signed again on top of the winner, where they still make
    /// sense (the same guards as a tap). Device 1 only: it is the one device that signs. A rotation is not repeated: its new
    /// chain id reached the members with the sender key.
    async fn reissue_undone(&self, id: &GroupId, undone: &[Vec<u8>]) {
        if self.local_device() != 1 {
            return;
        }
        let local = self.local_pid();
        for bytes in undone {
            let Some(op) = GroupOp::decode(bytes) else { continue };
            if op.operator_identity != local {
                continue;
            }
            let res = match &op.kind {
                GroupOpKind::AddMember { peer_id, .. } => self.invite_to_group(id, peer_id).await,
                GroupOpKind::RemoveMember { peer_id } => self.remove_from_group(id, peer_id).await,
                GroupOpKind::PromoteAdmin { peer_id } => self.promote_to_admin(id, peer_id).await,
                GroupOpKind::DemoteAdmin { peer_id } => self.demote_from_admin(id, peer_id).await,
                GroupOpKind::Rename { new_name } => self.rename_group(id, new_name).await,
                _ => continue,
            };
            self.diag(format!("{} taken back at a contested epoch, signed again: {}", op.kind.label(), if res.is_ok() { "yes" } else { "no" }));
        }
    }

    /// The admin resync (PROTOCOL 13.5): our snapshot of the group, signed, to every active member. A member that holds the
    /// group takes it when it outranks its own state (a higher epoch, or the lower digest at the same epoch) and we are an
    /// admin there; a member that does not hold the group gets the invitation again. Device 1 only.
    pub async fn resync_group(&self, group_id: &[u8]) -> Result<(), MessengerError> {
        let id = gid_of(group_id).ok_or(MessengerError::UnknownGroup)?;
        if self.local_device() != 1 {
            return Err(MessengerError::GroupRefused("a resync is sent from device 1".into()));
        }
        let local = self.local_pid();
        let snapshot = self.group(&id).ok_or(MessengerError::UnknownGroup)?;
        if snapshot.pending_invitation || snapshot.role_of(&local) != Some(GroupRole::Admin) || !snapshot.active_members().any(|m| m.peer_id == local) {
            return Err(MessengerError::GroupRefused("only an admin of a joined group can resync it".into()));
        }
        let b = GroupBootstrap::sign(&self.signer(), &snapshot, local, self.now_ms()).ok_or_else(|| MessengerError::Crypto("could not sign the snapshot".into()))?;
        for m in snapshot.active_members().filter(|m| m.peer_id != local) {
            self.broadcast_bootstrap(&b, &m.peer_id).await;
        }
        Ok(())
    }

    pub(crate) async fn create_group_with_id(&self, id: GroupId, name: &str, invitees: &[Vec<u8>]) -> Result<[u8; 16], MessengerError> {
        if !self.connected_after_redial().await {
            return Err(MessengerError::NoRelayReady);
        }
        let local = self.local_pid();
        let inv: Vec<PeerId> = invitees.iter().map(|b| pid(b)).collect::<Option<_>>().ok_or(MessengerError::BadIdentity)?;
        let trimmed = group::validate_create_group(name, &inv, &|p| self.is_contact(p)).map_err(|e| MessengerError::GroupRefused(format!("{e:?}")))?;
        let named: Vec<(PeerId, String)> = {
            let st = self.st();
            inv.iter().map(|p| (*p, st.contacts.get(p.as_slice()).map(|c| c.display_name.clone()).unwrap_or_default())).collect()
        };
        let kind = group::create_kind(&local, &trimmed, &named);
        // Version 3 (post-quantum signatures) when this device can sign it and every invitee can check it; otherwise version 2,
        // for good (PROTOCOL 13.10): a mixed group stays on the version every member understands.
        let pq = self.with_store(|s| s.pq_group_ready() && inv.iter().all(|p| s.pq_group_capable(p.as_slice()))).unwrap_or(false);
        let version = if pq { group::OP_VERSION_PQ } else { group::OP_VERSION };
        let op = GroupOp::sign_versioned(&self.signer(), version, id, 0, group::ZERO_PARENT_DIGEST, local, self.now_ms(), group::member_set_root(&[]), kind)
            .ok_or_else(|| MessengerError::Crypto("could not sign the Create".into()))?;
        let bytes = op.encoded().map_err(|e| MessengerError::GroupRefused(e.to_string()))?;
        let mut g = ChatGroup::create_from_create(&op, &bytes, self.now()).ok_or_else(|| MessengerError::GroupRefused("structural".into()))?;
        // The creator accepted by creating (:144-148).
        g.pending_invitation = false;
        let dist: [u8; 16] = rand_bytes();
        let skdm = self.0.store.lock().map_err(|_| MessengerError::Lock)?.sender_key_distribution_create(dist).map_err(|e| MessengerError::Crypto(e.to_string()))?;
        g.my_current_distribution_id = Some(dist);
        g.member_distribution_ids.insert(local, dist);
        if let Some(m) = g.members.iter_mut().find(|m| m.peer_id == local) {
            m.status = group::MemberStatus::Active;
        }
        if !self.persist() {
            return Err(MessengerError::PersistFailed);
        }
        self.st().groups.push(g);
        self.group_changed(id);
        self.mirror_group_op_to_siblings(&bytes).await;
        for p in &inv {
            self.broadcast_op(&bytes, p).await;
            self.broadcast_skdm(&id, &skdm, p).await;
        }
        self.group_changed(id);
        Ok(id)
    }

    /// `inviteToGroup` (:207): bootstrap to the newcomer first, then the op to every active member, then our chain.
    pub async fn invite_to_group(&self, group_id: &[u8], contact: &[u8]) -> Result<(), MessengerError> {
        let id = gid_of(group_id).ok_or(MessengerError::UnknownGroup)?;
        let invitee = pid(contact).ok_or(MessengerError::BadIdentity)?;
        let local = self.local_pid();
        {
            let st = self.st();
            let g = st.groups.iter().find(|g| g.id == id).ok_or(MessengerError::UnknownGroup)?;
            group::can_invite(g, &local, &invitee, st.contacts.contains_key(contact)).map_err(|e| MessengerError::GroupRefused(format!("{e:?}")))?;
        }
        // Someone who cannot read version 3 operations cannot join a group on version 3 (PROTOCOL 13.10).
        let on_pq = self.st().groups.iter().any(|g| g.id == id && g.pq);
        if on_pq && !self.with_store(|s| s.pq_group_capable(&invitee)).unwrap_or(false) {
            return Err(MessengerError::GroupRefused("this contact's app cannot join a group with post-quantum signatures yet".into()));
        }
        let name = self.st().contacts.get(contact).map(|c| c.display_name.clone()).unwrap_or_default();
        if self.local_device() != 1 {
            return self.forward_group_op(id, GroupOpKind::AddMember { peer_id: invitee, role: GroupRole::Member, display_name: name }).await;
        }
        let op = self.sign_next(&id, GroupOpKind::AddMember { peer_id: invitee, role: GroupRole::Member, display_name: name })?;
        let (out, sx) = self.apply_own(&id, &op)?;
        if !matches!(out, ApplyOutcome::Applied { .. }) {
            return Err(MessengerError::GroupRefused(format!("{out:?}")));
        }
        let bytes = op.encoded().map_err(|e| MessengerError::GroupRefused(e.to_string()))?;
        let snapshot = self.group(&id).ok_or(MessengerError::UnknownGroup)?;
        if let Some(b) = GroupBootstrap::sign(&self.signer(), &snapshot, local, self.now_ms()) {
            self.broadcast_bootstrap(&b, &invitee).await;
        }
        self.mirror_group_op_to_siblings(&bytes).await;
        for m in snapshot.active_members().filter(|m| m.peer_id != local) {
            self.broadcast_op(&bytes, &m.peer_id).await;
        }
        self.apply_post_mutation(&id, &sx).await;
        self.group_changed(id);
        Ok(())
    }

    /// Sign, apply and broadcast an op that changes members, name or roles (`removeFromGroup` :288, `renameGroup` :337,
    /// `signAndBroadcastRoleOp` :393). `refuse_text` is the system line shown when the apply rejects.
    async fn sign_apply_broadcast(&self, id: &GroupId, kind: GroupOpKind, refuse_text: &str) -> Result<(), MessengerError> {
        // Only device 1 signs group operations (13.9); another device asks it.
        if self.local_device() != 1 {
            return self.forward_group_op(*id, kind).await;
        }
        let local = self.local_pid();
        let op = self.sign_next(id, kind)?;
        let (out, sx) = self.apply_own(id, &op)?;
        match out {
            ApplyOutcome::Applied { .. } => {}
            ApplyOutcome::RejectedMalformed(reason) => {
                self.append_system(id, format!("{refuse_text}: {reason}."));
                self.group_changed(*id);
                return Err(MessengerError::GroupRefused(reason));
            }
            other => return Err(MessengerError::GroupRefused(format!("{other:?}"))),
        }
        let bytes = op.encoded().map_err(|e| MessengerError::GroupRefused(e.to_string()))?;
        let snapshot = self.group(id).ok_or(MessengerError::UnknownGroup)?;
        self.mirror_group_op_to_siblings(&bytes).await;
        for m in snapshot.active_members().filter(|m| m.peer_id != local) {
            self.broadcast_op(&bytes, &m.peer_id).await;
        }
        self.apply_post_mutation(id, &sx).await;
        self.group_changed(*id);
        Ok(())
    }

    fn guard_member_action(&self, group_id: &[u8], target: &[u8], action: group::MemberAction) -> Result<GroupId, MessengerError> {
        let id = gid_of(group_id).ok_or(MessengerError::UnknownGroup)?;
        let t = pid(target).ok_or(MessengerError::BadIdentity)?;
        let st = self.st();
        let g = st.groups.iter().find(|g| g.id == id).ok_or(MessengerError::UnknownGroup)?;
        group::can_act_on_member(g, &self.local_pid(), &t, action).map_err(|e| MessengerError::GroupRefused(format!("{e:?}")))?;
        Ok(id)
    }

    pub async fn remove_from_group(&self, group_id: &[u8], member: &[u8]) -> Result<(), MessengerError> {
        let id = self.guard_member_action(group_id, member, group::MemberAction::Remove)?;
        let t = pid(member).ok_or(MessengerError::BadIdentity)?;
        self.sign_apply_broadcast(&id, GroupOpKind::RemoveMember { peer_id: t }, "Couldn't remove this member").await
    }

    pub async fn promote_to_admin(&self, group_id: &[u8], member: &[u8]) -> Result<(), MessengerError> {
        let id = self.guard_member_action(group_id, member, group::MemberAction::Promote)?;
        let t = pid(member).ok_or(MessengerError::BadIdentity)?;
        self.sign_apply_broadcast(&id, GroupOpKind::PromoteAdmin { peer_id: t }, "Couldn't change this member's role").await
    }

    pub async fn demote_from_admin(&self, group_id: &[u8], member: &[u8]) -> Result<(), MessengerError> {
        let id = self.guard_member_action(group_id, member, group::MemberAction::Demote)?;
        let t = pid(member).ok_or(MessengerError::BadIdentity)?;
        self.sign_apply_broadcast(&id, GroupOpKind::DemoteAdmin { peer_id: t }, "Couldn't change this member's role").await
    }

    pub async fn rename_group(&self, group_id: &[u8], new_name: &str) -> Result<(), MessengerError> {
        let id = gid_of(group_id).ok_or(MessengerError::UnknownGroup)?;
        let trimmed = {
            let st = self.st();
            let g = st.groups.iter().find(|g| g.id == id).ok_or(MessengerError::UnknownGroup)?;
            group::can_rename(g, &self.local_pid(), new_name).map_err(|e| MessengerError::GroupRefused(format!("{e:?}")))?
        };
        self.sign_apply_broadcast(&id, GroupOpKind::Rename { new_name: trimmed }, "Couldn't rename this group").await
    }

    // ───── outbound: accept, decline, leave, rotate ────────────────────

    /// `acceptGroupInvitation` (:449): clear the flag, mint our chain, send it to every active member. Our other devices
    /// join too, each with a chain of its own (`accountSync` `0x07`, PROTOCOL 13.9).
    pub async fn accept_group_invitation(&self, group_id: &[u8]) -> Result<(), MessengerError> {
        self.accept_group_invitation_with(group_id, true).await
    }

    pub(crate) async fn accept_group_invitation_with(&self, group_id: &[u8], sync_to_siblings: bool) -> Result<(), MessengerError> {
        let id = gid_of(group_id).ok_or(MessengerError::UnknownGroup)?;
        let local = self.local_pid();
        let dist: [u8; 16] = rand_bytes();
        let recipients = {
            let mut st = self.st();
            let g = st.groups.iter_mut().find(|g| g.id == id).ok_or(MessengerError::UnknownGroup)?;
            g.accept_invitation(&local, dist).ok_or_else(|| MessengerError::GroupRefused("not a pending invitation".into()))?
        };
        let skdm = self.make_skdm(dist).ok_or(MessengerError::PersistFailed)?;
        for p in recipients {
            self.broadcast_skdm(&id, &skdm, &p).await;
        }
        if sync_to_siblings {
            self.send_account_sync(AccountChange::GroupDecision { group_id: id, decision: GROUP_ACCEPTED }).await;
        }
        self.group_changed(id);
        Ok(())
    }

    /// `declineGroupInvitation` (:478): the group is dropped locally, nothing is sent to the group. This part is local and
    /// synchronous; [`Messenger::decline_group_invitation_synced`] also tells our other devices.
    pub fn decline_group_invitation(&self, group_id: &[u8]) -> Result<(), MessengerError> {
        let id = gid_of(group_id).ok_or(MessengerError::UnknownGroup)?;
        {
            let mut st = self.st();
            let i = st.groups.iter().position(|g| g.id == id).ok_or(MessengerError::UnknownGroup)?;
            if !group::can_decline_invitation(&st.groups[i]) {
                return Err(MessengerError::GroupRefused("not a pending invitation".into()));
            }
            st.groups.remove(i);
        }
        self.forget_scope(&id);
        let _ = self.0.events.try_send(MessengerEvent::GroupRemoved { group_id: id });
        self.changed();
        Ok(())
    }

    /// Decline and tell our other devices (`accountSync` `0x07`).
    pub async fn decline_group_invitation_synced(&self, group_id: &[u8]) -> Result<(), MessengerError> {
        self.decline_group_invitation(group_id)?;
        if let Some(id) = gid_of(group_id) {
            self.send_account_sync(AccountChange::GroupDecision { group_id: id, decision: GROUP_DECLINED }).await;
        }
        Ok(())
    }

    /// What the host sends to the other devices after [`Messenger::decline_group_invitation`] (the synchronous host call).
    pub async fn sync_group_declined(&self, group_id: &[u8]) {
        if let Some(id) = gid_of(group_id) {
            self.send_account_sync(AccountChange::GroupDecision { group_id: id, decision: GROUP_DECLINED }).await;
        }
    }

    /// `leaveGroup` (:568): rotate our chain once (best effort), then drop the group locally. Peers still list us until
    /// an admin removes us; that cannot be enforced at the other end.
    pub async fn leave_group(&self, group_id: &[u8]) -> Result<(), MessengerError> {
        self.leave_group_with(group_id, true).await
    }

    pub(crate) async fn leave_group_with(&self, group_id: &[u8], sync_to_siblings: bool) -> Result<(), MessengerError> {
        let id = gid_of(group_id).ok_or(MessengerError::UnknownGroup)?;
        let has_chain = self.st().groups.iter().find(|g| g.id == id).ok_or(MessengerError::UnknownGroup)?.my_current_distribution_id.is_some();
        if sync_to_siblings {
            self.send_account_sync(AccountChange::GroupDecision { group_id: id, decision: GROUP_LEFT }).await;
        }
        if has_chain {
            self.rotate_group_chain(&id).await;
        }
        self.st().groups.retain(|g| g.id != id);
        self.forget_scope(&id);
        let _ = self.0.events.try_send(MessengerEvent::GroupRemoved { group_id: id });
        self.changed();
        Ok(())
    }

    /// The log, ledger entries and open transfers of a scope go with the chat (`forgetActionLedger`).
    pub(crate) fn forget_scope(&self, scope: &[u8]) {
        let mut st = self.st();
        st.logs.remove(scope);
        st.ledger.remove_scope(scope);
    }

    /// `rotateMyGroupChain` (:1414): a new chain id, a signed RotateSenderKey op and the new SKDM to every member.
    pub async fn rotate_group_chain(&self, group_id: &[u8]) {
        if let Some(id) = gid_of(group_id) {
            self.rotate_group_chain_with(&id, true).await;
        }
    }

    /// `signed == false`: no operation, the new chain id travels with its SKDM only (see `apply_post_mutation`).
    pub(crate) async fn rotate_group_chain_with(&self, id: &GroupId, signed: bool) {
        let id = *id;
        let local = self.local_pid();
        // A linked device rotates its own chain without a signed operation: the operation chain has one writer per account
        // for this (13.9), so two devices of one account cannot fork it (:1432).
        let device = self.local_device();
        let signed = signed && device == 1;
        if !self.st().groups.iter().find(|g| g.id == id).is_some_and(|g| g.can_rotate_own_chain(&local)) {
            return;
        }
        let new_dist: [u8; 16] = rand_bytes();
        let Some(skdm) = self.0.store.lock().ok().and_then(|mut s| s.sender_key_distribution_create(new_dist).ok()) else { return };
        let op = if signed {
            let Ok(op) = self.sign_next(&id, GroupOpKind::RotateSenderKey { new_distribution_id: new_dist }) else { return };
            let Ok((ApplyOutcome::Applied { .. }, _)) = self.apply_own(&id, &op) else { return };
            Some(op)
        } else {
            None
        };
        let now = self.now();
        let recipients = {
            let mut st = self.st();
            let Some(g) = st.groups.iter_mut().find(|g| g.id == id) else { return };
            g.record_own_rotation(&local, new_dist, now, device)
        };
        let _ = self.persist();
        let bytes = match &op {
            Some(op) => match op.encoded() {
                Ok(b) => Some(b),
                Err(_) => return,
            },
            None => None,
        };
        if let Some(b) = &bytes {
            self.mirror_group_op_to_siblings(b).await;
        }
        for p in recipients {
            if let Some(b) = &bytes {
                self.broadcast_op(b, &p).await;
            }
            self.broadcast_skdm(&id, &skdm, &p).await;
        }
        self.group_changed(id);
    }

    /// `resendMyKeys` (:1498): the current chain again to everyone, without a new chain.
    pub async fn resend_group_keys(&self, group_id: &[u8]) -> Result<(), MessengerError> {
        let id = gid_of(group_id).ok_or(MessengerError::UnknownGroup)?;
        let local = self.local_pid();
        let (dist, recipients) = {
            let mut st = self.st();
            let g = st.groups.iter_mut().find(|g| g.id == id).ok_or(MessengerError::UnknownGroup)?;
            if g.pending_invitation {
                return Err(MessengerError::GroupRefused("pending invitation".into()));
            }
            let dist = g.my_current_distribution_id.ok_or_else(|| MessengerError::GroupRefused("no chain".into()))?;
            g.my_skdm_recipients.clear();
            (dist, g.active_members().map(|m| m.peer_id).filter(|p| *p != local).collect::<Vec<_>>())
        };
        let skdm = self.make_skdm(dist).ok_or(MessengerError::PersistFailed)?;
        for p in recipients {
            self.broadcast_skdm(&id, &skdm, &p).await;
        }
        Ok(())
    }

    // ───── outbound: messages ──────────────────────────────────────────

    /// `sendGroupMessage` (:594). `reply_to` is the `group_ref` or the 1:1 reference of the quoted row; a reply rides
    /// the action tag (kind 0x11), a plain text kind 0x06.
    pub async fn send_group_text(&self, group_id: &[u8], text: &str, reply_to: Option<[u8; 16]>) -> Result<GroupSend, MessengerError> {
        let trimmed = crate::card::swift_trim(text).to_string();
        if trimmed.is_empty() {
            return Err(MessengerError::Empty);
        }
        let id = gid_of(group_id).ok_or(MessengerError::UnknownGroup)?;
        let (kind, plaintext) = match reply_to {
            Some(target) => {
                let p = encode_group_plaintext(&MessageAction::Reply { target, text: trimmed.clone() }, actions::stamp_ms(self.now()))
                    .map_err(|_| MessengerError::ActionRefused)?;
                (InnerKind::GroupAction, p)
            }
            None => (InnerKind::GroupChat, trimmed.as_bytes().to_vec()),
        };
        self.fan_out_group_payload(&id, kind, &plaintext, Some((trimmed, reply_to.map(|t| t.to_vec())))).await
    }

    /// `sendGroupAction` (:635): an edit, delete or reaction to the group. The caller applies the local effect after
    /// this succeeds ([`Messenger::send_edit`] and the others do).
    pub(crate) async fn send_group_action(&self, id: &GroupId, action: &MessageAction, sent_at_ms: u64) -> Result<GroupSend, MessengerError> {
        let plaintext = encode_group_plaintext(action, sent_at_ms).map_err(|_| MessengerError::ActionRefused)?;
        self.fan_out_group_payload(id, InnerKind::GroupAction, &plaintext, None).await
    }

    /// Gates every group send shares (:652-667), the rotation gate, the chain.
    pub(crate) async fn group_send_gates(&self, id: &GroupId) -> Result<[u8; 16], MessengerError> {
        let local = self.local_pid();
        {
            let st = self.st();
            let g = st.groups.iter().find(|g| &g.id == id).ok_or(MessengerError::UnknownGroup)?;
            if !g.active_members().any(|m| m.peer_id == local) {
                drop(st);
                self.append_system(id, "You are no longer a member of this group.".into());
                return Err(MessengerError::GroupRefused("not a member".into()));
            }
            if g.pending_invitation {
                return Err(MessengerError::GroupRefused("invitation pending".into()));
            }
        }
        if self.st().groups.iter().find(|g| &g.id == id).is_some_and(|g| g.should_rotate_before_send(self.now())) {
            self.rotate_group_chain(id).await;
        }
        // After a restore, an import or a link this device has no chain of its own (`groupNeedsFreshChain`): make one now when
        // a member can be reached, as `renewGroupChainAfterRestore` does for the held messages of the iOS app.
        self.renew_group_chain_after_restore(id).await;
        let dist = self.st().groups.iter().find(|g| &g.id == id).and_then(|g| g.my_current_distribution_id);
        match dist {
            Some(d) => Ok(d),
            None => {
                self.append_system(id, "Group encryption isn't ready yet, waiting for keys to arrive from other members.".into());
                Err(MessengerError::GroupRefused("no own chain".into()))
            }
        }
    }

    /// True while we are an active member without a current chain of our own (`groupNeedsFreshChain`, :1383).
    pub fn group_needs_fresh_chain(&self, group_id: &[u8]) -> bool {
        let local = self.local_pid();
        self.st().groups.iter().find(|g| g.id.as_slice() == group_id).is_some_and(|g| !g.pending_invitation && g.my_current_distribution_id.is_none() && g.active_members().any(|m| m.peer_id == local))
    }

    /// `renewGroupChainAfterRestore` (:1397): a NEW chain (new distribution id, a signed rotate operation on device 1) and its
    /// distribution, but only when at least one member has a pairwise session to carry it. True when a chain exists afterwards.
    pub async fn renew_group_chain_after_restore(&self, id: &GroupId) -> bool {
        if !self.group_needs_fresh_chain(id) {
            return self.st().groups.iter().find(|g| &g.id == id).is_some_and(|g| g.my_current_distribution_id.is_some());
        }
        let local = self.local_pid();
        let reachable = {
            let st = self.st();
            st.groups.iter().find(|g| &g.id == id).is_some_and(|g| g.active_members().any(|m| m.peer_id != local && st.contacts.get(m.peer_id.as_slice()).is_some_and(|c| c.session_established)))
        };
        if !reachable {
            return false;
        }
        self.rotate_group_chain(id).await;
        self.st().groups.iter().find(|g| &g.id == id).is_some_and(|g| g.my_current_distribution_id.is_some())
    }

    /// The pairwise legs of one sender key ciphertext: one sealed message per active member except us, each its own
    /// message id and token, all sharing `group_message_id` (:687-775). Returns the legs and the members left out.
    pub(crate) fn prepare_group_legs(&self, id: &GroupId, inner: &[u8], extra: &Extra) -> (Vec<Leg>, Vec<Vec<u8>>) {
        let local = self.local_pid();
        let recipients: Vec<PeerId> = self.st().groups.iter().find(|g| &g.id == id).map(|g| g.active_members().map(|m| m.peer_id).filter(|p| *p != local).collect()).unwrap_or_default();
        let mut legs = Vec::new();
        let mut skipped = Vec::new();
        for r in recipients {
            if !self.contact(&r).is_some_and(|c| !c.blocked) {
                skipped.push(r.to_vec());
                continue;
            }
            let Some(tok) = self.mint(&r) else {
                skipped.push(r.to_vec());
                continue;
            };
            let mid: MessageId = rand_bytes();
            match self.prepare_leg(&r, mid, inner, extra, tok) {
                Ok(leg) => {
                    // The leg waits for its jitter before it ships: it takes its turn then, not now, so a text sent meanwhile
                    // does not wait for it (and does not overtake a token that is still in the line).
                    self.0.ship.released(&(r.to_vec(), 1), leg.tok.index);
                    legs.push(leg)
                }
                Err(_) => skipped.push(r.to_vec()),
            }
        }
        (legs, skipped)
    }

    /// Write the legs to the relays, each after its own random delay (the fan out timing jitter, :703-712).
    ///
    /// `inner` goes, unchanged, to the other devices of each member too (companions: the sender key ciphertext is the same for
    /// every device, :746). `best_effort` (file chunks): only to a device whose channel is ready, nothing is kept for later.
    pub(crate) fn ship_legs_jittered(&self, legs: Vec<Leg>, inner: Vec<u8>, best_effort: bool) {
        let cap = self.st().jitter_cap;
        let inner = Arc::new(inner);
        for leg in legs {
            let m = self.clone();
            let inner = inner.clone();
            let delay = if cap.is_zero() { Duration::ZERO } else { Duration::from_secs_f64(f64::from(u32::from_le_bytes(rand_bytes())) / f64::from(u32::MAX) * cap.as_secs_f64()) };
            tokio::spawn(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let mut leg = leg;
                // The token of a leg is minted when the leg is ready, up to the jitter cap (25 s) before it ships. A text to the
                // same member that went out meanwhile used a higher token, and the relay drops a lower one without an answer.
                // So the leg gets a fresh token now, right before it ships. The old index goes back if nothing was minted after
                // it, else it stays unused (a gap in the chain is fine, the relay walks forward).
                m.rollback(&leg.peer, leg.tok.index);
                match m.mint(&leg.peer) {
                    // The index is spent before the frame leaves: save it first, like every other send.
                    Some(fresh) if m.persist() => {
                        leg.tok = fresh;
                        m.ship_leg(&leg).await;
                    }
                    Some(fresh) => {
                        m.rollback(&leg.peer, fresh.index);
                        m.diag("group leg not sent: session persist failed, it stays in the outbox");
                    }
                    // No chain left: the outbox walk retries it when one is back.
                    None => m.diag("group leg not sent: no delivery token, it stays in the outbox"),
                }
                for d in m.devices_of(&leg.peer).into_iter().filter(|d| *d != 1) {
                    if best_effort {
                        m.send_chunk_to_device(&leg.peer, d, &inner, leg.id).await;
                    } else {
                        m.send_to_device(&leg.peer, d, &inner, leg.id, leg.ttl, true).await;
                    }
                }
            });
        }
    }

    /// `fanOutGroupPayload` (:642). `row`: the text (and reply target) of the own row to append; `None` for actions.
    async fn fan_out_group_payload(&self, id: &GroupId, kind: InnerKind, plaintext: &[u8], row: Option<(String, Option<Vec<u8>>)>) -> Result<GroupSend, MessengerError> {
        let dist = self.group_send_gates(id).await?;
        let local = self.local_pid();
        // The chain head rides inside the ciphertext. Read right before encrypting with no await in between, after the
        // gates (a rotation there signs an operation and moves the epoch). The transcript for our own other devices below
        // is built from `plaintext`, which has no head.
        let headed = {
            let st = self.st();
            let g = st.groups.iter().find(|g| &g.id == id).ok_or(MessengerError::UnknownGroup)?;
            group::wrap_head(g.current_epoch, &g.last_op_digest, plaintext)
        };
        let ciphertext = self
            .0
            .store
            .lock()
            .map_err(|_| MessengerError::Lock)?
            .group_encrypt(dist, &headed)
            .map_err(|e| {
                self.append_system(id, "Couldn't encrypt this message. Try sending it again.".into());
                MessengerError::Crypto(e.to_string())
            })?;
        // The chain advanced: save it before anything is derived from it (:683).
        if !self.persist() {
            return Err(MessengerError::PersistFailed);
        }
        let inner = {
            let mut v = vec![kind.byte()];
            v.extend_from_slice(&join_group_body(id, &ciphertext));
            v
        };
        let gmid: [u8; 16] = rand_bytes();
        let extra = Extra { group_message_id: Some(gmid.to_vec()), ..Extra::default() };
        let (legs, skipped) = self.prepare_group_legs(id, &inner, &extra);
        let ids: Vec<MessageId> = legs.iter().map(|l| l.id).collect();
        self.persist_or_fail(&ids)?;
        let reference_id = group_reference_id(id, &local, &ciphertext);
        let now = self.now();
        let mut row_id = None;
        if let Some((text, reply_to)) = row {
            let r = Row {
                id: self.new_row_id(),
                side: Side::Me,
                kind: RowKind::Text,
                text,
                timestamp: now,
                reply_to,
                group_message_id: Some(gmid.to_vec()),
                ref_id: Some(reference_id.to_vec()),
                ..Row::default()
            };
            row_id = Some(r.id.clone());
            self.st().logs.entry(id.to_vec()).or_default().rows.push(r);
        }
        if let Some(g) = self.st().groups.iter_mut().find(|g| &g.id == id) {
            g.sent_since_rotation = g.sent_since_rotation.wrapping_add(1);
        }
        if !skipped.is_empty() {
            self.append_system(id, format!("Sent to {}/{} members. Some members haven't sent their keys yet.", legs.len(), legs.len() + skipped.len()));
        }
        self.ship_legs_jittered(legs, inner, false);
        // Our other devices show the same message: the plaintext, not the sender key ciphertext (they hold no chain of this
        // device and need none) (:815).
        if let Some(t) = crate::envelope::group_transcript_inner(kind, plaintext) {
            self.send_transcripts(id, reference_id, now, &t, true).await;
        }
        self.changed();
        Ok(GroupSend { group_message_id: gmid, reference_id, row_id, skipped })
    }

    /// `markGroupRead` (:503): one read receipt per member who wrote to us, citing the newest of their pairwise message ids.
    pub async fn mark_group_read(&self, group_id: &[u8]) {
        let Some(id) = gid_of(group_id) else { return };
        // Our other devices learn what was read whatever the receipts setting says (:503, `sendReadSync`).
        self.send_read_sync(&id, None).await;
        let mut highest: HashMap<Vec<u8>, (Vec<u8>, f64)> = HashMap::new();
        {
            let st = self.st();
            if let Some(log) = st.logs.get(id.as_slice()) {
                for r in log.rows.iter().filter(|r| r.side == Side::Peer && r.kind != RowKind::System) {
                    let (Some(sender), Some(mid)) = (&r.sender_peer_id, &r.message_id) else { continue };
                    if highest.get(sender).is_some_and(|(_, t)| r.timestamp <= *t) {
                        continue;
                    }
                    highest.insert(sender.clone(), (mid.clone(), r.timestamp));
                }
            }
        }
        for (sender, (mid, _)) in highest {
            self.emit_read_receipt(&sender, &mid).await;
        }
    }

    // ───── inbound ─────────────────────────────────────────────────────

    /// The post-quantum half of a version 3 group object, checked before anything else is done with it (PROTOCOL 11.12): both
    /// signatures verify and the device key is the one the operator's attestation names for device 1. A version 2 object passes
    /// (whether its group may take it is the group's rule). What we cannot check yet (no certificate or attestation of the
    /// operator) is dropped like a forgery: a member that missed it is healed by the next snapshot.
    fn group_pq_ok(&self, operator: &[u8], kind: u8, prefix: Option<Vec<u8>>, version: u8, block: Option<&[u8]>, what: &str) -> bool {
        use pizzini_crypto_core::PqGroupVerdict;
        if version != group::OP_VERSION_PQ {
            return true;
        }
        let (Some(prefix), Some(block)) = (prefix, block) else {
            self.diag(format!("{what}: version 3 without its post-quantum block dropped"));
            return false;
        };
        match self.with_store(|s| s.pq_verify_group(operator, kind, &prefix, block)) {
            Some(PqGroupVerdict::Valid) => true,
            Some(PqGroupVerdict::NeedMaterial) => {
                self.diag(format!("{what}: no certificate or attestation of its operator to check the post-quantum signature, dropped"));
                false
            }
            _ => {
                self.diag(format!("{what}: post-quantum signature invalid, dropped"));
                false
            }
        }
    }

    /// `handleGroupOp` (:1555).
    pub(super) async fn handle_group_op(&self, sender: &[u8], payload: &[u8]) {
        let Some(op) = GroupOp::decode(payload) else {
            self.diag("groupOp: malformed signed bytes");
            return;
        };
        if !self.group_pq_ok(&op.operator_identity, pizzini_crypto_core::pq_list::GROUP_KIND_OP, op.encoded_prefix().ok(), op.version, op.pq.as_deref(), "groupOp") {
            return;
        }
        let (Some(sender_p), local) = (pid(sender), self.local_pid()) else { return };
        if matches!(op.kind, GroupOpKind::Create { .. }) {
            let (contact, exists) = {
                let st = self.st();
                (st.contacts.contains_key(op.operator_identity.as_slice()), st.groups.iter().any(|g| g.id == op.group_id))
            };
            match group::evaluate_incoming_create(&op, &sender_p, &local, contact, exists, self.now()) {
                IncomingCreate::Drop(why) => self.diag(format!("groupOp Create dropped: {why:?}")),
                // A group made on another device of OUR account: joined at once, this device makes a chain of its own and
                // sends it to the members (`adoptGroupCreatedOnSibling`, :2008).
                IncomingCreate::AdoptOnSibling(g) => {
                    let gid = g.id;
                    self.st().groups.push(*g);
                    let local = self.local_pid();
                    let dist: [u8; 16] = rand_bytes();
                    let recipients = self.st().groups.iter_mut().find(|x| x.id == gid).and_then(|x| x.enrol_own_chain(&local, dist));
                    if let (Some(recipients), Some(skdm)) = (recipients, self.make_skdm(dist)) {
                        for p in recipients {
                            self.broadcast_skdm(&gid, &skdm, &p).await;
                        }
                    }
                    self.diag("group created on another device of this account");
                    self.group_changed(gid);
                }
                IncomingCreate::Invitation(g) => {
                    let gid = g.id;
                    self.st().groups.push(*g);
                    let _ = self.0.events.try_send(MessengerEvent::GroupInvitation { group_id: gid, operator: op.operator_identity.to_vec() });
                    self.group_changed(gid);
                }
            }
            return;
        }
        if !self.st().groups.iter().any(|g| g.id == op.group_id) {
            // The bootstrap that sets the group up may come after the op; it already contains the op's effect (:1634-1646).
            self.diag("groupOp dropped: no local group");
            return;
        }
        let mut sx = ApplySideEffects::new(Some(local), self.local_device());
        let outcome = {
            let mut st = self.st();
            let Some(g) = st.groups.iter_mut().find(|g| g.id == op.group_id) else { return };
            g.apply_with(&op, &mut sx)
        };
        match outcome {
            ApplyOutcome::Applied { .. } => {
                self.apply_post_mutation(&op.group_id, &sx).await;
                if let Some(epoch) = sx.reorg_epoch {
                    self.diag(format!("group fork decided at epoch {epoch}: {} op(s) taken back", sx.undone_ops.len()));
                    self.reissue_undone(&op.group_id, &sx.undone_ops).await;
                }
            }
            ApplyOutcome::Queued { .. } | ApplyOutcome::RejectedDuplicate => {}
            ApplyOutcome::RejectedLostFork { epoch } => self.diag(format!("groupOp lost the fork at epoch {epoch}")),
            ApplyOutcome::RejectedEquivocation { .. } => {
                self.append_system(&op.group_id, "Group integrity warning: someone signed two different versions of the same group action.".into())
            }
            ApplyOutcome::RejectedMemberSetMismatch { .. } => self.append_system(
                &op.group_id,
                "Group integrity warning: a group action's member list didn't match what this device has. The action was rejected.".into(),
            ),
            ApplyOutcome::RejectedPreJoinHistory { .. } => {
                self.append_system(&op.group_id, "Couldn't verify group history from before you joined this group. The action was ignored.".into())
            }
            ApplyOutcome::RejectedSignature | ApplyOutcome::RejectedAuthorization | ApplyOutcome::RejectedMalformed(_) => {
                self.diag(format!("groupOp rejected: {outcome:?}"))
            }
        }
        self.settle_group_requests();
        self.group_changed(op.group_id);
    }

    /// A snapshot of a group we hold (PROTOCOL 13.5, resync): taken only from an admin we know, and only when it outranks our
    /// state; what an applied op would do afterwards (warnings, rotation, clearing our chain) is done the same way.
    async fn handle_group_resync(&self, sender: &PeerId, payload: &[u8], gid: GroupId) {
        let local = self.local_pid();
        let verdict = {
            let mut st = self.st();
            let state = &mut *st;
            let (contacts, groups) = (&state.contacts, &mut state.groups);
            match groups.iter_mut().find(|g| g.id == gid) {
                Some(g) => group::evaluate_incoming_resync(payload, sender, &local, &|p| contacts.contains_key(p.as_slice()), g),
                None => return,
            }
        };
        match verdict {
            Err(why) => self.diag(format!("resync dropped: {why:?}")),
            Ok(sx) => {
                self.apply_post_mutation(&gid, &sx).await;
                self.append_system(&gid, "An admin resynchronised this group.".into());
                let _ = self.0.events.try_send(MessengerEvent::GroupResynced { group_id: gid, from: sender.to_vec() });
                self.settle_group_requests();
                self.group_changed(gid);
            }
        }
    }

    /// `handleGroupBootstrap` (:1750).
    pub(super) async fn handle_group_bootstrap(&self, sender: &[u8], payload: &[u8]) {
        let Some(sender_p) = pid(sender) else { return };
        let local = self.local_pid();
        if let Some(b) = group::decode_group_body(payload).and_then(|(_, bytes)| GroupBootstrap::decode(&bytes)) {
            if !self.group_pq_ok(&b.operator_identity, pizzini_crypto_core::pq_list::GROUP_KIND_BOOTSTRAP, b.encoded_prefix().ok(), b.version, b.pq.as_deref(), "bootstrap") {
                return;
            }
        }
        if let Some((gid, _)) = group::decode_group_body(payload) {
            if self.st().groups.iter().any(|g| g.id == gid) {
                self.handle_group_resync(&sender_p, payload, gid).await;
                return;
            }
        }
        let verdict = {
            let st = self.st();
            group::evaluate_incoming_bootstrap(payload, &sender_p, &local, &|p| st.contacts.contains_key(p.as_slice()), &|g| st.groups.iter().any(|x| &x.id == g), self.now())
        };
        match verdict {
            Err(why) => self.diag(format!("bootstrap dropped: {why:?}")),
            Ok(g) => {
                let gid = g.id;
                self.st().groups.push(g);
                let _ = self.0.events.try_send(MessengerEvent::GroupInvitation { group_id: gid, operator: sender.to_vec() });
                self.group_changed(gid);
            }
        }
    }

    /// `handleGroupKeyDistribution` (:1884).
    pub(super) async fn handle_group_skdm(&self, sender: &[u8], payload: &[u8]) {
        let Some(sender_p) = pid(sender) else { return };
        let verdict = group::evaluate_incoming_skdm(payload, &sender_p, &self.st().groups);
        let (idx, gid, skdm) = match verdict {
            Ok(v) => v,
            Err(why) => {
                self.diag(format!("SKDM dropped: {why:?}"));
                return;
            }
        };
        // The chain of the sending DEVICE (13.9): libsignal keys a received chain by (identity, device). The envelope's device
        // was proven by the key the sender's signed list names, so only a listed device gets here.
        let device = self.st().dev.rx_device;
        // Checked before libsignal sees the message: installing would add a chain under an id that another group holds.
        if let Some(dist) = pizzini_crypto_core::sender_key_distribution_id(&skdm) {
            if group::distribution_id_collides_across_groups(&self.st().groups, &gid, &sender_p, &dist) {
                self.diag(format!("SKDM rejected: {:?}", group::SkdmDrop::DistIdBoundElsewhere));
                return;
            }
        }
        let sender_ref = pizzini_crypto_core::peer_ref(sender, device);
        let dist = match self.0.store.lock().map(|mut s| s.sender_key_distribution_process(&sender_ref, &skdm)) {
            Ok(Ok(d)) => d,
            _ => {
                self.diag("SKDM install failed");
                return;
            }
        };
        let _ = self.persist();
        let installed = {
            let mut st = self.st();
            // The group list may have changed while libsignal worked; find it again.
            match st.groups.iter().position(|g| g.id == gid) {
                Some(i) if i == idx || st.groups[i].id == gid => group::install_incoming_skdm(&mut st.groups, i, &sender_p, device, dist),
                _ => return,
            }
        };
        if let Err(why) = installed {
            self.diag(format!("SKDM rejected: {why:?}"));
            return;
        }
        // Reciprocal exchange (HIGH-2): the sender gets our chain too.
        self.apply_post_mutation(&gid, &ApplySideEffects::new(Some(self.local_pid()), self.local_device())).await;
        // A device other than 1 of the sender announced a chain: it has none of ours yet, whatever we sent to the member
        // before it existed (`ensureMySKDMReachesDevice`, :1982). Once per device and chain.
        if device != 1 {
            self.ensure_my_skdm_reaches_device(&gid, &sender_p, device).await;
        }
        self.group_changed(gid);
    }

    /// Our current chain to ONE device of a member (:1982).
    async fn ensure_my_skdm_reaches_device(&self, id: &GroupId, peer: &PeerId, device: u8) {
        let Some(ttl) = self.contact(peer).map(|c| c.ttl_seconds) else { return };
        let dist = self.st().groups.iter_mut().find(|g| &g.id == id).and_then(|g| g.note_chain_sent_to_device(peer, device));
        let Some(dist) = dist else { return };
        let Some(skdm) = self.make_skdm(dist) else { return };
        let mut inner = vec![InnerKind::GroupKeyDistribution.byte()];
        inner.extend_from_slice(&join_group_body(id, &skdm));
        self.send_to_device(peer, device, &inner, rand_bytes(), ttl, true).await;
    }

    /// The shared receive ladder of kinds 0x06, 0x11 and 0x0A (`receiveGroupSenderKeyPayload` :2074): the gates, then
    /// decrypt. `None`: dropped, or not shown because the invitation is pending (then it is dropped before the decryption).
    pub(super) fn receive_group_ciphertext(&self, sender: &[u8], payload: &[u8], label: &str) -> Option<(GroupId, Vec<u8>, Vec<u8>)> {
        let sender_p = pid(sender)?;
        let verdict = group::evaluate_incoming_group_message(payload, &sender_p, &self.st().groups);
        let (idx, show) = match verdict {
            Ok(v) => v,
            Err(why) => {
                self.diag(format!("{label} dropped: {why:?}"));
                return None;
            }
        };
        // Nothing is shown before the user joins, so nothing is decrypted either: the decryption would advance the chain and
        // rewrite the session for every message of a contact who invited us, without a bound. The chain does not have to be
        // kept in step meanwhile: an honest chain carries at most 255 + 1024 messages (the rotation gate and the longest
        // file), and the first decryption after the acceptance winds forward by itself, far below the limit of the sender
        // key implementation. The key distribution is installed on its own path, whatever the invitation says.
        if !show {
            return None;
        }
        let (gid, ciphertext) = group::decode_group_body(payload)?;
        let _ = idx;
        let sender_ref = pizzini_crypto_core::peer_ref(sender, self.st().dev.rx_device);
        #[cfg(feature = "loopback-transport")]
        GROUP_DECRYPT_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let plaintext = match self.0.store.lock().ok()?.group_decrypt(&sender_ref, &ciphertext) {
            Ok(p) => p,
            Err(_) => {
                self.append_system(&gid, "A message from a member couldn't be decrypted. Their keys may not have arrived yet.".into());
                return None;
            }
        };
        let _ = self.persist();
        Some((gid, ciphertext, plaintext))
    }

    /// Take the chain head off a decrypted group text or action, compare it with our chain and warn when a member keeps
    /// sending a head that disagrees with it. `None`: no usable head, the message is dropped (the head is mandatory).
    fn take_group_head(&self, gid: &GroupId, sender: &[u8], pt: Vec<u8>, label: &str) -> Option<Vec<u8>> {
        let (head, rest) = match group::split_head(&pt) {
            Ok(v) => v,
            Err(e) => {
                self.diag(format!("{label} dropped: no chain head ({e:?})"));
                return None;
            }
        };
        let sender_p = pid(sender)?;
        let warn = {
            let mut st = self.st();
            let g = st.groups.iter_mut().find(|g| &g.id == gid)?;
            let verdict = group::head_verdict(g, head.epoch, &head.last_op_digest);
            let ours = (g.current_epoch, g.last_op_digest);
            g.head_records.observe(&sender_p, verdict, &head, ours)
        };
        if warn {
            let name = self.member_display_name(gid, &sender_p);
            self.append_system(gid, format!("Group integrity warning: {name} sees a different version of this group than this device. An admin can resynchronise the group."));
        }
        Some(rest.to_vec())
    }

    /// `handleGroupChat` (:2037).
    pub(super) fn handle_group_chat(&self, sender: &[u8], payload: &[u8], pairwise_mid: MessageId) {
        let Some((gid, ct, pt)) = self.receive_group_ciphertext(sender, payload, "groupChat") else { return };
        let Some(pt) = self.take_group_head(&gid, sender, pt, "groupChat") else { return };
        let text = crate::envelope::foundation_utf8(&pt).map(|t| crate::text_clean::clean_text(&t)).unwrap_or_else(|| format!("<{} non-utf8 bytes>", pt.len()));
        self.append_received_group_text(&gid, sender, text, &ct, pairwise_mid, None);
    }

    /// `handleGroupAction` (:2053).
    pub(super) fn handle_group_action(&self, sender: &[u8], payload: &[u8], pairwise_mid: MessageId) {
        let Some((gid, ct, pt)) = self.receive_group_ciphertext(sender, payload, "groupAction") else { return };
        let Some(pt) = self.take_group_head(&gid, sender, pt, "groupAction") else { return };
        let (action, sent_at_ms) = match decode_group_plaintext_stamped(&pt) {
            Ok(v) => v,
            Err(e) => {
                self.diag(format!("groupAction undecodable ({e:?}), ignored"));
                return;
            }
        };
        match action {
            MessageAction::Reply { target, text } => self.append_received_group_text(&gid, sender, text, &ct, pairwise_mid, Some(target.to_vec())),
            other => self.apply_received_action(&Scope::group(gid.to_vec()), sender, &other, Some(sent_at_ms)),
        }
    }

    /// `appendReceivedGroupText` (:2165).
    fn append_received_group_text(&self, gid: &GroupId, sender: &[u8], text: String, ciphertext: &[u8], pairwise_mid: MessageId, reply_to: Option<Vec<u8>>) {
        let now = self.now();
        let ref_id = group_reference_id(gid, sender, ciphertext);
        let row = Row {
            id: self.new_row_id(),
            side: Side::Peer,
            kind: RowKind::Text,
            text,
            timestamp: now,
            message_id: Some(pairwise_mid.to_vec()),
            sender_peer_id: Some(sender.to_vec()),
            reply_to,
            ref_id: Some(ref_id.to_vec()),
            ..Row::default()
        };
        self.add_received_row(&Scope::group(gid.to_vec()), row);
    }
}

/// How many group messages reached the sender key decryption in this process (test builds only).
#[cfg(feature = "loopback-transport")]
static GROUP_DECRYPT_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(feature = "loopback-transport")]
impl Messenger {
    /// Test hook, compiled only with the loopback transport: the number of group messages decrypted so far in this process,
    /// so a test can show that a message dropped before the decryption never reached it.
    pub fn group_decrypt_calls_for_test() -> u64 {
        GROUP_DECRYPT_CALLS.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Test hook, compiled only with the loopback transport: how many group transfers the routing table of incoming file
    /// chunks holds. It must equal the number of open transfers in the reassembler, never more.
    pub fn group_routing_entries_for_test(&self) -> usize {
        self.st().group_routing.len()
    }

    /// Test hook, compiled only with the loopback transport (never in a shipped build): one raw inner message (kind byte
    /// first) to a contact, sealed and sent like any other, so an end to end test can play a hostile or a lagging contact.
    pub async fn send_raw_inner_for_test(&self, peer: &[u8], inner: &[u8]) -> Result<(), MessengerError> {
        self.send_one(peer, inner, Extra::default()).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use pizzini_crypto_core::DeviceStore;

    use super::*;
    use crate::client::{Client, ClientConfig};
    use crate::connector::{ConnectFuture, Connector};
    use crate::fleet::RelayDescriptor;
    use crate::group::{GroupMember, GroupRole, MemberStatus};
    use crate::messenger::StoreSigner;

    struct NoNetwork;

    impl Connector for NoNetwork {
        fn connect<'a>(&'a self, _: &'a RelayDescriptor) -> ConnectFuture<'a> {
            Box::pin(std::future::pending())
        }
    }

    struct Save;

    impl Persister for Save {
        fn persist(&self, _: &[u8]) -> bool {
            true
        }
    }

    fn member(id: PeerId) -> GroupMember {
        GroupMember { peer_id: id, display_name: String::new(), role: GroupRole::Admin, joined_at_epoch: 0, status: MemberStatus::Active, added_by: None }
    }

    fn group_of(tag: u8, members: Vec<GroupMember>) -> ChatGroup {
        ChatGroup::fresh([tag; 16], "g".into(), members, 0.0, 0, [0; 32])
    }

    #[tokio::test]
    async fn a_distribution_id_of_another_group_installs_no_chain() {
        let store = Arc::new(Mutex::new(DeviceStore::fresh().unwrap()));
        let (own, vk) = {
            let s = store.lock().unwrap();
            (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap())
        };
        let (client, events) = Client::new(ClientConfig {
            peer_id: own.clone(),
            verify_key: vk,
            device_id: 1,
            hello_version: 3,
            signer: Arc::new(StoreSigner::new(store.clone())),
            relays: vec![RelayDescriptor::new("r.test", "r.test", 1)],
            connector: Arc::new(NoNetwork),
            timing: Default::default(),
            event_capacity: 8,
        })
        .expect("client config");
        let cfg = MessengerConfig { tick_interval: None, ..MessengerConfig::default() };
        let (m, _out) = Messenger::start(Arc::new(client), events, store.clone(), Arc::new(Save), cfg).expect("messenger");

        let mut sender = DeviceStore::fresh().unwrap();
        let sender_id = sender.identity_public_bytes();
        let (a, me) = (pid(&sender_id).unwrap(), pid(&own).unwrap());
        let dist = [7; 16];
        let skdm = sender.sender_key_distribution_create(dist).unwrap();
        let mut first = group_of(1, vec![member(a), member(me)]);
        first.member_distribution_ids.insert(a, dist);
        assert!(m.import_group(first));
        assert!(m.import_group(group_of(2, vec![member(a), member(me)])));

        m.handle_group_skdm(&sender_id, &join_group_body(&[2; 16], &skdm)).await;

        let sealed = sender.group_encrypt(dist, b"x").unwrap();
        assert!(store.lock().unwrap().group_decrypt(&sender_id, &sealed).is_err(), "no chain was installed");
    }
}
