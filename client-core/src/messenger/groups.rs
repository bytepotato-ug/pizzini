//! Groups on the messenger: what is sent to whom and when (stage 2 of docs/ANDROID.md). This is the orchestration half
//! of `pizzini/pizzini/ChatStoreGroups.swift`; the rules it applies (who may do what, what an arriving Create, bootstrap,
//! sender key or group message must satisfy, the state machine of operations) live in [`crate::group`] and are replayed
//! against recorded Swift output. Every function cites the Swift function it ports.
//!
//! Locking: the `State` mutex is never held across an `await`. A group is looked up by id every time, so a mutation
//! between two steps (an op arriving while a send is prepared) is seen, not overwritten.
//!
//! Left out until stage 4 (linked devices): everything that mirrors to sibling devices (`mirrorGroupOpToSiblings`,
//! `sendTranscripts`, `ensureMySKDMReachesDevice`, `adoptGroupCreatedOnSibling`); the local device is always device 1.
//! Left to the host: the restore holding queue (`holdGroupMessage`, `invalidateRestoredGroupChains`; the host calls
//! [`Messenger::invalidate_restored_chains`] and sends again), localized texts (the system lines here are English
//! diagnostics the host may replace).

use super::*;
use crate::actions::{self, RowKind, Scope, Side};
use crate::envelope::{decode_group_plaintext_stamped, encode_group_plaintext, group_reference_id, join_group_body, MessageAction};
use crate::group::{
    self, ApplyOutcome, ApplySideEffects, ChatGroup, GroupBootstrap, GroupId, GroupOp, GroupOpKind, GroupRole, IncomingCreate, PeerId,
};

pub(crate) fn pid(b: &[u8]) -> Option<PeerId> {
    <PeerId>::try_from(b).ok()
}

fn gid_of(b: &[u8]) -> Option<GroupId> {
    <GroupId>::try_from(b).ok()
}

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
    pub fn import_group(&self, g: ChatGroup) {
        let mut st = self.st();
        let was = st.groups.is_dirty();
        match st.groups.iter().position(|x| x.id == g.id) {
            Some(i) => st.groups[i] = g,
            None => st.groups.push(g),
        }
        st.groups.set_dirty(was);
        drop(st);
        self.changed();
    }

    /// A restored backup holds the own sender key chain as it was at backup time; the members' copies moved on, so it
    /// must not be used again (ChatStoreGroups.swift:1362 `invalidateRestoredGroupChains`). Each group forgets its own
    /// chain id; [`Messenger::rotate_group_chain`] mints a new one once a pairwise session exists.
    pub fn invalidate_restored_chains(&self) {
        for g in self.st().groups.iter_mut() {
            g.my_current_distribution_id = None;
            g.my_skdm_recipients.clear();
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
        let (epoch, parent, root) = {
            let st = self.st();
            let g = st.groups.iter().find(|g| &g.id == id).ok_or(MessengerError::UnknownGroup)?;
            (g.current_epoch.checked_add(1).ok_or_else(|| MessengerError::GroupRefused("group epoch exhausted".into()))?, g.last_op_digest, g.member_set_root())
        };
        GroupOp::sign(&self.signer(), *id, epoch, parent, self.local_pid(), self.now_ms(), root, kind).ok_or_else(|| MessengerError::Crypto("could not sign the group operation".into()))
    }

    fn apply_own(&self, id: &GroupId, op: &GroupOp) -> Result<(ApplyOutcome, ApplySideEffects), MessengerError> {
        let mut sx = ApplySideEffects::new(Some(self.local_pid()), 1);
        let mut st = self.st();
        let g = st.groups.iter_mut().find(|g| &g.id == id).ok_or(MessengerError::UnknownGroup)?;
        let out = g.apply_with(op, &mut sx);
        Ok((out, sx))
    }

    async fn broadcast_op(&self, signed: &[u8], peer: &[u8]) -> bool {
        let mut inner = vec![InnerKind::GroupOp.byte()];
        inner.extend_from_slice(signed);
        self.send_housekeeping(peer, &inner).await
    }

    /// Our chain to one peer; recorded in `my_skdm_recipients` once a relay took it (Swift records after sealing, :2580;
    /// recording on delivery means a failed send is tried again by the next hook instead of never).
    async fn broadcast_skdm(&self, id: &GroupId, skdm: &[u8], peer: &[u8]) {
        let mut inner = vec![InnerKind::GroupKeyDistribution.byte()];
        inner.extend_from_slice(&join_group_body(id, skdm));
        if self.send_housekeeping(peer, &inner).await {
            if let (Some(p), Some(g)) = (pid(peer), self.st().groups.iter_mut().find(|g| &g.id == id)) {
                g.my_skdm_recipients.insert(p);
            }
        }
    }

    async fn broadcast_bootstrap(&self, b: &GroupBootstrap, peer: &[u8]) {
        let Ok(bytes) = b.encoded() else { return };
        let mut inner = vec![InnerKind::GroupBootstrap.byte()];
        inner.extend_from_slice(&join_group_body(&b.group_id, &bytes));
        let _ = self.send_housekeeping(peer, &inner).await;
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
        if !self.connected() {
            return Err(MessengerError::NoRelayReady);
        }
        let local = self.local_pid();
        let inv: Vec<PeerId> = invitees.iter().map(|b| pid(b)).collect::<Option<_>>().ok_or(MessengerError::BadIdentity)?;
        let trimmed = group::validate_create_group(name, &inv, &|p| self.is_contact(p)).map_err(|e| MessengerError::GroupRefused(format!("{e:?}")))?;
        let id: GroupId = rand_bytes();
        let named: Vec<(PeerId, String)> = {
            let st = self.st();
            inv.iter().map(|p| (*p, st.contacts.get(p.as_slice()).map(|c| c.display_name.clone()).unwrap_or_default())).collect()
        };
        let kind = group::create_kind(&local, &trimmed, &named);
        let op = GroupOp::sign(&self.signer(), id, 0, group::ZERO_PARENT_DIGEST, local, self.now_ms(), group::member_set_root(&[]), kind)
            .ok_or_else(|| MessengerError::Crypto("could not sign the Create".into()))?;
        let bytes = op.encoded().map_err(|e| MessengerError::GroupRefused(e.to_string()))?;
        let mut g = ChatGroup::create_from_create(&op, &bytes).ok_or_else(|| MessengerError::GroupRefused("structural".into()))?;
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
        let name = self.st().contacts.get(contact).map(|c| c.display_name.clone()).unwrap_or_default();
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
        for m in snapshot.active_members().filter(|m| m.peer_id != local) {
            self.broadcast_op(&bytes, &m.peer_id).await;
        }
        self.apply_post_mutation(id, &sx).await;
        self.group_changed(*id);
        Ok(())
    }

    fn guard_member_action(&self, group_id: &[u8], target: &[u8]) -> Result<GroupId, MessengerError> {
        let id = gid_of(group_id).ok_or(MessengerError::UnknownGroup)?;
        let t = pid(target).ok_or(MessengerError::BadIdentity)?;
        let st = self.st();
        let g = st.groups.iter().find(|g| g.id == id).ok_or(MessengerError::UnknownGroup)?;
        group::can_act_on_member(g, &self.local_pid(), &t).map_err(|e| MessengerError::GroupRefused(format!("{e:?}")))?;
        Ok(id)
    }

    pub async fn remove_from_group(&self, group_id: &[u8], member: &[u8]) -> Result<(), MessengerError> {
        let id = self.guard_member_action(group_id, member)?;
        let t = pid(member).ok_or(MessengerError::BadIdentity)?;
        self.sign_apply_broadcast(&id, GroupOpKind::RemoveMember { peer_id: t }, "Couldn't remove this member").await
    }

    pub async fn promote_to_admin(&self, group_id: &[u8], member: &[u8]) -> Result<(), MessengerError> {
        let id = self.guard_member_action(group_id, member)?;
        let t = pid(member).ok_or(MessengerError::BadIdentity)?;
        self.sign_apply_broadcast(&id, GroupOpKind::PromoteAdmin { peer_id: t }, "Couldn't change this member's role").await
    }

    pub async fn demote_from_admin(&self, group_id: &[u8], member: &[u8]) -> Result<(), MessengerError> {
        let id = self.guard_member_action(group_id, member)?;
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

    /// `acceptGroupInvitation` (:449): clear the flag, mint our chain, send it to every active member.
    pub async fn accept_group_invitation(&self, group_id: &[u8]) -> Result<(), MessengerError> {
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
        self.group_changed(id);
        Ok(())
    }

    /// `declineGroupInvitation` (:478): the group is dropped locally, nothing is sent.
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

    /// `leaveGroup` (:568): rotate our chain once (best effort), then drop the group locally. Peers still list us until
    /// an admin removes us; that cannot be enforced at the other end.
    pub async fn leave_group(&self, group_id: &[u8]) -> Result<(), MessengerError> {
        let id = gid_of(group_id).ok_or(MessengerError::UnknownGroup)?;
        let has_chain = self.st().groups.iter().find(|g| g.id == id).ok_or(MessengerError::UnknownGroup)?.my_current_distribution_id.is_some();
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
            g.record_own_rotation(&local, new_dist, now, 1)
        };
        let _ = self.persist();
        let bytes = match &op {
            Some(op) => match op.encoded() {
                Ok(b) => Some(b),
                Err(_) => return,
            },
            None => None,
        };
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
        let dist = self.st().groups.iter().find(|g| &g.id == id).and_then(|g| g.my_current_distribution_id);
        match dist {
            Some(d) => Ok(d),
            None => {
                self.append_system(id, "Group encryption isn't ready yet, waiting for keys to arrive from other members.".into());
                Err(MessengerError::GroupRefused("no own chain".into()))
            }
        }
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
                Ok(leg) => legs.push(leg),
                Err(_) => skipped.push(r.to_vec()),
            }
        }
        (legs, skipped)
    }

    /// Write the legs to the relays, each after its own random delay (the fan out timing jitter, :703-712).
    pub(crate) fn ship_legs_jittered(&self, legs: Vec<Leg>) {
        let cap = self.st().jitter_cap;
        for leg in legs {
            let m = self.clone();
            let delay = if cap.is_zero() { Duration::ZERO } else { Duration::from_secs_f64(f64::from(u32::from_le_bytes(rand_bytes())) / f64::from(u32::MAX) * cap.as_secs_f64()) };
            tokio::spawn(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                m.ship_leg(&leg).await;
            });
        }
    }

    /// `fanOutGroupPayload` (:642). `row`: the text (and reply target) of the own row to append; `None` for actions.
    async fn fan_out_group_payload(&self, id: &GroupId, kind: InnerKind, plaintext: &[u8], row: Option<(String, Option<Vec<u8>>)>) -> Result<GroupSend, MessengerError> {
        let dist = self.group_send_gates(id).await?;
        let local = self.local_pid();
        let ciphertext = self
            .0
            .store
            .lock()
            .map_err(|_| MessengerError::Lock)?
            .group_encrypt(dist, plaintext)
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
        self.ship_legs_jittered(legs);
        self.changed();
        Ok(GroupSend { group_message_id: gmid, reference_id, row_id, skipped })
    }

    /// `markGroupRead` (:503): one read receipt per member who wrote to us, citing the newest of their pairwise message ids.
    pub async fn mark_group_read(&self, group_id: &[u8]) {
        let Some(id) = gid_of(group_id) else { return };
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

    /// `handleGroupOp` (:1555).
    pub(super) async fn handle_group_op(&self, sender: &[u8], payload: &[u8]) {
        let Some(op) = GroupOp::decode(payload) else {
            self.diag("groupOp: malformed signed bytes");
            return;
        };
        let (Some(sender_p), local) = (pid(sender), self.local_pid()) else { return };
        if matches!(op.kind, GroupOpKind::Create { .. }) {
            let (contact, exists) = {
                let st = self.st();
                (st.contacts.contains_key(op.operator_identity.as_slice()), st.groups.iter().any(|g| g.id == op.group_id))
            };
            match group::evaluate_incoming_create(&op, &sender_p, &local, contact, exists) {
                IncomingCreate::Drop(why) => self.diag(format!("groupOp Create dropped: {why:?}")),
                // Only an own device sends these; frames of own devices are dropped before (stage 4).
                IncomingCreate::AdoptOnSibling(_) => self.diag("Create from another device of this account ignored (stage 4)"),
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
        let mut sx = ApplySideEffects::new(Some(local), 1);
        let outcome = {
            let mut st = self.st();
            let Some(g) = st.groups.iter_mut().find(|g| g.id == op.group_id) else { return };
            g.apply_with(&op, &mut sx)
        };
        match outcome {
            ApplyOutcome::Applied { .. } => self.apply_post_mutation(&op.group_id, &sx).await,
            ApplyOutcome::Queued { .. } | ApplyOutcome::RejectedDuplicate => {}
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
        self.group_changed(op.group_id);
    }

    /// `handleGroupBootstrap` (:1750).
    pub(super) async fn handle_group_bootstrap(&self, sender: &[u8], payload: &[u8]) {
        let Some(sender_p) = pid(sender) else { return };
        let local = self.local_pid();
        let verdict = {
            let st = self.st();
            group::evaluate_incoming_bootstrap(payload, &sender_p, &local, &|p| st.contacts.contains_key(p.as_slice()), &|g| st.groups.iter().any(|x| &x.id == g))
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
        let dist = match self.0.store.lock().map(|mut s| s.sender_key_distribution_process(sender, &skdm)) {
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
                Some(i) if i == idx || st.groups[i].id == gid => group::install_incoming_skdm(&mut st.groups, i, &sender_p, 1, dist),
                _ => return,
            }
        };
        if let Err(why) = installed {
            self.diag(format!("SKDM rejected: {why:?}"));
            return;
        }
        // Reciprocal exchange (HIGH-2): the sender gets our chain too.
        self.apply_post_mutation(&gid, &ApplySideEffects::new(Some(self.local_pid()), 1)).await;
        self.group_changed(gid);
    }

    /// The shared receive ladder of kinds 0x06, 0x11 and 0x0A (`receiveGroupSenderKeyPayload` :2074): the gates, then
    /// decrypt. `Ok(None)`: dropped, or decrypted but not shown (pending invitation).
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
        let (gid, ciphertext) = group::decode_group_body(payload)?;
        let _ = idx;
        let plaintext = match self.0.store.lock().ok()?.group_decrypt(sender, &ciphertext) {
            Ok(p) => p,
            Err(_) => {
                if show {
                    self.append_system(&gid, "A message from a member couldn't be decrypted. Their keys may not have arrived yet.".into());
                }
                return None;
            }
        };
        let _ = self.persist();
        if !show {
            // Decrypted to keep the chain in step; nothing is shown before the user joins (:2135-2146).
            return None;
        }
        Some((gid, ciphertext, plaintext))
    }

    /// `handleGroupChat` (:2037).
    pub(super) fn handle_group_chat(&self, sender: &[u8], payload: &[u8], pairwise_mid: MessageId) {
        let Some((gid, ct, pt)) = self.receive_group_ciphertext(sender, payload, "groupChat") else { return };
        let text = crate::envelope::foundation_utf8(&pt).unwrap_or_else(|| format!("<{} non-utf8 bytes>", pt.len()));
        self.append_received_group_text(&gid, sender, text, &ct, pairwise_mid, None);
    }

    /// `handleGroupAction` (:2053).
    pub(super) fn handle_group_action(&self, sender: &[u8], payload: &[u8], pairwise_mid: MessageId) {
        let Some((gid, ct, pt)) = self.receive_group_ciphertext(sender, payload, "groupAction") else { return };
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
