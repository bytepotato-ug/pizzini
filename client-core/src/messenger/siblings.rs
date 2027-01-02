//! What another device of our own account sent: `sentTranscript` (0x14), `readSync` (0x15), `accountSync` (0x16), a device
//! list, a chain seed (`ChatStore+SiblingSync.swift`, `ChatStore+Devices.swift` `handleSiblingEnvelope`).
//!
//! Receiver rules, all of them: the envelope's verified identity is our own, its device is another one that our own list names
//! ([`crate::envelope::is_own_sibling`]); strict decoding; a change is applied idempotently and never answered by a change of
//! our own, so two devices cannot echo each other; a timestamp more than a day ahead is refused.

use super::*;
use crate::actions::{self, Attachment as RowAttachment, Outcome, RowKind, Scope, Side};
use crate::attachment::{FeedResult, FileChunkEnvelope};
use crate::devices::sync::{self, StampPlan};
use crate::envelope::{AccountChange, AccountSync, ContactState, ReadSync, SentTranscript};

/// How a contact's identity reached the device, as `contactAdded` carries it (2 is unknown, never sent from here).
const SOURCE_SCANNED: u8 = 0;
const SOURCE_PASTED: u8 = 1;
use pizzini_crypto_core::SealReceived;

/// The system row of a contact that came from another device of the account (the same words on every platform).
pub const ADDED_FROM_SIBLING_TEXT: &str = "Added from your other device. Not verified here.";

impl Messenger {
    /// Dispatch for an envelope whose verified sender is OUR OWN identity (`handleSiblingEnvelope`).
    pub(crate) async fn handle_sibling_envelope(&self, rx: &SealReceived) {
        let device = rx.sender_device;
        // The envelope carried a proof by that device's listed key: the device is live.
        self.note_sibling_alive(device).await;
        let own = self.0.own.clone();
        let local = self.local_device();
        let inner = match decode_inner(&rx.plaintext) {
            Ok(i) => i,
            Err(_) => {
                self.diag("sibling envelope with an unknown or malformed inner kind dropped");
                return;
            }
        };
        let siblings_ok = || crate::envelope::is_own_sibling(&own, device, &own, local, &self.devices_of(&own));
        match inner {
            Inner::DeviceList(wire) => self.handle_device_list_envelope(&wire, &own, device).await,
            Inner::PqDeviceList(object) => self.handle_pq_device_list_envelope(&object, &own, device).await,
            Inner::SentTranscript(t) => {
                if siblings_ok() {
                    self.handle_sent_transcript(t).await;
                }
            }
            Inner::ReadSync(r) => {
                if siblings_ok() {
                    self.handle_read_sync(r).await;
                }
            }
            Inner::AccountSync(a) => {
                if siblings_ok() {
                    self.handle_account_sync(a).await;
                }
            }
            // A group operation another device of our own account made (`handleSiblingGroupEnvelope`).
            Inner::GroupOp(bytes) => {
                if siblings_ok() {
                    self.handle_group_op(&own, &bytes).await;
                }
            }
            Inner::ChainSeedDelivery(chain) => self.install_device_chain(&own, device, chain).await,
            other => self.diag(format!("ignored kind {:?} from a sibling device", inner_name(&other))),
        }
    }

    /// Test hook, compiled only with the loopback transport (never in a shipped build): apply one `accountSync` as if a listed
    /// sibling had sent it, so a test can play a sibling without a second device and a relay.
    #[cfg(feature = "loopback-transport")]
    pub async fn apply_account_sync_for_test(&self, sync_msg: AccountSync) {
        self.handle_account_sync(sync_msg).await;
    }

    fn scope_for(&self, recipient: &[u8]) -> Option<Scope> {
        match recipient.len() {
            33 if recipient != self.0.own.as_slice() => {
                self.contact(recipient).map(|c| Scope::one_to_one(c.identity, f64::from(c.ttl_seconds)))
            }
            16 => {
                let known = self.st().groups.iter().any(|g| g.id.as_slice() == recipient);
                known.then(|| Scope::group(recipient.to_vec()))
            }
            _ => None,
        }
    }

    // ───── sentTranscript ──────────────────────────────────────────────────────────────────────────────────────────────

    async fn handle_sent_transcript(&self, t: SentTranscript) {
        let now = self.now();
        if !crate::devices::rules::transcript_plausible(t.sent_at_millis, now) {
            return;
        }
        let Some(scope) = self.scope_for(&t.recipient) else { return };
        let when = t.sent_at_millis as f64 / 1000.0;
        let Ok(decoded) = decode_inner(&t.inner) else { return };
        match decoded {
            Inner::Chat { text, was_utf8: true } => self.add_sibling_row(&scope, text, None, t.message_id, when, false),
            Inner::Action { action, sent_at_ms } => match action {
                crate::envelope::MessageAction::Reply { target, text } => {
                    self.add_sibling_row(&scope, text, Some(target.to_vec()), t.message_id, when, false);
                }
                other => self.apply_sibling_action(&scope, &other, sent_at_ms),
            },
            Inner::FileChunk(bytes) => self.add_sibling_chunk(&scope, &bytes, when).await,
            _ => {}
        }
    }

    /// Add a row (a message this account sent from another device). A copy of an older message can arrive after newer rows:
    /// the log stays in time order.
    fn add_sibling_row(&self, scope: &Scope, text: String, reply_to: Option<Vec<u8>>, id: MessageId, when: f64, _attachment: bool) {
        let own = self.0.own.clone();
        let now = self.now();
        let mut row = Row {
            id: self.new_row_id(),
            side: Side::Me,
            kind: RowKind::Text,
            text,
            timestamp: when,
            reply_to,
            ..Row::default()
        };
        if scope.in_group {
            row.ref_id = Some(id.to_vec());
        } else {
            row.message_id = Some(id.to_vec());
        }
        let row_id = row.id.clone();
        let mut results = Vec::new();
        {
            let mut st = self.st();
            let State { logs, ledger, .. } = &mut *st;
            let log = logs.entry(scope.id.clone()).or_default();
            // Already shown (a duplicate, or the same message from two relays).
            let dup = log.rows.iter().any(|r| r.side == Side::Me && (r.message_id.as_deref() == Some(id.as_slice()) || r.ref_id.as_deref() == Some(id.as_slice())));
            if dup {
                return;
            }
            // A message this account deleted for everyone before its copy arrived stays gone.
            if actions::inbound_is_tombstoned(ledger, scope, &row, &own, now) {
                return;
            }
            log.rows.push(row);
            log.rows.sort_by(|a, b| a.timestamp.partial_cmp(&b.timestamp).unwrap_or(std::cmp::Ordering::Equal));
            results.extend(actions::on_own_device_row_arrived(log, ledger, scope, &own, &row_id, now));
        }
        let _ = self.0.events.try_send(MessengerEvent::RowAdded { scope: scope.id.clone(), row_id });
        for result in results {
            let _ = self.0.events.try_send(MessengerEvent::ActionApplied { scope: scope.id.clone(), author: own.clone(), result });
        }
        self.changed();
    }

    /// An edit, a delete for everyone or a reaction made on another device of ours. The rules are those of a local action
    /// (rows of ours only, the reaction is ours), the ordering is the sender's stamp as for a peer's action.
    fn apply_sibling_action(&self, scope: &Scope, action: &crate::envelope::MessageAction, stamp: u64) {
        let own = self.0.own.clone();
        let now = self.now();
        let out = {
            let mut st = self.st();
            let State { logs, ledger, .. } = &mut *st;
            let log = logs.entry(scope.id.clone()).or_default();
            actions::apply_own_device_action(log, ledger, scope, &own, action, stamp, now)
        };
        if out.result.outcome != Outcome::Applied {
            self.diag(format!("sibling action ignored: {:?}", out.result.outcome));
        }
        let _ = self.0.events.try_send(MessengerEvent::ActionApplied { scope: scope.id.clone(), author: own, result: out.result });
        self.changed();
    }

    /// One chunk of a file or voice note another device of ours sent. The finished file is stored like the sender's own copy
    /// (`is_inbound == false`): it was not received from a stranger.
    async fn add_sibling_chunk(&self, scope: &Scope, bytes: &[u8], when: f64) {
        let own = self.0.own.clone();
        let now = self.now();
        let Ok(env) = FileChunkEnvelope::decode(bytes) else { return };
        let outcome = self.st().dev.reassembler.feed(&env, &scope.id, now);
        let FeedResult::Complete(done) = outcome else { return };
        let dup = {
            let st = self.st();
            st.logs.get(&scope.id).is_some_and(|l| l.rows.iter().any(|r| r.attachment.as_ref().is_some_and(|a| a.attachment_id == done.attachment_id)))
        };
        if dup || self.st().ledger.is_tombstoned_any(&scope.id, &[done.attachment_id.to_vec()], &own, now) {
            return;
        }
        let row = Row {
            id: self.new_row_id(),
            side: Side::Me,
            kind: RowKind::Attachment,
            timestamp: when,
            attachment: Some(RowAttachment {
                attachment_id: done.attachment_id.to_vec(),
                sandbox_path: None,
                filename: done.sanitized_filename.clone(),
                byte_size: done.total_size,
                mime: done.mime.clone(),
                tier: done.tier.as_str().to_string(),
                is_inbound: false,
            }),
            ..Row::default()
        };
        let row_id = row.id.clone();
        {
            let mut st = self.st();
            let log = st.logs.entry(scope.id.clone()).or_default();
            log.rows.push(row);
            log.rows.sort_by(|a, b| a.timestamp.partial_cmp(&b.timestamp).unwrap_or(std::cmp::Ordering::Equal));
        }
        let _ = self.0.events.try_send(MessengerEvent::RowAdded { scope: scope.id.clone(), row_id: row_id.clone() });
        self.emit(MessengerEvent::AttachmentComplete { scope: scope.id.clone(), from: own, row_id: Some(row_id), completion: Box::new(done) }).await;
        self.changed();
    }

    // ───── readSync ───────────────────────────────────────────────────────────────────────────────────────────────────

    /// The "last seen" mark of a chat moves forward to what the other device read. It never moves backwards and never beyond
    /// now.
    async fn handle_read_sync(&self, r: ReadSync) {
        if self.scope_for(&r.scope).is_none() {
            return;
        }
        let at = (r.read_at_millis as f64 / 1000.0).min(self.now());
        {
            let mut st = self.st();
            if st.dev.last_seen.get(&r.scope).copied().unwrap_or(f64::MIN) >= at {
                return;
            }
            st.dev.last_seen.insert(r.scope.clone(), at);
        }
        self.emit(MessengerEvent::ReadSynced { scope: r.scope, up_to: (r.up_to_message_id != [0u8; 16]).then(|| r.up_to_message_id.to_vec()), at_millis: (at * 1000.0) as u64 }).await;
        self.changed();
    }

    /// The "last seen" mark a sibling's read sync moved (or `None`).
    pub fn last_seen(&self, scope: &[u8]) -> Option<f64> {
        self.st().dev.last_seen.get(scope).copied()
    }

    // ───── accountSync ───────────────────────────────────────────────────────────────────────────────────────────────

    async fn handle_account_sync(&self, sync_msg: AccountSync) {
        let own = self.0.own.clone();
        let now = self.now();
        let now_ms = (now * 1000.0) as u64;
        // A stamp from the future is clamped; last writer wins per object; the stamp is stored only after the change was
        // validated and applied.
        let plan = {
            let st = self.st();
            sync::plan_stamp(&sync_msg, now_ms, |k| st.dev.stamps.get(k))
        };
        let StampPlan::Apply { clamped_millis, key } = plan else { return };
        let stamp_date = clamped_millis as f64 / 1000.0;
        let mut applied = true;
        match &sync_msg.change {
            AccountChange::ChatCleared { scope } => {
                if self.scope_for(scope).is_none() {
                    return;
                }
                let mut st = self.st();
                if let Some(log) = st.logs.get_mut(scope) {
                    log.rows.retain(|r| r.timestamp > stamp_date);
                }
                let held = st.dev.last_seen.get(scope).copied();
                st.dev.last_seen.insert(scope.clone(), sync::last_seen_after_clear(held, stamp_date, now));
            }
            AccountChange::MessageRemoved { scope, reference } => {
                if self.scope_for(scope).is_none() {
                    return;
                }
                let mut st = self.st();
                if let Some(log) = st.logs.get_mut(scope) {
                    if let Some(pos) = log.rows.iter().position(|r| r.kind != RowKind::System && actions::references(r).iter().any(|x| x.as_slice() == reference.as_slice())) {
                        log.rows.remove(pos);
                    }
                }
            }
            AccountChange::BlockChanged { identity, blocked } => {
                let is_contact = self.contact(identity).is_some();
                // The limit counts every blocked identity, blocked contacts and blocked strangers alike.
                let (already, count) = {
                    let st = self.st();
                    (st.dev.blocked_unknown.contains(identity.as_slice()), st.contacts.values().filter(|c| c.blocked).count() + st.dev.blocked_unknown.len())
                };
                if !sync::block_change_allowed(identity, &own, is_contact, already, count) {
                    return;
                }
                if is_contact {
                    self.set_blocked(identity, *blocked);
                } else {
                    let mut st = self.st();
                    if *blocked {
                        st.dev.blocked_unknown.insert(identity.clone());
                    } else {
                        st.dev.blocked_unknown.remove(identity.as_slice());
                    }
                }
            }
            AccountChange::ContactAdded { identity, name, device_list, .. } => {
                if !self.add_contact_from_sibling(identity, name, device_list).await {
                    return;
                }
            }
            AccountChange::ContactChanged(s) => applied = self.apply_contact_change(s),
            AccountChange::ContactRemoved { identity } => {
                if identity == &own || self.contact(identity).is_none() {
                    return;
                }
                self.remove_contact_locally(identity);
            }
            AccountChange::GroupDecision { group_id, decision } => {
                // The decision made on the other device, applied by the same function the user's tap calls, without telling
                // the siblings again. Each of them guards itself: accept and decline only act on an invitation here, so a
                // decision that arrives before the invitation does is ignored (PROTOCOL 13.9).
                match *decision {
                    groups::GROUP_ACCEPTED => {
                        let _ = self.accept_group_invitation_with(group_id, false).await;
                    }
                    groups::GROUP_DECLINED => {
                        let _ = self.decline_group_invitation(group_id);
                    }
                    groups::GROUP_LEFT => {
                        let _ = self.leave_group_with(group_id, false).await;
                    }
                    _ => {}
                }
            }
            AccountChange::GroupOpRequest { group_id, request_id, kind } => {
                // Only device 1 signs group operations (PROTOCOL 13.9); another device that gets a request ignores it.
                if self.local_device() != 1 {
                    return;
                }
                self.serve_group_op_request(*group_id, *request_id, kind.clone()).await;
            }
            AccountChange::Settings(pairs) => {
                // Setting 1: send read receipts by default.
                for (k, v) in pairs {
                    if *k == 1 {
                        self.set_default_read_receipts(*v == 1);
                    }
                }
            }
        }
        if applied {
            if let Some(k) = key {
                self.st().dev.stamps.set(&k, clamped_millis);
            }
            self.emit(MessengerEvent::AccountSynced { change: sync_msg.change }).await;
        }
        self.changed();
    }

    /// Tell our other devices about a contact the user just added here. One they told us about goes through
    /// `add_contact_from_sibling` and is not announced again.
    pub(super) async fn sync_contact_added(&self, identity: &[u8], in_person: bool) {
        let Some(contact) = self.contact(identity) else { return };
        let list = self.device_list_wire(identity).filter(|l| l.len() <= AccountSync::MAX_LIST_BYTES).unwrap_or_default();
        self.send_account_sync(AccountChange::ContactAdded {
            identity: identity.to_vec(),
            source: if in_person { SOURCE_SCANNED } else { SOURCE_PASTED },
            added_at_millis: ((self.now() * 1000.0) as u64).max(1),
            // A receiver refuses a longer name, and with it the whole contact.
            name: contact.display_name.char_indices().take_while(|(i, c)| i + c.len_utf8() <= AccountSync::MAX_NAME_BYTES).map(|(_, c)| c).collect(),
            device_list: list,
        })
        .await;
    }

    /// A contact added on the other device: the same contact here, with its own sessions (every device has its own, 11.9). The
    /// device list the other device holds for the contact is adopted if its signatures verify.
    async fn add_contact_from_sibling(&self, identity: &[u8], name: &str, list_wire: &[u8]) -> bool {
        if identity.len() != 33 || identity == self.0.own.as_slice() || self.contact(identity).is_some() || self.st().dev.blocked_unknown.contains(identity) {
            return false;
        }
        if self.restore_contact(identity).is_err() {
            return false;
        }
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            self.set_display_name(identity, trimmed);
        }
        if !list_wire.is_empty() {
            let now = self.now() as u64;
            let _ = self.with_store(|s| s.apply_device_list(identity, list_wire, now));
            self.sync_list_from_core(identity).await;
        }
        // A contact a sibling made is never shown as checked here: the user sees where it came from.
        self.append_system(identity, ADDED_FROM_SIBLING_TEXT.to_string());
        let _ = self.persist();
        if self.connected() {
            self.request_bundle(identity).await;
            for d in self.devices_of(identity).into_iter().filter(|d| *d != 1) {
                self.ensure_device_channel(identity, d).await;
            }
        }
        true
    }

    fn apply_contact_change(&self, s: &ContactState) -> bool {
        if !sync::contact_change_valid(s, self.contact(&s.identity).is_some()) {
            return false;
        }
        let name = s.name.trim().to_string();
        let mode = match s.receipts_mode {
            1 => ReadReceiptsMode::AlwaysOn,
            2 => ReadReceiptsMode::AlwaysOff,
            _ => ReadReceiptsMode::FollowDefault,
        };
        if !name.is_empty() {
            self.set_display_name(&s.identity, &name);
        }
        self.set_ttl_seconds(&s.identity, s.ttl_seconds);
        self.set_read_receipts_mode(&s.identity, mode);
        true
    }

    /// Delete a contact on this device only (the other device did it): its chat, ledger entries, device state and sessions go.
    /// The chains issued to it are withdrawn at the relays too; the register is its own table and keeps those rows (as
    /// revoked) after the contact is gone, so the withdrawal is repeated on every connection until they age out.
    pub(crate) fn remove_contact_locally(&self, identity: &[u8]) {
        self.st().contacts.remove(identity);
        let revoked = self.issued_revoke_contact(identity);
        self.forget_scope(identity);
        {
            let mut st = self.st();
            st.dev.dir.delete_identity(identity);
            st.pending_sends.remove(identity);
        }
        let _ = self.with_store(|s| {
            s.forget_peer(identity);
            s.pair_reset(identity);
            s.pq_reset(identity);
        });
        let _ = self.persist();
        self.changed();
        self.withdraw_revoked(revoked);
    }

    /// Delete a contact on this device and tell our other devices (`deleteContact(syncToSiblings:)`).
    pub async fn delete_contact(&self, identity: &[u8]) -> bool {
        if self.contact(identity).is_none() {
            return false;
        }
        self.remove_contact_locally(identity);
        self.send_account_sync(AccountChange::ContactRemoved { identity: identity.to_vec() }).await;
        true
    }
}
