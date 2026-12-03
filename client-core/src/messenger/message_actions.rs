//! Rows, message actions and read receipts on the messenger: the orchestration half of `ChatStore+MessageActions.swift`
//! and of the chat handlers of `ChatStore.swift` (`handleChatPayload` :5119, `handleMessageAction`, `handleReadReceiptPayload`
//! :5296, `emitReadReceipt` :3665). The rules themselves are in [`crate::actions`] and replayed against Swift.

use super::groups::pid;
use super::*;
use crate::actions::{self, ActionResult, Outcome, RowKind, Scope, Side};
use crate::envelope::{encode_action_inner, MessageAction};

/// How a contact's read receipts are decided (`ReadReceiptsMode`, Models.swift:240-262).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReadReceiptsMode {
    #[default]
    FollowDefault,
    AlwaysOn,
    AlwaysOff,
}

impl Messenger {
    fn one_to_one_scope(&self, peer: &[u8]) -> Scope {
        Scope::one_to_one(peer.to_vec(), f64::from(self.contact(peer).map_or(DEFAULT_TTL_SECONDS, |c| c.ttl_seconds)))
    }

    // ───── reading ─────────────────────────────────────────────────────

    /// The rows of a conversation, oldest first: `scope` is a contact identity (33 bytes) or a group id (16 bytes).
    pub fn rows(&self, scope: &[u8]) -> Vec<Row> {
        self.st().logs.get(scope).map(|l| l.rows.clone()).unwrap_or_default()
    }

    /// Load the rows the host stored (after a restart). Replaces the log of that scope.
    pub fn import_rows(&self, scope: &[u8], rows: Vec<Row>) {
        self.st().logs.load(scope.to_vec(), ChatLog { rows });
        self.changed();
    }

    /// The ledger of tombstones and waiting actions (PROTOCOL 11.7 rules 9 and 10), for the host to store.
    pub fn ledger(&self) -> Ledger {
        self.st().ledger.clone()
    }

    pub fn import_ledger(&self, ledger: Ledger) {
        let mut st = self.st();
        let was = st.ledger.is_dirty();
        *st.ledger = ledger;
        st.ledger.set_dirty(was);
    }

    pub fn set_default_read_receipts(&self, on: bool) {
        self.st().default_read_receipts = on;
    }

    pub fn set_read_receipts_mode(&self, peer: &[u8], mode: ReadReceiptsMode) -> bool {
        let ok = self.st().contacts.get_mut(peer).map(|c| c.read_receipts = mode).is_some();
        if ok {
            self.changed();
        }
        ok
    }

    pub fn set_display_name(&self, peer: &[u8], name: &str) -> bool {
        let ok = self.st().contacts.get_mut(peer).map(|c| c.display_name = name.to_string()).is_some();
        if ok {
            self.changed();
        }
        ok
    }

    fn receipts_enabled(&self, peer: &[u8]) -> bool {
        let st = self.st();
        match st.contacts.get(peer).map(|c| c.read_receipts) {
            Some(ReadReceiptsMode::AlwaysOn) => true,
            Some(ReadReceiptsMode::AlwaysOff) | None => false,
            Some(ReadReceiptsMode::FollowDefault) => st.default_read_receipts,
        }
    }

    // ───── receiving rows ──────────────────────────────────────────────

    /// A new inbound row (text, reply, attachment): tombstone check, append, apply the actions that waited for it
    /// (`receive_row`). Returns the row id, or `None` when a tombstone dropped the row (the caller still acknowledges).
    pub(crate) fn add_received_row(&self, scope: &Scope, row: Row) -> Option<String> {
        let now = self.now();
        let id = row.id.clone();
        let arrival = {
            let mut st = self.st();
            let State { logs, ledger, .. } = &mut *st;
            let log = logs.entry(scope.id.clone()).or_default();
            actions::receive_row(log, ledger, scope, row, now)
        };
        if arrival.dropped {
            self.diag("dropped a retransmission of a message deleted for everyone");
            return None;
        }
        let author = scope.id.clone();
        let _ = self.0.events.try_send(MessengerEvent::RowAdded { scope: scope.id.clone(), row_id: id.clone() });
        for result in arrival.results {
            let _ = self.0.events.try_send(MessengerEvent::ActionApplied { scope: scope.id.clone(), author: author.clone(), result });
        }
        self.changed();
        Some(id)
    }

    /// A received edit, delete or reaction (`receive_peer_action`): rules 1 to 6a, then tombstone or pending entry.
    pub(crate) fn apply_received_action(&self, scope: &Scope, author: &[u8], action: &MessageAction, sent_at_ms: Option<u64>) {
        let now = self.now();
        let out = {
            let mut st = self.st();
            let State { logs, ledger, .. } = &mut *st;
            let log = logs.entry(scope.id.clone()).or_default();
            actions::apply_action(log, ledger, scope, author, action, sent_at_ms, now)
        };
        if out.result.outcome != Outcome::Applied {
            self.diag(format!("action ignored: {:?}", out.result.outcome));
        }
        let _ = self.0.events.try_send(MessengerEvent::ActionApplied { scope: scope.id.clone(), author: author.to_vec(), result: out.result });
        self.changed();
    }

    /// A chat text or reply from a contact (`handleChatPayload` :5119): the row, then the receipt for the host's
    /// `confirm_received`. A tombstoned retransmission is acknowledged at once and shown to nobody.
    pub(super) async fn receive_text(&self, peer: Vec<u8>, mid: MessageId, text: String, reply_to: Option<Vec<u8>>, inner: Inner, size: usize) {
        let scope = self.one_to_one_scope(&peer);
        let row = Row {
            id: self.new_row_id(),
            side: Side::Peer,
            kind: RowKind::Text,
            text,
            timestamp: self.now(),
            message_id: Some(mid.to_vec()),
            reply_to,
            ..Row::default()
        };
        if self.add_received_row(&scope, row).is_none() {
            self.emit_ack(&peer, &mid).await;
            return;
        }
        if let Some(c) = self.st().contacts.get_mut(&peer) {
            c.session_established = true;
        }
        self.deliver(peer, mid, inner, size, true).await;
    }

    /// An edit, delete or reaction from a contact (`handleMessageAction`): applied, then acknowledged whatever the outcome.
    pub(super) async fn receive_one_to_one_action(&self, peer: Vec<u8>, mid: MessageId, action: MessageAction, sent_at_ms: u64, inner: Inner, size: usize) {
        match &action {
            MessageAction::Reply { target, text } => {
                let (target, text) = (target.to_vec(), text.clone());
                self.receive_text(peer, mid, text, Some(target), inner, size).await;
            }
            _ => {
                let scope = self.one_to_one_scope(&peer);
                self.apply_received_action(&scope, &peer, &action, Some(sent_at_ms));
                self.deliver(peer, mid, inner, size, true).await;
            }
        }
    }

    // ───── sending actions ─────────────────────────────────────────────

    /// A reply to the row `target_row` (a reference id the host took from [`actions::reference_id`]).
    pub async fn send_reply(&self, scope: &[u8], target: [u8; 16], text: &str) -> Result<(), MessengerError> {
        let trimmed = crate::card::swift_trim(text).to_string();
        if trimmed.is_empty() {
            return Err(MessengerError::Empty);
        }
        if scope.len() == 16 {
            self.send_group_text(scope, &trimmed, Some(target)).await.map(|_| ())
        } else {
            let now = self.now();
            let inner = encode_action_inner(&MessageAction::Reply { target, text: trimmed.clone() }, actions::stamp_ms(now)).map_err(|_| MessengerError::ActionRefused)?;
            let (id, _) = self.send_one(scope, &inner, Extra::default()).await?;
            let row = Row {
                id: self.new_row_id(),
                side: Side::Me,
                kind: RowKind::Text,
                text: trimmed,
                timestamp: self.now(),
                message_id: Some(id.to_vec()),
                reply_to: Some(target.to_vec()),
                ..Row::default()
            };
            self.st().logs.entry(scope.to_vec()).or_default().rows.push(row);
            self.changed();
            Ok(())
        }
    }

    fn own_row(&self, scope: &[u8], row_id: &str) -> Result<Row, MessengerError> {
        self.st().logs.get(scope).and_then(|l| l.rows.iter().find(|r| r.id == row_id).cloned()).ok_or(MessengerError::ActionRefused)
    }

    fn reference_of(row: &Row) -> Result<[u8; 16], MessengerError> {
        actions::reference_id(row).and_then(|v| <[u8; 16]>::try_from(v.as_slice()).ok()).ok_or(MessengerError::ActionRefused)
    }

    /// Edit one of our own rows, within 48 hours (`editMessage`, ChatStore+MessageActions.swift:130).
    pub async fn send_edit(&self, scope: &[u8], row_id: &str, new_text: &str) -> Result<(), MessengerError> {
        let row = self.own_row(scope, row_id)?;
        let trimmed = crate::card::swift_trim(new_text).to_string();
        if trimmed.is_empty() || !actions::can_edit_or_delete_own(&row, self.now()) {
            return Err(MessengerError::ActionRefused);
        }
        self.perform_action(scope, MessageAction::Edit { target: Self::reference_of(&row)?, text: trimmed }, None).await
    }

    /// Delete one of our own rows for everyone, within 48 hours (`deleteForEveryone` :155). A copy of the original that
    /// is still queued is cancelled.
    pub async fn send_delete(&self, scope: &[u8], row_id: &str) -> Result<(), MessengerError> {
        let row = self.own_row(scope, row_id)?;
        if !actions::can_edit_or_delete_own(&row, self.now()) {
            return Err(MessengerError::ActionRefused);
        }
        self.perform_action(scope, MessageAction::DeleteForEveryone { target: Self::reference_of(&row)? }, Some(row)).await
    }

    /// React to any row that is not deleted and not a system row; `None` removes our reaction (`react` :170).
    pub async fn send_reaction(&self, scope: &[u8], row_id: &str, emoji: Option<&str>) -> Result<(), MessengerError> {
        let row = self.own_row(scope, row_id)?;
        if row.deleted_at.is_some() || row.kind == RowKind::System {
            return Err(MessengerError::ActionRefused);
        }
        self.perform_action(scope, MessageAction::Reaction { target: Self::reference_of(&row)?, emoji: emoji.map(str::to_string) }, None).await
    }

    /// `performOneToOne` (:204) and `performGroup` (:475): the local rules first, then the wire, then the local effect and
    /// the withdrawal of the predecessors.
    async fn perform_action(&self, scope: &[u8], action: MessageAction, original: Option<Row>) -> Result<(), MessengerError> {
        let now = self.now();
        let plan = {
            let st = self.st();
            let log = st.logs.get(scope).ok_or(MessengerError::ActionRefused)?;
            actions::plan_local(log, &action, now)
        };
        let Some(plan) = plan else {
            self.append_system(scope, "Couldn't change this message. It may be too old or already deleted.".into());
            return Err(MessengerError::ActionRefused);
        };
        let in_group = scope.len() == 16;
        let message_id: MessageId = if in_group {
            let id = <[u8; 16]>::try_from(scope).map_err(|_| MessengerError::UnknownGroup)?;
            self.send_group_action(&id, &action, plan.sent_at_ms).await?;
            [0u8; 16]
        } else {
            let inner = encode_action_inner(&action, plan.sent_at_ms).map_err(|_| MessengerError::ActionRefused)?;
            self.send_one(scope, &inner, Extra::default()).await?.0
        };
        let result = {
            let mut st = self.st();
            let State { logs, tracker, outbox, .. } = &mut *st;
            let log = logs.entry(scope.to_vec()).or_default();
            let commit = actions::commit_local(log, tracker, outbox, scope, &action, message_id, plan.when, !in_group);
            if let Some(row) = &original {
                actions::withdraw_undelivered_original(outbox, row);
            }
            commit.result
        };
        let _ = self.0.events.try_send(MessengerEvent::ActionApplied { scope: scope.to_vec(), author: self.0.own.clone(), result: result.clone() });
        self.changed();
        let _: ActionResult = result;
        Ok(())
    }

    // ───── read receipts ───────────────────────────────────────────────

    /// Mark the 1:1 chat read: a 0x04 receipt citing the newest message of the peer, if receipts are on for it
    /// (`markRead` :3554, `emitReadReceiptIfEnabled`).
    pub async fn mark_read(&self, peer: &[u8]) {
        let highest = self.st().logs.get(peer).and_then(|l| l.rows.iter().rev().find(|r| r.side == Side::Peer && r.message_id.is_some()).and_then(|r| r.message_id.clone()));
        if let Some(h) = highest {
            // Our own other devices learn what was read whatever the receipts setting says (readSync, stage 4).
            self.send_read_sync(peer, <[u8; 16]>::try_from(h.as_slice()).ok()).await;
            self.emit_read_receipt(peer, &h).await;
        }
    }

    /// `emitReadReceipt` (:3665): housekeeping, no outbox entry, only while a relay is connected.
    pub(crate) async fn emit_read_receipt(&self, peer: &[u8], highest: &[u8]) {
        if !self.receipts_enabled(peer) || !self.connected() {
            return;
        }
        let mut inner = vec![InnerKind::ReadReceipt.byte()];
        inner.extend_from_slice(highest);
        let _ = self.send_housekeeping(peer, &inner).await;
    }

    /// `handleReadReceiptPayload` (:5296): own rows up to the cited one are read, and so are the group legs sent to that peer.
    pub(super) fn handle_read_receipt(&self, peer: &[u8], highest: MessageId) {
        if !self.receipts_enabled(peer) {
            return;
        }
        let now = self.now();
        {
            let mut st = self.st();
            let own: Vec<(MessageId, f64)> = st
                .logs
                .get(peer)
                .map(|l| l.rows.iter().filter(|r| r.side == Side::Me).filter_map(|r| Some((<[u8; 16]>::try_from(r.message_id.clone()?.as_slice()).ok()?, r.timestamp))).collect())
                .unwrap_or_default();
            let Some(cutoff) = st.outbox.read_receipt_cutoff(&highest, &own) else { return };
            if let Some(log) = st.logs.get_mut(peer) {
                for r in log.rows.iter_mut().filter(|r| r.side == Side::Me && r.timestamp <= cutoff && r.read_at.is_none()) {
                    r.read_at = Some(now);
                }
            }
            let ids: Vec<MessageId> = st
                .outbox
                .entries()
                .filter(|e| e.recipient_peer_id.as_slice() == peer && e.group_message_id.is_some() && e.sent_at <= cutoff && e.read_at.is_none())
                .map(|e| e.message_id)
                .collect();
            for id in ids {
                if let Some(e) = st.outbox.get_mut(&id) {
                    e.read_at = Some(now);
                }
            }
        }
        let _ = self.0.events.try_send(MessengerEvent::ReadReceipt { peer: peer.to_vec() });
        self.changed();
    }

    /// Local helper for hosts: the contact identity as a peer id.
    #[allow(dead_code)]
    pub(crate) fn peer_id(&self, b: &[u8]) -> Option<[u8; 33]> {
        pid(b)
    }
}
