//! Message action rules over a message log: reply, edit, delete for everyone, reaction (PROTOCOL 11.7, rules 1 to 11).
//! A port of `pizzini/pizzini/MessageActions.swift` (`MessageActionRules`, the pure rules), of the orchestration of
//! `ChatStore+MessageActions.swift` (extracted in Swift as `MessageActionFlow` in `MessageActionFlow.swift`: what a received
//! action, a received row and a local send do) and of `MessageActionLedger.swift` (reused from `ledger.rs`).
//!
//! The module is host independent: a host keeps a [`ChatLog`] per chat (rows with exactly the fields the rules read),
//! a [`Ledger`], an [`ActionTracker`] and the [`Outbox`], calls the functions below and then stores what they report
//! (rows changed, attachment bytes to erase, whether the ledger changed, outbox entries withdrawn). No clocks and no
//! I/O: every function takes `now` as unix seconds (`f64`, a Swift `Date` is a `Double`).
//!
//! The codecs (`MessageAction`, emoji rule, limits, the group reference id and the tagged group plaintext of kind
//! `0x11`) are in `envelope.rs` and are not repeated here: `decode_action_stamped` gives the action and `sent_at_ms`,
//! `decode_group_plaintext_stamped` the tagged group form, `group_reference_id` the id of a group row.
//!
//! Replayed byte for byte by `tests/actions_vectors.rs` against `tests/vectors/client_actions.json`.
//! Line numbers in doc comments are those of `MessageActions.swift` unless a file is named.

use std::collections::HashMap;

use crate::card::swift_trim;
use crate::envelope::{is_valid_reaction_emoji, limits, MessageAction, ID_LEN};
use crate::ledger::{Ledger, PendingKind, MAX_RETENTION};
use crate::outbox::{MessageId, Outbox};

/// 48 hours in seconds (:32).
const WINDOW: f64 = limits::EDIT_DELETE_WINDOW_SECS as f64;

// ───── Model ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Side {
    Me,
    #[default]
    Peer,
}

/// `ChatMessageKind` (Models.swift:8): `preKey` and `whisper` are both `Text`. A tombstone keeps its kind and has
/// `deleted_at` set (:546-553), so there is no separate tombstone kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RowKind {
    #[default]
    Text,
    Attachment,
    System,
}

/// `AttachmentInfo` (Models.swift:28). The rules need the id, and the host's path of the stored bytes (opaque here), so
/// a host can erase the file. The rest is what the iOS schema keeps next to it (`messages.attachment_*`), so a store
/// that shares the file with the iOS app loses nothing: empty or zero when unknown.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Attachment {
    pub attachment_id: Vec<u8>,
    pub sandbox_path: Option<String>,
    pub filename: String,
    pub byte_size: u64,
    pub mime: String,
    /// `AttachmentTier` raw value ("textFamily", "archive", ...), empty when unknown.
    pub tier: String,
    pub is_inbound: bool,
}

/// One stored reaction (:286). An empty `emoji` is the removal marker of rule 6a.
#[derive(Debug, Clone, PartialEq)]
pub struct Reaction {
    /// 33 byte identity of the reactor, empty for the local user.
    pub reactor: Vec<u8>,
    pub emoji: String,
    pub at: f64,
}

/// A row of a chat log (`PersistedMessage`, Models.swift:44), reduced to what the rules read or write. `id` is the
/// host's own row id (a UUID in Swift), never put on the wire.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Row {
    pub id: String,
    pub side: Side,
    pub kind: RowKind,
    pub text: String,
    /// Creation time on this phone (the 48 hour window runs from it).
    pub timestamp: f64,
    /// 1:1: the message id (sent: the outbox id, received: the id of the USMC). A group row's message id names one leg only.
    pub message_id: Option<Vec<u8>>,
    pub attachment: Option<Attachment>,
    /// Group rows: the recorded sender (33 bytes). Marks a row as a group row.
    pub sender_peer_id: Option<Vec<u8>>,
    pub group_message_id: Option<Vec<u8>>,
    /// Reference id of the quoted message (reply link).
    pub reply_to: Option<Vec<u8>>,
    pub edited_at: Option<f64>,
    pub deleted_at: Option<f64>,
    pub reactions: Vec<Reaction>,
    /// Group reference id (PROTOCOL 11.7), `group_reference_id` in `envelope.rs`.
    pub ref_id: Option<Vec<u8>>,
    /// When the peer's read receipt covered this own row (`PersistedMessage.readAt`, Models.swift:44). Not read by any
    /// action rule; the messenger sets it.
    pub read_at: Option<f64>,
}

impl Row {
    fn is_group_row(&self) -> bool {
        self.ref_id.is_some() || self.group_message_id.is_some() || self.sender_peer_id.is_some()
    }

    /// Replace the content with a tombstone, keeping id, side, timestamp, message id and group fields (:546-553; rule 5).
    fn tombstone(&mut self, at: f64) {
        self.text.clear();
        self.attachment = None;
        self.reply_to = None;
        self.reactions.clear();
        self.edited_at = None;
        self.deleted_at = Some(at);
    }
}

/// The rows of one chat in log order (oldest first, the order `firstIndex` walks in Swift).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ChatLog {
    pub rows: Vec<Row>,
}

// ───── Outcomes ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// No row of that author with that reference (a wrong author is indistinguishable, rule 1).
    UnknownTarget,
    /// A newer edit or reaction was already applied (rule 6a).
    Stale,
    OutsideWindow,
    AlreadyDeleted,
    /// Attachment, system row (rule 4).
    NotEditable,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Applied,
    Ignored(Reason),
}

/// `MessageActionResult` (:490): what the host must store.
#[derive(Debug, Clone, PartialEq)]
pub struct ActionResult {
    pub outcome: Outcome,
    /// Id of the row that changed (only when applied); the host stores it, with its reactions, in one transaction (rule 11).
    pub changed_row: Option<String>,
    /// Attachment whose bytes the host erases (only if no other row still points at the same file,
    /// ChatStore+MessageActions.swift:330-333).
    pub removed_attachment: Option<Attachment>,
}

impl ActionResult {
    fn ignored(r: Reason) -> Self {
        Self { outcome: Outcome::Ignored(r), changed_row: None, removed_attachment: None }
    }
}

/// Who acts (`MessageActionActor`, :482).
#[derive(Debug, Clone, PartialEq)]
pub enum Actor {
    Local,
    /// An authenticated remote sender. `in_group`: authorship is the row's `sender_peer_id`; in 1:1 every peer row.
    Peer { identity: Vec<u8>, in_group: bool },
}

// ───── References ──────────────────────────────────────────────────────

/// Every reference by which a row can be named (:334-341). A group row's `message_id` is the id of one pairwise leg
/// and is never a reference.
pub fn references(row: &Row) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if let Some(r) = &row.ref_id {
        out.push(r.clone());
    }
    if let Some(a) = &row.attachment {
        out.push(a.attachment_id.clone());
    }
    if !row.is_group_row() {
        if let Some(m) = &row.message_id {
            out.push(m.clone());
        }
    }
    out
}

/// The id a sender puts into an action to name `row` (:344-348).
pub fn reference_id(row: &Row) -> Option<Vec<u8>> {
    if row.is_group_row() {
        row.ref_id.clone().or_else(|| row.attachment.as_ref().map(|a| a.attachment_id.clone()))
    } else {
        row.message_id.clone().or_else(|| row.attachment.as_ref().map(|a| a.attachment_id.clone()))
    }
}

/// First row, in log order, that satisfies `pred` and carries `target` (rule 8: the oldest wins; system rows never
/// match, :350-359).
pub fn locate(log: &ChatLog, target: &[u8], pred: impl Fn(&Row) -> bool) -> Option<usize> {
    if target.len() != ID_LEN {
        return None;
    }
    log.rows.iter().position(|r| r.kind != RowKind::System && pred(r) && references(r).iter().any(|x| x == target))
}

// ───── Rules (MessageActionRules) ──────────────────────────────────────

/// Rule 3 (:469-472): `now - row.timestamp <= 48 h`.
pub fn within_window(row: &Row, now: f64) -> bool {
    now - row.timestamp <= WINDOW
}

/// Whether the local user may still offer edit or delete for everyone on `row` (:475-477).
pub fn can_edit_or_delete_own(row: &Row, now: f64) -> bool {
    row.side == Side::Me && row.kind != RowKind::System && row.deleted_at.is_none() && within_window(row, now)
}

fn blank(s: &str) -> bool {
    swift_trim(s).is_empty()
}

/// Rules 1 to 4 and 6a for an edit (:368-393). The order of the checks is the Swift order, so the reason matches.
fn apply_edit(log: &mut ChatLog, target: &[u8], new_text: &str, now: f64, at: Option<f64>, is_author: &dyn Fn(&Row) -> bool) -> ActionResult {
    let Some(idx) = locate(log, target, is_author) else { return ActionResult::ignored(Reason::UnknownTarget) };
    let row = &log.rows[idx];
    if row.deleted_at.is_some() {
        return ActionResult::ignored(Reason::AlreadyDeleted);
    }
    if row.kind != RowKind::Text || row.attachment.is_some() {
        return ActionResult::ignored(Reason::NotEditable);
    }
    if !within_window(row, now) {
        return ActionResult::ignored(Reason::OutsideWindow);
    }
    if new_text.len() > limits::MAX_TEXT_BYTES || blank(new_text) {
        return ActionResult::ignored(Reason::Invalid);
    }
    let when = at.unwrap_or(now).min(now);
    if let Some(previous) = row.edited_at {
        if previous > when {
            return ActionResult::ignored(Reason::Stale);
        }
    }
    let row = &mut log.rows[idx];
    row.text = new_text.to_string();
    row.edited_at = Some(when);
    ActionResult { outcome: Outcome::Applied, changed_row: Some(row.id.clone()), removed_attachment: None }
}

/// Rules 1, 3 and 5 for a delete (:395-414).
fn apply_delete(log: &mut ChatLog, target: &[u8], now: f64, is_author: &dyn Fn(&Row) -> bool) -> ActionResult {
    let Some(idx) = locate(log, target, is_author) else { return ActionResult::ignored(Reason::UnknownTarget) };
    let row = &log.rows[idx];
    if row.deleted_at.is_some() {
        return ActionResult::ignored(Reason::AlreadyDeleted);
    }
    if !within_window(row, now) {
        return ActionResult::ignored(Reason::OutsideWindow);
    }
    let row = &mut log.rows[idx];
    let removed = row.attachment.clone();
    row.tombstone(now);
    ActionResult { outcome: Outcome::Applied, changed_row: Some(row.id.clone()), removed_attachment: removed }
}

/// Rules 6 and 6a for a reaction (:417-448). Any non-system row may be the target. The removal marker (empty emoji)
/// counts towards the 256 cap of a later ADD from another reactor, and a removal itself is not capped (this is what the
/// Swift code does; PROTOCOL 11.7 now says so).
fn apply_reaction(log: &mut ChatLog, target: &[u8], emoji: Option<&str>, reactor: &[u8], now: f64, at: Option<f64>) -> ActionResult {
    let Some(idx) = locate(log, target, |_| true) else { return ActionResult::ignored(Reason::UnknownTarget) };
    if log.rows[idx].deleted_at.is_some() {
        return ActionResult::ignored(Reason::AlreadyDeleted);
    }
    let when = at.unwrap_or(now).min(now);
    if let Some(previous) = log.rows[idx].reactions.iter().find(|r| r.reactor == reactor) {
        if previous.at > when {
            return ActionResult::ignored(Reason::Stale);
        }
    }
    let mut reactions: Vec<Reaction> = log.rows[idx].reactions.iter().filter(|r| r.reactor != reactor).cloned().collect();
    match emoji {
        Some(e) => {
            if !is_valid_reaction_emoji(e) || reactions.len() >= limits::MAX_REACTIONS_PER_MESSAGE {
                return ActionResult::ignored(Reason::Invalid);
            }
            reactions.push(Reaction { reactor: reactor.to_vec(), emoji: e.to_string(), at: when });
        }
        None => reactions.push(Reaction { reactor: reactor.to_vec(), emoji: String::new(), at: when }),
    }
    log.rows[idx].reactions = reactions;
    ActionResult { outcome: Outcome::Applied, changed_row: Some(log.rows[idx].id.clone()), removed_attachment: None }
}

/// Apply an edit, delete or reaction to `log` on behalf of `actor` (`MessageActionRules.apply`, :501-540). A reply
/// creates a row and is never handled here (`Ignored(Invalid)`). `sent_at` is the action time the sender stamped
/// (see `action_time`); it is clamped to `now` again (rule 6a).
pub fn apply(log: &mut ChatLog, action: &MessageAction, actor: &Actor, now: f64, sent_at: Option<f64>) -> ActionResult {
    type IsAuthor = Box<dyn Fn(&Row) -> bool>;
    let (is_author, reactor): (IsAuthor, Vec<u8>) = match actor {
        Actor::Local => (Box::new(|r: &Row| r.side == Side::Me), Vec::new()),
        Actor::Peer { identity, in_group: true } => {
            let id = identity.clone();
            (Box::new(move |r: &Row| r.side == Side::Peer && r.sender_peer_id.as_deref() == Some(id.as_slice())), identity.clone())
        }
        Actor::Peer { identity, in_group: false } => (Box::new(|r: &Row| r.side == Side::Peer), identity.clone()),
    };
    match action {
        MessageAction::Reply { .. } => ActionResult::ignored(Reason::Invalid),
        MessageAction::Edit { target, text } => apply_edit(log, target, text, now, sent_at, &*is_author),
        MessageAction::DeleteForEveryone { target } => apply_delete(log, target, now, &*is_author),
        MessageAction::Reaction { target, emoji } => apply_reaction(log, target, emoji.as_deref(), &reactor, now, sent_at),
    }
}

/// The receiver side time of an action: the sender's stamp, never later than the local clock (`messageActionTime`, :53-55).
pub fn action_time(stamp_ms: u64, now: f64) -> f64 {
    (stamp_ms as f64 / 1000.0).min(now)
}

/// `messageActionStamp` (:47-49): `sent_at_ms` of a time.
pub fn stamp_ms(t: f64) -> u64 {
    (t * 1000.0).round().max(0.0) as u64
}

/// The time to stamp a local action on its target (rule 6a, sender side; :454-467): now, but never earlier than my own
/// previous edit or reaction on the same row. Swift returns `previous + 1 ms` only when `previous >= now`, otherwise `now`
/// (PROTOCOL says `max(now, previous + 1 ms)`; the difference is below the 1 ms of the wire stamp).
pub fn local_action_time(log: &ChatLog, action: &MessageAction, now: f64) -> f64 {
    let previous = match action {
        MessageAction::Edit { target, .. } => locate(log, target, |r| r.side == Side::Me).and_then(|i| log.rows[i].edited_at),
        MessageAction::Reaction { target, .. } => {
            locate(log, target, |_| true).and_then(|i| log.rows[i].reactions.iter().find(|r| r.reactor.is_empty()).map(|r| r.at))
        }
        MessageAction::Reply { .. } | MessageAction::DeleteForEveryone { .. } => None,
    };
    match previous {
        Some(p) if p >= now => p + 0.001,
        _ => now,
    }
}

// ───── Receive side orchestration (ChatStore+MessageActions.swift, Swift `MessageActionFlow`) ─

/// The chat an action or row belongs to. `id` is the 33 byte contact identity (1:1) or the 16 byte group id, the
/// scope of the ledger; `queue_ttl` is the contact's message TTL (1:1) or [`MAX_RETENTION`] (groups,
/// ChatStore+MessageActions.swift:450, 638).
#[derive(Debug, Clone, PartialEq)]
pub struct Scope {
    pub id: Vec<u8>,
    pub in_group: bool,
    pub queue_ttl: f64,
}

impl Scope {
    pub fn one_to_one(contact_identity: Vec<u8>, ttl_seconds: f64) -> Self {
        Self { id: contact_identity, in_group: false, queue_ttl: ttl_seconds }
    }
    pub fn group(group_id: Vec<u8>) -> Self {
        Self { id: group_id, in_group: true, queue_ttl: MAX_RETENTION }
    }
}

/// Result of a received action: what changed in the log, and whether the ledger must be saved.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerOutcome {
    pub result: ActionResult,
    pub ledger_changed: bool,
}

/// Remember a deleted message so a retransmission cannot bring it back (rule 9; `registerTombstone`,
/// ChatStore+MessageActions.swift:358-365): the references of the row plus the id of the removed attachment.
fn register_tombstone(ledger: &mut Ledger, scope: &Scope, author: &[u8], row: &Row, removed: Option<&Attachment>, now: f64) {
    let mut refs = references(row);
    if let Some(a) = removed {
        refs.push(a.attachment_id.clone());
    }
    ledger.add_tombstones(&scope.id, &refs, author, now, scope.queue_ttl);
}

/// Settle the ledger after a peer's action (rules 9 and 10; `recordPeerAction`, ChatStore+MessageActions.swift:371-398).
/// `log` is the log AFTER the action was applied. Returns whether the ledger changed.
#[allow(clippy::too_many_arguments)]
fn record_peer_action(ledger: &mut Ledger, action: &MessageAction, result: &ActionResult, log: &ChatLog, scope: &Scope, author: &[u8], sent_at: f64, now: f64) -> bool {
    // Something already here under that reference, even by another author, is not "still to arrive" (:377-379).
    let exists = |t: &[u8; ID_LEN]| locate(log, t, |_| true).is_some();
    match (action, result.outcome) {
        (MessageAction::DeleteForEveryone { .. }, Outcome::Applied) => {
            if let Some(id) = &result.changed_row {
                if let Some(row) = log.rows.iter().find(|r| &r.id == id) {
                    register_tombstone(ledger, scope, author, row, result.removed_attachment.as_ref(), now);
                    return true;
                }
            }
            false
        }
        (MessageAction::Edit { target, text }, Outcome::Ignored(Reason::UnknownTarget)) if !exists(target) => {
            ledger.add_pending(&scope.id, target, author, PendingKind::Edit, Some(text), sent_at, now, scope.queue_ttl)
        }
        (MessageAction::DeleteForEveryone { target }, Outcome::Ignored(Reason::UnknownTarget)) if !exists(target) => {
            ledger.add_pending(&scope.id, target, author, PendingKind::Delete, None, sent_at, now, scope.queue_ttl)
        }
        _ => false,
    }
}

/// A received action from the authenticated sender `author` (`handleMessageAction` 1:1,
/// ChatStore+MessageActions.swift:525-537; `applyGroupAction` for groups, :627-639): apply rules 1 to 6a, then keep a
/// tombstone (delete applied) or a pending action (edit or delete whose target is not here, rule 10). `sent_at_ms` is
/// the sender's stamp; in a group it may be absent (then the action counts as sent at `now`). A reply is not an action
/// on a row: the host creates its row through [`receive_row`]. The acknowledgement is the host's and does not depend
/// on this result.
pub fn apply_action(log: &mut ChatLog, ledger: &mut Ledger, scope: &Scope, author: &[u8], action: &MessageAction, sent_at_ms: Option<u64>, now: f64) -> PeerOutcome {
    let sent_at = sent_at_ms.map(|ms| action_time(ms, now));
    let actor = Actor::Peer { identity: author.to_vec(), in_group: scope.in_group };
    let result = apply(log, action, &actor, now, sent_at);
    let ledger_changed = record_peer_action(ledger, action, &result, log, scope, author, sent_at.unwrap_or(now), now);
    PeerOutcome { result, ledger_changed }
}

/// A new inbound content row (text, reply, attachment) arrived and is already in `log` under `row_id`: apply the edits
/// and the delete that reached us before it did (rule 10; `applyPendingActions`,
/// ChatStore+MessageActions.swift:404-455). Authorship and the window are checked by the same rules as a live action;
/// the window runs from the row's creation, which is now. Returns one result per waiting action, edits first, then the delete.
pub fn on_row_arrived(log: &mut ChatLog, ledger: &mut Ledger, scope: &Scope, row_id: &str, now: f64) -> Vec<ActionResult> {
    let Some(row) = log.rows.iter().find(|r| r.id == row_id) else { return Vec::new() };
    let author = if scope.in_group {
        match &row.sender_peer_id {
            Some(a) => a.clone(),
            None => return Vec::new(),
        }
    } else {
        scope.id.clone()
    };
    let refs = references(row);
    let waiting = ledger.take_pending(&scope.id, &author, &refs, now);
    let mut results = Vec::new();
    for w in waiting {
        let Ok(target) = <[u8; ID_LEN]>::try_from(w.target.as_slice()) else { continue };
        let action = match w.kind {
            PendingKind::Edit => MessageAction::Edit { target, text: w.text.clone().unwrap_or_default() },
            PendingKind::Delete => MessageAction::DeleteForEveryone { target },
        };
        let actor = Actor::Peer { identity: author.clone(), in_group: scope.in_group };
        let result = apply(log, &action, &actor, now, Some(w.sent_at));
        if matches!(action, MessageAction::DeleteForEveryone { .. }) && result.outcome == Outcome::Applied {
            record_peer_action(ledger, &action, &result, log, scope, &author, w.sent_at, now);
        }
        results.push(result);
    }
    results
}

/// Whether an inbound content row must be dropped because its message was deleted for everyone (rule 9): one of its
/// references is tombstoned for the same author in the same chat. The host still acknowledges it and, for a completed
/// attachment, erases the received file.
pub fn inbound_is_tombstoned(ledger: &Ledger, scope: &Scope, row: &Row, author: &[u8], now: f64) -> bool {
    ledger.is_tombstoned_any(&scope.id, &references(row), author, now)
}

/// What became of an inbound row.
#[derive(Debug, Clone, PartialEq)]
pub struct RowArrival {
    /// Dropped by a tombstone: no row was created (rule 9).
    pub dropped: bool,
    /// Waiting actions applied after the row was appended (rule 10), in order.
    pub results: Vec<ActionResult>,
}

/// The whole arrival of an inbound text, reply or attachment row (ChatStore.swift:5139-5178, the attachment path
/// :5218-5248, the group paths ChatStoreGroups.swift:1318-1335 and 2187-2206): tombstone check, append to the log, apply
/// waiting actions. The author is the contact (1:1) or the row's sender (group).
pub fn receive_row(log: &mut ChatLog, ledger: &mut Ledger, scope: &Scope, row: Row, now: f64) -> RowArrival {
    let author = if scope.in_group { row.sender_peer_id.clone() } else { Some(scope.id.clone()) };
    if let Some(a) = &author {
        if inbound_is_tombstoned(ledger, scope, &row, a, now) {
            return RowArrival { dropped: true, results: Vec::new() };
        }
    }
    let id = row.id.clone();
    log.rows.push(row);
    let results = on_row_arrived(log, ledger, scope, &id, now);
    RowArrival { dropped: false, results }
}

// ───── Send side ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionClass {
    Edit,
    Delete,
    Reaction,
}

impl ActionClass {
    fn name(self) -> &'static str {
        match self {
            Self::Edit => "edit",
            Self::Delete => "delete",
            Self::Reaction => "reaction",
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `scope hex | class | target hex` (ChatStore+MessageActions.swift:13-16).
pub fn action_key(scope: &[u8], class: ActionClass, target: &[u8]) -> String {
    format!("{}|{}|{}", hex(scope), class.name(), hex(target))
}

/// The key under which a new action is remembered, and the keys of the earlier ones it supersedes; a delete also
/// supersedes a pending edit (ChatStore+MessageActions.swift:33-45). A reply has none.
pub fn superseded_keys(action: &MessageAction, scope: &[u8]) -> (Option<String>, Vec<String>) {
    match action {
        MessageAction::Edit { target, .. } => {
            let k = action_key(scope, ActionClass::Edit, target);
            (Some(k.clone()), vec![k])
        }
        MessageAction::DeleteForEveryone { target } => {
            let k = action_key(scope, ActionClass::Delete, target);
            (Some(k.clone()), vec![action_key(scope, ActionClass::Edit, target), k])
        }
        MessageAction::Reaction { target, .. } => {
            let k = action_key(scope, ActionClass::Reaction, target);
            (Some(k.clone()), vec![k])
        }
        MessageAction::Reply { .. } => (None, Vec::new()),
    }
}

/// The outbox id of the latest action per key (`pendingActionEntries`, ChatStore.swift:2953). Process local, never persisted.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ActionTracker {
    entries: HashMap<String, MessageId>,
}

impl ActionTracker {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn get(&self, key: &str) -> Option<&MessageId> {
        self.entries.get(key)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&String, &MessageId)> {
        self.entries.iter()
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Withdraw an earlier, not yet acknowledged action from the outbox, so a delayed retry cannot overtake its
    /// successor (`withdrawPendingAction`, ChatStore+MessageActions.swift:20-27). Returns the outbox id removed.
    pub fn withdraw(&mut self, key: &str, outbox: &mut Outbox) -> Option<MessageId> {
        let old = self.entries.remove(key)?;
        let e = outbox.get(&old)?;
        if e.delivered_at.is_some() || e.failed_at.is_some() {
            return None;
        }
        outbox.remove(&old);
        Some(old)
    }

    /// Forget bookkeeping for actions whose outbox entry is gone, delivered or failed (:51-56).
    pub fn prune(&mut self, outbox: &Outbox) {
        self.entries.retain(|_, id| outbox.get(id).is_some_and(|e| e.delivered_at.is_none() && e.failed_at.is_none()));
    }
}

/// A local action that passed the local rules, ready to be shipped.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LocalPlan {
    /// The action time (never earlier than my previous edit or reaction on the target).
    pub when: f64,
    /// `sent_at_ms` to put in the body.
    pub sent_at_ms: u64,
}

/// Check a local action BEFORE anything goes on the wire (`performOneToOne`, ChatStore+MessageActions.swift:209-224;
/// `performGroup` :583-591): the stamp (`local_action_time`), the codec (empty or oversize text, bad emoji) and the
/// same rules as a received action with the local user as author, on a copy of the log. `None`: refuse
/// ("Couldn't change this message").
pub fn plan_local(log: &ChatLog, action: &MessageAction, now: f64) -> Option<LocalPlan> {
    let when = local_action_time(log, action, now);
    let sent_at_ms = stamp_ms(when);
    crate::envelope::encode_action_body(action, sent_at_ms).ok()?;
    let mut probe = log.clone();
    (apply(&mut probe, action, &Actor::Local, when, None).outcome == Outcome::Applied).then_some(LocalPlan { when, sent_at_ms })
}

/// What a local action did after it was handed to the transport.
#[derive(Debug, Clone, PartialEq)]
pub struct LocalCommit {
    pub result: ActionResult,
    /// Outbox entries withdrawn (earlier edit, delete or reaction for the same target, not yet acknowledged).
    pub withdrawn: Vec<MessageId>,
}

/// After the action was handed to the transport (`performOneToOne`, ChatStore+MessageActions.swift:228-238): withdraw
/// the superseded actions of the same target from the outbox, remember this one, then apply it to my own row (author =
/// own rows). `message_id` is the outbox id the transport used. Group actions are not acknowledged and are not tracked
/// (`track: false`).
#[allow(clippy::too_many_arguments)]
pub fn commit_local(log: &mut ChatLog, tracker: &mut ActionTracker, outbox: &mut Outbox, scope: &[u8], action: &MessageAction, message_id: MessageId, when: f64, track: bool) -> LocalCommit {
    let mut withdrawn = Vec::new();
    if track {
        let (own, supersede) = superseded_keys(action, scope);
        for k in supersede.iter().filter(|k| Some(*k) != own.as_ref()) {
            withdrawn.extend(tracker.withdraw(k, outbox));
        }
        if let Some(own) = own {
            withdrawn.extend(tracker.withdraw(&own, outbox));
            tracker.entries.insert(own, message_id);
        }
        tracker.prune(outbox);
    }
    let result = apply(log, action, &Actor::Local, when, None);
    LocalCommit { result, withdrawn }
}

/// Delete for everyone also cancels the original message and its attachment chunks while they are unacknowledged
/// (`withdrawUndeliveredOriginal`, ChatStore+MessageActions.swift:257-269). `row` is the row as it was BEFORE the
/// delete. Returns the removed outbox ids, sorted.
pub fn withdraw_undelivered_original(outbox: &mut Outbox, row: &Row) -> Vec<MessageId> {
    let mut ids: Vec<MessageId> = outbox
        .entries()
        .filter(|e| {
            e.delivered_at.is_none()
                && (row.message_id.as_deref().is_some_and(|m| e.message_id.as_slice() == m)
                    || (row.group_message_id.is_some() && e.group_message_id == row.group_message_id)
                    || (row.attachment.is_some() && e.attachment_id.is_some() && e.attachment_id == row.attachment.as_ref().map(|a| a.attachment_id.clone())))
        })
        .map(|e| e.message_id)
        .collect();
    ids.sort();
    for id in &ids {
        outbox.remove(id);
    }
    ids
}

// ───── Our own other devices (stage 4, ChatStore+SiblingSync.swift) ────────────────────────────────────

/// An edit, a delete for everyone or a reaction that another device of OUR account made (`applySiblingAction`). The rules
/// are those of a local action (`Actor::Local`: rows of ours only, the reaction is ours), the ordering is the sender's
/// stamp as for a peer's action, the tombstone or pending entry is kept under our own identity as author.
pub fn apply_own_device_action(log: &mut ChatLog, ledger: &mut Ledger, scope: &Scope, own: &[u8], action: &MessageAction, sent_at_ms: u64, now: f64) -> PeerOutcome {
    let sent_at = action_time(sent_at_ms, now);
    let result = apply(log, action, &Actor::Local, now, Some(sent_at));
    let ledger_changed = record_peer_action(ledger, action, &result, log, scope, own, sent_at, now);
    PeerOutcome { result, ledger_changed }
}

/// A row our own other device sent is already in `log` under `row_id`: apply the edits and the delete that overtook it
/// (`applyPendingSiblingActions`).
pub fn on_own_device_row_arrived(log: &mut ChatLog, ledger: &mut Ledger, scope: &Scope, own: &[u8], row_id: &str, now: f64) -> Vec<ActionResult> {
    let Some(row) = log.rows.iter().find(|r| r.id == row_id) else { return Vec::new() };
    let refs = references(row);
    let waiting = ledger.take_pending(&scope.id, own, &refs, now);
    let mut results = Vec::new();
    for w in waiting {
        let Ok(target) = <[u8; ID_LEN]>::try_from(w.target.as_slice()) else { continue };
        let action = match w.kind {
            PendingKind::Edit => MessageAction::Edit { target, text: w.text.clone().unwrap_or_default() },
            PendingKind::Delete => MessageAction::DeleteForEveryone { target },
        };
        let result = apply(log, &action, &Actor::Local, now, Some(w.sent_at));
        if matches!(action, MessageAction::DeleteForEveryone { .. }) && result.outcome == Outcome::Applied {
            record_peer_action(ledger, &action, &result, log, scope, own, w.sent_at, now);
        }
        results.push(result);
    }
    results
}
