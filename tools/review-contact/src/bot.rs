//! The behaviour of the review contact: what it answers, to whom, and how often (docs/REVIEW-CONTACT.md 3 and 5).
//!
//! It reacts to the events of the messenger and does nothing on its own initiative except forgetting idle conversations.
//! It never writes a message content to disk, to a log or to a second conversation.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pizzini_client_core::actions::Side;
use pizzini_client_core::envelope::{Inner, MessageAction};
use pizzini_client_core::messenger::{Messenger, MessengerEvent};
use tokio::sync::{mpsc, Semaphore};

use crate::activity::{Activity, Retention};

/// The sentence every automatic reply carries. Also what the loop guard looks for.
pub const NOTICE: &str = "Automatic reply from the Pizzini review contact.";
const NOT_STORED: &str = "Nothing you send here is stored.";
const FILE_NOT_STORED: &str = "The file was not saved.";
/// Longest echo of a text, in characters.
const ECHO_MAX_CHARS: usize = 200;
const NAME_MAX_CHARS: usize = 80;
/// Message ids remembered to answer a redelivered message once.
const SEEN_IDS: usize = 512;

#[derive(Debug, Clone)]
pub struct Limits {
    /// Replies per conversation per window.
    pub per_scope: usize,
    /// Replies over all conversations per window.
    pub global: usize,
    pub window: Duration,
    /// Groups this device joins; more invitations are declined.
    pub max_groups: usize,
    /// Replies being sent at the same time.
    pub in_flight: usize,
    pub retention: Retention,
}

impl Default for Limits {
    fn default() -> Self {
        Self { per_scope: 10, global: 120, window: Duration::from_secs(60), max_groups: 50, in_flight: 8, retention: Retention::default() }
    }
}

#[derive(Debug, Default)]
pub struct Counters {
    pub texts: AtomicU64,
    pub files: AtomicU64,
    pub group_texts: AtomicU64,
    pub groups_joined: AtomicU64,
    pub replies_dropped: AtomicU64,
}

pub struct Bot {
    m: Messenger,
    limits: Limits,
    activity: Arc<Mutex<Activity>>,
    counters: Arc<Counters>,
    gate: Arc<Semaphore>,
    rate: Arc<Mutex<Rate>>,
    seen: SeenIds,
    verbose: bool,
}

#[derive(Default)]
struct Rate {
    per_scope: HashMap<Vec<u8>, VecDeque<Instant>>,
    global: VecDeque<Instant>,
}

#[derive(Default)]
struct SeenIds {
    order: VecDeque<[u8; 16]>,
    set: HashSet<[u8; 16]>,
}

impl SeenIds {
    /// True when the id is new.
    fn first_time(&mut self, id: [u8; 16]) -> bool {
        if !self.set.insert(id) {
            return false;
        }
        self.order.push_back(id);
        if self.order.len() > SEEN_IDS {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `text` cut to `max` characters, with an ellipsis when something was cut; control characters other than a line break are
/// dropped (they would only make the echo a way to smuggle terminal codes into someone else's log).
pub fn clip(text: &str, max: usize) -> String {
    let clean: String = text.chars().filter(|c| *c == '\n' || !c.is_control()).collect();
    let mut it = clean.chars();
    let head: String = it.by_ref().take(max).collect();
    if it.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

pub fn echo_text(text: &str) -> String {
    format!("Echo: {}\n\n{NOTICE} {NOT_STORED}", clip(text, ECHO_MAX_CHARS))
}

pub fn file_text(name: &str, size: u64) -> String {
    format!("Received your file \"{}\" ({} bytes).\n\n{NOTICE} {FILE_NOT_STORED}", clip(name, NAME_MAX_CHARS), size)
}

pub fn greeting_text() -> String {
    format!("Hello. I answer every message in this group with an echo, and every file with a confirmation.\n\n{NOTICE} {NOT_STORED}")
}

/// Another copy of this bot (or anything quoting it) must not start a conversation that never ends.
pub fn is_automatic(text: &str) -> bool {
    text.to_lowercase().contains(&NOTICE.to_lowercase()[..NOTICE.len() - 1])
}

impl Bot {
    pub fn new(m: Messenger, limits: Limits, activity: Arc<Mutex<Activity>>, counters: Arc<Counters>) -> Self {
        let gate = Arc::new(Semaphore::new(limits.in_flight.max(1)));
        let verbose = std::env::var("PIZZINI_RC_DIAG").is_ok_and(|v| v == "1");
        Self { m, limits, activity, counters, gate, rate: Arc::new(Mutex::new(Rate::default())), seen: SeenIds::default(), verbose }
    }

    /// The event loop. Ends when the messenger is dropped.
    pub async fn run(mut self, mut rx: mpsc::Receiver<MessengerEvent>) {
        while let Some(ev) = rx.recv().await {
            self.handle(ev).await;
        }
    }

    fn touch(&self, scope: &[u8], talked: bool) {
        if let Ok(mut a) = self.activity.lock() {
            a.touch(scope, unix_now(), talked);
        }
    }

    /// May a reply go to `scope` now? Counts it when it may.
    fn allow(&self, scope: &[u8]) -> bool {
        let now = Instant::now();
        let Ok(mut r) = self.rate.lock() else { return false };
        let window = self.limits.window;
        while r.global.front().is_some_and(|t| now.duration_since(*t) > window) {
            r.global.pop_front();
        }
        let q = r.per_scope.entry(scope.to_vec()).or_default();
        while q.front().is_some_and(|t| now.duration_since(*t) > window) {
            q.pop_front();
        }
        if q.len() >= self.limits.per_scope || r.global.len() >= self.limits.global {
            self.counters.replies_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        r.per_scope.get_mut(scope).expect("just inserted").push_back(now);
        r.global.push_back(now);
        if r.per_scope.len() > 2048 {
            r.per_scope.retain(|_, q| !q.is_empty());
        }
        true
    }

    /// Send `text` to a contact (33 bytes) or into a group (16 bytes) in the background.
    fn reply(&self, scope: &[u8], text: String) {
        if !self.allow(scope) {
            return;
        }
        let Ok(permit) = self.gate.clone().try_acquire_owned() else {
            self.counters.replies_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let m = self.m.clone();
        let scope = scope.to_vec();
        tokio::spawn(async move {
            let _permit = permit;
            if scope.len() == 16 {
                let _ = m.send_group_text(&scope, &text, None).await;
            } else {
                let _ = m.send_text(&scope, &text).await;
            }
            // Sending adds a row of our own to the conversation; it goes with the rest.
            m.discard_rows(&scope);
        });
    }

    async fn handle(&mut self, ev: MessengerEvent) {
        match ev {
            MessengerEvent::Received { receipt, from, message_id, inner, needs_ack, .. } => {
                // Nothing of the message is kept, so there is nothing to save before the acknowledgement.
                if needs_ack {
                    let _ = self.m.confirm_received(receipt).await;
                }
                if !self.seen.first_time(message_id) {
                    return;
                }
                let text = match inner {
                    Inner::Chat { text, .. } => Some(text),
                    Inner::Action { action: MessageAction::Reply { text, .. }, .. } => Some(text),
                    _ => None,
                };
                self.touch(&from, text.is_some());
                if let Some(text) = text {
                    if is_automatic(&text) {
                        return;
                    }
                    self.counters.texts.fetch_add(1, Ordering::Relaxed);
                    self.reply(&from, echo_text(&text));
                }
            }
            MessengerEvent::RowAdded { scope, row_id } => {
                if scope.len() == 16 {
                    // A group message: the text is only in the row.
                    let row = self.m.rows(&scope).into_iter().find(|r| r.id == row_id);
                    if let Some(row) = row {
                        let from_peer = row.side == Side::Peer && row.sender_peer_id.as_deref().is_some_and(|s| s != self.m.own_identity().as_slice());
                        if from_peer {
                            self.touch(&scope, true);
                            let is_text = matches!(row.kind, pizzini_client_core::actions::RowKind::Text) && row.deleted_at.is_none();
                            if is_text && !is_automatic(&row.text) {
                                self.counters.group_texts.fetch_add(1, Ordering::Relaxed);
                                self.reply(&scope, echo_text(&row.text));
                            }
                        }
                    }
                }
                self.m.discard_rows(&scope);
            }
            MessengerEvent::AttachmentComplete { scope, from, row_id, completion } => {
                let (name, size) = (completion.sanitized_filename.clone(), completion.total_size);
                drop(completion);
                self.touch(&from, true);
                self.counters.files.fetch_add(1, Ordering::Relaxed);
                if row_id.is_some() {
                    self.reply(&scope, file_text(&name, size));
                }
                self.m.discard_rows(&scope);
            }
            MessengerEvent::GroupInvitation { group_id, .. } => {
                let joined = self.m.groups().len();
                if joined >= self.limits.max_groups {
                    let _ = self.m.decline_group_invitation(&group_id);
                    return;
                }
                if self.m.accept_group_invitation(&group_id).await.is_ok() {
                    self.counters.groups_joined.fetch_add(1, Ordering::Relaxed);
                    self.touch(&group_id, false);
                    // Best effort: the members' chains may need a moment, a missed greeting costs nothing.
                    let (m, gate) = (self.m.clone(), self.gate.clone());
                    tokio::spawn(async move {
                        let Ok(_permit) = gate.try_acquire_owned() else { return };
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        let _ = m.send_group_text(&group_id, &greeting_text(), None).await;
                        m.discard_rows(&group_id);
                    });
                }
            }
            MessengerEvent::SessionReplacementHeld { peer, device, .. } => {
                // A reviewer who reinstalled the app starts a new session under the same identity. There is no safety number
                // to compare for a public contact, so the replacement is taken (docs/REVIEW-CONTACT.md 4.3).
                self.m.accept_session_replacement(&peer, device).await;
            }
            MessengerEvent::StateChanged => {
                let _ = self.m.flush_state();
            }
            MessengerEvent::Diag(line) => {
                if self.verbose {
                    eprintln!("diag: {line}");
                }
            }
            _ => {}
        }
    }
}

/// Forget what has been idle too long. Returns (contacts removed, groups left).
pub async fn forget_idle(m: &Messenger, activity: &Mutex<Activity>, r: &Retention) -> (usize, usize) {
    let now = unix_now();
    let (mut dead_contacts, mut dead_groups) = (Vec::new(), Vec::new());
    {
        let Ok(mut a) = activity.lock() else { return (0, 0) };
        let mut keep: HashSet<Vec<u8>> = HashSet::new();
        for c in m.contacts() {
            keep.insert(c.identity.clone());
            if a.expired(&c.identity, true, c.session_established, now, r) {
                dead_contacts.push(c.identity);
            }
        }
        for g in m.groups() {
            let id = g.id.to_vec();
            keep.insert(id.clone());
            if a.expired(&id, false, true, now, r) {
                dead_groups.push(id);
            }
        }
        a.retain_only(&keep);
    }
    let (mut c, mut g) = (0, 0);
    for id in dead_groups {
        if m.leave_group(&id).await.is_ok() {
            g += 1;
        }
        // Whether or not leaving reached the others, the group is gone from this device.
        if m.group(&id).is_some() {
            let _ = m.decline_group_invitation(&id);
        }
        if let Ok(mut a) = activity.lock() {
            a.forget(&id);
        }
    }
    for id in dead_contacts {
        if m.delete_contact(&id).await {
            c += 1;
        }
        m.discard_rows(&id);
        if let Ok(mut a) = activity.lock() {
            a.forget(&id);
        }
    }
    (c, g)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_is_clipped_and_cleaned() {
        let long = "x".repeat(500);
        let e = echo_text(&long);
        assert!(e.starts_with("Echo: xxxx"));
        assert!(e.contains('…'));
        assert!(e.chars().count() < 320);
        assert_eq!(clip("a\u{1b}[31mb\nc", 50), "a[31mb\nc", "escape and other control characters are dropped");
        assert_eq!(clip("héllo", 50), "héllo");
    }

    #[test]
    fn the_loop_guard_sees_its_own_notice() {
        assert!(is_automatic(&echo_text("hi")));
        assert!(is_automatic(&file_text("a.jpg", 3)));
        assert!(is_automatic(&greeting_text()));
        assert!(is_automatic("AUTOMATIC REPLY from the pizzini review contact"));
        assert!(!is_automatic("hello there"));
    }

    #[test]
    fn dedupe_ring_forgets_the_oldest() {
        let mut s = SeenIds::default();
        assert!(s.first_time([1; 16]));
        assert!(!s.first_time([1; 16]));
        for i in 0..SEEN_IDS {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64 + 10).to_be_bytes());
            assert!(s.first_time(id));
        }
        assert!(s.first_time([1; 16]), "after 512 newer ids the first one is forgotten");
    }
}
