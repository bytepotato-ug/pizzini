//! Receive side dedup of message actions: the tombstone list and the pending list (PROTOCOL 11.7 rules 9 and 10).
//! A port of `pizzini/pizzini/MessageActionLedger.swift`, with the same windows and caps.
//!
//! What this is for: the sender re-encrypts a retry, and a chat message is deliberately NOT deduplicated by its
//! message id (F-PAIR-03, ChatStore.swift `handleChatPayload`), so a retry that overtakes a delete would bring the
//! message back. A tombstone remembers the references of a message deleted for everyone; a pending action keeps an
//! edit or delete that arrived before its target. The duplicate ratchet message (`is_duplicate`) is the other
//! dedup, done by libsignal and surfaced by `DeviceStore::seal_receive`; it never gets a second ACK.
//!
//! Times are unix seconds as `f64`. Ordering ties (equal expiry) are decided by insertion order here; Swift's
//! `sort` makes no promise, so the golden vectors never depend on a tie.

use std::collections::HashMap;

use crate::envelope::{limits, ID_LEN};

/// 7 days (MessageActionLedger.swift:27).
pub const MAX_RETENTION: f64 = 7.0 * 24.0 * 60.0 * 60.0;
pub const MAX_TOMBSTONES: usize = 2000;
/// Per chat AND author. Together with the eviction order of [`evict_over_cap`], one group member cannot push another's
/// entries out (:31).
pub const MAX_TOMBSTONES_PER_AUTHOR: usize = 200;
pub const MAX_PENDING: usize = 128;
pub const MAX_PENDING_PER_AUTHOR: usize = 16;

/// Shrink `items` to `cap`. Each step drops the oldest entry of the author who holds the most entries over all chats
/// (ties: the chat where that author holds the most, then the oldest), so whoever fills the list loses own entries first.
fn evict_over_cap<T>(items: &mut Vec<T>, cap: usize, key: impl Fn(&T) -> (&Vec<u8>, &Vec<u8>, f64)) {
    while items.len() > cap {
        let mut by_author: HashMap<&[u8], usize> = HashMap::new();
        let mut by_chat: HashMap<(&[u8], &[u8]), usize> = HashMap::new();
        for item in items.iter() {
            let (scope, author, _) = key(item);
            *by_author.entry(author).or_default() += 1;
            *by_chat.entry((scope, author)).or_default() += 1;
        }
        let rank = |item: &T| {
            let (scope, author, expires_at) = key(item);
            (by_author[author.as_slice()], by_chat[&(scope.as_slice(), author.as_slice())], expires_at)
        };
        let victim = (0..items.len()).max_by(|&a, &b| {
            let (a, b) = (rank(&items[a]), rank(&items[b]));
            // The larger counts first, then the earlier expiry; `max_by` keeps the later of equals, so reverse the age.
            a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(b.2.total_cmp(&a.2))
        });
        let Some(victim) = victim else { return };
        items.remove(victim);
    }
}

/// `min(7 days, 48 hours + queue TTL)` (:33-35).
pub fn retention(queue_ttl: f64) -> f64 {
    MAX_RETENTION.min(limits::EDIT_DELETE_WINDOW_SECS as f64 + queue_ttl.max(0.0))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Tombstone {
    /// 33 byte contact identity (1:1) or the group id.
    pub scope: Vec<u8>,
    pub reference: Vec<u8>,
    /// The authenticated sender whose message it was.
    pub author: Vec<u8>,
    pub expires_at: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingKind {
    Edit = 1,
    Delete = 2,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Pending {
    pub scope: Vec<u8>,
    pub target: Vec<u8>,
    pub author: Vec<u8>,
    pub kind: PendingKind,
    pub text: Option<String>,
    /// The sender's time of the action, already clamped to the arrival time.
    pub sent_at: f64,
    pub expires_at: f64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Ledger {
    tombstones: Vec<Tombstone>,
    pending: Vec<Pending>,
}

impl Ledger {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn tombstones(&self) -> &[Tombstone] {
        &self.tombstones
    }
    pub fn pending(&self) -> &[Pending] {
        &self.pending
    }
    pub fn from_parts(tombstones: Vec<Tombstone>, pending: Vec<Pending>) -> Self {
        Self { tombstones, pending }
    }

    /// Drop expired entries; true when anything changed (:84-90).
    pub fn prune(&mut self, now: f64) -> bool {
        let (t, p) = (self.tombstones.len(), self.pending.len());
        self.tombstones.retain(|x| x.expires_at > now);
        self.pending.retain(|x| x.expires_at > now);
        t != self.tombstones.len() || p != self.pending.len()
    }

    pub fn is_tombstoned(&self, scope: &[u8], reference: &[u8], author: &[u8], now: f64) -> bool {
        self.tombstones.iter().any(|t| t.scope == scope && t.reference == reference && t.author == author && t.expires_at > now)
    }

    pub fn is_tombstoned_any(&self, scope: &[u8], refs: &[Vec<u8>], author: &[u8], now: f64) -> bool {
        refs.iter().any(|r| self.is_tombstoned(scope, r, author, now))
    }

    /// Remember the references of a deleted message (:104-118). References that are not 16 bytes are ignored.
    pub fn add_tombstones(&mut self, scope: &[u8], refs: &[Vec<u8>], author: &[u8], now: f64, queue_ttl: f64) {
        let expires = now + retention(queue_ttl);
        let mut seen: Vec<&Vec<u8>> = Vec::new();
        for r in refs {
            if r.len() != ID_LEN || seen.contains(&r) {
                continue;
            }
            seen.push(r);
            self.tombstones.retain(|t| !(t.scope == scope && &t.reference == r && t.author == author));
            self.tombstones.push(Tombstone { scope: scope.to_vec(), reference: r.clone(), author: author.to_vec(), expires_at: expires });
        }
        self.enforce_tombstone_caps(scope, author);
        // A tombstoned target never needs a pending action.
        self.pending.retain(|p| !(p.scope == scope && p.author == author && refs.contains(&p.target)));
    }

    fn enforce_tombstone_caps(&mut self, scope: &[u8], author: &[u8]) {
        let mut mine: Vec<&Tombstone> = self.tombstones.iter().filter(|t| t.scope == scope && t.author == author).collect();
        if mine.len() > MAX_TOMBSTONES_PER_AUTHOR {
            mine.sort_by(|a, b| a.expires_at.partial_cmp(&b.expires_at).unwrap_or(std::cmp::Ordering::Equal));
            let drop: Vec<Vec<u8>> = mine.iter().take(mine.len() - MAX_TOMBSTONES_PER_AUTHOR).map(|t| t.reference.clone()).collect();
            self.tombstones.retain(|t| !(t.scope == scope && t.author == author && drop.contains(&t.reference)));
        }
        evict_over_cap(&mut self.tombstones, MAX_TOMBSTONES, |t| (&t.scope, &t.author, t.expires_at));
    }

    /// Remember an edit or delete whose target is not here yet (:140-180). Returns whether it was kept: not when the
    /// target is tombstoned, when a newer or stronger action for the same target waits, or when the payload is unacceptable.
    #[allow(clippy::too_many_arguments)]
    pub fn add_pending(&mut self, scope: &[u8], target: &[u8], author: &[u8], kind: PendingKind, text: Option<&str>, sent_at: f64, now: f64, queue_ttl: f64) -> bool {
        if target.len() != ID_LEN {
            return false;
        }
        if self.is_tombstoned(scope, target, author, now) {
            return false;
        }
        if kind == PendingKind::Edit {
            match text {
                Some(t) if t.len() <= limits::MAX_TEXT_BYTES => {}
                _ => return false,
            }
        }
        let same = |p: &Pending| p.scope == scope && p.target == target && p.author == author;
        // A waiting delete beats any edit. A newer edit replaces an older one.
        if kind == PendingKind::Edit && self.pending.iter().any(|p| same(p) && p.kind == PendingKind::Delete) {
            return false;
        }
        if let Some(old) = self.pending.iter().find(|p| same(p) && p.kind == kind) {
            if old.sent_at > sent_at {
                return false;
            }
        }
        self.pending.retain(|p| !(same(p) && (p.kind == kind || kind == PendingKind::Delete)));
        self.pending.push(Pending {
            scope: scope.to_vec(),
            target: target.to_vec(),
            author: author.to_vec(),
            kind,
            text: if kind == PendingKind::Edit { text.map(str::to_string) } else { None },
            sent_at,
            expires_at: now + retention(queue_ttl),
        });
        let mut mine: Vec<Pending> = self.pending.iter().filter(|p| p.scope == scope && p.author == author).cloned().collect();
        if mine.len() > MAX_PENDING_PER_AUTHOR {
            mine.sort_by(|a, b| a.expires_at.partial_cmp(&b.expires_at).unwrap_or(std::cmp::Ordering::Equal));
            let n = mine.len() - MAX_PENDING_PER_AUTHOR;
            for v in mine.into_iter().take(n) {
                if let Some(i) = self.pending.iter().position(|p| *p == v) {
                    self.pending.remove(i);
                }
            }
        }
        evict_over_cap(&mut self.pending, MAX_PENDING, |p| (&p.scope, &p.author, p.expires_at));
        true
    }

    /// Remove and return the waiting actions that name one of `references` and were sent by `author`: edits first,
    /// then the delete, each oldest first (:184-196).
    pub fn take_pending(&mut self, scope: &[u8], author: &[u8], references: &[Vec<u8>], now: f64) -> Vec<Pending> {
        let hit = |p: &Pending| p.scope == scope && p.author == author && p.expires_at > now && references.contains(&p.target);
        let mut hits: Vec<Pending> = self.pending.iter().filter(|p| hit(p)).cloned().collect();
        if hits.is_empty() {
            return hits;
        }
        self.pending.retain(|p| !hits.contains(p));
        hits.sort_by(|a, b| {
            (a.kind as u8).cmp(&(b.kind as u8)).then(a.sent_at.partial_cmp(&b.sent_at).unwrap_or(std::cmp::Ordering::Equal))
        });
        hits
    }

    /// Forget everything about one chat (:199-202).
    pub fn remove_scope(&mut self, scope: &[u8]) {
        self.tombstones.retain(|t| t.scope != scope);
        self.pending.retain(|p| p.scope != scope);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: [u8; 33] = [5; 33];
    const A: [u8; 33] = [6; 33];

    #[test]
    fn retention_is_window_plus_queue_capped_at_a_week() {
        assert_eq!(retention(86_400.0), 3.0 * 86_400.0);
        assert_eq!(retention(7.0 * 86_400.0), MAX_RETENTION);
        assert_eq!(retention(-5.0), 2.0 * 86_400.0);
    }

    #[test]
    fn tombstone_blocks_retransmission_until_expiry() {
        let mut l = Ledger::new();
        l.add_tombstones(&S, &[vec![1; 16], vec![2; 3]], &A, 1000.0, 86_400.0);
        assert!(l.is_tombstoned(&S, &[1; 16], &A, 1001.0));
        assert!(!l.is_tombstoned(&S, &[2; 3], &A, 1001.0), "only 16 byte references count");
        assert!(!l.is_tombstoned(&S, &[1; 16], &S, 1001.0), "keyed by author");
        assert!(l.prune(1000.0 + 3.0 * 86_400.0));
        assert!(l.tombstones().is_empty());
    }

    #[test]
    fn pending_rules() {
        let mut l = Ledger::new();
        assert!(l.add_pending(&S, &[1; 16], &A, PendingKind::Edit, Some("a"), 10.0, 20.0, 0.0));
        assert!(!l.add_pending(&S, &[1; 16], &A, PendingKind::Edit, Some("old"), 5.0, 21.0, 0.0), "older edit loses");
        assert!(l.add_pending(&S, &[1; 16], &A, PendingKind::Delete, None, 30.0, 22.0, 0.0));
        assert!(!l.add_pending(&S, &[1; 16], &A, PendingKind::Edit, Some("b"), 40.0, 23.0, 0.0), "a waiting delete beats edits");
        assert_eq!(l.pending().len(), 1);
        let got = l.take_pending(&S, &A, &[vec![1; 16]], 24.0);
        assert_eq!(got.len(), 1);
        assert!(l.pending().is_empty());
    }

    #[test]
    fn caps() {
        let mut l = Ledger::new();
        for i in 0..250u32 {
            let mut r = vec![0u8; 16];
            r[..4].copy_from_slice(&i.to_be_bytes());
            l.add_tombstones(&S, &[r], &A, 1000.0 + f64::from(i), 0.0);
        }
        assert_eq!(l.tombstones().len(), MAX_TOMBSTONES_PER_AUTHOR);
        assert!(!l.is_tombstoned(&S, &[0; 16], &A, 1001.0), "the earliest went first");
    }

    fn who(n: u8) -> Vec<u8> {
        vec![n; 33]
    }

    fn reference(n: usize) -> Vec<u8> {
        let mut r = vec![0u8; ID_LEN];
        r[..8].copy_from_slice(&(n as u64).to_be_bytes());
        r
    }

    #[test]
    fn filling_the_pending_list_over_many_chats_leaves_another_authors_deletion() {
        let mut l = Ledger::new();
        assert!(l.add_pending(&who(1), &reference(1), &who(2), PendingKind::Delete, None, 0.0, 0.0, 0.0));
        let mut n = 100;
        for chat in 10..19u8 {
            for _ in 0..MAX_PENDING_PER_AUTHOR {
                n += 1;
                l.add_pending(&who(chat), &reference(n), &who(3), PendingKind::Delete, None, n as f64, n as f64, 0.0);
            }
        }
        assert_eq!(l.pending().len(), MAX_PENDING);
        assert!(l.pending().iter().any(|p| p.author == who(2) && p.target == reference(1)), "the honest deletion stays");
    }

    #[test]
    fn filling_the_tombstones_over_many_chats_leaves_another_authors_entry() {
        let mut l = Ledger::new();
        l.add_tombstones(&who(1), &[reference(1)], &who(2), 0.0, 0.0);
        let mut n = 100;
        for chat in 10..21u8 {
            let refs: Vec<_> = (0..MAX_TOMBSTONES_PER_AUTHOR)
                .map(|_| {
                    n += 1;
                    reference(n)
                })
                .collect();
            l.add_tombstones(&who(chat), &refs, &who(3), n as f64, 0.0);
        }
        assert_eq!(l.tombstones().len(), MAX_TOMBSTONES);
        assert!(l.is_tombstoned(&who(1), &reference(1), &who(2), 1.0), "the honest entry stays");
    }
}
