//! Sender side outbox: queue, retry, expiry, ordering, status rollups. A port of
//! `pizzini/pizzini/Outbox.swift` plus the walk in `ChatStore.swift` (`runRetryWalk`, :5397-5470) and the ACK
//! rules (`handleAckPayload`, :5358-5386). Times are unix seconds as `f64` (a Swift `Date` is a `Double`).
//!
//! The outbox holds only what the sender needs to settle a message: the sealed bytes, the base token until a
//! relay took the frame, the clock. Whether a retry mints a new token, and where the frame goes, is the
//! messenger's job (`messenger.rs`).

use std::collections::HashMap;

pub type MessageId = [u8; 16];

/// Cap on retries while no relay has accepted the original send (Outbox.swift:244).
pub const MAX_RETRIES: u32 = 10;
/// A pending entry becomes user retryable after this long (Outbox.swift:253).
pub const USER_RETRY_THRESHOLD: f64 = 60.0;
/// Terminal entries are dropped from the outbox this long after delivery or failure (ChatStore.swift:5455).
pub const POST_MORTEM: f64 = 24.0 * 60.0 * 60.0;

/// One more device's copy of an outbox message (Outbox.swift:131-181).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Companion {
    pub device: u8,
    pub sealed: Vec<u8>,
    /// Scrubbed with the primary's token once the entry is relayed (F-505).
    pub token: Vec<u8>,
}

/// `u8 n || n x (u8 device || u32 sealed_len || sealed || u16 token_len || token)` (Outbox.swift:141-153).
/// `None` for no companions, and for a list that cannot be represented (more than 255, a token over 65535 bytes).
pub fn encode_companions(list: Option<&[Companion]>) -> Option<Vec<u8>> {
    let list = list.filter(|l| !l.is_empty())?;
    let mut d = vec![u8::try_from(list.len()).ok()?];
    for c in list {
        d.push(c.device);
        d.extend_from_slice(&u32::try_from(c.sealed.len()).ok()?.to_be_bytes());
        d.extend_from_slice(&c.sealed);
        d.extend_from_slice(&u16::try_from(c.token.len()).ok()?.to_be_bytes());
        d.extend_from_slice(&c.token);
    }
    Some(d)
}

/// Strict inverse: 1 to 4 companions, nothing left over; a malformed value is `None` (Outbox.swift:157-180).
pub fn decode_companions(data: Option<&[u8]>) -> Option<Vec<Companion>> {
    let b = data?;
    let n = *b.first()? as usize;
    if !(1..=4).contains(&n) {
        return None;
    }
    let mut pos = 1usize;
    let mut out = Vec::new();
    for _ in 0..n {
        if pos + 5 > b.len() {
            return None;
        }
        let device = b[pos];
        pos += 1;
        let sl = b[pos..pos + 4].iter().fold(0usize, |a, x| (a << 8) | *x as usize);
        pos += 4;
        if pos + sl + 2 > b.len() {
            return None;
        }
        let sealed = b[pos..pos + sl].to_vec();
        pos += sl;
        let tl = ((b[pos] as usize) << 8) | b[pos + 1] as usize;
        pos += 2;
        if pos + tl > b.len() {
            return None;
        }
        let token = b[pos..pos + tl].to_vec();
        pos += tl;
        out.push(Companion { device, sealed, token });
    }
    (pos == b.len()).then_some(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// In the retry queue, no relay has the bytes.
    Pending,
    /// A relay accepted the bytes.
    Relayed,
    /// The peer's ACK arrived.
    Delivered,
    /// TTL passed without ACK, or a hard local failure.
    Failed,
}

#[derive(Debug, Clone, PartialEq)]
pub struct OutboxEntry {
    pub message_id: MessageId,
    pub recipient_peer_id: Vec<u8>,
    pub sealed: Vec<u8>,
    /// The 52 byte base token minted for the original SEND; scrubbed to empty once `relayed_at` is set (F-505).
    pub token: Vec<u8>,
    pub ttl: f64,
    pub sent_at: f64,
    pub retries: u32,
    pub delivered_at: Option<f64>,
    pub failed_at: Option<f64>,
    pub relayed_at: Option<f64>,
    pub attachment_id: Option<Vec<u8>>,
    pub chunk_index: Option<u32>,
    pub chunk_count: Option<u32>,
    pub group_message_id: Option<Vec<u8>>,
    pub read_at: Option<f64>,
    pub recipient_device: Option<u8>,
    pub companions: Option<Vec<Companion>>,
}

impl OutboxEntry {
    pub fn new(message_id: MessageId, recipient_peer_id: Vec<u8>, sealed: Vec<u8>, token: Vec<u8>, ttl: f64, sent_at: f64) -> Self {
        Self {
            message_id,
            recipient_peer_id,
            sealed,
            token,
            ttl,
            sent_at,
            retries: 0,
            delivered_at: None,
            failed_at: None,
            relayed_at: None,
            attachment_id: None,
            chunk_index: None,
            chunk_count: None,
            group_message_id: None,
            read_at: None,
            recipient_device: None,
            companions: None,
        }
    }

    /// Outbox.swift:186-191.
    pub fn status(&self) -> Status {
        if self.delivered_at.is_some() {
            Status::Delivered
        } else if self.failed_at.is_some() {
            Status::Failed
        } else if self.relayed_at.is_some() {
            Status::Relayed
        } else {
            Status::Pending
        }
    }

    /// Retry only entries that never left a socket, at most 10 times, `elapsed > max(30, retries * 60)` (Outbox.swift:213-221).
    /// A relayed entry is never retried: a retry would only burn tokens and queue duplicates (F-501).
    pub fn should_retry(&self, now: f64) -> bool {
        if self.delivered_at.is_some() || self.failed_at.is_some() || self.relayed_at.is_some() || self.retries >= MAX_RETRIES {
            return false;
        }
        let elapsed = now - self.sent_at;
        let baseline = f64::max(30.0, f64::from(self.retries) * 60.0);
        elapsed > baseline
    }

    /// Past `sent_at + ttl` with no ACK (Outbox.swift:225-228).
    pub fn has_expired(&self, now: f64) -> bool {
        if self.delivered_at.is_some() || self.failed_at.is_some() {
            return false;
        }
        now - self.sent_at > self.ttl
    }
}

// ───── Row status (Outbox.swift:262-380) ───────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ChatRowStatus {
    Pending { retryable: bool },
    Sending,
    Delivered,
    Read,
    Expired,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum OutboxTier {
    Pending { pending_for: f64, retries_exhausted: bool },
    Relayed,
    Delivered,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ack {
    Unread,
    Read,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ttl {
    Active,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ChatRowStatusInputs {
    pub outbox: OutboxTier,
    pub ack: Ack,
    pub ttl: Ttl,
}

/// Precedence: delivered or read, failed, expired, relayed, pending (Outbox.swift:318-340).
pub fn row_status(i: ChatRowStatusInputs) -> ChatRowStatus {
    if i.outbox == OutboxTier::Delivered {
        return if i.ack == Ack::Read { ChatRowStatus::Read } else { ChatRowStatus::Delivered };
    }
    if i.outbox == OutboxTier::Failed {
        return ChatRowStatus::Failed;
    }
    if i.ttl == Ttl::Expired {
        return ChatRowStatus::Expired;
    }
    if i.outbox == OutboxTier::Relayed {
        return ChatRowStatus::Sending;
    }
    if let OutboxTier::Pending { pending_for, retries_exhausted } = i.outbox {
        if retries_exhausted {
            return ChatRowStatus::Failed;
        }
        return ChatRowStatus::Pending { retryable: pending_for >= USER_RETRY_THRESHOLD };
    }
    ChatRowStatus::Pending { retryable: false }
}

/// `attachmentProgressPercent` (Outbox.swift:352-356).
pub fn attachment_progress(chunks_acked: i64, total_chunks: i64) -> f64 {
    if total_chunks <= 0 {
        return 0.0;
    }
    let clamped = chunks_acked.clamp(0, total_chunks);
    clamped as f64 / total_chunks as f64
}

impl ChatRowStatusInputs {
    /// Outbox.swift:360-385.
    pub fn from_entry(e: &OutboxEntry, now: f64, peer_has_read: bool) -> Self {
        let outbox = if e.delivered_at.is_some() {
            OutboxTier::Delivered
        } else if e.failed_at.is_some() {
            OutboxTier::Failed
        } else if e.relayed_at.is_some() {
            OutboxTier::Relayed
        } else {
            OutboxTier::Pending { pending_for: now - e.sent_at, retries_exhausted: e.retries >= MAX_RETRIES }
        };
        Self {
            outbox,
            ack: if peer_has_read { Ack::Read } else { Ack::Unread },
            ttl: if e.has_expired(now) { Ttl::Expired } else { Ttl::Active },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChunkCounts {
    pub total: i64,
    pub pending: i64,
    pub relayed: i64,
    pub delivered: i64,
    pub failed: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckVerdict {
    /// Marked delivered.
    Delivered,
    /// No entry with that id (the ACK is late, or not ours).
    Unknown,
    /// The ACK's authenticated sender is not the entry's recipient (F-PAIR-01).
    WrongSender,
}

/// F-PAIR-01: an ACK from `ack_sender` may only mark an entry addressed to `ack_sender` (ChatStore.swift:5388-5390).
pub fn ack_may_mark_entry(entry_recipient: &[u8], ack_sender: &[u8]) -> bool {
    entry_recipient == ack_sender
}

/// All entries, keyed by message id for O(1) ACK lookups (`OutboxStore`, Outbox.swift:394-).
#[derive(Debug, Default, Clone)]
pub struct Outbox {
    entries: HashMap<MessageId, OutboxEntry>,
}

impl Outbox {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn get(&self, id: &MessageId) -> Option<&OutboxEntry> {
        self.entries.get(id)
    }
    pub fn get_mut(&mut self, id: &MessageId) -> Option<&mut OutboxEntry> {
        self.entries.get_mut(id)
    }
    pub fn insert(&mut self, e: OutboxEntry) {
        self.entries.insert(e.message_id, e);
    }
    pub fn entries(&self) -> impl Iterator<Item = &OutboxEntry> {
        self.entries.values()
    }

    /// Newest first (`byNewest`, Outbox.swift:403-405).
    pub fn by_newest(&self) -> Vec<&OutboxEntry> {
        let mut v: Vec<&OutboxEntry> = self.entries.values().collect();
        v.sort_by(|a, b| b.sent_at.partial_cmp(&a.sent_at).unwrap_or(std::cmp::Ordering::Equal));
        v
    }

    /// Retryable entries, oldest first, so the retry path processes them in submission order (Outbox.swift:409-413).
    pub fn retryable_entries(&self, now: f64) -> Vec<&OutboxEntry> {
        let mut v: Vec<&OutboxEntry> = self.entries.values().filter(|e| e.should_retry(now)).collect();
        v.sort_by(|a, b| a.sent_at.partial_cmp(&b.sent_at).unwrap_or(std::cmp::Ordering::Equal).then(a.message_id.cmp(&b.message_id)));
        v
    }

    /// The frame reached at least one relay: stamp `relayed_at` once and scrub the tokens (F-505)
    /// (ChatStore.swift `sendV2` :2565-2571). A later retry or call keeps the first time.
    pub fn mark_relayed(&mut self, id: &MessageId, now: f64) {
        if let Some(e) = self.entries.get_mut(id) {
            if e.relayed_at.is_none() {
                e.relayed_at = Some(now);
            }
            e.token = Vec::new();
            if let Some(cs) = e.companions.as_mut() {
                for c in cs {
                    c.token = Vec::new();
                }
            }
        }
    }

    /// A hard local failure (session state could not be saved, ChatStore.swift:2536-2550): terminal, never retried.
    pub fn mark_failed(&mut self, id: &MessageId, now: f64) {
        if let Some(e) = self.entries.get_mut(id) {
            e.failed_at = Some(now);
        }
    }

    /// A re-send of the entry just happened (`OutboxEntry.recordRetry`, Outbox.swift, added 2026-12-02): count it, and if a
    /// relay took the bytes the entry is `relayed` for good, the first time kept, tokens scrubbed (F-505).
    /// Before that fix the automatic walk only counted, and re-sent a relayed message up to ten times.
    pub fn record_retry(&mut self, id: &MessageId, reached_relay: bool, now: f64) {
        if let Some(e) = self.entries.get_mut(id) {
            e.retries += 1;
            if reached_relay {
                if e.relayed_at.is_none() {
                    e.relayed_at = Some(now);
                }
                e.token = Vec::new();
                if let Some(cs) = e.companions.as_mut() {
                    for c in cs {
                        c.token = Vec::new();
                    }
                }
            }
        }
    }

    /// Drop an entry (the user's "try again" on an expired row drops it and sends afresh, ChatStore.swift:1016-1055).
    pub fn remove(&mut self, id: &MessageId) -> Option<OutboxEntry> {
        self.entries.remove(id)
    }

    /// `handleAckPayload` (ChatStore.swift:5358-5386): `deliveredAt = now`, set even when it was set before.
    pub fn on_ack(&mut self, id: &MessageId, ack_sender: &[u8], now: f64) -> AckVerdict {
        let Some(e) = self.entries.get_mut(id) else { return AckVerdict::Unknown };
        if !ack_may_mark_entry(&e.recipient_peer_id, ack_sender) {
            return AckVerdict::WrongSender;
        }
        e.delivered_at = Some(now);
        AckVerdict::Delivered
    }

    /// Walk step 1: past TTL without ACK means failed (ChatStore.swift:5404-5410). Returns the ids that flipped.
    pub fn expire(&mut self, now: f64) -> Vec<MessageId> {
        let mut flipped = Vec::new();
        for e in self.entries.values_mut() {
            if e.has_expired(now) {
                e.failed_at = Some(now);
                flipped.push(e.message_id);
            }
        }
        flipped.sort();
        flipped
    }

    /// Walk step 3: drop terminal entries older than 24 hours (ChatStore.swift:5450-5460). Returns how many went.
    pub fn gc(&mut self, now: f64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, e| match e.delivered_at.or(e.failed_at) {
            Some(t) => now - t <= POST_MORTEM,
            None => true,
        });
        before - self.entries.len()
    }

    // ── rollups (Outbox.swift:440-560) ───────────────────────────────

    fn chunks(&self, attachment_id: &[u8]) -> Vec<&OutboxEntry> {
        self.entries.values().filter(|e| e.attachment_id.as_deref() == Some(attachment_id)).collect()
    }

    /// `attachmentChunkCounts`: `total` is the first chunk's claimed count, else the number seen.
    pub fn attachment_chunk_counts(&self, attachment_id: &[u8]) -> ChunkCounts {
        let chunks = self.chunks(attachment_id);
        let mut c = ChunkCounts::default();
        for e in &chunks {
            if e.delivered_at.is_some() {
                c.delivered += 1;
            } else if e.failed_at.is_some() {
                c.failed += 1;
            } else if e.relayed_at.is_some() {
                c.relayed += 1;
            } else {
                c.pending += 1;
            }
        }
        // `chunks.first` of a Swift dictionary is any element; every chunk of one send carries the same count.
        c.total = chunks.iter().filter_map(|e| e.chunk_count).next().map_or(chunks.len() as i64, i64::from);
        c
    }

    /// `attachmentInputs` (Outbox.swift:468-505): worst wins per chunk.
    pub fn attachment_inputs(&self, attachment_id: &[u8], now: f64, peer_has_read: bool) -> Option<ChatRowStatusInputs> {
        let chunks = self.chunks(attachment_id);
        if chunks.is_empty() {
            return None;
        }
        if chunks.iter().any(|c| c.failed_at.is_some()) {
            return Some(ChatRowStatusInputs { outbox: OutboxTier::Failed, ack: Ack::Unread, ttl: Ttl::Active });
        }
        let oldest_pending = chunks
            .iter()
            .filter(|c| c.delivered_at.is_none() && c.relayed_at.is_none() && c.failed_at.is_none())
            .min_by(|a, b| a.sent_at.partial_cmp(&b.sent_at).unwrap_or(std::cmp::Ordering::Equal));
        if let Some(p) = oldest_pending {
            return Some(ChatRowStatusInputs {
                outbox: OutboxTier::Pending { pending_for: now - p.sent_at, retries_exhausted: p.retries >= MAX_RETRIES },
                ack: Ack::Unread,
                ttl: if p.has_expired(now) { Ttl::Expired } else { Ttl::Active },
            });
        }
        if chunks.iter().any(|c| c.delivered_at.is_none()) {
            return Some(ChatRowStatusInputs { outbox: OutboxTier::Relayed, ack: Ack::Unread, ttl: Ttl::Active });
        }
        Some(ChatRowStatusInputs { outbox: OutboxTier::Delivered, ack: if peer_has_read { Ack::Read } else { Ack::Unread }, ttl: Ttl::Active })
    }

    fn worst(legs: &[&OutboxEntry]) -> Option<Status> {
        if legs.is_empty() {
            return None;
        }
        for s in [Status::Failed, Status::Pending, Status::Relayed] {
            if legs.iter().any(|e| e.status() == s) {
                return Some(s);
            }
        }
        Some(Status::Delivered)
    }

    /// `attachmentStatus`: failed, then pending, then relayed, then delivered (Outbox.swift:517-523).
    pub fn attachment_status(&self, attachment_id: &[u8]) -> Option<Status> {
        Self::worst(&self.chunks(attachment_id))
    }

    fn legs(&self, group_message_id: &[u8]) -> Vec<&OutboxEntry> {
        self.entries.values().filter(|e| e.group_message_id.as_deref() == Some(group_message_id)).collect()
    }

    /// `groupMessageStatus` (Outbox.swift:531-539).
    pub fn group_message_status(&self, group_message_id: &[u8]) -> Option<Status> {
        Self::worst(&self.legs(group_message_id))
    }

    /// `groupMessageReadByAll`: false (not nil) when nothing is left to confirm it (Outbox.swift:549-554).
    pub fn group_message_read_by_all(&self, group_message_id: &[u8]) -> bool {
        let legs = self.legs(group_message_id);
        !legs.is_empty() && legs.iter().all(|e| e.read_at.is_some())
    }

    /// `readReceiptCutoff` (Outbox.swift:567-579): the log timestamp of the cited own row, else the outbox entry's
    /// `sent_at`. `own_rows` is the log of rows written by us, `(message_id, timestamp)`, in log order; the LAST match wins.
    pub fn read_receipt_cutoff(&self, highest: &MessageId, own_rows: &[(MessageId, f64)]) -> Option<f64> {
        if let Some((_, ts)) = own_rows.iter().rev().find(|(id, _)| id == highest) {
            return Some(*ts);
        }
        self.entries.get(highest).map(|e| e.sent_at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u8, sent: f64) -> OutboxEntry {
        OutboxEntry::new([id; 16], vec![9; 33], vec![1, 2, 3], vec![7; 52], 3600.0, sent)
    }

    #[test]
    fn retry_schedule_and_ordering() {
        let mut o = Outbox::new();
        o.insert(entry(2, 200.0));
        o.insert(entry(1, 100.0));
        assert!(o.retryable_entries(129.0).is_empty());
        let ids: Vec<u8> = o.retryable_entries(250.0).iter().map(|e| e.message_id[0]).collect();
        assert_eq!(ids, vec![1, 2], "oldest first");
        o.record_retry(&[1; 16], false, 150.0);
        assert!(!o.get(&[1; 16]).unwrap().should_retry(150.0), "second gap is 60 s");
        o.record_retry(&[1; 16], true, 300.0);
        assert!(o.get(&[1; 16]).unwrap().relayed_at == Some(300.0));
        assert!(o.get(&[1; 16]).unwrap().token.is_empty(), "F-505");
        assert!(!o.get(&[1; 16]).unwrap().should_retry(10_000.0), "relayed is never retried");
    }

    #[test]
    fn ack_scope_expiry_and_gc() {
        let mut o = Outbox::new();
        o.insert(entry(1, 0.0));
        assert_eq!(o.on_ack(&[1; 16], &[8; 33], 5.0), AckVerdict::WrongSender);
        assert_eq!(o.on_ack(&[2; 16], &[9; 33], 5.0), AckVerdict::Unknown);
        o.insert(entry(3, 0.0));
        assert_eq!(o.expire(3601.0), vec![[1; 16], [3; 16]]);
        assert_eq!(o.get(&[1; 16]).unwrap().status(), Status::Failed);
        assert_eq!(o.gc(3601.0 + POST_MORTEM + 1.0), 2);
        assert!(o.is_empty());
    }

    #[test]
    fn companions_round_trip() {
        let l = vec![Companion { device: 2, sealed: vec![1, 2], token: vec![3] }, Companion { device: 3, sealed: vec![], token: vec![] }];
        let e = encode_companions(Some(&l)).unwrap();
        assert_eq!(decode_companions(Some(&e)), Some(l));
        assert_eq!(decode_companions(Some(&[0])), None);
        assert_eq!(decode_companions(Some(&[1, 2, 0, 0, 0, 0])), None);
    }
}
