//! Persistent offline-message queue.
//!
//! When a SEND or ACK arrives for a peer who isn't currently
//! connected, the relay queues the frame for delivery on the
//! recipient's next HELLO. Pre-this-module the queue lived in an
//! in-memory `HashMap<PeerId, VecDeque<PendingFrame>>` that was
//! wiped on every process restart — meaning a relay bounce (deploy,
//! crash, Mac reboot, `cargo run` after a code change) silently
//! lost every in-flight message destined for an offline recipient.
//! The sender's outbox sees only the relay's "accepted" ACK, so the
//! lost-on-restart frames flip to ✓ on the sender's UI and stay
//! there forever — exactly the failure mode that lost the "dde"
//! message during the push-token-persistence rollout.
//!
//! Professional messengers (Signal, WhatsApp, iMessage) all persist
//! the offline queue. The "in-memory only" pattern is a dev-time
//! shortcut. This module fills the gap with the same shape as
//! `push_token_store`:
//!
//!   • Encryption-at-rest via `encrypted_file::encrypt` + a sibling
//!     key file. The threat-model framing (defends against
//!     accidental disclosure, not against an attacker with disk
//!     access) lives in the `encrypted_file` header.
//!   • Atomic write on every mutation. A crash mid-write leaves the
//!     prior good state intact.
//!   • TTL respected on load. Each queued frame carries its absolute
//!     unix-seconds expiry — entries past their TTL are dropped
//!     when the file is read, so a restart-after-7d doesn't surface
//!     ghost frames to a freshly-reconnected peer.
//!   • Per-peer cap (`max_per_peer`) enforced on enqueue — DoS
//!     safeguard against a malicious sender spraying frames at a
//!     single long-offline recipient.
//!   • Global caps (`max_distinct_peers`, `max_total_frames`,
//!     `max_total_bytes`) enforced on enqueue — DoS safeguard against
//!     a malicious sender spraying frames at *many* fabricated
//!     `to_id`s (the no-token CHAIN_SEED_DELIVERY pipe makes `to_id`
//!     attacker-chosen). The per-peer cap alone does not bound the
//!     store when `to_id` cardinality is unbounded. When a global
//!     cap would be exceeded the enqueue fails closed — the frame is
//!     refused, never another peer's frame evicted — so an attacker
//!     cannot displace a legitimate recipient's queued messages.
//!
//! On-disk footprint is hard-bounded by `max_total_frames` /
//! `max_total_bytes` regardless of `to_id` cardinality.
//!
//! What this module is NOT doing: distinguishing between "delivered
//! to the relay" (frame is in the disk queue) and "actually reached
//! the recipient" (frame was forwarded and the recipient sent an
//! ACK upstream). The send-side ACK is the recipient's
//! responsibility, propagated through the relay's normal route table
//! once they reconnect.

use crate::devices;
use crate::encrypted_file;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

const PENDING_FILE_NAME: &str = "pending.bin";
const KEY_FILE_NAME: &str = "pending.key";

/// Per-store AAD. Domain-separates this store's
/// ciphertext from siblings'. Bumping the version suffix triggers a
/// one-shot legacy decrypt on the next load.
const AAD: &[u8] = b"pizzini.relay.pending.v1";

/// One queued routing frame. Mirrors the previous in-memory
/// `PendingFrame` but with `expires_at_unix` (wall-clock seconds)
/// instead of `Instant` so it survives serialization. `Instant` is
/// monotonic-process-local; a queue persisted under one process can't
/// translate its Instants for another.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingFrame {
    /// The entire wire frame as it would have been forwarded —
    /// frame_type byte + recipient header + payload — so it can be
    /// handed verbatim to the recipient's writer task on reconnect.
    /// Hex-encoded for JSON-safety.
    pub bytes_hex: String,
    /// Absolute expiry as unix-epoch seconds. The pre-persistence
    /// implementation used `Instant`, which doesn't survive process
    /// bounds; this is wall-clock so a queued frame survives a
    /// restart with its original TTL intact.
    pub expires_at_unix: u64,
    /// Set only for untokened `CHAIN_SEED_DELIVERY` frames: hex of the
    /// sending account's peer id. Lets the queue give each sender a bounded
    /// share (see `SEED_PER_SENDER_PER_QUEUE`). Absent for token-authorised
    /// frames and for frames written by an older relay, which are never
    /// treated as seeds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_sender_hex: Option<String>,
}

impl PendingFrame {
    /// Mark this frame as an untokened seed frame sent by `sender` (peer id).
    pub fn with_seed_sender(mut self, sender: &[u8]) -> Self {
        self.seed_sender_hex = Some(encrypted_file::hex_encode(sender));
        self
    }

    /// Construct from raw frame bytes + absolute expiry seconds.
    /// Callers that have a `Duration` ttl should add it to
    /// `encrypted_file::unix_now()` first.
    pub fn new(bytes: Vec<u8>, expires_at_unix: u64) -> Self {
        Self {
            bytes_hex: encrypted_file::hex_encode(&bytes),
            expires_at_unix,
            seed_sender_hex: None,
        }
    }

    /// Decoded raw frame bytes. Returns an empty Vec on hex-decode
    /// failure — a corrupt single row is silently skipped on load,
    /// so this case shouldn't normally fire post-load. Defensive
    /// fallback rather than a panic.
    pub fn bytes(&self) -> Vec<u8> {
        encrypted_file::hex_decode(&self.bytes_hex).unwrap_or_default()
    }

    pub fn is_expired(&self, now_unix: u64) -> bool {
        self.expires_at_unix <= now_unix
    }

    /// Decoded frame length in bytes. The stored form is hex, so the
    /// raw length is half the hex string's length — computed without
    /// allocating a decode buffer, since the global byte-count cap
    /// in `PendingStore::enqueue` calls this on every queued frame.
    pub fn byte_len(&self) -> usize {
        self.bytes_hex.len() / 2
    }
}

/// Inner JSON document. A single `queues` map keyed by hex-encoded
/// peer-id. Operator can decrypt-and-`jq` the file during dev for
/// "what's queued for whom" debugging.
/// On-disk document version. A document without the field (0) was written by a
/// relay older than protocol version 4: its queues are keyed by `<peer hex>`
/// (device 1) and its frames are in the version 3 wire layout. Version 2
/// keys queues by `<peer hex>:<device id>` and stores every frame in the
/// canonical version 4 layout (`devices.rs`). Loading a version 0 document
/// converts it in memory (device 1, each frame spliced to the canonical
/// layout, nothing dropped except a frame that is not a well-formed addressed
/// frame), keeps a `pending.bin.pre-v4` copy and rewrites the file on the next
/// flush.
const DOC_VERSION: u32 = 2;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct StoreDoc {
    #[serde(default)]
    version: u32,
    queues: HashMap<String, VecDeque<PendingFrame>>,
}

/// Persistent offline-queue store. Wraps the in-memory `HashMap<
/// PeerId, VecDeque<PendingFrame>>` with disk persistence + TTL
/// enforcement + per-peer cap.
///
/// Thread-safety is the caller's responsibility — `main.rs` wraps
/// it in `Arc<Mutex<PendingStore>>` so concurrent SEND handlers and
/// the GC task serialize through one lock.
pub struct PendingStore {
    pending_path: PathBuf,
    key: [u8; encrypted_file::KEY_LEN],
    queues: HashMap<Vec<u8>, VecDeque<PendingFrame>>,
    /// Per-peer queue cap, applied on `enqueue`. Passed in by the
    /// caller so `main.rs` retains it as the single source of truth.
    max_per_peer: usize,
    /// Global cap on the number of distinct peer queues.
    max_distinct_peers: usize,
    /// Global cap on the total frame count across all queues.
    max_total_frames: usize,
    /// Global cap on the total queued-frame byte count across all
    /// queues (measured on the decoded frame bytes).
    max_total_bytes: usize,
    /// PZ-H2: pending mutations not yet flushed to disk. Mutations
    /// set this and return immediately; the periodic flush task in
    /// `main.rs` (and `Drop`) actually rewrites the on-disk file.
    /// Crash-loss of un-flushed mutations is acceptable here — the
    /// offline queue is best-effort by threat-model definition; the
    /// replay-critical store has its own append-only journal.
    dirty: bool,
}

/// Outcome of an `enqueue`. `Stored` means the frame was queued and
/// persisted; `RejectedGlobalCap` means a global ceiling
/// (`max_distinct_peers` / `max_total_frames` / `max_total_bytes`)
/// would have been exceeded, so the frame was refused and nothing
/// was mutated — failing closed rather than evicting another peer's
/// frames on an attacker's behalf.
#[derive(Debug, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Stored,
    RejectedGlobalCap,
}

/// Most untokened seed frames one sender account may have queued at once
/// for one `(peer, device)` queue. Legitimate peak: an account with 5
/// devices, each handing one chain seed and one session refresh to that
/// device (10), plus a re-minted chain or two; 16 covers it. Past the cap
/// the sender's own oldest seed is replaced by the new one (a fresh seed
/// supersedes an older one), so a sender can only ever displace itself.
pub const SEED_PER_SENDER_PER_QUEUE: usize = 16;

/// Distinct-peer slots reserved exclusively for token-authorised
/// SEND/ACK recipients, expressed as a fraction of `max_distinct_peers`.
/// Unauthenticated `CHAIN_SEED_DELIVERY` enqueues to never-seen `to_id`s
/// (via `enqueue_seed`) are bounded at the remaining slots, so a
/// free-to-mint sender spraying fabricated `to_id`s cannot consume the
/// queue slots legitimate offline SEND recipients depend on (F-RP-03).
/// 1/4 reserved ⇒ seeds may occupy at most 3/4 of the distinct-peer cap.
fn seed_distinct_peers_cap(max_distinct_peers: usize) -> usize {
    max_distinct_peers - max_distinct_peers / 4
}

// Manual `Debug` to redact the key — same reasoning as
// `PushTokenStore`.
impl std::fmt::Debug for PendingStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let total: usize = self.queues.values().map(|q| q.len()).sum();
        f.debug_struct("PendingStore")
            .field("pending_path", &self.pending_path)
            .field("key", &"[redacted 32 bytes]")
            .field("peers_with_queues", &self.queues.len())
            .field("total_frames", &total)
            .finish()
    }
}

impl PendingStore {
    /// Load (or create) the persistent store at `state_dir`. Frames
    /// past their TTL are dropped at load time. `max_per_peer` is
    /// the per-peer queue cap; `max_distinct_peers` /
    /// `max_total_frames` / `max_total_bytes` are the global
    /// ceilings — all enforced on subsequent `enqueue` calls.
    ///
    /// Fails (returns `Err`) on a corrupt key file or a tampered
    /// pending blob — refusing to start is the right call there.
    /// Continuing with an empty queue after partial corruption
    /// would silently lose every paired peer's in-flight messages.
    pub fn load_or_create(
        state_dir: &Path,
        max_per_peer: usize,
        max_distinct_peers: usize,
        max_total_frames: usize,
        max_total_bytes: usize,
    ) -> io::Result<Self> {
        fs::create_dir_all(state_dir)?;
        encrypted_file::restrict_permissions(state_dir, 0o700);
        let pending_path = state_dir.join(PENDING_FILE_NAME);
        let key_path = state_dir.join(KEY_FILE_NAME);

        let key = encrypted_file::load_or_create_key(&key_path, "pending-queue")?;

        let mut migrated = false;
        let queues = match fs::read(&pending_path) {
            Ok(bytes) => {
                // Domain-AAD decrypt with legacy-no-AAD fallback for
                // files written before The next persist
                // rewrites with the AAD path.
                let plaintext = encrypted_file::decrypt_with_aad(&key, &bytes, AAD)
                    .or_else(|_| encrypted_file::decrypt(&key, &bytes))?;
                let doc: StoreDoc = serde_json::from_slice(&plaintext).map_err(io::Error::other)?;
                if doc.version < DOC_VERSION {
                    encrypted_file::backup_before_migration(&pending_path)?;
                    migrated = true;
                }
                drop_expired(doc, encrypted_file::unix_now())
            }
            Err(e) if e.kind() == ErrorKind::NotFound => HashMap::new(),
            Err(e) => return Err(e),
        };

        Ok(PendingStore {
            pending_path,
            key,
            queues,
            max_per_peer,
            max_distinct_peers,
            max_total_frames,
            max_total_bytes,
            dirty: migrated,
        })
    }

    /// Total queued frames across all peers. Drives the startup
    /// banner so the operator can see "loaded N frames from the
    /// pending store".
    pub fn total_frames(&self) -> usize {
        self.queues.values().map(|q| q.len()).sum()
    }

    /// Distinct peers with at least one queued frame.
    pub fn peers_with_queues(&self) -> usize {
        self.queues.len()
    }

    /// Total queued bytes counted against the global byte cap: decoded
    /// frame bytes PLUS the per-recipient key bytes (each queue's
    /// `peer_id`, stored once as the map key). PZ-L3: the key bytes were
    /// previously uncounted, so a sender spraying many distinct `to_id`s
    /// could hold up to `max_distinct_peers` worth of key storage above
    /// what the byte ceiling accounted for. Counting them keeps the cap
    /// honest about true queued memory; the term is itself bounded
    /// because the distinct-peer count is capped by `max_distinct_peers`.
    fn total_bytes(&self) -> usize {
        let frame_bytes: usize = self
            .queues
            .values()
            .flat_map(|q| q.iter())
            .map(|f| f.byte_len())
            .sum();
        let key_bytes: usize = self.queues.keys().map(|k| k.len()).sum();
        frame_bytes + key_bytes
    }

    /// Append a frame to `peer_id`'s queue, evicting the oldest
    /// frame first if doing so would exceed the per-peer cap.
    /// Persists atomically before returning `EnqueueOutcome::Stored`.
    ///
    /// Fails closed with `EnqueueOutcome::RejectedGlobalCap` (no
    /// mutation, no persist) if storing the frame would push the
    /// store past any global ceiling: the number of distinct peer
    /// queues, the total frame count, or the total byte count.
    /// Refusing — rather than evicting some other peer's frames —
    /// keeps a malicious sender spraying fabricated `to_id`s from
    /// either growing the store without bound or displacing a
    /// legitimate recipient's queued messages.
    ///
    /// The per-peer eviction strategy ("drop oldest") matches the
    /// pre-persistence implementation: a recipient reconnecting
    /// after a long absence should see the most recent messages,
    /// even at the cost of dropping the oldest. Sender-side TTL
    /// + retry caps already bound how long a sender keeps trying;
    /// this just decides which N of M to keep.
    pub fn enqueue(
        &mut self,
        peer_id: Vec<u8>,
        frame: PendingFrame,
    ) -> io::Result<EnqueueOutcome> {
        // Token-authorised SEND/ACK: may use the full distinct-peer cap,
        // including the slots reserved away from unauthenticated seeds.
        let cap = self.max_distinct_peers;
        self.enqueue_inner(peer_id, frame, cap)
    }

    /// Enqueue an unauthenticated `CHAIN_SEED_DELIVERY` frame. Identical
    /// to `enqueue` except a *new*-peer queue is refused once the store
    /// already holds `seed_distinct_peers_cap` distinct queues — below
    /// the global `max_distinct_peers`. The difference is the F-RP-03
    /// reserve: a free-to-mint sender spraying fabricated `to_id`s can
    /// fill at most that lower bound, leaving the remaining slots for
    /// token-authorised SEND recipients. (An *existing* queue still
    /// accepts seeds up to the per-peer cap — this only gates creating
    /// new distinct queues.)
    ///
    /// Per-queue fairness: the frame is tagged with `sender` (the account
    /// that sent it). One sender holds at most `SEED_PER_SENDER_PER_QUEUE`
    /// seeds in a queue, all seeds together at most half of the per-peer
    /// cap, and a full queue makes room by evicting a seed, never a
    /// token-authorised frame. When a seed must be evicted it is the oldest
    /// one of the sender holding the most seeds in that queue.
    pub fn enqueue_seed(
        &mut self,
        peer_id: Vec<u8>,
        frame: PendingFrame,
        sender: &[u8],
    ) -> io::Result<EnqueueOutcome> {
        let cap = seed_distinct_peers_cap(self.max_distinct_peers);
        let frame = frame.with_seed_sender(sender);
        self.enqueue_inner(peer_id, frame, cap)
    }

    /// Index of the seed frame to evict from `queue` for an incoming frame,
    /// or `Ok(None)` if nothing needs to go because there is room.
    /// `Err(())` means the incoming seed must be refused (the queue is full
    /// of token-authorised frames).
    #[allow(clippy::result_unit_err)]
    fn eviction_victim(
        &self,
        queue: Option<&VecDeque<PendingFrame>>,
        incoming_seed_sender: Option<&str>,
    ) -> Result<Option<usize>, ()> {
        let Some(q) = queue else { return Ok(None) };
        let full = q.len() >= self.max_per_peer;
        let seed_share = (self.max_per_peer / 2).max(1);
        let mut per_sender: HashMap<&str, usize> = HashMap::new();
        let mut seeds_total = 0usize;
        for f in q {
            if let Some(sd) = f.seed_sender_hex.as_deref() {
                *per_sender.entry(sd).or_insert(0) += 1;
                seeds_total += 1;
            }
        }
        let oldest_of = |who: &str| q.iter().position(|f| f.seed_sender_hex.as_deref() == Some(who));
        let heaviest = || {
            let who = per_sender.iter().max_by_key(|(_, n)| **n).map(|(w, _)| *w)?;
            oldest_of(who)
        };
        match incoming_seed_sender {
            Some(me) => {
                if per_sender.get(me).copied().unwrap_or(0) >= SEED_PER_SENDER_PER_QUEUE {
                    Ok(oldest_of(me))
                } else if seeds_total >= seed_share {
                    Ok(heaviest())
                } else if full {
                    heaviest().map(Some).ok_or(())
                } else {
                    Ok(None)
                }
            }
            None => {
                if full {
                    // Token-authorised frame: a seed makes room first.
                    Ok(Some(heaviest().unwrap_or(0)))
                } else {
                    Ok(None)
                }
            }
        }
    }

    fn enqueue_inner(
        &mut self,
        peer_id: Vec<u8>,
        frame: PendingFrame,
        distinct_peer_cap: usize,
    ) -> io::Result<EnqueueOutcome> {
        let is_new_peer = !self.queues.contains_key(&peer_id);
        // Distinct-peer cap: a frame to a not-yet-seen `to_id` is
        // refused once the store already holds the maximum number of
        // distinct queues this caller class is allowed (the full cap
        // for authorised SENDs, the reduced cap for seeds — F-RP-03).
        if is_new_peer && self.queues.len() >= distinct_peer_cap {
            return Ok(EnqueueOutcome::RejectedGlobalCap);
        }
        // Global frame-count cap. The per-peer eviction below can
        // free a slot, so this is only a hard reject when the
        // recipient's own queue is not already at its per-peer cap
        // (i.e. accepting the frame genuinely adds to the total).
        let victim = match self.eviction_victim(
            self.queues.get(&peer_id),
            frame.seed_sender_hex.as_deref(),
        ) {
            Ok(v) => v,
            // Queue full of token-authorised frames: refuse the seed
            // instead of evicting one of them.
            Err(()) => return Ok(EnqueueOutcome::RejectedGlobalCap),
        };
        let per_peer_eviction = victim.is_some();
        let total_frames = self.total_frames();
        if !per_peer_eviction && total_frames >= self.max_total_frames {
            return Ok(EnqueueOutcome::RejectedGlobalCap);
        }
        // Global byte-count cap. Account for the bytes the eviction
        // would reclaim so a steady-state full per-peer queue can
        // still rotate without tripping the global cap.
        // PZ-L3: a brand-new queue also adds its `peer_id` key to the
        // counted footprint; an existing queue's key is already included
        // in `total_bytes()`. Account for it so the cap check matches.
        let incoming = frame.byte_len() + if is_new_peer { peer_id.len() } else { 0 };
        let reclaimed = match victim {
            Some(i) => self
                .queues
                .get(&peer_id)
                .and_then(|q| q.get(i))
                .map(|f| f.byte_len())
                .unwrap_or(0),
            None => 0,
        };
        if self.total_bytes() + incoming > self.max_total_bytes + reclaimed {
            return Ok(EnqueueOutcome::RejectedGlobalCap);
        }

        let queue = self.queues.entry(peer_id).or_default();
        if let Some(i) = victim {
            queue.remove(i);
        }
        // Safety net (e.g. a queue loaded above the cap): keep the bound.
        while queue.len() >= self.max_per_peer {
            queue.pop_front();
        }
        queue.push_back(frame);
        // PZ-H2: defer the file rewrite to the periodic flush task
        // (or Drop) instead of re-encrypting the whole store + double-
        // fsync on every enqueue.
        self.dirty = true;
        Ok(EnqueueOutcome::Stored)
    }

    /// Remove and return `peer_id`'s entire queue (typically called
    /// by `drain_pending` on a fresh HELLO). Drops expired frames
    /// during the drain so the caller never forwards a stale
    /// envelope. Persists if anything was removed.
    pub fn drain(&mut self, peer_id: &[u8]) -> io::Result<VecDeque<PendingFrame>> {
        let Some(queue) = self.queues.remove(peer_id) else {
            return Ok(VecDeque::new());
        };
        let now = encrypted_file::unix_now();
        let live: VecDeque<PendingFrame> =
            queue.into_iter().filter(|f| !f.is_expired(now)).collect();
        // `remove` already mutated `queues` — mark dirty so the
        // periodic flush (or Drop) writes the new state out before a
        // graceful restart. A *crash* between drain and flush may
        // cause one re-delivery (the client dedups via messageId /
        // ratchet counter), which is acceptable for the best-effort
        // offline queue.
        self.dirty = true;
        Ok(live)
    }

    /// Whether `peer_id` has any frame queued.
    pub fn has_queue(&self, peer_id: &[u8]) -> bool {
        self.queues.get(peer_id).is_some_and(|q| !q.is_empty())
    }

    /// Put frames that `drain` handed out but the recipient's connection did
    /// not take back at the front of its queue, in their old order. Frames
    /// that arrived since stay behind them. The bounds still hold: what no
    /// longer fits under the per-peer or the global caps (the newest of the
    /// restored frames first) is dropped, and the number dropped is returned.
    pub fn restore_front(&mut self, peer_id: &[u8], frames: VecDeque<PendingFrame>) -> io::Result<usize> {
        let now = encrypted_file::unix_now();
        let mut frames: VecDeque<PendingFrame> = frames.into_iter().filter(|f| !f.is_expired(now)).collect();
        if frames.is_empty() {
            return Ok(0);
        }
        let existing = self.queues.get(peer_id).map(|q| q.len()).unwrap_or(0);
        let key_bytes = if self.queues.contains_key(peer_id) { 0 } else { peer_id.len() };
        let mut room_frames = self
            .max_per_peer
            .saturating_sub(existing)
            .min(self.max_total_frames.saturating_sub(self.total_frames()));
        let mut room_bytes = self.max_total_bytes.saturating_sub(self.total_bytes() + key_bytes);
        if !self.queues.contains_key(peer_id) && self.queues.len() >= self.max_distinct_peers {
            room_frames = 0;
        }
        let mut keep = VecDeque::new();
        let mut dropped = 0usize;
        while let Some(f) = frames.pop_front() {
            if room_frames > 0 && f.byte_len() <= room_bytes {
                room_frames -= 1;
                room_bytes -= f.byte_len();
                keep.push_back(f);
            } else {
                // Order matters: once one frame does not fit, the later ones
                // are dropped too rather than leaving a gap.
                dropped += 1 + frames.len();
                break;
            }
        }
        if keep.is_empty() {
            return Ok(dropped);
        }
        let queue = self.queues.entry(peer_id.to_vec()).or_default();
        while let Some(f) = keep.pop_back() {
            queue.push_front(f);
        }
        self.dirty = true;
        Ok(dropped)
    }

    /// Walk every per-peer queue and drop expired frames in place.
    /// Returns the number of frames removed. Run periodically by
    /// the GC task. Persists only if something was actually dropped
    /// — keeps the steady-state idle relay from rewriting the file
    /// every 5 minutes for no reason.
    pub fn gc_expired(&mut self) -> io::Result<usize> {
        let now = encrypted_file::unix_now();
        let mut dropped = 0usize;
        self.queues.retain(|_, queue| {
            let before = queue.len();
            queue.retain(|f| !f.is_expired(now));
            dropped += before - queue.len();
            !queue.is_empty()
        });
        if dropped > 0 {
            // Deferred — flushed by the periodic task / Drop, not inline.
            self.dirty = true;
        }
        Ok(dropped)
    }

    /// Serialize the in-memory queues, encrypt, atomically replace
    /// the file. Same shape as `PushTokenStore::persist` — the
    /// `encrypted_file::write_atomic` call is the commit point.
    fn persist(&self) -> io::Result<()> {
        let mut doc = StoreDoc { version: DOC_VERSION, ..StoreDoc::default() };
        for (peer_id, queue) in &self.queues {
            if queue.is_empty() {
                continue;
            }
            let Some(key_str) = devices::key_to_string(peer_id) else { continue };
            doc.queues.insert(key_str, queue.clone());
        }
        let plaintext = serde_json::to_vec(&doc).map_err(io::Error::other)?;
        let ciphertext = encrypted_file::encrypt_with_aad(&self.key, &plaintext, AAD)?;
        encrypted_file::write_atomic(&self.pending_path, &ciphertext)
    }

    /// PZ-H2: write pending mutations to disk if there are any, then
    /// clear the dirty flag. Called periodically from `main.rs` and on
    /// `Drop`. No-op when clean — an idle relay rewrites nothing.
    pub fn flush(&mut self) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        self.persist()?;
        self.dirty = false;
        Ok(())
    }
}

impl Drop for PendingStore {
    /// Best-effort flush on scope exit. Covers the graceful-shutdown and
    /// test-reload paths: tests that reload after a mutation expect the
    /// file to be current, and Drop fires when `store` goes out of scope
    /// in those tests. Under `panic = "abort"` Drop does NOT run on
    /// process crash — that is the threat-model-acceptable loss window.
    fn drop(&mut self) {
        if self.dirty {
            if let Err(e) = self.persist() {
                eprintln!(
                    "[pizzini-relay] warn: PendingStore drop-flush failed: {e}"
                );
            }
        }
    }
}

/// Drop expired frames + decode hex peer-id keys back into the
/// live `HashMap<Vec<u8>, VecDeque<PendingFrame>>` shape used by the
/// store. A malformed peer-id key is silently skipped (corrupt
/// single row < refuse-to-start).
fn drop_expired(
    doc: StoreDoc,
    now: u64,
) -> HashMap<Vec<u8>, VecDeque<PendingFrame>> {
    let legacy = doc.version < DOC_VERSION;
    let mut map = HashMap::with_capacity(doc.queues.len());
    for (peer_hex, queue) in doc.queues {
        let peer_id = match devices::key_from_string(&peer_hex) {
            Some(p) => p,
            None => continue,
        };
        let live: VecDeque<PendingFrame> = queue
            .into_iter()
            .filter(|f| !f.is_expired(now))
            .filter_map(|f| {
                if !legacy {
                    return Some(f);
                }
                // Version 3 frame for device 1. The sender's device is 1 too:
                // a version 3 peer can only be device 1.
                let canonical = devices::v3_to_canonical(&f.bytes(), devices::PRIMARY_DEVICE)?;
                Some(PendingFrame::new(canonical, f.expires_at_unix))
            })
            .collect();
        if !live.is_empty() {
            map.entry(peer_id).or_insert_with(VecDeque::new).extend(live);
        }
    }
    map
}

// =====================================================================
// Tests
// =====================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    const TEST_CAP: usize = 5;
    // Generous global caps for tests that aren't exercising them —
    // high enough that only the per-peer cap is in play.
    const TEST_MAX_PEERS: usize = 1024;
    const TEST_MAX_FRAMES: usize = 16_384;
    const TEST_MAX_BYTES: usize = 64 * 1024 * 1024;

    fn fresh_state_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("pizzini-pending-test-{label}-{nanos}"));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    /// `load_or_create` with the per-test per-peer `cap` and the
    /// generous global caps above — keeps the bulk of the tests on
    /// the original two-arg shape.
    fn open(dir: &Path, cap: usize) -> PendingStore {
        PendingStore::load_or_create(dir, cap, TEST_MAX_PEERS, TEST_MAX_FRAMES, TEST_MAX_BYTES)
            .unwrap()
    }

    fn frame_with_ttl(body: u8, ttl_secs: u64) -> PendingFrame {
        PendingFrame::new(
            vec![body; 64],
            encrypted_file::unix_now() + ttl_secs,
        )
    }

    /// One sender spraying untokened seeds at a `(peer, device)` queue only
    /// displaces its own seeds: tokened frames and other senders' seeds stay.
    #[test]
    fn one_seed_sender_cannot_fill_a_queue() {
        let dir = fresh_state_dir("seedfair");
        let mut store = open(&dir, 100);
        let victim = devices::store_key(&[0x77; 32], 1);
        store.enqueue(victim.clone(), frame_with_ttl(0x01, 3600)).unwrap();
        store.enqueue(victim.clone(), frame_with_ttl(0x02, 3600)).unwrap();
        assert_eq!(
            store.enqueue_seed(victim.clone(), frame_with_ttl(0x03, 3600), &[0x55; 33]).unwrap(),
            EnqueueOutcome::Stored
        );
        for i in 0..500u32 {
            store
                .enqueue_seed(victim.clone(), frame_with_ttl(0xA0 + (i % 8) as u8, 3600), &[0xEE; 33])
                .unwrap();
        }
        let got = store.drain(&victim).unwrap();
        let bodies: Vec<u8> = got.iter().map(|f| f.bytes()[0]).collect();
        assert!(bodies.contains(&0x01) && bodies.contains(&0x02), "tokened frames survive");
        assert!(bodies.contains(&0x03), "honest seed survives");
        let attacker = got.iter().filter(|f| f.bytes()[0] >= 0xA0).count();
        assert_eq!(attacker, SEED_PER_SENDER_PER_QUEUE, "attacker holds only its own share");
        // A queue full of tokened frames takes no seeds, and tokened frames still rotate.
        let q2 = devices::store_key(&[0x78; 32], 1);
        for i in 0..100u8 {
            store.enqueue(q2.clone(), frame_with_ttl(i, 3600)).unwrap();
        }
        assert_eq!(
            store.enqueue_seed(q2.clone(), frame_with_ttl(0xFF, 3600), &[0xEE; 33]).unwrap(),
            EnqueueOutcome::RejectedGlobalCap
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round_trip_persist_and_reload() {
        let dir = fresh_state_dir("roundtrip");
        let alice = devices::store_key(&[0xAA; 32], 1);
        let bob = devices::store_key(&[0xBB; 32], 1);
        {
            let mut store = open(&dir, TEST_CAP);
            store.enqueue(alice.clone(), frame_with_ttl(0x11, 3600)).unwrap();
            store.enqueue(alice.clone(), frame_with_ttl(0x22, 3600)).unwrap();
            store.enqueue(bob.clone(), frame_with_ttl(0x33, 3600)).unwrap();
        }
        {
            // Re-open: persistence survived the close, queues retain
            // arrival order, hex round-trip is symmetric.
            let mut store = open(&dir, TEST_CAP);
            assert_eq!(store.total_frames(), 3);
            assert_eq!(store.peers_with_queues(), 2);
            let drained = store.drain(&alice).unwrap();
            assert_eq!(drained.len(), 2);
            assert_eq!(drained[0].bytes(), vec![0x11; 64]);
            assert_eq!(drained[1].bytes(), vec![0x22; 64]);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn drain_removes_peer_queue_from_store() {
        let dir = fresh_state_dir("drainremoves");
        let alice = devices::store_key(&[0x11; 32], 1);
        let mut store = open(&dir, TEST_CAP);
        store.enqueue(alice.clone(), frame_with_ttl(1, 3600)).unwrap();
        assert_eq!(store.total_frames(), 1);
        let drained = store.drain(&alice).unwrap();
        assert_eq!(drained.len(), 1);
        // After drain the peer's row is gone — a subsequent drain
        // returns empty (NOT a re-delivery of the same frame).
        assert_eq!(store.drain(&alice).unwrap().len(), 0);
        assert_eq!(store.total_frames(), 0);
        // And the persisted state agrees: reloaded store sees the
        // empty queue too.
        drop(store);
        let reopened = open(&dir, TEST_CAP);
        assert_eq!(reopened.total_frames(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn per_peer_cap_evicts_oldest() {
        let dir = fresh_state_dir("cap");
        let alice = devices::store_key(&[0xCC; 32], 1);
        let mut store = open(&dir, 3);
        for i in 0..6u8 {
            store
                .enqueue(alice.clone(), frame_with_ttl(0x10 + i, 3600))
                .unwrap();
        }
        let drained = store.drain(&alice).unwrap();
        // Cap=3 with 6 inserts → keep newest 3 (the entries with body
        // 0x13, 0x14, 0x15 — bodies 0x10/0x11/0x12 evicted).
        assert_eq!(drained.len(), 3);
        assert_eq!(drained[0].bytes()[0], 0x13);
        assert_eq!(drained[1].bytes()[0], 0x14);
        assert_eq!(drained[2].bytes()[0], 0x15);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn expired_frames_dropped_on_load() {
        let dir = fresh_state_dir("expired");
        let alice = devices::store_key(&[0xAA; 32], 1);
        {
            let mut store = open(&dir, TEST_CAP);
            // Fresh frame survives; "expired 1h ago" frame dropped.
            let now = encrypted_file::unix_now();
            store
                .enqueue(
                    alice.clone(),
                    PendingFrame::new(vec![0xFE; 64], now.saturating_sub(3600)),
                )
                .unwrap();
            store.enqueue(alice.clone(), frame_with_ttl(0xAB, 3600)).unwrap();
        }
        let mut reopened = open(&dir, TEST_CAP);
        assert_eq!(reopened.total_frames(), 1);
        let drained = reopened.drain(&alice).unwrap();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].bytes()[0], 0xAB);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gc_expired_drops_in_place() {
        let dir = fresh_state_dir("gc");
        let alice = devices::store_key(&[0xAA; 32], 1);
        let bob = devices::store_key(&[0xBB; 32], 1);
        let mut store = open(&dir, TEST_CAP);
        let now = encrypted_file::unix_now();
        store.enqueue(alice.clone(), PendingFrame::new(vec![1; 8], now.saturating_sub(60))).unwrap();
        store.enqueue(alice.clone(), frame_with_ttl(2, 3600)).unwrap();
        store.enqueue(bob.clone(), PendingFrame::new(vec![3; 8], now.saturating_sub(60))).unwrap();
        let dropped = store.gc_expired().unwrap();
        assert_eq!(dropped, 2);
        // Alice keeps 1 live frame; Bob's row is gone (queue emptied).
        assert_eq!(store.total_frames(), 1);
        assert_eq!(store.peers_with_queues(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_key_length_refuses_to_load() {
        let dir = fresh_state_dir("badkey");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(KEY_FILE_NAME), b"too short").unwrap();
        let err = PendingStore::load_or_create(
            &dir,
            TEST_CAP,
            TEST_MAX_PEERS,
            TEST_MAX_FRAMES,
            TEST_MAX_BYTES,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_pending_file_refuses_to_load() {
        let dir = fresh_state_dir("tampered");
        {
            let mut store = open(&dir, TEST_CAP);
            store.enqueue(devices::store_key(&[0x11; 32], 1), frame_with_ttl(0xAA, 3600)).unwrap();
        }
        let path = dir.join(PENDING_FILE_NAME);
        let mut bytes = fs::read(&path).unwrap();
        let mid = (bytes.len() - 1).max(encrypted_file::NONCE_LEN);
        bytes[mid] ^= 0x01;
        fs::write(&path, bytes).unwrap();
        let err = PendingStore::load_or_create(
            &dir,
            TEST_CAP,
            TEST_MAX_PEERS,
            TEST_MAX_FRAMES,
            TEST_MAX_BYTES,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("decrypt") || err.kind() == ErrorKind::InvalidData,
            "unexpected error: {err}",
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_dir_starts_empty() {
        let dir = fresh_state_dir("empty");
        let store = open(&dir, TEST_CAP);
        assert_eq!(store.total_frames(), 0);
        assert!(dir.join(KEY_FILE_NAME).exists());
        assert!(!dir.join(PENDING_FILE_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn global_distinct_peer_cap_refuses_new_to_ids() {
        // An attacker picking a fresh fabricated `to_id` per frame is
        // bounded by the distinct-peer cap regardless of how few
        // frames each queue holds.
        let dir = fresh_state_dir("globalpeers");
        let mut store =
            PendingStore::load_or_create(&dir, TEST_CAP, 3, TEST_MAX_FRAMES, TEST_MAX_BYTES)
                .unwrap();
        for i in 0..3u8 {
            assert_eq!(
                store
                    .enqueue(devices::store_key(&[i; 32], 1), frame_with_ttl(i, 3600))
                    .unwrap(),
                EnqueueOutcome::Stored,
            );
        }
        // 4th distinct peer is refused — fail closed, store unchanged.
        assert_eq!(
            store
                .enqueue(devices::store_key(&[0xFF; 32], 1), frame_with_ttl(0xFF, 3600))
                .unwrap(),
            EnqueueOutcome::RejectedGlobalCap,
        );
        assert_eq!(store.peers_with_queues(), 3);
        // An already-known peer can still enqueue (up to its per-peer
        // cap) — the distinct-peer cap only gates *new* queues.
        assert_eq!(
            store.enqueue(devices::store_key(&[0u8; 32], 1), frame_with_ttl(1, 3600)).unwrap(),
            EnqueueOutcome::Stored,
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn global_frame_count_cap_refuses_overflow() {
        // Total frame count is hard-bounded even when no single
        // per-peer queue is full.
        let dir = fresh_state_dir("globalframes");
        let mut store =
            PendingStore::load_or_create(&dir, TEST_CAP, TEST_MAX_PEERS, 4, TEST_MAX_BYTES)
                .unwrap();
        // Two peers, two frames each — exactly fills the global cap.
        for p in 0..2u8 {
            for f in 0..2u8 {
                assert_eq!(
                    store
                        .enqueue(devices::store_key(&[p; 32], 1), frame_with_ttl(f, 3600))
                        .unwrap(),
                    EnqueueOutcome::Stored,
                );
            }
        }
        assert_eq!(store.total_frames(), 4);
        // One more frame to an existing peer (not at its per-peer
        // cap) is refused by the global frame-count cap.
        assert_eq!(
            store.enqueue(devices::store_key(&[0u8; 32], 1), frame_with_ttl(9, 3600)).unwrap(),
            EnqueueOutcome::RejectedGlobalCap,
        );
        assert_eq!(store.total_frames(), 4);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn global_byte_cap_refuses_overflow() {
        // Total queued bytes are hard-bounded. `frame_with_ttl` produces
        // 64-byte frames and each distinct recipient adds its 33-byte
        // peer_id key (PZ-L3), so a distinct-peer entry costs 97 bytes. A
        // 300-byte cap admits 3 (=291) and refuses the 4th (=388).
        let dir = fresh_state_dir("globalbytes");
        let mut store =
            PendingStore::load_or_create(&dir, TEST_CAP, TEST_MAX_PEERS, TEST_MAX_FRAMES, 300)
                .unwrap();
        for i in 0..3u8 {
            assert_eq!(
                store
                    .enqueue(devices::store_key(&[i; 32], 1), frame_with_ttl(i, 3600))
                    .unwrap(),
                EnqueueOutcome::Stored,
            );
        }
        // 4th distinct-peer entry (64 frame + 33 key) would push past 300
        // bytes — refused.
        assert_eq!(
            store
                .enqueue(devices::store_key(&[0xAB; 32], 1), frame_with_ttl(0xAB, 3600))
                .unwrap(),
            EnqueueOutcome::RejectedGlobalCap,
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn per_peer_rotation_still_works_at_global_byte_cap() {
        // A peer whose own queue is full can still rotate (evict
        // oldest, push newest) without tripping the global byte cap —
        // the reclaimed bytes are accounted for.
        let dir = fresh_state_dir("globalrotate");
        // per-peer cap 2; byte cap = exactly 2 frames + alice's one key
        // (2*64 + 33 = 161, PZ-L3) so the queue can sit full at the cap.
        let mut store =
            PendingStore::load_or_create(&dir, 2, TEST_MAX_PEERS, TEST_MAX_FRAMES, 161).unwrap();
        let alice = devices::store_key(&[0xAA; 32], 1);
        assert_eq!(
            store.enqueue(alice.clone(), frame_with_ttl(1, 3600)).unwrap(),
            EnqueueOutcome::Stored,
        );
        assert_eq!(
            store.enqueue(alice.clone(), frame_with_ttl(2, 3600)).unwrap(),
            EnqueueOutcome::Stored,
        );
        // Queue is at its per-peer cap and the store is at the byte
        // cap — but this enqueue evicts the oldest first, so it is
        // a rotation, not growth: it must still succeed.
        assert_eq!(
            store.enqueue(alice.clone(), frame_with_ttl(3, 3600)).unwrap(),
            EnqueueOutcome::Stored,
        );
        let drained = store.drain(&alice).unwrap();
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].bytes()[0], 2);
        assert_eq!(drained[1].bytes()[0], 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pzl3_total_bytes_counts_per_recipient_key_once() {
        // PZ-L3: total_bytes() must count each queue's peer_id key (so the
        // global cap sees the memory a distinct-to_id spray actually
        // holds), and count it once per recipient — not per frame.
        let dir = fresh_state_dir("pzl3keys");
        let mut store = PendingStore::load_or_create(
            &dir,
            TEST_CAP,
            TEST_MAX_PEERS,
            TEST_MAX_FRAMES,
            TEST_MAX_BYTES,
        )
        .unwrap();
        // Two distinct 33-byte recipients, one 64-byte frame each.
        store.enqueue(devices::store_key(&[1u8; 32], 1), frame_with_ttl(1, 3600)).unwrap();
        store.enqueue(devices::store_key(&[2u8; 32], 1), frame_with_ttl(2, 3600)).unwrap();
        // 2 frames * 64 + 2 keys * 33 = 128 + 66 = 194.
        assert_eq!(
            store.total_bytes(),
            194,
            "total_bytes must include both 64-byte frames AND both 33-byte peer_id keys",
        );
        // A second frame to an EXISTING recipient adds only frame bytes —
        // the key was already counted once.
        store.enqueue(devices::store_key(&[1u8; 32], 1), frame_with_ttl(3, 3600)).unwrap();
        assert_eq!(
            store.total_bytes(),
            194 + 64,
            "an existing recipient's extra frame adds no second key",
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn seed_cap_is_three_quarters_of_distinct_peers() {
        // F-RP-03: 1/4 of the distinct-peer cap is reserved for
        // token-authorised SENDs; seeds get the rest.
        assert_eq!(seed_distinct_peers_cap(1024), 768);
        assert_eq!(seed_distinct_peers_cap(8), 6);
        assert_eq!(seed_distinct_peers_cap(4), 3);
        assert_eq!(seed_distinct_peers_cap(0), 0);
    }

    #[test]
    fn seeds_cannot_exhaust_slots_reserved_for_authorized_sends() {
        // F-RP-03: with a distinct-peer cap of 8, unauthenticated seeds
        // may occupy at most 6 distinct queues (3/4), leaving 2 reserved
        // for token-authorised SENDs. A free-to-mint sender spraying
        // fabricated `to_id`s via CHAIN_SEED_DELIVERY therefore cannot
        // block first-delivery to a new offline SEND recipient.
        let dir = fresh_state_dir("rp03-partition");
        let mut store =
            PendingStore::load_or_create(&dir, TEST_CAP, 8, TEST_MAX_FRAMES, TEST_MAX_BYTES)
                .unwrap();

        // Attacker fills the seed share: 6 distinct fabricated to_ids.
        for i in 0..6u8 {
            assert_eq!(
                store.enqueue_seed(devices::store_key(&[i; 32], 1), frame_with_ttl(i, 3600), &[i; 33]).unwrap(),
                EnqueueOutcome::Stored,
                "seed {i} within the seed cap must be stored",
            );
        }
        // The 7th distinct seed is refused — seeds are capped below the
        // global distinct-peer cap.
        assert_eq!(
            store.enqueue_seed(devices::store_key(&[100; 32], 1), frame_with_ttl(100, 3600), &[100; 33]).unwrap(),
            EnqueueOutcome::RejectedGlobalCap,
            "a new seed queue past the seed cap must be refused",
        );
        // But a token-authorised SEND to a brand-new offline recipient
        // still gets a slot from the reserve.
        assert_eq!(
            store.enqueue(devices::store_key(&[200; 32], 1), frame_with_ttl(200, 3600)).unwrap(),
            EnqueueOutcome::Stored,
            "authorised SEND must reach a new recipient despite the seed flood",
        );
        assert_eq!(
            store.enqueue(devices::store_key(&[201; 32], 1), frame_with_ttl(201, 3600)).unwrap(),
            EnqueueOutcome::Stored,
            "the full distinct-peer cap (8) is available to authorised SENDs",
        );
        assert_eq!(store.peers_with_queues(), 8);
        // Now the full cap (8) is reached — even an authorised SEND to
        // yet another new recipient is refused.
        assert_eq!(
            store.enqueue(devices::store_key(&[202; 32], 1), frame_with_ttl(202, 3600)).unwrap(),
            EnqueueOutcome::RejectedGlobalCap,
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn seed_to_existing_queue_is_not_blocked_by_the_seed_cap() {
        // The seed cap only gates creating NEW distinct queues; an
        // existing recipient's queue keeps accepting seeds.
        let dir = fresh_state_dir("rp03-existing");
        let mut store =
            PendingStore::load_or_create(&dir, TEST_CAP, 8, TEST_MAX_FRAMES, TEST_MAX_BYTES)
                .unwrap();
        for i in 0..6u8 {
            store.enqueue_seed(devices::store_key(&[i; 32], 1), frame_with_ttl(i, 3600), &[i; 33]).unwrap();
        }
        // A second seed to an EXISTING queue (peer 0) still stores even
        // though we're at the seed distinct-peer cap.
        assert_eq!(
            store.enqueue_seed(devices::store_key(&[0; 32], 1), frame_with_ttl(0xEE, 3600), &[0; 33]).unwrap(),
            EnqueueOutcome::Stored,
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// PZ-H2: `enqueue` no longer re-encrypts + double-fsyncs on every
    /// call — it just marks dirty. A fresh load mid-flight sees the
    /// prior on-disk state; an explicit `flush()` (or Drop) is what
    /// makes the mutation durable.
    #[test]
    fn enqueue_is_deferred_until_flush() {
        let dir = fresh_state_dir("debounce");
        let alice = devices::store_key(&[0xAA; 32], 1);
        let mut store = open(&dir, TEST_CAP);
        store
            .enqueue(alice.clone(), frame_with_ttl(0x77, 3600))
            .unwrap();
        // Pre-flush: a fresh load reads no frames — the mutation lives
        // only in `store`'s in-memory map.
        {
            let snap = open(&dir, TEST_CAP);
            assert_eq!(
                snap.total_frames(),
                0,
                "enqueue must not persist inline (debounce broken?)"
            );
        }
        store.flush().unwrap();
        // Post-flush: the frame is on disk and a fresh load sees it.
        {
            let snap = open(&dir, TEST_CAP);
            assert_eq!(snap.total_frames(), 1, "flush must persist pending mutations");
        }
        // flush() is idempotent on a clean store — second call must
        // succeed without touching disk.
        store.flush().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    // ─── Protocol v4: per-device queues and migration ───────────────────

    fn legacy_send_frame() -> Vec<u8> {
        let mut f = vec![2u8];
        f.extend_from_slice(&33u16.to_be_bytes());
        f.extend_from_slice(&[0x05; 33]);
        f.extend_from_slice(&86400u32.to_be_bytes());
        f.extend_from_slice(&52u16.to_be_bytes());
        f.extend_from_slice(&[0x77; 52]);
        f.extend_from_slice(b"sealed-one");
        f
    }

    fn legacy_seed_frame() -> Vec<u8> {
        let mut f = vec![13u8];
        f.extend_from_slice(&33u16.to_be_bytes());
        f.extend_from_slice(&[0x05; 33]);
        f.extend_from_slice(&33u16.to_be_bytes());
        f.extend_from_slice(&[0x06; 33]);
        f.extend_from_slice(b"seed-sealed");
        f
    }

    #[test]
    fn legacy_state_dir_migrates_to_device_one_without_loss() {
        let dir = devices::legacy_fixture_dir();
        let original = fs::read(dir.path().join(PENDING_FILE_NAME)).unwrap();
        let key = devices::store_key(&[0x05; 33], 1);
        {
            let mut store =
                PendingStore::load_or_create(dir.path(), 100, 1024, 16_384, 64 << 20).unwrap();
            assert_eq!(store.total_frames(), 2);
            assert_eq!(store.peers_with_queues(), 1);
            // The old file is kept once, byte for byte.
            let backup = dir.path().join("pending.bin.pre-v4");
            assert_eq!(fs::read(&backup).unwrap(), original);
            // Nothing queued for any other device.
            assert!(store.drain(&devices::store_key(&[0x05; 33], 2)).unwrap().is_empty());
            // Persist the migrated state without draining: reload below.
            store.flush().unwrap();
        }
        let mut store =
            PendingStore::load_or_create(dir.path(), 100, 1024, 16_384, 64 << 20).unwrap();
        assert_eq!(store.total_frames(), 2, "second load reads the rewritten v2 file");
        let q = store.drain(&key).unwrap();
        let canonical: Vec<Vec<u8>> = q.iter().map(|f| f.bytes()).collect();
        // Frames are now in the canonical layout with device bytes...
        assert_eq!(canonical[0], devices::v3_to_canonical(&legacy_send_frame(), 1).unwrap());
        assert_eq!(canonical[1], devices::v3_to_canonical(&legacy_seed_frame(), 1).unwrap());
        // ...and render back to exactly the bytes the old relay stored.
        assert_eq!(devices::canonical_to_v3(&canonical[0]).unwrap(), legacy_send_frame());
        assert_eq!(devices::canonical_to_v3(&canonical[1]).unwrap(), legacy_seed_frame());
        // The backup was not overwritten by the rewrite.
        assert_eq!(fs::read(dir.path().join("pending.bin.pre-v4")).unwrap(), original);
    }

    #[test]
    fn legacy_migration_drops_only_frames_that_are_not_addressed_frames() {
        // A legacy document whose second frame is garbage: the good frame
        // survives, the garbage does not take the store down.
        let dir = tempfile::tempdir().unwrap();
        let key = encrypted_file::load_or_create_key(&dir.path().join(KEY_FILE_NAME), "pending").unwrap();
        let far = encrypted_file::unix_now() + 1_000_000;
        let mut doc = serde_json::json!({
            "queues": { encrypted_file::hex_encode(&[0x05; 33]): [
                { "bytes_hex": encrypted_file::hex_encode(&legacy_send_frame()), "expires_at_unix": far },
                { "bytes_hex": "ff", "expires_at_unix": far },
            ]}
        });
        assert!(doc.get("version").is_none(), "this is the old document shape");
        let ct = encrypted_file::encrypt_with_aad(&key, doc.to_string().as_bytes(), AAD).unwrap();
        encrypted_file::write_atomic(&dir.path().join(PENDING_FILE_NAME), &ct).unwrap();
        doc = serde_json::Value::Null;
        let _ = doc;
        let store = PendingStore::load_or_create(dir.path(), 100, 1024, 16_384, 64 << 20).unwrap();
        assert_eq!(store.total_frames(), 1);
    }

    #[test]
    fn queues_are_separate_per_device_and_capped_per_device() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = PendingStore::load_or_create(dir.path(), 3, 1024, 16_384, 64 << 20).unwrap();
        let peer = [0x21u8; 33];
        let (d1, d2) = (devices::store_key(&peer, 1), devices::store_key(&peer, 2));
        for i in 0..4u8 {
            store.enqueue(d1.clone(), frame_with_ttl(i, 3600)).unwrap();
        }
        store.enqueue(d2.clone(), frame_with_ttl(0x80, 3600)).unwrap();
        // Device 1 hit its own cap of 3 and evicted its oldest; device 2 is untouched.
        let q1: Vec<u8> = store.drain(&d1).unwrap().iter().map(|f| f.bytes()[0]).collect();
        assert_eq!(q1, vec![1, 2, 3]);
        let q2: Vec<u8> = store.drain(&d2).unwrap().iter().map(|f| f.bytes()[0]).collect();
        assert_eq!(q2, vec![0x80]);
    }

    #[test]
    fn distinct_queue_cap_counts_devices_and_one_device_drain_keeps_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = PendingStore::load_or_create(dir.path(), 5, 2, 16_384, 64 << 20).unwrap();
        let peer = [0x22u8; 33];
        let key = |d| devices::store_key(&peer, d);
        assert_eq!(store.enqueue(key(1), frame_with_ttl(1, 3600)).unwrap(), EnqueueOutcome::Stored);
        assert_eq!(store.enqueue(key(2), frame_with_ttl(2, 3600)).unwrap(), EnqueueOutcome::Stored);
        assert_eq!(
            store.enqueue(key(3), frame_with_ttl(3, 3600)).unwrap(),
            EnqueueOutcome::RejectedGlobalCap,
            "a third device queue is a third distinct queue",
        );
        store.drain(&key(1)).unwrap();
        assert_eq!(store.peers_with_queues(), 1);
        assert_eq!(store.enqueue(key(3), frame_with_ttl(3, 3600)).unwrap(), EnqueueOutcome::Stored);
    }

    #[test]
    fn per_device_queues_round_trip_through_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let peer = [0x23u8; 33];
        let key = |d| devices::store_key(&peer, d);
        {
            let mut store = PendingStore::load_or_create(dir.path(), 5, 100, 16_384, 64 << 20).unwrap();
            store.enqueue(key(1), frame_with_ttl(1, 3600)).unwrap();
            store.enqueue(key(4), frame_with_ttl(4, 3600)).unwrap();
        }
        let mut store = PendingStore::load_or_create(dir.path(), 5, 100, 16_384, 64 << 20).unwrap();
        assert_eq!(store.peers_with_queues(), 2);
        assert_eq!(store.drain(&key(4)).unwrap().len(), 1);
        assert_eq!(store.drain(&key(1)).unwrap().len(), 1);
        assert!(store.drain(&key(2)).unwrap().is_empty());
        // A fresh v2 file is not "legacy": no backup is produced for it.
        assert!(!dir.path().join("pending.bin.pre-v4").exists());
    }

    /// Frames a connection did not take go back to the front of the queue in
    /// their old order, ahead of frames that arrived in the meantime.
    #[test]
    fn restore_front_puts_undelivered_frames_back_in_order() {
        let dir = fresh_state_dir("restore");
        let mut store = open(&dir, 10);
        for b in 1..=4u8 {
            store.enqueue(b"p".to_vec(), frame_with_ttl(b, 600)).unwrap();
        }
        let mut drained = store.drain(b"p").unwrap();
        assert!(!store.has_queue(b"p"));
        // Frames 1 and 2 were delivered, 3 and 4 were not; 9 arrived meanwhile.
        drained.pop_front();
        drained.pop_front();
        store.enqueue(b"p".to_vec(), frame_with_ttl(9, 600)).unwrap();
        assert_eq!(store.restore_front(b"p", drained).unwrap(), 0);
        let order: Vec<u8> = store.drain(b"p").unwrap().iter().map(|f| f.bytes()[0]).collect();
        assert_eq!(order, vec![3, 4, 9]);
    }

    /// Putting frames back never exceeds the per-peer cap or the global caps;
    /// the newest of the restored frames give way.
    #[test]
    fn restore_front_keeps_the_caps() {
        let dir = fresh_state_dir("restore-caps");
        let mut store = open(&dir, 3);
        for b in 1..=3u8 {
            store.enqueue(b"p".to_vec(), frame_with_ttl(b, 600)).unwrap();
        }
        let drained = store.drain(b"p").unwrap();
        for b in 7..=8u8 {
            store.enqueue(b"p".to_vec(), frame_with_ttl(b, 600)).unwrap();
        }
        // Room for one of the three restored frames.
        assert_eq!(store.restore_front(b"p", drained).unwrap(), 2);
        let order: Vec<u8> = store.drain(b"p").unwrap().iter().map(|f| f.bytes()[0]).collect();
        assert_eq!(order, vec![1, 7, 8]);

        // Global frame cap of 2 across all queues.
        let dir = fresh_state_dir("restore-global");
        let mut store = PendingStore::load_or_create(&dir, 10, TEST_MAX_PEERS, 2, TEST_MAX_BYTES).unwrap();
        for b in 1..=2u8 {
            store.enqueue(b"p".to_vec(), frame_with_ttl(b, 600)).unwrap();
        }
        let drained = store.drain(b"p").unwrap();
        store.enqueue(b"q".to_vec(), frame_with_ttl(5, 600)).unwrap();
        assert_eq!(store.restore_front(b"p", drained).unwrap(), 1);
        assert_eq!(store.total_frames(), 2);
    }

    /// An expired frame is not put back.
    #[test]
    fn restore_front_drops_expired_frames_silently() {
        let dir = fresh_state_dir("restore-expired");
        let mut store = open(&dir, 10);
        let mut q = VecDeque::new();
        q.push_back(PendingFrame::new(vec![1; 64], encrypted_file::unix_now().saturating_sub(5)));
        assert_eq!(store.restore_front(b"p", q).unwrap(), 0);
        assert!(!store.has_queue(b"p"));
    }
}
