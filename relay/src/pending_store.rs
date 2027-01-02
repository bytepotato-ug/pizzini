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
//!
//! Bounds and who pays when they are reached. Every bound is a hard
//! ceiling on memory and disk, but a ceiling that simply refuses new
//! frames lets one sender fill it and lock every other recipient out for
//! the whole TTL (the sender is anonymous, a fresh identity costs nothing).
//! So a full store makes room instead of refusing, and it takes the room
//! from whoever holds the most:
//!
//!   • Inside one recipient queue (frame count and bytes) the oldest frame
//!     of the origin with the most frames goes. The origin of a
//!     token-authorised frame is the delivery chain its token belongs to,
//!     the origin of a seed is the sending account. A sender that floods a
//!     queue can therefore only push out its own frames.
//!   • Across the store (frame count, bytes including the recipient keys)
//!     the largest other queue gives up its oldest frame of its busiest
//!     origin, as long as it is larger than the requester's queue would be
//!     after the new frame. A recipient with little queued loses nothing;
//!     one with a lot can only displace itself. A brand-new queue gets its
//!     first frame even when the pool is full, from the largest other queue
//!     that is at least as big as the frame. "Largest" is measured in the
//!     dimension that is full: bytes when the byte budget is the problem,
//!     frames when the frame budget is (a flood of tiny frames to made-up
//!     recipients fills the second without coming near the first).
//!   • Untokened seeds additionally live in a small sub-pool, and a seed
//!     frame is small by construction, so neither a huge frame nor a flood
//!     of seeds to made-up recipients can crowd out token-authorised frames.
//!
//! What this module is NOT doing: distinguishing between "delivered
//! to the relay" (frame is in the disk queue) and "actually reached
//! the recipient" (frame was forwarded and the recipient sent an
//! ACK upstream). The send-side ACK is the recipient's
//! responsibility, propagated through the relay's normal route table
//! once they reconnect.

use crate::devices;
use crate::encrypted_file;
use crate::persist::{Flushable, WriteJob, WriteOrder};
use crate::standing::Tier;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const PENDING_FILE_NAME: &str = "pending.bin";
const KEY_FILE_NAME: &str = "pending.key";

/// Per-store AAD. Domain-separates this store's
/// ciphertext from siblings'. Bumping the version suffix triggers a
/// one-shot legacy decrypt on the next load.
const AAD: &[u8] = b"pizzini.relay.pending.v1";

/// Most bytes one recipient queue may hold. 100 frames of the largest
/// padding bucket plus their envelope come to about 26 MB; 24 MiB is 90 of
/// them. The frame-count limit stays the binding one for ordinary frames.
pub const QUEUE_BYTES: usize = 24 * 1024 * 1024;

/// Sub-pool for untokened seed frames: total bytes, total frames and the
/// size of one frame. A seed is a session envelope with its proofs. The first
/// envelope of a session carries a certificate, a post-quantum proof and a
/// device proof, which put it in the 16 KiB padding bucket; with the attestation
/// of a device list attached it grows into the 65,536 byte bucket, and the
/// largest frame the clients were measured to build is 67,850 bytes (length
/// with the type byte). The limit leaves a quarter of itself above that
/// measurement: 90 KiB. The next bucket (262,144) cannot be reached by a seed.
/// The sub-pool is bounded in bytes as well: 8 MiB hold about 91 frames of
/// the limit's size, and several hundred of the usual 2 to 19 KiB.
pub const SEED_POOL_BYTES: usize = 8 * 1024 * 1024;
pub const SEED_POOL_FRAMES: usize = 4096;
pub const SEED_FRAME_BYTES: usize = 90 * 1024;

/// Upper bound on the frames one `enqueue` may displace, so the time the
/// store lock is held stays bounded however the pool is filled.
const MAX_EVICTIONS_PER_ENQUEUE: usize = 4096;

/// Hex string on disk, raw bytes in memory: the file format is unchanged
/// while the queue no longer holds every frame twice as large as it is. A
/// row that does not decode becomes an empty frame, which loading drops, so
/// one corrupt row never refuses the whole file.
mod hex_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(bytes: &Arc<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encrypted_file::hex_encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Arc<Vec<u8>>, D::Error> {
        let text = String::deserialize(d)?;
        Ok(Arc::new(encrypted_file::hex_decode(&text).unwrap_or_default()))
    }
}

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
    /// Hex-encoded on disk for JSON-safety.
    #[serde(rename = "bytes_hex", with = "hex_bytes")]
    /// Shared, so a snapshot for the file write copies no frame.
    bytes: Arc<Vec<u8>>,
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
    /// Set for token-authorised SEND/ACK frames: hex of the id of the
    /// delivery chain the token belongs to, the chain's owner being the
    /// recipient and its holder the sender. Frames of one chain count as one
    /// origin when a full queue decides what to give up. Absent for frames
    /// written by an older relay, which then form one origin of their own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_hex: Option<String>,
}

/// Who a frame counts for when a queue is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum OriginId<'a> {
    Chain(&'a str),
    Seed(&'a str),
    Unknown,
}

/// Where a frame handed to `PendingStore::enqueue` comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// Token-authorised SEND/ACK: the id of the chain the token belongs to.
    Chain([u8; 16]),
    /// Untokened `CHAIN_SEED_DELIVERY`: the sending account's peer id.
    Seed(Vec<u8>),
}

impl PendingFrame {
    /// Mark this frame as an untokened seed frame sent by `sender` (peer id).
    pub fn with_seed_sender(mut self, sender: &[u8]) -> Self {
        self.seed_sender_hex = Some(encrypted_file::hex_encode(sender));
        self
    }

    /// Mark this frame as sent with a token of the chain `chain_id`.
    pub fn with_chain(mut self, chain_id: &[u8]) -> Self {
        self.chain_hex = Some(encrypted_file::hex_encode(chain_id));
        self
    }

    /// Construct from raw frame bytes + absolute expiry seconds.
    /// Callers that have a `Duration` ttl should add it to
    /// `encrypted_file::unix_now()` first.
    pub fn new(bytes: Vec<u8>, expires_at_unix: u64) -> Self {
        Self { bytes: Arc::new(bytes), expires_at_unix, seed_sender_hex: None, chain_hex: None }
    }

    /// The raw frame bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Move the raw frame bytes out, leaving the frame empty until
    /// `put_bytes` gives them back (a connection that does not take the frame
    /// returns them).
    pub fn take_bytes(&mut self) -> Vec<u8> {
        // The only other holder is a snapshot being written; then this copies.
        Arc::try_unwrap(std::mem::take(&mut self.bytes)).unwrap_or_else(|shared| shared.as_ref().clone())
    }

    pub fn put_bytes(&mut self, bytes: Vec<u8>) {
        self.bytes = Arc::new(bytes);
    }

    pub fn is_expired(&self, now_unix: u64) -> bool {
        self.expires_at_unix <= now_unix
    }

    /// Frame length in bytes.
    pub fn byte_len(&self) -> usize {
        self.bytes.len()
    }

    fn is_seed(&self) -> bool {
        self.seed_sender_hex.is_some()
    }

    fn origin(&self) -> OriginId<'_> {
        match (self.seed_sender_hex.as_deref(), self.chain_hex.as_deref()) {
            (Some(s), _) => OriginId::Seed(s),
            (None, Some(c)) => OriginId::Chain(c),
            (None, None) => OriginId::Unknown,
        }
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

#[derive(Debug, Default, Deserialize)]
struct StoreDoc {
    #[serde(default)]
    version: u32,
    queues: HashMap<String, VecDeque<PendingFrame>>,
}

/// The same document for writing: the frames share their bytes with the
/// store, so taking it under the lock copies no frame.
#[derive(Serialize)]
struct StoreDocOut {
    version: u32,
    queues: HashMap<String, VecDeque<PendingFrame>>,
}

/// An upper bound of the length of the document as JSON text, close enough to
/// it to be reserved: every frame is its bytes in hex plus its few fields (the
/// optional hex fields are at most a sender id and a chain id).
fn doc_size_hint(doc: &StoreDocOut) -> usize {
    const PER_FRAME: usize = 64 + 2 * 33 + 2 * 16 + 96;
    const PER_QUEUE: usize = 64;
    doc.queues
        .iter()
        .map(|(key, frames)| key.len() + PER_QUEUE + frames.iter().map(|f| 2 * f.byte_len() + PER_FRAME).sum::<usize>())
        .sum::<usize>()
        + 64
}

/// Queues ordered by how much they hold, once by bytes and once by frames,
/// then by recency of their last frame (the youngest of equals is the last
/// element). Only queues that hold something are in it.
#[derive(Debug, Default)]
struct Rank {
    by_bytes: BTreeSet<(usize, u64, Vec<u8>)>,
    by_frames: BTreeSet<(usize, u64, Vec<u8>)>,
}

impl Rank {
    fn add(&mut self, peer_id: &[u8], bytes: usize, frames: usize, last: u64) {
        self.by_bytes.insert((bytes, last, peer_id.to_vec()));
        self.by_frames.insert((frames, last, peer_id.to_vec()));
    }

    fn remove(&mut self, peer_id: &[u8], bytes: usize, frames: usize, last: u64) {
        self.by_bytes.remove(&(bytes, last, peer_id.to_vec()));
        self.by_frames.remove(&(frames, last, peer_id.to_vec()));
    }

    /// The other queue that should give up a frame to a requester that holds
    /// `held` of the dimension (bytes or frames) and asks for `ask` more: the
    /// largest one, if it is larger than the requester would be after taking
    /// `ask`, or, for a requester that holds nothing, at least as large as
    /// `ask`. The requester's own queue is not in the ranking while it is
    /// being worked on.
    /// The queue that holds the most of the dimension, whatever the requester has.
    fn largest(&self, bytes: bool) -> Option<Vec<u8>> {
        let (_, _, key) = if bytes { self.by_bytes.last()? } else { self.by_frames.last()? };
        Some(key.clone())
    }

    fn giver(&self, bytes: bool, held: usize, ask: usize) -> Option<Vec<u8>> {
        let (size, _, key) = if bytes { self.by_bytes.last()? } else { self.by_frames.last()? };
        let gives = if held == 0 { *size >= ask } else { *size > held + ask };
        gives.then(|| key.clone())
    }
}

/// One recipient's queue with the sums the pool bookkeeping needs.
#[derive(Debug, Default)]
struct Queue {
    frames: VecDeque<PendingFrame>,
    /// Sum of the frame lengths.
    bytes: usize,
    seed_frames: usize,
    seed_bytes: usize,
    /// Sequence number of the last frame queued; among equally large queues
    /// the youngest gives way first, the one that has been quiet stays.
    last: u64,
    /// The recipient is an identity that is not yet established (see
    /// `standing`): the queue counts against the share of the pool reserved
    /// for those, and gives way before any queue of an established one.
    is_new: bool,
}

impl Queue {
    fn from_frames(frames: VecDeque<PendingFrame>) -> Self {
        let mut q = Queue::default();
        for f in frames {
            q.push_back(f);
        }
        q
    }

    fn push_back(&mut self, f: PendingFrame) {
        self.count_in(&f);
        self.frames.push_back(f);
    }

    fn push_front(&mut self, f: PendingFrame) {
        self.count_in(&f);
        self.frames.push_front(f);
    }

    fn count_in(&mut self, f: &PendingFrame) {
        self.bytes += f.byte_len();
        if f.is_seed() {
            self.seed_frames += 1;
            self.seed_bytes += f.byte_len();
        }
    }

    fn remove(&mut self, i: usize) -> Option<PendingFrame> {
        let f = self.frames.remove(i)?;
        self.bytes -= f.byte_len();
        if f.is_seed() {
            self.seed_frames -= 1;
            self.seed_bytes -= f.byte_len();
        }
        Some(f)
    }

    fn retain_live(&mut self, now: u64) -> usize {
        let before = self.frames.len();
        let frames = std::mem::take(&mut self.frames);
        let keep = Queue::from_frames(frames.into_iter().filter(|f| !f.is_expired(now)).collect());
        let last = self.last;
        *self = keep;
        self.last = last;
        before - self.frames.len()
    }

    /// Position of the frame this queue should give up so that `incoming`
    /// (if any) fits: the oldest frame of the origin holding the most frames,
    /// counting the incoming frame for its own origin. Equal counts: the
    /// origin with more bytes, then the one whose oldest frame is older.
    /// `seeds_only` restricts the choice to seed frames. An origin that has
    /// no frame here is never the answer, so `None` means nothing to give up.
    fn victim(&self, incoming: Option<(OriginId<'_>, usize)>, seeds_only: bool) -> Option<usize> {
        struct Tally {
            frames: usize,
            bytes: usize,
            oldest: usize,
        }
        let mut tally: HashMap<OriginId<'_>, Tally> = HashMap::new();
        for (i, f) in self.frames.iter().enumerate() {
            if seeds_only && !f.is_seed() {
                continue;
            }
            let t = tally.entry(f.origin()).or_insert(Tally { frames: 0, bytes: 0, oldest: i });
            t.frames += 1;
            t.bytes += f.byte_len();
        }
        if let Some((origin, len)) = incoming {
            if let Some(t) = tally.get_mut(&origin) {
                t.frames += 1;
                t.bytes += len;
            }
        }
        let winner = tally
            .into_iter()
            .max_by(|(_, a), (_, b)| {
                a.frames
                    .cmp(&b.frames)
                    .then(a.bytes.cmp(&b.bytes))
                    .then(b.oldest.cmp(&a.oldest))
            })?
            .0;
        self.frames.iter().position(|f| f.origin() == winner && (!seeds_only || f.is_seed()))
    }

    fn oldest_seed_of(&self, sender_hex: &str) -> Option<usize> {
        self.frames.iter().position(|f| f.seed_sender_hex.as_deref() == Some(sender_hex))
    }
}

/// What the store did under pressure since it started. Counted, never
/// attributed: the operator sees that the pool is being pushed on, not by
/// whom.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PendingStats {
    /// Frames given up to make room in the pool.
    pub pool_evicted: u64,
    /// Frames the pool had no room for.
    pub pool_refused: u64,
    /// Frames given up because their own recipient queue was full.
    pub queue_evicted: u64,
}

/// Persistent offline-queue store. Wraps the in-memory map of
/// recipient queues with disk persistence, TTL enforcement and the
/// bounds described in the module comment.
///
/// Thread-safety is the caller's responsibility — `main.rs` wraps
/// it in `Arc<Mutex<PendingStore>>` so concurrent SEND handlers and
/// the GC task serialize through one lock.
pub struct PendingStore {
    pending_path: PathBuf,
    key: [u8; encrypted_file::KEY_LEN],
    queues: HashMap<Vec<u8>, Queue>,
    /// The queues of established recipients, ranked by what they hold.
    rank: Rank,
    /// The queues of recipients that are new, ranked the same way.
    new_rank: Rank,
    /// Frames and bytes (with the keys) the queues of new recipients hold, and
    /// what they may hold together: a quarter of the pool.
    new_frame_total: usize,
    new_byte_total: usize,
    new_pool_frames: usize,
    new_pool_bytes: usize,
    /// The queues that hold seeds, ranked by the seeds they hold.
    seed_rank: Rank,
    frame_total: usize,
    byte_total: usize,
    key_total: usize,
    seed_frame_total: usize,
    seed_byte_total: usize,
    seq: u64,
    /// Per-peer queue cap, applied on `enqueue`. Passed in by the
    /// caller so `main.rs` retains it as the single source of truth.
    max_per_peer: usize,
    /// Global cap on the total frame count across all queues.
    max_total_frames: usize,
    /// Global cap on the total queued-frame byte count across all
    /// queues (frame bytes plus the recipient keys).
    max_total_bytes: usize,
    max_queue_bytes: usize,
    seed_pool_frames: usize,
    seed_pool_bytes: usize,
    seed_frame_bytes: usize,
    stats: PendingStats,
    /// PZ-H2: pending mutations not yet flushed to disk. Mutations
    /// set this and return immediately; the periodic flush task in
    /// `main.rs` (and `Drop`) actually rewrites the on-disk file.
    /// Crash-loss of un-flushed mutations is acceptable here — the
    /// offline queue is best-effort by threat-model definition; the
    /// replay-critical store has its own append-only journal.
    dirty: bool,
    order: WriteOrder,
}

/// Why a frame was not queued.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Why {
    /// The frame can never fit: larger than a queue, than the pool or, for a
    /// seed, than the seed limits.
    TooLarge,
    /// Nothing could be given up for it (a seed to a queue full of
    /// token-authorised frames, or the pool is full of smaller queues).
    NoRoom,
}

/// Outcome of an `enqueue`. `Stored` means the frame was queued, `evicted`
/// frames of the same or other recipients having been given up for it;
/// `Refused` means nothing was changed on its behalf.
#[derive(Debug, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Stored { evicted: u32 },
    Refused(Why),
}

impl EnqueueOutcome {
    #[cfg(test)]
    pub fn is_stored(&self) -> bool {
        matches!(self, EnqueueOutcome::Stored { .. })
    }
}

/// Most untokened seed frames one sender account may have queued at once
/// for one `(peer, device)` queue. Legitimate peak: an account with 5
/// devices, each handing one chain seed and one session refresh to that
/// device (10), plus a re-minted chain or two; 16 covers it. Past the cap
/// the sender's own oldest seed is replaced by the new one (a fresh seed
/// supersedes an older one), so a sender can only ever displace itself.
pub const SEED_PER_SENDER_PER_QUEUE: usize = 16;

// Manual `Debug` to redact the key — same reasoning as
// `PushTokenStore`.
impl std::fmt::Debug for PendingStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingStore")
            .field("pending_path", &self.pending_path)
            .field("key", &"[redacted 32 bytes]")
            .field("peers_with_queues", &self.queues.len())
            .field("total_frames", &self.frame_total)
            .finish()
    }
}

impl PendingStore {
    /// Load (or create) the persistent store at `state_dir`. Frames
    /// past their TTL are dropped at load time. `max_per_peer` is
    /// the per-peer queue cap; `max_total_frames` / `max_total_bytes` are
    /// the pool ceilings, all enforced on subsequent `enqueue` calls.
    ///
    /// Fails (returns `Err`) on a corrupt key file or a tampered
    /// pending blob — refusing to start is the right call there.
    /// Continuing with an empty queue after partial corruption
    /// would silently lose every paired peer's in-flight messages.
    pub fn load_or_create(
        state_dir: &Path,
        max_per_peer: usize,
        max_total_frames: usize,
        max_total_bytes: usize,
    ) -> io::Result<Self> {
        fs::create_dir_all(state_dir)?;
        encrypted_file::restrict_permissions(state_dir, 0o700);
        let pending_path = state_dir.join(PENDING_FILE_NAME);
        let key_path = state_dir.join(KEY_FILE_NAME);

        encrypted_file::tidy(&pending_path);
        encrypted_file::tidy(&key_path);
        let key = encrypted_file::load_or_create_key(&key_path, "pending-queue")?;

        let mut migrated = false;
        let loaded = match fs::read(&pending_path) {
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

        let mut store = PendingStore {
            pending_path,
            key,
            queues: HashMap::new(),
            rank: Rank::default(),
            new_rank: Rank::default(),
            new_frame_total: 0,
            new_byte_total: 0,
            new_pool_frames: (max_total_frames / 4).max(1),
            new_pool_bytes: (max_total_bytes / 4).max(1),
            seed_rank: Rank::default(),
            frame_total: 0,
            byte_total: 0,
            key_total: 0,
            seed_frame_total: 0,
            seed_byte_total: 0,
            seq: 0,
            max_per_peer,
            max_total_frames,
            max_total_bytes,
            max_queue_bytes: QUEUE_BYTES,
            seed_pool_frames: SEED_POOL_FRAMES,
            seed_pool_bytes: SEED_POOL_BYTES,
            seed_frame_bytes: SEED_FRAME_BYTES,
            stats: PendingStats::default(),
            dirty: migrated,
            order: WriteOrder::new(),
        };
        for (peer_id, frames) in loaded {
            let mut q = Queue::from_frames(frames);
            store.seq += 1;
            q.last = store.seq;
            store.attach(peer_id, q);
        }
        Ok(store)
    }

    /// Lower the byte limit of one recipient queue (tests and tuning only;
    /// a value above `QUEUE_BYTES` is ignored).
    pub fn set_queue_bytes(&mut self, bytes: usize) {
        self.max_queue_bytes = bytes.clamp(1, QUEUE_BYTES);
    }

    /// Total queued frames across all peers. Drives the startup
    /// banner so the operator can see "loaded N frames from the
    /// pending store".
    pub fn total_frames(&self) -> usize {
        self.frame_total
    }

    /// Distinct peers with at least one queued frame.
    pub fn peers_with_queues(&self) -> usize {
        self.queues.len()
    }

    /// How many queues count against the share of new recipients (tests).
    #[cfg(test)]
    pub fn new_queues(&self) -> usize {
        self.new_rank.by_bytes.len()
    }

    /// What the store has given up or refused under pressure so far.
    pub fn stats(&self) -> PendingStats {
        self.stats
    }

    /// Total queued bytes counted against the global byte cap: decoded
    /// frame bytes PLUS the per-recipient key bytes (each queue's
    /// `peer_id`, stored once as the map key). PZ-L3: the key bytes were
    /// previously uncounted, so a sender spraying many distinct `to_id`s
    /// could hold a lot of key storage above what the byte ceiling
    /// accounted for. Counting them keeps the cap honest about true queued
    /// memory.
    #[cfg(test)]
    fn total_bytes(&self) -> usize {
        self.byte_total + self.key_total
    }

    /// Take a queue out of the map, the indexes and the sums.
    fn detach(&mut self, peer_id: &[u8]) -> Option<Queue> {
        let q = self.queues.remove(peer_id)?;
        if q.is_new {
            self.new_rank.remove(peer_id, q.bytes, q.frames.len(), q.last);
            self.new_frame_total -= q.frames.len();
            self.new_byte_total -= q.bytes + peer_id.len();
        } else {
            self.rank.remove(peer_id, q.bytes, q.frames.len(), q.last);
        }
        if q.seed_frames > 0 {
            self.seed_rank.remove(peer_id, q.seed_bytes, q.seed_frames, q.last);
        }
        self.frame_total -= q.frames.len();
        self.byte_total -= q.bytes;
        self.key_total -= peer_id.len();
        self.seed_frame_total -= q.seed_frames;
        self.seed_byte_total -= q.seed_bytes;
        Some(q)
    }

    /// Put a queue back. An empty queue is not kept.
    fn attach(&mut self, peer_id: Vec<u8>, q: Queue) {
        if q.frames.is_empty() {
            return;
        }
        if q.is_new {
            self.new_rank.add(&peer_id, q.bytes, q.frames.len(), q.last);
            self.new_frame_total += q.frames.len();
            self.new_byte_total += q.bytes + peer_id.len();
        } else {
            self.rank.add(&peer_id, q.bytes, q.frames.len(), q.last);
        }
        if q.seed_frames > 0 {
            self.seed_rank.add(&peer_id, q.seed_bytes, q.seed_frames, q.last);
        }
        self.frame_total += q.frames.len();
        self.byte_total += q.bytes;
        self.key_total += peer_id.len();
        self.seed_frame_total += q.seed_frames;
        self.seed_byte_total += q.seed_bytes;
        self.queues.insert(peer_id, q);
    }

    /// Append a token-authorised frame (`Origin::Chain`) or an untokened
    /// seed (`Origin::Seed`) to `peer_id`'s queue, making room first when a
    /// bound is reached (see the module comment for who gives way). The
    /// write to disk is deferred to the flush task.
    ///
    /// Within one queue the strategy matches the pre-persistence
    /// implementation where only one origin is involved: "drop oldest", so a
    /// recipient reconnecting after a long absence sees the most recent
    /// messages. Sender-side TTL and retry caps already bound how long a
    /// sender keeps trying; this decides which N of M to keep.
    ///
    /// Seeds are held to more: one sender at most `SEED_PER_SENDER_PER_QUEUE`
    /// of them in a queue, all seeds together at most half of it, a seed
    /// never pushes a token-authorised frame out of its queue, and a seed
    /// frame is at most `SEED_FRAME_BYTES` long.
    ///
    /// `tier` is the standing of the recipient. The queues of new recipients
    /// together hold at most a quarter of the pool, and when the pool is full
    /// they give up frames before any queue of an established recipient does;
    /// a new recipient can never displace an established one.
    pub fn enqueue(
        &mut self,
        peer_id: Vec<u8>,
        frame: PendingFrame,
        origin: Origin,
        tier: Tier,
    ) -> io::Result<EnqueueOutcome> {
        let frame = match origin {
            Origin::Chain(id) => frame.with_chain(&id),
            Origin::Seed(sender) => frame.with_seed_sender(&sender),
        };
        Ok(self.enqueue_inner(peer_id, frame, tier))
    }

    /// Set the standing of every queue from `tier_of`, which is given the key
    /// of the queue. For after the store was loaded: the file does not keep it.
    pub fn retag(&mut self, tier_of: impl Fn(&[u8]) -> Tier) {
        let keys: Vec<Vec<u8>> = self.queues.keys().cloned().collect();
        for k in keys {
            if let Some(mut q) = self.detach(&k) {
                q.is_new = tier_of(&k).is_new();
                self.attach(k, q);
            }
        }
    }

    fn enqueue_inner(&mut self, peer_id: Vec<u8>, frame: PendingFrame, tier: Tier) -> EnqueueOutcome {
        let len = frame.byte_len();
        let too_large = len > self.max_queue_bytes
            || len + peer_id.len() > self.max_total_bytes
            || (tier.is_new() && len + peer_id.len() > self.new_pool_bytes)
            || (frame.is_seed() && (len > self.seed_frame_bytes || len > self.seed_pool_bytes));
        if too_large {
            self.stats.pool_refused += 1;
            return EnqueueOutcome::Refused(Why::TooLarge);
        }
        let mut queue = self.detach(&peer_id).unwrap_or_default();
        // The standing is read afresh on every enqueue, so a recipient that has
        // become established takes its queue along with it.
        let was_new = queue.is_new;
        queue.is_new = tier.is_new();
        let mut queue_evicted = 0u32;
        let mut pool_evicted = 0u32;
        let result = self
            .room_in_queue(&mut queue, &frame, &mut queue_evicted)
            .and_then(|()| self.room_in_seed_pool(&mut queue, &frame, &mut pool_evicted))
            .and_then(|()| self.room_in_new_pool(&peer_id, &mut queue, &frame, &mut pool_evicted))
            .and_then(|()| self.room_in_pool(&peer_id, &mut queue, &frame, &mut pool_evicted));
        self.stats.queue_evicted += u64::from(queue_evicted);
        self.stats.pool_evicted += u64::from(pool_evicted);
        if queue_evicted + pool_evicted > 0 {
            self.dirty = true;
        }
        match result {
            Ok(()) => {
                self.seq += 1;
                queue.last = self.seq;
                queue.push_back(frame);
                self.attach(peer_id, queue);
                // PZ-H2: defer the file rewrite to the periodic flush task
                // (or Drop) instead of re-encrypting the whole store + double-
                // fsync on every enqueue.
                self.dirty = true;
                EnqueueOutcome::Stored { evicted: queue_evicted + pool_evicted }
            }
            Err(why) => {
                // Nothing was added: the queue keeps the standing it had, since
                // what it holds may not fit the share of the other one.
                queue.is_new = was_new;
                self.attach(peer_id, queue);
                self.stats.pool_refused += 1;
                EnqueueOutcome::Refused(why)
            }
        }
    }

    /// Make room for `frame` inside its own recipient queue (frame count,
    /// byte limit and, for a seed, the seed shares).
    fn room_in_queue(&self, queue: &mut Queue, frame: &PendingFrame, evicted: &mut u32) -> Result<(), Why> {
        let len = frame.byte_len();
        let incoming = Some((frame.origin(), len));
        let seed_share = (self.max_per_peer / 2).max(1);
        loop {
            let full = queue.frames.len() >= self.max_per_peer || queue.bytes + len > self.max_queue_bytes;
            let victim = if let Some(me) = frame.seed_sender_hex.as_deref() {
                let mine = queue.frames.iter().filter(|f| f.seed_sender_hex.as_deref() == Some(me)).count();
                if mine >= SEED_PER_SENDER_PER_QUEUE {
                    queue.oldest_seed_of(me)
                } else if queue.seed_frames >= seed_share {
                    queue.victim(incoming, true)
                } else if full {
                    // A seed only ever makes room by giving up a seed.
                    Some(queue.victim(incoming, true).ok_or(Why::NoRoom)?)
                } else {
                    None
                }
            } else if full {
                // Token-authorised frame: a seed makes room first.
                queue.victim(None, true).or_else(|| queue.victim(incoming, false))
            } else {
                None
            };
            let Some(i) = victim else { return Ok(()) };
            queue.remove(i);
            *evicted += 1;
        }
    }

    /// Make room for a seed in the seed sub-pool, on the same terms as the
    /// pool itself but among seed frames only.
    fn room_in_seed_pool(&mut self, queue: &mut Queue, frame: &PendingFrame, evicted: &mut u32) -> Result<(), Why> {
        if !frame.is_seed() {
            return Ok(());
        }
        let len = frame.byte_len();
        let mut steps = 0usize;
        loop {
            // `queue` is detached: its seeds are not in the sums.
            let frames_over = self.seed_frame_total + queue.seed_frames + 1 > self.seed_pool_frames;
            let bytes_over = self.seed_byte_total + queue.seed_bytes + len > self.seed_pool_bytes;
            if !frames_over && !bytes_over {
                return Ok(());
            }
            steps += 1;
            if steps > MAX_EVICTIONS_PER_ENQUEUE {
                return Err(Why::NoRoom);
            }
            let giver = if bytes_over {
                self.seed_rank.giver(true, queue.seed_bytes, len)
            } else {
                self.seed_rank.giver(false, queue.seed_frames, 1)
            };
            match giver {
                Some(other) => self.evict_from(&other, true, evicted),
                None => {
                    let i = queue.victim(Some((frame.origin(), len)), true).ok_or(Why::NoRoom)?;
                    queue.remove(i);
                    *evicted += 1;
                }
            }
        }
    }

    /// Make room for the frame of a new recipient in the share of the pool
    /// reserved for new recipients, on the same terms as the pool itself but
    /// among their queues only.
    fn room_in_new_pool(
        &mut self,
        peer_id: &[u8],
        queue: &mut Queue,
        frame: &PendingFrame,
        evicted: &mut u32,
    ) -> Result<(), Why> {
        if !queue.is_new {
            return Ok(());
        }
        let len = frame.byte_len();
        let mut steps = 0usize;
        loop {
            // `queue` is detached: its frames and its key are not in the sums.
            let frames_over = self.new_frame_total + queue.frames.len() + 1 > self.new_pool_frames;
            let bytes_over = self.new_byte_total + queue.bytes + peer_id.len() + len > self.new_pool_bytes;
            if !frames_over && !bytes_over {
                return Ok(());
            }
            steps += 1;
            if steps > MAX_EVICTIONS_PER_ENQUEUE {
                return Err(Why::NoRoom);
            }
            let giver = if bytes_over {
                self.new_rank.giver(true, queue.bytes, len)
            } else {
                self.new_rank.giver(false, queue.frames.len(), 1)
            };
            match giver {
                Some(other) => self.evict_from(&other, false, evicted),
                None => {
                    let seeds_only = frame.is_seed();
                    let i = queue.victim(Some((frame.origin(), len)), seeds_only).ok_or(Why::NoRoom)?;
                    queue.remove(i);
                    *evicted += 1;
                }
            }
        }
    }

    /// Make room for `frame` in the pool as a whole (frame count and bytes).
    /// A new recipient only ever displaces queues of other new recipients; an
    /// established one displaces those first, and only then the largest
    /// queue of another established recipient (if that is larger than its own
    /// would be).
    fn room_in_pool(
        &mut self,
        peer_id: &[u8],
        queue: &mut Queue,
        frame: &PendingFrame,
        evicted: &mut u32,
    ) -> Result<(), Why> {
        let len = frame.byte_len();
        let mut steps = 0usize;
        loop {
            // `queue` is detached: its frames and its key are not in the sums.
            let frames_over = self.frame_total + queue.frames.len() + 1 > self.max_total_frames;
            let bytes_over =
                self.byte_total + self.key_total + queue.bytes + peer_id.len() + len > self.max_total_bytes;
            if !frames_over && !bytes_over {
                return Ok(());
            }
            steps += 1;
            if steps > MAX_EVICTIONS_PER_ENQUEUE {
                return Err(Why::NoRoom);
            }
            let (held, ask) = if bytes_over { (queue.bytes, len) } else { (queue.frames.len(), 1) };
            let giver = if queue.is_new {
                self.new_rank.giver(bytes_over, held, ask)
            } else {
                self.new_rank.largest(bytes_over).or_else(|| self.rank.giver(bytes_over, held, ask))
            };
            match giver {
                Some(other) => self.evict_from(&other, false, evicted),
                None => {
                    // Nobody larger: the requester gives up its own, and a
                    // seed only a seed.
                    let seeds_only = frame.is_seed();
                    let i = queue.victim(Some((frame.origin(), len)), seeds_only).ok_or(Why::NoRoom)?;
                    queue.remove(i);
                    *evicted += 1;
                }
            }
        }
    }

    /// Give up the oldest frame of the busiest origin of another queue.
    fn evict_from(&mut self, peer_id: &[u8], seeds_only: bool, evicted: &mut u32) {
        let Some(mut q) = self.detach(peer_id) else { return };
        if let Some(i) = q.victim(None, seeds_only) {
            q.remove(i);
            *evicted += 1;
        }
        self.attach(peer_id.to_vec(), q);
    }

    /// Remove and return `peer_id`'s entire queue (typically called
    /// by `drain_pending` on a fresh HELLO). Drops expired frames
    /// during the drain so the caller never forwards a stale
    /// envelope. Persists if anything was removed.
    pub fn drain(&mut self, peer_id: &[u8]) -> io::Result<VecDeque<PendingFrame>> {
        let Some(queue) = self.detach(peer_id) else {
            return Ok(VecDeque::new());
        };
        let now = encrypted_file::unix_now();
        let live: VecDeque<PendingFrame> =
            queue.frames.into_iter().filter(|f| !f.is_expired(now)).collect();
        // `detach` already mutated `queues`: mark dirty so the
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
        self.queues.contains_key(peer_id)
    }

    /// Put frames that `drain` handed out but the recipient's connection did
    /// not take back at the front of its queue, in their old order. Frames
    /// that arrived since stay behind them. The bounds still hold: what no
    /// longer fits under the per-peer, queue or pool limits (the newest of
    /// the restored frames first) is dropped, and the number dropped is
    /// returned. Nothing of anybody else's is displaced for it.
    pub fn restore_front(&mut self, peer_id: &[u8], frames: VecDeque<PendingFrame>, tier: Tier) -> io::Result<usize> {
        let now = encrypted_file::unix_now();
        let mut frames: VecDeque<PendingFrame> =
            frames.into_iter().filter(|f| !f.is_expired(now) && !f.bytes.is_empty()).collect();
        if frames.is_empty() {
            return Ok(0);
        }
        let mut queue = self.detach(peer_id).unwrap_or_default();
        let was_new = queue.is_new;
        queue.is_new = tier.is_new();
        let mut room_frames = self
            .max_per_peer
            .saturating_sub(queue.frames.len())
            .min(self.max_total_frames.saturating_sub(self.frame_total + queue.frames.len()));
        let used = self.byte_total + self.key_total + queue.bytes + peer_id.len();
        let mut room_bytes = self
            .max_total_bytes
            .saturating_sub(used)
            .min(self.max_queue_bytes.saturating_sub(queue.bytes));
        if queue.is_new {
            // The share of the pool for new recipients holds for what comes back too.
            room_frames = room_frames.min(self.new_pool_frames.saturating_sub(self.new_frame_total + queue.frames.len()));
            room_bytes = room_bytes
                .min(self.new_pool_bytes.saturating_sub(self.new_byte_total + queue.bytes + peer_id.len()));
        }
        let mut room_seed_frames = self
            .seed_pool_frames
            .saturating_sub(self.seed_frame_total + queue.seed_frames);
        let mut room_seed_bytes = self
            .seed_pool_bytes
            .saturating_sub(self.seed_byte_total + queue.seed_bytes);
        let mut keep = VecDeque::new();
        let mut dropped = 0usize;
        while let Some(f) = frames.pop_front() {
            let len = f.byte_len();
            let seed_ok = !f.is_seed() || (room_seed_frames > 0 && len <= room_seed_bytes);
            if room_frames > 0 && len <= room_bytes && seed_ok {
                room_frames -= 1;
                room_bytes -= len;
                if f.is_seed() {
                    room_seed_frames -= 1;
                    room_seed_bytes -= len;
                }
                keep.push_back(f);
            } else {
                // Order matters: once one frame does not fit, the later ones
                // are dropped too rather than leaving a gap.
                dropped += 1 + frames.len();
                break;
            }
        }
        if keep.is_empty() {
            queue.is_new = was_new;
            self.attach(peer_id.to_vec(), queue);
            return Ok(dropped);
        }
        while let Some(f) = keep.pop_back() {
            queue.push_front(f);
        }
        if queue.last == 0 {
            self.seq += 1;
            queue.last = self.seq;
        }
        self.attach(peer_id.to_vec(), queue);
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
        let stale: Vec<Vec<u8>> = self
            .queues
            .iter()
            .filter(|(_, q)| q.frames.iter().any(|f| f.is_expired(now)))
            .map(|(k, _)| k.clone())
            .collect();
        let mut dropped = 0usize;
        for peer_id in stale {
            if let Some(mut q) = self.detach(&peer_id) {
                dropped += q.retain_live(now);
                self.attach(peer_id, q);
            }
        }
        if dropped > 0 {
            // Deferred — flushed by the periodic task / Drop, not inline.
            self.dirty = true;
        }
        Ok(dropped)
    }

    /// The job that writes the current queues. The document is taken here,
    /// under the caller's lock, and costs a clone of the queue structure only
    /// (the frame bytes are shared); serializing, encrypting and the atomic
    /// replacement happen where the job runs, which is not under the lock.
    fn write_job(&self) -> WriteJob {
        let mut queues = HashMap::new();
        for (peer_id, queue) in &self.queues {
            let Some(key_str) = devices::key_to_string(peer_id) else { continue };
            queues.insert(key_str, queue.frames.clone());
        }
        let doc = StoreDocOut { version: DOC_VERSION, queues };
        // The text of a full pool is over a hundred megabytes. A buffer that
        // grows by doubling holds the old and the new block at the same time
        // while it is copied, and the allocator may keep every block it has
        // had, so the size is reserved once instead.
        let hint = doc_size_hint(&doc);
        self.order.job(self.pending_path.clone(), self.key, AAD, move |buf| {
            buf.reserve_exact(hint);
            serde_json::to_writer(buf, &doc).map_err(io::Error::other)
        })
    }

    fn persist(&self) -> io::Result<()> {
        self.write_job().run()
    }

    /// PZ-H2: write pending mutations to disk if there are any, then
    /// clear the dirty flag. Called periodically from `main.rs` and on
    /// `Drop`. No-op when clean — an idle relay rewrites nothing.
    #[cfg(test)]
    pub fn flush(&mut self) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        self.persist()?;
        self.dirty = false;
        Ok(())
    }
}

impl Flushable for PendingStore {
    fn begin_flush(&mut self) -> Option<WriteJob> {
        if !self.dirty {
            return None;
        }
        self.dirty = false;
        Some(self.write_job())
    }

    fn flush_failed(&mut self) {
        self.dirty = true;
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
/// live map shape used by the store. A malformed peer-id key is silently
/// skipped (corrupt single row < refuse-to-start).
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
            .filter(|f| !f.is_expired(now) && !f.bytes.is_empty())
            .filter_map(|f| {
                if !legacy {
                    return Some(f);
                }
                // Version 3 frame for device 1. The sender's device is 1 too:
                // a version 3 peer can only be device 1.
                let canonical = devices::v3_to_canonical(f.bytes(), devices::PRIMARY_DEVICE)?;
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
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const TEST_CAP: usize = 5;
    // Generous global caps for tests that aren't exercising them —
    // high enough that only the per-peer cap is in play.
    const TEST_MAX_FRAMES: usize = 16_384;
    const TEST_MAX_BYTES: usize = 64 * 1024 * 1024;

    impl PendingStore {
        /// A token-authorised frame of one fixed chain.
        fn put(&mut self, peer: Vec<u8>, frame: PendingFrame) -> io::Result<EnqueueOutcome> {
            self.enqueue(peer, frame, Origin::Chain([0xC0; 16]), Tier::Established)
        }

        fn put_chain(&mut self, peer: &[u8], frame: PendingFrame, chain: u8) -> EnqueueOutcome {
            self.enqueue(peer.to_vec(), frame, Origin::Chain([chain; 16]), Tier::Established).unwrap()
        }

        fn put_new(&mut self, peer: &[u8], frame: PendingFrame, chain: u8) -> EnqueueOutcome {
            self.enqueue(peer.to_vec(), frame, Origin::Chain([chain; 16]), Tier::New).unwrap()
        }

        fn put_seed(&mut self, peer: Vec<u8>, frame: PendingFrame, sender: &[u8]) -> io::Result<EnqueueOutcome> {
            self.enqueue(peer, frame, Origin::Seed(sender.to_vec()), Tier::Established)
        }
    }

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
        PendingStore::load_or_create(dir, cap, TEST_MAX_FRAMES, TEST_MAX_BYTES)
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
        store.put(victim.clone(), frame_with_ttl(0x01, 3600)).unwrap();
        store.put(victim.clone(), frame_with_ttl(0x02, 3600)).unwrap();
        assert_eq!(
            store.put_seed(victim.clone(), frame_with_ttl(0x03, 3600), &[0x55; 33]).unwrap(),
            EnqueueOutcome::Stored { evicted: 0 }
        );
        for i in 0..500u32 {
            store
                .put_seed(victim.clone(), frame_with_ttl(0xA0 + (i % 8) as u8, 3600), &[0xEE; 33])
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
            store.put(q2.clone(), frame_with_ttl(i, 3600)).unwrap();
        }
        assert_eq!(
            store.put_seed(q2.clone(), frame_with_ttl(0xFF, 3600), &[0xEE; 33]).unwrap(),
            EnqueueOutcome::Refused(Why::NoRoom)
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
            store.put(alice.clone(), frame_with_ttl(0x11, 3600)).unwrap();
            store.put(alice.clone(), frame_with_ttl(0x22, 3600)).unwrap();
            store.put(bob.clone(), frame_with_ttl(0x33, 3600)).unwrap();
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
        store.put(alice.clone(), frame_with_ttl(1, 3600)).unwrap();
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
                .put(alice.clone(), frame_with_ttl(0x10 + i, 3600))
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
                .put(
                    alice.clone(),
                    PendingFrame::new(vec![0xFE; 64], now.saturating_sub(3600)),
                )
                .unwrap();
            store.put(alice.clone(), frame_with_ttl(0xAB, 3600)).unwrap();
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
        store.put(alice.clone(), PendingFrame::new(vec![1; 8], now.saturating_sub(60))).unwrap();
        store.put(alice.clone(), frame_with_ttl(2, 3600)).unwrap();
        store.put(bob.clone(), PendingFrame::new(vec![3; 8], now.saturating_sub(60))).unwrap();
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
            store.put(devices::store_key(&[0x11; 32], 1), frame_with_ttl(0xAA, 3600)).unwrap();
        }
        let path = dir.join(PENDING_FILE_NAME);
        let mut bytes = fs::read(&path).unwrap();
        let mid = (bytes.len() - 1).max(encrypted_file::NONCE_LEN);
        bytes[mid] ^= 0x01;
        fs::write(&path, bytes).unwrap();
        let err = PendingStore::load_or_create(
            &dir,
            TEST_CAP,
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

    // ─── Bounds: who gives way when the store is full ───────────────────

    impl PendingStore {
        /// Every sum, index entry and limit agrees with what the queues hold.
        fn check_invariants(&self) {
            let frames: usize = self.queues.values().map(|q| q.frames.len()).sum();
            let bytes: usize = self.queues.values().map(|q| q.bytes).sum();
            let keys: usize = self.queues.keys().map(|k| k.len()).sum();
            let seed_frames: usize = self.queues.values().map(|q| q.seed_frames).sum();
            let seed_bytes: usize = self.queues.values().map(|q| q.seed_bytes).sum();
            assert_eq!(self.frame_total, frames);
            assert_eq!(self.byte_total, bytes);
            assert_eq!(self.key_total, keys);
            assert_eq!(self.seed_frame_total, seed_frames);
            assert_eq!(self.seed_byte_total, seed_bytes);
            let fresh = self.queues.values().filter(|q| q.is_new).count();
            assert_eq!(self.rank.by_bytes.len(), self.queues.len() - fresh);
            assert_eq!(self.rank.by_frames.len(), self.queues.len() - fresh);
            assert_eq!(self.new_rank.by_bytes.len(), fresh);
            assert_eq!(self.new_rank.by_frames.len(), fresh);
            assert_eq!(self.new_frame_total, self.queues.values().filter(|q| q.is_new).map(|q| q.frames.len()).sum::<usize>());
            assert_eq!(
                self.new_byte_total,
                self.queues.iter().filter(|(_, q)| q.is_new).map(|(k, q)| q.bytes + k.len()).sum::<usize>(),
            );
            assert!(self.new_frame_total <= self.new_pool_frames);
            assert!(self.new_byte_total <= self.new_pool_bytes);
            let seeded = self.queues.values().filter(|q| q.seed_frames > 0).count();
            assert_eq!(self.seed_rank.by_bytes.len(), seeded);
            assert_eq!(self.seed_rank.by_frames.len(), seeded);
            for (k, q) in &self.queues {
                assert!(!q.frames.is_empty());
                assert_eq!(q.bytes, q.frames.iter().map(|f| f.byte_len()).sum::<usize>());
                assert_eq!(q.seed_frames, q.frames.iter().filter(|f| f.is_seed()).count());
                let rank = if q.is_new { &self.new_rank } else { &self.rank };
                assert!(rank.by_bytes.contains(&(q.bytes, q.last, k.clone())));
                assert!(rank.by_frames.contains(&(q.frames.len(), q.last, k.clone())));
                assert!(q.frames.len() <= self.max_per_peer);
                assert!(q.bytes <= self.max_queue_bytes);
            }
            assert!(self.frame_total <= self.max_total_frames);
            assert!(self.total_bytes() <= self.max_total_bytes);
            assert!(self.seed_frame_total <= self.seed_pool_frames);
            assert!(self.seed_byte_total <= self.seed_pool_bytes);
        }
    }

    fn sized(len: usize, tag: u8) -> PendingFrame {
        PendingFrame::new(vec![tag; len], encrypted_file::unix_now() + 3600)
    }

    fn pool(label: &str, per_queue: usize, max_frames: usize, max_bytes: usize) -> (PendingStore, PathBuf) {
        let dir = fresh_state_dir(label);
        (PendingStore::load_or_create(&dir, per_queue, max_frames, max_bytes).unwrap(), dir)
    }

    /// A full pool is shared out fairly: a recipient who holds little loses
    /// nothing, and the queues that grow are the ones that give up frames.
    #[test]
    fn full_pool_is_shared_by_water_level() {
        // 41 queues with a two byte key each: 1,000,000 bytes of frames plus 82 of keys.
        let (mut store, dir) = pool("water-level", 5, 100_000, 1_000_082);
        let honest = vec![0u8, 0];
        for i in 0..3u8 {
            assert!(store.put_chain(&honest, sized(10_000, i + 1), 0xAA).is_stored());
        }
        let attackers: Vec<Vec<u8>> = (1..=40u8).map(|i| vec![1, i]).collect();
        for _round in 0..20 {
            for (i, a) in attackers.iter().enumerate() {
                assert!(store.put_chain(a, sized(10_000, 0x40), 0x40 + i as u8).is_stored());
                store.check_invariants();
            }
        }
        let held = |store: &mut PendingStore, key: &[u8]| store.queues.get(key).map(|q| q.frames.len()).unwrap_or(0);
        assert_eq!(held(&mut store, &honest), 3, "the quiet recipient keeps everything");
        for (i, a) in attackers.iter().enumerate() {
            assert_eq!(held(&mut store, a), if i < 17 { 3 } else { 2 }, "queue {i}");
        }
        assert_eq!(store.byte_total, 1_000_000);
        let order: Vec<u8> = store.drain(&honest).unwrap().iter().map(|f| f.bytes()[0]).collect();
        assert_eq!(order, vec![1, 2, 3], "and in order");
        let _ = fs::remove_dir_all(&dir);
    }

    /// In a full queue the origin with the most frames gives way, so a chain
    /// holder that floods the queue of its contact cannot push out what other
    /// contacts left there.
    #[test]
    fn full_queue_gives_up_the_busiest_origin() {
        let (mut store, dir) = pool("origin", 5, 1000, 10_000_000);
        let q = vec![9u8, 9];
        for tag in [1u8, 2] {
            store.put_chain(&q, sized(100, tag), 0x0A);
        }
        for tag in 11..=20u8 {
            store.put_chain(&q, sized(100, tag), 0x0B);
        }
        let got: Vec<u8> = store.drain(&q).unwrap().iter().map(|f| f.bytes()[0]).collect();
        assert_eq!(got, vec![1, 2, 18, 19, 20]);
        // One origin alone: plain drop-oldest.
        for tag in 1..=8u8 {
            store.put_chain(&q, sized(100, tag), 0x0C);
        }
        let got: Vec<u8> = store.drain(&q).unwrap().iter().map(|f| f.bytes()[0]).collect();
        assert_eq!(got, vec![4, 5, 6, 7, 8]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// One identity flooding the pool with the largest frames to recipients
    /// of its choosing still leaves room for an honest recipient's frame.
    #[test]
    fn large_frames_to_many_recipients_do_not_lock_out_an_honest_one() {
        let (mut store, dir) = pool("large", 100, 16_384, 64 << 20);
        let big = 1_000_000;
        for i in 0..200u32 {
            let key = [2u8, (i >> 8) as u8, i as u8].to_vec();
            store.put_chain(&key, sized(big, 0x50), 0x50 + (i % 7) as u8);
            store.check_invariants();
        }
        assert!(store.total_bytes() <= 64 << 20);
        let honest = vec![3u8, 3, 3];
        assert_eq!(store.put_chain(&honest, sized(1500, 0x77), 0x77).is_stored(), true);
        assert!(store.has_queue(&honest));
        store.check_invariants();
        // And it stays when the flood goes on.
        for i in 200..400u32 {
            let key = [2u8, (i >> 8) as u8, i as u8].to_vec();
            store.put_chain(&key, sized(big, 0x50), 0x50);
        }
        assert!(store.has_queue(&honest));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A flood of tiny frames to made-up recipients fills the frame budget
    /// instead of the byte budget; a new recipient still gets its frame.
    #[test]
    fn tiny_frames_to_many_recipients_do_not_lock_out_a_new_one() {
        let (mut store, dir) = pool("tiny", 100, 200, 64 << 20);
        for i in 0..200u32 {
            let key = [4u8, (i >> 8) as u8, i as u8].to_vec();
            assert!(store.put_chain(&key, sized(100, 0x10), 0x10).is_stored());
        }
        assert_eq!(store.total_frames(), 200);
        let honest = vec![5u8, 5, 5];
        assert!(store.put_chain(&honest, sized(4000, 0x20), 0x20).is_stored());
        assert!(store.has_queue(&honest));
        assert_eq!(store.total_frames(), 200);
        store.check_invariants();
        let _ = fs::remove_dir_all(&dir);
    }

    /// A pool full of queues that all hold exactly one frame gives the
    /// youngest one up, the one that has been waiting longest stays.
    #[test]
    fn new_queue_displaces_the_youngest_of_equal_queues() {
        // 100 queues of 10,000 bytes with two byte keys; the last one needs
        // room for itself and its key.
        let (mut store, dir) = pool("newqueue", 5, 100_000, 1_000_200);
        let keys: Vec<Vec<u8>> = (0..100u8).map(|i| vec![6, i]).collect();
        for (i, k) in keys.iter().enumerate() {
            assert!(store.put_chain(k, sized(10_000, i as u8), i as u8).is_stored());
        }
        let newcomer = vec![7u8, 7];
        assert_eq!(store.put_chain(&newcomer, sized(10_000, 0xEE), 0xEE), EnqueueOutcome::Stored { evicted: 1 });
        assert!(store.has_queue(&keys[0]), "the oldest queue stays");
        assert!(!store.has_queue(&keys[99]), "the youngest gave way");
        assert!(store.has_queue(&newcomer));
        assert_eq!(store.peers_with_queues(), 100);
        store.check_invariants();
        let _ = fs::remove_dir_all(&dir);
    }

    /// A frame that can never fit is refused and changes nothing, so the
    /// caller can leave its retry path open.
    #[test]
    fn frame_that_can_never_fit_is_refused_without_a_change() {
        let (mut store, dir) = pool("toolarge", 5, 1000, 10_000_000);
        store.set_queue_bytes(50_000);
        let q = vec![8u8, 8];
        assert!(store.put_chain(&q, sized(20_000, 1), 1).is_stored());
        assert_eq!(store.put_chain(&q, sized(50_001, 2), 1), EnqueueOutcome::Refused(Why::TooLarge));
        assert_eq!(store.total_frames(), 1);
        assert_eq!(store.stats().pool_refused, 1);
        // A frame that fits the queue evicts only from the same queue.
        assert!(store.put_chain(&q, sized(40_000, 3), 2).is_stored());
        let got: Vec<u8> = store.drain(&q).unwrap().iter().map(|f| f.bytes()[0]).collect();
        assert_eq!(got, vec![3]);
        store.check_invariants();
        let _ = fs::remove_dir_all(&dir);
    }

    /// Seeds have a sub-pool of their own: they cannot take more than it
    /// holds, and a seed frame past the size limit is refused.
    #[test]
    fn seeds_stay_inside_their_sub_pool_and_leave_token_frames_alone() {
        let (mut store, dir) = pool("seedpool", 100, 16_384, 64 << 20);
        let recipients: Vec<Vec<u8>> = (0..20u8).map(|i| vec![10, i]).collect();
        for (i, r) in recipients.iter().enumerate() {
            assert!(store.put_chain(r, sized(1000, i as u8), 0x30 + i as u8).is_stored());
        }
        for round in 0..25u32 {
            for (i, r) in recipients.iter().enumerate() {
                let sender = [i as u8 + 100; 33];
                let frame = sized(SEED_FRAME_BYTES, (round % 200) as u8);
                store.put_seed(r.clone(), frame, &sender).unwrap();
            }
            store.check_invariants();
        }
        assert!(store.seed_byte_total <= SEED_POOL_BYTES);
        assert!(store.seed_frame_total <= SEED_POOL_FRAMES);
        for (i, r) in recipients.iter().enumerate() {
            let q = store.queues.get(r).unwrap();
            assert_eq!(q.frames.len() - q.seed_frames, 1, "the token frame of recipient {i} is still there");
        }
        assert_eq!(
            store.put_seed(recipients[0].clone(), sized(SEED_FRAME_BYTES + 1, 1), &[1; 33]).unwrap(),
            EnqueueOutcome::Refused(Why::TooLarge),
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// The richest first envelope of a session measured on the clients (67,850
    /// bytes, in the 65,536 byte padding bucket) is stored, and the limit
    /// leaves a quarter of itself above it.
    #[test]
    fn the_richest_measured_seed_is_stored() {
        let (mut store, dir) = pool("richestseed", 100, 16_384, 64 << 20);
        let recipient = vec![14u8, 1];
        for (i, len) in [67_850usize, SEED_FRAME_BYTES].into_iter().enumerate() {
            let out = store.put_seed(recipient.clone(), sized(len, i as u8), &[i as u8 + 1; 33]).unwrap();
            assert!(out.is_stored(), "{len} bytes");
        }
        assert!(SEED_FRAME_BYTES - 67_850 >= SEED_FRAME_BYTES / 4, "a quarter of the limit above the measurement");
        store.check_invariants();
        let _ = fs::remove_dir_all(&dir);
    }

    /// Seeds to made-up recipients cannot use up the pool for token frames.
    #[test]
    fn seeds_to_made_up_recipients_leave_room_for_token_frames() {
        let (mut store, dir) = pool("seedflood", 100, 16_384, 64 << 20);
        let sender = [0x99u8; 33];
        for i in 0..2000u32 {
            let key = [11u8, (i >> 8) as u8, i as u8].to_vec();
            store.put_seed(key, sized(SEED_FRAME_BYTES, 0x11), &sender).unwrap();
        }
        store.check_invariants();
        assert!(store.byte_total <= SEED_POOL_BYTES);
        let honest = vec![12u8, 12];
        assert!(store.put_chain(&honest, sized(5000, 1), 1).is_stored());
        assert!(store.has_queue(&honest));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Whatever is thrown at the store, its sums, indexes and limits agree
    /// with what it holds.
    #[test]
    fn random_use_keeps_the_bookkeeping_exact() {
        let (mut store, dir) = pool("random", 6, 40, 20_000);
        store.set_queue_bytes(9_000);
        store.seed_pool_frames = 8;
        store.seed_pool_bytes = 6_000;
        store.seed_frame_bytes = 2_000;
        let mut state = 0x2545F491u64;
        let mut next = move |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        let mut drained: Vec<(Vec<u8>, VecDeque<PendingFrame>)> = Vec::new();
        for round in 0..4000u64 {
            let key = vec![20u8, next(12) as u8];
            // Half of the recipients are new, and they all change standing now and then.
            let tier = if (u64::from(key[1]) + round / 700) % 2 == 0 { Tier::New } else { Tier::Established };
            match next(10) {
                0 => {
                    let got = store.drain(&key).unwrap();
                    drained.push((key, got));
                }
                1 => {
                    if let Some((k, frames)) = drained.pop() {
                        store.restore_front(&k, frames, if k[1] % 2 == 0 { Tier::New } else { Tier::Established }).unwrap();
                    }
                }
                2 | 3 => {
                    let sender = [next(5) as u8; 33];
                    let len = 20 + next(2_100) as usize;
                    let frame = sized(len, next(250) as u8);
                    let _ = store.enqueue(key, frame, Origin::Seed(sender.to_vec()), tier).unwrap();
                }
                _ => {
                    let len = 20 + next(3_000) as usize;
                    let frame = sized(len, next(250) as u8);
                    let chain = next(6) as u8;
                    store.enqueue(key, frame, Origin::Chain([chain; 16]), tier).unwrap();
                }
            }
            store.check_invariants();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    // ─── Standing: new recipients have a share, established ones keep theirs ───

    /// New recipients together hold at most a quarter of the pool, however
    /// many there are and however much they are sent.
    #[test]
    fn new_recipients_hold_at_most_a_quarter_of_the_pool() {
        // 1,000,000 bytes of pool: 250,000 for new recipients.
        let (mut store, dir) = pool("new-quarter", 100, 100_000, 1_000_000);
        for round in 0..30u32 {
            for i in 0..40u8 {
                assert!(store.put_new(&[3, i], sized(5_000, (round % 200) as u8), i).is_stored());
                store.check_invariants();
            }
        }
        assert!(store.new_byte_total <= 250_000);
        assert!(store.new_byte_total > 200_000, "the share is used, not wasted");
        assert!(store.byte_total + store.key_total <= 250_000, "the rest of the pool is free: {}", store.byte_total);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A flood of new recipients cannot push an established recipient's frames
    /// out, not even when the whole pool is full.
    #[test]
    fn new_recipients_never_displace_an_established_queue() {
        let (mut store, dir) = pool("new-vs-established", 100, 100_000, 1_000_000);
        let honest = vec![1u8, 1];
        for i in 0..3u8 {
            assert!(store.put_chain(&honest, sized(10_000, i + 1), 0xAA).is_stored());
        }
        // Established recipients fill most of the pool.
        for i in 0..70u8 {
            assert!(store.put_chain(&[2, i], sized(10_000, 9), i).is_stored());
        }
        for round in 0..30u32 {
            for i in 0..60u8 {
                let _ = store.put_new(&[3, i], sized(10_000, 7), i);
                store.check_invariants();
            }
            let _ = round;
        }
        assert_eq!(store.queues.get(&honest).map(|q| q.frames.len()), Some(3));
        for i in 0..70u8 {
            assert_eq!(store.queues.get(&vec![2, i]).map(|q| q.frames.len()), Some(1));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// An established recipient that finds the pool full takes the room from
    /// the new recipients first.
    #[test]
    fn an_established_frame_takes_room_from_new_queues_first() {
        let (mut store, dir) = pool("established-takes", 100, 100_000, 400_000);
        for i in 0..9u8 {
            assert!(store.put_new(&[3, i], sized(10_000, 7), i).is_stored());
        }
        for i in 0..30u8 {
            assert!(store.put_chain(&[2, i], sized(10_000, 9), i).is_stored());
        }
        store.check_invariants();
        let new_before = store.new_frame_total;
        assert!(new_before > 0);
        for i in 30..38u8 {
            assert!(store.put_chain(&[2, i], sized(10_000, 9), i).is_stored(), "established {i} is stored");
            store.check_invariants();
        }
        assert!(store.new_frame_total < new_before, "the new queues gave way");
        for i in 0..38u8 {
            assert_eq!(store.queues.get(&vec![2, i]).map(|q| q.frames.len()), Some(1));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// A queue that was loaded from disk is established until its recipient is
    /// asked about; `retag` sets the standing of every queue.
    #[test]
    fn retag_sets_the_standing_of_loaded_queues() {
        let (mut store, dir) = pool("retag", 100, 1_000, 10_000_000);
        for i in 0..4u8 {
            store.put_chain(&[4, i], sized(100, 1), i);
        }
        store.retag(|k| if k[1] % 2 == 0 { Tier::New } else { Tier::Established });
        store.check_invariants();
        assert_eq!(store.new_rank.by_bytes.len(), 2);
        assert_eq!(store.rank.by_bytes.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Making room at a full pool takes little time under the lock: the
    /// largest queue is found in the ranking, not by walking every queue.
    #[test]
    fn enqueue_at_full_pool_is_fast() {
        let (mut store, dir) = pool("fast", 100, 16_384, 1 << 30);
        for i in 0..16_384u32 {
            let key = [13u8, (i >> 8) as u8, i as u8].to_vec();
            store.put_chain(&key, sized(1_000, 0x01), 1);
        }
        assert_eq!(store.peers_with_queues(), 16_384);
        let started = std::time::Instant::now();
        for i in 0..200u8 {
            let honest = vec![14u8, i];
            assert!(store.put_chain(&honest, sized(4_000, 0x02), 2).is_stored());
        }
        let took = started.elapsed();
        // Debug build, shared machine: generous, the point is "not seconds".
        assert!(took < Duration::from_millis(500), "took {took:?}");
        assert_eq!(store.total_frames(), 16_384);
        store.check_invariants();
        let _ = fs::remove_dir_all(&dir);
    }

    /// A big frame takes its room from a queue that holds more than it, a
    /// few frames at a time.
    #[test]
    fn big_frame_takes_room_from_the_larger_queue_only() {
        let (mut store, dir) = pool("big", 100, 16_384, 1_000_000);
        let big = vec![16u8, 1];
        for i in 0..90u8 {
            store.put_chain(&big, sized(10_000, i), 7);
        }
        let small = vec![16u8, 2];
        store.put_chain(&small, sized(1_000, 1), 8);
        // The pool is nearly full; a 100,000 byte frame for a new recipient is
        // paid for by the queue that holds 900,000.
        let newcomer = vec![16u8, 3];
        let outcome = store.put_chain(&newcomer, sized(100_000, 9), 9);
        assert!(outcome.is_stored(), "{outcome:?}");
        assert_eq!(store.queues.get(&small).unwrap().frames.len(), 1);
        assert!(store.queues.get(&big).unwrap().frames.len() < 90);
        // A frame larger than every other queue is not paid for by anybody.
        let giant = vec![16u8, 4];
        assert_eq!(
            store.put_chain(&giant, sized(950_000, 9), 10),
            EnqueueOutcome::Refused(Why::NoRoom),
        );
        store.check_invariants();
        let _ = fs::remove_dir_all(&dir);
    }

    /// The seed sub-pool counts frames as well as bytes: tiny seeds to many
    /// made-up recipients do not lock a real seed out.
    #[test]
    fn tiny_seeds_do_not_lock_out_a_real_seed() {
        let (mut store, dir) = pool("tinyseeds", 100, 16_384, 64 << 20);
        for i in 0..SEED_POOL_FRAMES as u32 {
            let key = [17u8, (i >> 8) as u8, i as u8].to_vec();
            let sender = [(i % 200) as u8; 33];
            assert!(store.put_seed(key, sized(100, 0x11), &sender).unwrap().is_stored());
        }
        assert_eq!(store.seed_frame_total, SEED_POOL_FRAMES);
        let honest = vec![18u8, 18];
        assert!(store.put_seed(honest.clone(), sized(16_384, 0x22), &[0x77; 33]).unwrap().is_stored());
        assert!(store.has_queue(&honest));
        assert!(store.seed_frame_total <= SEED_POOL_FRAMES);
        store.check_invariants();
        let _ = fs::remove_dir_all(&dir);
    }

    /// What the origin fields look like on disk: they survive a restart, and
    /// a file written without them still loads.
    #[test]
    fn origin_survives_a_restart() {
        let dir = fresh_state_dir("origin-persist");
        let q = devices::store_key(&[0x15; 33], 1);
        {
            let mut store = open(&dir, 10);
            store.put_chain(&q, sized(100, 1), 0x0A);
            store.put_seed(q.clone(), sized(100, 2), &[0x33; 33]).unwrap();
            store.put(q.clone(), PendingFrame::new(vec![3; 100], encrypted_file::unix_now() + 600)).unwrap();
        }
        let mut store = open(&dir, 10);
        store.check_invariants();
        let got = store.drain(&q).unwrap();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].chain_hex.as_deref(), Some(encrypted_file::hex_encode(&[0x0A; 16]).as_str()));
        assert_eq!(got[1].seed_sender_hex.as_deref(), Some(encrypted_file::hex_encode(&[0x33; 33]).as_str()));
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
            .put(alice.clone(), frame_with_ttl(0x77, 3600))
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
                PendingStore::load_or_create(dir.path(), 100, 16_384, 64 << 20).unwrap();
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
            PendingStore::load_or_create(dir.path(), 100, 16_384, 64 << 20).unwrap();
        assert_eq!(store.total_frames(), 2, "second load reads the rewritten v2 file");
        let q = store.drain(&key).unwrap();
        let canonical: Vec<Vec<u8>> = q.iter().map(|f| f.bytes().to_vec()).collect();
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
        let store = PendingStore::load_or_create(dir.path(), 100, 16_384, 64 << 20).unwrap();
        assert_eq!(store.total_frames(), 1);
    }

    #[test]
    fn queues_are_separate_per_device_and_capped_per_device() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = PendingStore::load_or_create(dir.path(), 3, 16_384, 64 << 20).unwrap();
        let peer = [0x21u8; 33];
        let (d1, d2) = (devices::store_key(&peer, 1), devices::store_key(&peer, 2));
        for i in 0..4u8 {
            store.put(d1.clone(), frame_with_ttl(i, 3600)).unwrap();
        }
        store.put(d2.clone(), frame_with_ttl(0x80, 3600)).unwrap();
        // Device 1 hit its own cap of 3 and evicted its oldest; device 2 is untouched.
        let q1: Vec<u8> = store.drain(&d1).unwrap().iter().map(|f| f.bytes()[0]).collect();
        assert_eq!(q1, vec![1, 2, 3]);
        let q2: Vec<u8> = store.drain(&d2).unwrap().iter().map(|f| f.bytes()[0]).collect();
        assert_eq!(q2, vec![0x80]);
    }

    #[test]
    fn one_device_drain_keeps_the_queues_of_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = PendingStore::load_or_create(dir.path(), 5, 16_384, 64 << 20).unwrap();
        let peer = [0x22u8; 33];
        let key = |d| devices::store_key(&peer, d);
        assert!(store.put(key(1), frame_with_ttl(1, 3600)).unwrap().is_stored());
        assert!(store.put(key(2), frame_with_ttl(2, 3600)).unwrap().is_stored());
        assert!(store.put(key(3), frame_with_ttl(3, 3600)).unwrap().is_stored());
        assert_eq!(store.peers_with_queues(), 3);
        store.drain(&key(1)).unwrap();
        assert_eq!(store.peers_with_queues(), 2);
        assert!(store.has_queue(&key(2)) && store.has_queue(&key(3)));
    }

    #[test]
    fn per_device_queues_round_trip_through_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let peer = [0x23u8; 33];
        let key = |d| devices::store_key(&peer, d);
        {
            let mut store = PendingStore::load_or_create(dir.path(), 5, 16_384, 64 << 20).unwrap();
            store.put(key(1), frame_with_ttl(1, 3600)).unwrap();
            store.put(key(4), frame_with_ttl(4, 3600)).unwrap();
        }
        let mut store = PendingStore::load_or_create(dir.path(), 5, 16_384, 64 << 20).unwrap();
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
            store.put(b"p".to_vec(), frame_with_ttl(b, 600)).unwrap();
        }
        let mut drained = store.drain(b"p").unwrap();
        assert!(!store.has_queue(b"p"));
        // Frames 1 and 2 were delivered, 3 and 4 were not; 9 arrived meanwhile.
        drained.pop_front();
        drained.pop_front();
        store.put(b"p".to_vec(), frame_with_ttl(9, 600)).unwrap();
        assert_eq!(store.restore_front(b"p", drained, Tier::Established).unwrap(), 0);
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
            store.put(b"p".to_vec(), frame_with_ttl(b, 600)).unwrap();
        }
        let drained = store.drain(b"p").unwrap();
        for b in 7..=8u8 {
            store.put(b"p".to_vec(), frame_with_ttl(b, 600)).unwrap();
        }
        // Room for one of the three restored frames.
        assert_eq!(store.restore_front(b"p", drained, Tier::Established).unwrap(), 2);
        let order: Vec<u8> = store.drain(b"p").unwrap().iter().map(|f| f.bytes()[0]).collect();
        assert_eq!(order, vec![1, 7, 8]);

        // Global frame cap of 2 across all queues.
        let dir = fresh_state_dir("restore-global");
        let mut store = PendingStore::load_or_create(&dir, 10, 2, TEST_MAX_BYTES).unwrap();
        for b in 1..=2u8 {
            store.put(b"p".to_vec(), frame_with_ttl(b, 600)).unwrap();
        }
        let drained = store.drain(b"p").unwrap();
        store.put(b"q".to_vec(), frame_with_ttl(5, 600)).unwrap();
        assert_eq!(store.restore_front(b"p", drained, Tier::Established).unwrap(), 1);
        assert_eq!(store.total_frames(), 2);
    }

    /// An expired frame is not put back.
    #[test]
    fn restore_front_drops_expired_frames_silently() {
        let dir = fresh_state_dir("restore-expired");
        let mut store = open(&dir, 10);
        let mut q = VecDeque::new();
        q.push_back(PendingFrame::new(vec![1; 64], encrypted_file::unix_now().saturating_sub(5)));
        assert_eq!(store.restore_front(b"p", q, Tier::Established).unwrap(), 0);
        assert!(!store.has_queue(b"p"));
    }

    /// A slow disk must not hold the store lock: while the file is being
    /// written the store takes new frames and hands out queues at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_store_stays_usable_while_its_file_is_written() {
        let (mut store, dir) = pool("offlock", 100, 1000, 8 * 1024 * 1024);
        store.order.set_delay_ms(500);
        for i in 0..50u8 {
            store.put(devices::store_key(&[i; 32], 1), sized(1024, i)).unwrap();
        }
        store.dirty = true;
        assert_eq!(store.total_frames(), 50);
        let store = Arc::new(tokio::sync::Mutex::new(store));
        let flushing = {
            let store = store.clone();
            tokio::spawn(async move { crate::persist::flush_off_lock(&store, "pending").await })
        };
        tokio::time::sleep(Duration::from_millis(150)).await;
        let started = std::time::Instant::now();
        {
            let mut s = store.lock().await;
            s.put(devices::store_key(&[200; 32], 1), sized(1024, 200)).unwrap();
            assert_eq!(s.drain(&devices::store_key(&[0; 32], 1)).unwrap().len(), 1);
        }
        assert!(started.elapsed() < Duration::from_millis(100), "the store lock waited for the disk: {:?}", started.elapsed());
        flushing.await.unwrap();
        // The file holds the state of the moment the flush started, the changes made
        // meanwhile are due at the next one.
        let on_disk = PendingStore::load_or_create(&dir, 100, 1000, 8 * 1024 * 1024).unwrap();
        assert_eq!(on_disk.total_frames(), 50);
        assert!(store.lock().await.dirty);
        drop(on_disk);
        crate::persist::flush_off_lock(&*store, "pending").await;
        let on_disk = PendingStore::load_or_create(&dir, 100, 1000, 8 * 1024 * 1024).unwrap();
        assert_eq!(on_disk.total_frames(), 50, "50 + 1 new - 1 drained");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Handing a frame to a connection while a snapshot of it is waiting to be
    /// written must neither lose the frame nor change what the snapshot holds.
    #[test]
    fn taking_a_frame_leaves_a_pending_snapshot_intact() {
        let (mut store, dir) = pool("snapshot", 100, 1000, 8 * 1024 * 1024);
        let key = devices::store_key(&[1; 32], 1);
        store.put(key.clone(), sized(64, 9)).unwrap();
        store.dirty = true;
        let job = store.begin_flush().unwrap();
        let mut drained = store.drain(&key).unwrap();
        assert_eq!(drained[0].take_bytes(), vec![9u8; 64]);
        job.run().unwrap();
        let reloaded = PendingStore::load_or_create(&dir, 100, 1000, 8 * 1024 * 1024).unwrap();
        assert_eq!(reloaded.total_frames(), 1, "the snapshot still has the frame");
        drop(reloaded);
        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The buffer for the file is reserved once and is neither too small (a
    /// regrowth would hold two copies of a document of over a hundred
    /// megabytes) nor wasteful.
    #[test]
    fn the_size_of_the_document_is_reserved_closely() {
        let (mut store, dir) = pool("sizehint", 100, 16_384, 64 << 20);
        for q in 0..20u8 {
            for i in 0..30u8 {
                let len = 50 + usize::from(i) * 300;
                let f = PendingFrame::new(vec![i; len], encrypted_file::unix_now() + 3600).with_chain(&[q; 16]);
                store.enqueue(vec![q; 34], f, Origin::Chain([q; 16]), Tier::Established).unwrap();
            }
        }
        let seed = PendingFrame::new(vec![9; 500], encrypted_file::unix_now() + 3600);
        store.enqueue(vec![99; 34], seed, Origin::Seed(vec![7; 33]), Tier::Established).unwrap();
        let mut queues = HashMap::new();
        for (peer_id, queue) in &store.queues {
            queues.insert(devices::key_to_string(peer_id).unwrap(), queue.frames.clone());
        }
        let doc = StoreDocOut { version: DOC_VERSION, queues };
        let actual = serde_json::to_vec(&doc).unwrap().len();
        let hint = doc_size_hint(&doc);
        assert!(hint >= actual, "hint {hint} below the {actual} bytes written");
        assert!(hint <= actual + actual / 10, "hint {hint} far above the {actual} bytes written");
        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Peak memory while the full pool is written (the number the unit's memory
    /// limit is sized from). Run alone, in a release-like build:
    /// `cargo test --release -p pizzini-relay --bin pizzini-relay -- --ignored --nocapture full_pool_flush_peak`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "measurement, not a check"]
    async fn full_pool_flush_peak_memory() {
        fn rss_kib() -> u64 {
            let out = std::process::Command::new("ps").args(["-o", "rss=", "-p", &std::process::id().to_string()]).output().unwrap();
            String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or(0)
        }
        let (mut store, dir) = pool("fullpool", 100, 16_384, 64 * 1024 * 1024);
        let mut peer = 0u32;
        'fill: loop {
            for _ in 0..100 {
                let key = devices::store_key(&[(peer % 251) as u8, (peer / 251) as u8, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7], 1);
                let f = PendingFrame::new(vec![(peer % 251) as u8; 4000], encrypted_file::unix_now() + 3600).with_chain(&[(peer % 200) as u8; 16]);
                match store.enqueue(key, f, Origin::Chain([(peer % 200) as u8; 16]), Tier::Established).unwrap() {
                    EnqueueOutcome::Stored { evicted: 0 } => {}
                    _ => break 'fill,
                }
            }
            peer += 1;
        }
        store.dirty = true;
        let held = store.byte_total;
        let before = rss_kib();
        let store = Arc::new(tokio::sync::Mutex::new(store));
        let peak = Arc::new(std::sync::atomic::AtomicU64::new(before));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sampler = {
            let (peak, stop) = (peak.clone(), stop.clone());
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    peak.fetch_max(rss_kib(), std::sync::atomic::Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(10));
                }
            })
        };
        let t = std::time::Instant::now();
        crate::persist::flush_off_lock(&*store, "pending").await;
        let took = t.elapsed();
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        sampler.join().unwrap();
        let file = fs::metadata(dir.join(PENDING_FILE_NAME)).unwrap().len();
        println!(
            "pool bytes {} MiB, frames {}, file {} MiB, rss before {} MiB, peak during flush {} MiB, flush took {:?}",
            held / (1024 * 1024),
            store.lock().await.total_frames(),
            file / (1024 * 1024),
            before / 1024,
            peak.load(std::sync::atomic::Ordering::SeqCst) / 1024,
            took
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
