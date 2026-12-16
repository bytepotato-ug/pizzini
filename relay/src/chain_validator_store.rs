//! Persistent per-(recipient, chain_id) hash-chain validator state.
//!
//! Stage-3b of the delivery-token v2 rollout. Replaces the v1
//! Ed25519-signed-token replay-set with hash-chained validation:
//!
//!   * Recipient mints a chain `(seed, root = H^n(seed))`, ships the
//!     seed to the sender via the sealed Double Ratchet, registers
//!     `(chain_id, root, length)` with this relay via `REGISTER_CHAIN`.
//!   * Sender presents `(chain_id, index, value)` where
//!     `value == H^(length − index)(seed)` on every SEND.
//!   * Relay validates a presentation by hashing `value` forward
//!     `(index − last_index)` times and comparing to `last_value`;
//!     on success, `last_index := index` and `last_value := value`.
//!     Replays and out-of-order presentations are rejected.
//!
//! Persistence shape mirrors `replay_store.rs` and `pending_store.rs`:
//! encrypted-at-rest via `encrypted_file`, atomic-write on every
//! mutation, TTL purge on load. Wall-clock seconds for `last_used`
//! so a process restart can correctly age out abandoned chains.

use crate::devices;
use crate::encrypted_file;
use serde::{Deserialize, Serialize};
// Chain primitive is BLAKE3 — keeps the app-code hash audit surface
// to a single algorithm (the same one used by hashcash, group-op
// digests, and the iOS challenge derivation). The Swift side's
// `HashChainToken.applyHash` must use the same primitive bit-for-bit.
use crate::standing::Tier;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const FILE_NAME: &str = "chain_validators.bin";
const KEY_FILE_NAME: &str = "chain_validators.key";

/// Per-store AAD. Domain-separated from sibling stores so a swap
/// attack (replacing one store's ciphertext with another's) fails
/// at AEAD verify.
const AAD: &[u8] = b"pizzini.relay.chain_validators.v1";

/// PZ-H2: append-only journal alongside the snapshot. Each replay-cursor
/// advance (and chain registration) appends one small encrypted,
/// length-prefixed record here and fsyncs it — O(1) — instead of
/// re-encrypting the WHOLE snapshot + double-fsync on every mutation
/// (the write-amplification DoS). The snapshot is the periodically
/// compacted base; the journal holds mutations since the last compaction.
const JOURNAL_FILE_NAME: &str = "chain_validators.journal";

/// Domain-separated AAD for journal records, distinct from the snapshot's
/// `AAD`, so a snapshot blob can't be replayed as a journal record (or
/// vice-versa) under the shared key.
const JOURNAL_AAD: &[u8] = b"pizzini.relay.chain_validators.journal.v1";

/// Compact (rewrite snapshot + truncate journal) once this many records
/// have been appended since the last compaction. Bounds journal size and
/// startup replay cost while keeping the per-advance write O(1) amortized.
const JOURNAL_COMPACT_THRESHOLD: u64 = 4096;

pub const CHAIN_ID_LEN: usize = 16;
pub const CHAIN_VALUE_LEN: usize = 32;

/// Hard cap on chain length so a malicious recipient can't register
/// a chain with `length = u32::MAX` and force linear-in-length work
/// on every validation. Chains longer than this are refused at
/// registration. 2^20 (~1 M presentations) is well above any
/// realistic user's lifetime traffic to one peer.
pub const MAX_CHAIN_LENGTH: u32 = 1 << 20;

/// F-MEM-07 / F-RP-02: cap on how far a single presentation may advance
/// the chain index in one `validate` call. The validator walks
/// `delta = index - last_index` BLAKE3 steps under the global validator
/// lock; without a cap a presentation claiming `index = length` forces up
/// to `MAX_CHAIN_LENGTH` (~1M) hashes — and on a `BadChainValue` the cursor
/// is NOT advanced, so a wrong-value flood re-pays the full walk on every
/// frame, head-of-line-blocking all peers. Legitimate senders advance one
/// step at a time; 64 leaves generous slack for lost-ACK / dropped-frame
/// catch-up while bounding per-frame work to a small constant. A larger
/// jump is rejected as out-of-range before any hashing.
pub const MAX_VALIDATE_STEPS: u32 = 64;

/// Chains one owner (identity and device) may hold while its identity is new
/// to the relay. An identity costs nothing to make, so the number a new one may
/// hold is small. Over it, the owner's own least valuable chain is dropped.
pub const NEW_CHAINS_PER_OWNER: usize = 64;
/// The same for an identity that the relay has known for days (see
/// `standing`): far above the contacts and rotations of one person.
pub const ESTABLISHED_CHAINS_PER_OWNER: usize = 512;
/// Total number of chains the relay holds. A full register does not refuse a
/// registration: it gives up chains of the owners that hold the most (new
/// identities first), so a crowd of made-up identities can only crowd out each
/// other and the honest owner's registration always lands.
pub const MAX_TOTAL_CHAINS: usize = 100_000;
/// A chain nobody has presented a token for is dropped after this long when
/// its owner is still new. Every other chain keeps the idle time the caller
/// passes to `gc_expired`.
const NEW_UNUSED_MAX_AGE: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// The bounds of the register. The production values are the constants above;
/// tests and the `PIZZINI_RELAY_CHAIN_MAX_TOTAL` override make them small.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_total: usize,
    pub new_per_owner: usize,
    pub established_per_owner: usize,
}

impl Limits {
    pub const DEFAULT: Limits = Limits {
        max_total: MAX_TOTAL_CHAINS,
        new_per_owner: NEW_CHAINS_PER_OWNER,
        established_per_owner: ESTABLISHED_CHAINS_PER_OWNER,
    };

    /// The defaults, with the total lowered by the environment (never raised).
    pub fn from_env() -> Limits {
        let total = crate::out_queue::env_at_most("PIZZINI_RELAY_CHAIN_MAX_TOTAL", MAX_TOTAL_CHAINS as u64);
        Limits { max_total: total as usize, ..Limits::DEFAULT }
    }

    /// How many chains one eviction round drops once the register is full.
    /// Dropping a batch keeps the cost of finding the largest owners off the
    /// path of every registration.
    fn batch(&self) -> usize {
        (self.max_total / 100).max(1)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredEntry {
    /// Composite hex key: `{peer_id_hex}:{chain_id_hex}` for JSON
    /// flatness; decoded back to bytes on load via `decompose_key`.
    root_hex: String,
    length: u32,
    last_index: u32,
    last_value_hex: String,
    registered_unix: u64,
    last_used_unix: u64,
}

/// On-disk document version. Without the field (0) the snapshot and journal
/// keys are `<peer hex>:<chain hex>` (device 1); version 2 writes
/// `<peer hex>:<device id>:<chain hex>`. Both key forms are read (see
/// `decode_entry`); a legacy snapshot or journal is backed up once as
/// `*.pre-v4` and compacted into the new format at startup.
const DOC_VERSION: u32 = 2;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct StoreDoc {
    #[serde(default)]
    version: u32,
    entries: HashMap<String, StoredEntry>,
}

/// One appended mutation (PZ-H2): the full authoritative `StoredEntry`
/// for a composite key, or a tombstone for a chain given up to make room (it
/// must not need a compaction of the whole snapshot, or one identity could
/// force a rewrite per registration). GC removals do NOT append a tombstone:
/// `gc_expired` compacts instead.
/// Replay is monotonic (see `apply_monotonic`), so a stale record left
/// behind by a crash between snapshot-write and journal-truncate can
/// never regress a cursor.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalRecord {
    key: String,
    entry: StoredEntry,
    /// The chain was given up to make room. Absent in older journals: an
    /// upsert.
    #[serde(default)]
    removed: bool,
}

/// Outcome of a validation attempt. `Accepted` means state was
/// advanced and persisted; `Rejected` means nothing changed.
#[derive(Debug, PartialEq, Eq)]
pub enum ValidateOutcome {
    Accepted,
    /// Recipient or chain isn't registered.
    UnknownChain,
    /// `index <= last_index` (replay) or `index > length` (past end).
    OutOfRange,
    /// Hash chain didn't verify — the presented value is not on the
    /// recipient's chain.
    BadChainValue,
}

#[derive(Debug, Clone, Copy)]
pub struct ChainRegistration {
    pub peer_id: [u8; 33],
    pub chain_id: [u8; CHAIN_ID_LEN],
    pub root: [u8; CHAIN_VALUE_LEN],
    pub length: u32,
}

pub struct ChainValidatorStore {
    path: PathBuf,
    journal_path: PathBuf,
    key: [u8; encrypted_file::KEY_LEN],
    /// `(peer_id, chain_id) → state`.
    map: HashMap<(Vec<u8>, [u8; CHAIN_ID_LEN]), ChainState>,
    /// The chains of each owner, so that the count and the least valuable
    /// chain of one owner are found without a walk over the whole register.
    owners: HashMap<Vec<u8>, OwnerInfo>,
    limits: Limits,
    /// Order of registration, for "oldest first". Not persisted: rebuilt at
    /// load from the registration times.
    next_seq: u64,
    /// Chains given up to make room since start (a count, for the operator).
    evicted: u64,
    /// Records appended to the journal since the last compaction; drives
    /// the `JOURNAL_COMPACT_THRESHOLD` compaction trigger.
    journal_len: u64,
    /// The journal file with its queue of records not yet on disk. Shared with
    /// the tickets handed out, so the wait for the disk happens outside the
    /// lock around this store.
    journal: Arc<Journal>,
}

/// Records are queued under the store's lock and made durable afterwards, by
/// whoever needs them first. That caller writes everything queued so far with
/// one write and one fsync (group commit), so concurrent token checks share an
/// fsync and the chain lock is never held for a disk wait.
struct Journal {
    queue: std::sync::Mutex<JournalQueue>,
    file: std::sync::Mutex<JournalFile>,
    /// Tests: extra time each journal write waits before its fsync, standing
    /// in for a slow disk.
    #[cfg(test)]
    fsync_delay_ms: std::sync::atomic::AtomicU64,
}

#[derive(Default)]
struct JournalQueue {
    /// Framed, encrypted records in the order the state changed.
    buf: Vec<u8>,
    /// Number of the last batch queued.
    last_seq: u64,
}

struct JournalFile {
    path: PathBuf,
    /// Every batch up to this number is on disk (or subsumed by a snapshot).
    durable_seq: u64,
}

/// What the queue may hold before new mutations are refused: with a disk that
/// keeps failing, the records of refused tokens must not pile up without bound.
const JOURNAL_QUEUE_LIMIT: usize = 4 * 1024 * 1024;

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // A panic elsewhere must not turn every later token check into a panic.
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Journal {
    fn new(path: PathBuf) -> Arc<Self> {
        Arc::new(Journal {
            queue: std::sync::Mutex::new(JournalQueue::default()),
            file: std::sync::Mutex::new(JournalFile { path, durable_seq: 0 }),
            #[cfg(test)]
            fsync_delay_ms: std::sync::atomic::AtomicU64::new(0),
        })
    }

    fn has_room(&self) -> bool {
        lock(&self.queue).buf.len() < JOURNAL_QUEUE_LIMIT
    }

    /// Queue one batch (called under the store's lock, so the order of the
    /// journal is the order of the state changes). Returns its number.
    fn enqueue(&self, framed: &[u8]) -> u64 {
        let mut q = lock(&self.queue);
        q.buf.extend_from_slice(framed);
        q.last_seq += 1;
        q.last_seq
    }

    /// Return once batch `seq` is on disk. The first caller to find work
    /// writes all that is queued; callers whose batch it covered find it done.
    fn wait_durable(&self, seq: u64) -> io::Result<()> {
        use std::io::Write;
        let mut file = lock(&self.file);
        if file.durable_seq >= seq {
            return Ok(());
        }
        let (buf, last) = {
            let mut q = lock(&self.queue);
            (std::mem::take(&mut q.buf), q.last_seq)
        };
        let result = (|| {
            let mut f = fs::OpenOptions::new().create(true).append(true).open(&file.path)?;
            let start = f.metadata()?.len();
            let written = f.write_all(&buf);
            #[cfg(test)]
            std::thread::sleep(Duration::from_millis(self.fsync_delay_ms.load(std::sync::atomic::Ordering::SeqCst)));
            // sync_all flushes the appended bytes and the file-size metadata.
            // The directory entry is already durable (ensure_journal_durable_
            // exists), so no parent-dir fsync is needed on the hot path.
            let synced = written.and_then(|_| f.sync_all());
            if synced.is_err() {
                // Cut off a partial write so a retry cannot leave a torn record
                // in the middle of the journal.
                let _ = f.set_len(start);
            }
            synced
        })();
        match result {
            Ok(()) => {
                file.durable_seq = last;
                Ok(())
            }
            Err(e) => {
                // Keep the records for the next caller: nothing is reported
                // durable that is not, and a disk that recovers catches up.
                let mut q = lock(&self.queue);
                q.buf.splice(0..0, buf);
                Err(e)
            }
        }
    }
}

/// Proof that a mutation is queued in the journal. `wait` returns once it is
/// on disk; the caller drops the store's lock first.
#[must_use = "the change counts as committed only after wait() returns"]
pub struct JournalTicket {
    journal: Arc<Journal>,
    seq: u64,
}

impl JournalTicket {
    pub fn wait(self) -> io::Result<()> {
        self.journal.wait_durable(self.seq)
    }
}

#[derive(Debug)]
struct OwnerInfo {
    chains: Vec<[u8; CHAIN_ID_LEN]>,
    /// The standing of the owner's identity at its last sighting.
    is_new: bool,
    /// Sequence number of the owner's oldest registration.
    first_seq: u64,
}

#[derive(Debug, Clone)]
struct ChainState {
    /// Registration order within this process.
    seq: u64,
    root: [u8; CHAIN_VALUE_LEN],
    length: u32,
    last_index: u32,
    last_value: [u8; CHAIN_VALUE_LEN],
    registered_unix: u64,
    last_used_unix: u64,
}

impl std::fmt::Debug for ChainValidatorStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainValidatorStore")
            .field("path", &self.path)
            .field("key", &"[redacted 32 bytes]")
            .field("entries", &self.map.len())
            .finish()
    }
}

#[allow(dead_code)] // `len` / `gc_expired` wired into main.rs in the next commit.
impl ChainValidatorStore {
    pub fn load_or_create(state_dir: &Path, max_age: Duration) -> io::Result<Self> {
        Self::load_or_create_with(state_dir, max_age, Limits::DEFAULT)
    }

    pub fn load_or_create_with(state_dir: &Path, max_age: Duration, limits: Limits) -> io::Result<Self> {
        fs::create_dir_all(state_dir)?;
        encrypted_file::restrict_permissions(state_dir, 0o700);
        let path = state_dir.join(FILE_NAME);
        let key_path = state_dir.join(KEY_FILE_NAME);
        let key = encrypted_file::load_or_create_key(&key_path, "chain-validator")?;

        let mut legacy = false;
        let mut map = match fs::read(&path) {
            Ok(bytes) => {
                let plaintext = encrypted_file::decrypt_with_aad(&key, &bytes, AAD)
                    .or_else(|_| encrypted_file::decrypt(&key, &bytes))?;
                let doc: StoreDoc =
                    serde_json::from_slice(&plaintext).map_err(io::Error::other)?;
                if doc.version < DOC_VERSION {
                    legacy = true;
                }
                purge_stale(doc, max_age)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => HashMap::new(),
            Err(e) => return Err(e),
        };

        // PZ-H2: fold the append-only journal over the snapshot. Monotonic
        // apply means a record can only advance a cursor, never regress it,
        // so a crash between a compaction's snapshot-write and journal-
        // truncate is safe (the stale records are <= the snapshot and are
        // ignored).
        let journal_path = state_dir.join(JOURNAL_FILE_NAME);
        let (replayed, journal_legacy) =
            replay_journal(&journal_path, &key, max_age, &mut map)?;
        if legacy || journal_legacy {
            encrypted_file::backup_before_migration(&path)?;
            encrypted_file::backup_before_migration(&journal_path)?;
        }

        let mut store = ChainValidatorStore {
            path,
            journal_path: journal_path.clone(),
            key,
            map,
            owners: HashMap::new(),
            limits,
            next_seq: 0,
            evicted: 0,
            journal_len: replayed,
            journal: Journal::new(journal_path.clone()),
        };
        store.rebuild_index();
        // Make the journal file exist with a durable directory entry, so
        // every subsequent append needs only a file fsync (not a parent-dir
        // fsync) on the hot path.
        store.ensure_journal_durable_exists()?;
        // If we just folded a non-empty journal, compact once at startup so
        // the snapshot is current and the journal starts small.
        if replayed > 0 || legacy {
            store.compact()?;
        }
        Ok(store)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether `owner` (a route key) has registered a chain that is still held.
    pub fn has_owner(&self, owner: &[u8]) -> bool {
        self.owners.contains_key(owner)
    }

    /// Chains given up to make room since the process started.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Record the standing of `owner`'s identity. Called at every HELLO, so
    /// that an identity that has become established takes its chains along.
    pub fn note_owner(&mut self, owner: &[u8], tier: Tier) {
        if let Some(info) = self.owners.get_mut(owner) {
            info.is_new = tier.is_new();
        }
    }

    /// Set the standing of every owner from `tier_of`, which is given the key
    /// of the owner. For after the store was loaded: the files do not keep it,
    /// so every owner is established until the identity book is asked.
    pub fn retag(&mut self, tier_of: impl Fn(&[u8]) -> Tier) {
        for (owner, info) in self.owners.iter_mut() {
            info.is_new = tier_of(owner).is_new();
        }
    }

    /// Register a fresh chain. Idempotent on `(peer_id, chain_id)`:
    /// re-registering the same key with the same root/length is a
    /// no-op; conflicting registrations (same key, different root)
    /// are refused so a relay-MITM can't quietly swap chains.
    /// Register for the primary device. Production code goes through
    /// `register_for`; this is the pre-version-4 call shape kept for tests.
    #[cfg(test)]
    pub fn register(&mut self, reg: ChainRegistration) -> io::Result<RegisterOutcome> {
        self.register_for(reg, devices::PRIMARY_DEVICE, Tier::Established)
    }

    /// Tests: make every journal append from now on take `ms` longer.
    #[cfg(test)]
    pub fn set_fsync_delay_ms(&mut self, ms: u64) {
        self.journal.fsync_delay_ms.store(ms, std::sync::atomic::Ordering::SeqCst);
    }

    /// Tests: make every chain look as if it was last used `secs` ago.
    #[cfg(test)]
    pub fn age_all_for_test(&mut self, secs: u64) {
        for st in self.map.values_mut() {
            st.last_used_unix = st.last_used_unix.saturating_sub(secs);
            st.registered_unix = st.registered_unix.saturating_sub(secs);
        }
    }

    /// Register a chain for `(reg.peer_id, device)`.
    ///
    /// A registration is never refused for lack of room. An owner over its own
    /// bound gives up its own least valuable chain, and a full register gives
    /// up chains of the owners that hold the most, new identities first (see
    /// `make_room`). So whoever registers many chains can only lose their own,
    /// and the registration of an honest owner lands even while others try to
    /// fill the register.
    pub fn register_for(
        &mut self,
        reg: ChainRegistration,
        device: u8,
        tier: Tier,
    ) -> io::Result<RegisterOutcome> {
        let (outcome, ticket) = self.register_for_queued(reg, device, tier)?;
        if let Some(ticket) = ticket {
            ticket.wait()?;
        }
        Ok(outcome)
    }

    /// `register_for` without the wait for the disk: the record is queued and
    /// the ticket must be waited on, after the caller has dropped its lock on
    /// the store, before the registration is reported as done.
    pub fn register_for_queued(
        &mut self,
        reg: ChainRegistration,
        device: u8,
        tier: Tier,
    ) -> io::Result<(RegisterOutcome, Option<JournalTicket>)> {
        if !devices::is_valid_device(device) {
            return Ok((RegisterOutcome::BadDevice, None));
        }
        let owner = devices::store_key(&reg.peer_id, device);
        if reg.length == 0 || reg.length > MAX_CHAIN_LENGTH {
            return Ok((RegisterOutcome::BadLength, None));
        }
        let now = encrypted_file::unix_now();
        let key = (owner.clone(), reg.chain_id);
        if let Some(existing) = self.map.get(&key) {
            if existing.root == reg.root && existing.length == reg.length {
                return Ok((RegisterOutcome::AlreadyRegistered, None));
            }
            return Ok((RegisterOutcome::Conflict, None));
        }
        if !self.journal.has_room() {
            return Err(io::Error::other("journal queue full"));
        }
        self.note_owner(&owner, tier);
        let bound = if tier.is_new() { self.limits.new_per_owner } else { self.limits.established_per_owner };
        let mut records = Vec::new();
        while self.owners.get(&owner).map_or(0, |o| o.chains.len()) >= bound.max(1) {
            if !self.evict_least_valuable(&owner, &mut records) {
                break;
            }
        }
        if self.map.len() >= self.limits.max_total {
            self.make_room(&mut records);
        }
        let state = ChainState {
            seq: 0,
            root: reg.root,
            length: reg.length,
            last_index: 0,
            last_value: reg.root,
            registered_unix: now,
            last_used_unix: now,
        };
        let state = self.insert_chain(&owner, reg.chain_id, state, tier.is_new());
        records.push(JournalRecord {
            key: composite_key(&owner, &reg.chain_id),
            entry: stored_entry_of(&state),
            removed: false,
        });
        // The tombstones and the new chain go down in one write and one fsync.
        let ticket = self.append_records(&records)?;
        Ok((RegisterOutcome::Registered, Some(ticket)))
    }

    /// Put `state` in the map and in the index of its owner. Returns the state
    /// with its sequence number set.
    fn insert_chain(&mut self, owner: &[u8], chain_id: [u8; CHAIN_ID_LEN], mut state: ChainState, is_new: bool) -> ChainState {
        state.seq = self.next_seq;
        self.next_seq += 1;
        let info = self.owners.entry(owner.to_vec()).or_insert_with(|| OwnerInfo {
            chains: Vec::new(),
            is_new,
            first_seq: state.seq,
        });
        info.chains.push(chain_id);
        self.map.insert((owner.to_vec(), chain_id), state.clone());
        state
    }

    /// Take a chain out of the map and the index of its owner.
    fn remove_chain(&mut self, owner: &[u8], chain_id: &[u8; CHAIN_ID_LEN]) -> Option<ChainState> {
        let state = self.map.remove(&(owner.to_vec(), *chain_id))?;
        if let Some(info) = self.owners.get_mut(owner) {
            if let Some(pos) = info.chains.iter().position(|c| c == chain_id) {
                info.chains.swap_remove(pos);
            }
            if info.chains.is_empty() {
                self.owners.remove(owner);
            }
        }
        Some(state)
    }

    /// Drop the chain of `owner` that is worth least, and add a tombstone for
    /// it to `records`. Chains no token was ever presented for go first, oldest
    /// registration first (a chain in use is one a contact really holds), then
    /// the chain that has been idle longest. False if the owner has none.
    fn evict_least_valuable(&mut self, owner: &[u8], records: &mut Vec<JournalRecord>) -> bool {
        let Some(info) = self.owners.get(owner) else { return false };
        let worst = info
            .chains
            .iter()
            .filter_map(|c| self.map.get(&(owner.to_vec(), *c)).map(|st| (*c, st)))
            .min_by_key(|(_, st)| (st.last_index > 0, if st.last_index > 0 { st.last_used_unix } else { 0 }, st.seq))
            .map(|(c, _)| c);
        let Some(chain_id) = worst else { return false };
        let Some(state) = self.remove_chain(owner, &chain_id) else { return false };
        self.evicted += 1;
        records.push(JournalRecord {
            key: composite_key(owner, &chain_id),
            entry: stored_entry_of(&state),
            removed: true,
        });
        true
    }

    /// The register is full: give up one batch of chains. The owner with the
    /// most chains gives one up, then the next, and so on (the water level
    /// falls evenly), the owners with a new identity before every established
    /// one, an owner whose oldest chain is older before a younger on a tie. A
    /// crowd of new identities therefore pays with its own chains first, and
    /// an owner with few chains is the last to lose one.
    fn make_room(&mut self, records: &mut Vec<JournalRecord>) {
        let mut heap: BinaryHeap<(bool, usize, Reverse<u64>, Vec<u8>)> = self
            .owners
            .iter()
            .map(|(o, i)| (i.is_new, i.chains.len(), Reverse(i.first_seq), o.clone()))
            .collect();
        let batch = self.limits.batch();
        let mut given_up = 0;
        while given_up < batch || self.map.len() >= self.limits.max_total {
            let Some((is_new, _, Reverse(first), owner)) = heap.pop() else { break };
            if !self.evict_least_valuable(&owner, records) {
                continue;
            }
            given_up += 1;
            if let Some(info) = self.owners.get(&owner) {
                heap.push((is_new, info.chains.len(), Reverse(first), owner));
            }
        }
    }

    /// Rebuild the owner index and the registration order from the map (after
    /// a load). Every owner counts as established until `retag`.
    fn rebuild_index(&mut self) {
        let mut keys: Vec<_> = self.map.iter().map(|(k, st)| (st.registered_unix, k.1, k.0.clone())).collect();
        keys.sort();
        self.owners.clear();
        self.next_seq = 0;
        for (_, chain_id, owner) in keys {
            let seq = self.next_seq;
            self.next_seq += 1;
            if let Some(st) = self.map.get_mut(&(owner.clone(), chain_id)) {
                st.seq = seq;
            }
            let info = self.owners.entry(owner).or_insert_with(|| OwnerInfo {
                chains: Vec::new(),
                is_new: false,
                first_seq: seq,
            });
            info.chains.push(chain_id);
        }
    }

    /// Validate a presentation. On `Accepted`, the state is advanced
    /// AND persisted atomically (write-then-rename) so a crash mid-
    /// validation can never leave the on-disk state ahead of the
    /// in-memory state.
    /// Validate against the primary device's chains. Production code goes
    /// through `validate_for`; kept for tests.
    #[cfg(test)]
    pub fn validate(
        &mut self,
        peer_id: &[u8],
        chain_id: &[u8; CHAIN_ID_LEN],
        index: u32,
        value: &[u8; CHAIN_VALUE_LEN],
    ) -> io::Result<ValidateOutcome> {
        self.validate_for(peer_id, devices::PRIMARY_DEVICE, chain_id, index, value)
    }

    /// Validate a presented token against the chain registered for
    /// `(peer_id, device)`. A chain registered by one device never validates
    /// a frame addressed to another.
    pub fn validate_for(
        &mut self,
        peer_id: &[u8],
        device: u8,
        chain_id: &[u8; CHAIN_ID_LEN],
        index: u32,
        value: &[u8; CHAIN_VALUE_LEN],
    ) -> io::Result<ValidateOutcome> {
        let (outcome, ticket) = self.validate_for_queued(peer_id, device, chain_id, index, value)?;
        if let Some(ticket) = ticket {
            ticket.wait()?;
        }
        Ok(outcome)
    }

    /// `validate_for` without the wait for the disk. An accepted token comes
    /// with a ticket: the caller drops its lock on the store and waits on it
    /// before treating the token as spent (the replay guarantee: a crash after
    /// the answer cannot roll the cursor back). Waiting outside the lock lets
    /// concurrent checks share one fsync.
    pub fn validate_for_queued(
        &mut self,
        peer_id: &[u8],
        device: u8,
        chain_id: &[u8; CHAIN_ID_LEN],
        index: u32,
        value: &[u8; CHAIN_VALUE_LEN],
    ) -> io::Result<(ValidateOutcome, Option<JournalTicket>)> {
        let owner = devices::store_key(peer_id, device);
        let key = (owner.clone(), *chain_id);
        if !self.journal.has_room() {
            return Err(io::Error::other("journal queue full"));
        }
        let Some(state) = self.map.get_mut(&key) else {
            return Ok((ValidateOutcome::UnknownChain, None));
        };
        if index == 0 || index <= state.last_index || index > state.length {
            return Ok((ValidateOutcome::OutOfRange, None));
        }
        let delta = index - state.last_index;
        // F-MEM-07 / F-RP-02: bound the forward walk to a small constant so a
        // single presentation cannot force a multi-hundred-thousand BLAKE3
        // loop under the global lock. Reject an oversized jump before hashing.
        if delta > MAX_VALIDATE_STEPS {
            return Ok((ValidateOutcome::OutOfRange, None));
        }
        let mut current = *value;
        for _ in 0..delta {
            // AUDIT-DECISION-NEEDED: the chain step is a bare
            // `BLAKE3(value)` with no domain-separation tag and no
            // `chain_id` binding, so chain isolation rests on seed
            // entropy rather than on the hash construction. The
            // audited remediation is a wire-format change to
            // `BLAKE3(b"pizzini.chain-token.v2" || chain_id ||
            // value)` — but it MUST match the iOS prover
            // (`HashChainToken.applyHash`) bit-for-bit, and there is
            // currently NO chain-version field anywhere in the wire
            // token (`parse_v2_token`), the registration
            // (`ChainRegistration`), or the stored state
            // (`StoredEntry`) to gate old vs. new chains on. Changing
            // the step unconditionally would invalidate every
            // already-registered chain on both sides. This needs a
            // versioning hook designed in first — do not change the
            // hash step here without that.
            let out = blake3::hash(&current);
            current.copy_from_slice(out.as_bytes());
        }
        // Constant-time compare on the 32-byte chain value. Without
        // this a relay implementation under timing observation could
        // leak the number of matching prefix bytes — see Swift's
        // `constantTimeEquals` in `HashChainToken.swift`.
        let mut diff: u8 = 0;
        for i in 0..CHAIN_VALUE_LEN {
            diff |= current[i] ^ state.last_value[i];
        }
        if diff != 0 {
            return Ok((ValidateOutcome::BadChainValue, None));
        }
        state.last_index = index;
        state.last_value = *value;
        state.last_used_unix = encrypted_file::unix_now();
        // Clone the advanced state so the `&mut self.map` borrow held by
        // `state` ends before `append_journal` reborrows `&mut self`.
        let advanced = state.clone();
        // PZ-H2: persist the advance via an O(1) fsync'd journal append. The
        // record is queued here and made durable by the ticket's wait, BEFORE
        // the caller treats the token as accepted.
        let ticket = self.append_journal(&owner, chain_id, &advanced)?;
        Ok((ValidateOutcome::Accepted, Some(ticket)))
    }

    /// Drop entries whose `last_used_unix` is older than `max_age`.
    /// A chain whose sender hasn't sent for `max_age` is presumed
    /// rotated (or the contact unpaired); the relay isn't the
    /// authority on contact lifetime, but holding stale chain state
    /// forever isn't free.
    pub fn gc_expired(&mut self, max_age: Duration) -> io::Result<usize> {
        let now = encrypted_file::unix_now();
        let cutoff = now.saturating_sub(max_age.as_secs());
        let new_cutoff = now.saturating_sub(max_age.min(NEW_UNUSED_MAX_AGE).as_secs());
        // An unused chain of a new identity goes early: made-up identities
        // register chains they never use, an honest one uses its chains or
        // has become established by then.
        let owners = &self.owners;
        let expired: Vec<_> = self
            .map
            .iter()
            .filter(|((owner, _), st)| {
                st.last_used_unix <= cutoff
                    || (st.last_index == 0
                        && st.registered_unix <= new_cutoff
                        && owners.get(owner).is_some_and(|o| o.is_new))
            })
            .map(|(k, _)| k.clone())
            .collect();
        let removed = expired.len();
        for (owner, chain_id) in expired {
            self.remove_chain(&owner, &chain_id);
        }
        if removed > 0 {
            // Compaction rewrites the snapshot without the removed entries
            // and truncates the journal, so the removals are durable and the
            // journal can't re-introduce a purged chain on the next load.
            self.compact()?;
        }
        Ok(removed)
    }

    /// Append one mutation to the journal and fsync it. O(1) in the store
    /// size — this is the hot-path replacement for a full snapshot rewrite.
    /// The fsync makes the record durable BEFORE the caller treats the
    /// advance/registration as committed (the replay guarantee). Triggers a
    /// compaction once the journal passes `JOURNAL_COMPACT_THRESHOLD`.
    fn append_journal(
        &mut self,
        owner: &[u8],
        chain_id: &[u8; CHAIN_ID_LEN],
        state: &ChainState,
    ) -> io::Result<JournalTicket> {
        let rec = JournalRecord {
            key: composite_key(owner, chain_id),
            entry: stored_entry_of(state),
            removed: false,
        };
        self.append_records(std::slice::from_ref(&rec))
    }

    /// Queue records as one batch (one write and one fsync once they are made
    /// durable: the registration of a chain that gives up others must not cost
    /// one fsync per tombstone). Compacts instead when the journal has grown
    /// past `JOURNAL_COMPACT_THRESHOLD`; the ticket is then already satisfied.
    fn append_records(&mut self, records: &[JournalRecord]) -> io::Result<JournalTicket> {
        let mut framed = Vec::new();
        for rec in records {
            let plaintext = serde_json::to_vec(rec).map_err(io::Error::other)?;
            let ciphertext = encrypted_file::encrypt_with_aad(&self.key, &plaintext, JOURNAL_AAD)?;
            let len: u32 = ciphertext
                .len()
                .try_into()
                .map_err(|_| io::Error::other("journal record too large"))?;
            framed.extend_from_slice(&len.to_be_bytes());
            framed.extend_from_slice(&ciphertext);
        }
        let seq = self.journal.enqueue(&framed);
        self.journal_len += records.len() as u64;
        if self.journal_len >= JOURNAL_COMPACT_THRESHOLD {
            self.compact()?;
        }
        Ok(JournalTicket { journal: self.journal.clone(), seq })
    }

    /// Rewrite the snapshot from the in-memory map, then truncate the
    /// journal. Order matters: the snapshot (which subsumes every journal
    /// record) is made durable FIRST, so a crash before truncation just
    /// leaves stale journal records that monotonic replay ignores. Records
    /// still queued are subsumed too, so they are dropped and count as durable.
    fn compact(&mut self) -> io::Result<()> {
        let mut file = lock(&self.journal.file);
        #[cfg(test)]
        std::thread::sleep(Duration::from_millis(
            self.journal.fsync_delay_ms.load(std::sync::atomic::Ordering::SeqCst),
        ));
        self.write_snapshot()?;
        self.truncate_journal()?;
        self.journal_len = 0;
        let mut q = lock(&self.journal.queue);
        q.buf.clear();
        file.durable_seq = q.last_seq;
        Ok(())
    }

    /// Serialize the whole map and atomically replace the snapshot file.
    /// This is the (now rare) O(n) write; the per-mutation hot path is
    /// `append_journal`.
    fn write_snapshot(&self) -> io::Result<()> {
        let mut doc = StoreDoc { version: DOC_VERSION, ..StoreDoc::default() };
        for ((owner, chain_id), state) in &self.map {
            doc.entries
                .insert(composite_key(owner, chain_id), stored_entry_of(state));
        }
        let plaintext = serde_json::to_vec(&doc).map_err(io::Error::other)?;
        let ciphertext = encrypted_file::encrypt_with_aad(&self.key, &plaintext, AAD)?;
        encrypted_file::write_atomic(&self.path, &ciphertext)
    }

    /// Empty the journal (O_TRUNC keeps the same inode + directory entry, so
    /// no parent-dir fsync is needed) and fsync so the truncation is durable
    /// before the next append starts a fresh sequence.
    fn truncate_journal(&self) -> io::Result<()> {
        let f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.journal_path)?;
        encrypted_file::restrict_permissions(&self.journal_path, 0o600);
        f.sync_all()
    }

    /// Create the journal file (empty) if it doesn't exist yet, tighten its
    /// permissions, and fsync the parent directory so the new file's
    /// directory entry is durable. After this, an append's `sync_all` alone
    /// makes the appended record durable.
    fn ensure_journal_durable_exists(&self) -> io::Result<()> {
        if self.journal_path.exists() {
            return Ok(());
        }
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.journal_path)?;
        encrypted_file::restrict_permissions(&self.journal_path, 0o600);
        if let Some(parent) = self.journal_path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Ok(dir) = fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RegisterOutcome {
    /// Fresh chain stored.
    Registered,
    /// Same `(peer_id, chain_id)` already present with identical
    /// root + length. No-op; safe to retry registrations after a
    /// reconnect.
    AlreadyRegistered,
    /// Same `(peer_id, chain_id)` present with a different root or
    /// length. Refused so a relay-side adversary can't quietly swap.
    Conflict,
    /// `length == 0` or `length > MAX_CHAIN_LENGTH`.
    BadLength,
    /// Device id outside `1..=5`.
    BadDevice,
}

/// Composite hex key `{peer_hex}:{chain_hex}` used in the JSON snapshot
/// and journal records.
fn composite_key(owner: &[u8], chain_id: &[u8]) -> String {
    format!(
        "{}:{}",
        devices::key_to_string(owner).unwrap_or_default(),
        encrypted_file::hex_encode(chain_id),
    )
}

/// Project an in-memory `ChainState` to its serializable form.
fn stored_entry_of(state: &ChainState) -> StoredEntry {
    StoredEntry {
        root_hex: encrypted_file::hex_encode(&state.root),
        length: state.length,
        last_index: state.last_index,
        last_value_hex: encrypted_file::hex_encode(&state.last_value),
        registered_unix: state.registered_unix,
        last_used_unix: state.last_used_unix,
    }
}

/// Decode a `(composite, StoredEntry)` back to a map key + `ChainState`.
/// Returns `None` on any malformed field so the caller skips that entry
/// rather than failing the whole load. Shared by snapshot purge + journal
/// replay so both decode identically.
fn decode_entry(
    composite: &str,
    entry: &StoredEntry,
) -> Option<((Vec<u8>, [u8; CHAIN_ID_LEN]), ChainState)> {
    // `<peer hex>:<device>:<chain hex>` (version 2) or the older
    // `<peer hex>:<chain hex>` (device 1).
    let (owner_str, chain_hex) = composite.rsplit_once(':')?;
    let peer = devices::key_from_string(owner_str)?;
    let chain_id_vec = encrypted_file::hex_decode(chain_hex)?;
    if chain_id_vec.len() != CHAIN_ID_LEN {
        return None;
    }
    let root_vec = encrypted_file::hex_decode(&entry.root_hex)?;
    let last_val_vec = encrypted_file::hex_decode(&entry.last_value_hex)?;
    if root_vec.len() != CHAIN_VALUE_LEN || last_val_vec.len() != CHAIN_VALUE_LEN {
        return None;
    }
    let mut chain_id = [0u8; CHAIN_ID_LEN];
    chain_id.copy_from_slice(&chain_id_vec);
    let mut root = [0u8; CHAIN_VALUE_LEN];
    root.copy_from_slice(&root_vec);
    let mut last_value = [0u8; CHAIN_VALUE_LEN];
    last_value.copy_from_slice(&last_val_vec);
    Some((
        (peer, chain_id),
        ChainState {
            seq: 0,
            root,
            length: entry.length,
            last_index: entry.last_index,
            last_value,
            registered_unix: entry.registered_unix,
            last_used_unix: entry.last_used_unix,
        },
    ))
}

fn purge_stale(
    doc: StoreDoc,
    max_age: Duration,
) -> HashMap<(Vec<u8>, [u8; CHAIN_ID_LEN]), ChainState> {
    let now = encrypted_file::unix_now();
    let cutoff = now.saturating_sub(max_age.as_secs());
    let mut out: HashMap<(Vec<u8>, [u8; CHAIN_ID_LEN]), ChainState> = HashMap::new();
    for (composite, entry) in &doc.entries {
        if entry.last_used_unix <= cutoff {
            continue;
        }
        if let Some((k, state)) = decode_entry(composite, entry) {
            out.insert(k, state);
        }
    }
    out
}

/// Replay the append-only journal over `map`. Each `[u32 len][ciphertext]`
/// record is decrypted, decoded, and applied monotonically. A truncated or
/// undecryptable trailing record (a crash mid-append, before the advance
/// was fsync'd and thus before the caller ever saw `Accepted`) ends replay
/// cleanly. Stale-by-TTL records are skipped but still counted, so a
/// startup compaction reclaims them. Returns the number of records read.
fn replay_journal(
    path: &Path,
    key: &[u8; encrypted_file::KEY_LEN],
    max_age: Duration,
    map: &mut HashMap<(Vec<u8>, [u8; CHAIN_ID_LEN]), ChainState>,
) -> io::Result<(u64, bool)> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((0, false)),
        Err(e) => return Err(e),
    };
    let now = encrypted_file::unix_now();
    let cutoff = now.saturating_sub(max_age.as_secs());
    let mut applied = 0u64;
    let mut saw_legacy = false;
    let mut off = 0usize;
    while off + 4 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if len == 0 || off + len > bytes.len() {
            break; // truncated trailing record — never durably committed
        }
        let ct = &bytes[off..off + len];
        off += len;
        let Ok(plaintext) = encrypted_file::decrypt_with_aad(key, ct, JOURNAL_AAD) else {
            break; // corrupt trailing record — stop, don't fail the load
        };
        let Ok(rec) = serde_json::from_slice::<JournalRecord>(&plaintext) else {
            break;
        };
        applied += 1;
        if rec.key.matches(':').count() == 1 {
            saw_legacy = true;
        }
        if rec.removed {
            // Given up to make room. Applied whatever its age: the entry
            // must not come back from the snapshot.
            if let Some((k, _)) = decode_entry(&rec.key, &rec.entry) {
                map.remove(&k);
            }
            continue;
        }
        if rec.entry.last_used_unix <= cutoff {
            continue;
        }
        if let Some((k, state)) = decode_entry(&rec.key, &rec.entry) {
            apply_monotonic(map, k, state);
        }
    }
    Ok((applied, saw_legacy))
}

/// Insert/overwrite only if it does not regress an existing cursor. This is
/// what makes a stale post-compaction journal harmless: a record whose
/// `last_index` is below what the snapshot already holds is ignored, so a
/// consumed token can never be replayed after a crash.
fn apply_monotonic(
    map: &mut HashMap<(Vec<u8>, [u8; CHAIN_ID_LEN]), ChainState>,
    k: (Vec<u8>, [u8; CHAIN_ID_LEN]),
    state: ChainState,
) {
    match map.get(&k) {
        Some(existing) if state.last_index < existing.last_index => { /* stale: keep current */ }
        _ => {
            map.insert(k, state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn fresh_chain(seed: [u8; 32], length: u32) -> ([u8; 32], Vec<[u8; 32]>) {
        // Returns (root, chain values at positions 0..=length).
        // Position i = H^i(seed). Token at sender-side index `j`
        // (1-indexed) is position `length − j`. Root = position
        // `length`.
        let mut positions = Vec::with_capacity(length as usize + 1);
        let mut current = seed;
        positions.push(current);
        for _ in 0..length {
            let out = blake3::hash(&current);
            let mut next = [0u8; 32];
            next.copy_from_slice(out.as_bytes());
            positions.push(next);
            current = next;
        }
        let root = positions[length as usize];
        (root, positions)
    }

    fn token_at(positions: &[[u8; 32]], length: u32, sender_index: u32) -> [u8; 32] {
        // token[i] = position (length − i)
        positions[(length - sender_index) as usize]
    }

    fn make_store(dir: &Path) -> ChainValidatorStore {
        ChainValidatorStore::load_or_create(dir, Duration::from_secs(86_400)).unwrap()
    }

    #[test]
    fn round_trip_register_and_validate() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let seed = [0x11u8; 32];
        let (root, positions) = fresh_chain(seed, 16);
        let reg = ChainRegistration {
            peer_id: [0xAA; 33],
            chain_id: [0xBB; 16],
            root,
            length: 16,
        };
        assert_eq!(store.register(reg).unwrap(), RegisterOutcome::Registered);
        // Present token at index 1: value = position 15.
        let t1 = token_at(&positions, 16, 1);
        assert_eq!(
            store.validate(&reg.peer_id, &reg.chain_id, 1, &t1).unwrap(),
            ValidateOutcome::Accepted,
        );
        // Replay must fail.
        assert_eq!(
            store.validate(&reg.peer_id, &reg.chain_id, 1, &t1).unwrap(),
            ValidateOutcome::OutOfRange,
        );
        // Token at index 2 must verify against the now-advanced state.
        let t2 = token_at(&positions, 16, 2);
        assert_eq!(
            store.validate(&reg.peer_id, &reg.chain_id, 2, &t2).unwrap(),
            ValidateOutcome::Accepted,
        );
    }

    #[test]
    fn register_rejects_zero_length() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let reg = ChainRegistration {
            peer_id: [0; 33],
            chain_id: [0; 16],
            root: [0; 32],
            length: 0,
        };
        assert_eq!(store.register(reg).unwrap(), RegisterOutcome::BadLength);
    }

    #[test]
    fn register_rejects_oversize_length() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let reg = ChainRegistration {
            peer_id: [0; 33],
            chain_id: [0; 16],
            root: [0; 32],
            length: MAX_CHAIN_LENGTH + 1,
        };
        assert_eq!(store.register(reg).unwrap(), RegisterOutcome::BadLength);
    }

    #[test]
    fn idempotent_re_registration() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let (root, _) = fresh_chain([0x22; 32], 8);
        let reg = ChainRegistration {
            peer_id: [0x33; 33],
            chain_id: [0x44; 16],
            root,
            length: 8,
        };
        assert_eq!(store.register(reg).unwrap(), RegisterOutcome::Registered);
        assert_eq!(
            store.register(reg).unwrap(),
            RegisterOutcome::AlreadyRegistered,
        );
    }

    #[test]
    fn conflicting_registration_refused() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let (root_a, _) = fresh_chain([0x55; 32], 8);
        let (root_b, _) = fresh_chain([0x66; 32], 8);
        let peer = [0x77; 33];
        let chain_id = [0x88; 16];
        store
            .register(ChainRegistration {
                peer_id: peer,
                chain_id,
                root: root_a,
                length: 8,
            })
            .unwrap();
        assert_eq!(
            store
                .register(ChainRegistration {
                    peer_id: peer,
                    chain_id,
                    root: root_b,
                    length: 8,
                })
                .unwrap(),
            RegisterOutcome::Conflict,
        );
    }

    #[test]
    fn validate_rejects_unknown_chain() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        assert_eq!(
            store
                .validate(&[0; 33], &[0; 16], 1, &[0; 32])
                .unwrap(),
            ValidateOutcome::UnknownChain,
        );
    }

    #[test]
    fn validate_rejects_bad_value() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let (root, _) = fresh_chain([0x99; 32], 8);
        let reg = ChainRegistration {
            peer_id: [0xAA; 33],
            chain_id: [0xBB; 16],
            root,
            length: 8,
        };
        store.register(reg).unwrap();
        assert_eq!(
            store
                .validate(&reg.peer_id, &reg.chain_id, 1, &[0xFF; 32])
                .unwrap(),
            ValidateOutcome::BadChainValue,
        );
    }

    #[test]
    fn validate_tolerates_gap_in_index_sequence() {
        // The network can drop or reorder a SEND. The validator must
        // accept token[5] after token[2] (without seeing 3 or 4)
        // because the chain math `H^(5−2)(value_5) == value_2` holds.
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let (root, positions) = fresh_chain([0xCC; 32], 32);
        let reg = ChainRegistration {
            peer_id: [0xDD; 33],
            chain_id: [0xEE; 16],
            root,
            length: 32,
        };
        store.register(reg).unwrap();
        let t2 = token_at(&positions, 32, 2);
        let t5 = token_at(&positions, 32, 5);
        assert_eq!(
            store.validate(&reg.peer_id, &reg.chain_id, 2, &t2).unwrap(),
            ValidateOutcome::Accepted,
        );
        assert_eq!(
            store.validate(&reg.peer_id, &reg.chain_id, 5, &t5).unwrap(),
            ValidateOutcome::Accepted,
        );
    }

    #[test]
    fn validate_caps_forward_walk_steps() {
        // F-MEM-07 / F-RP-02: a single presentation may advance the index by
        // at most MAX_VALIDATE_STEPS. A larger jump is rejected as OutOfRange
        // BEFORE any BLAKE3 walk; a jump exactly at the cap still validates.
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let length = 200u32; // > MAX_VALIDATE_STEPS, < MAX_CHAIN_LENGTH
        let (root, positions) = fresh_chain([0x5A; 32], length);
        let reg = ChainRegistration {
            peer_id: [0x10; 33],
            chain_id: [0x20; 16],
            root,
            length,
        };
        store.register(reg).unwrap();

        // Jump of MAX_VALIDATE_STEPS + 1 from a fresh chain (last_index = 0)
        // is rejected without walking; state stays at last_index = 0.
        let over = MAX_VALIDATE_STEPS + 1;
        let t_over = token_at(&positions, length, over);
        assert_eq!(
            store.validate(&reg.peer_id, &reg.chain_id, over, &t_over).unwrap(),
            ValidateOutcome::OutOfRange,
        );

        // A jump of exactly MAX_VALIDATE_STEPS is within budget and validates.
        let at_cap = MAX_VALIDATE_STEPS;
        let t_cap = token_at(&positions, length, at_cap);
        assert_eq!(
            store.validate(&reg.peer_id, &reg.chain_id, at_cap, &t_cap).unwrap(),
            ValidateOutcome::Accepted,
        );
    }

    #[test]
    fn validate_rejects_past_end() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let (root, _) = fresh_chain([0x12; 32], 4);
        let reg = ChainRegistration {
            peer_id: [0x34; 33],
            chain_id: [0x56; 16],
            root,
            length: 4,
        };
        store.register(reg).unwrap();
        assert_eq!(
            store
                .validate(&reg.peer_id, &reg.chain_id, 5, &[0; 32])
                .unwrap(),
            ValidateOutcome::OutOfRange,
        );
    }

    #[test]
    fn persistence_round_trip_across_load() {
        let tmp = TempDir::new().unwrap();
        let (root, positions) = fresh_chain([0x77; 32], 16);
        let reg = ChainRegistration {
            peer_id: [0x88; 33],
            chain_id: [0x99; 16],
            root,
            length: 16,
        };
        {
            let mut store = make_store(tmp.path());
            store.register(reg).unwrap();
            let t1 = token_at(&positions, 16, 1);
            store.validate(&reg.peer_id, &reg.chain_id, 1, &t1).unwrap();
        }
        let mut store2 = make_store(tmp.path());
        // After reload, state must remember last_index = 1, so a
        // replay of index 1 still fails.
        let t1 = token_at(&positions, 16, 1);
        assert_eq!(
            store2.validate(&reg.peer_id, &reg.chain_id, 1, &t1).unwrap(),
            ValidateOutcome::OutOfRange,
        );
        // And token at index 2 still verifies against the persisted
        // last_value.
        let t2 = token_at(&positions, 16, 2);
        assert_eq!(
            store2.validate(&reg.peer_id, &reg.chain_id, 2, &t2).unwrap(),
            ValidateOutcome::Accepted,
        );
    }

    fn reg_of(chain: u8, root: [u8; 32]) -> ChainRegistration {
        ChainRegistration { peer_id: [0x88; 33], chain_id: [chain; 16], root, length: 16 }
    }

    /// Queued changes are in memory at once and on disk after one wait: the
    /// ticket of the last one makes the earlier ones durable too (one write,
    /// one fsync), and a reload sees every cursor.
    #[test]
    fn one_wait_makes_a_whole_group_of_queued_changes_durable() {
        let tmp = TempDir::new().unwrap();
        let mut chains = Vec::new();
        let mut tickets = Vec::new();
        {
            let mut store = make_store(tmp.path());
            for n in 1..=5u8 {
                let (root, positions) = fresh_chain([n; 32], 16);
                let reg = reg_of(n, root);
                let (out, t) = store.register_for_queued(reg, 1, Tier::Established).unwrap();
                assert_eq!(out, RegisterOutcome::Registered);
                tickets.push(t.unwrap());
                let t1 = token_at(&positions, 16, 1);
                let (out, t) = store.validate_for_queued(&reg.peer_id, 1, &reg.chain_id, 1, &t1).unwrap();
                assert_eq!(out, ValidateOutcome::Accepted);
                tickets.push(t.unwrap());
                chains.push((reg, positions));
            }
            // The state moved on in memory before anything was waited for.
            let (_, t) = store
                .validate_for_queued(&chains[0].0.peer_id, 1, &chains[0].0.chain_id, 1, &token_at(&chains[0].1, 16, 1))
                .unwrap();
            assert!(t.is_none(), "a replay is refused and queues nothing");
            // Waiting for the last ticket covers all earlier ones.
            tickets.pop().unwrap().wait().unwrap();
            for t in tickets {
                t.wait().unwrap();
            }
        }
        let mut again = make_store(tmp.path());
        for (reg, positions) in &chains {
            let t1 = token_at(positions, 16, 1);
            assert_eq!(again.validate(&reg.peer_id, &reg.chain_id, 1, &t1).unwrap(), ValidateOutcome::OutOfRange);
            let t2 = token_at(positions, 16, 2);
            assert_eq!(again.validate(&reg.peer_id, &reg.chain_id, 2, &t2).unwrap(), ValidateOutcome::Accepted);
        }
    }

    /// A failed write reports an error to its caller, leaves no torn record
    /// behind and keeps the queued records for the next wait, which writes
    /// them once the disk works again.
    #[test]
    fn a_failed_journal_write_is_reported_and_retried_without_a_torn_record() {
        let tmp = TempDir::new().unwrap();
        let (root, positions) = fresh_chain([0x31; 32], 16);
        let reg = reg_of(0x31, root);
        let good_path;
        {
            let mut store = make_store(tmp.path());
            let (_, t) = store.register_for_queued(reg, 1, Tier::Established).unwrap();
            t.unwrap().wait().unwrap();
            let (_, t) = store.validate_for_queued(&reg.peer_id, 1, &reg.chain_id, 1, &token_at(&positions, 16, 1)).unwrap();
            let ticket = t.unwrap();
            good_path = lock(&store.journal.file).path.clone();
            lock(&store.journal.file).path = tmp.path().join("missing-dir").join("journal");
            assert!(ticket.wait().is_err(), "the caller of a failed write sees the error");
            lock(&store.journal.file).path = good_path;
            // A later change finds the earlier record still queued and writes both.
            let (_, t) = store.validate_for_queued(&reg.peer_id, 1, &reg.chain_id, 2, &token_at(&positions, 16, 2)).unwrap();
            t.unwrap().wait().unwrap();
        }
        let mut again = make_store(tmp.path());
        assert_eq!(
            again.validate(&reg.peer_id, &reg.chain_id, 2, &token_at(&positions, 16, 2)).unwrap(),
            ValidateOutcome::OutOfRange,
            "the cursor at index 2 survived the restart",
        );
        assert_eq!(
            again.validate(&reg.peer_id, &reg.chain_id, 3, &token_at(&positions, 16, 3)).unwrap(),
            ValidateOutcome::Accepted,
        );
    }

    /// With a disk that keeps failing, new changes are refused once the queue
    /// is full instead of piling up records without bound.
    #[test]
    fn a_full_journal_queue_refuses_new_changes() {
        let tmp = TempDir::new().unwrap();
        let (root, positions) = fresh_chain([0x41; 32], 16);
        let reg = reg_of(0x41, root);
        let mut store = make_store(tmp.path());
        store.register(reg).unwrap();
        lock(&store.journal.queue).buf.resize(JOURNAL_QUEUE_LIMIT, 0);
        let refused = store.validate_for_queued(&reg.peer_id, 1, &reg.chain_id, 1, &token_at(&positions, 16, 1));
        assert!(refused.is_err());
        // Nothing moved: the same token is still good once the queue drains.
        lock(&store.journal.queue).buf.clear();
        let (out, _) = store.validate_for_queued(&reg.peer_id, 1, &reg.chain_id, 1, &token_at(&positions, 16, 1)).unwrap();
        assert_eq!(out, ValidateOutcome::Accepted);
    }

    /// PZ-H2 crash-safety: an advance is durable via the append-only
    /// journal BEFORE `validate` returns `Accepted`, even if the process
    /// "crashes" before any compaction folds the journal into the
    /// snapshot. On reload the folded cursor must NOT regress — a replay of
    /// a consumed index stays rejected, and the next forward index still
    /// verifies. This is the core replay-monotonicity guarantee the journal
    /// must never break.
    #[test]
    fn replay_cursor_survives_crash_before_compaction() {
        let tmp = TempDir::new().unwrap();
        let length: u32 = 16;
        let (root, positions) = fresh_chain([0x5A; 32], length);
        let reg = ChainRegistration {
            peer_id: [0x1B; 33],
            chain_id: [0x2C; 16],
            root,
            length,
        };
        {
            let mut store = make_store(tmp.path());
            assert_eq!(store.register(reg).unwrap(), RegisterOutcome::Registered);
            // Advance the cursor to index 3. These advances live ONLY in the
            // journal — well under JOURNAL_COMPACT_THRESHOLD, so no snapshot
            // rewrite happened and the snapshot file isn't even created yet.
            for i in 1..=3u32 {
                let ti = token_at(&positions, length, i);
                assert_eq!(
                    store.validate(&reg.peer_id, &reg.chain_id, i, &ti).unwrap(),
                    ValidateOutcome::Accepted,
                );
            }
            // The snapshot must NOT yet reflect the advances — proving the
            // durability came from the fsync'd journal, not a snapshot write.
            let snapshot = tmp.path().join(FILE_NAME);
            assert!(
                !snapshot.exists(),
                "no full-store snapshot should have been written on the advance hot path"
            );
            // Drop without compaction — simulates a crash. Only the fsync'd
            // journal survives.
        }
        // Reload: the journal must be folded so the cursor is back at 3.
        let mut reloaded = make_store(tmp.path());
        // Replay of an already-consumed index is rejected (no regression).
        let t3 = token_at(&positions, length, 3);
        assert_eq!(
            reloaded.validate(&reg.peer_id, &reg.chain_id, 3, &t3).unwrap(),
            ValidateOutcome::OutOfRange,
        );
        // The next forward index still verifies → the cursor really is at 3.
        let t4 = token_at(&positions, length, 4);
        assert_eq!(
            reloaded.validate(&reg.peer_id, &reg.chain_id, 4, &t4).unwrap(),
            ValidateOutcome::Accepted,
        );
    }

    /// Audit M1 + M2 negative case: walking the chain all the way to
    /// `length` succeeds for the last token, then any further token
    /// (regardless of value) is rejected as `OutOfRange`. After that,
    /// re-registering with a fresh chain under a NEW `chain_id`
    /// recovers — the sender resumes sending against the new chain
    /// while the exhausted one stays dead in the store.
    #[test]
    fn chain_exhaustion_then_recovery_via_new_chain_id() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let seed = [0xEEu8; 32];
        let length: u32 = 6;
        let (root, positions) = fresh_chain(seed, length);
        let reg = ChainRegistration {
            peer_id: [0xCC; 33],
            chain_id: [0xDD; 16],
            root,
            length,
        };
        assert_eq!(store.register(reg).unwrap(), RegisterOutcome::Registered);
        // Walk all `length` tokens — every one must Accept.
        for i in 1..=length {
            let ti = token_at(&positions, length, i);
            assert_eq!(
                store.validate(&reg.peer_id, &reg.chain_id, i, &ti).unwrap(),
                ValidateOutcome::Accepted,
                "token at index {i} must accept",
            );
        }
        // One past the end must fail with OutOfRange, even with a
        // structurally valid-shaped token value.
        let bogus = [0u8; 32];
        assert_eq!(
            store
                .validate(&reg.peer_id, &reg.chain_id, length + 1, &bogus)
                .unwrap(),
            ValidateOutcome::OutOfRange,
        );
        // Recovery: register a fresh chain under a NEW chain_id. The
        // exhausted entry stays in the map (it has not aged out) but
        // the new one is independently usable.
        let seed_b = [0x55u8; 32];
        let (root_b, positions_b) = fresh_chain(seed_b, length);
        let reg_b = ChainRegistration {
            peer_id: reg.peer_id,
            chain_id: [0xAA; 16],
            root: root_b,
            length,
        };
        assert_eq!(store.register(reg_b).unwrap(), RegisterOutcome::Registered);
        let t1_b = token_at(&positions_b, length, 1);
        assert_eq!(
            store
                .validate(&reg_b.peer_id, &reg_b.chain_id, 1, &t1_b)
                .unwrap(),
            ValidateOutcome::Accepted,
        );
    }

    /// Audit H1 sanity check: the validator's hash primitive is
    /// BLAKE3, not SHA-256. Reproduce the chain root via the public
    /// crate API (so a future swap to a different hash would break
    /// this test loudly rather than silently desynchronising from
    /// the iOS side).
    #[test]
    fn chain_primitive_is_blake3() {
        let seed = [0x42u8; 32];
        let h1 = blake3::hash(&seed);
        let h2 = blake3::hash(h1.as_bytes());
        // fresh_chain(seed, 2) MUST produce the same root as two
        // explicit blake3 applications.
        let (root, _) = fresh_chain(seed, 2);
        assert_eq!(&root, h2.as_bytes());
    }

    // ─── Protocol v4: per-device chains and migration ───────────────────

    fn chain_positions(seed: [u8; 32], len: u32) -> Vec<[u8; 32]> {
        let (_, positions) = fresh_chain(seed, len);
        positions
    }

    #[test]
    fn legacy_state_dir_migrates_chains_and_cursors_to_device_one() {
        let dir = devices::legacy_fixture_dir();
        let snap = fs::read(dir.path().join(FILE_NAME)).unwrap();
        let journal = fs::read(dir.path().join(JOURNAL_FILE_NAME)).unwrap();
        let px = chain_positions([0x11; 32], 16);
        let py = chain_positions([0x22; 32], 16);
        let peer = [0x05u8; 33];
        let max_age = Duration::from_secs(86_400 * 36500);
        for round in 0..2 {
            // Round 0 loads the legacy files; round 1 loads what round 0 wrote.
            let mut store = ChainValidatorStore::load_or_create(dir.path(), max_age).unwrap();
            assert_eq!(store.len(), 2, "round {round}: both chains present");
            // Chain X had advanced to index 2 in the old journal: that cursor
            // survived the migration, so 1 and 2 are replays...
            assert_eq!(
                store.validate_for(&peer, 1, &[0xB1; 16], 2, &px[14]).unwrap(),
                ValidateOutcome::OutOfRange,
            );
            // ...and 3 is the next valid index, for device 1 only.
            assert_eq!(
                store.validate_for(&peer, 2, &[0xB1; 16], 3, &px[13]).unwrap(),
                ValidateOutcome::UnknownChain,
                "the legacy chain belongs to device 1, not to device 2",
            );
            if round == 0 {
                assert_eq!(
                    store.validate_for(&peer, 1, &[0xB1; 16], 3, &px[13]).unwrap(),
                    ValidateOutcome::Accepted,
                );
            } else {
                assert_eq!(
                    store.validate_for(&peer, 1, &[0xB1; 16], 3, &px[13]).unwrap(),
                    ValidateOutcome::OutOfRange,
                    "the advance made in round 0 is durable",
                );
                assert_eq!(
                    store.validate_for(&peer, 1, &[0xB1; 16], 4, &px[12]).unwrap(),
                    ValidateOutcome::Accepted,
                );
            }
            // Chain Y was only in the journal: registered, idempotent re-register.
            let ry = ChainRegistration { peer_id: peer, chain_id: [0xB2; 16], root: py[16], length: 16 };
            assert_eq!(store.register_for(ry, 1, Tier::Established).unwrap(), RegisterOutcome::AlreadyRegistered);
            // Both original files were kept once, untouched.
            assert_eq!(fs::read(dir.path().join("chain_validators.bin.pre-v4")).unwrap(), snap);
            assert_eq!(fs::read(dir.path().join("chain_validators.journal.pre-v4")).unwrap(), journal);
        }
    }

    #[test]
    fn chains_are_per_device() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let peer = [0x77u8; 33];
        let (root, positions) = fresh_chain([0x44; 32], 16);
        let reg = ChainRegistration { peer_id: peer, chain_id: [0xC0; 16], root, length: 16 };
        // The same chain id can exist for two devices, independently.
        assert_eq!(store.register_for(reg, 1, Tier::Established).unwrap(), RegisterOutcome::Registered);
        assert_eq!(store.register_for(reg, 2, Tier::Established).unwrap(), RegisterOutcome::Registered);
        assert_eq!(store.register_for(reg, 2, Tier::Established).unwrap(), RegisterOutcome::AlreadyRegistered);
        let t1 = token_at(&positions, 16, 1);
        assert_eq!(store.validate_for(&peer, 1, &[0xC0; 16], 1, &t1).unwrap(), ValidateOutcome::Accepted);
        // Device 2's cursor did not move with device 1's.
        assert_eq!(store.validate_for(&peer, 2, &[0xC0; 16], 1, &t1).unwrap(), ValidateOutcome::Accepted);
        assert_eq!(store.validate_for(&peer, 3, &[0xC0; 16], 1, &t1).unwrap(), ValidateOutcome::UnknownChain);
        // Device ids outside 1..=5 cannot register.
        assert_eq!(store.register_for(reg, 0, Tier::Established).unwrap(), RegisterOutcome::BadDevice);
        assert_eq!(store.register_for(reg, 6, Tier::Established).unwrap(), RegisterOutcome::BadDevice);
        // Everything survives a reload (snapshot + journal).
        drop(store);
        let mut store = make_store(tmp.path());
        assert_eq!(store.validate_for(&peer, 1, &[0xC0; 16], 1, &t1).unwrap(), ValidateOutcome::OutOfRange);
        let t2 = token_at(&positions, 16, 2);
        assert_eq!(store.validate_for(&peer, 2, &[0xC0; 16], 2, &t2).unwrap(), ValidateOutcome::Accepted);
        assert!(!tmp.path().join("chain_validators.bin.pre-v4").exists(), "fresh v2 state is not legacy");
    }

    // ----- Bounds: an owner can only give up its own chains -----

    const TEST_LIMITS: Limits = Limits { max_total: 20, new_per_owner: 3, established_per_owner: 6 };

    fn limited(dir: &Path) -> ChainValidatorStore {
        ChainValidatorStore::load_or_create_with(dir, Duration::from_secs(86_400), TEST_LIMITS).unwrap()
    }

    fn owner_id(n: u8) -> [u8; 33] {
        [n; 33]
    }

    fn chain_reg(owner: u8, chain: u8) -> ChainRegistration {
        let (root, _) = fresh_chain([chain; 32], 8);
        ChainRegistration { peer_id: owner_id(owner), chain_id: [chain; 16], root, length: 8 }
    }

    fn put(store: &mut ChainValidatorStore, owner: u8, chain: u8, tier: Tier) {
        let out = store.register_for(chain_reg(owner, chain), 1, tier).unwrap();
        assert_eq!(out, RegisterOutcome::Registered, "owner {owner} chain {chain}");
    }

    fn held(store: &ChainValidatorStore, owner: u8) -> Vec<u8> {
        let o = devices::store_key(&owner_id(owner), 1);
        let mut v: Vec<u8> = store
            .map
            .keys()
            .filter(|(p, _)| *p == o)
            .map(|(_, c)| c[0])
            .collect();
        v.sort();
        v
    }

    /// The index of owners agrees with the map.
    fn check_index(store: &ChainValidatorStore) {
        let in_index: usize = store.owners.values().map(|o| o.chains.len()).sum();
        assert_eq!(in_index, store.map.len());
        for (owner, info) in &store.owners {
            assert!(!info.chains.is_empty());
            for c in &info.chains {
                assert!(store.map.contains_key(&(owner.clone(), *c)));
            }
        }
    }

    #[test]
    fn an_owner_over_its_bound_gives_up_its_own_oldest_unused_chain() {
        let tmp = TempDir::new().unwrap();
        let mut store = limited(tmp.path());
        for k in 1..=5 {
            put(&mut store, 1, k, Tier::New);
        }
        assert_eq!(held(&store, 1), [3, 4, 5]);
        check_index(&store);
    }

    #[test]
    fn a_chain_in_use_outlives_unused_ones() {
        let tmp = TempDir::new().unwrap();
        let mut store = limited(tmp.path());
        let (_, positions) = fresh_chain([1; 32], 8);
        for k in 1..=3 {
            put(&mut store, 1, k, Tier::New);
        }
        let t = token_at(&positions, 8, 1);
        assert_eq!(
            store.validate(&owner_id(1), &[1; 16], 1, &t).unwrap(),
            ValidateOutcome::Accepted
        );
        put(&mut store, 1, 4, Tier::New);
        assert_eq!(held(&store, 1), [1, 3, 4]);
        put(&mut store, 1, 5, Tier::New);
        assert_eq!(held(&store, 1), [1, 4, 5]);
    }

    #[test]
    fn a_full_register_takes_chains_from_the_owners_that_hold_most() {
        let tmp = TempDir::new().unwrap();
        let mut store = limited(tmp.path());
        // Six owners with three chains each, then an honest one with one.
        for o in 1..=6u8 {
            for k in 0..3u8 {
                put(&mut store, o, k, Tier::New);
            }
        }
        put(&mut store, 10, 0, Tier::New);
        assert_eq!(store.len(), 19);
        for e in 0..3u8 {
            put(&mut store, 20 + e, 0, Tier::New);
        }
        assert_eq!(store.len(), 20);
        let counts: Vec<usize> = (1..=6u8).map(|o| held(&store, o).len()).collect();
        assert_eq!(counts, [2, 2, 3, 3, 3, 3], "the oldest owners give up first on a tie");
        assert_eq!(held(&store, 10).len(), 1);
        for e in 0..3u8 {
            assert_eq!(held(&store, 20 + e).len(), 1, "each registration landed");
        }
        assert_eq!(store.evicted(), 2);
        check_index(&store);
    }

    #[test]
    fn new_identities_give_up_chains_before_established_ones() {
        let tmp = TempDir::new().unwrap();
        let mut store = limited(tmp.path());
        for k in 0..6u8 {
            put(&mut store, 1, k, Tier::Established);
        }
        for k in 0..2u8 {
            put(&mut store, 2, k, Tier::Established);
        }
        for o in 11..=14u8 {
            for k in 0..3u8 {
                put(&mut store, o, k, Tier::New);
            }
        }
        assert_eq!(store.len(), 20);
        put(&mut store, 30, 0, Tier::Established);
        assert_eq!(held(&store, 1).len(), 6);
        assert_eq!(held(&store, 2).len(), 2);
        assert_eq!(held(&store, 11).len(), 2, "a new owner paid, the oldest of them");
        assert_eq!(held(&store, 30).len(), 1);
        // One new owner registering six in a row ends with its bound.
        for k in 0..6u8 {
            put(&mut store, 40, 100 + k, Tier::New);
        }
        assert_eq!(held(&store, 40).len(), 3);
        assert_eq!(held(&store, 1).len(), 6);
        assert!(store.len() <= 20);
        check_index(&store);
    }

    #[test]
    fn made_up_identities_cannot_keep_an_honest_registration_out() {
        let tmp = TempDir::new().unwrap();
        let mut store = limited(tmp.path());
        // A flood of one-time identities with three chains each fills the register
        // many times over.
        for o in 0..60u8 {
            for k in 0..3u8 {
                put(&mut store, o, k, Tier::New);
            }
        }
        assert!(store.len() <= 20);
        let honest = chain_reg(200, 7);
        assert_eq!(store.register_for(honest, 1, Tier::New).unwrap(), RegisterOutcome::Registered);
        let (_, positions) = fresh_chain([7; 32], 8);
        let t = token_at(&positions, 8, 1);
        assert_eq!(
            store.validate(&owner_id(200), &[7; 16], 1, &t).unwrap(),
            ValidateOutcome::Accepted,
            "the honest chain is the one that counts"
        );
        check_index(&store);
    }

    #[test]
    fn evictions_survive_a_restart_and_do_not_come_back() {
        let tmp = TempDir::new().unwrap();
        {
            let mut store = limited(tmp.path());
            for k in 1..=5 {
                put(&mut store, 1, k, Tier::New);
            }
            for o in 2..=8u8 {
                for k in 0..3u8 {
                    put(&mut store, o, k, Tier::New);
                }
            }
            assert!(store.evicted() > 2);
        }
        let store = limited(tmp.path());
        // Replayed from the journal alone: chains 1 and 2 of owner 1 stay gone.
        assert!(!held(&store, 1).contains(&1));
        assert!(!held(&store, 1).contains(&2));
        assert!(store.len() <= 20);
        check_index(&store);
        // And once more after the compaction that load did.
        drop(store);
        let store = limited(tmp.path());
        assert!(!held(&store, 1).contains(&1));
        check_index(&store);
    }

    #[test]
    fn a_state_file_from_before_standing_loads_as_established() {
        let tmp = TempDir::new().unwrap();
        {
            let mut store = make_store(tmp.path());
            for k in 0..4u8 {
                put(&mut store, 1, k, Tier::Established);
            }
        }
        // Reloaded with the small bounds, nothing is lost and the owner counts
        // as established until the identity book says otherwise.
        let store = limited(tmp.path());
        assert_eq!(held(&store, 1).len(), 4);
        assert!(store.owners.values().all(|o| !o.is_new));
    }

    #[test]
    fn unused_chains_of_new_owners_expire_early() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        put(&mut store, 1, 0, Tier::New);
        put(&mut store, 2, 0, Tier::Established);
        let old = encrypted_file::unix_now() - 15 * 24 * 3600;
        for st in store.map.values_mut() {
            st.registered_unix = old;
            st.last_used_unix = old;
        }
        let ttl = Duration::from_secs(90 * 24 * 3600);
        assert_eq!(store.gc_expired(ttl).unwrap(), 1);
        assert_eq!(held(&store, 1), Vec::<u8>::new());
        assert_eq!(held(&store, 2).len(), 1, "an established owner keeps its chain");
        assert!(!store.has_owner(&devices::store_key(&owner_id(1), 1)));
        check_index(&store);
    }

    #[test]
    fn standing_follows_the_identity() {
        let tmp = TempDir::new().unwrap();
        let mut store = limited(tmp.path());
        put(&mut store, 1, 0, Tier::New);
        let o = devices::store_key(&owner_id(1), 1);
        assert!(store.owners[&o].is_new);
        store.note_owner(&o, Tier::Established);
        assert!(!store.owners[&o].is_new);
        store.retag(|_| Tier::New);
        assert!(store.owners[&o].is_new);
    }

    #[test]
    fn making_room_at_the_default_size_is_quick() {
        let tmp = TempDir::new().unwrap();
        let mut store = ChainValidatorStore::load_or_create_with(
            tmp.path(),
            Duration::from_secs(86_400),
            Limits { max_total: 1_000, ..Limits::DEFAULT },
        )
        .unwrap();
        let (root, _) = fresh_chain([9; 32], 8);
        for i in 0..1_000u32 {
            let mut peer = [0u8; 33];
            peer[..4].copy_from_slice(&i.to_be_bytes());
            let reg = ChainRegistration { peer_id: peer, chain_id: [1; 16], root, length: 8 };
            store.register_for(reg, 1, Tier::New).unwrap();
        }
        assert_eq!(store.len(), 1_000);
        let started = std::time::Instant::now();
        for i in 0..40u32 {
            let mut peer = [0xEE; 33];
            peer[..4].copy_from_slice(&i.to_be_bytes());
            let reg = ChainRegistration { peer_id: peer, chain_id: [2; 16], root, length: 8 };
            assert_eq!(store.register_for(reg, 1, Tier::New).unwrap(), RegisterOutcome::Registered);
        }
        assert!(started.elapsed() < Duration::from_secs(20), "took {:?}", started.elapsed());
        assert!(store.len() <= 1_000);
        check_index(&store);
    }
}
