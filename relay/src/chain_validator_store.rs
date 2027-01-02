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
/// registration. The apps only ever mint chains of 16384 tokens (and
/// rotate at 80 percent of that), so 2^15 leaves twice the longest chain
/// anyone makes. The same bound applies to a receiver of a seed delivery,
/// where the first token of a chain costs `length - 1` hashes: at about
/// 55 ns per BLAKE3 step the worst case is 32767 steps, roughly 1.8 ms,
/// where the former 2^20 allowed about 58 ms and a client without a bound
/// minutes.
pub const MAX_CHAIN_LENGTH: u32 = 1 << 15;

/// F-MEM-07 / F-RP-02: cap on how far a single presentation may advance
/// the chain index in one `validate` call. The validator walks
/// `delta = index - last_index` BLAKE3 steps under the global validator
/// lock; without a cap a presentation claiming `index = length` forces up
/// to `MAX_CHAIN_LENGTH` (32768) hashes, and on a `BadChainValue` the cursor
/// is NOT advanced, so a wrong-value flood re-pays the full walk on every
/// frame, head-of-line-blocking all peers. Legitimate senders advance one
/// step at a time; 64 leaves generous slack for lost-ACK / dropped-frame
/// catch-up while bounding per-frame work to a small constant. A larger
/// jump is walked only against the catch-up budget below, or refused.
pub const MAX_VALIDATE_STEPS: u32 = 64;

/// A chain whose counter at this relay stands far behind its sender's (the
/// relay lost its state or came back from an older backup, or a chain was
/// registered again after a long run) must not stay dead: the sender is
/// honest, only the relay forgot. A presentation that jumps more than
/// `MAX_VALIDATE_STEPS` is therefore walked anyway, up to `MAX_CHAIN_LENGTH`
/// steps, but only against a budget: each chain holds `CATCHUP_CHAIN_BURST`
/// such walks and earns one back every `CATCHUP_CHAIN_REFILL_SECS`, and the
/// whole relay holds `CATCHUP_GLOBAL_BURST` and earns `CATCHUP_GLOBAL_PER_SEC`
/// back each second. The walk runs under the store's lock, so the global
/// bucket is also the bound on how long all other senders can be held up:
/// 8 walks of at most about 2 ms a second are under 2 percent of a core, and
/// a burst of 16 holds the lock for a few tens of milliseconds at most,
/// however many identities take part. Both buckets live in memory only; a
/// restart hands out fresh ones, which is what a relay that has just lost its
/// state needs.
pub const CATCHUP_CHAIN_BURST: u64 = 2;
pub const CATCHUP_CHAIN_REFILL_SECS: u64 = 1800;
pub const CATCHUP_GLOBAL_BURST: u64 = 16;
pub const CATCHUP_GLOBAL_PER_SEC: u64 = 8;

/// A token bucket in whole units of credit, so that refills are exact: no
/// floating point, no drift over a long run. Time is Unix seconds given by the
/// caller; a clock that steps back refills nothing.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    credit: u64,
    /// When `credit` was last brought up to date; `None` until the first use,
    /// so that a bucket made at load time needs no clock.
    last: Option<u64>,
}

impl Bucket {
    fn full(cap: u64) -> Self {
        Bucket { credit: cap, last: None }
    }

    fn refill(&mut self, now: u64, cap: u64, per_sec: u64) {
        if let Some(last) = self.last {
            let earned = now.saturating_sub(last).saturating_mul(per_sec);
            self.credit = self.credit.saturating_add(earned).min(cap);
        }
        self.last = Some(self.last.map_or(now, |l| l.max(now)));
    }
}

/// Chains one owner (identity and device) may hold while its identity is new
/// to the relay. An identity costs nothing to make, so the number a new one may
/// hold is small. Over it, the owner's own least valuable chain is dropped.
pub const NEW_CHAINS_PER_OWNER: usize = 64;
/// The same for an identity that the relay has known for days (see
/// `standing`). A person registers one chain per contact and per device of
/// that contact (up to five), and the chain of a rotation lives on for a
/// week beside its successor, so a few hundred contacts come to well over a
/// thousand chains. Past the bound the owner's own least valuable chain gives
/// way, it is never refused.
pub const ESTABLISHED_CHAINS_PER_OWNER: usize = 2048;
/// How long a chain that its owner has retired stays valid. The delivery of
/// the successor chain can wait in a sender's offline queue for as long as
/// the relay keeps a queued frame, seven days, and until it arrives the
/// sender still presents tokens of the old chain.
pub const CHAIN_RETIRE_GRACE: u64 = 7 * 24 * 60 * 60;
/// `mode` of a chain deregistration: remove the chain now.
pub const DEREGISTER_REMOVE: u8 = 0;
/// `mode` of a chain deregistration: let the chain run out after the grace
/// period.
pub const DEREGISTER_RETIRE: u8 = 1;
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
    /// Chain step version (see `chain_step`). Absent in files written before
    /// the field existed: version 0.
    #[serde(default)]
    step_version: u8,
    /// From this time on (Unix seconds) the chain no longer exists for
    /// senders. Absent in files written before the field existed: no end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retire_at_unix: Option<u64>,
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
/// for a composite key, or a tombstone (no entry) for a chain that was
/// removed, given up to make room or deregistered (it must not need a
/// compaction of the whole snapshot, or one identity could force a rewrite
/// per registration). GC removals do NOT append a tombstone: `gc_expired`
/// compacts instead.
/// Replay is monotonic (see `apply_monotonic`), so a stale record left
/// behind by a crash between snapshot-write and journal-truncate can
/// never regress a cursor.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalRecord {
    key: String,
    /// `None` is a tombstone: replay deletes the key. Records written before
    /// tombstones carried no such case and always have an entry.
    #[serde(default)]
    entry: Option<StoredEntry>,
    /// Read only: an earlier form of the tombstone kept the entry and set
    /// this flag. Never written any more.
    #[serde(default, skip_serializing)]
    removed: bool,
}

impl JournalRecord {
    fn upsert(key: String, state: &ChainState) -> Self {
        JournalRecord { key, entry: Some(stored_entry_of(state)), removed: false }
    }

    fn tombstone(key: String) -> Self {
        JournalRecord { key, entry: None, removed: false }
    }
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
    /// The token is further ahead than the plain walk allows and the budget
    /// for catching up (see `CATCHUP_CHAIN_BURST`) is used up, for this chain
    /// or for the whole relay. Nothing was computed and nothing changed.
    Throttled,
}

#[derive(Debug, Clone, Copy)]
pub struct ChainRegistration {
    pub peer_id: [u8; 33],
    pub chain_id: [u8; CHAIN_ID_LEN],
    pub root: [u8; CHAIN_VALUE_LEN],
    pub length: u32,
    /// Chain step version, `STEP_VERSION_LEGACY` or `STEP_VERSION_TAGGED`.
    pub step_version: u8,
}

/// Chain step version 0: `BLAKE3(x)`, the only step before versions existed.
pub const STEP_VERSION_LEGACY: u8 = 0;
/// Chain step version 1: `BLAKE3(CHAIN_STEP_TAG_V1 || x)`.
pub const STEP_VERSION_TAGGED: u8 = 1;
/// Domain tag of step version 1 (21 ASCII bytes). It keeps the values of a
/// delivery-token chain apart from every other BLAKE3 use over 32 bytes.
pub const CHAIN_STEP_TAG_V1: &[u8; 21] = b"pizzini.chain-step.v1";

/// One step of a delivery-token chain. Unknown versions are not reachable:
/// registration only stores 0 and 1.
pub fn chain_step(version: u8, x: &[u8; CHAIN_VALUE_LEN]) -> [u8; CHAIN_VALUE_LEN] {
    if version == STEP_VERSION_LEGACY {
        return *blake3::hash(x).as_bytes();
    }
    let mut h = blake3::Hasher::new();
    h.update(CHAIN_STEP_TAG_V1);
    h.update(x);
    *h.finalize().as_bytes()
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
    journal_damaged_bytes: u64,
    /// The journal file with its queue of records not yet on disk. Shared with
    /// the tickets handed out, so the wait for the disk happens outside the
    /// lock around this store.
    journal: Arc<Journal>,
    /// Whether chains of step version 0 are still registered and validated.
    /// Set once at start from the operator's switch; off drops them at the
    /// next GC pass.
    legacy_step: bool,
    /// What is left of the relay-wide budget for catching up counters.
    catchup: Bucket,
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
    /// Tests: how many journal writes (one fsync each) there were.
    #[cfg(test)]
    fsyncs: std::sync::atomic::AtomicU64,
}

/// Tests: a view of the journal that works without the store's lock.
#[cfg(test)]
pub struct JournalProbe(Arc<Journal>);

#[cfg(test)]
impl JournalProbe {
    /// Keep the disk busy: no journal write starts until the guard is dropped.
    pub fn hold_disk(&self) -> impl Drop + '_ {
        lock(&self.0.file)
    }

    pub fn batches_queued(&self) -> u64 {
        lock(&self.0.queue).last_seq
    }

    pub fn fsyncs(&self) -> u64 {
        self.0.fsyncs.load(std::sync::atomic::Ordering::SeqCst)
    }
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
    /// Set when a partial write could not be cut off: the length the file
    /// has to be brought back to before the next write.
    repair_len: Option<u64>,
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
            file: std::sync::Mutex::new(JournalFile { path, repair_len: None, durable_seq: 0 }),
            #[cfg(test)]
            fsync_delay_ms: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            fsyncs: std::sync::atomic::AtomicU64::new(0),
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

    /// The number of the last batch queued.
    fn queued_seq(&self) -> u64 {
        lock(&self.queue).last_seq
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
            let mut f = journal_options().open(&file.path)?;
            if let Some(len) = file.repair_len {
                f.set_len(len)?;
                file.repair_len = None;
            }
            let start = f.metadata()?.len();
            let written = f.write_all(&buf);
            #[cfg(test)]
            std::thread::sleep(Duration::from_millis(self.fsync_delay_ms.load(std::sync::atomic::Ordering::SeqCst)));
            // sync_all flushes the appended bytes and the file-size metadata.
            // The directory entry is already durable (ensure_journal_durable_
            // exists), so no parent-dir fsync is needed on the hot path.
            let synced = written.and_then(|_| f.sync_all());
            #[cfg(test)]
            self.fsyncs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if synced.is_err() {
                // Cut off a partial write so a retry cannot leave a torn record
                // in the middle of the journal.
                if f.set_len(start).is_err() {
                    file.repair_len = Some(start);
                }
            }
            synced
        })();
        crate::persist_health::note(&file.path, &result);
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

/// Append, and create with mode 0600.
fn journal_options() -> fs::OpenOptions {
    let mut options = fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Proof that a mutation is queued in the journal. `wait` returns once it is
/// on disk; the caller drops the store's lock first.
#[must_use = "the change counts as committed only after wait() returns"]
pub struct JournalTicket {
    journal: Arc<Journal>,
    seq: u64,
    undo: Option<TokenUndo>,
}

/// Where the cursor of a chain stood before a token moved it. For a token
/// whose record could not be written: the token is refused, so the cursor
/// must not stay spent. See `ChainValidatorStore::take_back`.
#[derive(Debug, Clone)]
pub struct TokenUndo {
    key: (Vec<u8>, [u8; CHAIN_ID_LEN]),
    index: u32,
    last_index: u32,
    last_value: [u8; CHAIN_VALUE_LEN],
    last_used_unix: u64,
}

impl JournalTicket {
    /// Set for an accepted token. Take it before `wait`.
    pub fn undo(&self) -> Option<TokenUndo> {
        self.undo.clone()
    }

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
    step_version: u8,
    /// See `StoredEntry::retire_at_unix`.
    retire_at_unix: Option<u64>,
    /// What is left of this chain's budget for catching up its counter. Not
    /// persisted.
    catchup: Bucket,
}

impl ChainState {
    /// Whether the chain has ended for senders at `now`.
    fn retired(&self, now: u64) -> bool {
        self.retire_at_unix.is_some_and(|t| t <= now)
    }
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
        for file in [&path, &key_path, &state_dir.join(JOURNAL_FILE_NAME)] {
            encrypted_file::tidy(file);
        }
        let key = encrypted_file::load_or_create_key(&key_path, "chain-validator")?;

        let mut legacy = false;
        let mut map = match fs::read(&path) {
            Ok(bytes) => {
                let plaintext = encrypted_file::open_state(&key, &bytes, AAD, &path)?;
                let doc: StoreDoc =
                    serde_json::from_slice(&plaintext).map_err(io::Error::other)?;
                encrypted_file::check_version(doc.version, DOC_VERSION, &path)?;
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
        let Replay { applied: replayed, legacy: journal_legacy, damaged_bytes } =
            replay_journal(&journal_path, &key, max_age, &mut map)?;
        if legacy || journal_legacy {
            encrypted_file::backup_before_migration(&path)?;
            encrypted_file::backup_before_migration(&journal_path)?;
        }
        if damaged_bytes > 0 {
            // What follows a damaged record cannot be read, and left in place
            // it would hide every record appended from now on. The compaction
            // below writes the snapshot and then empties the journal.
            eprintln!(
                "[pizzini-relay] warn: chain-validator journal was damaged; dropped {damaged_bytes} bytes after its last readable record"
            );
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
            journal_damaged_bytes: damaged_bytes,
            journal: Journal::new(journal_path.clone()),
            legacy_step: true,
            catchup: Bucket::full(CATCHUP_GLOBAL_BURST),
        };
        store.rebuild_index();
        // Make the journal file exist with a durable directory entry, so
        // every subsequent append needs only a file fsync (not a parent-dir
        // fsync) on the hot path.
        store.ensure_journal_durable_exists()?;
        // If we just folded a non-empty journal, compact once at startup so
        // the snapshot is current and the journal starts small.
        if replayed > 0 || legacy || damaged_bytes > 0 {
            store.compact()?;
        }
        Ok(store)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Switch the legacy (version 0) chain step off or on. Called once at
    /// start, before the first connection.
    pub fn set_legacy_step(&mut self, on: bool) {
        self.legacy_step = on;
    }

    /// Entries per chain step version, `(v0, v1)`.
    pub fn count_by_version(&self) -> (usize, usize) {
        let v0 = self.map.values().filter(|s| s.step_version == STEP_VERSION_LEGACY).count();
        (v0, self.map.len() - v0)
    }

    /// Whether `owner` (a route key) has registered a chain that is still held.
    pub fn has_owner(&self, owner: &[u8]) -> bool {
        self.owners.contains_key(owner)
    }

    /// Bytes of a damaged journal dropped at the start of this process.
    pub fn journal_damaged_bytes(&self) -> u64 {
        self.journal_damaged_bytes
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
        self.register_for(reg, devices::PRIMARY_DEVICE, Tier::Established, encrypted_file::unix_now())
    }

    /// Tests: make every journal append from now on take `ms` longer.
    #[cfg(test)]
    pub fn set_fsync_delay_ms(&mut self, ms: u64) {
        self.journal.fsync_delay_ms.store(ms, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    pub fn journal_probe(&self) -> JournalProbe {
        JournalProbe(self.journal.clone())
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
    /// fill the register. `now` is the time in Unix seconds, a parameter so
    /// that tests do not wait.
    pub fn register_for(
        &mut self,
        reg: ChainRegistration,
        device: u8,
        tier: Tier,
        now: u64,
    ) -> io::Result<RegisterOutcome> {
        let (outcome, ticket) = self.register_for_queued(reg, device, tier, now)?;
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
        now: u64,
    ) -> io::Result<(RegisterOutcome, Option<JournalTicket>)> {
        if !devices::is_valid_device(device) {
            return Ok((RegisterOutcome::BadDevice, None));
        }
        let owner = devices::store_key(&reg.peer_id, device);
        if reg.step_version > STEP_VERSION_TAGGED || (reg.step_version == STEP_VERSION_LEGACY && !self.legacy_step) {
            return Ok((RegisterOutcome::BadVersion, None));
        }
        if reg.length == 0 || reg.length > MAX_CHAIN_LENGTH {
            return Ok((RegisterOutcome::BadLength, None));
        }
        let key = (owner.clone(), reg.chain_id);
        let mut records = Vec::new();
        match self.map.get(&key) {
            // A chain that has run out of its grace period no longer exists
            // for senders: the registration starts it afresh (or replaces it,
            // whatever its root was) instead of reviving or colliding with it.
            Some(existing) if existing.retired(now) => {
                if !self.journal.has_room() {
                    return Err(io::Error::other("journal queue full"));
                }
                self.remove_chain(&owner, &reg.chain_id);
                records.push(JournalRecord::tombstone(composite_key(&owner, &reg.chain_id)));
            }
            Some(existing) => {
                if existing.root == reg.root && existing.length == reg.length && existing.step_version == reg.step_version {
                    // The first registration may still wait for the disk
                    // (its write failed and stays queued): the repeat is
                    // only reported as done once that record is written.
                    let seq = self.journal.queued_seq();
                    let ticket = JournalTicket { journal: self.journal.clone(), seq, undo: None };
                    return Ok((RegisterOutcome::AlreadyRegistered, Some(ticket)));
                }
                return Ok((RegisterOutcome::Conflict, None));
            }
            None => {}
        }
        if !self.journal.has_room() {
            return Err(io::Error::other("journal queue full"));
        }
        self.note_owner(&owner, tier);
        let bound = if tier.is_new() { self.limits.new_per_owner } else { self.limits.established_per_owner };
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
            step_version: reg.step_version,
            retire_at_unix: None,
            catchup: Bucket::full(CATCHUP_CHAIN_BURST * CATCHUP_CHAIN_REFILL_SECS),
        };
        let state = self.insert_chain(&owner, reg.chain_id, state, tier.is_new());
        records.push(JournalRecord::upsert(composite_key(&owner, &reg.chain_id), &state));
        // The tombstones and the new chain go down in one write and one fsync.
        let ticket = self.append_records(&records)?;
        Ok((RegisterOutcome::Registered, Some(ticket)))
    }

    /// The owner of a chain asks to end it. `mode` 0 removes the entry at
    /// once, `mode` 1 lets it run out: it stays valid until `now` plus
    /// `CHAIN_RETIRE_GRACE`, or until the end it already has if that is
    /// sooner. Only a chain registered by this `(peer_id, device)` is touched;
    /// an unknown chain, one of another owner and any other `mode` do nothing
    /// and say nothing different, so the call is no way to find out what
    /// others hold. Calling it again changes nothing. True if the register
    /// changed.
    pub fn deregister_for(
        &mut self,
        peer_id: &[u8],
        device: u8,
        chain_id: &[u8; CHAIN_ID_LEN],
        mode: u8,
        now: u64,
    ) -> io::Result<bool> {
        let (changed, ticket) = self.deregister_for_queued(peer_id, device, chain_id, mode, now)?;
        if let Some(ticket) = ticket {
            ticket.wait()?;
        }
        Ok(changed)
    }

    /// `deregister_for` without the wait for the disk: the ticket must be
    /// waited on after the caller has dropped its lock on the store.
    pub fn deregister_for_queued(
        &mut self,
        peer_id: &[u8],
        device: u8,
        chain_id: &[u8; CHAIN_ID_LEN],
        mode: u8,
        now: u64,
    ) -> io::Result<(bool, Option<JournalTicket>)> {
        if !devices::is_valid_device(device) || mode > DEREGISTER_RETIRE {
            return Ok((false, None));
        }
        let owner = devices::store_key(peer_id, device);
        let key = (owner.clone(), *chain_id);
        let Some(state) = self.map.get(&key) else { return Ok((false, None)) };
        let end = now.saturating_add(CHAIN_RETIRE_GRACE);
        if mode == DEREGISTER_RETIRE && state.retire_at_unix.is_some_and(|t| t <= end) {
            return Ok((false, None));
        }
        if !self.journal.has_room() {
            return Err(io::Error::other("journal queue full"));
        }
        let record = if mode == DEREGISTER_REMOVE {
            self.remove_chain(&owner, chain_id);
            JournalRecord::tombstone(composite_key(&owner, chain_id))
        } else {
            let Some(state) = self.map.get_mut(&key) else { return Ok((false, None)) };
            state.retire_at_unix = Some(end);
            JournalRecord::upsert(composite_key(&owner, chain_id), state)
        };
        let ticket = self.append_records(std::slice::from_ref(&record))?;
        Ok((true, Some(ticket)))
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
    /// it to `records`. A chain its owner has retired goes first, the one that
    /// ends soonest before the others (it is already given up, or running out
    /// beside its successor). Then chains no token was ever presented for,
    /// oldest registration first (a chain in use is one a contact really
    /// holds), then the chain that has been idle longest. The owner's own
    /// chains are looked at, never the whole register. False if the owner has
    /// none.
    fn evict_least_valuable(&mut self, owner: &[u8], records: &mut Vec<JournalRecord>) -> bool {
        let Some(info) = self.owners.get(owner) else { return false };
        let worst = info
            .chains
            .iter()
            .filter_map(|c| self.map.get(&(owner.to_vec(), *c)).map(|st| (*c, st)))
            .min_by_key(|(_, st)| {
                (
                    st.retire_at_unix.is_none(),
                    st.retire_at_unix.unwrap_or(0),
                    st.last_index > 0,
                    if st.last_index > 0 { st.last_used_unix } else { 0 },
                    st.seq,
                )
            })
            .map(|(c, _)| c);
        let Some(chain_id) = worst else { return false };
        if self.remove_chain(owner, &chain_id).is_none() {
            return false;
        }
        self.evicted += 1;
        records.push(JournalRecord::tombstone(composite_key(owner, &chain_id)));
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
            let undo = ticket.undo();
            if let Err(e) = ticket.wait() {
                if let Some(undo) = undo {
                    self.take_back(&undo);
                }
                return Err(e);
            }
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
        self.validate_at_queued(peer_id, device, chain_id, index, value, encrypted_file::unix_now())
    }

    /// `validate_for_queued` with the time given, so that tests do not wait.
    fn validate_at_queued(
        &mut self,
        peer_id: &[u8],
        device: u8,
        chain_id: &[u8; CHAIN_ID_LEN],
        index: u32,
        value: &[u8; CHAIN_VALUE_LEN],
        now: u64,
    ) -> io::Result<(ValidateOutcome, Option<JournalTicket>)> {
        let owner = devices::store_key(peer_id, device);
        let key = (owner.clone(), *chain_id);
        if !self.journal.has_room() {
            return Err(io::Error::other("journal queue full"));
        }
        let legacy_step = self.legacy_step;
        let Some(state) = self.map.get_mut(&key) else {
            return Ok((ValidateOutcome::UnknownChain, None));
        };
        // With the legacy step switched off a version 0 chain no longer
        // exists for the senders, even before the GC pass drops it.
        if state.step_version == STEP_VERSION_LEGACY && !legacy_step {
            return Ok((ValidateOutcome::UnknownChain, None));
        }
        // A retired chain whose grace period is over is gone for the senders
        // at once, before the next GC pass drops it.
        if state.retired(now) {
            return Ok((ValidateOutcome::UnknownChain, None));
        }
        if index == 0 || index <= state.last_index || index > state.length {
            return Ok((ValidateOutcome::OutOfRange, None));
        }
        let delta = index - state.last_index;
        // F-MEM-07 / F-RP-02: bound the forward walk so a single presentation
        // cannot force a long BLAKE3 loop under the global lock. A small jump
        // (lost ACKs, dropped frames) is always walked. A larger one is a
        // counter that fell behind, which the sender cannot fix: it is walked
        // only against the catch-up budget, never past `MAX_CHAIN_LENGTH`
        // (an entry stored by an older relay may be longer), and an oversized
        // jump is refused before any hashing. A refused walk costs the budget
        // of neither bucket; a walk that was allowed costs both, whatever its
        // outcome, so a wrong value cannot be repeated for free.
        if delta > MAX_VALIDATE_STEPS {
            if delta > MAX_CHAIN_LENGTH {
                return Ok((ValidateOutcome::OutOfRange, None));
            }
            let chain_cost = CATCHUP_CHAIN_REFILL_SECS;
            let chain_cap = CATCHUP_CHAIN_BURST * CATCHUP_CHAIN_REFILL_SECS;
            state.catchup.refill(now, chain_cap, 1);
            self.catchup.refill(now, CATCHUP_GLOBAL_BURST, CATCHUP_GLOBAL_PER_SEC);
            if state.catchup.credit < chain_cost || self.catchup.credit < 1 {
                return Ok((ValidateOutcome::Throttled, None));
            }
            state.catchup.credit -= chain_cost;
            self.catchup.credit -= 1;
        }
        let mut current = *value;
        for _ in 0..delta {
            current = chain_step(state.step_version, &current);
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
        let undo = TokenUndo {
            key: key.clone(),
            index,
            last_index: state.last_index,
            last_value: state.last_value,
            last_used_unix: state.last_used_unix,
        };
        state.last_index = index;
        state.last_value = *value;
        state.last_used_unix = now;
        // Clone the advanced state so the `&mut self.map` borrow held by
        // `state` ends before `append_journal` reborrows `&mut self`.
        let advanced = state.clone();
        // PZ-H2: persist the advance via an O(1) fsync'd journal append. The
        // record is queued here and made durable by the ticket's wait, BEFORE
        // the caller treats the token as accepted.
        let mut ticket = match self.append_journal(&owner, chain_id, &advanced) {
            Ok(ticket) => ticket,
            Err(e) => {
                self.take_back(&undo);
                return Err(e);
            }
        };
        ticket.undo = Some(undo);
        Ok((ValidateOutcome::Accepted, Some(ticket)))
    }

    /// Move a cursor back to where it stood before a token whose record was
    /// not written. Does nothing once a later token has moved it further. A
    /// record of the refused token that a later write still carries to disk
    /// only keeps that token spent after a restart, never makes an old one
    /// good again.
    pub fn take_back(&mut self, undo: &TokenUndo) {
        if let Some(state) = self.map.get_mut(&undo.key) {
            if state.last_index == undo.index {
                state.last_index = undo.last_index;
                state.last_value = undo.last_value;
                state.last_used_unix = undo.last_used_unix;
            }
        }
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
        let legacy_step = self.legacy_step;
        let expired: Vec<_> = self
            .map
            .iter()
            .filter(|((owner, _), st)| {
                (st.step_version == STEP_VERSION_LEGACY && !legacy_step)
                    || st.retired(now)
                    || st.last_used_unix <= cutoff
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
        let rec = JournalRecord::upsert(composite_key(owner, chain_id), state);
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
        Ok(JournalTicket { journal: self.journal.clone(), seq, undo: None })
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
        let truncated = self.truncate_journal();
        crate::persist_health::note(&self.journal_path, &truncated);
        truncated?;
        self.journal_len = 0;
        file.repair_len = None;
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
        journal_options().open(&self.journal_path)?;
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
    /// Step version unknown, or 0 while the legacy step is switched off.
    BadVersion,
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
        step_version: state.step_version,
        retire_at_unix: state.retire_at_unix,
    }
}

/// Decode a `(composite, StoredEntry)` back to a map key + `ChainState`.
/// Returns `None` on any malformed field so the caller skips that entry
/// rather than failing the whole load. Shared by snapshot purge + journal
/// replay so both decode identically.
fn decode_key(composite: &str) -> Option<(Vec<u8>, [u8; CHAIN_ID_LEN])> {
    // `<peer hex>:<device>:<chain hex>` (version 2) or the older
    // `<peer hex>:<chain hex>` (device 1).
    let (owner_str, chain_hex) = composite.rsplit_once(':')?;
    let peer = devices::key_from_string(owner_str)?;
    let chain_id_vec = encrypted_file::hex_decode(chain_hex)?;
    if chain_id_vec.len() != CHAIN_ID_LEN {
        return None;
    }
    let mut chain_id = [0u8; CHAIN_ID_LEN];
    chain_id.copy_from_slice(&chain_id_vec);
    Some((peer, chain_id))
}

fn decode_entry(
    composite: &str,
    entry: &StoredEntry,
) -> Option<((Vec<u8>, [u8; CHAIN_ID_LEN]), ChainState)> {
    let (peer, chain_id) = decode_key(composite)?;
    let root_vec = encrypted_file::hex_decode(&entry.root_hex)?;
    let last_val_vec = encrypted_file::hex_decode(&entry.last_value_hex)?;
    if root_vec.len() != CHAIN_VALUE_LEN || last_val_vec.len() != CHAIN_VALUE_LEN {
        return None;
    }
    if entry.step_version > STEP_VERSION_TAGGED {
        return None;
    }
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
            step_version: entry.step_version,
            retire_at_unix: entry.retire_at_unix,
            catchup: Bucket::full(CATCHUP_CHAIN_BURST * CATCHUP_CHAIN_REFILL_SECS),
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

/// What `replay_journal` found.
struct Replay {
    /// Records read.
    applied: u64,
    /// A record without a device id: written by an older relay.
    legacy: bool,
    /// Bytes after it: a torn or damaged record and all that follows.
    damaged_bytes: u64,
}

/// Replay the append-only journal over `map`. Each `[u32 len][ciphertext]`
/// record is decrypted, decoded, and applied monotonically. A truncated or
/// undecryptable record (typically a crash mid-append, before the advance
/// was fsync'd and thus before the caller ever saw `Accepted`) ends replay;
/// the caller then compacts, which discards the rest of the file. Stale-by-TTL records are skipped but still
/// counted, so a startup compaction reclaims them.
fn replay_journal(
    path: &Path,
    key: &[u8; encrypted_file::KEY_LEN],
    max_age: Duration,
    map: &mut HashMap<(Vec<u8>, [u8; CHAIN_ID_LEN]), ChainState>,
) -> io::Result<Replay> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(Replay { applied: 0, legacy: false, damaged_bytes: 0 });
        }
        Err(e) => return Err(e),
    };
    let now = encrypted_file::unix_now();
    let cutoff = now.saturating_sub(max_age.as_secs());
    let mut applied = 0u64;
    let mut saw_legacy = false;
    let mut off = 0usize;
    let mut whole = 0usize;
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
        whole = off;
        if rec.key.matches(':').count() == 1 {
            saw_legacy = true;
        }
        let entry = match rec.entry {
            Some(entry) if !rec.removed => entry,
            _ => {
                // A tombstone. Applied whatever its age and without a
                // monotonic check: the entry must not come back from the
                // snapshot or from a record earlier in the journal.
                if let Some(k) = decode_key(&rec.key) {
                    map.remove(&k);
                }
                continue;
            }
        };
        if entry.last_used_unix <= cutoff {
            continue;
        }
        if let Some((k, state)) = decode_entry(&rec.key, &entry) {
            apply_monotonic(map, k, state);
        }
    }
    Ok(Replay {
        applied,
        legacy: saw_legacy,
        damaged_bytes: (bytes.len() - whole) as u64,
    })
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
            step_version: 0,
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
            step_version: 0,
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
            step_version: 0,
        };
        assert_eq!(store.register(reg).unwrap(), RegisterOutcome::BadLength);
    }

    #[test]
    fn chain_length_bound_is_32768_exactly() {
        assert_eq!(MAX_CHAIN_LENGTH, 32_768);
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let reg = |chain: u8, length: u32| ChainRegistration {
            peer_id: [0x21; 33],
            chain_id: [chain; 16],
            root: [0x42; 32],
            length,
            step_version: 0,
        };
        assert_eq!(store.register(reg(1, 32_768)).unwrap(), RegisterOutcome::Registered);
        assert_eq!(store.register(reg(2, 32_769)).unwrap(), RegisterOutcome::BadLength);
        // The former bound and the widest value a frame can carry.
        assert_eq!(store.register(reg(3, 1 << 20)).unwrap(), RegisterOutcome::BadLength);
        assert_eq!(store.register(reg(4, u32::MAX)).unwrap(), RegisterOutcome::BadLength);
        assert_eq!(store.register(reg(5, 0)).unwrap(), RegisterOutcome::BadLength);
        assert_eq!(store.len(), 1);
    }

    /// The shared chain vectors (length 4, seed 0x02 * 32): the registered root
    /// and the tokens 1 to 3 as the apps derive them.
    #[test]
    fn shared_chain_vectors_validate() {
        let h = |s: &str| -> [u8; 32] {
            encrypted_file::hex_decode(s).unwrap().try_into().unwrap()
        };
        let root = h("0466487c25991152c269ddf42e22607eacc2f13b79b546fac3b7e67b229a94f4");
        let tokens = [
            h("6ee97c59e9a9342b85bcde6de38e28afdd5f92ef11bba56754974801041edda8"),
            h("eef5f19936101f46ad1a9f4284c370b4e0989119354dc8349a11e4e8f05f9e73"),
            h("e4d60b4531b114100aab5f9907d1718c613e603482a15bee8ccda17e5c9bb3ea"),
        ];
        let (derived_root, positions) = fresh_chain([0x02; 32], 4);
        assert_eq!(derived_root, root);
        assert_eq!(positions[4 - 4], [0x02; 32]);

        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let reg = ChainRegistration { peer_id: [0x31; 33], chain_id: [0x01; 16], root, length: 4, step_version: 0 };
        assert_eq!(store.register(reg).unwrap(), RegisterOutcome::Registered);
        for (i, token) in tokens.iter().enumerate() {
            assert_eq!(
                store
                    .validate_for(&reg.peer_id, 1, &reg.chain_id, i as u32 + 1, token)
                    .unwrap(),
                ValidateOutcome::Accepted,
            );
        }
        // Token 4 is the seed itself.
        assert_eq!(
            store.validate_for(&reg.peer_id, 1, &reg.chain_id, 4, &[0x02; 32]).unwrap(),
            ValidateOutcome::Accepted,
        );
    }

    /// An entry stored before the bound was lowered (length above 32768) must
    /// still load and keep validating: the bound applies to registration only.
    #[test]
    fn stored_chain_above_the_bound_still_loads_and_validates() {
        let tmp = TempDir::new().unwrap();
        let seed = [0x6D; 32];
        let long = 40_000u32;
        let (root, positions) = fresh_chain(seed, long);
        let reg = ChainRegistration { peer_id: [0x51; 33], chain_id: [0x52; 16], root, length: long, step_version: 0 };
        {
            let mut store = make_store(tmp.path());
            assert_eq!(store.register(reg).unwrap(), RegisterOutcome::BadLength);
            // Plant the entry as an older relay would have stored it.
            let owner = devices::store_key(&reg.peer_id, 1);
            let state = ChainState {
                seq: 0,
                root,
                length: long,
                last_index: 0,
                last_value: root,
                registered_unix: encrypted_file::unix_now(),
                last_used_unix: encrypted_file::unix_now(),
                step_version: 0,
                retire_at_unix: None,
                catchup: Bucket::full(CATCHUP_CHAIN_BURST * CATCHUP_CHAIN_REFILL_SECS),
            };
            store.map.insert((owner, reg.chain_id), state);
            store.compact().unwrap();
        }
        let mut store = make_store(tmp.path());
        assert_eq!(store.len(), 1);
        let t1 = token_at(&positions, long, 1);
        assert_eq!(
            store.validate_for(&reg.peer_id, 1, &reg.chain_id, 1, &t1).unwrap(),
            ValidateOutcome::Accepted,
        );
        // Reloading again after the advance keeps the cursor.
        drop(store);
        let mut store = make_store(tmp.path());
        assert_eq!(
            store.validate_for(&reg.peer_id, 1, &reg.chain_id, 1, &t1).unwrap(),
            ValidateOutcome::OutOfRange,
        );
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
            step_version: 0,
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
                step_version: 0,
            })
            .unwrap();
        assert_eq!(
            store
                .register(ChainRegistration {
                    peer_id: peer,
                    chain_id,
                    root: root_b,
                    length: 8,
                    step_version: 0,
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
            step_version: 0,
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
            step_version: 0,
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
        // F-MEM-07 / F-RP-02: a jump of up to MAX_VALIDATE_STEPS is walked
        // freely; a larger one only against the catch-up budget (see
        // `catchup_tests`), so a single presentation cannot force a long walk
        // again and again.
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let length = 400u32; // > MAX_VALIDATE_STEPS, < MAX_CHAIN_LENGTH
        let (root, positions) = fresh_chain([0x5A; 32], length);
        let reg = ChainRegistration {
            peer_id: [0x10; 33],
            chain_id: [0x20; 16],
            root,
            length,
            step_version: 0,
        };
        store.register(reg).unwrap();

        // A jump of exactly MAX_VALIDATE_STEPS is within the plain bound, and
        // as many as one likes in a row (each is a new walk of 64 hashes at
        // most) never touch the catch-up budget.
        for k in 1..=5u32 {
            let at = k * MAX_VALIDATE_STEPS;
            let t = token_at(&positions, length, at);
            assert_eq!(
                store.validate(&reg.peer_id, &reg.chain_id, at, &t).unwrap(),
                ValidateOutcome::Accepted,
                "jump {k}",
            );
        }
        // One step more than the plain bound is a catch-up.
        let over = 5 * MAX_VALIDATE_STEPS + MAX_VALIDATE_STEPS + 1;
        let t_over = token_at(&positions, length, over);
        assert_eq!(
            store.validate(&reg.peer_id, &reg.chain_id, over, &t_over).unwrap(),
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
            step_version: 0,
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
            step_version: 0,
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
        ChainRegistration { peer_id: [0x88; 33], chain_id: [chain; 16], root, length: 16, step_version: 0 }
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
                let (out, t) = store.register_for_queued(reg, 1, Tier::Established, encrypted_file::unix_now()).unwrap();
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
            let (_, t) = store.register_for_queued(reg, 1, Tier::Established, encrypted_file::unix_now()).unwrap();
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

    /// A journal of three accepted tokens, and the length after each record.
    fn journal_with_three_tokens(dir: &Path) -> (ChainRegistration, Vec<[u8; 32]>, Vec<u64>) {
        let (root, positions) = fresh_chain([0x51; 32], 16);
        let reg = reg_of(0x51, root);
        let mut store = make_store(dir);
        store.register(reg).unwrap();
        let path = dir.join(JOURNAL_FILE_NAME);
        let mut lens = vec![fs::metadata(&path).unwrap().len()];
        for i in 1..=3 {
            assert_eq!(store.validate(&reg.peer_id, &reg.chain_id, i, &token_at(&positions, 16, i)).unwrap(), ValidateOutcome::Accepted);
            lens.push(fs::metadata(&path).unwrap().len());
        }
        (reg, positions, lens)
    }

    /// The cursor stands at `index`: the token there is spent, the next is good.
    fn assert_cursor(store: &mut ChainValidatorStore, reg: &ChainRegistration, positions: &[[u8; 32]], index: u32) {
        assert_eq!(
            store.validate(&reg.peer_id, &reg.chain_id, index, &token_at(positions, 16, index)).unwrap(),
            ValidateOutcome::OutOfRange,
        );
        assert_eq!(
            store.validate(&reg.peer_id, &reg.chain_id, index + 1, &token_at(positions, 16, index + 1)).unwrap(),
            ValidateOutcome::Accepted,
        );
    }

    #[test]
    fn a_torn_first_record_does_not_hide_what_is_written_later() {
        let tmp = TempDir::new().unwrap();
        let (root, positions) = fresh_chain([0x61; 32], 16);
        let reg = reg_of(0x61, root);
        make_store(tmp.path()).register(reg).unwrap();
        drop(make_store(tmp.path())); // compacted: the journal is empty
        // Half a record, as a full disk leaves it.
        fs::write(tmp.path().join(JOURNAL_FILE_NAME), [0, 0, 0, 200, 1, 2, 3]).unwrap();
        {
            let mut store = make_store(tmp.path());
            assert_eq!(store.journal_damaged_bytes(), 7);
            assert_eq!(fs::metadata(tmp.path().join(JOURNAL_FILE_NAME)).unwrap().len(), 0);
            assert_eq!(store.validate(&reg.peer_id, &reg.chain_id, 1, &token_at(&positions, 16, 1)).unwrap(), ValidateOutcome::Accepted);
        }
        let mut again = make_store(tmp.path());
        assert_eq!(again.journal_damaged_bytes(), 0);
        assert_cursor(&mut again, &reg, &positions, 1);
    }

    #[test]
    fn damage_in_the_middle_keeps_what_stands_before_it() {
        let tmp = TempDir::new().unwrap();
        let (reg, positions, lens) = journal_with_three_tokens(tmp.path());
        let path = tmp.path().join(JOURNAL_FILE_NAME);
        let mut bytes = fs::read(&path).unwrap();
        bytes[lens[1] as usize + 20] ^= 1; // inside the record of the second token
        fs::write(&path, &bytes).unwrap();
        let mut store = make_store(tmp.path());
        assert_eq!(store.journal_damaged_bytes(), bytes.len() as u64 - lens[1]);
        assert_cursor(&mut store, &reg, &positions, 1);
    }

    #[test]
    fn a_tombstone_cut_off_at_the_end_leaves_the_records_before_it() {
        let tmp = TempDir::new().unwrap();
        let (reg, positions, _) = journal_with_three_tokens(tmp.path());
        let path = tmp.path().join(JOURNAL_FILE_NAME);
        let before = fs::read(&path).unwrap().len();
        {
            // Write the tombstone behind the three records without compacting.
            let journal = Journal::new(path.clone());
            let key = encrypted_file::load_or_create_key(&tmp.path().join(KEY_FILE_NAME), "chain-validator").unwrap();
            let rec = JournalRecord::tombstone(composite_key(&devices::store_key(&reg.peer_id, 1), &reg.chain_id));
            let ct = encrypted_file::encrypt_with_aad(&key, &serde_json::to_vec(&rec).unwrap(), JOURNAL_AAD).unwrap();
            let mut framed = (ct.len() as u32).to_be_bytes().to_vec();
            framed.extend_from_slice(&ct);
            let seq = journal.enqueue(&framed);
            journal.wait_durable(seq).unwrap();
        }
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, &bytes[..bytes.len() - 5]).unwrap();
        let mut store = make_store(tmp.path());
        assert_eq!(store.journal_damaged_bytes(), (bytes.len() - 5 - before) as u64);
        assert_cursor(&mut store, &reg, &positions, 3);
    }

    #[test]
    fn a_token_whose_record_cannot_be_written_stays_usable() {
        let tmp = TempDir::new().unwrap();
        let (root, positions) = fresh_chain([0x71; 32], 16);
        let reg = reg_of(0x71, root);
        let mut store = make_store(tmp.path());
        store.register(reg).unwrap();
        let good = lock(&store.journal.file).path.clone();
        lock(&store.journal.file).path = tmp.path().join("missing-dir").join("journal");
        let token = token_at(&positions, 16, 1);
        assert!(store.validate_for(&reg.peer_id, 1, &reg.chain_id, 1, &token).is_err());
        // A repeated registration is not done either while its record waits.
        let (root2, _) = fresh_chain([0x72; 32], 16);
        let second = reg_of(0x72, root2);
        assert!(store.register(second).is_err());
        assert!(store.register(second).is_err(), "a retry must not report a registration that is not on disk");
        lock(&store.journal.file).path = good;
        assert_eq!(store.register(second).unwrap(), RegisterOutcome::AlreadyRegistered);
        assert_eq!(store.validate_for(&reg.peer_id, 1, &reg.chain_id, 1, &token).unwrap(), ValidateOutcome::Accepted);
        drop(store);
        let mut again = make_store(tmp.path());
        assert_eq!(again.len(), 2);
        assert_cursor(&mut again, &reg, &positions, 1);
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
            step_version: 0,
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
            step_version: 0,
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
            step_version: 0,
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
            let ry = ChainRegistration { peer_id: peer, chain_id: [0xB2; 16], root: py[16], length: 16, step_version: 0 };
            assert_eq!(store.register_for(ry, 1, Tier::Established, encrypted_file::unix_now()).unwrap(), RegisterOutcome::AlreadyRegistered);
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
        let reg = ChainRegistration { peer_id: peer, chain_id: [0xC0; 16], root, length: 16, step_version: 0 };
        // The same chain id can exist for two devices, independently.
        assert_eq!(store.register_for(reg, 1, Tier::Established, encrypted_file::unix_now()).unwrap(), RegisterOutcome::Registered);
        assert_eq!(store.register_for(reg, 2, Tier::Established, encrypted_file::unix_now()).unwrap(), RegisterOutcome::Registered);
        assert_eq!(store.register_for(reg, 2, Tier::Established, encrypted_file::unix_now()).unwrap(), RegisterOutcome::AlreadyRegistered);
        let t1 = token_at(&positions, 16, 1);
        assert_eq!(store.validate_for(&peer, 1, &[0xC0; 16], 1, &t1).unwrap(), ValidateOutcome::Accepted);
        // Device 2's cursor did not move with device 1's.
        assert_eq!(store.validate_for(&peer, 2, &[0xC0; 16], 1, &t1).unwrap(), ValidateOutcome::Accepted);
        assert_eq!(store.validate_for(&peer, 3, &[0xC0; 16], 1, &t1).unwrap(), ValidateOutcome::UnknownChain);
        // Device ids outside 1..=5 cannot register.
        assert_eq!(store.register_for(reg, 0, Tier::Established, encrypted_file::unix_now()).unwrap(), RegisterOutcome::BadDevice);
        assert_eq!(store.register_for(reg, 6, Tier::Established, encrypted_file::unix_now()).unwrap(), RegisterOutcome::BadDevice);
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
        ChainRegistration { peer_id: owner_id(owner), chain_id: [chain; 16], root, length: 8, step_version: 0 }
    }

    fn put(store: &mut ChainValidatorStore, owner: u8, chain: u8, tier: Tier) {
        let out = store.register_for(chain_reg(owner, chain), 1, tier, encrypted_file::unix_now()).unwrap();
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
        assert_eq!(store.register_for(honest, 1, Tier::New, encrypted_file::unix_now()).unwrap(), RegisterOutcome::Registered);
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
            let reg = ChainRegistration { peer_id: peer, chain_id: [1; 16], root, length: 8, step_version: 0 };
            store.register_for(reg, 1, Tier::New, encrypted_file::unix_now()).unwrap();
        }
        assert_eq!(store.len(), 1_000);
        let started = std::time::Instant::now();
        for i in 0..40u32 {
            let mut peer = [0xEE; 33];
            peer[..4].copy_from_slice(&i.to_be_bytes());
            let reg = ChainRegistration { peer_id: peer, chain_id: [2; 16], root, length: 8, step_version: 0 };
            assert_eq!(store.register_for(reg, 1, Tier::New, encrypted_file::unix_now()).unwrap(), RegisterOutcome::Registered);
        }
        assert!(started.elapsed() < Duration::from_secs(20), "took {:?}", started.elapsed());
        assert!(store.len() <= 1_000);
        check_index(&store);
    }

    // ---- a full owner gives way, deregistration, tombstones ----

    const NOW: u64 = 1_800_000_000;

    /// A registration of `chain` (two bytes make the id) for owner `owner`,
    /// all on the chain of one seed.
    fn reg_n(owner: u8, chain: u16) -> ChainRegistration {
        let (root, _) = fresh_chain([1; 32], 8);
        let mut chain_id = [0u8; 16];
        chain_id[..2].copy_from_slice(&chain.to_be_bytes());
        ChainRegistration { peer_id: owner_id(owner), chain_id, root, length: 8, step_version: 0 }
    }

    fn cid(chain: u16) -> [u8; 16] {
        reg_n(0, chain).chain_id
    }

    fn has(store: &ChainValidatorStore, owner: u8, chain: u16) -> bool {
        store.map.contains_key(&(devices::store_key(&owner_id(owner), 1), cid(chain)))
    }

    fn put_at(store: &mut ChainValidatorStore, owner: u8, chain: u16, now: u64) {
        let (out, ticket) = store.register_for_queued(reg_n(owner, chain), 1, Tier::Established, now).unwrap();
        assert_eq!(out, RegisterOutcome::Registered, "owner {owner} chain {chain}");
        ticket.unwrap().wait().unwrap();
    }

    fn small_bound(dir: &Path, bound: usize) -> ChainValidatorStore {
        let limits = Limits { max_total: 1_000, new_per_owner: bound, established_per_owner: bound };
        ChainValidatorStore::load_or_create_with(dir, Duration::from_secs(86_400 * 365 * 100), limits).unwrap()
    }

    fn token(chain_positions: &[[u8; 32]], idx: u32) -> [u8; 32] {
        token_at(chain_positions, 8, idx)
    }

    #[test]
    fn an_established_owner_holds_2048_chains_and_gives_way_instead_of_being_refused() {
        assert_eq!(ESTABLISHED_CHAINS_PER_OWNER, 2048);
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let mut last = None;
        for n in 0..2100u16 {
            let (out, ticket) = store.register_for_queued(reg_n(1, n), 1, Tier::Established, NOW).unwrap();
            assert_eq!(out, RegisterOutcome::Registered, "chain {n} is never refused");
            last = ticket;
        }
        last.unwrap().wait().unwrap();
        let owner = devices::store_key(&owner_id(1), 1);
        assert_eq!(store.owners[&owner].chains.len(), 2048);
        assert_eq!(store.len(), 2048);
        assert_eq!(store.evicted(), 52);
        // The longest unused went, the newest are there.
        assert!(!has(&store, 1, 0) && !has(&store, 1, 51));
        assert!(has(&store, 1, 52) && has(&store, 1, 2099));
        check_index(&store);
    }

    #[test]
    fn a_new_identity_keeps_its_smaller_bound_beside_the_larger_one() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        for n in 0..100u16 {
            store.register_for_queued(reg_n(1, n), 1, Tier::New, NOW).unwrap();
        }
        assert_eq!(store.owners[&devices::store_key(&owner_id(1), 1)].chains.len(), NEW_CHAINS_PER_OWNER);
        assert!(has(&store, 1, 99) && !has(&store, 1, 0));
    }

    #[test]
    fn a_chain_in_use_is_kept_while_a_full_owner_gives_way() {
        let tmp = TempDir::new().unwrap();
        let mut store = small_bound(tmp.path(), 4);
        let (_, positions) = fresh_chain([1; 32], 8);
        for n in 0..4u16 {
            put_at(&mut store, 1, n, NOW);
        }
        let t = token(&positions, 1);
        assert_eq!(store.validate(&owner_id(1), &cid(0), 1, &t).unwrap(), ValidateOutcome::Accepted);
        put_at(&mut store, 1, 4, NOW);
        assert!(has(&store, 1, 0), "the chain a contact uses stays");
        assert!(!has(&store, 1, 1), "the oldest unused one goes");
        check_index(&store);
    }

    #[test]
    fn retired_chains_give_way_first_the_soonest_ending_before_the_others() {
        let tmp = TempDir::new().unwrap();
        let mut store = small_bound(tmp.path(), 5);
        for n in 0..5u16 {
            put_at(&mut store, 1, n, NOW);
        }
        // Chain 3 ends later than chain 2, though it was retired first.
        assert!(store.deregister_for(&owner_id(1), 1, &cid(3), DEREGISTER_RETIRE, NOW + 100).unwrap());
        assert!(store.deregister_for(&owner_id(1), 1, &cid(2), DEREGISTER_RETIRE, NOW).unwrap());
        put_at(&mut store, 1, 5, NOW);
        assert!(!has(&store, 1, 2), "the soonest to end goes first");
        assert!(has(&store, 1, 0) && has(&store, 1, 3));
        put_at(&mut store, 1, 6, NOW);
        assert!(!has(&store, 1, 3), "then the next retired one, before any live chain");
        assert!(has(&store, 1, 0) && has(&store, 1, 1) && has(&store, 1, 4));
        put_at(&mut store, 1, 7, NOW);
        assert!(!has(&store, 1, 0), "only then the oldest unused of the live ones");
        check_index(&store);
    }

    #[test]
    fn an_eviction_and_the_new_chain_go_down_in_one_journal_write() {
        let tmp = TempDir::new().unwrap();
        let mut store = small_bound(tmp.path(), 2);
        put_at(&mut store, 1, 0, NOW);
        put_at(&mut store, 1, 1, NOW);
        let before = store.journal_len;
        put_at(&mut store, 1, 2, NOW);
        assert_eq!(store.journal_len, before + 2, "a tombstone and the upsert");
        assert_eq!(store.journal.queue.lock().unwrap().last_seq, 3, "three writes in all, none for the tombstone alone");
    }

    #[test]
    fn deregister_mode_zero_removes_at_once_and_is_idempotent() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let (_, positions) = fresh_chain([1; 32], 8);
        put_at(&mut store, 1, 7, NOW);
        assert!(store.deregister_for(&owner_id(1), 1, &cid(7), DEREGISTER_REMOVE, NOW).unwrap());
        assert!(!has(&store, 1, 7));
        assert!(!store.has_owner(&devices::store_key(&owner_id(1), 1)));
        let t = token(&positions, 1);
        assert_eq!(store.validate(&owner_id(1), &cid(7), 1, &t).unwrap(), ValidateOutcome::UnknownChain);
        assert!(!store.deregister_for(&owner_id(1), 1, &cid(7), DEREGISTER_REMOVE, NOW).unwrap(), "again: nothing to do");
        check_index(&store);
    }

    #[test]
    fn deregister_touches_only_chains_of_its_own_owner_and_device() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        put_at(&mut store, 1, 7, NOW);
        // Another identity, another device of the same identity, a chain
        // nobody has, and a mode that does not exist.
        assert!(!store.deregister_for(&owner_id(2), 1, &cid(7), DEREGISTER_REMOVE, NOW).unwrap());
        assert!(!store.deregister_for(&owner_id(1), 2, &cid(7), DEREGISTER_REMOVE, NOW).unwrap());
        assert!(!store.deregister_for(&owner_id(1), 0, &cid(7), DEREGISTER_REMOVE, NOW).unwrap());
        assert!(!store.deregister_for(&owner_id(1), 1, &cid(8), DEREGISTER_REMOVE, NOW).unwrap());
        assert!(!store.deregister_for(&owner_id(1), 1, &cid(7), 2, NOW).unwrap());
        assert!(!store.deregister_for(&owner_id(1), 1, &cid(7), 255, NOW).unwrap());
        assert!(has(&store, 1, 7));
        assert!(store.map.values().all(|st| st.retire_at_unix.is_none()));
    }

    #[test]
    fn deregister_mode_one_lets_the_chain_run_out_after_the_grace_period() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let (_, positions) = fresh_chain([1; 32], 8);
        put_at(&mut store, 1, 7, NOW);
        assert!(store.deregister_for(&owner_id(1), 1, &cid(7), DEREGISTER_RETIRE, NOW).unwrap());
        assert_eq!(CHAIN_RETIRE_GRACE, 604_800);
        let end = NOW + CHAIN_RETIRE_GRACE;
        // Repeating it later does not extend the end, and says nothing changed.
        assert!(!store.deregister_for(&owner_id(1), 1, &cid(7), DEREGISTER_RETIRE, NOW + 1000).unwrap());
        let key = (devices::store_key(&owner_id(1), 1), cid(7));
        assert_eq!(store.map[&key].retire_at_unix, Some(end));
        // Valid to the last second of the grace period, gone from then on.
        let (out, _) = store.validate_at_queued(&owner_id(1), 1, &cid(7), 1, &token(&positions, 1), end - 1).unwrap();
        assert_eq!(out, ValidateOutcome::Accepted);
        let (out, _) = store.validate_at_queued(&owner_id(1), 1, &cid(7), 2, &token(&positions, 2), end).unwrap();
        assert_eq!(out, ValidateOutcome::UnknownChain);
    }

    #[test]
    fn a_retired_chain_that_has_run_out_is_dropped_by_the_gc() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        let now = encrypted_file::unix_now();
        put_at(&mut store, 1, 7, now);
        put_at(&mut store, 1, 8, now);
        // Retired so long ago that the grace period is over.
        assert!(store.deregister_for(&owner_id(1), 1, &cid(7), DEREGISTER_RETIRE, now - CHAIN_RETIRE_GRACE - 10).unwrap());
        assert_eq!(store.gc_expired(Duration::from_secs(90 * 86_400)).unwrap(), 1);
        assert!(!has(&store, 1, 7) && has(&store, 1, 8));
        check_index(&store);
    }

    #[test]
    fn a_registration_replaces_a_chain_that_has_run_out() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        put_at(&mut store, 1, 7, NOW);
        assert!(store.deregister_for(&owner_id(1), 1, &cid(7), DEREGISTER_RETIRE, NOW).unwrap());
        let later = NOW + CHAIN_RETIRE_GRACE + 1;
        // Same id, another root: no conflict with a chain that no longer exists.
        let mut again = reg_n(1, 7);
        again.root = [9; 32];
        assert_eq!(store.register_for(again, 1, Tier::Established, later).unwrap(), RegisterOutcome::Registered);
        let key = (devices::store_key(&owner_id(1), 1), cid(7));
        assert_eq!(store.map[&key].root, [9; 32]);
        assert_eq!(store.map[&key].retire_at_unix, None);
        // While the grace period runs, the old registration still stands.
        let mut other = reg_n(1, 8);
        put_at(&mut store, 1, 8, NOW);
        assert!(store.deregister_for(&owner_id(1), 1, &cid(8), DEREGISTER_RETIRE, NOW).unwrap());
        other.root = [8; 32];
        assert_eq!(store.register_for(other, 1, Tier::Established, NOW + 5).unwrap(), RegisterOutcome::Conflict);
        check_index(&store);
    }

    #[test]
    fn a_deregistration_survives_a_restart_and_a_compaction() {
        let tmp = TempDir::new().unwrap();
        {
            let mut store = make_store(tmp.path());
            let now = encrypted_file::unix_now();
            put_at(&mut store, 1, 1, now);
            put_at(&mut store, 1, 2, now);
            put_at(&mut store, 1, 3, now);
            assert!(store.deregister_for(&owner_id(1), 1, &cid(1), DEREGISTER_REMOVE, now).unwrap());
            assert!(store.deregister_for(&owner_id(1), 1, &cid(2), DEREGISTER_RETIRE, now).unwrap());
        }
        // Replayed from the journal alone.
        let mut store = make_store(tmp.path());
        assert!(!has(&store, 1, 1), "the tombstone beats the upsert before it");
        assert!(has(&store, 1, 2) && has(&store, 1, 3));
        let key = (devices::store_key(&owner_id(1), 1), cid(2));
        assert!(store.map[&key].retire_at_unix.is_some(), "the end time is kept");
        // A chain registered again after its tombstone is there.
        put_at(&mut store, 1, 1, encrypted_file::unix_now());
        drop(store);
        let store = make_store(tmp.path());
        assert!(has(&store, 1, 1));
        // And the snapshot, after the compaction the load did, keeps all of it.
        drop(store);
        let mut store = make_store(tmp.path());
        assert!(store.deregister_for(&owner_id(1), 1, &cid(3), DEREGISTER_REMOVE, encrypted_file::unix_now()).unwrap());
        store.compact().unwrap();
        drop(store);
        let store = make_store(tmp.path());
        assert!(!has(&store, 1, 3) && has(&store, 1, 1) && has(&store, 1, 2));
        check_index(&store);
    }

    /// Append `json` as one encrypted journal record to the journal in `dir`.
    fn append_raw_record(dir: &Path, key: &[u8; encrypted_file::KEY_LEN], json: &str) {
        let ct = encrypted_file::encrypt_with_aad(key, json.as_bytes(), JOURNAL_AAD).unwrap();
        let mut framed = (ct.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&ct);
        let path = dir.join(JOURNAL_FILE_NAME);
        let mut old = fs::read(&path).unwrap_or_default();
        old.extend_from_slice(&framed);
        fs::write(path, old).unwrap();
    }

    #[test]
    fn a_journal_from_before_tombstones_and_end_times_still_reads() {
        let tmp = TempDir::new().unwrap();
        let key = make_store(tmp.path()).key;
        let owner = devices::store_key(&owner_id(1), 1);
        let (root, _) = fresh_chain([1; 32], 8);
        let entry = |last_used: u64| {
            format!(
                r#"{{"root_hex":"{}","length":8,"last_index":0,"last_value_hex":"{}","registered_unix":{last_used},"last_used_unix":{last_used}}}"#,
                encrypted_file::hex_encode(&root),
                encrypted_file::hex_encode(&root),
            )
        };
        let now = encrypted_file::unix_now();
        let k = |c: u16| composite_key(&owner, &cid(c));
        // No `removed`, no `retire_at_unix`, no `step_version`: an old upsert.
        append_raw_record(tmp.path(), &key, &format!(r#"{{"key":"{}","entry":{}}}"#, k(1), entry(now)));
        append_raw_record(tmp.path(), &key, &format!(r#"{{"key":"{}","entry":{}}}"#, k(2), entry(now)));
        // The earlier form of a tombstone: the entry with `removed`.
        append_raw_record(tmp.path(), &key, &format!(r#"{{"key":"{}","entry":{},"removed":true}}"#, k(2), entry(now)));
        // The present form: no entry at all.
        append_raw_record(tmp.path(), &key, &format!(r#"{{"key":"{}","entry":{}}}"#, k(3), entry(now)));
        append_raw_record(tmp.path(), &key, &format!(r#"{{"key":"{}"}}"#, k(3)));
        let store = make_store(tmp.path());
        assert!(has(&store, 1, 1), "an old upsert reads as before");
        assert!(!has(&store, 1, 2), "an old tombstone still deletes");
        assert!(!has(&store, 1, 3), "a tombstone without entry deletes");
        let st = &store.map[&(owner, cid(1))];
        assert_eq!((st.step_version, st.retire_at_unix), (0, None));
        check_index(&store);
    }

    #[test]
    fn a_deregistration_at_the_default_size_is_quick() {
        let tmp = TempDir::new().unwrap();
        let mut store = make_store(tmp.path());
        for n in 0..2048u16 {
            store.register_for_queued(reg_n(1, n), 1, Tier::Established, NOW).unwrap();
        }
        let started = std::time::Instant::now();
        for n in 0..200u16 {
            store.deregister_for_queued(&owner_id(1), 1, &cid(n), DEREGISTER_REMOVE, NOW).unwrap();
            store.register_for_queued(reg_n(1, 3000 + n), 1, Tier::Established, NOW).unwrap();
        }
        assert!(started.elapsed() < Duration::from_secs(20), "took {:?}", started.elapsed());
        assert_eq!(store.len(), 2048);
        check_index(&store);
    }
}

#[cfg(test)]
mod step_version_tests {
    use super::*;
    use tempfile::TempDir;

    const SEED: [u8; 32] = [0x02; 32];
    const ID: [u8; 16] = [0x01; 16];
    const PEER: [u8; 33] = [0x41; 33];

    fn hex(b: &[u8]) -> String {
        encrypted_file::hex_encode(b)
    }

    /// Positions 0..=length of the chain from `SEED`: `positions[length - i]`
    /// is the token value for sender index `i`.
    fn positions(version: u8, length: u32) -> Vec<[u8; 32]> {
        let mut out = vec![SEED];
        for _ in 0..length {
            out.push(chain_step(version, out.last().unwrap()));
        }
        out
    }

    fn reg(version: u8, root: [u8; 32]) -> ChainRegistration {
        ChainRegistration { peer_id: PEER, chain_id: ID, root, length: 4, step_version: version }
    }

    fn open(dir: &Path) -> ChainValidatorStore {
        ChainValidatorStore::load_or_create(dir, Duration::from_secs(86_400)).unwrap()
    }

    #[test]
    fn step_vectors_of_both_versions() {
        assert_eq!(CHAIN_STEP_TAG_V1.len(), 21);
        let zero = [0u8; 32];
        assert_eq!(hex(&chain_step(0, &zero)), "2ada83c1819a5372dae1238fc1ded123c8104fdaa15862aaee69428a1820fcda");
        assert_eq!(hex(&chain_step(1, &zero)), "111a05c8d222b6daaf0136b2824e7b4e63b82583bd1e588788e748b695333574");
        let p0 = positions(0, 4);
        let p1 = positions(1, 4);
        assert_eq!(hex(&p0[4]), "0466487c25991152c269ddf42e22607eacc2f13b79b546fac3b7e67b229a94f4");
        assert_eq!(hex(&p1[4]), "4f306c76f6e1cd7c6643234b55932b1d1331ab9de6942d553ccfe5a34e06a753");
        let t0 = ["6ee97c59e9a9342b85bcde6de38e28afdd5f92ef11bba56754974801041edda8", "eef5f19936101f46ad1a9f4284c370b4e0989119354dc8349a11e4e8f05f9e73", "e4d60b4531b114100aab5f9907d1718c613e603482a15bee8ccda17e5c9bb3ea"];
        let t1 = ["b634d0f27be8d90a8648b7be0278cd66060ffef81919338d1ee708566939f893", "a893980a82ce1ae146efc63e3c985445e4d49262763f281b71f4e6c8c2fad24c", "50c6f77da96dd7975356c862356292db410d4122af0f806a7839822f9d020598"];
        for i in 1..=3usize {
            assert_eq!(hex(&p0[4 - i]), t0[i - 1], "version 0 token {i}");
            assert_eq!(hex(&p1[4 - i]), t1[i - 1], "version 1 token {i}");
        }
        assert_eq!(p0[0], SEED);
        assert_eq!(p1[0], SEED);
    }

    #[test]
    fn each_version_validates_only_its_own_step() {
        let tmp = TempDir::new().unwrap();
        let mut store = open(tmp.path());
        let p1 = positions(1, 4);
        assert_eq!(store.register(reg(1, p1[4])).unwrap(), RegisterOutcome::Registered);
        // The version 0 token of the same seed is not on the version 1 chain.
        let p0 = positions(0, 4);
        assert_eq!(store.validate(&PEER, &ID, 1, &p0[3]).unwrap(), ValidateOutcome::BadChainValue);
        assert_eq!(store.validate(&PEER, &ID, 1, &p1[3]).unwrap(), ValidateOutcome::Accepted);
        assert_eq!(store.validate(&PEER, &ID, 3, &p1[1]).unwrap(), ValidateOutcome::Accepted);

        // And the other way round: a version 1 token against a version 0 root.
        let tmp0 = TempDir::new().unwrap();
        let mut store0 = open(tmp0.path());
        assert_eq!(store0.register(reg(0, p0[4])).unwrap(), RegisterOutcome::Registered);
        assert_eq!(store0.validate(&PEER, &ID, 1, &p1[3]).unwrap(), ValidateOutcome::BadChainValue);
        assert_eq!(store0.validate(&PEER, &ID, 1, &p0[3]).unwrap(), ValidateOutcome::Accepted);

        // A version 0 root registered as version 1 is a chain nobody can walk.
        let tmp_mixed = TempDir::new().unwrap();
        let mut mixed = open(tmp_mixed.path());
        assert_eq!(mixed.register(reg(1, p0[4])).unwrap(), RegisterOutcome::Registered);
        assert_eq!(mixed.validate(&PEER, &ID, 1, &p0[3]).unwrap(), ValidateOutcome::BadChainValue);
    }

    #[test]
    fn the_same_chain_id_with_another_version_conflicts() {
        let tmp = TempDir::new().unwrap();
        let mut store = open(tmp.path());
        let p0 = positions(0, 4);
        assert_eq!(store.register(reg(0, p0[4])).unwrap(), RegisterOutcome::Registered);
        assert_eq!(store.register(reg(0, p0[4])).unwrap(), RegisterOutcome::AlreadyRegistered);
        assert_eq!(store.register(reg(1, p0[4])).unwrap(), RegisterOutcome::Conflict);
    }

    #[test]
    fn unknown_versions_are_not_stored() {
        let tmp = TempDir::new().unwrap();
        let mut store = open(tmp.path());
        assert_eq!(store.register(reg(2, [9; 32])).unwrap(), RegisterOutcome::BadVersion);
        assert_eq!(store.register(reg(255, [9; 32])).unwrap(), RegisterOutcome::BadVersion);
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn the_version_survives_a_restart_in_journal_and_snapshot() {
        let tmp = TempDir::new().unwrap();
        let p1 = positions(1, 4);
        {
            let mut store = open(tmp.path());
            assert_eq!(store.register(reg(1, p1[4])).unwrap(), RegisterOutcome::Registered);
            assert_eq!(store.validate(&PEER, &ID, 1, &p1[3]).unwrap(), ValidateOutcome::Accepted);
        }
        // Journal only (no compaction yet), then the snapshot written by the
        // startup compaction: the entry must stay version 1 through both.
        for round in 0..2 {
            let mut store = open(tmp.path());
            assert_eq!(store.count_by_version(), (0, 1), "round {round}");
            let next = 2 + round as u32;
            let value = p1[(4 - next) as usize];
            assert_eq!(store.validate(&PEER, &ID, next, &value).unwrap(), ValidateOutcome::Accepted, "round {round}");
        }
    }

    #[test]
    fn a_stored_entry_without_the_field_reads_as_version_zero() {
        let json = r#"{"root_hex":"00","length":4,"last_index":0,"last_value_hex":"00","registered_unix":1,"last_used_unix":1}"#;
        let entry: StoredEntry = serde_json::from_str(json).unwrap();
        assert_eq!(entry.step_version, 0);
    }

    #[test]
    fn with_the_legacy_step_off_version_zero_is_gone() {
        let tmp = TempDir::new().unwrap();
        let (p0, p1) = (positions(0, 4), positions(1, 4));
        let id1 = [0x02; 16];
        {
            let mut store = open(tmp.path());
            assert_eq!(store.register(reg(0, p0[4])).unwrap(), RegisterOutcome::Registered);
            let mut r1 = reg(1, p1[4]);
            r1.chain_id = id1;
            assert_eq!(store.register(r1).unwrap(), RegisterOutcome::Registered);
            assert_eq!(store.count_by_version(), (1, 1));
        }
        let mut store = open(tmp.path());
        store.set_legacy_step(false);
        // Before the GC pass the entry exists but does not validate.
        assert_eq!(store.validate(&PEER, &ID, 1, &p0[3]).unwrap(), ValidateOutcome::UnknownChain);
        assert_eq!(store.validate(&PEER, &id1, 1, &p1[3]).unwrap(), ValidateOutcome::Accepted);
        // No new version 0 registration, whatever the chain id.
        let mut again = reg(0, p0[4]);
        again.chain_id = [0x03; 16];
        assert_eq!(store.register(again).unwrap(), RegisterOutcome::BadVersion);
        assert_eq!(store.gc_expired(Duration::from_secs(86_400)).unwrap(), 1);
        assert_eq!(store.count_by_version(), (0, 1));
        drop(store);
        // The removal is durable: the chain does not come back from the files.
        let store = open(tmp.path());
        assert_eq!(store.count_by_version(), (0, 1));
    }

    #[test]
    fn the_legacy_step_is_on_by_default() {
        let tmp = TempDir::new().unwrap();
        let mut store = open(tmp.path());
        let p0 = positions(0, 4);
        assert_eq!(store.register(reg(0, p0[4])).unwrap(), RegisterOutcome::Registered);
        assert_eq!(store.gc_expired(Duration::from_secs(86_400)).unwrap(), 0);
        assert_eq!(store.count_by_version(), (1, 0));
    }
}

/// Catching up counters that stand behind their sender's (the relay lost its
/// state or came back from an older backup), against two token buckets.
#[cfg(test)]
mod catchup_tests {
    use super::*;
    use tempfile::TempDir;

    const T0: u64 = 1_800_000_000;
    const PEER: [u8; 33] = [0x61; 33];

    /// Positions `0..=length` of a chain of the given step version.
    fn positions(seed: u8, version: u8, length: u32) -> Vec<[u8; 32]> {
        let mut out = vec![[seed; 32]];
        for _ in 0..length {
            out.push(chain_step(version, out.last().unwrap()));
        }
        out
    }

    fn token(positions: &[[u8; 32]], length: u32, i: u32) -> [u8; 32] {
        positions[(length - i) as usize]
    }

    fn reg_for(peer: [u8; 33], chain: u8, positions: &[[u8; 32]], version: u8) -> ChainRegistration {
        let length = positions.len() as u32 - 1;
        ChainRegistration { peer_id: peer, chain_id: [chain; 16], root: positions[length as usize], length, step_version: version }
    }

    fn open(dir: &Path) -> ChainValidatorStore {
        ChainValidatorStore::load_or_create(dir, Duration::from_secs(86_400 * 365 * 100)).unwrap()
    }

    fn register(store: &mut ChainValidatorStore, reg: ChainRegistration) {
        let (out, ticket) = store.register_for_queued(reg, 1, Tier::Established, T0).unwrap();
        assert_eq!(out, RegisterOutcome::Registered);
        ticket.unwrap().wait().unwrap();
    }

    /// Present token `i` at `now` and wait for the disk like the relay does.
    fn present(
        store: &mut ChainValidatorStore,
        peer: [u8; 33],
        chain: u8,
        positions: &[[u8; 32]],
        i: u32,
        now: u64,
    ) -> ValidateOutcome {
        let length = positions.len() as u32 - 1;
        let value = token(positions, length, i);
        let (out, ticket) = store.validate_at_queued(&peer, 1, &[chain; 16], i, &value, now).unwrap();
        if let Some(ticket) = ticket {
            ticket.wait().unwrap();
        }
        out
    }

    fn last_index(store: &ChainValidatorStore, peer: [u8; 33], chain: u8) -> u32 {
        store.map.get(&(devices::store_key(&peer, 1), [chain; 16])).unwrap().last_index
    }

    #[test]
    fn a_counter_that_fell_behind_catches_up_for_both_step_versions() {
        for version in [STEP_VERSION_LEGACY, STEP_VERSION_TAGGED] {
            let tmp = TempDir::new().unwrap();
            let mut store = open(tmp.path());
            let p = positions(0x11, version, 400);
            register(&mut store, reg_for(PEER, 1, &p, version));
            // The sender stands at 200, this relay at 0: the jump is far over
            // the plain bound.
            assert_eq!(present(&mut store, PEER, 1, &p, 201, T0), ValidateOutcome::Accepted, "version {version}");
            assert_eq!(last_index(&store, PEER, 1), 201);
            // The cursor is where the sender is: a repeat and anything below it
            // are what they always were.
            assert_eq!(present(&mut store, PEER, 1, &p, 201, T0), ValidateOutcome::OutOfRange);
            assert_eq!(present(&mut store, PEER, 1, &p, 100, T0), ValidateOutcome::OutOfRange);
            assert_eq!(present(&mut store, PEER, 1, &p, 1, T0), ValidateOutcome::OutOfRange);
            // And the sender goes on one step at a time.
            assert_eq!(present(&mut store, PEER, 1, &p, 202, T0), ValidateOutcome::Accepted);
        }
    }

    #[test]
    fn a_chain_registered_again_after_a_reset_takes_a_token_far_up_the_chain() {
        // A relay that lost its state sees the chain again from index 0; the
        // first token of the sender is far up (the sender stands at 5000 of
        // 16384). It goes through the chain's own bucket.
        let tmp = TempDir::new().unwrap();
        let mut store = open(tmp.path());
        let p = positions(0x12, STEP_VERSION_TAGGED, 16_384);
        register(&mut store, reg_for(PEER, 2, &p, STEP_VERSION_TAGGED));
        assert_eq!(present(&mut store, PEER, 2, &p, 5000, T0), ValidateOutcome::Accepted);
        assert_eq!(present(&mut store, PEER, 2, &p, 5001, T0), ValidateOutcome::Accepted);
        assert_eq!(last_index(&store, PEER, 2), 5001);
    }

    #[test]
    fn each_chain_catches_up_twice_and_earns_one_more_every_30_minutes() {
        let tmp = TempDir::new().unwrap();
        let mut store = open(tmp.path());
        let p = positions(0x13, STEP_VERSION_TAGGED, 1000);
        register(&mut store, reg_for(PEER, 3, &p, STEP_VERSION_TAGGED));
        assert_eq!(present(&mut store, PEER, 3, &p, 100, T0), ValidateOutcome::Accepted);
        assert_eq!(present(&mut store, PEER, 3, &p, 300, T0), ValidateOutcome::Accepted);
        // The third one finds the bucket empty: nothing is walked and nothing
        // moves.
        assert_eq!(present(&mut store, PEER, 3, &p, 500, T0 + 1), ValidateOutcome::Throttled);
        assert_eq!(last_index(&store, PEER, 3), 300);
        // A small step is no catch-up and still goes through at once.
        assert_eq!(present(&mut store, PEER, 3, &p, 301, T0 + 2), ValidateOutcome::Accepted);
        // Almost 30 minutes after the first use: still empty. The credit is
        // exact, to the second.
        assert_eq!(present(&mut store, PEER, 3, &p, 500, T0 + 1799), ValidateOutcome::Throttled);
        assert_eq!(present(&mut store, PEER, 3, &p, 500, T0 + 1800), ValidateOutcome::Accepted);
        assert_eq!(present(&mut store, PEER, 3, &p, 700, T0 + 1800), ValidateOutcome::Throttled);
        // A long quiet time earns no more than the two of the bucket.
        assert_eq!(present(&mut store, PEER, 3, &p, 700, T0 + 100_000), ValidateOutcome::Accepted);
        assert_eq!(present(&mut store, PEER, 3, &p, 900, T0 + 100_000), ValidateOutcome::Accepted);
        assert_eq!(last_index(&store, PEER, 3), 900);
    }

    #[test]
    fn the_whole_relay_catches_up_16_times_at_once_and_8_more_each_second() {
        let tmp = TempDir::new().unwrap();
        let mut store = open(tmp.path());
        let p = positions(0x14, STEP_VERSION_TAGGED, 300);
        // 17 owners, each with its own chain (the same values do no harm: the
        // key includes the owner).
        let peers: Vec<[u8; 33]> = (0..17u8).map(|n| [0x70 + n; 33]).collect();
        for peer in &peers {
            register(&mut store, reg_for(*peer, 4, &p, STEP_VERSION_TAGGED));
        }
        for peer in &peers[..16] {
            assert_eq!(present(&mut store, *peer, 4, &p, 200, T0), ValidateOutcome::Accepted);
        }
        assert_eq!(present(&mut store, peers[16], 4, &p, 200, T0), ValidateOutcome::Throttled);
        assert_eq!(last_index(&store, peers[16], 4), 0);
        // The refusal cost the 17th chain nothing of its own: one second
        // later the relay has earned 8 and this chain still has both of its.
        assert_eq!(present(&mut store, peers[16], 4, &p, 200, T0 + 1), ValidateOutcome::Accepted);
        // A chain that was already served has used one of its own, not both.
        // Eight fit in that second, one went to the 17th, so seven are left
        // (300 is more than 64 above 200: a catch-up again).
        for peer in &peers[..7] {
            assert_eq!(present(&mut store, *peer, 4, &p, 300, T0 + 1), ValidateOutcome::Accepted);
        }
        assert_eq!(present(&mut store, peers[7], 4, &p, 300, T0 + 1), ValidateOutcome::Throttled);
    }

    #[test]
    fn a_wrong_value_spends_the_budget_and_leaves_the_counter() {
        let tmp = TempDir::new().unwrap();
        let mut store = open(tmp.path());
        let p = positions(0x15, STEP_VERSION_LEGACY, 400);
        register(&mut store, reg_for(PEER, 5, &p, STEP_VERSION_LEGACY));
        let wrong = [0xEE; 32];
        for k in 0..2 {
            let (out, ticket) = store.validate_at_queued(&PEER, 1, &[5; 16], 100, &wrong, T0).unwrap();
            assert_eq!(out, ValidateOutcome::BadChainValue, "wrong value {k}");
            assert!(ticket.is_none());
        }
        assert_eq!(last_index(&store, PEER, 5), 0);
        // The right value has no budget left either: repeating a wrong one is
        // not free.
        assert_eq!(present(&mut store, PEER, 5, &p, 100, T0), ValidateOutcome::Throttled);
        // Small steps are untouched by all this.
        assert_eq!(present(&mut store, PEER, 5, &p, 1, T0), ValidateOutcome::Accepted);
    }

    #[test]
    fn counters_never_go_back_whatever_the_budget() {
        let tmp = TempDir::new().unwrap();
        let mut store = open(tmp.path());
        let p = positions(0x16, STEP_VERSION_TAGGED, 400);
        register(&mut store, reg_for(PEER, 6, &p, STEP_VERSION_TAGGED));
        assert_eq!(present(&mut store, PEER, 6, &p, 300, T0), ValidateOutcome::Accepted);
        for i in [299u32, 250, 100, 1] {
            assert_eq!(present(&mut store, PEER, 6, &p, i, T0 + 100_000), ValidateOutcome::OutOfRange, "index {i}");
        }
        assert_eq!(last_index(&store, PEER, 6), 300);
    }

    #[test]
    fn the_budget_is_in_memory_and_a_restart_hands_out_a_fresh_one() {
        let tmp = TempDir::new().unwrap();
        let p = positions(0x17, STEP_VERSION_TAGGED, 1000);
        {
            let mut store = open(tmp.path());
            register(&mut store, reg_for(PEER, 7, &p, STEP_VERSION_TAGGED));
            assert_eq!(present(&mut store, PEER, 7, &p, 100, T0), ValidateOutcome::Accepted);
            assert_eq!(present(&mut store, PEER, 7, &p, 300, T0), ValidateOutcome::Accepted);
            assert_eq!(present(&mut store, PEER, 7, &p, 500, T0), ValidateOutcome::Throttled);
        }
        let mut store = open(tmp.path());
        assert_eq!(last_index(&store, PEER, 7), 300);
        assert_eq!(present(&mut store, PEER, 7, &p, 500, T0), ValidateOutcome::Accepted);
    }

    #[test]
    fn jumps_past_the_limit_or_the_end_stay_refused_and_cost_no_budget() {
        // An entry an older relay stored with a length over today's limit.
        let tmp = TempDir::new().unwrap();
        let mut store = open(tmp.path());
        let length = 40_000u32;
        let p = positions(0x18, STEP_VERSION_LEGACY, length);
        let owner = devices::store_key(&PEER, 1);
        store.map.insert(
            (owner, [8; 16]),
            ChainState {
                seq: 0,
                root: p[length as usize],
                length,
                last_index: 0,
                last_value: p[length as usize],
                registered_unix: T0,
                last_used_unix: T0,
                step_version: STEP_VERSION_LEGACY,
                retire_at_unix: None,
                catchup: Bucket::full(CATCHUP_CHAIN_BURST * CATCHUP_CHAIN_REFILL_SECS),
            },
        );
        for i in [MAX_CHAIN_LENGTH + 1, 33_000, 39_999] {
            assert_eq!(present(&mut store, PEER, 8, &p, i, T0), ValidateOutcome::OutOfRange, "index {i}");
        }
        // Past the end is refused as always.
        let value = p[0];
        let (out, _) = store.validate_at_queued(&PEER, 1, &[8; 16], length + 1, &value, T0).unwrap();
        assert_eq!(out, ValidateOutcome::OutOfRange);
        // Three refusals did not use the budget: the largest allowed jump
        // still walks, and so does a second one.
        assert_eq!(present(&mut store, PEER, 8, &p, MAX_CHAIN_LENGTH, T0), ValidateOutcome::Accepted);
        assert_eq!(present(&mut store, PEER, 8, &p, MAX_CHAIN_LENGTH + 1_000, T0), ValidateOutcome::Accepted);
    }

    /// Not a bound on anything: prints how long the lock is held when the
    /// largest burst the buckets allow (16 catch-ups of the longest chain)
    /// arrives at once. Run with `-- --nocapture`. The threshold is generous
    /// because the test runs in an unoptimized build.
    #[test]
    fn sixteen_catch_ups_at_once_hold_the_lock_for_a_measured_time() {
        let tmp = TempDir::new().unwrap();
        let mut store = open(tmp.path());
        let p = positions(0x19, STEP_VERSION_TAGGED, MAX_CHAIN_LENGTH);
        let peers: Vec<[u8; 33]> = (0..16u8).map(|n| [0x90 + n; 33]).collect();
        for peer in &peers {
            register(&mut store, reg_for(*peer, 9, &p, STEP_VERSION_TAGGED));
        }
        let started = std::time::Instant::now();
        let mut tickets = Vec::new();
        for peer in &peers {
            let value = token(&p, MAX_CHAIN_LENGTH, MAX_CHAIN_LENGTH);
            let (out, ticket) = store.validate_at_queued(peer, 1, &[9; 16], MAX_CHAIN_LENGTH, &value, T0).unwrap();
            assert_eq!(out, ValidateOutcome::Accepted);
            tickets.push(ticket.unwrap());
        }
        let held = started.elapsed();
        for ticket in tickets {
            ticket.wait().unwrap();
        }
        println!("catch-up burst: 16 walks of {} steps took {:?} under the lock", MAX_CHAIN_LENGTH - 1, held);
        assert!(held < Duration::from_secs(10), "{held:?}");
    }
}
