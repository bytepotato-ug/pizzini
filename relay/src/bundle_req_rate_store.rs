//! Persistent per-(recipient, hour) BUNDLE_REQUEST acceptance counter.
//!
//! The relay enforces `BUNDLE_REQ_PER_RECIPIENT_PER_HOUR` accepted
//! `BUNDLE_REQUEST` frames per recipient per wall-clock hour. That cap
//! is the load-bearing flood control on a victim's first-contact
//! bundle channel — hashcash only gates the *cost* of one proof, not
//! how many valid proofs a Sybil swarm can land.
//!
//! Pre-this-module the counter lived in an in-memory
//! `HashMap<(PeerId, u64), u32>` that was rebuilt empty on every
//! process restart. Any benign relay bounce (deploy, crash, OOM,
//! `systemctl restart`) silently handed every recipient's hour bucket
//! a fresh full budget mid-hour, and a malicious operator could
//! nullify the cap entirely by restarting their own process. The
//! "8/hour, a swarm cannot drown a target" guarantee did not hold
//! across the most ordinary operational event.
//!
//! This module gives the counter persistence across restarts, with
//! the same shape as `push_token_store` / `pending_store`:
//!
//!   • Encryption at rest via the shared `encrypted_file` layer.
//!   • Atomic write on every increment (write-to-temp + rename).
//!     `BUNDLE_REQUEST` is a first-contact event, not on the hot send
//!     path, so the per-increment persist cost is amortised away.
//!   • Hour-bucket TTL purge on load: a bucket strictly older than the
//!     current hour minus `BUCKET_RETENTION_HOURS` is dropped (PZ-L4:
//!     load-purge and runtime GC share one boundary predicate; see
//!     `is_stale_bucket` for why this store keeps `< cutoff` rather than
//!     the timestamp stores' `<= cutoff`), so the file does not
//!     accumulate dead buckets across long uptimes.
//!
//! Fails (returns `Err`) on a corrupt key file or a tampered blob —
//! refusing to start is the right call. Continuing with an empty map
//! after partial corruption would reopen the full per-recipient
//! budget, which is exactly the gap this module closes.

use crate::devices;
use crate::encrypted_file;
use crate::persist::{Flushable, WriteJob, WriteOrder};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

const FILE_NAME: &str = "bundle_req_rate.bin";
const KEY_FILE_NAME: &str = "bundle_req_rate.key";

/// Per-store AAD. Domain-separates this store's ciphertext from
/// sibling stores' so a swap attack fails at AEAD verify.
const AAD: &[u8] = b"pizzini.relay.bundle-req-rate.v1";

/// How many past hour buckets to retain on load. The rate limiter
/// only ever consults the current bucket, but a small retention
/// window keeps the file stable across a sub-hour restart without
/// the counter visibly jumping, and absorbs clock skew. Anything
/// older is dead weight and dropped.
const BUCKET_RETENTION_HOURS: u64 = 2;

/// Cap on distinct `(requester, hour)` keys held in memory. A key is ~100
/// bytes, so this is about 20 MB at the cap; the GC drops hours older than
/// the retention window every 30 minutes.
const MAX_REQUESTER_ENTRIES: usize = 200_000;

/// Cap on distinct `(recipient, hour)` keys, for the same reason and with the
/// same size: a key costs a swarm one hashcash proof per requester identity
/// (a proof is bound to the requester and covers all five devices of the
/// recipient), and a swarm can bring many identities.
const MAX_RECIPIENT_ENTRIES: usize = 200_000;

/// Inner JSON document: a single `counts` map keyed by
/// `"{recipient_peer_id_hex}:{hour_bucket}"` for JSON flatness.
/// On-disk document version; see `push_token_store::DOC_VERSION`. Version 2
/// keys counts by `<recipient hex>:<device id>:<hour>`, the older form is
/// `<recipient hex>:<hour>` (device 1).
const DOC_VERSION: u32 = 2;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct StoreDoc {
    #[serde(default)]
    version: u32,
    counts: HashMap<String, u32>,
}

/// Persistent per-(recipient, hour) BUNDLE_REQUEST acceptance counter.
///
/// Thread-safety is the caller's responsibility — `main.rs` wraps it
/// in `Arc<Mutex<_>>` so concurrent BUNDLE_REQUEST handlers and the
/// GC task serialize through one lock.
pub struct BundleReqRateStore {
    path: PathBuf,
    key: [u8; encrypted_file::KEY_LEN],
    /// `(recipient_peer_id, hour_bucket) → accepted count`.
    counts: HashMap<(Vec<u8>, u64), u32>,
    /// `(requester key, hour_bucket) → attempts`. In memory only: it is a
    /// fairness limit between requesters, the durable per-recipient count
    /// above stays the hard bound and only counts requests that passed this
    /// one, so a restart cannot hand a requester more than one extra
    /// per-requester budget and never reopens the recipient budget.
    requester_counts: HashMap<(Vec<u8>, u64), u32>,
    /// Recipient keys that were not counted because the table was full.
    counts_refused: u64,
    /// PZ-H2: mutations set this and return immediately. The periodic
    /// flush task in `main.rs` (and `Drop`) writes the file out — the
    /// hot path no longer re-encrypts + double-fsyncs per request.
    dirty: bool,
    order: WriteOrder,
}

// Manual `Debug` to redact the key — same reasoning as the sibling
// stores: a derived impl would print the raw encryption key through
// any `{store:?}` log line.
impl std::fmt::Debug for BundleReqRateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BundleReqRateStore")
            .field("path", &self.path)
            .field("key", &"[redacted 32 bytes]")
            .field("buckets", &self.counts.len())
            .finish()
    }
}

impl BundleReqRateStore {
    /// Load (or create) the store at `state_dir`. Buckets older than
    /// `current_hour - BUCKET_RETENTION_HOURS` are dropped on load.
    /// `current_hour` is passed in (rather than read here) so the
    /// caller's single `current_hour_bucket()` helper stays the one
    /// source of truth for the hour coordinate.
    pub fn load_or_create(state_dir: &Path, current_hour: u64) -> io::Result<Self> {
        fs::create_dir_all(state_dir)?;
        encrypted_file::restrict_permissions(state_dir, 0o700);
        let path = state_dir.join(FILE_NAME);
        let key_path = state_dir.join(KEY_FILE_NAME);

        encrypted_file::tidy(&path);
        encrypted_file::tidy(&key_path);
        let key = encrypted_file::load_or_create_key(&key_path, "bundle-req-rate")?;

        let mut migrated = false;
        let counts = match fs::read(&path) {
            Ok(bytes) => {
                let plaintext = encrypted_file::open_state(&key, &bytes, AAD, &path)?;
                let doc: StoreDoc =
                    serde_json::from_slice(&plaintext).map_err(io::Error::other)?;
                encrypted_file::check_version(doc.version, DOC_VERSION, &path)?;
                if doc.version < DOC_VERSION {
                    encrypted_file::backup_before_migration(&path)?;
                    migrated = true;
                }
                purge_stale(doc, current_hour)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => HashMap::new(),
            Err(e) => return Err(e),
        };

        Ok(BundleReqRateStore { path, key, counts, requester_counts: HashMap::new(), counts_refused: 0, dirty: migrated, order: WriteOrder::new() })
    }

    /// Distinct live `(recipient, hour)` buckets. Drives the startup
    /// banner.
    pub fn len(&self) -> usize {
        self.counts.len()
    }

    /// Increment the accepted-count for `(recipient, hour)` and
    /// return the post-increment count so the caller can compare it
    /// against the cap with the same atomic-under-lock semantics the
    /// in-memory version had. Returns `None` when the table already holds
    /// `MAX_RECIPIENT_ENTRIES` keys and this one is new: the caller then
    /// skips the per-recipient cap (fail open, like `increment_requester`:
    /// hashcash and the per-requester cap still bound the load, and failing
    /// closed would let a swarm of made-up recipients lock every honest
    /// requester out). A key that is held keeps counting.
    ///
    /// PZ-H2: persistence is now DEFERRED. The increment is in-memory
    /// only; the periodic flush task (or `Drop`) writes it to disk.
    /// A crash between increment and flush loses recent bucket
    /// increments → the recipient gets a fresh budget for that bucket
    /// on restart. That window is bounded by the flush interval
    /// (seconds), still vastly tighter than the pre-store wipe-on-
    /// restart behaviour, and a Sybil burst still hits the in-memory
    /// cap inside the same process.
    pub fn increment(&mut self, recipient: Vec<u8>, hour: u64) -> Option<u32> {
        self.increment_with_cap(recipient, hour, MAX_RECIPIENT_ENTRIES)
    }

    fn increment_with_cap(&mut self, recipient: Vec<u8>, hour: u64, cap: usize) -> Option<u32> {
        let key = (recipient, hour);
        if !self.counts.contains_key(&key) && self.counts.len() >= cap {
            self.counts_refused += 1;
            return None;
        }
        let entry = self.counts.entry(key).or_insert(0);
        *entry = entry.saturating_add(1);
        let count = *entry;
        self.dirty = true;
        Some(count)
    }

    /// Keys that found the table full since the process started.
    pub fn counts_refused(&self) -> u64 {
        self.counts_refused
    }

    /// Count one attempt of `requester` (an opaque key built by the caller
    /// from `(from_id, to_id, to_device)`) in `hour` and return the
    /// post-increment count. Returns `None` when the table already holds
    /// `MAX_REQUESTER_ENTRIES` keys and this one is new: the caller then
    /// skips the per-requester check (fail open here, the per-recipient cap
    /// still bounds the load, and failing closed would let a swarm of fresh
    /// identities lock out every honest requester).
    pub fn increment_requester(&mut self, requester: Vec<u8>, hour: u64) -> Option<u32> {
        let known = self.requester_counts.contains_key(&(requester.clone(), hour));
        if !known && self.requester_counts.len() >= MAX_REQUESTER_ENTRIES {
            return None;
        }
        let e = self.requester_counts.entry((requester, hour)).or_insert(0);
        *e = e.saturating_add(1);
        Some(*e)
    }

    /// Drop buckets strictly older than `current_hour -
    /// BUCKET_RETENTION_HOURS`. Persists if any were dropped. Returns
    /// the count of dropped buckets for logging.
    pub fn gc_stale(&mut self, current_hour: u64) -> io::Result<usize> {
        let cutoff = current_hour.saturating_sub(BUCKET_RETENTION_HOURS);
        let before = self.counts.len();
        self.counts.retain(|(_, hour), _| !is_stale_bucket(*hour, cutoff));
        self.requester_counts.retain(|(_, hour), _| !is_stale_bucket(*hour, cutoff));
        let removed = before - self.counts.len();
        if removed > 0 {
            self.dirty = true;
        }
        Ok(removed)
    }

    /// The job that writes the current state: the document is built here,
    /// under the caller's lock, and serialized, encrypted and written by
    /// whoever runs the job. The rename inside `write_atomic` is the commit
    /// point.
    fn write_job(&self) -> WriteJob {
        let mut doc = StoreDoc { version: DOC_VERSION, ..StoreDoc::default() };
        for ((recipient, hour), count) in &self.counts {
            let Some(key_str) = devices::key_to_string(recipient) else { continue };
            let composite = format!("{key_str}:{hour}");
            doc.counts.insert(composite, *count);
        }
        self.order.job(self.path.clone(), self.key, AAD, move |buf| serde_json::to_writer(buf, &doc).map_err(io::Error::other))
    }

    fn persist(&self) -> io::Result<()> {
        self.write_job().run()
    }

    /// PZ-H2: write pending mutations to disk if any, then clear dirty.
    /// Called periodically from `main.rs` and on `Drop`. No-op when
    /// clean — an idle relay rewrites nothing.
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

impl Flushable for BundleReqRateStore {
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

impl Drop for BundleReqRateStore {
    /// Best-effort flush on scope exit so graceful shutdown + test
    /// reloads see current state. `panic = "abort"` means Drop does NOT
    /// run on a process crash — that is the threat-model-acceptable
    /// loss window for these non-replay-critical buckets.
    fn drop(&mut self) {
        if self.dirty {
            if let Err(e) = self.persist() {
                eprintln!(
                    "[pizzini-relay] warn: BundleReqRateStore drop-flush failed: {e}"
                );
            }
        }
    }
}

/// PZ-L4: a bucket is stale (drop it) iff its hour is *strictly older*
/// than the cutoff (`< cutoff`, i.e. keep `>= cutoff`). `gc_stale` and
/// the load-time `purge_stale` both route through this one predicate so
/// they can never disagree about a boundary bucket.
///
/// NOTE the deliberate difference from the timestamp stores
/// (`push_token_store` / `chain_validator_store`), which drop at *or
/// past* their cutoff (`<= cutoff`): here `cutoff = current_hour -
/// BUCKET_RETENTION_HOURS` is computed with a *saturating* sub, so at
/// the epoch floor (`current_hour <= BUCKET_RETENTION_HOURS`) the cutoff
/// clamps up to `current_hour` itself. Under `<=` that would purge the
/// *current* bucket — the live counter the rate limiter reads — which
/// must never happen. `<` keeps the current bucket for every
/// `current_hour` because `current_hour < current_hour - k` is never
/// true. Do not "standardise" this to `<=`.
#[inline]
fn is_stale_bucket(hour: u64, cutoff: u64) -> bool {
    hour < cutoff
}

/// Drop buckets strictly older than the retention window and decode the
/// composite hex keys back into the live map shape. A malformed key
/// is silently skipped (a corrupt single row is less destructive
/// than refusing to start; the next increment overwrites it).
fn purge_stale(doc: StoreDoc, current_hour: u64) -> HashMap<(Vec<u8>, u64), u32> {
    let cutoff = current_hour.saturating_sub(BUCKET_RETENTION_HOURS);
    let mut map = HashMap::with_capacity(doc.counts.len());
    for (composite, count) in doc.counts {
        let Some((recipient_hex, hour_str)) = composite.rsplit_once(':') else {
            continue;
        };
        let Ok(hour) = hour_str.parse::<u64>() else {
            continue;
        };
        if is_stale_bucket(hour, cutoff) {
            continue;
        }
        let Some(recipient) = devices::key_from_string(recipient_hex) else {
            continue;
        };
        map.insert((recipient, hour), count);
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

    fn fresh_state_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("pizzini-bundlerate-test-{label}-{nanos}"));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn increment_persists_across_reload() {
        // The core F-S4-02 property: the per-(recipient, hour) count
        // survives a process restart.
        let dir = fresh_state_dir("persist");
        let victim = devices::store_key(&[0xAA; 32], 1);
        let hour = 480_000u64;
        {
            let mut store = BundleReqRateStore::load_or_create(&dir, hour).unwrap();
            assert_eq!(store.increment(victim.clone(), hour).unwrap(), 1);
            assert_eq!(store.increment(victim.clone(), hour).unwrap(), 2);
            assert_eq!(store.increment(victim.clone(), hour).unwrap(), 3);
        }
        // Reopen in the same hour — the counter is NOT reset.
        let mut store = BundleReqRateStore::load_or_create(&dir, hour).unwrap();
        assert_eq!(store.len(), 1);
        assert_eq!(store.increment(victim.clone(), hour).unwrap(), 4);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_buckets_purged_on_load() {
        let dir = fresh_state_dir("ttl");
        let victim = devices::store_key(&[0xBB; 32], 1);
        let old_hour = 100u64;
        {
            let mut store = BundleReqRateStore::load_or_create(&dir, old_hour).unwrap();
            store.increment(victim.clone(), old_hour).unwrap();
        }
        // Reopen many hours later — the old bucket is past the
        // retention window and dropped.
        let now_hour = old_hour + BUCKET_RETENTION_HOURS + 5;
        let store = BundleReqRateStore::load_or_create(&dir, now_hour).unwrap();
        assert_eq!(store.len(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recent_bucket_kept_across_subhour_restart() {
        // A restart inside the retention window keeps the bucket.
        let dir = fresh_state_dir("recent");
        let victim = devices::store_key(&[0xCC; 32], 1);
        let hour = 9000u64;
        {
            let mut store = BundleReqRateStore::load_or_create(&dir, hour).unwrap();
            store.increment(victim.clone(), hour).unwrap();
            store.increment(victim.clone(), hour).unwrap();
        }
        // One hour later — within BUCKET_RETENTION_HOURS — bucket
        // for `hour` is still present.
        let store = BundleReqRateStore::load_or_create(&dir, hour + 1).unwrap();
        assert_eq!(store.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gc_stale_drops_old_buckets() {
        let dir = fresh_state_dir("gc");
        let victim = devices::store_key(&[0xDD; 32], 1);
        let mut store = BundleReqRateStore::load_or_create(&dir, 1000).unwrap();
        store.increment(victim.clone(), 1000).unwrap();
        store.increment(victim.clone(), 1001).unwrap();
        // GC at hour 1010: both 1000 and 1001 are older than
        // 1010 - BUCKET_RETENTION_HOURS, so both drop.
        let dropped = store.gc_stale(1010).unwrap();
        assert_eq!(dropped, 2);
        assert_eq!(store.len(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_key_length_refuses_to_load() {
        let dir = fresh_state_dir("badkey");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(KEY_FILE_NAME), b"too short").unwrap();
        let err = BundleReqRateStore::load_or_create(&dir, 0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_file_refuses_to_load() {
        let dir = fresh_state_dir("tampered");
        {
            let mut store = BundleReqRateStore::load_or_create(&dir, 5).unwrap();
            store.increment(devices::store_key(&[0x11; 32], 1), 5).unwrap();
        }
        let path = dir.join(FILE_NAME);
        let mut bytes = fs::read(&path).unwrap();
        let mid = (bytes.len() - 1).max(encrypted_file::NONCE_LEN);
        bytes[mid] ^= 0x01;
        fs::write(&path, bytes).unwrap();
        let err = BundleReqRateStore::load_or_create(&dir, 5).unwrap_err();
        assert!(
            err.to_string().contains("decrypt") || err.kind() == ErrorKind::InvalidData,
            "unexpected error: {err}",
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_dir_starts_empty() {
        let dir = fresh_state_dir("empty");
        let store = BundleReqRateStore::load_or_create(&dir, 0).unwrap();
        assert_eq!(store.len(), 0);
        assert!(dir.join(KEY_FILE_NAME).exists());
        assert!(!dir.join(FILE_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// PZ-H2: `increment` defers the disk write. A reload mid-flight
    /// sees the prior on-disk state; `flush()` (or Drop) makes it
    /// durable.
    #[test]
    fn increment_is_deferred_until_flush() {
        let dir = fresh_state_dir("debounce");
        let mut store = BundleReqRateStore::load_or_create(&dir, 1).unwrap();
        store.increment(devices::store_key(&[0xAA; 32], 1), 1).unwrap();
        // Pre-flush: the file hasn't been written yet (first increment,
        // so the snapshot file does not exist at all).
        assert!(
            !dir.join(FILE_NAME).exists(),
            "increment must not write inline (debounce broken?)"
        );
        // A fresh load reads no buckets.
        {
            let snap = BundleReqRateStore::load_or_create(&dir, 1).unwrap();
            assert_eq!(snap.len(), 0);
        }
        store.flush().unwrap();
        // Post-flush: bucket persisted.
        {
            let snap = BundleReqRateStore::load_or_create(&dir, 1).unwrap();
            assert_eq!(snap.len(), 1);
        }
        // flush() on a clean store is idempotent + no-op.
        store.flush().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pzl4_is_stale_bucket_keeps_boundary_hour() {
        // PZ-L4, shared by gc_stale and load-purge: this hour-bucket store
        // drops STRICTLY older than the cutoff and keeps the boundary
        // hour (`< cutoff`), unlike the timestamp stores' `<= cutoff`.
        // The boundary-keep is what protects the current bucket at the
        // saturating-sub floor (see `pzl4_current_bucket_is_never_purged`).
        let cutoff = 100u64;
        assert!(is_stale_bucket(cutoff - 1, cutoff), "older hour is stale");
        assert!(!is_stale_bucket(cutoff, cutoff), "boundary hour is kept");
        assert!(!is_stale_bucket(cutoff + 1, cutoff), "newer hour is kept");
    }

    #[test]
    fn pzl4_current_bucket_is_never_purged() {
        // Safety invariant: the rate decision only ever reads the current
        // bucket, so the retention boundary must never drop it — for any
        // current_hour, including the saturating-sub edge near zero.
        for current_hour in [0u64, 1, 2, 3, 100, u64::MAX] {
            let cutoff = current_hour.saturating_sub(BUCKET_RETENTION_HOURS);
            assert!(
                !is_stale_bucket(current_hour, cutoff),
                "current bucket (hour={current_hour}) must survive purge",
            );
        }
    }

    // ─── Protocol v4: per-device counters and migration ─────────────────

    #[test]
    fn legacy_state_dir_keeps_its_counter_for_device_one() {
        let dir = devices::legacy_fixture_dir();
        let original = fs::read(dir.path().join(FILE_NAME)).unwrap();
        let d1 = devices::store_key(&[0x05; 33], 1);
        {
            let mut store = BundleReqRateStore::load_or_create(dir.path(), 480_000).unwrap();
            assert_eq!(store.len(), 1);
            // The fixture recorded 3; the next acceptance is the 4th.
            assert_eq!(store.increment(d1.clone(), 480_000).unwrap(), 4);
            // Device 2 of the same peer has its own budget.
            assert_eq!(store.increment(devices::store_key(&[0x05; 33], 2), 480_000).unwrap(), 1);
            assert_eq!(fs::read(dir.path().join("bundle_req_rate.bin.pre-v4")).unwrap(), original);
        }
        let mut store = BundleReqRateStore::load_or_create(dir.path(), 480_000).unwrap();
        assert_eq!(store.increment(d1, 480_000).unwrap(), 5);
        assert_eq!(store.increment(devices::store_key(&[0x05; 33], 2), 480_000).unwrap(), 2);
    }

    #[test]
    fn a_full_table_does_not_count_new_recipients_but_keeps_counting_known_ones() {
        let dir = fresh_state_dir("counts-full");
        let mut store = BundleReqRateStore::load_or_create(&dir, 480_000).unwrap();
        let hour = 480_000u64;
        for i in 0..3u32 {
            assert_eq!(store.increment_with_cap(i.to_be_bytes().to_vec(), hour, 3), Some(1));
        }
        assert_eq!(store.increment_with_cap(99u32.to_be_bytes().to_vec(), hour, 3), None);
        assert_eq!(store.counts_refused(), 1);
        assert_eq!(store.len(), 3);
        // A recipient that is held keeps its count, in this hour and, once
        // the old hours are gone, a new hour can be entered as well.
        assert_eq!(store.increment_with_cap(1u32.to_be_bytes().to_vec(), hour, 3), Some(2));
        assert_eq!(store.increment_with_cap(1u32.to_be_bytes().to_vec(), hour + 1, 3), None);
        store.gc_stale(hour + BUCKET_RETENTION_HOURS + 1).unwrap();
        assert_eq!(store.len(), 0);
        assert_eq!(store.increment_with_cap(1u32.to_be_bytes().to_vec(), hour + 3, 3), Some(1));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_table_of_recipients_stops_at_its_limit() {
        let dir = fresh_state_dir("counts-limit");
        let mut store = BundleReqRateStore::load_or_create(&dir, 480_000).unwrap();
        for i in 0..MAX_RECIPIENT_ENTRIES as u32 {
            assert!(store.increment(i.to_be_bytes().to_vec(), 480_000).is_some());
        }
        assert_eq!(store.len(), MAX_RECIPIENT_ENTRIES);
        assert_eq!(store.increment(u32::MAX.to_be_bytes().to_vec(), 480_000), None);
        assert_eq!(store.len(), MAX_RECIPIENT_ENTRIES);
        assert_eq!(store.increment(7u32.to_be_bytes().to_vec(), 480_000), Some(2));
        // Nothing here is worth writing out, and the file would be large.
        store.dirty = false;
        let _ = fs::remove_dir_all(&dir);
    }

    /// A slow disk must not hold the store lock while the file is written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_lock_is_free_while_the_file_is_written() {
        let dir = fresh_state_dir("offlock");
        let mut store = BundleReqRateStore::load_or_create(&dir, 1).unwrap();
        store.order.set_delay_ms(400);
        store.dirty = true;
        let store = crate::persist::assert_lock_free_during_flush(store, "bundle request rate").await;
        assert!(!store.dirty, "a finished write leaves nothing due");
        let _ = fs::remove_dir_all(&dir);
    }

}

