//! Persistent push-token store.
//!
//! The relay's primary trust posture is "minimise forensic surface" —
//! several in-memory maps (`routes`, `verify_keys`, `replays`,
//! `hello_replays`) are still deliberately wiped on restart. Push
//! tokens are one of two places where that posture costs the user
//! something tangible: when the relay restarts, every paired device
//! loses push delivery until the iOS app foregrounds and re-publishes
//! its APNs token. In practice this means push silently breaks for
//! days at a time after any operational event (deploy, reboot,
//! cargo-run-after-pull) — and a user who relies on push to know they
//! have a new message would have no signal that anything went wrong.
//!
//! This module gives push tokens persistence across restarts, with
//! three guard-rails baked in to keep the privacy trade-off honest:
//!
//!   1. **Encryption at rest** via the shared `encrypted_file` layer.
//!      See that module's header for the threat-model framing — in
//!      short, the encryption defends against accidental disclosure
//!      (rsync / tarball / container image picking up one file but
//!      not the sibling key), NOT against an attacker with disk
//!      access to the relay machine.
//!   2. **Restrictive POSIX permissions** — directory `0700`, files
//!      `0600`. Best-effort; a non-POSIX host logs a warning and
//!      continues.
//!   3. **TTL purge.** Every entry carries `last_refreshed_unix`.
//!      Entries older than `MAX_TOKEN_AGE` (30 days) are dropped on
//!      load. A device that hasn't foregrounded its app in a month
//!      almost certainly has a stale token anyway (APNs rotates them
//!      eventually); the bounded retention keeps the persistent map
//!      from drifting indefinitely.
//!
//! On every TOKEN_REGISTER frame the store is updated and the file
//! is atomically rewritten (write-to-temp + rename). That's heavier
//! than the previous "HashMap insert" path, but TOKEN_REGISTER is a
//! once-per-app-foreground event — not on the hot send path — so
//! the cost is amortised away.

use crate::devices;
use crate::encrypted_file;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default state directory if `PIZZINI_RELAY_STATE_DIR` is unset. A
/// relative path — created in the relay process's current working
/// directory on first run. Operators who care can set the env var
/// to a path outside the repo / outside the container's writable
/// volume.
pub const DEFAULT_STATE_DIR: &str = "./pizzini-relay-state";

const TOKENS_FILE_NAME: &str = "push_tokens.bin";
const KEY_FILE_NAME: &str = "push_tokens.key";

/// Per-store AAD. Domain-separates this store's
/// ciphertext from siblings' even when keys collide. The version
/// suffix is bumped if the inner JSON shape ever changes
/// incompatibly.
const AAD: &[u8] = b"pizzini.relay.push-tokens.v1";

/// Maximum time we'll keep a token alive without a refresh.
/// 30 days picked to be longer than typical APNs token-rotation
/// cadence (Apple doesn't publish a number, but device tokens are
/// stable for weeks to months under normal use) and short enough
/// that an abandoned device's token doesn't sit in the file
/// indefinitely. Re-evaluated on every load; entries are only ever
/// dropped, never resurrected.
pub const MAX_TOKEN_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Which push service a registration is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushKind {
    Apns,
    UnifiedPush,
}

/// What a device registered: an APNs device token or a UnifiedPush endpoint
/// URL (already validated and normalised by `unified_push::validate_endpoint`).
/// A device has at most one registration; registering the other kind replaces
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushTarget {
    Apns(Vec<u8>),
    UnifiedPush(String),
}

impl PushTarget {
    pub fn kind(&self) -> PushKind {
        match self {
            PushTarget::Apns(_) => PushKind::Apns,
            PushTarget::UnifiedPush(_) => PushKind::UnifiedPush,
        }
    }
}

/// One entry in the persistent map: the APNs device token plus the
/// unix timestamp of the most recent TOKEN_REGISTER. Timestamp drives
/// the TTL purge on next load; without it a token that the device
/// has long since rotated would sit in the store forever.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredEntry {
    /// Hex-encoded APNs token. JSON-safe; the inline `hex_encode` /
    /// `hex_decode` helpers in `encrypted_file` avoid pulling in a
    /// hex crate.
    token_hex: String,
    last_refreshed_unix: u64,
}

/// Inner JSON document. A single `entries` map keyed by hex-encoded
/// peer-id so the file is human-inspectable during dev — encryption
/// in-flight to the disk is the secrecy mechanism, JSON readability
/// is for the operator's debugging convenience after decryption.
/// On-disk document version. Absent (0) means a pre-version-4 relay wrote
/// it, with `entries` keyed by `<peer hex>` only; version 2 keys entries by
/// `<peer hex>:<device id>`. Both key forms are accepted on load (see
/// `devices::key_from_string`), so the version field only decides whether the
/// file is rewritten (and a `.pre-v4` copy kept) after loading.
const DOC_VERSION: u32 = 2;

/// UnifiedPush registration. Kept in its own map next to `entries` so the
/// APNs part of the file stays byte for byte what a relay without UnifiedPush
/// reads and writes: an old relay ignores the unknown field (serde does not
/// deny unknown fields), keeps working for every iOS device and simply has no
/// UnifiedPush wake-ups. A document without UnifiedPush registrations is
/// serialised without the field at all. No `DOC_VERSION` bump, no migration.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredUnifiedPush {
    endpoint: String,
    last_refreshed_unix: u64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct StoreDoc {
    #[serde(default)]
    version: u32,
    entries: HashMap<String, StoredEntry>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    unified_push: HashMap<String, StoredUnifiedPush>,
}

/// The persistent push-token store. Owns the path the encrypted file
/// lives at, the in-memory decrypted map, and the encryption key.
///
/// Constructed by `load_or_create`; every mutator persists
/// synchronously (atomic rename) so a crash mid-write can never
/// leave the on-disk state inconsistent with what the relay thinks
/// it has. Lookups are zero-I/O — just a HashMap probe.
pub struct PushTokenStore {
    tokens_path: PathBuf,
    key: [u8; encrypted_file::KEY_LEN],
    /// Keyed by `devices::store_key(peer_id, device_id)`.
    map: HashMap<Vec<u8>, (PushTarget, u64)>,
    /// PZ-H2: mutations set this and return; the periodic flush task
    /// in `main.rs` (and `Drop`) does the actual rewrite, so the hot
    /// path stops re-encrypting + double-fsyncing on every insert /
    /// remove / GC tick. Crash-loss of an un-flushed token registration
    /// is recoverable — the iOS client re-registers on every reconnect.
    dirty: bool,
}

// Manual `Debug` rather than `#[derive]` — a derived impl would print
// the raw encryption key inside any `dbg!(&store)` or
// `eprintln!("{store:?}")` call site, which would leak it through
// stdout/stderr into journalctl / Console.app / whatever logging
// pipeline the operator has set up. The redacted form here keeps
// `Result::unwrap_err` (used in unit tests) compiling without
// turning every future log line into a key-exposure hazard.
impl std::fmt::Debug for PushTokenStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushTokenStore")
            .field("tokens_path", &self.tokens_path)
            .field("key", &"[redacted 32 bytes]")
            .field("entries", &self.map.len())
            .finish()
    }
}

impl PushTokenStore {
    /// Resolve the state directory from `PIZZINI_RELAY_STATE_DIR`
    /// (or `DEFAULT_STATE_DIR` if unset). Used by `main.rs` to pass
    /// to `load_or_create` and to print a startup line so the
    /// operator can see exactly where state is being written.
    pub fn resolve_state_dir() -> PathBuf {
        match std::env::var_os("PIZZINI_RELAY_STATE_DIR") {
            Some(p) if !p.is_empty() => PathBuf::from(p),
            _ => PathBuf::from(DEFAULT_STATE_DIR),
        }
    }

    /// Load the store from `state_dir`, or create an empty one if
    /// the files don't exist yet. Creates `state_dir` if missing.
    /// Performs the TTL purge on load — entries past `MAX_TOKEN_AGE`
    /// since their last refresh are dropped silently.
    ///
    /// Fails (returns an `io::Error`) if the files exist but are
    /// corrupt / unreadable / decrypt-fails — refusing to start is
    /// the right call there: continuing with an empty map after a
    /// partial failure could silently break push for every paired
    /// device.
    pub fn load_or_create(state_dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(state_dir)?;
        encrypted_file::restrict_permissions(state_dir, 0o700);
        let tokens_path = state_dir.join(TOKENS_FILE_NAME);
        let key_path = state_dir.join(KEY_FILE_NAME);

        let key = encrypted_file::load_or_create_key(&key_path, "push-token")?;

        let mut migrated = false;
        let map = match fs::read(&tokens_path) {
            Ok(bytes) => {
                // Try the domain-AAD decrypt first; on failure (pre-
                // file written without AAD), fall back to
                // the no-AAD decrypt. Either way, the next persist
                // writes the file back with AAD so subsequent reads
                // take the fast path.
                let plaintext = encrypted_file::decrypt_with_aad(&key, &bytes, AAD)
                    .or_else(|_| encrypted_file::decrypt(&key, &bytes))?;
                let doc: StoreDoc = serde_json::from_slice(&plaintext).map_err(io::Error::other)?;
                if doc.version < DOC_VERSION {
                    // Written by a relay older than protocol version 4: every
                    // entry is for device 1. Keep the old file once.
                    encrypted_file::backup_before_migration(&tokens_path)?;
                    migrated = true;
                }
                purge_stale(doc, MAX_TOKEN_AGE)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => HashMap::new(),
            Err(e) => return Err(e),
        };

        Ok(PushTokenStore {
            tokens_path,
            key,
            map,
            // A migrated file is rewritten in the new format by the next flush.
            dirty: migrated,
        })
    }

    /// Total live entries. Used by main.rs at startup to log
    /// "loaded N tokens" so the operator can see persistence is
    /// working.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Insert / update an entry for `peer_id` and persist. The
    /// timestamp is captured from the system clock at call time
    /// (not from the wire frame — peers shouldn't be able to set
    /// `last_refreshed` retroactively to extend their own
    /// retention).
    pub fn insert(&mut self, peer_id: Vec<u8>, token: Vec<u8>) -> io::Result<()> {
        self.insert_target(peer_id, PushTarget::Apns(token))
    }

    /// Register a UnifiedPush endpoint for the device (replaces any earlier
    /// registration of either kind). Same timestamp and lifetime rules.
    pub fn insert_unified_push(&mut self, peer_id: Vec<u8>, endpoint: String) -> io::Result<()> {
        self.insert_target(peer_id, PushTarget::UnifiedPush(endpoint))
    }

    fn insert_target(&mut self, peer_id: Vec<u8>, target: PushTarget) -> io::Result<()> {
        let now = encrypted_file::unix_now();
        self.map.insert(peer_id, (target, now));
        self.dirty = true;
        Ok(())
    }

    /// Remove the entry only if it is of `kind` (DEREGISTER_PUSH with a kind
    /// byte). Returns whether something was removed.
    pub fn remove_kind(&mut self, peer_id: &[u8], kind: PushKind) -> io::Result<bool> {
        if self.map.get(peer_id).is_some_and(|(t, _)| t.kind() == kind) {
            self.map.remove(peer_id);
            self.dirty = true;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Remove a UnifiedPush registration after the distributor said 404/410,
    /// but only if it still holds the endpoint that failed: a device that
    /// re-registered a new endpoint in the meantime keeps it.
    pub fn remove_unified_push_if(&mut self, peer_id: &[u8], endpoint: &str) -> bool {
        let same = matches!(self.map.get(peer_id), Some((PushTarget::UnifiedPush(e), _)) if e == endpoint);
        if same {
            self.map.remove(peer_id);
            self.dirty = true;
        }
        same
    }

    /// Remove an entry for `peer_id` and persist. Returns `true` if
    /// an entry existed and was removed, `false` if the peer was
    /// already absent. Used by the DEREGISTER_PUSH frame so a
    /// client that elected a new push-primary can release the old
    /// relay's claim — without this, after a primary reshuffle
    /// every relay that was ever primary still holds a token and
    /// `maybe_send_push` fires duplicates on every inbound SEND.
    pub fn remove(&mut self, peer_id: &[u8]) -> io::Result<bool> {
        if self.map.remove(peer_id).is_some() {
            self.dirty = true;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Drop entries whose `last_refreshed_unix` is older than
    /// `max_age` from now. Persists if any were dropped. Returns the
    /// count of dropped entries for logging. The previous
    /// design only purged on load, so a long-running relay
    /// accumulated tokens indefinitely between restarts.
    pub fn gc_expired(&mut self, max_age: Duration) -> io::Result<usize> {
        let now = encrypted_file::unix_now();
        let cutoff = now.saturating_sub(max_age.as_secs());
        let before = self.map.len();
        self.map.retain(|_, (_, ts)| !is_stale(*ts, cutoff));
        let removed = before - self.map.len();
        if removed > 0 {
            self.dirty = true;
        }
        Ok(removed)
    }

    /// Look up a token by peer-id. Returns a cloned `Vec<u8>`
    /// because the relay's send-push path needs an owned copy to
    /// hand to the APNs client running on a different task — a
    /// borrow tied to the store's lock would force us to hold the
    /// lock across the HTTP round-trip.
    #[cfg(test)]
    pub fn get_cloned(&self, peer_id: &[u8]) -> Option<Vec<u8>> {
        match self.map.get(peer_id) {
            Some((PushTarget::Apns(token), _)) => Some(token.clone()),
            _ => None,
        }
    }

    /// The device's registration of either kind, cloned for the same reason.
    pub fn get_target(&self, peer_id: &[u8]) -> Option<PushTarget> {
        self.map.get(peer_id).map(|(t, _)| t.clone())
    }

    /// Serialize the in-memory map, encrypt, and atomically replace
    /// the file. Uses `encrypted_file::write_atomic` so a crash
    /// mid-write can never corrupt the canonical file — the rename
    /// is the commit point.
    fn persist(&self) -> io::Result<()> {
        let mut doc = StoreDoc { version: DOC_VERSION, ..StoreDoc::default() };
        for (peer_id, (target, ts)) in &self.map {
            let Some(key_str) = devices::key_to_string(peer_id) else { continue };
            match target {
                PushTarget::Apns(token) => {
                    doc.entries.insert(
                        key_str,
                        StoredEntry {
                            token_hex: encrypted_file::hex_encode(token),
                            last_refreshed_unix: *ts,
                        },
                    );
                }
                PushTarget::UnifiedPush(endpoint) => {
                    doc.unified_push.insert(
                        key_str,
                        StoredUnifiedPush { endpoint: endpoint.clone(), last_refreshed_unix: *ts },
                    );
                }
            }
        }
        let plaintext = serde_json::to_vec(&doc).map_err(io::Error::other)?;
        let ciphertext = encrypted_file::encrypt_with_aad(&self.key, &plaintext, AAD)?;
        encrypted_file::write_atomic(&self.tokens_path, &ciphertext)
    }

    /// PZ-H2: write pending mutations to disk if any, then clear dirty.
    /// Called periodically from `main.rs` and on `Drop`. No-op when
    /// clean — an idle relay rewrites nothing.
    pub fn flush(&mut self) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        self.persist()?;
        self.dirty = false;
        Ok(())
    }
}

impl Drop for PushTokenStore {
    /// Best-effort flush on scope exit. Covers graceful shutdown + test
    /// reloads. Under `panic = "abort"` Drop does NOT run on a process
    /// crash — the threat-model-acceptable loss is one re-registration
    /// round-trip from the affected iOS client.
    fn drop(&mut self) {
        if self.dirty {
            if let Err(e) = self.persist() {
                eprintln!(
                    "[pizzini-relay] warn: PushTokenStore drop-flush failed: {e}"
                );
            }
        }
    }
}

/// Drop any entries older than `max_age` since their last refresh,
/// and decode the hex-encoded inner representation back into the
/// live `HashMap<Vec<u8>, (Vec<u8>, u64)>` shape.
///
/// A malformed entry (non-hex peer-id or token) is silently skipped
/// rather than failing the whole load — a corrupt single row is
/// less destructive than refusing to start, and the persist on next
/// insert overwrites the corruption.
/// PZ-L4: an entry is stale (drop it) iff its `last_refreshed_unix` is
/// at or past the cutoff second (`<= cutoff`). Both the load-time
/// `purge_stale` and the runtime `gc_expired` route their decision
/// through this one predicate, so a reload and the GC can never disagree
/// about the entry that is exactly `max_age` old. The sibling stores
/// (`bundle_req_rate_store`, `chain_validator_store`) use the same
/// drop-at-or-past-cutoff boundary.
#[inline]
fn is_stale(last_refreshed_unix: u64, cutoff: u64) -> bool {
    last_refreshed_unix <= cutoff
}

fn purge_stale(doc: StoreDoc, max_age: Duration) -> HashMap<Vec<u8>, (PushTarget, u64)> {
    let now = encrypted_file::unix_now();
    let cutoff = now.saturating_sub(max_age.as_secs());
    let mut map = HashMap::with_capacity(doc.entries.len() + doc.unified_push.len());
    for (peer_hex, entry) in doc.unified_push {
        if is_stale(entry.last_refreshed_unix, cutoff) {
            continue;
        }
        // Registration time validated everything; this is only a sanity bound
        // against a corrupt row. Every send validates again.
        if entry.endpoint.len() > crate::unified_push::MAX_ENDPOINT_BYTES || !entry.endpoint.starts_with("https://") {
            continue;
        }
        let Some(peer_id) = devices::key_from_string(&peer_hex) else { continue };
        map.insert(peer_id, (PushTarget::UnifiedPush(entry.endpoint), entry.last_refreshed_unix));
    }
    for (peer_hex, entry) in doc.entries {
        if is_stale(entry.last_refreshed_unix, cutoff) {
            continue;
        }
        let peer_id = match devices::key_from_string(&peer_hex) {
            Some(p) => p,
            None => continue,
        };
        let token = match encrypted_file::hex_decode(&entry.token_hex) {
            Some(t) => t,
            None => continue,
        };
        // The writer never produces both kinds for one device; if a corrupt file
        // has both, the newer registration wins.
        match map.get(&peer_id) {
            Some((_, ts)) if *ts >= entry.last_refreshed_unix => {}
            _ => {
                map.insert(peer_id, (PushTarget::Apns(token), entry.last_refreshed_unix));
            }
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

    fn fresh_state_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("pizzini-push-test-{label}-{nanos}"));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn round_trip_persist_and_reload() {
        let dir = fresh_state_dir("roundtrip");
        let peer = devices::store_key(&[0xAA; 32], 1);
        let token = vec![0xBB; 32];
        {
            let mut store = PushTokenStore::load_or_create(&dir).unwrap();
            store.insert(peer.clone(), token.clone()).unwrap();
            assert_eq!(store.get_cloned(&peer), Some(token.clone()));
        }
        {
            let store = PushTokenStore::load_or_create(&dir).unwrap();
            assert_eq!(store.get_cloned(&peer), Some(token));
            assert_eq!(store.len(), 1);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn second_insert_overwrites_first() {
        let dir = fresh_state_dir("overwrite");
        let peer = devices::store_key(&[0xCC; 32], 1);
        let mut store = PushTokenStore::load_or_create(&dir).unwrap();
        store.insert(peer.clone(), vec![0x01; 32]).unwrap();
        store.insert(peer.clone(), vec![0x02; 32]).unwrap();
        assert_eq!(store.get_cloned(&peer), Some(vec![0x02; 32]));
        assert_eq!(store.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_key_length_refuses_to_load() {
        let dir = fresh_state_dir("badkey");
        fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join(KEY_FILE_NAME);
        fs::write(&key_path, b"too short").unwrap();
        let err = PushTokenStore::load_or_create(&dir).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_tokens_file_refuses_to_load() {
        let dir = fresh_state_dir("tampered");
        {
            let mut store = PushTokenStore::load_or_create(&dir).unwrap();
            store.insert(devices::store_key(&[0xDD; 32], 1), vec![0xEE; 32]).unwrap();
        }
        let tokens_path = dir.join(TOKENS_FILE_NAME);
        let mut bytes = fs::read(&tokens_path).unwrap();
        let mid = (bytes.len() - 1).max(encrypted_file::NONCE_LEN);
        bytes[mid] ^= 0x01;
        fs::write(&tokens_path, bytes).unwrap();

        let err = PushTokenStore::load_or_create(&dir).unwrap_err();
        assert!(
            err.to_string().contains("decrypt") || err.kind() == ErrorKind::InvalidData,
            "unexpected error: {err}",
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ttl_drops_entries_past_max_age_on_load() {
        let dir = fresh_state_dir("ttl");
        let stale_peer = devices::store_key(&[0x11; 32], 1);
        let fresh_peer = devices::store_key(&[0x22; 32], 1);
        {
            let mut store = PushTokenStore::load_or_create(&dir).unwrap();
            store.insert(stale_peer.clone(), vec![0xAA; 32]).unwrap();
            store.insert(fresh_peer.clone(), vec![0xBB; 32]).unwrap();
            let stale_unix =
                encrypted_file::unix_now() - MAX_TOKEN_AGE.as_secs() - 3600;
            if let Some(slot) = store.map.get_mut(&stale_peer) {
                slot.1 = stale_unix;
            }
            store.persist().unwrap();
        }
        let reopened = PushTokenStore::load_or_create(&dir).unwrap();
        assert_eq!(reopened.get_cloned(&stale_peer), None);
        assert_eq!(reopened.get_cloned(&fresh_peer), Some(vec![0xBB; 32]));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_dir_starts_empty() {
        let dir = fresh_state_dir("empty");
        let store = PushTokenStore::load_or_create(&dir).unwrap();
        assert_eq!(store.len(), 0);
        assert!(dir.join(KEY_FILE_NAME).exists());
        assert!(!dir.join(TOKENS_FILE_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_drops_entry_and_persists() {
        let dir = fresh_state_dir("remove");
        let peer = devices::store_key(&[0xEE; 32], 1);
        {
            let mut store = PushTokenStore::load_or_create(&dir).unwrap();
            store.insert(peer.clone(), vec![0xFF; 32]).unwrap();
            let removed = store.remove(&peer).unwrap();
            assert!(removed, "remove should return true for existing entry");
            assert_eq!(store.get_cloned(&peer), None);
            assert_eq!(store.len(), 0);
        }
        // Reopen — removal must be persisted, not in-memory only.
        let store = PushTokenStore::load_or_create(&dir).unwrap();
        assert_eq!(store.get_cloned(&peer), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_missing_returns_false() {
        let dir = fresh_state_dir("remove-missing");
        let mut store = PushTokenStore::load_or_create(&dir).unwrap();
        let removed = store.remove(&devices::store_key(&[0x00; 32], 1)).unwrap();
        assert!(!removed, "remove should return false for absent entry");
        let _ = fs::remove_dir_all(&dir);
    }

    /// PZ-H2: `insert` defers the disk write. A reload mid-flight sees
    /// the prior on-disk state; `flush()` (or Drop) makes it durable.
    #[test]
    fn insert_is_deferred_until_flush() {
        let dir = fresh_state_dir("debounce");
        let mut store = PushTokenStore::load_or_create(&dir).unwrap();
        store
            .insert(devices::store_key(&[0x11; 32], 1), vec![0x22; 32])
            .unwrap();
        // Pre-flush: the snapshot file hasn't been written yet (first
        // mutation, so no file exists yet).
        assert!(
            !dir.join(TOKENS_FILE_NAME).exists(),
            "insert must not write inline (debounce broken?)"
        );
        // A fresh load reads no entries.
        {
            let snap = PushTokenStore::load_or_create(&dir).unwrap();
            assert_eq!(snap.len(), 0);
        }
        store.flush().unwrap();
        // Post-flush: entry persisted.
        {
            let snap = PushTokenStore::load_or_create(&dir).unwrap();
            assert_eq!(snap.len(), 1);
            assert_eq!(snap.get_cloned(&devices::store_key(&[0x11; 32], 1)), Some(vec![0x22; 32]));
        }
        // flush() on a clean store is idempotent + no-op.
        store.flush().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pzl4_is_stale_drops_at_or_past_cutoff() {
        // PZ-L4 boundary, shared by load-purge and runtime GC: an entry
        // exactly at the cutoff second is stale (the fix — it used to be
        // kept by the load path); one second newer survives; older is
        // stale. The `== cutoff` case is the whole point of the finding.
        let cutoff = 1_000_000u64;
        assert!(is_stale(cutoff - 1, cutoff), "older than cutoff is stale");
        assert!(
            is_stale(cutoff, cutoff),
            "exactly at cutoff is stale (PZ-L4: was kept under the old `< cutoff`)",
        );
        assert!(!is_stale(cutoff + 1, cutoff), "newer than cutoff is kept");
    }

    // ─── Protocol v4: per-device tokens and migration ──────────────────

    #[test]
    fn legacy_state_dir_migrates_the_token_to_device_one() {
        let dir = devices::legacy_fixture_dir();
        let original = fs::read(dir.path().join(TOKENS_FILE_NAME)).unwrap();
        let d1 = devices::store_key(&[0x05; 33], 1);
        let expected = vec![
            0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67,
            0x89, 0x10, 0x20,
        ];
        {
            let store = PushTokenStore::load_or_create(dir.path()).unwrap();
            assert_eq!(store.len(), 1);
            assert_eq!(store.get_cloned(&d1), Some(expected.clone()));
            assert_eq!(store.get_cloned(&devices::store_key(&[0x05; 33], 2)), None);
            assert_eq!(
                fs::read(dir.path().join("push_tokens.bin.pre-v4")).unwrap(),
                original,
                "the old file is kept byte for byte",
            );
        } // drop flushes the migrated file in the new format
        let store = PushTokenStore::load_or_create(dir.path()).unwrap();
        assert_eq!(store.get_cloned(&d1), Some(expected));
        assert_eq!(fs::read(dir.path().join("push_tokens.bin.pre-v4")).unwrap(), original);
    }

    #[test]
    fn tokens_are_per_device_and_removal_is_per_device() {
        let dir = fresh_state_dir("per-device");
        let peer = [0x31u8; 33];
        let (d1, d2) = (devices::store_key(&peer, 1), devices::store_key(&peer, 2));
        {
            let mut store = PushTokenStore::load_or_create(&dir).unwrap();
            store.insert(d1.clone(), vec![0x01; 20]).unwrap();
            store.insert(d2.clone(), vec![0x02; 20]).unwrap();
            assert_eq!(store.len(), 2);
            assert!(store.remove(&d1).unwrap());
            assert_eq!(store.get_cloned(&d2), Some(vec![0x02; 20]));
            assert_eq!(store.get_cloned(&d1), None);
        }
        let store = PushTokenStore::load_or_create(&dir).unwrap();
        assert_eq!(store.len(), 1);
        assert_eq!(store.get_cloned(&d2), Some(vec![0x02; 20]));
        assert!(!dir.join("push_tokens.bin.pre-v4").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    // ----- UnifiedPush registrations -----

    const UP_URL: &str = "https://ntfy.example.org/upAbCdEf?up=1";
    const TOKEN_HEX: &str = "aabbccddeeff00112233445566778899";

    fn store_key_of(dir: &Path) -> [u8; encrypted_file::KEY_LEN] {
        encrypted_file::load_or_create_key(&dir.join(KEY_FILE_NAME), "push-token").unwrap()
    }

    fn write_doc_json(dir: &Path, json: &str) {
        fs::create_dir_all(dir).unwrap();
        let key = store_key_of(dir);
        let ct = encrypted_file::encrypt_with_aad(&key, json.as_bytes(), AAD).unwrap();
        encrypted_file::write_atomic(&dir.join(TOKENS_FILE_NAME), &ct).unwrap();
    }

    fn read_doc_json(dir: &Path) -> serde_json::Value {
        let key = store_key_of(dir);
        let bytes = fs::read(dir.join(TOKENS_FILE_NAME)).unwrap();
        let plain = encrypted_file::decrypt_with_aad(&key, &bytes, AAD).unwrap();
        serde_json::from_slice(&plain).unwrap()
    }

    #[test]
    fn existing_current_format_store_keeps_every_apns_entry_when_unified_push_is_added() {
        let dir = fresh_state_dir("up-migration");
        let now = encrypted_file::unix_now();
        let keys: Vec<Vec<u8>> = (1u8..=3).map(|d| devices::store_key(&[0x40 + d; 33], d)).collect();
        // A file exactly as the relay without UnifiedPush writes it: document
        // version 2, only `entries`.
        let rows: Vec<String> = keys
            .iter()
            .map(|k| {
                let ks = devices::key_to_string(k).unwrap();
                format!("\"{ks}\":{{\"token_hex\":\"{TOKEN_HEX}\",\"last_refreshed_unix\":{now}}}")
            })
            .collect();
        write_doc_json(&dir, &format!("{{\"version\":2,\"entries\":{{{}}}}}", rows.join(",")));
        let original = fs::read(dir.join(TOKENS_FILE_NAME)).unwrap();
        let apns = encrypted_file::hex_decode(TOKEN_HEX).unwrap();
        {
            let mut store = PushTokenStore::load_or_create(&dir).unwrap();
            assert_eq!(store.len(), 3);
            for k in &keys {
                assert_eq!(store.get_cloned(k), Some(apns.clone()));
            }
            // Loading a current format file is not a migration: no rewrite, no
            // .pre-v4 copy.
            assert!(!store.dirty);
            assert!(!dir.join("push_tokens.bin.pre-v4").exists());
            store.insert_unified_push(devices::store_key(&[0x77; 33], 1), UP_URL.to_string()).unwrap();
        }
        assert_ne!(fs::read(dir.join(TOKENS_FILE_NAME)).unwrap(), original);
        let doc = read_doc_json(&dir);
        assert_eq!(doc["version"], 2);
        assert_eq!(doc["entries"].as_object().unwrap().len(), 3, "APNs rows untouched");
        assert_eq!(doc["unified_push"].as_object().unwrap().len(), 1);
        let store = PushTokenStore::load_or_create(&dir).unwrap();
        assert_eq!(store.len(), 4);
        for k in &keys {
            assert_eq!(store.get_cloned(k), Some(apns.clone()));
        }
        assert_eq!(
            store.get_target(&devices::store_key(&[0x77; 33], 1)),
            Some(PushTarget::UnifiedPush(UP_URL.to_string()))
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_store_without_unified_push_serialises_without_the_new_field() {
        let dir = fresh_state_dir("up-absent");
        {
            let mut store = PushTokenStore::load_or_create(&dir).unwrap();
            store.insert(devices::store_key(&[0x41; 33], 1), vec![0x09; 32]).unwrap();
        }
        let doc = read_doc_json(&dir);
        assert!(doc.get("unified_push").is_none(), "an old relay reads an identical document");
        assert_eq!(doc["version"], 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unified_push_round_trip_replace_and_remove_rules() {
        let dir = fresh_state_dir("up-rules");
        let d1 = devices::store_key(&[0x51; 33], 1);
        let d2 = devices::store_key(&[0x51; 33], 2);
        {
            let mut store = PushTokenStore::load_or_create(&dir).unwrap();
            store.insert_unified_push(d1.clone(), UP_URL.to_string()).unwrap();
            store.insert(d2.clone(), vec![0x02; 20]).unwrap();
            // get_cloned is the APNs view only.
            assert_eq!(store.get_cloned(&d1), None);
            assert_eq!(store.get_target(&d2), Some(PushTarget::Apns(vec![0x02; 20])));
            // Registering the other kind replaces: one registration per device.
            store.insert(d1.clone(), vec![0x03; 20]).unwrap();
            assert_eq!(store.get_target(&d1), Some(PushTarget::Apns(vec![0x03; 20])));
            store.insert_unified_push(d1.clone(), UP_URL.to_string()).unwrap();
            assert_eq!(store.len(), 2);
            // Kind specific removal does not touch the other kind.
            assert!(!store.remove_kind(&d1, PushKind::Apns).unwrap());
            assert!(!store.remove_kind(&d2, PushKind::UnifiedPush).unwrap());
            // A stale 404 for an old endpoint must not delete a newer one.
            assert!(!store.remove_unified_push_if(&d1, "https://other.example.org/x"));
            assert!(store.remove_unified_push_if(&d1, UP_URL));
            assert_eq!(store.get_target(&d1), None);
            store.insert_unified_push(d1.clone(), UP_URL.to_string()).unwrap();
            assert!(store.remove_kind(&d1, PushKind::UnifiedPush).unwrap());
            store.insert_unified_push(d1.clone(), UP_URL.to_string()).unwrap();
            assert!(store.remove(&d1).unwrap(), "plain DEREGISTER removes any kind");
        }
        let store = PushTokenStore::load_or_create(&dir).unwrap();
        assert_eq!(store.len(), 1);
        assert_eq!(store.get_target(&d2), Some(PushTarget::Apns(vec![0x02; 20])));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unified_push_entries_expire_like_apns_entries() {
        let dir = fresh_state_dir("up-expiry");
        let d1 = devices::store_key(&[0x61; 33], 1);
        {
            let mut store = PushTokenStore::load_or_create(&dir).unwrap();
            store.insert_unified_push(d1.clone(), UP_URL.to_string()).unwrap();
            assert_eq!(store.gc_expired(MAX_TOKEN_AGE).unwrap(), 0);
            // Everything is at or past the cutoff for a zero max age.
            assert_eq!(store.gc_expired(Duration::from_secs(0)).unwrap(), 1);
            assert_eq!(store.get_target(&d1), None);
        }
        let old = encrypted_file::unix_now() - MAX_TOKEN_AGE.as_secs() - 10;
        let k = devices::key_to_string(&d1).unwrap();
        write_doc_json(
            &dir,
            &format!(
                "{{\"version\":2,\"entries\":{{}},\"unified_push\":{{\"{k}\":{{\"endpoint\":\"{UP_URL}\",\"last_refreshed_unix\":{old}}}}}}}"
            ),
        );
        let store = PushTokenStore::load_or_create(&dir).unwrap();
        assert_eq!(store.len(), 0, "stale on load");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_unified_push_rows_are_skipped_not_fatal() {
        let dir = fresh_state_dir("up-corrupt");
        fs::create_dir_all(&dir).unwrap();
        let now = encrypted_file::unix_now();
        let good = devices::key_to_string(&devices::store_key(&[0x71; 33], 1)).unwrap();
        let other = devices::key_to_string(&devices::store_key(&[0x72; 33], 1)).unwrap();
        let third = devices::key_to_string(&devices::store_key(&[0x73; 33], 1)).unwrap();
        let long = "a".repeat(600);
        let json = format!(
            "{{\"version\":2,\"entries\":{{}},\"unified_push\":{{\
             \"{good}\":{{\"endpoint\":\"{UP_URL}\",\"last_refreshed_unix\":{now}}},\
             \"zz\":{{\"endpoint\":\"{UP_URL}\",\"last_refreshed_unix\":{now}}},\
             \"{other}\":{{\"endpoint\":\"http://plain.example.org/\",\"last_refreshed_unix\":{now}}},\
             \"{third}\":{{\"endpoint\":\"https://{long}\",\"last_refreshed_unix\":{now}}}}}}}"
        );
        write_doc_json(&dir, &json);
        let store = PushTokenStore::load_or_create(&dir).unwrap();
        assert_eq!(store.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
