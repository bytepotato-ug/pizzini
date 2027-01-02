//! Post-quantum identity pins for HELLO version 5 (docs/PROTOCOL.md 7.14.5).
//!
//! A version 5 HELLO carries the account's `Q_id` certificate and a signature under it. The relay pins the fingerprint `F`
//! of that certificate per peer id the first time it sees one (trust on first use, like the device key pins) and from then
//! on refuses
//!
//! * a version 5 HELLO that names another `F`, so someone holding only the classical identity key (a Curve25519 break, a
//!   removed device) cannot take over the route of a peer that is already pinned, and
//! * a version 3 or 4 HELLO for that peer, so the version byte is not a way around the pin.
//!
//! What it keeps per peer id: `F` (32 bytes) and the time of the last accepted version 5 HELLO. Nothing else: no
//! certificate, no key, no address. It adds no identifier the relay did not already hold: `F` is a function of the peer id's
//! own account and the relay already keys everything by the peer id.
//!
//! A pin that was not renewed for `PIN_IDLE_SECS` (7 days, counted from the last v5 HELLO with the pinned `F` only) stops counting: version 3 and 4 are admitted again and another `F`
//! replaces it. That is the way out for an account that came back without its `Q_id` (an old backup, PROTOCOL 11.11 "A
//! reinstall with the identity key only"): its queue and push registration are long gone by then (the offline queue keeps a
//! frame for at most 7 days; a push registration is re-sent by the client). The price is the usual one of trust on first use: whoever HELLOs first
//! after a pin lapsed (or first ever) pins.
//!
//! The table is bounded (`standing::MAX_PEERS`) but a full table never turns a new account away: a new `F` makes room by giving up a
//! batch of records, first the pins that no longer bind, then those of identities the relay has seen on fewer than four
//! days, then the longest silent of the rest. An identity costs nothing to make, so a refusal would let anybody lock new
//! accounts out for as long as the records live; giving up the weakest record instead means a crowd of throwaway
//! identities can only crowd out each other.
//!
//! Persistence: encrypted file like the other stores, flushed with them.

use crate::encrypted_file;
use crate::persist::{Flushable, WriteJob, WriteOrder};
use crate::standing::{self, Seen};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

const FILE_NAME: &str = "pq_pins.bin";
const KEY_FILE_NAME: &str = "pq_pins.key";
const AAD: &[u8] = b"pizzini.relay.pq-pins.v1";

/// On-disk document version.
const DOC_VERSION: u32 = 1;

/// A pin not renewed by a v5 HELLO of the SAME `F` for this long no longer binds (see the module comment). Seven days is the
/// lifetime of an offline queued frame (docs/PROTOCOL.md 7.5): by then nothing is left at the relay that a takeover or a
/// reset could touch, so a longer pin protects nothing more. It counts from the last HELLO with the pinned `F` only, never from
/// a refused attempt, so someone who registered first has to keep connecting, every day, to hold the pin, and that is visible
/// in the operator's connection counts.
pub const PIN_IDLE_SECS: u64 = 7 * 24 * 60 * 60;
/// Records are dropped after this long without a HELLO. A pin only matters while it binds, so this is the lapse plus one day
/// (a little longer so the table is not rewritten every day). Keeping an idle record for months would protect nothing and
/// only let unused records fill the table.
pub const MAX_AGE_SECS: u64 = PIN_IDLE_SECS + 24 * 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pin {
    fp: [u8; 32],
    last_seen: u64,
    seen: Seen,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The peer is pinned to another `Q_id` fingerprint.
    FingerprintDiffers,
    /// HELLO v3 or v4 for a peer with a live pin.
    PlainHelloForPinnedPeer,
}

/// Frame type of the refusal notice the relay sends before it closes (docs/PROTOCOL.md 7.14.5a).
pub const FRAME_TYPE_REFUSED: u8 = 14;

impl Refusal {
    /// The reason byte of the notice. 3 (a full table) is reserved: the relay no longer refuses for it, clients still
    /// understand it.
    pub fn code(&self) -> u8 {
        match self {
            Refusal::FingerprintDiffers => 1,
            Refusal::PlainHelloForPinnedPeer => 2,
        }
    }

    pub fn text(&self) -> &'static str {
        match self {
            Refusal::FingerprintDiffers => "this peer is pinned to another post-quantum identity",
            Refusal::PlainHelloForPinnedPeer => "this peer uses a post-quantum identity: HELLO v3 and v4 refused",
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct Doc {
    /// Absent in nothing this relay ever wrote; read as 0 if it is.
    #[serde(default)]
    version: u32,
    peers: HashMap<String, (String, u64)>,
    /// Standing per peer (`first`, `last_day`, `days`, see `standing`). A pin without an entry comes from before standing was
    /// kept and is read as established; a relay that does not know the field ignores it.
    #[serde(default)]
    seen: HashMap<String, (u64, u32, u16)>,
}

pub struct PqPinStore {
    path: Option<PathBuf>,
    key: [u8; encrypted_file::KEY_LEN],
    pins: HashMap<Vec<u8>, Pin>,
    max_peers: usize,
    evicted: u64,
    dirty: bool,
    order: WriteOrder,
}

impl std::fmt::Debug for PqPinStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqPinStore").field("peers", &self.pins.len()).finish()
    }
}

impl PqPinStore {
    #[cfg(test)]
    pub fn in_memory() -> Self {
        PqPinStore { path: None, key: [0u8; encrypted_file::KEY_LEN], pins: HashMap::new(), max_peers: standing::MAX_PEERS, evicted: 0, dirty: false, order: WriteOrder::new() }
    }

    /// Lower the limit of the table.
    #[cfg(test)]
    pub fn set_max_peers(&mut self, max: usize) {
        self.max_peers = max;
    }

    pub fn load_or_create(state_dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(state_dir)?;
        encrypted_file::restrict_permissions(state_dir, 0o700);
        let path = state_dir.join(FILE_NAME);
        encrypted_file::tidy(&state_dir.join(FILE_NAME));
        encrypted_file::tidy(&state_dir.join(KEY_FILE_NAME));
        let key = encrypted_file::load_or_create_key(&state_dir.join(KEY_FILE_NAME), "pq-pins")?;
        let max_peers = standing::max_peers_from_env();
        let mut pins = HashMap::new();
        match fs::read(&path) {
            Ok(bytes) => {
                let plain = encrypted_file::open_state(&key, &bytes, AAD, &path)?;
                let doc: Doc = serde_json::from_slice(&plain).map_err(io::Error::other)?;
                encrypted_file::check_version(doc.version, DOC_VERSION, &path)?;
                let cutoff = encrypted_file::unix_now().saturating_sub(MAX_AGE_SECS);
                let mut seen = doc.seen;
                for (peer_hex, (fp_hex, last_seen)) in doc.peers {
                    let seen = match seen.remove(&peer_hex) {
                        Some((first, last_day, days)) if days > 0 => Seen { first, last_day, days },
                        _ => Seen::legacy(last_seen),
                    };
                    let (Some(peer), Some(fp)) = (encrypted_file::hex_decode(&peer_hex), encrypted_file::hex_decode(&fp_hex)) else { continue };
                    let Ok(fp) = <[u8; 32]>::try_from(fp.as_slice()) else { continue };
                    if last_seen > cutoff && pins.len() < max_peers {
                        pins.insert(peer, Pin { fp, last_seen, seen });
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(PqPinStore { path: Some(path), key, pins, max_peers, evicted: 0, dirty: false, order: WriteOrder::new() })
    }

    pub fn len(&self) -> usize {
        self.pins.len()
    }

    /// The limit of the table in force.
    pub fn max_peers(&self) -> usize {
        self.max_peers
    }

    /// Pins given up to make room since the process started.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// The table is full and a new peer needs a place: give up one batch. Pins that no longer bind go first (they only
    /// matter as a place), then those of identities seen on fewer than four days, then the rest; within a class the one
    /// whose last HELLO is oldest. A crowd of new identities therefore only ever pays with its own pins.
    fn make_room(&mut self, now: u64) {
        let candidates: Vec<((u8, u64), &Vec<u8>)> = self
            .pins
            .iter()
            .map(|(k, p)| {
                let class = if now.saturating_sub(p.last_seen) >= PIN_IDLE_SECS {
                    0
                } else if p.seen.tier().is_new() {
                    1
                } else {
                    2
                };
                ((class, p.last_seen), k)
            })
            .collect();
        let over = (self.pins.len() + 1).saturating_sub(self.max_peers);
        let victims = standing::pick_victims(candidates, standing::eviction_batch(self.max_peers).max(over));
        for k in &victims {
            self.pins.remove(k);
        }
        self.evicted += victims.len() as u64;
        self.dirty = true;
    }

    fn live(&self, peer: &[u8], now: u64) -> Option<&Pin> {
        self.pins.get(peer).filter(|p| now.saturating_sub(p.last_seen) < PIN_IDLE_SECS)
    }

    /// Whole days (rounded up, 1 to 7) until the live pin of `peer` lapses if it is not renewed; 0 when there is none.
    pub fn days_left(&self, peer: &[u8], now: u64) -> u8 {
        match self.live(peer, now) {
            Some(p) => (PIN_IDLE_SECS - now.saturating_sub(p.last_seen)).div_ceil(24 * 3600).clamp(1, 7) as u8,
            None => 0,
        }
    }

    /// HELLO v3 or v4: refused for a peer with a live pin.
    pub fn admit_plain(&self, peer: &[u8], now: u64) -> Result<(), Refusal> {
        match self.live(peer, now) {
            Some(_) => Err(Refusal::PlainHelloForPinnedPeer),
            None => Ok(()),
        }
    }

    /// Read only: would a v5 HELLO with `fp` be refused because another `F` is pinned?
    pub fn check_v5(&self, peer: &[u8], fp: &[u8; 32], now: u64) -> Result<(), Refusal> {
        match self.live(peer, now) {
            Some(p) if &p.fp != fp => Err(Refusal::FingerprintDiffers),
            _ => Ok(()),
        }
    }

    /// HELLO v5 whose certificate and signatures the caller verified: pin on first use, refuse another `F` while the pin lives.
    pub fn admit_v5(&mut self, peer: &[u8], fp: &[u8; 32], now: u64) -> Result<(), Refusal> {
        if matches!(self.live(peer, now), Some(p) if &p.fp != fp) {
            return Err(Refusal::FingerprintDiffers);
        }
        if !self.pins.contains_key(peer) && self.pins.len() >= self.max_peers {
            self.make_room(now);
        }
        // Standing carries on for the same `F`; another one (a lapsed pin taken over) starts again.
        let mut seen = match self.pins.get(peer) {
            Some(p) if p.fp == *fp => p.seen,
            _ => Seen::default(),
        };
        seen.touch(now);
        // The stamp is renewed in memory on every accepted HELLO (the lapse counts from the last one). The file is rewritten only
        // when the fingerprint or the standing changed or the stamp moved by a day, so a reconnecting phone does not cause a disk
        // write each time.
        let rewrite = self.pins.get(peer).map(|p| p.fp != *fp || p.seen != seen || now.saturating_sub(p.last_seen) >= 24 * 3600).unwrap_or(true);
        self.pins.insert(peer.to_vec(), Pin { fp: *fp, last_seen: now, seen });
        if rewrite {
            self.dirty = true;
        }
        Ok(())
    }

    pub fn gc(&mut self, now: u64) -> usize {
        let cutoff = now.saturating_sub(MAX_AGE_SECS);
        let before = self.pins.len();
        self.pins.retain(|_, p| p.last_seen > cutoff);
        let n = before - self.pins.len();
        if n > 0 {
            self.dirty = true;
        }
        n
    }

    /// The job that writes the current state, or none for a store without a
    /// file. The document is built here, under the caller's lock.
    fn write_job(&self) -> Option<WriteJob> {
        let path = self.path.as_ref()?;
        let mut doc = Doc { version: DOC_VERSION, peers: HashMap::new(), seen: HashMap::new() };
        for (peer, p) in &self.pins {
            doc.peers.insert(encrypted_file::hex_encode(peer), (encrypted_file::hex_encode(&p.fp), p.last_seen));
            doc.seen.insert(encrypted_file::hex_encode(peer), (p.seen.first, p.seen.last_day, p.seen.days));
        }
        Some(self.order.job(path.clone(), self.key, AAD, move |buf| serde_json::to_writer(buf, &doc).map_err(io::Error::other)))
    }

    fn persist(&self) -> io::Result<()> {
        match self.write_job() {
            Some(job) => job.run(),
            None => Ok(()),
        }
    }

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

impl Flushable for PqPinStore {
    fn begin_flush(&mut self) -> Option<WriteJob> {
        if !self.dirty {
            return None;
        }
        self.dirty = false;
        self.write_job()
    }

    fn flush_failed(&mut self) {
        self.dirty = true;
    }
}

impl Drop for PqPinStore {
    fn drop(&mut self) {
        if self.dirty {
            if let Err(e) = self.persist() {
                eprintln!("[pizzini-relay] warn: PqPinStore drop-flush failed: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_on_first_use_and_refuses_another_fingerprint_and_plain_hellos() {
        let mut st = PqPinStore::in_memory();
        let peer = vec![5u8; 33];
        let (f1, f2) = ([1u8; 32], [2u8; 32]);
        assert!(st.admit_plain(&peer, 100).is_ok(), "an unpinned peer may use v3 and v4");
        st.admit_v5(&peer, &f1, 100).unwrap();
        assert_eq!(st.admit_plain(&peer, 101).unwrap_err(), Refusal::PlainHelloForPinnedPeer);
        assert_eq!(st.admit_v5(&peer, &f2, 102).unwrap_err(), Refusal::FingerprintDiffers);
        st.admit_v5(&peer, &f1, 103).unwrap();
        // Another peer is independent.
        assert!(st.admit_plain(&[6u8; 33], 104).is_ok());
    }

    #[test]
    fn a_pin_that_lapsed_no_longer_binds() {
        let mut st = PqPinStore::in_memory();
        let peer = vec![5u8; 33];
        st.admit_v5(&peer, &[1u8; 32], 1_000).unwrap();
        let later = 1_000 + PIN_IDLE_SECS;
        assert!(st.admit_plain(&peer, later).is_ok());
        st.admit_v5(&peer, &[2u8; 32], later).unwrap();
        assert_eq!(st.admit_v5(&peer, &[1u8; 32], later + 1).unwrap_err(), Refusal::FingerprintDiffers);
    }

    #[test]
    fn the_lapse_is_seven_days_from_the_last_hello_with_that_fingerprint_and_a_refused_attempt_does_not_renew_it() {
        assert_eq!(PIN_IDLE_SECS, 7 * 24 * 3600);
        let mut st = PqPinStore::in_memory();
        let peer = vec![5u8; 33];
        st.admit_v5(&peer, &[1u8; 32], 1_000).unwrap();
        assert_eq!(st.days_left(&peer, 1_000), 7);
        assert_eq!(st.days_left(&peer, 1_000 + 3 * 24 * 3600 + 1), 4);
        // An attacker retries every few hours with its own F: refused each time, and the pin still lapses on schedule.
        for h in 1..=150u64 {
            assert_eq!(st.admit_v5(&peer, &[9u8; 32], 1_000 + h * 3600).unwrap_err(), Refusal::FingerprintDiffers);
            assert_eq!(st.admit_plain(&peer, 1_000 + h * 3600).unwrap_err(), Refusal::PlainHelloForPinnedPeer);
        }
        let lapsed = 1_000 + PIN_IDLE_SECS;
        assert_eq!(st.days_left(&peer, lapsed), 0);
        // Now the legitimate account (new Q_id) gets in, and the attacker's F is the one refused if it comes back.
        st.admit_v5(&peer, &[2u8; 32], lapsed).unwrap();
        assert_eq!(st.admit_v5(&peer, &[9u8; 32], lapsed + 1).unwrap_err(), Refusal::FingerprintDiffers);
        // A pinned F that keeps connecting holds the pin: renewed in memory every time, even within the day.
        let mut t = lapsed;
        for _ in 0..30 {
            t += 6 * 24 * 3600;
            st.admit_v5(&peer, &[2u8; 32], t).unwrap();
        }
        assert_eq!(st.days_left(&peer, t), 7);
        assert_eq!(Refusal::FingerprintDiffers.code(), 1);
        assert_eq!(Refusal::PlainHelloForPinnedPeer.code(), 2);
    }

    #[test]
    fn a_renewed_pin_does_not_lapse() {
        let mut st = PqPinStore::in_memory();
        let peer = vec![5u8; 33];
        let mut t = 1_000;
        st.admit_v5(&peer, &[1u8; 32], t).unwrap();
        for _ in 0..10 {
            t += PIN_IDLE_SECS / 2;
            st.admit_v5(&peer, &[1u8; 32], t).unwrap();
        }
        assert_eq!(st.admit_plain(&peer, t + 1).unwrap_err(), Refusal::PlainHelloForPinnedPeer);
    }

    fn put(st: &mut PqPinStore, key: u64, last_seen: u64, days: u16) {
        let seen = Seen { first: last_seen, last_day: (last_seen / 86_400) as u32, days };
        st.pins.insert(key.to_be_bytes().to_vec(), Pin { fp: [0; 32], last_seen, seen });
    }

    fn has(st: &PqPinStore, key: u64) -> bool {
        st.pins.contains_key(&key.to_be_bytes().to_vec())
    }

    #[test]
    fn a_full_table_admits_a_new_peer_and_gives_up_the_oldest_new_one() {
        let mut st = PqPinStore::in_memory();
        st.set_max_peers(100);
        let now = 10_000;
        // 90 identities seen on one day (new), 10 established ones whose last HELLO is the oldest of all.
        for i in 0..90 {
            put(&mut st, i, 1_000 + i, 1);
        }
        for i in 90..100 {
            put(&mut st, i, 10 + i, 9);
        }
        assert_eq!(st.len(), 100);
        st.admit_v5(&[9u8; 33], &[1u8; 32], now).unwrap();
        assert_eq!(st.len(), 100, "one batch of one went, one came");
        assert!(!has(&st, 0), "the new pin with the oldest HELLO went");
        assert!(has(&st, 1) && (90..100).all(|i| has(&st, i)), "the established are kept while a new one can go");
        assert_eq!(st.evicted(), 1);
        // A peer that has a pin never makes room.
        st.admit_v5(&[9u8; 33], &[1u8; 32], now + 1).unwrap();
        assert_eq!(st.evicted(), 1);
        assert_eq!(st.len(), 100);
    }

    #[test]
    fn when_all_are_established_the_oldest_goes() {
        let mut st = PqPinStore::in_memory();
        st.set_max_peers(100);
        for i in 0..100 {
            put(&mut st, i, 5_000 + (100 - i), 9);
        }
        st.admit_v5(&[9u8; 33], &[1u8; 32], 6_000).unwrap();
        assert!(!has(&st, 99), "the one with the oldest last HELLO went");
        assert_eq!(st.len(), 100);
    }

    #[test]
    fn pins_that_no_longer_bind_go_before_the_new_and_the_established() {
        let mut st = PqPinStore::in_memory();
        st.set_max_peers(100);
        let now = 10 * PIN_IDLE_SECS;
        for i in 0..60 {
            // Not renewed for a week: they do not bind, whatever their standing.
            put(&mut st, i, now - PIN_IDLE_SECS - 100 + i, if i % 2 == 0 { 9 } else { 1 });
        }
        for i in 60..100 {
            put(&mut st, i, now - 100 + i, 1);
        }
        st.admit_v5(&[9u8; 33], &[1u8; 32], now).unwrap();
        assert!(!has(&st, 0), "the lapsed pin with the oldest HELLO went");
        assert!(has(&st, 1) && (60..100).all(|i| has(&st, i)));
    }

    #[test]
    fn a_batch_is_one_hundredth_of_the_table() {
        let mut st = PqPinStore::in_memory();
        st.set_max_peers(1_000);
        for i in 0..1_000 {
            put(&mut st, i, 1_000 + i, 1);
        }
        st.admit_v5(&[9u8; 33], &[1u8; 32], 5_000).unwrap();
        assert_eq!(st.evicted(), 10);
        assert_eq!(st.len(), 1_000 - 10 + 1);
        assert!(!has(&st, 9) && has(&st, 10));
        // The next nine new peers fit without anyone leaving.
        for i in 0..9u8 {
            st.admit_v5(&[i; 33], &[1u8; 32], 5_001).unwrap();
        }
        assert_eq!(st.evicted(), 10);
    }

    #[test]
    fn a_flood_of_throwaway_identities_cannot_lock_new_accounts_out() {
        let mut st = PqPinStore::in_memory();
        st.set_max_peers(100);
        for i in 0..100u64 {
            let mut peer = vec![0u8; 33];
            peer[..8].copy_from_slice(&i.to_be_bytes());
            st.admit_v5(&peer, &[2u8; 32], 100 + i).unwrap();
        }
        // The relay is full of throwaway pins; an honest new account is admitted and keeps its pin.
        let honest = vec![0xAAu8; 33];
        assert!(st.admit_v5(&honest, &[1u8; 32], 1_000).is_ok());
        assert_eq!(st.admit_plain(&honest, 1_001).unwrap_err(), Refusal::PlainHelloForPinnedPeer);
        assert!(st.len() <= 100);
    }

    #[test]
    fn a_lapsed_pin_is_dropped_a_day_after_it_stops_binding_not_after_months() {
        let mut st = PqPinStore::in_memory();
        let peer = vec![5u8; 33];
        st.admit_v5(&peer, &[1u8; 32], 1_000).unwrap();
        assert_eq!(st.gc(1_000 + PIN_IDLE_SECS + 3_600), 0, "kept for the day of buffer");
        assert_eq!(st.gc(1_000 + PIN_IDLE_SECS + 24 * 3_600 + 1), 1);
        assert_eq!(st.len(), 0);
    }

    #[test]
    fn standing_is_counted_on_distinct_days_and_survives_a_restart() {
        const DAY: u64 = 86_400;
        let dir = tempfile::tempdir().unwrap();
        let peer = vec![7u8; 33];
        let t0 = encrypted_file::unix_now() - 5 * DAY;
        {
            let mut st = PqPinStore::load_or_create(dir.path()).unwrap();
            for d in 0..4 {
                st.admit_v5(&peer, &[3u8; 32], t0 + d * DAY).unwrap();
                st.admit_v5(&peer, &[3u8; 32], t0 + d * DAY + 60).unwrap();
            }
            assert!(!st.pins[&peer].seen.tier().is_new());
            st.flush().unwrap();
        }
        let st = PqPinStore::load_or_create(dir.path()).unwrap();
        assert_eq!(st.pins[&peer].seen.days, 4);
    }

    #[test]
    fn a_file_from_before_standing_loads_as_established() {
        let dir = tempfile::tempdir().unwrap();
        let peer = vec![7u8; 33];
        let now = encrypted_file::unix_now();
        {
            let mut st = PqPinStore::load_or_create(dir.path()).unwrap();
            st.admit_v5(&peer, &[3u8; 32], now).unwrap();
            // Rewrite the file the way an older relay did: no standing.
            let mut doc = Doc { version: DOC_VERSION, peers: HashMap::new(), seen: HashMap::new() };
            doc.peers.insert(encrypted_file::hex_encode(&peer), (encrypted_file::hex_encode(&[3u8; 32]), now));
            let plain = serde_json::to_vec(&doc).unwrap();
            let cipher = encrypted_file::encrypt_with_aad(&st.key, &plain, AAD).unwrap();
            encrypted_file::write_atomic(&dir.path().join(FILE_NAME), &cipher).unwrap();
            st.dirty = false;
        }
        let st = PqPinStore::load_or_create(dir.path()).unwrap();
        assert_eq!(st.pins[&peer].seen.tier(), standing::Tier::Established);
    }

    #[test]
    fn persists_encrypted_and_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let peer = vec![7u8; 33];
        let now = encrypted_file::unix_now();
        {
            let mut st = PqPinStore::load_or_create(dir.path()).unwrap();
            st.admit_v5(&peer, &[3u8; 32], now).unwrap();
            st.flush().unwrap();
        }
        let bytes = std::fs::read(dir.path().join(FILE_NAME)).unwrap();
        assert!(!bytes.windows(5).any(|w| w == b"peers"), "the file is encrypted");
        let st = PqPinStore::load_or_create(dir.path()).unwrap();
        assert_eq!(st.len(), 1);
        assert_eq!(st.admit_plain(&peer, now + 1).unwrap_err(), Refusal::PlainHelloForPinnedPeer);
    }

    /// A slow disk must not hold the store lock while the file is written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_lock_is_free_while_the_file_is_written() {
        let dir = std::env::temp_dir().join(format!("pizzini-relay-pq-offlock-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let mut store = PqPinStore::load_or_create(&dir).unwrap();
        store.order.set_delay_ms(400);
        store.dirty = true;
        let store = crate::persist::assert_lock_free_during_flush(store, "pq pin").await;
        assert!(!store.dirty, "a finished write leaves nothing due");
        let _ = fs::remove_dir_all(&dir);
    }

}
