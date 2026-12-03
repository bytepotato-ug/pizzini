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
//! Persistence: encrypted file like the other stores, flushed with them.

use crate::encrypted_file;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

const FILE_NAME: &str = "pq_pins.bin";
const KEY_FILE_NAME: &str = "pq_pins.key";
const AAD: &[u8] = b"pizzini.relay.pq-pins.v1";

/// Same bound as the device-auth store: a peer id needs a valid identity signature AND an ML-DSA signature to get a record,
/// and a record is a few dozen bytes.
pub const MAX_PEERS: usize = 50_000;
/// A pin not renewed by a v5 HELLO of the SAME `F` for this long no longer binds (see the module comment). Seven days is the
/// lifetime of an offline queued frame (docs/PROTOCOL.md 7.5): by then nothing is left at the relay that a takeover or a
/// reset could touch, so a longer pin protects nothing more. It counts from the last HELLO with the pinned `F` only, never from
/// a refused attempt, so someone who registered first has to keep connecting, every day, to hold the pin, and that is visible
/// in the operator's connection counts.
pub const PIN_IDLE_SECS: u64 = 7 * 24 * 60 * 60;
/// Records are dropped after this long without a HELLO (the pin only matters while it binds; kept a little longer so the table
/// is not rewritten every day).
pub const MAX_AGE_SECS: u64 = 90 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pin {
    fp: [u8; 32],
    last_seen: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The peer is pinned to another `Q_id` fingerprint.
    FingerprintDiffers,
    /// HELLO v3 or v4 for a peer with a live pin.
    PlainHelloForPinnedPeer,
    TableFull,
}

/// Frame type of the refusal notice the relay sends before it closes (docs/PROTOCOL.md 7.14.5a).
pub const FRAME_TYPE_REFUSED: u8 = 14;

impl Refusal {
    /// The reason byte of the notice. 3 is the full table (not a statement about this account).
    pub fn code(&self) -> u8 {
        match self {
            Refusal::FingerprintDiffers => 1,
            Refusal::PlainHelloForPinnedPeer => 2,
            Refusal::TableFull => 3,
        }
    }

    pub fn text(&self) -> &'static str {
        match self {
            Refusal::FingerprintDiffers => "this peer is pinned to another post-quantum identity",
            Refusal::PlainHelloForPinnedPeer => "this peer uses a post-quantum identity: HELLO v3 and v4 refused",
            Refusal::TableFull => "post-quantum pin table full",
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct Doc {
    version: u32,
    peers: HashMap<String, (String, u64)>,
}

pub struct PqPinStore {
    path: Option<PathBuf>,
    key: [u8; encrypted_file::KEY_LEN],
    pins: HashMap<Vec<u8>, Pin>,
    dirty: bool,
}

impl std::fmt::Debug for PqPinStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqPinStore").field("peers", &self.pins.len()).finish()
    }
}

impl PqPinStore {
    #[cfg(test)]
    pub fn in_memory() -> Self {
        PqPinStore { path: None, key: [0u8; encrypted_file::KEY_LEN], pins: HashMap::new(), dirty: false }
    }

    pub fn load_or_create(state_dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(state_dir)?;
        encrypted_file::restrict_permissions(state_dir, 0o700);
        let path = state_dir.join(FILE_NAME);
        let key = encrypted_file::load_or_create_key(&state_dir.join(KEY_FILE_NAME), "pq-pins")?;
        let mut pins = HashMap::new();
        match fs::read(&path) {
            Ok(bytes) => {
                let plain = encrypted_file::decrypt_with_aad(&key, &bytes, AAD)?;
                let doc: Doc = serde_json::from_slice(&plain).map_err(io::Error::other)?;
                let cutoff = encrypted_file::unix_now().saturating_sub(MAX_AGE_SECS);
                for (peer_hex, (fp_hex, last_seen)) in doc.peers {
                    let (Some(peer), Some(fp)) = (encrypted_file::hex_decode(&peer_hex), encrypted_file::hex_decode(&fp_hex)) else { continue };
                    let Ok(fp) = <[u8; 32]>::try_from(fp.as_slice()) else { continue };
                    if last_seen > cutoff && pins.len() < MAX_PEERS {
                        pins.insert(peer, Pin { fp, last_seen });
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(PqPinStore { path: Some(path), key, pins, dirty: false })
    }

    pub fn len(&self) -> usize {
        self.pins.len()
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
        match self.live(peer, now) {
            Some(p) if &p.fp != fp => return Err(Refusal::FingerprintDiffers),
            Some(_) => {}
            None => {
                if !self.pins.contains_key(peer) && self.pins.len() >= MAX_PEERS {
                    return Err(Refusal::TableFull);
                }
            }
        }
        // The stamp is renewed in memory on every accepted HELLO (the lapse counts from the last one). The file is rewritten only
        // when the fingerprint changed or the stamp moved by a day, so a reconnecting phone does not cause a disk write each time.
        let rewrite = self.pins.get(peer).map(|p| p.fp != *fp || now.saturating_sub(p.last_seen) >= 24 * 3600).unwrap_or(true);
        self.pins.insert(peer.to_vec(), Pin { fp: *fp, last_seen: now });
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

    fn persist(&self) -> io::Result<()> {
        let Some(path) = &self.path else { return Ok(()) };
        let mut doc = Doc { version: 1, peers: HashMap::new() };
        for (peer, p) in &self.pins {
            doc.peers.insert(encrypted_file::hex_encode(peer), (encrypted_file::hex_encode(&p.fp), p.last_seen));
        }
        let plain = serde_json::to_vec(&doc).map_err(io::Error::other)?;
        let cipher = encrypted_file::encrypt_with_aad(&self.key, &plain, AAD)?;
        encrypted_file::write_atomic(path, &cipher)
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        self.persist()?;
        self.dirty = false;
        Ok(())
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

    #[test]
    fn the_table_is_bounded() {
        let mut st = PqPinStore::in_memory();
        for i in 0..MAX_PEERS {
            st.pins.insert((i as u64).to_be_bytes().to_vec(), Pin { fp: [0; 32], last_seen: 5 });
        }
        assert_eq!(st.admit_v5(&[9u8; 33], &[1u8; 32], 10).unwrap_err(), Refusal::TableFull);
        assert_eq!(st.gc(5 + MAX_AGE_SECS + 1), MAX_PEERS);
        assert!(st.admit_v5(&[9u8; 33], &[1u8; 32], 5 + MAX_AGE_SECS + 2).is_ok());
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
}
