//! Device authentication for HELLO version 4 (docs/PROTOCOL.md 7.13.2).
//!
//! Before this store, a v4 HELLO was signed only by the identity key, which every
//! device of an account holds (a removed or stolen one too) and the device id was
//! self-declared: a removed device could connect as device 1, drain that device's
//! queue (the relay deletes frames on delivery), replace its push token and fill
//! its chain cap. The relay now binds each `(peer id, device id)` to a device key.
//!
//! What it keeps per peer id (everything bounded, see the constants):
//!
//! * the **list key**, pinned the first time the relay sees a valid signed device
//!   list for the peer (trust on first use, exactly like a client's contact),
//!   with the counter and the device keys of the newest list seen under that key;
//! * the **device key** pinned for each device id on first sight.
//!
//! Admission of a HELLO v4 for `(peer, device, K)`:
//!
//! 1. A list that came with the HELLO (identity and list signatures verified by the
//!    caller with the shared `pizzini-device-list` code, counter not absurdly
//!    far ahead) is adopted if the peer has no pinned list key yet, or if it is
//!    signed by the pinned list key and its counter is strictly greater. A list under
//!    another key, or with an older or equal counter, is ignored (replay, older list).
//! 2. If the peer has a pinned list: the device must be named in the newest list with
//!    exactly the key `K`. A device absent from it, or named with another key, is refused.
//!    This is the only way a different key for the same `(peer, device)` is accepted:
//!    together with a newer list, signed by the pinned list key, that names it.
//! 3. If the peer has no pinned list: device 1 is pinned trust on first use (a different
//!    key for it is refused), every other device is refused (it can only exist with a list).
//!    A pin made into an empty slot without a list is **provisional**: the first valid
//!    list that names another key for device 1 replaces it, and device 1 counts as
//!    removed (its route and push target go). Every other pin stays firm, so pins
//!    stored before this mark existed are not weakened. The limit is the same as for
//!    every first sight: whoever shows the first valid list wins.
//!
//! A HELLO v3 (no device key) is refused for a peer whose device 1 has a pinned key:
//! otherwise the version byte would be a way around all of this.
//!
//! Persistence: encrypted file like the other stores, flushed with them (every few
//! seconds). A pin lost to a crash in that window is pinned again on the next HELLO.

use crate::encrypted_file;
use crate::persist::{Flushable, WriteJob, WriteOrder};
use crate::standing::{self, Seen, Tier};
use pizzini_device_list::SignedList;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

const FILE_NAME: &str = "device_auth.bin";
const KEY_FILE_NAME: &str = "device_auth.key";
const AAD: &[u8] = b"pizzini.relay.device-auth.v1";

/// On-disk document version.
const DOC_VERSION: u32 = 1;

/// A record not touched for this long is dropped (the pins are re-learned on the next HELLO).
pub const MAX_AGE_SECS: u64 = 180 * 24 * 60 * 60;
/// Longest signed list the relay reads from a HELLO: 5 devices, see `pizzini-device-list`.
pub const MAX_LIST_BYTES: usize = 6 + 33 + 5 * 42 + 4 + 2 * 64;
pub const MAX_DEVICES: u8 = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedList {
    pub list_pub: Vec<u8>,
    pub counter: u32,
    /// `(device id, device public key)` of the newest list, ascending ids.
    pub devices: Vec<(u8, Vec<u8>)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerAuth {
    pub list: Option<PinnedList>,
    /// Pinned device key per device id (index `id - 1`).
    pub keys: [Option<Vec<u8>>; MAX_DEVICES as usize],
    pub last_seen: u64,
    /// On how many distinct days the relay has seen this identity (see `standing`).
    pub seen: Seen,
    /// Device 1's key was pinned without any list: the first list may replace it.
    pub provisional: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The device is not named in the newest list of the peer.
    NotListed,
    /// The device is named in the list, but with another key than the HELLO's.
    WrongDeviceKey,
    /// Device 1 has another pinned key and no newer list vouches for the new one.
    PinnedKeyDiffers,
    /// A device other than 1 without any pinned list.
    NeedsList,
    /// HELLO v3 for a peer that has a pinned device key for device 1.
    V3ForPinnedPeer,
}

impl Refusal {
    pub fn text(&self) -> &'static str {
        match self {
            Refusal::NotListed => "device is not in the newest device list of this peer",
            Refusal::WrongDeviceKey => "device key differs from the one the newest device list names",
            Refusal::PinnedKeyDiffers => "device key differs from the pinned one and no newer list names it",
            Refusal::NeedsList => "a device other than 1 needs a device list",
            Refusal::V3ForPinnedPeer => "this peer uses device keys: HELLO v3 refused",
        }
    }
}

/// Outcome of an admitted HELLO: the devices that the list change took out (the
/// caller drops their live routes and push tokens) and the standing of the
/// identity after this sighting was counted.
#[derive(Debug, PartialEq, Eq)]
pub struct Admitted {
    pub removed_devices: Vec<u8>,
    pub tier: Tier,
}

#[derive(Serialize, Deserialize, Default)]
struct DocEntry {
    list_pub: Option<String>,
    counter: u32,
    devices: Vec<(u8, String)>,
    keys: Vec<(u8, String)>,
    last_seen: u64,
    /// Standing (see `standing`). A record written before these fields existed
    /// has all three at zero and is read as established.
    #[serde(default)]
    first_seen: u64,
    #[serde(default)]
    last_day: u32,
    #[serde(default)]
    days: u16,
    #[serde(default)]
    provisional: bool,
}

#[derive(Serialize, Deserialize, Default)]
struct Doc {
    /// Absent in nothing this relay ever wrote; read as 0 if it is.
    #[serde(default)]
    version: u32,
    peers: HashMap<String, DocEntry>,
}

pub struct DeviceAuthStore {
    path: Option<PathBuf>,
    key: [u8; encrypted_file::KEY_LEN],
    peers: HashMap<Vec<u8>, PeerAuth>,
    max_peers: usize,
    evicted: u64,
    dirty: bool,
    order: WriteOrder,
}

impl std::fmt::Debug for DeviceAuthStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceAuthStore").field("peers", &self.peers.len()).finish()
    }
}

impl DeviceAuthStore {
    #[cfg(test)]
    pub fn in_memory() -> Self {
        DeviceAuthStore { path: None, key: [0u8; encrypted_file::KEY_LEN], peers: HashMap::new(), max_peers: standing::MAX_PEERS, evicted: 0, dirty: false, order: WriteOrder::new() }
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
        let key = encrypted_file::load_or_create_key(&state_dir.join(KEY_FILE_NAME), "device-auth")?;
        let max_peers = standing::max_peers_from_env();
        let mut peers = HashMap::new();
        match fs::read(&path) {
            Ok(bytes) => {
                let plain = encrypted_file::open_state(&key, &bytes, AAD, &path)?;
                let doc: Doc = serde_json::from_slice(&plain).map_err(io::Error::other)?;
                encrypted_file::check_version(doc.version, DOC_VERSION, &path)?;
                let cutoff = encrypted_file::unix_now().saturating_sub(MAX_AGE_SECS);
                for (peer_hex, e) in doc.peers {
                    let Some(peer) = encrypted_file::hex_decode(&peer_hex) else { continue };
                    if e.last_seen <= cutoff || peers.len() >= max_peers {
                        continue;
                    }
                    if let Some(a) = decode_entry(e) {
                        peers.insert(peer, a);
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(DeviceAuthStore { path: Some(path), key, peers, max_peers, evicted: 0, dirty: false, order: WriteOrder::new() })
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// The limit of the table in force.
    pub fn max_peers(&self) -> usize {
        self.max_peers
    }

    /// Records given up to make room since the process started.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// The table is full and a new peer needs a record: give up one batch. Records of identities seen on fewer than four
    /// days go first, then the rest; within a class the one whose last HELLO is oldest.
    fn make_room(&mut self) {
        let candidates: Vec<((u8, u64), &Vec<u8>)> =
            self.peers.iter().map(|(k, p)| ((u8::from(!p.seen.tier().is_new()), p.last_seen), k)).collect();
        let over = (self.peers.len() + 1).saturating_sub(self.max_peers);
        let victims = standing::pick_victims(candidates, standing::eviction_batch(self.max_peers).max(over));
        for k in &victims {
            self.peers.remove(k);
        }
        self.evicted += victims.len() as u64;
        self.dirty = true;
    }

    /// Whether the relay has a record of this identity (it said HELLO v4 or v5
    /// at some point and was admitted).
    pub fn knows(&self, peer_id: &[u8]) -> bool {
        self.peers.contains_key(peer_id)
    }

    /// Standing of an identity. One the relay has no record of (HELLO v3 never
    /// makes one) is new.
    pub fn tier(&self, peer_id: &[u8]) -> Tier {
        self.peers.get(peer_id).map(|p| p.seen.tier()).unwrap_or(Tier::New)
    }

    /// A record of an identity that has been seen for long, as if it had been
    /// admitted on four different days (tests).
    #[cfg(test)]
    pub fn insert_established(&mut self, peer_id: &[u8]) {
        let rec = PeerAuth { seen: Seen::legacy(encrypted_file::unix_now()), last_seen: encrypted_file::unix_now(), ..PeerAuth::default() };
        self.peers.insert(peer_id.to_vec(), rec);
        self.dirty = true;
    }

    #[cfg(test)]
    pub fn peer(&self, peer_id: &[u8]) -> Option<&PeerAuth> {
        self.peers.get(peer_id)
    }

    /// HELLO v3 (no device key): refused for a peer whose device 1 has a pinned key.
    pub fn admit_v3(&self, peer_id: &[u8]) -> Result<(), Refusal> {
        match self.peers.get(peer_id) {
            Some(p) if p.keys[0].is_some() => Err(Refusal::V3ForPinnedPeer),
            _ => Ok(()),
        }
    }

    /// HELLO v4. `list` has been verified by the caller (both signatures, counter
    /// bound); `device_pub` is the key whose signature over the HELLO was verified.
    pub fn admit_v4(
        &mut self,
        peer_id: &[u8],
        device: u8,
        device_pub: &[u8],
        list: Option<&SignedList>,
        now: u64,
    ) -> Result<Admitted, Refusal> {
        // Work on a copy: nothing is stored unless the HELLO is admitted.
        let mut rec = self.peers.get(peer_id).cloned().unwrap_or_default();
        let mut removed = Vec::new();
        let first_pin = rec.list.is_none() && rec.keys[0].is_none();

        if let Some(l) = list {
            match &rec.list {
                None => {
                    // First list for this peer (trust on first use). One that contradicts a
                    // device key already pinned for the peer is not adopted: whoever pinned
                    // that key first is the device the account has used so far. A
                    // provisional pin gives way instead.
                    let contradicts = l.body.entries.iter().any(|e| {
                        matches!(&rec.keys[(e.id - 1) as usize], Some(k) if *k != e.device_pub)
                    });
                    if contradicts && rec.provisional {
                        // Only device 1 can have a pin without a list.
                        rec.keys = Default::default();
                        removed.push(1);
                    }
                    if !contradicts || rec.provisional {
                        rec.provisional = false;
                        rec.list = Some(PinnedList {
                        list_pub: l.body.list_pub.clone(),
                        counter: l.body.counter,
                            devices: l.body.entries.iter().map(|e| (e.id, e.device_pub.clone())).collect(),
                        });
                    }
                }
                Some(p) if p.list_pub == l.body.list_pub && l.body.counter > p.counter => {
                    for (id, _) in &p.devices {
                        if !l.body.entries.iter().any(|e| e.id == *id) {
                            removed.push(*id);
                        }
                    }
                    rec.provisional = false;
                    rec.list = Some(PinnedList {
                        list_pub: l.body.list_pub.clone(),
                        counter: l.body.counter,
                        devices: l.body.entries.iter().map(|e| (e.id, e.device_pub.clone())).collect(),
                    });
                }
                // Another list key, or not newer: ignored. The HELLO is judged against what is pinned.
                Some(_) => {}
            }
        }

        let slot = (device - 1) as usize;
        match &rec.list {
            Some(p) => match p.devices.iter().find(|(id, _)| *id == device) {
                None => return Err(Refusal::NotListed),
                Some((_, k)) if k.as_slice() != device_pub => return Err(Refusal::WrongDeviceKey),
                Some(_) => {}
            },
            None => {
                if device != 1 {
                    return Err(Refusal::NeedsList);
                }
                if let Some(k) = &rec.keys[slot] {
                    if k.as_slice() != device_pub {
                        return Err(Refusal::PinnedKeyDiffers);
                    }
                }
            }
        }
        // Admitted: pin the device key (a list that names it is the authority for a change).
        rec.keys[slot] = Some(device_pub.to_vec());
        if first_pin && rec.list.is_none() {
            rec.provisional = true;
        }
        // Keys of devices the list no longer names are forgotten.
        if let Some(p) = &rec.list {
            for (i, k) in rec.keys.iter_mut().enumerate() {
                if k.is_some() && !p.devices.iter().any(|(id, _)| *id as usize == i + 1) {
                    *k = None;
                }
            }
        }
        rec.last_seen = now;
        rec.seen.touch(now);
        let tier = rec.seen.tier();
        let changed = self.peers.get(peer_id) != Some(&rec);
        // Room is made only for a HELLO that is admitted, so a refused one cannot push anybody out.
        if !self.peers.contains_key(peer_id) && self.peers.len() >= self.max_peers {
            self.make_room();
        }
        self.peers.insert(peer_id.to_vec(), rec);
        if changed {
            self.dirty = true;
        }
        Ok(Admitted { removed_devices: removed, tier })
    }

    /// Drop records not seen for `MAX_AGE_SECS`. Returns how many.
    pub fn gc(&mut self, now: u64) -> usize {
        let cutoff = now.saturating_sub(MAX_AGE_SECS);
        let before = self.peers.len();
        self.peers.retain(|_, p| p.last_seen > cutoff);
        let n = before - self.peers.len();
        if n > 0 {
            self.dirty = true;
        }
        n
    }

    /// The job that writes the current state, or none for a store without a
    /// file. The document is built here, under the caller's lock.
    fn write_job(&self) -> Option<WriteJob> {
        let path = self.path.as_ref()?;
        let mut doc = Doc { version: DOC_VERSION, peers: HashMap::new() };
        for (peer, a) in &self.peers {
            let (list_pub, counter, devices) = match &a.list {
                Some(l) => (
                    Some(encrypted_file::hex_encode(&l.list_pub)),
                    l.counter,
                    l.devices.iter().map(|(i, k)| (*i, encrypted_file::hex_encode(k))).collect(),
                ),
                None => (None, 0, Vec::new()),
            };
            let keys = a
                .keys
                .iter()
                .enumerate()
                .filter_map(|(i, k)| k.as_ref().map(|k| ((i + 1) as u8, encrypted_file::hex_encode(k))))
                .collect();
            doc.peers.insert(
                encrypted_file::hex_encode(peer),
                DocEntry {
                    list_pub,
                    counter,
                    devices,
                    keys,
                    last_seen: a.last_seen,
                    first_seen: a.seen.first,
                    last_day: a.seen.last_day,
                    days: a.seen.days,
                    provisional: a.provisional,
                },
            );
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

impl Flushable for DeviceAuthStore {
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

impl Drop for DeviceAuthStore {
    fn drop(&mut self) {
        if self.dirty {
            if let Err(e) = self.persist() {
                eprintln!("[pizzini-relay] warn: DeviceAuthStore drop-flush failed: {e}");
            }
        }
    }
}

fn decode_entry(e: DocEntry) -> Option<PeerAuth> {
    let seen = if e.days == 0 && e.first_seen == 0 {
        Seen::legacy(e.last_seen)
    } else {
        Seen { first: e.first_seen, last_day: e.last_day, days: e.days }
    };
    let mut a = PeerAuth { last_seen: e.last_seen, seen, provisional: e.provisional, ..PeerAuth::default() };
    if let Some(lp) = e.list_pub {
        let list_pub = encrypted_file::hex_decode(&lp)?;
        if e.devices.is_empty() || e.devices.len() > MAX_DEVICES as usize {
            return None;
        }
        let mut devices = Vec::new();
        for (id, k) in e.devices {
            if id == 0 || id > MAX_DEVICES {
                return None;
            }
            devices.push((id, encrypted_file::hex_decode(&k)?));
        }
        a.list = Some(PinnedList { list_pub, counter: e.counter, devices });
    }
    for (id, k) in e.keys {
        if id == 0 || id > MAX_DEVICES {
            return None;
        }
        a.keys[(id - 1) as usize] = Some(encrypted_file::hex_decode(&k)?);
    }
    Some(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use libsignal_protocol::{IdentityKeyPair, KeyPair};
    use pizzini_device_list::{encode_signed, signing_input, verify_signed, ListBody, ListEntry, TAG_IDENTITY, TAG_LIST};
    use rand::TryRngCore;

    struct Acct {
        id: IdentityKeyPair,
        list: KeyPair,
        devs: Vec<KeyPair>,
    }
    fn acct() -> Acct {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        Acct {
            id: IdentityKeyPair::generate(&mut rng),
            list: KeyPair::generate(&mut rng),
            devs: (0..5).map(|_| KeyPair::generate(&mut rng)).collect(),
        }
    }
    impl Acct {
        fn id_bytes(&self) -> Vec<u8> {
            self.id.identity_key().serialize().to_vec()
        }
        fn dev(&self, d: u8) -> Vec<u8> {
            self.devs[(d - 1) as usize].public_key.serialize().to_vec()
        }
        fn signed(&self, ids: &[u8], counter: u32) -> SignedList {
            let body = ListBody {
                counter,
                list_pub: self.list.public_key.serialize().to_vec(),
                entries: ids.iter().map(|i| ListEntry { id: *i, added_at: 1, device_pub: self.dev(*i) }).collect(),
            }
            .encode();
            let mut rng = rand::rngs::OsRng.unwrap_err();
            let i = self.id.private_key().calculate_signature(&signing_input(TAG_IDENTITY, &body), &mut rng).unwrap();
            let l = self.list.private_key.calculate_signature(&signing_input(TAG_LIST, &body), &mut rng).unwrap();
            verify_signed(&self.id_bytes(), &encode_signed(&body, &i, &l), 5).unwrap()
        }
    }

    #[test]
    fn pins_the_list_and_refuses_everything_that_does_not_match() {
        let (a, mut st) = (acct(), DeviceAuthStore::in_memory());
        let id = a.id_bytes();
        let l1 = a.signed(&[1, 2], 10);
        st.admit_v4(&id, 1, &a.dev(1), Some(&l1), 100).unwrap();
        st.admit_v4(&id, 2, &a.dev(2), Some(&l1), 100).unwrap();
        // Wrong key for a listed device, a device that is not listed, no list for a new device.
        assert_eq!(st.admit_v4(&id, 2, &a.dev(3), None, 101).unwrap_err(), Refusal::WrongDeviceKey);
        assert_eq!(st.admit_v4(&id, 3, &a.dev(3), None, 101).unwrap_err(), Refusal::NotListed);
        // v3 is refused once device 1 is pinned.
        assert_eq!(st.admit_v3(&id).unwrap_err(), Refusal::V3ForPinnedPeer);
        // A list under another list key cannot replace the pinned one, whatever its counter.
        let mut thief = acct();
        thief.id = IdentityKeyPair::try_from(a.id.serialize().as_ref()).unwrap();
        let forged = thief.signed(&[1], 99_999);
        assert_eq!(st.admit_v4(&id, 1, &thief.dev(1), Some(&forged), 102).unwrap_err(), Refusal::WrongDeviceKey);
        // A newer list that drops device 2 reports it removed; the older one cannot bring it back.
        let l2 = a.signed(&[1], 20);
        let ok = st.admit_v4(&id, 1, &a.dev(1), Some(&l2), 103).unwrap();
        assert_eq!(ok.removed_devices, vec![2]);
        assert_eq!(st.admit_v4(&id, 2, &a.dev(2), Some(&l1), 104).unwrap_err(), Refusal::NotListed);
        assert_eq!(st.peer(&id).unwrap().list.as_ref().unwrap().counter, 20);
    }

    #[test]
    fn a_first_list_cannot_contradict_a_pinned_device_key() {
        let (a, mut st) = (acct(), DeviceAuthStore::in_memory());
        let id = a.id_bytes();
        // Device 1 is pinned without a list, firmly (a pin made before pins could be
        // provisional). A list naming another key for it is not adopted.
        st.admit_v4(&id, 1, &a.dev(1), None, 1).unwrap();
        st.peers.get_mut(&id).unwrap().provisional = false;
        let mut thief = acct();
        thief.id = IdentityKeyPair::try_from(a.id.serialize().as_ref()).unwrap();
        let forged = thief.signed(&[1], 7);
        assert_eq!(st.admit_v4(&id, 1, &thief.dev(1), Some(&forged), 2).unwrap_err(), Refusal::PinnedKeyDiffers);
        assert!(st.peer(&id).unwrap().list.is_none());
        // Without a list only device 1 gets in.
        assert_eq!(st.admit_v4(&id, 2, &a.dev(2), None, 3).unwrap_err(), Refusal::NeedsList);
    }

    /// An account whose device 1 key was pinned by someone without a list
    /// (it holds the identity key, not the account's list key).
    fn intruder(a: &Acct) -> Acct {
        let mut x = acct();
        x.id = IdentityKeyPair::try_from(a.id.serialize().as_ref()).unwrap();
        x
    }

    #[test]
    fn a_provisional_pin_is_replaced_by_the_first_list_and_the_intruder_stays_out() {
        let (a, mut st) = (acct(), DeviceAuthStore::in_memory());
        let (x, id) = (intruder(&a), a.id_bytes());
        assert!(st.admit_v4(&id, 1, &x.dev(1), None, 1).unwrap().removed_devices.is_empty());
        assert!(st.peer(&id).unwrap().provisional);
        // The intruder again, and the pin stays provisional.
        st.admit_v4(&id, 1, &x.dev(1), None, 2).unwrap();
        assert!(st.peer(&id).unwrap().provisional);
        let real = st.admit_v4(&id, 1, &a.dev(1), Some(&a.signed(&[1], 7)), 3).unwrap();
        assert_eq!(real.removed_devices, vec![1]);
        let rec = st.peer(&id).unwrap();
        assert!(!rec.provisional && rec.list.is_some());
        assert_eq!(rec.keys[0], Some(a.dev(1)));
        assert_eq!(st.admit_v4(&id, 1, &x.dev(1), None, 4).unwrap_err(), Refusal::WrongDeviceKey);
        assert_eq!(st.admit_v4(&id, 1, &x.dev(1), Some(&x.signed(&[1], 9)), 5).unwrap_err(), Refusal::WrongDeviceKey);
    }

    #[test]
    fn a_list_that_agrees_with_a_provisional_pin_removes_nothing() {
        let (a, mut st) = (acct(), DeviceAuthStore::in_memory());
        let id = a.id_bytes();
        st.admit_v4(&id, 1, &a.dev(1), None, 1).unwrap();
        let admitted = st.admit_v4(&id, 1, &a.dev(1), Some(&a.signed(&[1, 2], 1)), 2).unwrap();
        assert!(admitted.removed_devices.is_empty());
        assert!(!st.peer(&id).unwrap().provisional);
        // A pin that comes with its list is never provisional.
        let mut st = DeviceAuthStore::in_memory();
        st.admit_v4(&id, 1, &a.dev(1), Some(&a.signed(&[1], 1)), 1).unwrap();
        assert!(!st.peer(&id).unwrap().provisional);
    }

    /// Not a protection: whoever shows the first valid list wins, also against
    /// a genuine device whose pin is still provisional.
    #[test]
    fn a_listless_genuine_pin_can_be_displaced_by_a_list_with_another_list_key() {
        let (a, mut st) = (acct(), DeviceAuthStore::in_memory());
        let (x, id) = (intruder(&a), a.id_bytes());
        st.admit_v4(&id, 1, &a.dev(1), None, 1).unwrap();
        st.admit_v4(&id, 1, &x.dev(1), Some(&x.signed(&[1], 1)), 2).unwrap();
        assert_eq!(st.admit_v4(&id, 1, &a.dev(1), None, 3).unwrap_err(), Refusal::WrongDeviceKey);
    }

    #[test]
    fn the_provisional_mark_survives_a_restart_and_old_records_are_firm() {
        let dir = tempfile::tempdir().unwrap();
        let a = acct();
        let now = encrypted_file::unix_now();
        {
            let mut st = DeviceAuthStore::load_or_create(dir.path()).unwrap();
            st.admit_v4(&a.id_bytes(), 1, &a.dev(1), None, now).unwrap();
            st.flush().unwrap();
        }
        let st = DeviceAuthStore::load_or_create(dir.path()).unwrap();
        assert!(st.peer(&a.id_bytes()).unwrap().provisional);
        // A record without the field, as the release before wrote it.
        let old = format!(
            "{{\"version\":1,\"peers\":{{\"{}\":{{\"list_pub\":null,\"counter\":0,\"devices\":[],\"keys\":[[1,\"{}\"]],\"last_seen\":{now}}}}}}}",
            encrypted_file::hex_encode(&a.id_bytes()),
            encrypted_file::hex_encode(&a.dev(1)),
        );
        let sealed = encrypted_file::encrypt_with_aad(&st.key, old.as_bytes(), AAD).unwrap();
        encrypted_file::write_atomic(&dir.path().join(FILE_NAME), &sealed).unwrap();
        let st = DeviceAuthStore::load_or_create(dir.path()).unwrap();
        assert!(!st.peer(&a.id_bytes()).unwrap().provisional);
    }

    fn put(st: &mut DeviceAuthStore, key: u64, last_seen: u64, days: u16) {
        let seen = Seen { first: last_seen, last_day: (last_seen / 86_400) as u32, days };
        st.peers.insert(key.to_be_bytes().to_vec(), PeerAuth { last_seen, seen, ..PeerAuth::default() });
    }

    fn has(st: &DeviceAuthStore, key: u64) -> bool {
        st.peers.contains_key(&key.to_be_bytes().to_vec())
    }

    #[test]
    fn a_full_table_admits_a_new_peer_and_gives_up_the_oldest_new_one() {
        let mut st = DeviceAuthStore::in_memory();
        st.set_max_peers(100);
        // 90 identities seen on one day (new), 10 established ones whose last HELLO is the oldest of all.
        for i in 0..90 {
            put(&mut st, i, 1_000 + i, 1);
        }
        for i in 90..100 {
            put(&mut st, i, 10 + i, 9);
        }
        let a = acct();
        assert!(st.admit_v4(&a.id_bytes(), 1, &a.dev(1), None, 2_000).is_ok(), "no refusal at the cap");
        assert_eq!(st.len(), 100, "one batch of one went, one came");
        assert!(!has(&st, 0), "the new record with the oldest HELLO went");
        assert!(has(&st, 1) && (90..100).all(|i| has(&st, i)), "the established are kept while a new one can go");
        assert!(st.knows(&a.id_bytes()));
        assert_eq!(st.evicted(), 1);
        // A peer that has a record never makes room.
        st.admit_v4(&a.id_bytes(), 1, &a.dev(1), None, 2_001).unwrap();
        assert_eq!(st.evicted(), 1);
    }

    #[test]
    fn when_all_are_established_the_oldest_goes() {
        let mut st = DeviceAuthStore::in_memory();
        st.set_max_peers(100);
        for i in 0..100 {
            put(&mut st, i, 5_000 + (100 - i), 9);
        }
        let a = acct();
        st.admit_v4(&a.id_bytes(), 1, &a.dev(1), None, 6_000).unwrap();
        assert!(!has(&st, 99), "the one with the oldest last HELLO went");
        assert_eq!(st.len(), 100);
    }

    #[test]
    fn a_hello_that_is_refused_makes_no_room() {
        let mut st = DeviceAuthStore::in_memory();
        st.set_max_peers(100);
        for i in 0..100 {
            put(&mut st, i, 1_000 + i, 1);
        }
        // Device 2 without a list is refused for a peer the table does not know.
        let a = acct();
        assert_eq!(st.admit_v4(&a.id_bytes(), 2, &a.dev(2), None, 2_000).unwrap_err(), Refusal::NeedsList);
        assert_eq!(st.evicted(), 0);
        assert!((0..100).all(|i| has(&st, i)));
    }

    #[test]
    fn a_flood_of_throwaway_identities_cannot_lock_new_accounts_out() {
        let mut st = DeviceAuthStore::in_memory();
        st.set_max_peers(100);
        for _ in 0..250 {
            let a = acct();
            st.admit_v4(&a.id_bytes(), 1, &a.dev(1), None, 1_000).unwrap();
        }
        assert!(st.len() <= 100);
        let honest = acct();
        assert!(st.admit_v4(&honest.id_bytes(), 1, &honest.dev(1), None, 2_000).is_ok());
        assert!(st.knows(&honest.id_bytes()));
    }

    #[test]
    fn aged_records_still_free_the_table() {
        let mut st = DeviceAuthStore::in_memory();
        st.set_max_peers(100);
        for i in 0..100 {
            put(&mut st, i, 1_000, 1);
        }
        assert_eq!(st.gc(1_000 + MAX_AGE_SECS + 1), 100);
        assert_eq!(st.len(), 0);
    }

    #[test]
    fn an_identity_is_established_after_four_days_and_the_standing_is_kept_across_a_restart() {
        const DAY: u64 = 86_400;
        let dir = tempfile::tempdir().unwrap();
        let a = acct();
        let id = a.id_bytes();
        let t0 = encrypted_file::unix_now() - 5 * DAY;
        {
            let mut st = DeviceAuthStore::load_or_create(dir.path()).unwrap();
            assert_eq!(st.tier(&id), Tier::New, "unknown identities are new");
            for (i, expect) in [Tier::New, Tier::New, Tier::New, Tier::Established].into_iter().enumerate() {
                let now = t0 + i as u64 * DAY;
                let got = st.admit_v4(&id, 1, &a.dev(1), None, now).unwrap().tier;
                assert_eq!(got, expect, "after {} days", i + 1);
                // More HELLOs on the same day change nothing.
                assert_eq!(st.admit_v4(&id, 1, &a.dev(1), None, now + 60).unwrap().tier, expect);
            }
            st.flush().unwrap();
        }
        let st = DeviceAuthStore::load_or_create(dir.path()).unwrap();
        assert_eq!(st.tier(&id), Tier::Established);
        assert!(st.knows(&id));
    }

    #[test]
    fn a_record_written_before_standing_existed_loads_as_established() {
        let dir = tempfile::tempdir().unwrap();
        let a = acct();
        let id = a.id_bytes();
        {
            let mut st = DeviceAuthStore::load_or_create(dir.path()).unwrap();
            st.admit_v4(&id, 1, &a.dev(1), None, encrypted_file::unix_now()).unwrap();
            // Rewrite the file the way an older relay did: without the standing fields.
            let mut doc = Doc { version: DOC_VERSION, peers: HashMap::new() };
            for (peer, p) in &st.peers {
                let keys = p.keys.iter().enumerate().filter_map(|(i, k)| k.as_ref().map(|k| ((i + 1) as u8, encrypted_file::hex_encode(k)))).collect();
                doc.peers.insert(
                    encrypted_file::hex_encode(peer),
                    DocEntry { keys, last_seen: p.last_seen, ..DocEntry::default() },
                );
            }
            let plain = serde_json::to_vec(&doc).unwrap();
            let cipher = encrypted_file::encrypt_with_aad(&st.key, &plain, AAD).unwrap();
            encrypted_file::write_atomic(&dir.path().join(FILE_NAME), &cipher).unwrap();
            st.dirty = false;
        }
        let st = DeviceAuthStore::load_or_create(dir.path()).unwrap();
        assert_eq!(st.tier(&id), Tier::Established);
    }

    #[test]
    fn persists_and_reloads_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let a = acct();
        {
            let mut st = DeviceAuthStore::load_or_create(dir.path()).unwrap();
            let l = a.signed(&[1, 2], 10);
            st.admit_v4(&a.id_bytes(), 1, &a.dev(1), Some(&l), encrypted_file::unix_now()).unwrap();
            st.flush().unwrap();
        }
        let bytes = std::fs::read(dir.path().join(FILE_NAME)).unwrap();
        assert!(!bytes.windows(8).any(|w| w == b"list_pub"), "the file is encrypted");
        let mut st = DeviceAuthStore::load_or_create(dir.path()).unwrap();
        assert_eq!(st.len(), 1);
        assert_eq!(st.admit_v3(&a.id_bytes()).unwrap_err(), Refusal::V3ForPinnedPeer);
        assert_eq!(st.admit_v4(&a.id_bytes(), 2, &a.dev(3), None, encrypted_file::unix_now()).unwrap_err(), Refusal::WrongDeviceKey);
    }

    /// A slow disk must not hold the store lock while the file is written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_lock_is_free_while_the_file_is_written() {
        let dir = std::env::temp_dir().join(format!("pizzini-relay-auth-offlock-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let mut store = DeviceAuthStore::load_or_create(&dir).unwrap();
        store.order.set_delay_ms(400);
        store.dirty = true;
        let store = crate::persist::assert_lock_free_during_flush(store, "device auth").await;
        assert!(!store.dirty, "a finished write leaves nothing due");
        let _ = fs::remove_dir_all(&dir);
    }

}
