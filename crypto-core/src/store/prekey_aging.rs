//! Ageing of signed pre-keys and ML-KEM pre-keys. Every published bundle leaves one of each (about 5 KB with its
//! one-time key) that the snapshot writes again on every save, so without a rule the store only grows and every old
//! private key stays in each backup. The rules here keep what a peer can still use and drop the rest.
//!
//! Why 40 days: a bundle is never queued at the relay, the sender builds the session when it receives the bundle and
//! keeps attaching the PreKey header until the session is acknowledged, at most 30 days (libsignal
//! `MAX_UNACKNOWLEDGED_SESSION_AGE`). The frame that carries the header waits at most 7 days in the relay queue
//! (PROTOCOL.md, `clamp_ttl`). 30 + 7 = 37 days is the last moment a PreKey message can name the bundle; 3 more days
//! absorb a device clock that runs behind.
//!
//! Replay protection of the ML-KEM keys (libsignal's `base_keys_seen`) is not written to the snapshot. It does not need
//! to be: a PreKey message must name a one-time key (checked in `seal_receive`), the first use removes that key from the
//! persisted store, and a repeat then fails with an invalid pre-key id or is seen as a duplicate of the stored session.

use super::*;
use libsignal_protocol::{InMemKyberPreKeyStore, InMemSignedPreKeyStore};

/// How long a signed or ML-KEM pre-key is kept after it was made (see the module comment).
pub const PREKEY_RETENTION_MS: u64 = 40 * 24 * 60 * 60 * 1000;
/// Newest pre-keys of each kind that age never removes, so a clock that jumped forward cannot empty the store.
pub const PREKEY_KEEP_NEWEST: usize = 8;
/// Most pre-keys of each kind kept. 128 are about 0.65 MB of private ML-KEM keys, more than a person with 50
/// contacts uses in 40 days. Pre-keys named by an open served-bundle window may exceed it by `MAX_SERVED_BUNDLES`.
pub const MAX_PREKEYS_KEPT: usize = 128;

/// Ids to delete from `entries` (id, creation time in ms). The newest `PREKEY_KEEP_NEWEST` and every id in `protected`
/// stay. Of the rest, those older than the retention go, then the oldest until `MAX_PREKEYS_KEPT` remain.
fn select_victims(mut entries: Vec<(u32, u64)>, now_ms: u64, protected: &[u32]) -> Vec<u32> {
    entries.sort_by(|a, b| b.1.cmp(&a.1).then(b.0.cmp(&a.0)));
    let mut victims: Vec<u32> = Vec::new();
    for &(id, at) in entries.iter().skip(PREKEY_KEEP_NEWEST) {
        if !protected.contains(&id) && now_ms.saturating_sub(at) > PREKEY_RETENTION_MS {
            victims.push(id);
        }
    }
    let mut remaining = entries.len() - victims.len();
    for &(id, _) in entries.iter().skip(PREKEY_KEEP_NEWEST).rev() {
        if remaining <= MAX_PREKEYS_KEPT {
            break;
        }
        if !protected.contains(&id) && !victims.contains(&id) {
            victims.push(id);
            remaining -= 1;
        }
    }
    victims
}

/// The id `steps` ids after `id`, counting like `next_id` (wrapping, 0 is never an id).
fn id_plus(id: u32, steps: u32) -> u32 {
    match id.wrapping_add(steps) {
        0 => 1,
        n => n,
    }
}

impl DeviceStore {
    /// Delete signed and ML-KEM pre-keys that no peer can use any more, with the one-time key made in the same
    /// publication. Nothing is touched while there is nothing to delete, so the running replay set of the ML-KEM
    /// store survives an ordinary call.
    pub(super) fn prune_prekeys(&mut self, now_ms: u64) {
        let open: Vec<&ServedBundle> =
            self.served_bundles.iter().filter(|b| now_ms.saturating_sub(b.at_ms) < SERVED_BUNDLE_WINDOW_MS).collect();
        let protected_signed: Vec<u32> = open.iter().map(|b| b.signed_pre_key_id).collect();
        let protected_kyber: Vec<u32> = open.iter().map(|b| b.kyber_pre_key_id).collect();
        let protected_pre: Vec<u32> = open.iter().map(|b| b.pre_key_id).collect();

        let mut signed: Vec<(u32, u64)> = Vec::new();
        let mut signed_records = Vec::new();
        for id in self.inner.signed_pre_key_store.all_signed_pre_key_ids().map(|i| u32::from(*i)).collect::<Vec<_>>() {
            let Some(record) = self.inner.signed_pre_key_store.get_signed_pre_key(id.into()).now_or_never().and_then(Result::ok) else {
                continue;
            };
            let Ok(at) = record.timestamp() else { continue };
            signed.push((id, at.epoch_millis()));
            signed_records.push((id, record));
        }
        let mut kyber: Vec<(u32, u64)> = Vec::new();
        let mut kyber_records = Vec::new();
        for id in self.inner.kyber_pre_key_store.all_kyber_pre_key_ids().map(|i| u32::from(*i)).collect::<Vec<_>>() {
            let Some(record) = self.inner.kyber_pre_key_store.get_kyber_pre_key(id.into()).now_or_never().and_then(Result::ok) else {
                continue;
            };
            let Ok(at) = record.timestamp() else { continue };
            kyber.push((id, at.epoch_millis()));
            kyber_records.push((id, record));
        }

        let dead_signed = select_victims(signed, now_ms, &protected_signed);
        let dead_kyber = select_victims(kyber, now_ms, &protected_kyber);

        // A signed key and its one-time key are made together, `d` ids apart. That is only believed while the newest
        // signed key and the newest one-time key still show the same distance; otherwise no one-time key is deleted.
        let d = self.next_pre_key_id.wrapping_sub(self.next_signed_pre_key_id);
        let newest_signed = self.next_signed_pre_key_id.wrapping_sub(1);
        let newest_pre = self.next_pre_key_id.wrapping_sub(1);
        let held_signed = |id: u32| signed_records.iter().any(|(i, _)| *i == id);
        let held_pre = |id: u32| self.inner.pre_key_store.all_pre_key_ids().any(|i| u32::from(*i) == id);
        let in_step = newest_signed != 0
            && newest_pre != 0
            && held_signed(newest_signed)
            && held_pre(newest_pre)
            && id_plus(newest_signed, d) == newest_pre;
        let dead_pre: Vec<u32> = if in_step {
            dead_signed.iter().map(|s| id_plus(*s, d)).filter(|p| !protected_pre.contains(p) && held_pre(*p)).collect()
        } else {
            Vec::new()
        };

        if !dead_signed.is_empty() {
            self.inner.signed_pre_key_store = InMemSignedPreKeyStore::new();
            for (id, record) in &signed_records {
                if !dead_signed.contains(id) {
                    self.inner.signed_pre_key_store.save_signed_pre_key((*id).into(), record).now_or_never().expect("in-mem store is sync").ok();
                }
            }
        }
        if !dead_kyber.is_empty() {
            self.inner.kyber_pre_key_store = InMemKyberPreKeyStore::new();
            for (id, record) in &kyber_records {
                if !dead_kyber.contains(id) {
                    self.inner.kyber_pre_key_store.save_kyber_pre_key((*id).into(), record).now_or_never().expect("in-mem store is sync").ok();
                }
            }
        }
        for id in dead_pre {
            self.inner.pre_key_store.remove_pre_key(id.into()).now_or_never().expect("in-mem store is sync").ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 60 * 60 * 1000;
    const DAY: u64 = 24 * HOUR;
    const NOW: u64 = 1_800_000_000_000;

    fn put_signed(store: &mut DeviceStore, id: u32, at: u64) {
        let mut rng = OsRng.unwrap_err();
        let kp = KeyPair::generate(&mut rng);
        let sig = store.local_identity_keypair().private_key().calculate_signature(&kp.public_key.serialize(), &mut rng).unwrap();
        let record = SignedPreKeyRecord::new(id.into(), Timestamp::from_epoch_millis(at), &kp, &sig);
        store.inner.save_signed_pre_key(id.into(), &record).now_or_never().unwrap().unwrap();
    }

    fn put_kyber(store: &mut DeviceStore, id: u32, at: u64) {
        let mut rng = OsRng.unwrap_err();
        let kp = kem::KeyPair::generate(kem::KeyType::MLKEM1024, &mut rng);
        let sig = store.local_identity_keypair().private_key().calculate_signature(&kp.public_key.serialize(), &mut rng).unwrap();
        let record = KyberPreKeyRecord::new(id.into(), Timestamp::from_epoch_millis(at), &kp, &sig);
        store.inner.save_kyber_pre_key(id.into(), &record).now_or_never().unwrap().unwrap();
    }

    fn put_pre(store: &mut DeviceStore, id: u32) {
        let mut rng = OsRng.unwrap_err();
        let kp = KeyPair::generate(&mut rng);
        store.inner.save_pre_key(id.into(), &PreKeyRecord::new(id.into(), &kp)).now_or_never().unwrap().unwrap();
    }

    fn signed_ids(store: &DeviceStore) -> Vec<u32> {
        let mut v: Vec<u32> = store.inner.all_signed_pre_key_ids().map(|i| u32::from(*i)).collect();
        v.sort();
        v
    }

    fn kyber_ids(store: &DeviceStore) -> Vec<u32> {
        let mut v: Vec<u32> = store.inner.all_kyber_pre_key_ids().map(|i| u32::from(*i)).collect();
        v.sort();
        v
    }

    fn pre_ids(store: &DeviceStore) -> Vec<u32> {
        let mut v: Vec<u32> = store.inner.all_pre_key_ids().map(|i| u32::from(*i)).collect();
        v.sort();
        v
    }

    /// A store whose pre-keys are `count` publications, newest (highest id) made `i` hours before `NOW` for i = 0.. and
    /// one-time ids `OFFSET` above the signed ids, as `publish_bundle` makes them.
    const OFFSET: u32 = 1000;
    fn filled(count: u32, step_ms: u64) -> DeviceStore {
        filled_at(count, step_ms, NOW)
    }

    fn filled_at(count: u32, step_ms: u64, newest: u64) -> DeviceStore {
        let mut s = DeviceStore::fresh().unwrap();
        for i in 0..count {
            let id = count - i;
            let at = newest - i as u64 * step_ms;
            put_signed(&mut s, id, at);
            put_kyber(&mut s, id, at);
            put_pre(&mut s, id + OFFSET);
        }
        s.next_signed_pre_key_id = count + 1;
        s.next_kyber_pre_key_id = count + 1;
        s.next_pre_key_id = count + 1 + OFFSET;
        s
    }

    #[test]
    fn the_count_is_capped_and_the_one_time_keys_go_with_their_signed_key() {
        let mut s = filled(140, HOUR);
        s.prune_prekeys(NOW);
        // Ids 1..=12 are the twelve oldest.
        assert_eq!(signed_ids(&s), (13..=140).collect::<Vec<u32>>());
        assert_eq!(kyber_ids(&s), (13..=140).collect::<Vec<u32>>());
        assert_eq!(pre_ids(&s), (13..=140).map(|i| i + OFFSET).collect::<Vec<u32>>());
    }

    #[test]
    fn age_decides_and_the_newest_eight_and_open_windows_are_never_taken() {
        // Ten publications a day apart, newest first: ages 0 to 9 days.
        let mut s = filled(10, DAY);
        s.prune_prekeys(NOW + 31 * DAY);
        // Ages 31..=40 days: the oldest ones over 40 days (age 41 and more) do not exist yet, all stay.
        assert_eq!(signed_ids(&s).len(), 10);
        s.prune_prekeys(NOW + 33 * DAY);
        // Ages 33..=42 days; ids 1 and 2 (ages 42 and 41) are older than 40 days and are not among the newest eight.
        assert_eq!(signed_ids(&s), (3..=10).collect::<Vec<u32>>());
        assert_eq!(kyber_ids(&s), (3..=10).collect::<Vec<u32>>());
        assert_eq!(pre_ids(&s), (3..=10).map(|i| i + OFFSET).collect::<Vec<u32>>());

        // 39 days stay, 41 days go.
        let mut s = filled(10, DAY);
        s.prune_prekeys(NOW + 30 * DAY);
        assert_eq!(signed_ids(&s).len(), 10, "ages 30..=39 days stay");
        s.prune_prekeys(NOW + 32 * DAY);
        assert_eq!(signed_ids(&s).len(), 9, "the one of 41 days goes, 40 stays");

        // Five records of 400 days: all are among the newest eight.
        let mut s = filled(5, DAY);
        s.prune_prekeys(NOW + 400 * DAY);
        assert_eq!(signed_ids(&s).len(), 5);
        assert_eq!(kyber_ids(&s).len(), 5);
        assert_eq!(pre_ids(&s).len(), 5);

        // An open served-bundle window protects its keys even as the oldest over the cap.
        let mut s = filled(140, HOUR);
        s.served_bundles.push(ServedBundle {
            identity: vec![7; 33],
            device: 1,
            pre_key_id: 1 + OFFSET,
            signed_pre_key_id: 1,
            kyber_pre_key_id: 1,
            at_ms: NOW,
        });
        s.prune_prekeys(NOW);
        assert!(signed_ids(&s).contains(&1) && kyber_ids(&s).contains(&1) && pre_ids(&s).contains(&(1 + OFFSET)));
        assert_eq!(signed_ids(&s).len(), 128);
        // Over the cap the protected key counts like any other: with one more publication and the window over it goes.
        put_signed(&mut s, 141, NOW);
        s.next_signed_pre_key_id = 142;
        s.prune_prekeys(NOW + SERVED_BUNDLE_WINDOW_MS + 1);
        assert!(!signed_ids(&s).contains(&1));
    }

    #[test]
    fn nothing_is_deleted_when_the_step_between_the_id_counters_is_not_proven() {
        let mut s = filled(140, HOUR);
        // The newest one-time key is gone: the pairing is not believed, signed and ML-KEM keys still age.
        s.inner.pre_key_store.remove_pre_key((140 + OFFSET).into()).now_or_never().unwrap().unwrap();
        s.prune_prekeys(NOW);
        assert_eq!(signed_ids(&s).len(), 128);
        assert_eq!(pre_ids(&s).len(), 139);
    }

    #[test]
    fn a_replayed_first_message_does_not_start_a_session_after_a_restart() {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let (alice_id, bob_id) = (alice.identity_public_bytes(), bob.identity_public_bytes());
        bob.register_peer(&alice_id);
        alice.register_peer(&bob_id);
        alice.initiate_session(&bob_id, &bob.publish_bundle().unwrap()).unwrap();
        let first = alice.seal_send(&bob_id, &[1u8; 16], b"one").unwrap();
        assert!(bob.seal_receive(&first).unwrap().was_prekey);
        for pruned_between in [false, true] {
            let blob = bob.serialize().unwrap();
            let mut restarted = DeviceStore::from_serialized(&blob).unwrap();
            if pruned_between {
                restarted.prune_prekeys(NOW_FAR);
            }
            match restarted.seal_receive(&first) {
                Ok(r) => assert!(r.is_duplicate, "a replay must not be read as new"),
                Err(_) => {}
            }
        }
    }
    const NOW_FAR: u64 = u64::MAX / 4;

    #[test]
    fn fifty_bundles_stay_small_and_age_brings_the_blob_back_down() {
        let mut bob = DeviceStore::fresh().unwrap();
        let empty = bob.serialize().unwrap().len();
        for _ in 0..50 {
            bob.publish_bundle().unwrap();
        }
        let grown = bob.serialize().unwrap().len();
        println!("blob bytes: empty {empty}, after 50 bundles {grown}");
        assert!(grown < empty + 50 * 6 * 1024, "grown to {grown}");
        // 41 days later only the newest eight of each kind stay, then one new bundle is added.
        bob.prune_prekeys(now_millis() + 41 * DAY);
        bob.publish_bundle().unwrap();
        let aged = bob.serialize().unwrap().len();
        println!("blob bytes: after ageing and one bundle {aged}");
        assert_eq!(signed_ids(&bob).len(), PREKEY_KEEP_NEWEST + 1);
        assert_eq!(kyber_ids(&bob).len(), PREKEY_KEEP_NEWEST + 1);
        assert_eq!(pre_ids(&bob).len(), PREKEY_KEEP_NEWEST + 1);
        assert!(aged < empty + 9 * 6 * 1024, "aged blob {aged}");
        // The cap alone holds the count whatever the clock does: 128 after a prune, one more for the bundle just made.
        for _ in 0..140 {
            bob.publish_bundle().unwrap();
        }
        assert_eq!(signed_ids(&bob).len(), MAX_PREKEYS_KEPT + 1);
        assert_eq!(kyber_ids(&bob).len(), MAX_PREKEYS_KEPT + 1);
    }

    #[test]
    fn a_kept_bundle_still_opens_a_session_and_a_pruned_one_asks_for_a_refresh() {
        let mut bob = DeviceStore::fresh().unwrap();
        let bob_id = bob.identity_public_bytes();
        let old = bob.publish_bundle().unwrap();
        let mut bundles = Vec::new();
        for _ in 0..130 {
            bundles.push(bob.publish_bundle().unwrap());
        }
        // The first bundle and the first of the 130 are over the cap of 128 and gone, the last ones stay.
        let mut alice = DeviceStore::fresh().unwrap();
        let alice_id = alice.identity_public_bytes();
        bob.register_peer(&alice_id);
        alice.register_peer(&bob_id);
        alice.initiate_session(&bob_id, bundles.last().unwrap()).unwrap();
        let ok = alice.seal_send(&bob_id, &[1u8; 16], b"kept").unwrap();
        let got = bob.seal_receive(&ok).unwrap();
        assert!(got.was_prekey);
        assert_eq!(got.plaintext, b"kept");

        let mut carol = DeviceStore::fresh().unwrap();
        let carol_id = carol.identity_public_bytes();
        bob.register_peer(&carol_id);
        carol.register_peer(&bob_id);
        carol.initiate_session(&bob_id, &old).unwrap();
        let stale = carol.seal_send(&bob_id, &[2u8; 16], b"pruned").unwrap();
        assert!(matches!(bob.seal_receive(&stale), Err(SealReceiveError::Ratchet { .. })));
    }

    #[test]
    fn an_old_blob_with_many_pre_keys_is_pruned_on_load_and_saved_as_the_current_version() {
        // 140 publications that are all over 100 days old: only the newest eight of each kind survive the load.
        let mut s = filled_at(140, HOUR, now_millis() - 100 * DAY);
        let blob = s.serialize().unwrap();
        let mut loaded = DeviceStore::from_serialized(&blob).unwrap();
        assert_eq!(signed_ids(&loaded), (133..=140).collect::<Vec<u32>>());
        assert_eq!(kyber_ids(&loaded), (133..=140).collect::<Vec<u32>>());
        assert_eq!(pre_ids(&loaded), (133..=140).map(|i| i + OFFSET).collect::<Vec<u32>>());
        assert_eq!(loaded.serialize().unwrap()[0], STORE_VERSION);
    }
}
