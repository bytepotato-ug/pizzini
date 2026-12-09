//! Per-device keys, the list key and device list rules (docs/PROTOCOL.md 11.9,
//! docs/DEVICES-AND-BACKUP.md section 3). Real libsignal stores: A1 is the
//! primary of an account, A2 a linked device, R a REMOVED device (it holds the
//! shared identity key and its own device key), B1 a contact.

use libsignal_protocol::{IdentityKeyPair, KeyPair};
use pizzini_crypto_core::device_list::{
    decode_signed, encode_signed, next_counter, signing_input, ListBody, ListEntry, ListError,
    TAG_IDENTITY, TAG_LIST,
};
use pizzini_crypto_core::{peer_ref, split_bundle_proof, DeviceStore, SealReceiveError};
use rand::rngs::OsRng;
use rand::TryRngCore as _;

/// Start of the test clock: the real clock, rounded down (the receiver also
/// bounds list counters against its own clock when a list rides on an envelope).
/// The test's "now", rounded down to 1000 s and read from the clock once per
/// test binary. Reading the clock on every call made the tests flaky: a run that
/// crossed a 1000-second boundary saw a newer t0() halfway through, so "the same
/// list again" carried a higher counter and was accepted instead of Stale.
fn t0() -> u64 {
    static T0: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *T0.get_or_init(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 1000 * 1000
    })
}

fn id(n: u8) -> [u8; 16] {
    [n; 16]
}

fn entries(devs: &[(u8, &DeviceStore)]) -> Vec<(u8, u64, Vec<u8>)> {
    devs.iter().map(|(i, s)| (*i, t0(), s.device_public_bytes())).collect()
}

struct World {
    a1: DeviceStore,
    a2: DeviceStore,
    r: DeviceStore,
    b1: DeviceStore,
    a_id: Vec<u8>,
    b_id: Vec<u8>,
}

/// A1 publishes a list naming A1 and A2; B and A2 accept it; sessions exist
/// between B and both devices of A, with bundle proofs.
fn world() -> World {
    let mut a1 = DeviceStore::fresh().unwrap();
    let a_id = a1.identity_public_bytes();
    let mut a2 = DeviceStore::from_identity(&a1.identity_keypair_bytes()).unwrap();
    a2.set_local_device(2).unwrap();
    // R: another device holding the identity key (it will be removed, or was never listed).
    let mut r = DeviceStore::from_identity(&a1.identity_keypair_bytes()).unwrap();
    r.set_local_device(3).unwrap();
    let mut b1 = DeviceStore::fresh().unwrap();
    let b_id = b1.identity_public_bytes();
    for s in [&mut a1, &mut a2, &mut r] {
        s.register_peer(&a_id);
        s.register_peer(&b_id);
    }
    b1.register_peer(&a_id);

    // B (a new app too) has published its own list, which A1 and A2 hold.
    let b_list = b1.sign_device_list(b1.next_list_counter(t0()), &entries(&[(1, &b1)])).unwrap();
    for s in [&mut a1, &mut a2, &mut r] {
        s.apply_device_list(&b_id, &b_list, t0()).unwrap();
    }
    let signed = a1
        .sign_device_list(a1.next_list_counter(t0()), &entries(&[(1, &a1), (2, &a2)]))
        .unwrap();
    a1.apply_device_list(&a_id, &signed, t0()).unwrap();
    a2.apply_device_list(&a_id, &signed, t0()).unwrap();
    b1.apply_device_list(&a_id, &signed, t0()).unwrap();

    // B <-> A1, B <-> A2, A1 <-> A2: every bundle is the requester-specific one.
    a1.initiate_session(&b_id, &b1.publish_bundle_for(&a_id).unwrap()).unwrap();
    a2.initiate_session(&b_id, &b1.publish_bundle_for(&a_id).unwrap()).unwrap();
    b1.initiate_session(&a_id, &a1.publish_bundle_for(&b_id).unwrap()).unwrap();
    b1.initiate_session(&peer_ref(&a_id, 2), &a2.publish_bundle_for(&b_id).unwrap()).unwrap();
    a1.initiate_session(&peer_ref(&a_id, 2), &a2.publish_bundle_for(&a_id).unwrap()).unwrap();
    a2.initiate_session(&a_id, &a1.publish_bundle_for(&a_id).unwrap()).unwrap();
    World { a1, a2, r, b1, a_id, b_id }
}

#[test]
fn listed_devices_talk_with_proofs() {
    let mut w = world();
    let m = w.a1.seal_send(&w.b_id, &id(1), b"from device 1").unwrap();
    let got = w.b1.seal_receive(&m).unwrap();
    assert_eq!((got.sender_device, got.plaintext.as_slice()), (1, &b"from device 1"[..]));
    let m = w.a2.seal_send(&w.b_id, &id(2), b"from device 2").unwrap();
    assert_eq!(w.b1.seal_receive(&m).unwrap().sender_device, 2);
    let m = w.b1.seal_send(&peer_ref(&w.a_id, 2), &id(3), b"to 2").unwrap();
    assert_eq!(w.a2.seal_receive(&m).unwrap().plaintext, b"to 2");
    // Sibling traffic is proven too.
    let m = w.a1.seal_send(&peer_ref(&w.a_id, 2), &id(4), b"transcript").unwrap();
    assert_eq!(w.a2.seal_receive(&m).unwrap().plaintext, b"transcript");
    let m = w.a2.seal_send(&w.a_id, &id(5), b"back").unwrap();
    assert_eq!(w.a1.seal_receive(&m).unwrap().sender_device, 2);
}

#[test]
fn a_removed_device_cannot_speak_as_device_one_or_any_listed_id() {
    let mut w = world();
    // R holds the identity key and its own device key. It claims device 1.
    // (It must be device 1 at set time, before it holds sessions.)
    let mut r1 = DeviceStore::from_identity(&w.r.identity_keypair_bytes()).unwrap();
    r1.register_peer(&w.b_id);
    // B's bundle has no proof requirement toward A's devices: B holds no list of itself here.
    r1.initiate_session(&w.b_id, &w.b1.publish_bundle_for(&w.a_id).unwrap()).unwrap();
    assert_eq!(r1.local_device(), 1);
    let forged = r1.seal_send(&w.b_id, &id(9), b"I am device 1").unwrap();
    assert!(
        matches!(w.b1.seal_receive(&forged), Err(SealReceiveError::DeviceProof)),
        "the certificate is signed by the shared identity key, the proof by the wrong device key"
    );
    // The same for device 2 (listed, with a different key than R's).
    let mut r2 = DeviceStore::from_identity(&w.r.identity_keypair_bytes()).unwrap();
    r2.set_local_device(2).unwrap();
    r2.register_peer(&w.b_id);
    r2.initiate_session(&w.b_id, &w.b1.publish_bundle_for(&w.a_id).unwrap()).unwrap();
    let forged = r2.seal_send(&w.b_id, &id(10), b"I am device 2").unwrap();
    assert!(matches!(w.b1.seal_receive(&forged), Err(SealReceiveError::DeviceProof)));
    // An id the list does not name at all.
    let forged = w.r.seal_send(&w.b_id, &id(11), b"I am device 3");
    // R has no session with B, so it cannot even build the message.
    assert!(forged.is_err());
    w.r.initiate_session(&w.b_id, &w.b1.publish_bundle_for(&w.a_id).unwrap()).unwrap();
    let forged = w.r.seal_send(&w.b_id, &id(11), b"I am device 3").unwrap();
    assert!(matches!(w.b1.seal_receive(&forged), Err(SealReceiveError::UnknownDevice)));
    // And nothing it sent changed B's real sessions: device 1 still works.
    let m = w.a1.seal_send(&w.b_id, &id(12), b"still me").unwrap();
    assert_eq!(w.b1.seal_receive(&m).unwrap().plaintext, b"still me");
}

#[test]
fn a_removed_device_cannot_publish_a_list_or_a_bundle_for_another_id() {
    let mut w = world();
    // No list key on a linked device.
    assert!(w.r.sign_device_list(t0() as u32 + 5, &entries(&[(1, &w.r)])).is_err());
    assert!(w.a2.sign_device_list(t0() as u32 + 5, &entries(&[(1, &w.a2)])).is_err());
    // Forged by hand: identity key (it has it) plus a list key of its own.
    let id_kp = IdentityKeyPair::try_from(w.r.identity_keypair_bytes().as_slice()).unwrap();
    let evil = KeyPair::generate(&mut OsRng.unwrap_err());
    let body = ListBody {
        counter: t0() as u32 + 10,
        list_pub: evil.public_key.serialize().to_vec(),
        entries: vec![ListEntry { id: 1, added_at: t0(), device_pub: w.r.device_public_bytes() }],
    };
    let bytes = body.encode();
    let mut rng = OsRng.unwrap_err();
    let isig = id_kp.private_key().calculate_signature(&signing_input(TAG_IDENTITY, &bytes), &mut rng).unwrap();
    let lsig = evil.private_key.calculate_signature(&signing_input(TAG_LIST, &bytes), &mut rng).unwrap();
    let forged = encode_signed(&bytes, &isig, &lsig);
    assert!(decode_signed(&forged, 5).is_ok(), "well formed and correctly signed, by the wrong list key");
    assert_eq!(w.b1.apply_device_list(&w.a_id, &forged, t0()).unwrap_err(), ListError::ListKeyMismatch);
    assert_eq!(w.a2.apply_device_list(&w.a_id, &forged, t0()).unwrap_err(), ListError::ListKeyMismatch);
    // The counter 0xFFFFFFFF lock-out is not possible either.
    let body = ListBody { counter: u32::MAX, ..body };
    let bytes = body.encode();
    let isig = id_kp.private_key().calculate_signature(&signing_input(TAG_IDENTITY, &bytes), &mut rng).unwrap();
    let lsig = evil.private_key.calculate_signature(&signing_input(TAG_LIST, &bytes), &mut rng).unwrap();
    assert_eq!(
        w.b1.apply_device_list(&w.a_id, &encode_signed(&bytes, &isig, &lsig), t0()).unwrap_err(),
        ListError::ListKeyMismatch
    );
    assert_eq!(w.b1.peer_list_counter(&w.a_id), Some(t0() as u32), "B's accepted list did not move");

    // A bundle for another id: R claims device 1, and device 2 and 3.
    let mut as_one = DeviceStore::from_identity(&w.r.identity_keypair_bytes()).unwrap();
    let fake_one = as_one.publish_bundle_for(&w.b_id).unwrap();
    assert!(w.b1.initiate_session(&w.a_id, &fake_one).is_err(), "no proof at all");
    // With R's own proof (it only has its own key): valid signature, wrong key.
    as_one.apply_device_list(&w.a_id, &w.a1.sign_device_list(w.a1.next_list_counter(t0()), &entries(&[(1, &w.a1), (2, &w.a2)])).unwrap(), t0()).unwrap();
    let proved = as_one.publish_bundle_for(&w.a_id).unwrap();
    assert!(split_bundle_proof(&proved).unwrap().1.is_some());
    assert!(w.b1.initiate_session(&w.a_id, &proved).is_err(), "R's key is not the key listed for device 1");
    let mut as_two = DeviceStore::from_identity(&w.r.identity_keypair_bytes()).unwrap();
    as_two.set_local_device(2).unwrap();
    as_two.apply_device_list(&w.a_id, &w.a1.sign_device_list(w.a1.next_list_counter(t0()), &entries(&[(1, &w.a1), (2, &w.a2)])).unwrap(), t0()).unwrap();
    assert!(w.b1.initiate_session(&peer_ref(&w.a_id, 2), &as_two.publish_bundle_for(&w.a_id).unwrap()).is_err());
    let mut as_three = w.r;
    as_three.apply_device_list(&w.a_id, &w.a1.sign_device_list(w.a1.next_list_counter(t0()), &entries(&[(1, &w.a1), (2, &w.a2)])).unwrap(), t0()).unwrap();
    assert!(w.b1.initiate_session(&peer_ref(&w.a_id, 3), &as_three.publish_bundle_for(&w.a_id).unwrap()).is_err(), "device 3 is not listed");
    // The plain entry point cannot be used to dodge the check.
    assert!(w.b1.initiate_session(&w.a_id, &w.a1.publish_bundle().unwrap()).is_err());
    // The genuine, proved bundle still works.
    assert!(w.b1.initiate_session(&w.a_id, &w.a1.publish_bundle_for(&w.b_id).unwrap()).is_ok());
}

#[test]
fn a_removal_list_cuts_the_removed_device_off() {
    let mut w = world();
    // A1 removes device 2: new list with device 1 only. B and A1 apply it.
    let c = w.a1.next_list_counter(t0() + 60);
    let signed = w.a1.sign_device_list(c, &entries(&[(1, &w.a1)])).unwrap();
    w.a1.apply_device_list(&w.a_id, &signed, t0() + 60).unwrap();
    w.b1.apply_device_list(&w.a_id, &signed, t0() + 60).unwrap();
    // The removed A2 still has its old gate, but B refuses it before decrypting.
    let m = w.a2.seal_send(&w.b_id, &id(20), b"I was removed").unwrap();
    assert!(matches!(w.b1.seal_receive(&m), Err(SealReceiveError::UnknownDevice)));
    let m = w.a2.seal_send(&w.a_id, &id(21), b"to my old primary").unwrap();
    assert!(matches!(w.a1.seal_receive(&m), Err(SealReceiveError::UnknownDevice)));
    // The host forgets the removed device's session on its side.
    w.b1.forget_peer(&peer_ref(&w.a_id, 2));
    w.a1.forget_peer(&peer_ref(&w.a_id, 2));
    assert!(w.b1.seal_send(&peer_ref(&w.a_id, 2), &id(22), b"no session any more").is_err());
}

#[test]
fn list_key_is_pinned_on_first_use_and_counter_rules_hold() {
    let mut w = world();
    // Stale: the same list again, and an older counter.
    let same = w.a1.sign_device_list(t0() as u32, &entries(&[(1, &w.a1), (2, &w.a2)])).unwrap();
    assert_eq!(w.b1.apply_device_list(&w.a_id, &same, t0()).unwrap_err(), ListError::Stale);
    let older = w.a1.sign_device_list(t0() as u32 - 1, &entries(&[(1, &w.a1)])).unwrap();
    assert_eq!(w.b1.apply_device_list(&w.a_id, &older, t0()).unwrap_err(), ListError::Stale);
    // Counter derived from time: max(last + 1, now).
    assert_eq!(next_counter(None, 1_000), 1_000);
    assert_eq!(next_counter(Some(1_000), 1_000), 1_001, "two lists in one second");
    assert_eq!(next_counter(Some(2_000), 1_000), 2_001, "a clock that went back");
    assert_eq!(next_counter(Some(1_000), 5_000), 5_000);
    assert_eq!(next_counter(Some(u32::MAX), 5_000), u32::MAX, "saturates");
    // A counter more than two days ahead of the receiver's clock is refused.
    let far = w.a1.sign_device_list((t0() + 3 * 86_400) as u32, &entries(&[(1, &w.a1)])).unwrap();
    assert_eq!(w.b1.apply_device_list(&w.a_id, &far, t0()).unwrap_err(), ListError::CounterTooFar);
    // Within two days is fine.
    let near = w.a1.sign_device_list((t0() + 86_400) as u32, &entries(&[(1, &w.a1)])).unwrap();
    assert!(w.b1.apply_device_list(&w.a_id, &near, t0()).is_ok());
    // A brand-new contact pins the key of the first list it ever accepts (TOFU) ...
    let mut c = DeviceStore::fresh().unwrap();
    c.register_peer(&w.a_id);
    c.apply_device_list(&w.a_id, &near, t0()).unwrap();
    assert_eq!(c.peer_list(&w.a_id).unwrap().list_pub, w.a1.list_public_bytes().unwrap());
    // ... and then only that key: a primary that lost its list key and made a new
    // one (a backup from before the key existed) is refused by everyone who pinned.
    let id_kp = IdentityKeyPair::try_from(w.a1.identity_keypair_bytes().as_slice()).unwrap();
    let evil = KeyPair::generate(&mut OsRng.unwrap_err());
    let forged = |counter: u32| {
        let body = ListBody {
            counter,
            list_pub: evil.public_key.serialize().to_vec(),
            entries: vec![ListEntry { id: 1, added_at: t0(), device_pub: w.a1.device_public_bytes() }],
        };
        let bytes = body.encode();
        let mut rng = OsRng.unwrap_err();
        let i = id_kp.private_key().calculate_signature(&signing_input(TAG_IDENTITY, &bytes), &mut rng).unwrap();
        let l = evil.private_key.calculate_signature(&signing_input(TAG_LIST, &bytes), &mut rng).unwrap();
        encode_signed(&bytes, &i, &l)
    };
    assert_eq!(c.apply_device_list(&w.a_id, &forged(t0() as u32 + 500_000), t0()).unwrap_err(), ListError::ListKeyMismatch);
    // The honest limit of trust on first use: a contact that has NOT yet accepted any
    // list takes whichever valid list reaches it first (identity key holders only).
    let mut late = DeviceStore::fresh().unwrap();
    late.register_peer(&w.a_id);
    late.apply_device_list(&w.a_id, &forged(t0() as u32), t0()).unwrap();
    assert_eq!(late.apply_device_list(&w.a_id, &near, t0()).unwrap_err(), ListError::ListKeyMismatch);
    // A list for an owner that is not a contact is refused.
    let stranger = DeviceStore::fresh().unwrap();
    let mut d = DeviceStore::fresh().unwrap();
    let sl = stranger.sign_device_list(t0() as u32, &entries(&[(1, &stranger)])).unwrap();
    assert_eq!(
        d.apply_device_list(&stranger.identity_public_bytes(), &sl, t0()).unwrap_err(),
        ListError::UnknownOwner
    );
    // A list signed for another identity does not verify as ours.
    assert_eq!(
        w.b1.apply_device_list(&w.a_id, &sl, t0()).unwrap_err(),
        ListError::BadIdentitySignature
    );
}

#[test]
fn a_restored_primary_publishes_lists_contacts_accept() {
    let mut w = world();
    // Backup at counter t0(); afterwards the primary publishes two more lists
    // (counters t0()+1 and t0()+2 are what "last + 1" would give inside one second).
    let backup = w.a1.serialize_export().unwrap();
    for (i, t) in [(1u32, t0() + 1), (2, t0() + 2)] {
        let s = w.a1.sign_device_list(w.a1.next_list_counter(t), &entries(&[(1, &w.a1), (2, &w.a2)])).unwrap();
        assert_eq!(w.a1.peer_list_counter(&w.a_id), Some(t0() as u32 + i - 1));
        w.a1.apply_device_list(&w.a_id, &s, t).unwrap();
        w.b1.apply_device_list(&w.a_id, &s, t).unwrap();
    }
    assert_eq!(w.b1.peer_list_counter(&w.a_id), Some(t0() as u32 + 2));
    // Restore on a new phone: the export has the list key but not the device key.
    let mut restored = DeviceStore::from_serialized(&backup).unwrap();
    assert!(restored.holds_list_key());
    assert_ne!(restored.device_public_bytes(), w.a1.device_public_bytes(), "a restore makes a new device key");
    assert!(!restored.own_device_key_listed(), "the list still names the old key");
    assert_eq!(restored.peer_list_counter(&w.a_id), Some(t0() as u32), "the backup is behind the contacts");
    // A week later (the restore happens in the future), it publishes with the clock.
    let now = t0() + 7 * 86_400;
    let c = restored.next_list_counter(now);
    assert_eq!(c as u64, now, "the counter follows the clock, not the stale copy");
    let s = restored.sign_device_list(c, &entries(&[(1, &restored), (2, &w.a2)])).unwrap();
    restored.apply_device_list(&w.a_id, &s, now).unwrap();
    assert!(restored.own_device_key_listed());
    w.b1.apply_device_list(&w.a_id, &s, now).expect("contacts accept the restored primary's list");
    // After the list, the restored primary's envelopes verify (new key, same list key).
    restored.register_peer(&w.b_id);
    restored.initiate_session(&w.b_id, &w.b1.publish_bundle_for(&w.a_id).unwrap()).unwrap();
    let m = restored.seal_send(&w.b_id, &id(30), b"back from a backup").unwrap();
    assert_eq!(w.b1.seal_receive(&m).unwrap().plaintext, b"back from a backup");
}

#[test]
fn a_new_key_reaches_a_contact_that_has_not_seen_the_list_yet() {
    let mut w = world();
    let backup = w.a1.serialize_export().unwrap();
    let mut restored = DeviceStore::from_serialized(&backup).unwrap();
    let now = t0() + 86_400;
    let s = restored
        .sign_device_list(restored.next_list_counter(now), &entries(&[(1, &restored), (2, &w.a2)]))
        .unwrap();
    restored.apply_device_list(&w.a_id, &s, now).unwrap();
    restored.initiate_session(&w.b_id, &w.b1.publish_bundle_for(&w.a_id).unwrap()).unwrap();
    // B has NOT received the list. The first envelope carries it, and is accepted.
    assert_eq!(w.b1.peer_list_counter(&w.a_id), Some(t0() as u32));
    // (the list sits inside the padding, so the message must leave room for it:
    // 300 bytes use the 1024 byte bucket, which has it)
    let text = vec![b'm'; 300];
    let m = restored.seal_send(&w.b_id, &id(31), &text).unwrap();
    assert_eq!(w.b1.seal_receive(&m).unwrap().plaintext, text);
    assert_eq!(w.b1.peer_list_counter(&w.a_id), Some(s_counter(&s)));
    // The attachment stops after three envelopes per recipient and list, and the
    // size of the envelope never shows whether a list is inside: all five are alike.
    let sizes: Vec<usize> = (0..5)
        .map(|i| restored.seal_send(&w.b_id, &id(40 + i), &text).unwrap().len())
        .collect();
    assert!(sizes.iter().all(|n| *n == sizes[0]), "{sizes:?}");
    // A forged attachment (the thief's own list key) is ignored and the envelope refused.
    let mut thief = DeviceStore::from_identity(&w.a1.identity_keypair_bytes()).unwrap();
    thief.register_peer(&w.b_id);
    let evil = KeyPair::generate(&mut OsRng.unwrap_err());
    let id_kp = IdentityKeyPair::try_from(w.a1.identity_keypair_bytes().as_slice()).unwrap();
    let body = ListBody {
        counter: t0() as u32 + 100_000,
        list_pub: evil.public_key.serialize().to_vec(),
        entries: vec![ListEntry { id: 1, added_at: t0(), device_pub: thief.device_public_bytes() }],
    };
    let bytes = body.encode();
    let mut rng = OsRng.unwrap_err();
    let i = id_kp.private_key().calculate_signature(&signing_input(TAG_IDENTITY, &bytes), &mut rng).unwrap();
    let l = evil.private_key.calculate_signature(&signing_input(TAG_LIST, &bytes), &mut rng).unwrap();
    thief.apply_device_list(&w.a_id, &encode_signed(&bytes, &i, &l), t0()).unwrap();
    thief.initiate_session(&w.b_id, &w.b1.publish_bundle_for(&w.a_id).unwrap()).unwrap();
    let forged = thief.seal_send(&w.b_id, &id(60), &vec![b't'; 300]).unwrap();
    assert!(matches!(w.b1.seal_receive(&forged), Err(SealReceiveError::DeviceProof)));
    assert_eq!(w.b1.peer_list(&w.a_id).unwrap().list_pub, w.a1.list_public_bytes().unwrap());
}

fn s_counter(signed: &[u8]) -> u32 {
    decode_signed(signed, 5).unwrap().body.counter
}

#[test]
fn the_device_key_never_leaves_in_an_export() {
    let mut w = world();
    let full = w.a2.serialize().unwrap();
    let export = w.a2.serialize_export().unwrap();
    assert!(export.len() < full.len());
    let kept = DeviceStore::from_serialized(&full).unwrap();
    assert_eq!(kept.device_public_bytes(), w.a2.device_public_bytes());
    let restored = DeviceStore::from_serialized(&export).unwrap();
    assert_ne!(restored.device_public_bytes(), w.a2.device_public_bytes());
    assert!(!restored.holds_list_key(), "a linked device never had the list key");
    // The private bytes of A2's key are nowhere in the export.
    let secret = w.a2.device_private_bytes();
    assert!(!export.windows(32).any(|win| win == secret.as_slice()));
    assert!(full.windows(32).any(|win| win == secret.as_slice()), "the local blob does keep it");
    // The primary's export keeps the list key (a restored primary keeps publishing).
    let a1_export = w.a1.serialize_export().unwrap();
    assert!(DeviceStore::from_serialized(&a1_export).unwrap().holds_list_key());
    // Provisioning builds a NEW store for the linked device: no list key.
    let fresh_for_link = DeviceStore::from_identity(&w.a1.identity_keypair_bytes()).unwrap();
    assert!(!fresh_for_link.holds_list_key());
}

#[test]
fn a_new_device_carries_its_own_key_into_the_provisioned_store() {
    // The new device made a throw-away store (its key is in the QR code),
    // the primary builds the provisioned store, the device puts its key back.
    let a1 = DeviceStore::fresh().unwrap();
    let throwaway = DeviceStore::fresh().unwrap();
    let mut provisioned = DeviceStore::from_identity(&a1.identity_keypair_bytes()).unwrap();
    provisioned.set_local_device(2).unwrap();
    assert_ne!(provisioned.device_public_bytes(), throwaway.device_public_bytes());
    provisioned.set_device_private(&throwaway.device_private_bytes()).unwrap();
    assert_eq!(provisioned.device_public_bytes(), throwaway.device_public_bytes());
}

#[test]
fn device_ids_are_never_reused() {
    let mut a1 = DeviceStore::fresh().unwrap();
    assert_eq!(a1.next_free_device_id(&[1]), Some(2));
    a1.mark_device_assigned(2);
    assert_eq!(a1.next_free_device_id(&[1]), Some(3), "2 was assigned once: not again, even when no device uses it");
    a1.mark_device_assigned(3);
    assert_eq!(a1.next_free_device_id(&[1, 4]), Some(5));
    a1.mark_device_assigned(5);
    a1.mark_device_assigned(4);
    assert_eq!(a1.next_free_device_id(&[1]), None, "exhausted: a new identity is needed");
    assert!(a1.device_id_ever_assigned(4) && !a1.device_id_ever_assigned(1));
    // The record survives the local blob and the export.
    let again = DeviceStore::from_serialized(&a1.serialize().unwrap()).unwrap();
    assert_eq!(again.next_free_device_id(&[1]), None);
    let restored = DeviceStore::from_serialized(&a1.serialize_export().unwrap()).unwrap();
    assert_eq!(restored.next_free_device_id(&[1]), None);
}

#[test]
fn bundles_stay_parseable_for_apps_without_lists() {
    let mut a1 = DeviceStore::fresh().unwrap();
    let mut b1 = DeviceStore::fresh().unwrap();
    let (a_id, b_id) = (a1.identity_public_bytes(), b1.identity_public_bytes());
    a1.register_peer(&b_id);
    b1.register_peer(&a_id);
    let plain = a1.publish_bundle().unwrap();
    // A requester we know nothing about gets exactly the old format.
    let for_b = a1.publish_bundle_for(&b_id).unwrap();
    assert!(split_bundle_proof(&for_b).unwrap().1.is_none());
    assert_eq!(for_b.len(), plain.len());
    // Once we hold the requester's list, the proof is appended (66 bytes).
    let b_list = b1.sign_device_list(b1.next_list_counter(t0()), &entries(&[(1, &b1)])).unwrap();
    a1.apply_device_list(&b_id, &b_list, t0()).unwrap();
    let for_b = a1.publish_bundle_for(&b_id).unwrap();
    let (bundle, proof) = split_bundle_proof(&for_b).unwrap();
    assert_eq!(proof.unwrap().len(), 64);
    assert_eq!(for_b.len(), bundle.len() + 66);
    // The same once the requester has sent us an envelope with a proof.
    let mut c = DeviceStore::fresh().unwrap();
    let c_id = c.identity_public_bytes();
    c.register_peer(&a_id);
    a1.register_peer(&c_id);
    assert!(!a1.peer_understands_device_keys(&c_id), "an app that never sent a proof or a list");
    let before = a1.publish_bundle_for(&c_id).unwrap();
    assert!(split_bundle_proof(&before).unwrap().1.is_none());
    c.initiate_session(&a_id, &a1.publish_bundle().unwrap()).unwrap();
    // A proof alone proves nothing without a list to check it against, so it does not count.
    let m = c.seal_send(&a_id, &id(50), b"hello").unwrap();
    a1.seal_receive(&m).unwrap();
    assert!(!a1.peer_understands_device_keys(&c_id), "an unverifiable proof is not a capability");
    // Once c's list reaches us (here attached inside the padding) and the proof checks out, it is.
    let c_list = c.sign_device_list(c.next_list_counter(t0()), &entries(&[(1, &c)])).unwrap();
    c.apply_device_list(&c_id, &c_list, t0()).unwrap();
    let m = c.seal_send(&a_id, &id(51), &vec![b'h'; 300]).unwrap();
    a1.seal_receive(&m).unwrap();
    assert!(a1.peer_understands_device_keys(&c_id));
    assert!(split_bundle_proof(&a1.publish_bundle_for(&c_id).unwrap()).unwrap().1.is_some());
    // The knowledge survives a restart.
    let mut again = DeviceStore::from_serialized(&a1.serialize().unwrap()).unwrap();
    assert!(split_bundle_proof(&again.publish_bundle_for(&c_id).unwrap()).unwrap().1.is_some());
}

#[test]
fn a_contact_without_a_list_keeps_todays_behaviour_as_device_one() {
    // An old app: no list. Its envelopes carry no proof, and are accepted as device 1.
    let mut old = DeviceStore::from_identity(&DeviceStore::fresh().unwrap().identity_keypair_bytes()).unwrap();
    let mut me = DeviceStore::fresh().unwrap();
    let (old_id, me_id) = (old.identity_public_bytes(), me.identity_public_bytes());
    old.register_peer(&me_id);
    me.register_peer(&old_id);
    old.initiate_session(&me_id, &me.publish_bundle().unwrap()).unwrap();
    let m = old.seal_send(&me_id, &id(40), b"hi").unwrap();
    assert_eq!(me.seal_receive(&m).unwrap().sender_device, 1);
    assert!(me.peer_list(&old_id).is_none());
}

#[test]
fn list_format_is_strict() {
    let a1 = DeviceStore::fresh().unwrap();
    let good = a1.sign_device_list(t0() as u32, &entries(&[(1, &a1)])).unwrap();
    assert!(decode_signed(&good, 5).is_ok());
    for cut in [0, 1, 38, good.len() - 1] {
        assert!(decode_signed(&good[..cut], 5).is_err());
    }
    let mut longer = good.clone();
    longer.push(0);
    assert!(decode_signed(&longer, 5).is_err());
    let mut v1 = good.clone();
    v1[0] = 1;
    assert!(decode_signed(&v1, 5).is_err());
    // Device 1 must be the key of the signer; a list without device 1 is not signable.
    let a2 = DeviceStore::from_identity(&a1.identity_keypair_bytes()).unwrap();
    assert!(a1.sign_device_list(t0() as u32, &entries(&[(1, &a2)])).is_err(), "device 1 must carry the signer's own key");
    assert!(a1.sign_device_list(t0() as u32, &[(2, t0(), a2.device_public_bytes())]).is_err());
    assert!(a1.sign_device_list(t0() as u32, &[]).is_err());
}
