//! Second security review (2026-12-02): receive order, list attachment inside
//! the padding, list-key fingerprints from contact cards, no silent list-key
//! regeneration. Companion to `device_keys.rs`.

use pizzini_crypto_core::device_list::list_key_fingerprint;
use pizzini_crypto_core::{peer_ref, DeviceStore, SealReceiveError};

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

/// A1 primary, A2 listed, A3 not yet listed (it is about to be linked), B a contact
/// that holds the list of A1 and A2 only.
struct W {
    a1: DeviceStore,
    a2: DeviceStore,
    a3: DeviceStore,
    b1: DeviceStore,
    a_id: Vec<u8>,
    b_id: Vec<u8>,
}

fn world() -> W {
    let mut a1 = DeviceStore::fresh().unwrap();
    let a_id = a1.identity_public_bytes();
    let mut a2 = DeviceStore::from_identity(&a1.identity_keypair_bytes()).unwrap();
    a2.set_local_device(2).unwrap();
    let mut a3 = DeviceStore::from_identity(&a1.identity_keypair_bytes()).unwrap();
    a3.set_local_device(3).unwrap();
    let mut b1 = DeviceStore::fresh().unwrap();
    let b_id = b1.identity_public_bytes();
    for s in [&mut a1, &mut a2, &mut a3] {
        s.register_peer(&a_id);
        s.register_peer(&b_id);
    }
    b1.register_peer(&a_id);
    let b_list = b1.sign_device_list(b1.next_list_counter(t0()), &entries(&[(1, &b1)])).unwrap();
    for s in [&mut a1, &mut a2, &mut a3] {
        s.apply_device_list(&b_id, &b_list, t0()).unwrap();
    }
    let l1 = a1.sign_device_list(a1.next_list_counter(t0()), &entries(&[(1, &a1), (2, &a2)])).unwrap();
    a1.apply_device_list(&a_id, &l1, t0()).unwrap();
    a2.apply_device_list(&a_id, &l1, t0()).unwrap();
    b1.apply_device_list(&a_id, &l1, t0()).unwrap();
    a1.initiate_session(&b_id, &b1.publish_bundle_for(&a_id).unwrap()).unwrap();
    b1.initiate_session(&a_id, &a1.publish_bundle_for(&b_id).unwrap()).unwrap();
    W { a1, a2, a3, b1, a_id, b_id }
}

#[test]
fn an_attached_list_is_adopted_before_the_device_gate() {
    let mut w = world();
    // The primary lists device 3. B has not received that list yet.
    let now = t0() + 60;
    let l2 = w
        .a1
        .sign_device_list(w.a1.next_list_counter(now), &entries(&[(1, &w.a1), (2, &w.a2), (3, &w.a3)]))
        .unwrap();
    w.a1.apply_device_list(&w.a_id, &l2, now).unwrap();
    w.a3.apply_device_list(&w.a_id, &l2, now).unwrap();
    // Device 3 models an app that predates post-quantum device lists: a linked device of this build would add the device key proof
    // (about 5 KB) to its first message, which leaves room for the list in any case. This test is about the room in the bucket.
    w.a3.emulate_app_without_pq_lists(true);
    w.a3.initiate_session(&w.b_id, &w.b1.publish_bundle_for(&w.a_id).unwrap()).unwrap();
    let before = w.b1.peer_list_counter(&w.a_id);

    // A short message leaves no room for the list inside its bucket: refused as an unknown device,
    // and the refusal changes nothing (no list adopted, the ratchet did not move).
    let short = w.a3.seal_send(&w.b_id, &id(1), b"hi").unwrap();
    assert!(matches!(w.b1.seal_receive(&short), Err(SealReceiveError::UnknownDevice)));
    assert_eq!(w.b1.peer_list_counter(&w.a_id), before);

    // A message that carries the list in its padding is accepted although device 3 was not in
    // the list B held: the attached list is adopted FIRST, then the gate decides.
    let text = vec![b'x'; 300];
    let m = w.a3.seal_send(&w.b_id, &id(2), &text).unwrap();
    let got = w.b1.seal_receive(&m).expect("the list attached to the envelope introduces device 3");
    assert_eq!((got.sender_device, got.plaintext.as_slice()), (3, text.as_slice()));
    assert_eq!(w.b1.peer_list_counter(&w.a_id), w.a3.peer_list_counter(&w.a_id));
    // And B can answer device 3 and that works on the session the envelope created.
    let reply = w.b1.seal_send(&peer_ref(&w.a_id, 3), &id(3), b"welcome").unwrap();
    assert_eq!(w.a3.seal_receive(&reply).unwrap().plaintext, b"welcome");
}

#[test]
fn an_envelope_the_attached_list_does_not_clear_changes_nothing() {
    let mut w = world();
    // A removed device (3, never listed) attaches an OLD valid list: not newer, no help.
    let old = w.b1.peer_list(&w.a_id).unwrap().wire.clone();
    w.a3.apply_device_list(&w.a_id, &old, t0()).unwrap();
    w.a3.initiate_session(&w.b_id, &w.b1.publish_bundle_for(&w.a_id).unwrap()).unwrap();
    let m = w.a3.seal_send(&w.b_id, &id(4), &vec![b'y'; 300]).unwrap();
    assert!(matches!(w.b1.seal_receive(&m), Err(SealReceiveError::UnknownDevice)));
    // Device 1 is unharmed.
    let m = w.a1.seal_send(&w.b_id, &id(5), b"still me").unwrap();
    assert_eq!(w.b1.seal_receive(&m).unwrap().plaintext, b"still me");
}

#[test]
fn the_list_inside_the_padding_never_changes_the_envelope_size() {
    let mut w = world();
    // Every size and every message that would not fit a list: identical with and without one pending.
    let plain_small = w.a1.seal_send(&w.b_id, &id(6), b"hello").unwrap().len();
    let now = t0() + 120;
    let l2 = w.a1.sign_device_list(w.a1.next_list_counter(now), &entries(&[(1, &w.a1), (2, &w.a2)])).unwrap();
    w.a1.apply_device_list(&w.a_id, &l2, now).unwrap();
    let with_pending_small = w.a1.seal_send(&w.b_id, &id(7), b"hello").unwrap().len();
    assert_eq!(plain_small, with_pending_small, "a list that does not fit is not attached and not visible");
    let text = vec![b'z'; 300];
    let sizes: Vec<usize> = (0..6).map(|i| w.a1.seal_send(&w.b_id, &id(10 + i), &text).unwrap().len()).collect();
    assert!(sizes.iter().all(|n| *n == sizes[0]), "attached or not, the same size: {sizes:?}");
}

#[test]
fn a_list_key_fingerprint_from_the_card_closes_the_first_list_window() {
    let a = DeviceStore::fresh().unwrap();
    let a_id = a.identity_public_bytes();
    let mut b = DeviceStore::fresh().unwrap();
    b.register_peer(&a_id);
    let fp = list_key_fingerprint(&a.list_public_bytes().unwrap());
    assert!(b.pin_list_fingerprint(&a_id, &fp));
    assert_eq!(b.list_fingerprint(&a_id), Some((fp, false)), "from the card, not yet from a list");

    // A thief with the identity key but its own list key reaches B first.
    let mut thief = DeviceStore::from_identity(&a.identity_keypair_bytes()).unwrap();
    thief.generate_list_key();
    let tl = thief.sign_device_list(t0() as u32, &entries(&[(1, &thief)])).unwrap();
    assert_eq!(
        b.apply_device_list(&a_id, &tl, t0()).unwrap_err(),
        pizzini_crypto_core::device_list::ListError::ListKeyMismatch
    );
    // The real list is accepted and the fingerprint now comes from it; the pin survives a restart.
    let l = a.sign_device_list(t0() as u32, &entries(&[(1, &a)])).unwrap();
    b.apply_device_list(&a_id, &l, t0()).unwrap();
    assert_eq!(b.list_fingerprint(&a_id), Some((fp, true)));
    let again = DeviceStore::from_serialized(&b.serialize().unwrap()).unwrap();
    assert_eq!(again.list_fingerprint(&a_id), Some((fp, true)));
    // A fingerprint that disagrees with an accepted list is not pinned.
    assert!(!b.pin_list_fingerprint(&a_id, &[7u8; 16]));
    // Not a contact: no pin.
    let stranger = DeviceStore::fresh().unwrap().identity_public_bytes();
    assert!(!b.pin_list_fingerprint(&stranger, &fp));
    // Own fingerprint matches what the card carries.
    assert_eq!(a.own_list_fingerprint(), Some(fp));
}

#[test]
fn loading_an_older_backup_never_makes_a_list_key() {
    let mut a = DeviceStore::fresh().unwrap();
    let key = a.list_public_bytes().unwrap();
    let blob = a.serialize_export().unwrap();
    assert!(!DeviceStore::blob_lacks_list_key(&blob));
    assert_eq!(DeviceStore::from_serialized(&blob).unwrap().list_public_bytes().unwrap(), key);
    // An older blob: version 4, no device keys trailer.
    let mut old = a.serialize().unwrap();
    old.truncate(old.len() - 79);
    old[0] = 4;
    assert!(DeviceStore::blob_lacks_list_key(&old));
    assert!(DeviceStore::from_serialized(&old).unwrap().list_public_bytes().is_none());
}

#[test]
fn proof_capable_needs_a_verified_proof() {
    let mut w = world();
    let mut c = DeviceStore::fresh().unwrap();
    let c_id = c.identity_public_bytes();
    c.register_peer(&w.a_id);
    w.a1.register_peer(&c_id);
    c.initiate_session(&w.a_id, &w.a1.publish_bundle().unwrap()).unwrap();
    // c has no list: its proof cannot be checked, so it must not make a1 treat c as capable.
    let m = c.seal_send(&w.a_id, &id(20), b"hello").unwrap();
    w.a1.seal_receive(&m).unwrap();
    assert!(!w.a1.peer_understands_device_keys(&c_id));
}
