//! A restored backup has to drop the sessions to the own other devices as well: they are as old as the backup, the siblings
//! have moved on since, and a message sent over one would reuse keys the sibling already consumed.

use pizzini_crypto_core::{peer_ref, DeviceStore};

fn id(n: u8) -> [u8; 16] {
    [n; 16]
}

/// A1 (primary) and A2 (linked) share an identity; A1 has a session to the sibling A2 and to the contact B1.
fn world() -> (DeviceStore, DeviceStore, Vec<u8>, Vec<u8>) {
    let mut a1 = DeviceStore::fresh().unwrap();
    let a_id = a1.identity_public_bytes();
    let mut a2 = DeviceStore::from_identity(&a1.identity_keypair_bytes()).unwrap();
    a2.set_local_device(2).unwrap();
    let mut b1 = DeviceStore::fresh().unwrap();
    let b_id = b1.identity_public_bytes();
    a1.set_peer_devices(&b_id, &[1]).unwrap();
    a2.set_peer_devices(&b_id, &[1]).unwrap();
    a1.set_peer_devices(&a_id, &[2]).unwrap();
    a2.set_peer_devices(&a_id, &[1]).unwrap();
    let bundle = b1.publish_bundle().unwrap();
    a1.initiate_session(&b_id, &bundle).unwrap();
    let a2_bundle = a2.publish_bundle().unwrap();
    a1.initiate_session(&peer_ref(&a_id, 2), &a2_bundle).unwrap();
    let a1_bundle = a1.publish_bundle().unwrap();
    a2.initiate_session(&peer_ref(&a_id, 1), &a1_bundle).unwrap();
    (a1, a2, a_id, b_id)
}

#[test]
fn the_own_identity_drops_the_sessions_to_the_siblings_and_nothing_else() {
    let (mut a1, _a2, a_id, b_id) = world();
    assert!(a1.seal_send(&peer_ref(&a_id, 2), &id(1), b"transcript").is_ok());
    a1.invalidate_restored_peer(&a_id);
    assert!(a1.seal_send(&peer_ref(&a_id, 2), &id(2), b"transcript").is_err(), "the session to the sibling is gone");
    // The contact is another identity: the call for the own identity leaves it alone.
    assert!(a1.seal_send(&b_id, &id(3), b"hello").is_ok());
    // Nothing of the own identity was forgotten as a peer: the sibling gate stays.
    assert_eq!(a1.peer_devices(&a_id), vec![2]);
    // A second call changes nothing.
    a1.invalidate_restored_peer(&a_id);
    assert!(a1.seal_send(&b_id, &id(4), b"hello").is_ok());
}

#[test]
fn a_linked_device_keeps_nothing_of_the_primary_and_never_touches_its_own_address() {
    let (_a1, mut a2, a_id, _b_id) = world();
    assert!(a2.seal_send(&peer_ref(&a_id, 1), &id(1), b"transcript").is_ok());
    a2.invalidate_restored_peer(&a_id);
    assert!(a2.seal_send(&peer_ref(&a_id, 1), &id(2), b"transcript").is_err(), "device 1 is a sibling of device 2");
    assert_eq!(a2.local_device(), 2);
}

#[test]
fn the_restored_blob_round_trips_without_the_sibling_session() {
    let (mut a1, _a2, a_id, _b_id) = world();
    a1.invalidate_restored_peer(&a_id);
    let again = DeviceStore::from_serialized(&a1.serialize().unwrap()).unwrap();
    let mut again = again;
    assert!(again.seal_send(&peer_ref(&a_id, 2), &id(5), b"x").is_err());
}
