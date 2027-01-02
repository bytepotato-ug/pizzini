//! Linked devices at the libsignal layer (docs/DEVICES-AND-BACKUP.md section 3,
//! docs/PROTOCOL.md 11.9): one identity key pair shared by several devices,
//! each device with its own device id, registration id, pre-keys and
//! sessions. Real libsignal stores for three devices: A1 (primary), A2
//! (linked) and B1 (a contact who has one device).

use pizzini_crypto_core::{peer_ref, SealReceiveError};
use pizzini_crypto_core::DeviceStore;

struct World {
    a1: DeviceStore,
    a2: DeviceStore,
    b1: DeviceStore,
    a_id: Vec<u8>,
    b_id: Vec<u8>,
}

fn id(n: u8) -> [u8; 16] {
    [n; 16]
}

/// A1 and A2 share the identity; B1 is a contact of both. Device lists and
/// receive gates are what a real host would install after verifying the
/// signed lists.
fn world() -> World {
    let mut a1 = DeviceStore::fresh().unwrap();
    let a_id = a1.identity_public_bytes();
    let mut a2 = DeviceStore::from_identity(&a1.identity_keypair_bytes()).unwrap();
    a2.set_local_device(2).unwrap();
    assert_eq!(a2.identity_public_bytes(), a_id, "linked device shares the identity");
    assert_ne!(a1.registration_id(), 0);
    let mut b1 = DeviceStore::fresh().unwrap();
    let b_id = b1.identity_public_bytes();

    // Gates: B accepts A1 and A2; A1 accepts A2 as a sibling and B device 1;
    // A2 accepts A1 as a sibling.
    b1.set_peer_devices(&a_id, &[1, 2]).unwrap();
    a1.set_peer_devices(&b_id, &[1]).unwrap();
    a2.set_peer_devices(&b_id, &[1]).unwrap();
    a1.set_peer_devices(&a_id, &[2]).unwrap();
    a2.set_peer_devices(&a_id, &[1]).unwrap();

    // Sessions toward B: both devices of A fetch B1's bundle (two bundles,
    // each consumes its own one-time pre-key).
    let bundle_for_a1 = b1.publish_bundle().unwrap();
    a1.initiate_session(&b_id, &bundle_for_a1).unwrap();
    let bundle_for_a2 = b1.publish_bundle().unwrap();
    a2.initiate_session(&b_id, &bundle_for_a2).unwrap();
    // A1 and A2 fetch each other's bundles for the transcript channel.
    let a2_bundle = a2.publish_bundle().unwrap();
    a1.initiate_session(&peer_ref(&a_id, 2), &a2_bundle).unwrap();

    World { a1, a2, b1, a_id, b_id }
}

#[test]
fn bundle_carries_the_local_device_and_session_lands_on_it() {
    let mut w = world();
    // The bundle of A2 names device 2; the session A1 built is at (A, 2).
    let a2_bundle = w.a2.publish_bundle().unwrap();
    assert_eq!(u32::from_be_bytes(a2_bundle[5..9].try_into().unwrap()), 2);
    let b_bundle = w.b1.publish_bundle().unwrap();
    assert_eq!(u32::from_be_bytes(b_bundle[5..9].try_into().unwrap()), 1);
    // A device-qualified request that disagrees with the bundle is refused.
    let err = w.a1.initiate_session(&peer_ref(&w.a_id, 3), &a2_bundle);
    assert!(err.is_err());
}

#[test]
fn three_device_conversation_with_transcript() {
    let mut w = world();

    // A1 sends to B1 and mirrors the message as a transcript to A2.
    let to_b = w.a1.seal_send(&w.b_id, &id(1), b"hello from A1").unwrap();
    let to_a2 = w.a1.seal_send(&peer_ref(&w.a_id, 2), &id(2), b"transcript: hello from A1").unwrap();

    let got_b = w.b1.seal_receive(&to_b).unwrap();
    assert_eq!(got_b.plaintext, b"hello from A1");
    assert_eq!(got_b.sender_identity_pub, w.a_id);
    assert_eq!(got_b.sender_device, 1);
    assert_eq!(got_b.sender_ref(), w.a_id, "device 1 is the plain 33-byte reference");

    let got_a2 = w.a2.seal_receive(&to_a2).unwrap();
    assert_eq!(got_a2.plaintext, b"transcript: hello from A1");
    assert_eq!(got_a2.sender_identity_pub, w.a_id, "sibling is our own identity");
    assert_eq!(got_a2.sender_device, 1);

    // A2 also talks to B1 (first message from device 2 is a PreKey message).
    let from_a2 = w.a2.seal_send(&w.b_id, &id(3), b"hello from A2").unwrap();
    let got = w.b1.seal_receive(&from_a2).unwrap();
    assert_eq!(got.plaintext, b"hello from A2");
    assert_eq!(got.sender_device, 2);
    assert_eq!(got.sender_ref().len(), 34);
    assert_eq!(&got.sender_ref()[..33], &w.a_id[..]);
    assert_eq!(got.sender_ref()[33], 2);

    // B1 replies to every device of A: one envelope each, one session each.
    let reply_a1 = w.b1.seal_send(&w.a_id, &id(4), b"reply").unwrap();
    let reply_a2 = w.b1.seal_send(&peer_ref(&w.a_id, 2), &id(5), b"reply").unwrap();
    assert_ne!(reply_a1, reply_a2);
    assert_eq!(w.a1.seal_receive(&reply_a1).unwrap().plaintext, b"reply");
    assert_eq!(w.a2.seal_receive(&reply_a2).unwrap().plaintext, b"reply");

    // The envelope for A2 does not open on A1 and vice versa: A1's session
    // has a different ratchet, so decrypting fails as a ratchet error and the
    // verified sender is still reported (the host decides what to do).
    let reply_a2_again = w.b1.seal_send(&peer_ref(&w.a_id, 2), &id(6), b"again").unwrap();
    // Sealed-sender encrypts to the identity key, which both devices hold, so
    // the outer layer opens; the inner ratchet message belongs to A2 only.
    match w.a1.seal_receive(&reply_a2_again) {
        Err(SealReceiveError::Ratchet { sender, .. }) => assert_eq!(sender, w.b_id),
        other => panic!("expected a ratchet failure on the wrong device, got {other:?}"),
    }
    assert_eq!(w.a2.seal_receive(&reply_a2_again).unwrap().plaintext, b"again");
}

#[test]
fn unknown_device_is_refused_before_any_ratchet_state_changes() {
    let mut w = world();
    // B has never been told about device 2: only device 1 is accepted.
    w.b1.set_peer_devices(&w.a_id, &[1]).unwrap();
    let from_a2 = w.a2.seal_send(&w.b_id, &id(1), b"from the unlisted device").unwrap();
    assert!(matches!(w.b1.seal_receive(&from_a2), Err(SealReceiveError::UnknownDevice)));
    // The refusal changed nothing: once the list admits device 2, the very
    // same envelope opens (it would not if the PreKey had been consumed).
    w.b1.set_peer_devices(&w.a_id, &[1, 2]).unwrap();
    assert_eq!(w.b1.seal_receive(&from_a2).unwrap().plaintext, b"from the unlisted device");
}

#[test]
fn identity_without_a_list_accepts_device_one_only() {
    let mut w = world();
    let mut stranger_of_lists = DeviceStore::fresh().unwrap();
    let s_id = stranger_of_lists.identity_public_bytes();
    // A contact that never sent a device list (version 3 app): device 1.
    w.b1.register_peer(&s_id);
    let bundle = w.b1.publish_bundle().unwrap();
    stranger_of_lists.initiate_session(&w.b_id, &bundle).unwrap();
    let sealed = stranger_of_lists.seal_send(&w.b_id, &id(9), b"v3 contact").unwrap();
    let got = w.b1.seal_receive(&sealed).unwrap();
    assert_eq!(got.sender_device, 1);
    assert_eq!(w.b1.peer_devices(&s_id), vec![1]);
}

#[test]
fn own_device_id_is_never_accepted_from_ourselves() {
    let mut w = world();
    // A frame claiming to come from A1 arriving at A1 itself.
    w.a1.set_peer_devices(&w.a_id, &[1, 2]).unwrap();
    let to_a2 = w.a2.seal_send(&peer_ref(&w.a_id, 1), &id(1), b"x");
    // A2 has no session toward (A,1) yet; build it, then craft a message
    // from A1 addressed to A1 through the sibling channel.
    drop(to_a2);
    let a1_bundle = w.a1.publish_bundle().unwrap();
    w.a2.initiate_session(&peer_ref(&w.a_id, 1), &a1_bundle).unwrap();
    // A2 -> A1 works.
    let ok = w.a2.seal_send(&peer_ref(&w.a_id, 1), &id(2), b"sibling").unwrap();
    assert_eq!(w.a1.seal_receive(&ok).unwrap().sender_device, 2);
    // Replaying an envelope that claims A1's own device id (A1 -> A2 sealed
    // to A's identity) at A1 is refused even though the identity is a peer.
    let from_a1 = w.a1.seal_send(&peer_ref(&w.a_id, 2), &id(3), b"mine").unwrap();
    assert!(matches!(w.a1.seal_receive(&from_a1), Err(SealReceiveError::UnknownDevice)));
}

#[test]
fn gate_rejects_bad_lists() {
    let mut w = world();
    assert!(w.b1.set_peer_devices(&w.a_id, &[1, 1]).is_err());
    assert!(w.b1.set_peer_devices(&w.a_id, &[0]).is_err());
    assert!(w.b1.set_peer_devices(&w.a_id, &[6]).is_err());
    assert!(w.b1.set_peer_devices(&w.a_id, &[1, 2, 3, 4, 5, 1]).is_err());
    assert!(w.b1.set_peer_devices(&w.a_id[..32], &[1]).is_err());
    assert!(w.b1.set_local_device(0).is_err());
    assert!(w.b1.set_local_device(6).is_err());
    // Rejected lists leave the old list in place.
    assert_eq!(w.b1.peer_devices(&w.a_id), vec![1, 2]);
    // A device id cannot change once device sessions exist.
    assert!(w.a1.set_local_device(3).is_err());
}

#[test]
fn snapshot_round_trips_device_state() {
    let mut w = world();
    let from_a2 = w.a2.seal_send(&w.b_id, &id(1), b"before snapshot").unwrap();
    w.b1.seal_receive(&from_a2).unwrap();

    let blob = w.b1.serialize().unwrap();
    let mut b1 = DeviceStore::from_serialized(&blob).unwrap();
    assert_eq!(b1.peer_devices(&w.a_id), vec![1, 2], "gate survives");
    // The session with device 2 survives: B can answer A2 without a bundle.
    let reply = b1.seal_send(&peer_ref(&w.a_id, 2), &id(2), b"after snapshot").unwrap();
    assert_eq!(w.a2.seal_receive(&reply).unwrap().plaintext, b"after snapshot");

    // The linked device itself round-trips with its local device id.
    let blob_a2 = w.a2.serialize().unwrap();
    let mut a2 = DeviceStore::from_serialized(&blob_a2).unwrap();
    assert_eq!(a2.local_device(), 2);
    let again = a2.seal_send(&w.b_id, &id(3), b"from restored A2").unwrap();
    assert_eq!(b1.seal_receive(&again).unwrap().sender_device, 2);

    // And A1, which holds a session with sibling device 2.
    let blob_a1 = w.a1.serialize().unwrap();
    let mut a1 = DeviceStore::from_serialized(&blob_a1).unwrap();
    let t = a1.seal_send(&peer_ref(&w.a_id, 2), &id(4), b"transcript").unwrap();
    assert_eq!(a2.seal_receive(&t).unwrap().plaintext, b"transcript");
}

#[test]
fn version_three_snapshot_still_loads() {
    // A fresh store has an empty device trailer: u8 local device and three
    // zero counts (13 bytes). Cutting it and relabelling the blob as
    // version 3 gives exactly what the previous app wrote.
    let mut s = DeviceStore::fresh().unwrap();
    let mut blob = s.serialize().unwrap();
    assert_eq!(blob[0], 6);
    // Version 6 ends in a 32-byte checksum, which the older versions do not have.
    blob.truncate(blob.len() - 32);
    // Version 5 appends device key (33), list key (33), assigned ids (1) and a
    // zero list count (4), zero capable count (4) and zero pinned fingerprints (4)
    // after the version 4 trailer.
    blob.truncate(blob.len() - 79);
    blob[0] = 4;
    assert!(DeviceStore::blob_lacks_list_key(&blob));
    let mut v4 = DeviceStore::from_serialized(&blob).unwrap();
    assert_eq!(v4.identity_public_bytes(), s.identity_public_bytes());
    // Loading never makes a list key (a restore must not do that silently); the host asks.
    assert!(!v4.holds_list_key(), "a version 4 primary does NOT get a list key on load");
    assert!(v4.generate_list_key());
    assert!(v4.holds_list_key());
    assert!(!v4.generate_list_key(), "an existing key is never replaced");
    blob.truncate(blob.len() - 13);
    blob[0] = 3;
    let loaded = DeviceStore::from_serialized(&blob).unwrap();
    assert_eq!(loaded.local_device(), 1);
    assert_eq!(loaded.identity_public_bytes(), s.identity_public_bytes());
    // A version 4 blob with a truncated trailer is rejected, not half-loaded.
    let mut bad = s.serialize().unwrap();
    bad.truncate(bad.len() - 5);
    assert!(DeviceStore::from_serialized(&bad).is_err());
}

#[test]
fn group_sender_keys_are_per_device() {
    let mut w = world();
    let dist = [7u8; 16];
    // A2 creates its own chain; B1 processes it as coming from (A, 2).
    let skdm = w.a2.sender_key_distribution_create(dist).unwrap();
    let a2_ref = peer_ref(&w.a_id, 2);
    w.b1.sender_key_distribution_process(&a2_ref, &skdm).unwrap();
    let ct = w.a2.group_encrypt(dist, b"group hello").unwrap();
    assert_eq!(w.b1.group_decrypt(&a2_ref, &ct).unwrap(), b"group hello");
    // The same ciphertext does not decrypt as coming from device 1.
    assert!(w.b1.group_decrypt(&w.a_id, &ct).is_err());

    // The chain of the linked device survives a snapshot on both ends.
    let blob = w.b1.serialize().unwrap();
    let mut b1 = DeviceStore::from_serialized(&blob).unwrap();
    let ct2 = w.a2.group_encrypt(dist, b"second").unwrap();
    assert_eq!(b1.group_decrypt(&a2_ref, &ct2).unwrap(), b"second");
    let blob_a2 = w.a2.serialize().unwrap();
    let mut a2 = DeviceStore::from_serialized(&blob_a2).unwrap();
    let ct3 = a2.group_encrypt(dist, b"third").unwrap();
    assert_eq!(b1.group_decrypt(&a2_ref, &ct3).unwrap(), b"third");
}

#[test]
fn forget_one_device_keeps_the_others() {
    let mut w = world();
    let from_a2 = w.a2.seal_send(&w.b_id, &id(1), b"x").unwrap();
    w.b1.seal_receive(&from_a2).unwrap();
    let from_a1 = w.a1.seal_send(&w.b_id, &id(2), b"y").unwrap();
    w.b1.seal_receive(&from_a1).unwrap();
    w.b1.forget_peer(&peer_ref(&w.a_id, 2));
    // Device 1 still works, device 2 has no session any more.
    assert!(w.b1.seal_send(&w.a_id, &id(3), b"z").is_ok());
    assert!(w.b1.seal_send(&peer_ref(&w.a_id, 2), &id(4), b"z").is_err());
    // Forgetting the identity drops everything, gate included.
    w.b1.forget_peer(&w.a_id);
    assert_eq!(w.b1.peer_devices(&w.a_id), vec![1]);
}

#[test]
fn a_bundle_must_come_from_the_device_that_was_asked_for() {
    let mut w = world();
    let a2_bundle = w.a2.publish_bundle().unwrap();
    let b_bundle = w.b1.publish_bundle().unwrap();
    // The device byte of a bundle is not signed. Without a device list a plain request names device 1 and a bundle
    // for another device must not open a session at that other address.
    let mut c = DeviceStore::fresh().unwrap();
    let plain = w.a_id.clone();
    let err = c.initiate_session(&plain, &a2_bundle).err().expect("device 2 bundle on a plain request");
    assert!(format!("{err}").contains("does not match the requested device"), "got: {err}");
    // Asked for by name, it is accepted; a device 1 bundle under the name of device 2 is not.
    assert!(c.initiate_session(&peer_ref(&w.a_id, 2), &a2_bundle).is_ok());
    let mut d = DeviceStore::fresh().unwrap();
    assert!(d.initiate_session(&peer_ref(&w.b_id, 2), &b_bundle).is_err());
    assert!(d.initiate_session(&w.b_id, &b_bundle).is_ok());
}

#[test]
fn a_bundle_without_a_one_time_pre_key_is_refused() {
    let mut w = world();
    let mut bundle = w.b1.publish_bundle().unwrap();
    // version (1), registration id (4), device id (4), then the one-time pre-key flag.
    assert_eq!(bundle[9], 1);
    bundle[9] = 0;
    let mut c = DeviceStore::fresh().unwrap();
    assert!(c.initiate_session(&w.b_id, &bundle).is_err());
}
