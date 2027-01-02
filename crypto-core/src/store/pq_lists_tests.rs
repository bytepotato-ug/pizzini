use super::*;

const NOW: u64 = 1_800_000_000;

/// Alice and Bob, cards scanned both ways, a session in both directions, everything announced.
fn pair() -> (DeviceStore, DeviceStore, Vec<u8>, Vec<u8>) {
    let mut alice = DeviceStore::fresh().unwrap();
    let mut bob = DeviceStore::fresh().unwrap();
    let (a, b) = (alice.identity_public_bytes(), bob.identity_public_bytes());
    alice.register_peer(&b);
    bob.register_peer(&a);
    assert!(alice.pin_pq_fingerprint(&b, &bob.own_pq_fingerprint().unwrap()));
    assert!(bob.pin_pq_fingerprint(&a, &alice.own_pq_fingerprint().unwrap()));
    alice.initiate_session(&b, &bob.publish_bundle_for(&a).unwrap()).unwrap();
    let m = alice.seal_send(&b, &[1u8; 16], b"one").unwrap();
    bob.seal_receive(&m).unwrap();
    let r = bob.seal_send(&a, &[2u8; 16], b"two").unwrap();
    alice.seal_receive(&r).unwrap();
    for i in 0..3u8 {
        let m = alice.seal_send(&b, &[10 + i; 16], b"x").unwrap();
        bob.seal_receive(&m).unwrap();
        let r = bob.seal_send(&a, &[20 + i; 16], b"y").unwrap();
        alice.seal_receive(&r).unwrap();
    }
    (alice, bob, a, b)
}

/// Alice publishes a list with her devices (device 1 plus the given extra entries) at `counter` and attests it.
fn publish(alice: &mut DeviceStore, counter: u32, extra: &[(u8, Vec<u8>)]) -> (Vec<u8>, Vec<u8>) {
    let mut entries = vec![(1u8, 1_700_000_000u64, alice.device_public_bytes())];
    entries.extend(extra.iter().map(|(i, k)| (*i, 1_700_000_001u64, k.clone())));
    let wire = alice.sign_device_list(counter, &entries).unwrap();
    let own = alice.identity_public_bytes();
    alice.apply_device_list(&own, &wire, NOW).unwrap();
    let obj = alice.sign_pq_attestation(&wire).unwrap();
    (wire, obj)
}

fn adopt(bob: &mut DeviceStore, a: &[u8], obj: &[u8]) -> Result<crate::device_list::ListBody, String> {
    let wire = bob.stage_pq_device_list(a, obj, NOW).map_err(|e| format!("stage {e:?}"))?;
    bob.apply_device_list(a, &wire, NOW).map_err(|e| format!("apply {e:?}"))
}

fn linked_device(alice: &mut DeviceStore, id: u8) -> DeviceStore {
    // What provisioning does: a store from the identity alone, the shared state copied over, exported and loaded again.
    let mut fresh = DeviceStore::from_identity(&alice.identity_keypair_bytes()).unwrap();
    fresh.set_local_device(id).unwrap();
    alice.ensure_pair_root_for_sharing();
    alice.share_pair_state_with(&mut fresh);
    DeviceStore::from_serialized(&fresh.serialize_export().unwrap()).unwrap()
}

#[test]
fn an_attested_list_pins_q_list_and_from_then_on_a_classical_list_alone_is_not_adopted() {
    let (mut alice, mut bob, a, b) = pair();
    assert!(bob.pq_peer(&a).unwrap().cap3, "record 9 arrived at bob");
    assert!(alice.pq_peer(&b).unwrap().cap3, "record 9 arrived at alice");
    let (_, obj1) = publish(&mut alice, NOW as u32 - 100, &[]);
    assert!(!bob.pq_list_required(&a));
    adopt(&mut bob, &a, &obj1).unwrap();
    assert!(bob.pq_list_required(&a));
    assert_eq!(bob.pq_list_status(&a), 2);
    assert_eq!(bob.pq_list_public_of(&a), alice.pq_list_public_of(&a));
    // A newer classical list without the attestation is not adopted (quietly), the attested copy is.
    let (wire2, obj2) = publish(&mut alice, NOW as u32 - 50, &[(2, DeviceStore::fresh().unwrap().device_public_bytes())]);
    assert!(bob.apply_device_list(&a, &wire2, NOW).is_err());
    assert_eq!(bob.peer_list_counter(&a), Some(NOW as u32 - 100));
    adopt(&mut bob, &a, &obj2).unwrap();
    assert_eq!(bob.peer_list_counter(&a), Some(NOW as u32 - 50));
    // A replay of the old attested object is stale.
    assert_eq!(bob.stage_pq_device_list(&a, &obj1, NOW).unwrap_err(), PqListError::Stale);
}

#[test]
fn a_forged_list_by_someone_holding_the_classical_keys_is_refused_by_a_contact_that_holds_the_attestation() {
    let (mut alice, mut bob, a, _b) = pair();
    let (_, obj1) = publish(&mut alice, NOW as u32 - 100, &[]);
    adopt(&mut bob, &a, &obj1).unwrap();
    // The attacker broke Curve25519: it has the identity key and the classical list key, and its own PQ keys.
    let mut evil = DeviceStore::from_identity(&alice.identity_keypair_bytes()).unwrap();
    evil.list_key = alice.list_key.clone();
    assert!(evil.generate_pq_list_key());
    let forged = evil
        .sign_device_list(NOW as u32 - 10, &[(1, 1_700_000_000, evil.device_public_bytes()), (2, 1_700_000_001, DeviceStore::fresh().unwrap().device_public_bytes())])
        .unwrap_or_default();
    // (device 2 with a made up key is a valid entry; device 1 must carry the signer's own key.)
    assert!(!forged.is_empty());
    let evil_id = evil.identity_public_bytes();
    evil.apply_device_list(&evil_id, &forged, NOW).unwrap();
    // Classical alone: refused. With its own attestation: its Q_id is not the pinned one.
    assert!(bob.apply_device_list(&a, &forged, NOW).is_err());
    let evil_obj = evil.sign_pq_attestation(&forged).unwrap();
    assert_eq!(bob.stage_pq_device_list(&a, &evil_obj, NOW).unwrap_err(), PqListError::BadBinding);
    // Alice's real attestation object with the forged list swapped in no longer verifies.
    let mut obj = ListObject::decode(&obj1).unwrap();
    obj.list_wire = forged.clone();
    assert!(bob.stage_pq_device_list(&a, &obj.encode(), NOW).is_err());
    assert_eq!(bob.peer_list_counter(&a), Some(NOW as u32 - 100), "nothing changed");
}

#[test]
fn a_device_set_that_differs_from_the_attested_one_and_a_hostile_counter_are_refused() {
    let (mut alice, mut bob, a, _b) = pair();
    let (_, obj) = publish(&mut alice, NOW as u32 - 100, &[(2, DeviceStore::fresh().unwrap().device_public_bytes())]);
    let mut o = ListObject::decode(&obj).unwrap();
    o.devices.pop();
    // The signature no longer matches the attested devices.
    assert_eq!(bob.stage_pq_device_list(&a, &o.encode(), NOW).unwrap_err(), PqListError::BadSignature);
    // A counter far in the future is refused like for a classical list.
    let far_wire = alice.sign_device_list(NOW as u32 + 10 * 86_400, &[(1, 1, alice.device_public_bytes())]).unwrap();
    let far = alice.sign_pq_attestation(&far_wire).unwrap();
    assert!(matches!(bob.stage_pq_device_list(&a, &far, NOW).unwrap_err(), PqListError::List(crate::device_list::ListError::CounterTooFar)));
}

#[test]
fn without_the_owners_certificate_an_attestation_is_not_taken() {
    let mut alice = DeviceStore::fresh().unwrap();
    let mut bob = DeviceStore::fresh().unwrap();
    let (a, b) = (alice.identity_public_bytes(), bob.identity_public_bytes());
    alice.register_peer(&b);
    bob.register_peer(&a);
    let (_, obj) = publish(&mut alice, NOW as u32 - 100, &[]);
    assert_eq!(bob.stage_pq_device_list(&a, &obj, NOW).unwrap_err(), PqListError::NeedsCertificate);
}

#[test]
fn registering_a_linked_device_changes_the_attestation_and_makes_it_stale_until_signed_again() {
    let (mut alice, _bob, a, _b) = pair();
    let dev2 = linked_device(&mut alice, 2);
    assert!(!dev2.holds_pq_list_key());
    assert_ne!(dev2.own_pq_device_public(), alice.own_pq_device_public(), "Q_dev never travels in an export");
    publish(&mut alice, NOW as u32 - 100, &[(2, dev2.device_public_bytes())]);
    assert!(!alice.own_pq_attestation_stale());
    let pk = dev2.own_pq_device_public().unwrap();
    let sig = dev2.pq_dev_sign(&pq_list::dev_reg_input(&a, 2, &pk), pq_list::CTX_DEV_REG).unwrap();
    // A registration for a device id that is not listed is ignored.
    alice.register_pq_device(3, &pk, &sig);
    assert!(alice.pq_dev_regs.is_empty());
    // So is one whose signature does not match the device id it names.
    alice.register_pq_device(4, &pk, &sig);
    assert!(alice.pq_dev_regs.is_empty());
    alice.register_pq_device(2, &pk, &sig);
    assert_eq!(alice.pq_dev_regs.len(), 1);
    assert!(alice.own_pq_attestation_stale());
    let wire = alice.sign_device_list(NOW as u32 - 90, &[(1, 1, alice.device_public_bytes()), (2, 2, dev2.device_public_bytes())]).unwrap();
    alice.apply_device_list(&a, &wire, NOW).unwrap();
    let obj = alice.sign_pq_attestation(&wire).unwrap();
    let o = ListObject::decode(&obj).unwrap();
    assert_eq!(o.devices[1], (2, pq_list::dev_hash(&pk)));
    assert!(!alice.own_pq_attestation_stale());
}

#[test]
fn group_blocks_need_the_device_the_attestation_names_for_device_1() {
    let (mut alice, mut bob, a, _b) = pair();
    let (_, obj) = publish(&mut alice, NOW as u32 - 100, &[]);
    adopt(&mut bob, &a, &obj).unwrap();
    assert!(alice.pq_group_ready() && bob.pq_group_capable(&a));
    let prefix = b"header and classical signature".to_vec();
    let block = alice.pq_sign_group(pq_list::GROUP_KIND_OP, &prefix).unwrap();
    assert_eq!(block.len(), pq_list::GROUP_BLOCK_LEN);
    assert_eq!(bob.pq_verify_group(&a, pq_list::GROUP_KIND_OP, &prefix, &block), PqGroupVerdict::Valid);
    // The object kind and the content are bound.
    assert_eq!(bob.pq_verify_group(&a, pq_list::GROUP_KIND_BOOTSTRAP, &prefix, &block), PqGroupVerdict::Invalid);
    assert_eq!(bob.pq_verify_group(&a, pq_list::GROUP_KIND_OP, b"other", &block), PqGroupVerdict::Invalid);
    // A removed device holds the identity key and Q_id, not the Q_dev of device 1: it signs with its own.
    let removed = linked_device(&mut alice, 2);
    let seed = removed.pq_seed.unwrap();
    let fp = removed.own_pq_fingerprint().unwrap();
    let pk = removed.own_pq_device_public().unwrap();
    let forged = GroupBlock {
        qid_sig: crate::pq::sign(&seed, &pq_list::group_input(1, &fp, &prefix), pq_list::CTX_GROUP).unwrap(),
        dev_pk: pk.clone(),
        dev_sig: removed.pq_dev_sign(&pq_list::group_dev_input(1, &fp, &prefix, &pk), pq_list::CTX_GROUP_DEV).unwrap(),
    }
    .encode();
    assert_eq!(bob.pq_verify_group(&a, 1, &prefix, &forged), PqGroupVerdict::Invalid);
    // Without an attestation of the operator there is nothing to check against.
    let carol = DeviceStore::fresh().unwrap();
    assert_eq!(carol.pq_verify_group(&a, 1, &prefix, &block), PqGroupVerdict::NeedMaterial);
    // Garbage is invalid, not a panic.
    assert_eq!(bob.pq_verify_group(&a, 1, &prefix, &block[..100]), PqGroupVerdict::Invalid);
}

#[test]
fn q_list_is_in_a_backup_but_not_in_a_provisioning_and_q_dev_is_in_neither_export() {
    let (mut alice, mut bob, a, _b) = pair();
    let (_, obj) = publish(&mut alice, NOW as u32 - 100, &[]);
    adopt(&mut bob, &a, &obj).unwrap();
    let kept = DeviceStore::from_serialized(&alice.serialize_export().unwrap()).unwrap();
    assert!(kept.holds_pq_list_key(), "a backup keeps Q_list: a restored primary keeps publishing");
    assert_ne!(kept.own_pq_device_public(), alice.own_pq_device_public());
    let plain = DeviceStore::from_serialized(&alice.serialize().unwrap()).unwrap();
    assert_eq!(plain.own_pq_device_public(), alice.own_pq_device_public(), "a snapshot of this very device keeps its Q_dev");
    let mut linked = DeviceStore::from_identity(&alice.identity_keypair_bytes()).unwrap();
    linked.set_local_device(2).unwrap();
    alice.share_pair_state_with(&mut linked);
    assert!(!linked.holds_pq_list_key(), "a linked device never gets Q_list");
    assert!(linked.pq_list_required(&a), "but it pins the attestation of the account");
    let restored_bob = DeviceStore::from_serialized(&bob.serialize().unwrap()).unwrap();
    assert!(restored_bob.pq_list_required(&a));
    assert_eq!(restored_bob.pq_list_public_of(&a), bob.pq_list_public_of(&a));
}

#[test]
fn a_restore_without_q_list_is_flagged_like_one_without_q_id() {
    let mut alice = DeviceStore::fresh().unwrap();
    assert!(!DeviceStore::blob_lacks_pq_identity(&alice.serialize().unwrap()));
    let mut old = DeviceStore::fresh().unwrap();
    old.pq_list_seed = None;
    let blob = old.serialize().unwrap();
    assert!(DeviceStore::blob_lacks_pq_identity(&blob));
    let mut loaded = DeviceStore::from_serialized(&blob).unwrap();
    assert!(!loaded.holds_pq_list_key(), "loading never makes the key");
    assert!(loaded.generate_pq_list_key());
}

#[test]
fn a_new_session_from_a_device_the_attestation_names_needs_its_q_dev_proof() {
    // Alice (device 1) and Bob hold each other's attestations; Alice's linked device 2 opens a session with Bob.
    let (mut alice, mut bob, a, b) = pair();
    let mut dev2 = linked_device(&mut alice, 2);
    publish(&mut alice, NOW as u32 - 100, &[(2, dev2.device_public_bytes())]);
    let pk = dev2.own_pq_device_public().unwrap();
    let sig = dev2.pq_dev_sign(&pq_list::dev_reg_input(&a, 2, &pk), pq_list::CTX_DEV_REG).unwrap();
    alice.register_pq_device(2, &pk, &sig);
    let wire = alice.sign_device_list(NOW as u32 - 90, &[(1, 1, alice.device_public_bytes()), (2, 2, dev2.device_public_bytes())]).unwrap();
    alice.apply_device_list(&a, &wire, NOW).unwrap();
    let obj = alice.sign_pq_attestation(&wire).unwrap();
    adopt(&mut bob, &a, &obj).unwrap();
    assert!(bob.pq_dev_proof_required(&a, 2) && bob.pq_dev_proof_required(&a, 1));
    // Device 2 learns its own list the way provisioning gives it (attestation staged, then the list).
    alice.share_pair_state_with(&mut dev2);
    let w = dev2.stage_pq_device_list(&a, &obj, NOW).unwrap();
    dev2.apply_device_list(&a, &w, NOW).unwrap();
    dev2.register_peer(&b);
    dev2.register_peer(&a);
    dev2.pin_pq_fingerprint(&b, &bob.own_pq_fingerprint().unwrap());
    dev2.pq_peer_mut(&b).unwrap().cap3 = true;
    dev2.pq_peer_mut(&b).unwrap().capable = true;
    dev2.initiate_session(&b, &bob.publish_bundle_for(&a).unwrap()).unwrap();
    let m = dev2.seal_send(&b, &[5u8; 16], b"hi from the second device").unwrap();
    let got = bob.seal_receive(&m).unwrap();
    assert_eq!((got.sender_device, got.was_prekey), (2, true));
    // The same from a device that signs with another Q_dev than the attested one is not accepted.
    let mut other = linked_device(&mut alice, 2);
    other.pq_lists = dev2.pq_lists.clone();
    let mine = (2u8, pq_list::dev_hash(&other.own_pq_device_public().unwrap()));
    // Pretend its own attestation names its key, so that it sends a proof; Bob's attestation names the other.
    other.pq_lists.iter_mut().find(|e| e.identity == a).unwrap().devices[1] = mine;
    other.register_peer(&b);
    other.pin_pq_fingerprint(&b, &bob.own_pq_fingerprint().unwrap());
    other.pq_peer_mut(&b).unwrap().cap3 = true;
    other.pq_peer_mut(&b).unwrap().capable = true;
    other.initiate_session(&b, &bob.publish_bundle_for(&a).unwrap()).unwrap();
    let m = other.seal_send(&b, &[6u8; 16], b"impostor").unwrap();
    assert!(bob.seal_receive(&m).is_err(), "a device that is not the attested Q_dev cannot start a session");
}

#[test]
fn restored_primary_requires_pq_for_a_newer_own_list_from_another_device() {
    let (mut original, _, own, _) = pair();
    let (old_wire, _) = publish(&mut original, NOW as u32 - 200, &[]);
    let mut restored = DeviceStore::from_serialized(&original.serialize_export().unwrap()).unwrap();
    assert!(restored.pq_list_required(&own));
    let (new_wire, new_object) = publish(&mut original, NOW as u32 - 100, &[]);
    assert!(restored.apply_device_list(&own, &new_wire, NOW).is_err());
    assert_eq!(restored.peer_list(&own).unwrap().wire, old_wire);
    adopt(&mut restored, &own, &new_object).unwrap();
    assert_eq!(restored.peer_list(&own).unwrap().wire, new_wire);
    let (local_wire, _) = publish(&mut restored, NOW as u32 - 50, &[]);
    assert_eq!(restored.peer_list(&own).unwrap().wire, local_wire);
}

#[test]
fn full_pq_list_store_keeps_its_existing_pins() {
    let (mut owner, mut recipient, identity, _) = pair();
    let (_, object) = publish(&mut owner, NOW as u32 - 200, &[]);
    adopt(&mut recipient, &identity, &object).unwrap();
    let pinned = recipient.pq_list_entry(&identity).unwrap().clone();
    let (mut other, _, other_identity, _) = pair();
    recipient.peers.push(other_identity.clone());
    let (_, other_object) = publish(&mut other, NOW as u32 - 100, &[]);
    for n in 1..MAX_PQ_PEERS {
        let mut filler = pinned.clone();
        filler.identity = n.to_be_bytes().to_vec();
        recipient.pq_lists.push(filler);
    }
    assert!(matches!(recipient.stage_pq_device_list(&other_identity, &other_object, NOW), Err(PqListError::Capacity)));
    assert!(recipient.pq_list_required(&identity));
    assert!(!recipient.pq_list_required(&other_identity));
    let (_, newer) = publish(&mut owner, NOW as u32 - 50, &[]);
    adopt(&mut recipient, &identity, &newer).unwrap();
    assert_eq!(recipient.pq_lists.len(), MAX_PQ_PEERS);
}

#[test]
fn restored_contact_loses_its_sessions_but_keeps_its_pq_list_pin() {
    let (mut owner, mut recipient, identity, _) = pair();
    let (_, object) = publish(&mut owner, NOW as u32 - 200, &[]);
    adopt(&mut recipient, &identity, &object).unwrap();
    let mut restored = DeviceStore::from_serialized(&recipient.serialize_export().unwrap()).unwrap();
    assert!(restored.has_session_with(&identity, DEVICE_ID));
    restored.invalidate_restored_peer(&identity);
    assert!(!restored.has_session_with(&identity, DEVICE_ID));
    assert!(restored.pq_list_required(&identity));

    let (new_wire, new_object) = publish(&mut owner, NOW as u32 - 100, &[]);
    assert!(restored.apply_device_list(&identity, &new_wire, NOW).is_err());
    adopt(&mut restored, &identity, &new_object).unwrap();
}

#[test]
fn same_counter_attestation_cannot_remove_an_already_authenticated_device_key() {
    let (mut owner, mut recipient, identity, _) = pair();
    let mut device = linked_device(&mut owner, 2);
    let (wire, original) = publish(&mut owner, NOW as u32 - 200, &[(2, device.device_public_bytes())]);
    adopt(&mut recipient, &identity, &original).unwrap();
    assert!(!recipient.pq_dev_proof_required(&identity, 2));

    let pk = device.own_pq_device_public().unwrap();
    let sig = device.pq_dev_sign(&pq_list::dev_reg_input(&identity, 2, &pk), pq_list::CTX_DEV_REG).unwrap();
    owner.register_pq_device(2, &pk, &sig);
    let updated = owner.sign_pq_attestation(&wire).unwrap();
    recipient.stage_pq_device_list(&identity, &updated, NOW).unwrap();
    assert!(recipient.pq_dev_proof_required(&identity, 2));

    assert!(matches!(recipient.stage_pq_device_list(&identity, &original, NOW), Err(PqListError::Stale)));
    assert!(recipient.pq_dev_proof_required(&identity, 2));
}

#[test]
fn a_held_pre_key_message_does_not_change_the_attested_list() {
    let (mut alice, mut bob, a, b) = pair();
    // A received list is judged by the real clock, so its counter lies in the past.
    let then = 1_700_000_000u32;
    let (_, obj1) = publish(&mut alice, then, &[]);
    adopt(&mut bob, &a, &obj1).unwrap();
    // A newer attested list travels with a new session whose pair tag is missing.
    publish(&mut alice, then + 50, &[(2, DeviceStore::fresh().unwrap().device_public_bytes())]);
    alice.pairs.clear();
    alice.initiate_session(&b, &bob.publish_bundle_for(&a).unwrap()).unwrap();
    let m = alice.seal_send(&b, &[9u8; 16], b"again").unwrap();
    assert!(matches!(bob.seal_receive(&m), Err(SealReceiveError::SessionReplacement { .. })));
    assert_eq!(bob.peer_list_counter(&a), Some(then));
    assert_eq!(bob.pq_list_entry(&a).map(|e| e.counter), Some(then));
    assert!(bob.pq_staged.is_empty() && bob.pq_pending.is_empty());
}
