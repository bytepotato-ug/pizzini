//! Rust-level tests of the UniFFI surface. The Kotlin tests in
//! android/core cover the same API through the generated bindings; these run
//! with `cargo test --workspace` and need no Android tooling.

use pizzini_ffi::*;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn repo_file(name: &str) -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(name);
    std::fs::read_to_string(p).unwrap()
}

fn introduce(a: &PizziniStore, b: &PizziniStore) {
    a.initiate_session(b.identity_public().unwrap(), b.publish_bundle().unwrap())
        .unwrap();
    b.register_peer(a.identity_public().unwrap()).unwrap();
}

#[test]
fn two_parties_exchange_messages_both_ways() {
    let alice = PizziniStore::create().unwrap();
    let bob = PizziniStore::create().unwrap();
    introduce(&alice, &bob);
    let id = [7u8; 16].to_vec();
    let sealed = alice
        .seal_send(
            bob.identity_public().unwrap(),
            id.clone(),
            b"hello".to_vec(),
        )
        .unwrap();
    let got = bob.seal_receive(sealed).unwrap();
    assert_eq!(got.plaintext, b"hello");
    assert_eq!(got.message_id, id);
    assert_eq!(got.sender, alice.identity_public().unwrap());
    assert!(got.was_prekey && !got.is_duplicate);
    let sealed = bob
        .seal_send(
            alice.identity_public().unwrap(),
            vec![8u8; 16],
            b"hi".to_vec(),
        )
        .unwrap();
    let got = alice.seal_receive(sealed).unwrap();
    assert_eq!(got.plaintext, b"hi");
    assert!(!got.was_prekey);
}

#[test]
fn errors_are_typed_not_codes() {
    let alice = PizziniStore::create().unwrap();
    let bob = PizziniStore::create().unwrap();
    // A message id of the wrong length is the caller's mistake.
    assert!(matches!(
        alice.seal_send(bob.identity_public().unwrap(), vec![0; 15], b"x".to_vec()),
        Err(PizziniError::InvalidArgument { .. })
    ));
    // A stranger's envelope is refused at the contact gate.
    introduce(&alice, &bob);
    let eve = PizziniStore::create().unwrap();
    eve.initiate_session(
        bob.identity_public().unwrap(),
        bob.publish_bundle().unwrap(),
    )
    .unwrap();
    let sealed = eve
        .seal_send(bob.identity_public().unwrap(), vec![1; 16], b"hi".to_vec())
        .unwrap();
    assert!(matches!(
        bob.seal_receive(sealed),
        Err(PizziniError::BadSignature)
    ));
}

#[test]
fn lost_session_surfaces_as_ratchet_error_naming_the_verified_sender() {
    let alice = PizziniStore::create().unwrap();
    let bob = PizziniStore::create().unwrap();
    let a = alice.identity_public().unwrap();
    let b = bob.identity_public().unwrap();
    bob.register_peer(a.clone()).unwrap();
    // Bob's state before any session exists (a reinstall, or an older backup).
    let bob_old = bob.snapshot().unwrap();
    alice
        .initiate_session(b.clone(), bob.publish_bundle().unwrap())
        .unwrap();
    let m1 = alice
        .seal_send(b.clone(), vec![1; 16], b"one".to_vec())
        .unwrap();
    assert!(bob.seal_receive(m1).unwrap().was_prekey);
    let reply = bob
        .seal_send(a.clone(), vec![2; 16], b"reply".to_vec())
        .unwrap();
    assert!(!alice.seal_receive(reply).unwrap().was_prekey);
    let m2 = alice.seal_send(b, vec![3; 16], b"two".to_vec()).unwrap();
    // The outer layer verifies, the ratchet does not.
    let bob2 = PizziniStore::from_snapshot(bob_old).unwrap();
    match bob2.seal_receive(m2) {
        Err(PizziniError::Ratchet { sender }) => assert_eq!(sender, a),
        other => panic!("expected a ratchet error, got {other:?}"),
    }
}

#[test]
fn snapshot_round_trip_keeps_the_session() {
    let alice = PizziniStore::create().unwrap();
    let bob = PizziniStore::create().unwrap();
    introduce(&alice, &bob);
    let s = alice
        .seal_send(bob.identity_public().unwrap(), vec![1; 16], b"a".to_vec())
        .unwrap();
    bob.seal_receive(s).unwrap();
    let bob2 = PizziniStore::from_snapshot(bob.snapshot().unwrap()).unwrap();
    let s = alice
        .seal_send(bob.identity_public().unwrap(), vec![2; 16], b"b".to_vec())
        .unwrap();
    assert_eq!(bob2.seal_receive(s).unwrap().plaintext, b"b");
    assert!(PizziniStore::from_snapshot(vec![0x7f; 64]).is_err());
}

#[test]
fn argon2id_matches_openssl() {
    // `openssl kdf -keylen 32 -kdfopt pass:password -kdfopt salt:somesaltsomesalt1
    //  -kdfopt iter:3 -kdfopt memcost:64 -kdfopt lanes:1 ARGON2ID`
    let out = argon2id_derive(
        b"somesaltsomesalt1".to_vec(),
        b"password".to_vec(),
        64,
        3,
        1,
        32,
    )
    .unwrap();
    assert_eq!(
        to_hex(&out),
        "baed18cec200c6dd3567d590fe95b7403352c20a178b0e8b83155f47e889766f"
    );
    assert!(argon2id_derive(vec![0; 8], b"pw".to_vec(), 64, 3, 1, 32).is_err());
}

#[test]
fn ed25519_rfc8032_vector_one() {
    let pk = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let sig = hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    ed25519_verify(pk.clone(), vec![], sig.clone()).unwrap();
    assert!(matches!(
        ed25519_verify(pk, vec![0], sig),
        Err(PizziniError::BadSignature)
    ));
}

/// The operator keys the apps pin, as raw base64. Written out here, apart from the PEM files, so that
/// a change of either one without the other fails a test.
const PINNED_PRIMARY_ED_B64: &str = "QlHwZ2S6RoU2B4J7ucPYAZueCIbiJaFZsyVawnhylpg=";
const PINNED_PRIMARY_SLH_B64: &str = "NH/CXOKZsf1k2y7IAeyKmk5u/Q67J+UefjwqIqLzj1k=";

fn b64(raw: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(raw)
}

#[test]
fn the_pinned_operator_keys_match_the_pem_files() {
    let ed = public_key_from_pem(repo_file("operator-key.pub.pem")).unwrap();
    let slh = public_key_from_pem(repo_file("operator-key-slh-dsa.pub.pem")).unwrap();
    assert_eq!(b64(&ed), PINNED_PRIMARY_ED_B64);
    assert_eq!(b64(&slh), PINNED_PRIMARY_SLH_B64);
}

#[test]
fn real_transparency_log_verifies_and_a_tampered_line_does_not() {
    let ed = public_key_from_pem(repo_file("operator-key.pub.pem")).unwrap();
    let slh = public_key_from_pem(repo_file("operator-key-slh-dsa.pub.pem")).unwrap();
    // The recovery pair is not in the repository; only a retire line is signed with it.
    let (rec_ed, rec_slh) = (vec![7u8; 32], vec![9u8; 32]);
    let log = repo_file("transparency-log.ndjson");
    let snap = transparency_evaluate_log(
        log.clone().into_bytes(),
        ed.clone(),
        slh.clone(),
        rec_ed.clone(),
        rec_slh.clone(),
    )
    .unwrap();
    // Grows with every relay release; ten lines existed when this test was written.
    assert!(snap.head_seq >= 10, "the log lost entries: {}", snap.head_seq);
    assert_eq!(snap.builds.len() as u32, snap.head_seq);
    assert!(snap.revoked.is_empty() && snap.retired_after.is_none());
    for b in &snap.builds {
        assert_eq!(b.binary_sha256.len(), 64);
        assert_eq!(b.binary, "pizzini-relay");
    }

    // One hex digit of the signed entry of line 1 changed (same length, so the grammar still holds),
    // signatures untouched: refused, with its line.
    let at = log.find("\"git_sha\":\"").unwrap() + "\"git_sha\":\"".len();
    let mut bad = log.clone().into_bytes();
    bad[at] = if bad[at] == b'0' { b'1' } else { b'0' };
    let bad = String::from_utf8(bad).unwrap();
    match transparency_evaluate_log(bad.into_bytes(), ed.clone(), slh.clone(), rec_ed.clone(), rec_slh.clone()) {
        Err(PizziniError::TransparencyLog { code, line }) => assert_eq!((code.as_str(), line), ("bad_signature", 1)),
        other => panic!("expected a refusal at line 1, got {other:?}"),
    }
    // A key of the wrong length is the caller's fault, not a log fault.
    assert!(matches!(
        transparency_evaluate_log(log.into_bytes(), ed[..31].to_vec(), slh, rec_ed, rec_slh),
        Err(PizziniError::InvalidArgument { .. })
    ));
}

#[test]
fn device_list_tamper_is_rejected() {
    let alice = PizziniStore::create().unwrap();
    let entries = vec![DeviceListEntry {
        id: 1,
        added_at: 1,
        device_public: alice.device_public().unwrap(),
    }];
    let signed = alice.sign_device_list(1_800_000_000, entries).unwrap();
    let owner = alice.identity_public().unwrap();
    device_list_verify(owner.clone(), signed.clone(), max_devices()).unwrap();
    let mut bad = signed;
    let n = bad.len();
    bad[n - 10] ^= 1;
    assert!(device_list_verify(owner, bad, max_devices()).is_err());
}

#[test]
fn hashcash_ceiling_and_verify() {
    let nonce = hashcash_compute(b"challenge".to_vec(), 12).unwrap();
    assert!(hashcash_verify(b"challenge".to_vec(), nonce, 12));
    assert!(matches!(
        hashcash_compute(b"c".to_vec(), 27),
        Err(PizziniError::InvalidArgument { .. })
    ));
}

#[cfg(not(feature = "arti"))]
#[test]
fn tor_is_unsupported_without_the_feature() {
    assert!(matches!(tor_status(), Err(PizziniError::Unsupported)));
    assert!(matches!(
        tor_start("a".into(), "b".into(), "c".into()),
        Err(PizziniError::Unsupported)
    ));
}
