//! Differential tests of the ML-DSA-65 used for the post-quantum identity (docs/PROTOCOL.md 11.11): libcrux (the
//! implementation the app ships) against RustCrypto `ml-dsa` (a second, independent implementation, a dev-dependency only).
//!
//! The ACVP and Wycheproof files are not in the published crates (they sit in a separate `libcrux-kats` crate), so the
//! known answers used here are: the IETF LAMPS example key (seed 00..1f, from the RustCrypto repository's
//! `tests/examples`, public key kept in `tests/vectors/ml-dsa-65-lamps-example.pk.bin`), and byte equality of two
//! independent implementations on deterministic signing for many seeds, messages and contexts.

use ml_dsa::signature::Keypair;
use ml_dsa::{MlDsa65, Seed, SigningKey, VerifyingKey};
use pizzini_crypto_core::pq;

fn rc_signing_key(seed: &[u8; 32]) -> SigningKey<MlDsa65> {
    SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed))
}

fn seeds() -> Vec<[u8; 32]> {
    let mut v = vec![[0u8; 32], [0xffu8; 32]];
    for i in 0..40u8 {
        let mut s = [0u8; 32];
        for (j, b) in s.iter_mut().enumerate() {
            *b = i.wrapping_mul(31).wrapping_add(j as u8 * 7);
        }
        v.push(s);
    }
    v
}

#[test]
fn the_lamps_example_public_key_comes_out_of_the_example_seed() {
    let expected = include_bytes!("vectors/ml-dsa-65-lamps-example.pk.bin");
    assert_eq!(expected.len(), pq::PK_LEN);
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = i as u8;
    }
    assert_eq!(pq::public_key(&seed), expected, "libcrux");
    assert_eq!(rc_signing_key(&seed).verifying_key().encode().as_slice(), expected, "RustCrypto");
}

#[test]
fn key_generation_agrees_byte_for_byte() {
    for seed in seeds() {
        assert_eq!(pq::public_key(&seed), rc_signing_key(&seed).verifying_key().encode().as_slice());
    }
}

#[test]
fn deterministic_signatures_are_identical_in_both_implementations() {
    for (i, seed) in seeds().iter().enumerate() {
        let msg: Vec<u8> = (0..(i * 37) % 600).map(|x| x as u8).collect();
        for ctx in [&b""[..], pq::CTX_CERT, pq::CTX_BUNDLE, pq::CTX_INIT, &[7u8; 255][..]] {
            let ours = pq::sign_with(seed, &msg, ctx, [0u8; 32]).unwrap();
            let theirs = rc_signing_key(seed).expanded_key().sign_deterministic(&msg, ctx).unwrap();
            assert_eq!(ours, theirs.encode().as_slice(), "seed {i}, context len {}", ctx.len());
        }
    }
}

#[test]
fn each_implementation_verifies_the_others_signatures_with_and_without_context() {
    for (i, seed) in seeds().iter().enumerate() {
        let pk = pq::public_key(seed);
        let rc_vk = VerifyingKey::<MlDsa65>::decode(&pk.as_slice().try_into().unwrap());
        let sk = rc_signing_key(seed);
        let msg: Vec<u8> = (0..(i * 53) % 900).map(|x| (x * 3) as u8).collect();
        for ctx in [&b""[..], pq::CTX_CERT, pq::CTX_INIT] {
            // libcrux (hedged, the way the app signs) verified by RustCrypto.
            let sig = pq::sign(seed, &msg, ctx).unwrap();
            let rc_sig = ml_dsa::Signature::<MlDsa65>::decode(&sig.as_slice().try_into().unwrap()).expect("canonical");
            assert!(rc_vk.verify_with_context(&msg, ctx, &rc_sig), "RustCrypto verifies libcrux, seed {i}");
            assert!(!rc_vk.verify_with_context(&msg, b"other", &rc_sig));
            // RustCrypto's signature verified by libcrux.
            let theirs = sk.expanded_key().sign_deterministic(&msg, ctx).unwrap();
            assert!(pq::verify(&pk, &msg, ctx, theirs.encode().as_slice()), "libcrux verifies RustCrypto, seed {i}");
            assert!(!pq::verify(&pk, &msg, b"other", theirs.encode().as_slice()));
            let mut wrong = msg.clone();
            wrong.push(1);
            assert!(!pq::verify(&pk, &wrong, ctx, theirs.encode().as_slice()));
        }
    }
}

#[test]
fn hedged_signing_still_verifies_in_the_other_implementation_many_times() {
    let seed = [9u8; 32];
    let rc_vk = rc_signing_key(&seed).verifying_key();
    for n in 0..20u8 {
        let msg = [n; 64];
        let sig = pq::sign(&seed, &msg, pq::CTX_BUNDLE).unwrap();
        let rc_sig = ml_dsa::Signature::<MlDsa65>::decode(&sig.as_slice().try_into().unwrap()).unwrap();
        assert!(rc_vk.verify_with_context(&msg, pq::CTX_BUNDLE, &rc_sig));
    }
}
