//! ML-DSA-65 golden vectors between the Rust core (libcrux) and Apple CryptoKit `MLDSA65` (iOS and macOS 26).
//!
//! Two files, one per direction, both written by the side that signs and verified by the other:
//!
//! * `client_pq_cryptokit.json`: recorded by `pizziniTests/PQIdentityCryptoKitTests.swift` (hedged CryptoKit signatures, random
//!   per recording; the seed, public key, message and context are the non-random part). Replayed here: the public key must be
//!   the one the Rust core derives from the seed, and every signature must verify in Rust, with its context.
//! * `client_pq_rust.json`: written by this test with `PIZZINI_RECORD_VECTORS=1` (signatures with all zero randomness, so
//!   reproducible byte for byte). The Swift test verifies every one with CryptoKit, with and without context.
//!
//! Re-record the first with `TEST_RUNNER_PIZZINI_RECORD_VECTORS=1 xcodebuild test ... -only-testing:pizziniTests/PQIdentityCryptoKitTests`
//! (twice: the non-random parts must be identical, `compare_recordings` of the Swift test checks it).

use pizzini_crypto_core::pq;
use serde_json::{json, Value};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// The inputs both sides use (the Swift test builds the same).
fn cases() -> Vec<(String, [u8; 32], Vec<u8>, Vec<u8>)> {
    let lens = [0usize, 1, 64, 300, 1000, 3309];
    let ctxs: [Vec<u8>; 6] = [
        Vec::new(),
        pq::CTX_CERT.to_vec(),
        pq::CTX_BUNDLE.to_vec(),
        pq::CTX_INIT.to_vec(),
        vec![b'a'; 255],
        b"x".to_vec(),
    ];
    (0..6)
        .map(|i| {
            let mut seed = [0u8; 32];
            for (j, b) in seed.iter_mut().enumerate() {
                *b = (i * 31 + j * 7) as u8;
            }
            let msg: Vec<u8> = (0..lens[i]).map(|j| (i * 13 + j) as u8).collect();
            (format!("case_{i}"), seed, msg, ctxs[i].clone())
        })
        .collect()
}

fn dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

#[test]
fn every_cryptokit_signature_verifies_in_rust() {
    let path = dir().join("client_pq_cryptokit.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{} is missing: record it with the Swift test (see the module comment)", path.display()));
    let v: Value = serde_json::from_str(&text).unwrap();
    let vectors = v["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), cases().len() * 2, "each case with and without CryptoKit's own empty context call");
    let mut checked = 0;
    for e in vectors {
        let seed: [u8; 32] = unhex(e["seed"].as_str().unwrap()).try_into().unwrap();
        let pk = unhex(e["public_key"].as_str().unwrap());
        let msg = unhex(e["message"].as_str().unwrap());
        let ctx = unhex(e["context"].as_str().unwrap());
        let sig = unhex(e["signature"].as_str().unwrap());
        assert_eq!(pq::public_key(&seed), pk, "{}: CryptoKit and libcrux derive the same public key from the seed", e["name"]);
        assert!(pq::verify(&pk, &msg, &ctx, &sig), "{}: CryptoKit's signature verifies in Rust", e["name"]);
        let mut wrong = msg.clone();
        wrong.push(0);
        assert!(!pq::verify(&pk, &wrong, &ctx, &sig), "{}: and only for its message", e["name"]);
        checked += 1;
    }
    assert!(checked >= 12);
}

#[test]
fn the_rust_signatures_are_reproducible_and_the_committed_file_is_what_rust_makes() {
    let mut vectors = Vec::new();
    for (name, seed, msg, ctx) in cases() {
        let pk = pq::public_key(&seed);
        let sig = pq::sign_with(&seed, &msg, &ctx, [0u8; 32]).unwrap();
        assert_eq!(sig, pq::sign_with(&seed, &msg, &ctx, [0u8; 32]).unwrap(), "deterministic with zero randomness");
        vectors.push(json!({"name": name, "seed": hex(&seed), "public_key": hex(&pk), "message": hex(&msg), "context": hex(&ctx), "signature": hex(&sig)}));
    }
    let fresh = serde_json::to_string_pretty(&json!({
        "format": 1,
        "generator": "client-core/tests/pq_cryptokit_vectors.rs",
        "note": "ML-DSA-65 signatures with all zero randomness (FIPS 204 deterministic variant), verified by CryptoKit MLDSA65 in pizziniTests/PQIdentityCryptoKitTests.swift",
        "vectors": vectors,
    }))
    .unwrap()
        + "\n";
    let path = dir().join("client_pq_rust.json");
    if std::env::var("PIZZINI_RECORD_VECTORS").is_ok() || !path.exists() {
        std::fs::write(&path, &fresh).unwrap();
        assert!(std::env::var("PIZZINI_RECORD_VECTORS").is_ok(), "client_pq_rust.json did not exist and was written; review and commit it");
        return;
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), fresh, "Rust's signatures changed: re-record with PIZZINI_RECORD_VECTORS=1 and review the diff");
}
