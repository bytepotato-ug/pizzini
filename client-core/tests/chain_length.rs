//! The length cap and the root check of a delivered chain: a contact must not be able to make us hash for minutes per
//! token, or hand us a chain whose root does not match its seed. Fixed vectors are the version 0 column of the shared
//! chain vectors (seed 02 x 32, id 01 x 16, length 4).

use pizzini_client_core::messenger::MessengerConfig;
use pizzini_client_core::token::{
    apply_hash, chain_from_parts, decode_chain, decode_seed_delivery, encode_chain, mint_chain,
    next_token, TokenError, DEFAULT_LENGTH, MAX_CHAIN_LENGTH,
};
use std::time::Instant;

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), N * 2);
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

/// A well formed delivery with the real root for `length` (cheap to build, at most 32768 steps).
fn delivery(length: u32) -> Vec<u8> {
    encode_chain(&chain_from_parts([1; 16], [2; 32], length, 0).unwrap()).to_vec()
}

/// Same bytes with the length field overwritten and an arbitrary root, so no valid chain exists for it.
fn forged(length: u32) -> Vec<u8> {
    let mut w = delivery(4);
    w[80..84].copy_from_slice(&length.to_be_bytes());
    w
}

#[test]
fn version_zero_vectors() {
    assert_eq!(
        apply_hash(0, &[0; 32], 1),
        unhex::<32>("2ada83c1819a5372dae1238fc1ded123c8104fdaa15862aaee69428a1820fcda")
    );
    let mut c = chain_from_parts([1; 16], [2; 32], 4, 0).unwrap();
    assert_eq!(
        c.root,
        unhex::<32>("0466487c25991152c269ddf42e22607eacc2f13b79b546fac3b7e67b229a94f4")
    );
    let t: Vec<_> = (0..4).map(|_| next_token(&mut c).unwrap().value).collect();
    assert_eq!(
        t[0],
        unhex::<32>("6ee97c59e9a9342b85bcde6de38e28afdd5f92ef11bba56754974801041edda8")
    );
    assert_eq!(
        t[1],
        unhex::<32>("eef5f19936101f46ad1a9f4284c370b4e0989119354dc8349a11e4e8f05f9e73")
    );
    assert_eq!(
        t[2],
        unhex::<32>("e4d60b4531b114100aab5f9907d1718c613e603482a15bee8ccda17e5c9bb3ea")
    );
    assert_eq!(t[3], [2; 32]);
    let wire = unhex::<88>(&format!(
        "{}{}{}{}{}",
        "01".repeat(16),
        "02".repeat(32),
        "0466487c25991152c269ddf42e22607eacc2f13b79b546fac3b7e67b229a94f4",
        "00000004",
        "00000001"
    ));
    assert!(decode_seed_delivery(&wire).is_some());
}

#[test]
fn length_cap_is_inclusive() {
    assert_eq!(MAX_CHAIN_LENGTH, 32_768);
    let ok = delivery(MAX_CHAIN_LENGTH);
    assert_eq!(decode_seed_delivery(&ok).map(|c| c.length), Some(32_768));
    assert!(decode_chain(&ok).is_some());
}

#[test]
fn oversized_lengths_are_refused_without_hashing() {
    for len in [MAX_CHAIN_LENGTH + 1, 1 << 20, u32::MAX] {
        let w = forged(len);
        let t = Instant::now();
        assert!(decode_seed_delivery(&w).is_none(), "delivery {len}");
        assert!(decode_chain(&w).is_none(), "stored chain {len}");
        assert!(
            t.elapsed().as_millis() < 100,
            "refusal must not compute anything"
        );
    }
    assert!(decode_chain(&forged(0)).is_none());
}

#[test]
fn flipped_root_bit_and_wrong_cursor_are_refused() {
    let good = delivery(64);
    assert!(decode_seed_delivery(&good).is_some());
    for bit in [0usize, 7, 100, 255] {
        let mut w = good.clone();
        w[48 + bit / 8] ^= 1 << (bit % 8);
        assert!(decode_seed_delivery(&w).is_none(), "root bit {bit}");
        // A stored chain is not recomputed, only a delivery from the wire is.
        assert!(decode_chain(&w).is_some());
    }
    let mut w = good.clone();
    w[84..88].copy_from_slice(&2u32.to_be_bytes());
    assert!(decode_seed_delivery(&w).is_none());
}

#[test]
fn minting_above_the_cap_fails() {
    assert_eq!(
        mint_chain(MAX_CHAIN_LENGTH + 1).err(),
        Some(TokenError::TooLong)
    );
    assert_eq!(
        chain_from_parts([1; 16], [2; 32], u32::MAX, 0).err(),
        Some(TokenError::TooLong)
    );
    assert!(mint_chain(MAX_CHAIN_LENGTH).is_ok());
}

#[test]
fn default_length_is_within_the_cap() {
    assert!(DEFAULT_LENGTH <= MAX_CHAIN_LENGTH);
    assert!(MessengerConfig::default().chain_length <= MAX_CHAIN_LENGTH);
}

/// Measurement only (run with `--nocapture`): the worst token a chain at the cap can ask for.
#[test]
fn worst_case_token_cost_is_measured() {
    let mut c = chain_from_parts([1; 16], [2; 32], MAX_CHAIN_LENGTH, 0).unwrap();
    let t = Instant::now();
    let tok = next_token(&mut c).unwrap();
    println!(
        "next_token at length {MAX_CHAIN_LENGTH}, index 1: {:?}",
        t.elapsed()
    );
    assert_eq!(tok.index, 1);
}
