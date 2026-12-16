//! Hostile input for the stage 1b codecs, the same way `hostile.rs` treats the wire frames: a fixed seed, no panic,
//! and a canonical form (what decodes re-encodes, and decodes again to the same value). Inner plaintexts come from the
//! sealed envelope of any contact, and a contact card from a QR code or the clipboard, so both are attacker controlled.
//!
//! Three families per codec: uniformly random bytes (kind byte biased to the real kinds), valid messages with random
//! single byte changes, truncations and extensions, and for the card, random strings from a hostile alphabet.

use pizzini_client_core::card::ContactCard;
use pizzini_client_core::envelope::*;
use pizzini_client_core::outbox::{decode_companions, encode_companions};
use pizzini_client_core::token::{decode_chain, decode_seed_delivery, decode_token, encode_chain, encode_token};
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};

const ITERATIONS: usize = 150_000;

fn valid_inners() -> Vec<Vec<u8>> {
    let id = [3u8; 16];
    let id33 = vec![5u8; 33];
    let chain = pizzini_client_core::token::chain_from_parts([1; 16], [2; 32], 9, 0).unwrap();
    let mut v = vec![
        encode_inner(&Inner::Chat { text: "hello".into(), was_utf8: true }).unwrap(),
        encode_inner(&Inner::Ack { message_id: id }).unwrap(),
        encode_inner(&Inner::ChainSeedDelivery(chain)).unwrap(),
        encode_inner(&Inner::Group { kind: InnerKind::GroupChat, group_id: id, rest: vec![1, 2, 3] }).unwrap(),
        encode_inner(&Inner::SentTranscript(SentTranscript { message_id: id, sent_at_millis: 7, recipient: id33.clone(), inner: vec![1, b'x'] })).unwrap(),
        encode_inner(&Inner::ReadSync(ReadSync { scope: id33.clone(), up_to_message_id: id, read_at_millis: 9 })).unwrap(),
    ];
    for a in [
        MessageAction::Reply { target: id, text: "re".into() },
        MessageAction::Edit { target: id, text: "ed".into() },
        MessageAction::DeleteForEveryone { target: id },
        MessageAction::Reaction { target: id, emoji: Some("\u{1F44D}".into()) },
        MessageAction::Reaction { target: id, emoji: None },
    ] {
        v.push(encode_action_inner(&a, 123).unwrap());
    }
    for change in [
        AccountChange::ChatCleared { scope: id33.clone() },
        AccountChange::ContactAdded { identity: id33.clone(), source: 1, added_at_millis: 4, name: "n".into(), device_list: vec![1, 2] },
        AccountChange::ContactChanged(ContactState { identity: id33.clone(), verified_at_millis: 1, muted_at_millis: 2, ttl_seconds: 3, receipts_mode: 1, name: "x".into() }),
        AccountChange::Settings(vec![(1, 1)]),
        AccountChange::GroupDecision { group_id: id, decision: 2 },
    ] {
        v.push(encode_inner(&Inner::AccountSync(AccountSync { stamp_millis: 5, change })).unwrap());
    }
    v
}

fn mutate(rng: &mut StdRng, seed: &[u8]) -> Vec<u8> {
    let mut b = seed.to_vec();
    match rng.random_range(0..4) {
        0 if !b.is_empty() => {
            let i = rng.random_range(0..b.len());
            b[i] = rng.random();
        }
        1 if !b.is_empty() => b.truncate(rng.random_range(0..b.len())),
        2 => {
            let n = rng.random_range(1..40);
            b.extend((0..n).map(|_| rng.random::<u8>()));
        }
        _ => {
            for _ in 0..rng.random_range(1..4) {
                if b.is_empty() {
                    break;
                }
                let i = rng.random_range(0..b.len());
                b[i] ^= 1 << rng.random_range(0..8);
            }
        }
    }
    b
}

/// What decodes must re-encode and decode to itself (a canonical form exists), except where the decode loses
/// information on purpose: a leading BOM of a text (Foundation) and the unknown kinds, which carry no value.
fn check(plain: &[u8]) {
    let Ok(inner) = decode_inner(plain) else { return };
    if matches!(inner, Inner::Chat { was_utf8: false, .. } | Inner::SessionRefresh { empty_body: false }) {
        return; // the placeholder text of a non-UTF-8 body is not the body, and a refresh body is not kept
    }
    let Ok(enc) = encode_inner(&inner) else { return };
    let Ok(again) = decode_inner(&enc) else { panic!("re-encoded bytes no longer decode: {plain:02x?}") };
    assert_eq!(inner, again, "decode(encode(x)) != x for {plain:02x?}");
}

#[test]
fn inner_plaintexts() {
    let mut rng = StdRng::seed_from_u64(0x1B_0001);
    let seeds = valid_inners();
    for _ in 0..ITERATIONS {
        let mut b = vec![0u8; rng.random_range(0..200)];
        rng.fill_bytes(&mut b);
        if !b.is_empty() && rng.random_bool(0.9) {
            b[0] = rng.random_range(0..0x19);
        }
        check(&b);
        let pick = rng.random_range(0..seeds.len());
        check(&mutate(&mut rng, &seeds[pick]));
    }
    // Every valid seed decodes, to start with.
    for s in &seeds {
        assert!(decode_inner(s).is_ok(), "seed {s:02x?}");
    }
}

#[test]
fn token_and_companion_codecs() {
    let mut rng = StdRng::seed_from_u64(0x1B_0002);
    let chain = encode_chain(&pizzini_client_core::token::chain_from_parts([1; 16], [2; 32], 9, 0).unwrap());
    let tok = encode_token(&pizzini_client_core::token::Token { chain_id: [1; 16], index: 4, value: [9; 32] });
    let comps = encode_companions(Some(&[pizzini_client_core::outbox::Companion { device: 2, sealed: vec![1, 2, 3], token: vec![7; 52] }])).unwrap();
    for _ in 0..ITERATIONS {
        let c = mutate(&mut rng, &chain);
        if let Some(ch) = decode_chain(&c) {
            assert_eq!(encode_chain(&ch).as_slice(), c.as_slice(), "chain: canonical form");
            assert!(ch.length > 0 && ch.next_index >= 1 && u64::from(ch.next_index) <= u64::from(ch.length) + 1);
        }
        let _ = decode_seed_delivery(&c);
        let t = mutate(&mut rng, &tok);
        if let Some(x) = decode_token(&t) {
            assert_eq!(encode_token(&x).as_slice(), t.as_slice());
        }
        let m = mutate(&mut rng, &comps);
        if let Some(l) = decode_companions(Some(&m)) {
            assert_eq!(encode_companions(Some(&l)).unwrap(), m, "companions: canonical form");
        }
        let mut raw = vec![0u8; rng.random_range(0..300)];
        rng.fill_bytes(&mut raw);
        let _ = decode_companions(Some(&raw));
        let _ = decode_chain(&raw);
    }
}

#[test]
fn contact_cards() {
    let mut rng = StdRng::seed_from_u64(0x1B_0003);
    let good = ContactCard::own({
        let mut id = [0xAB; 33];
        id[0] = 5;
        id
    }, Some([7; 16]))
    .encode();
    let alphabet: Vec<char> = "pizzini1://@:?l=0123456789abcdefABCDEF+-. \t\n\u{00A0}\u{200B}\u{FEFF}\u{0301}\u{1F600}é".chars().collect();
    for _ in 0..ITERATIONS {
        // Random noise from the hostile alphabet, and the valid card with a few characters replaced or cut.
        let noise: String = (0..rng.random_range(0..120)).map(|_| alphabet[rng.random_range(0..alphabet.len())]).collect();
        let mut chars: Vec<char> = good.chars().collect();
        for _ in 0..rng.random_range(1..4) {
            let i = rng.random_range(0..chars.len());
            match rng.random_range(0..3) {
                0 => chars[i] = alphabet[rng.random_range(0..alphabet.len())],
                1 => chars.truncate(i),
                _ => chars.insert(i, alphabet[rng.random_range(0..alphabet.len())]),
            }
            if chars.is_empty() {
                break;
            }
        }
        let mutated: String = chars.into_iter().collect();
        for s in [&noise, &mutated] {
            if let Ok(card) = ContactCard::validate(s) {
                // A card that parses is what its own encoding says: parse(encode(card)) == card.
                assert_eq!(ContactCard::validate(&card.encode()).unwrap(), card, "card: {s:?}");
                assert_eq!(card.peer_id[0], 5);
            }
        }
    }
    assert!(ContactCard::validate(&good).is_ok());
}
