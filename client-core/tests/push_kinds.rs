//! REGISTER_PUSH / DEREGISTER_PUSH with a push kind tag (docs/PROTOCOL.md 7.10a).
//!
//! The legacy APNs layout must stay byte for byte what the Swift client sends
//! (the vectors in `relay_wire.json` cover it, Swift recorded). The UnifiedPush
//! layout does not exist in Swift, so its vectors here are recorded by this
//! codec and pinned as explicit bytes: they are the specification text turned
//! into assertions, not a second implementation.

use pizzini_client_core::wire::{
    check_unified_push_endpoint, Direction, Frame, PushKind, WireError, MAX_UNIFIED_PUSH_ENDPOINT_BYTES,
};

const URL: &str = "https://ntfy.example.org/upAbCdEf?up=1";

fn unified_bytes(url: &[u8], tag: Option<u8>) -> Vec<u8> {
    let mut v = vec![5u8];
    v.extend_from_slice(&(url.len() as u16).to_be_bytes());
    v.extend_from_slice(url);
    if let Some(t) = tag {
        v.push(t);
    }
    v
}

fn decode(bytes: &[u8]) -> Result<Frame, WireError> {
    Frame::decode(Direction::ToRelay, 4, bytes)
}

#[test]
fn legacy_apns_layout_is_unchanged() {
    let token: Vec<u8> = (1..=32).collect();
    let mut want = vec![5u8, 0, 32];
    want.extend_from_slice(&token);
    for v in [3u8, 4] {
        assert_eq!(Frame::RegisterPush { token: token.clone() }.encode(v).unwrap(), want);
        assert_eq!(Frame::decode(Direction::ToRelay, v, &want).unwrap(), Frame::RegisterPush { token: token.clone() });
    }
    assert_eq!(Frame::DeregisterPush.encode(4).unwrap(), vec![11]);
    assert_eq!(decode(&[11]).unwrap(), Frame::DeregisterPush);
}

#[test]
fn unified_push_layout_is_blob_then_kind_three() {
    let f = Frame::RegisterPushUnified { endpoint: URL.to_string() };
    let want = unified_bytes(URL.as_bytes(), Some(3));
    // Pin the head and the tail as literals as well as the whole.
    assert_eq!(&want[..3], &[5, 0, URL.len() as u8]);
    assert_eq!(*want.last().unwrap(), 3);
    for v in [3u8, 4] {
        assert_eq!(f.encode(v).unwrap(), want);
        assert_eq!(Frame::decode(Direction::ToRelay, v, &want).unwrap(), f);
    }
}

#[test]
fn explicit_apns_tag_decodes_like_the_legacy_layout() {
    let token: Vec<u8> = (1..=32).collect();
    let mut f = vec![5u8, 0, 32];
    f.extend_from_slice(&token);
    f.push(1);
    assert_eq!(decode(&f).unwrap(), Frame::RegisterPush { token });
}

#[test]
fn deregister_with_a_kind() {
    assert_eq!(Frame::DeregisterPushKind { kind: PushKind::UnifiedPush }.encode(4).unwrap(), vec![11, 3]);
    assert_eq!(Frame::DeregisterPushKind { kind: PushKind::Apns }.encode(4).unwrap(), vec![11, 1]);
    assert_eq!(decode(&[11, 3]).unwrap(), Frame::DeregisterPushKind { kind: PushKind::UnifiedPush });
    assert_eq!(decode(&[11, 1]).unwrap(), Frame::DeregisterPushKind { kind: PushKind::Apns });
    for bad in [vec![11, 0], vec![11, 2], vec![11, 4], vec![11, 255]] {
        assert!(matches!(decode(&bad), Err(WireError::UnknownPushKind(_))), "{bad:?}");
    }
    assert!(decode(&[11, 3, 0]).is_err(), "trailing byte");
}

#[test]
fn malformed_registrations_are_refused() {
    // Unknown kinds, FCM (2) is reserved.
    for tag in [0u8, 2, 4, 255] {
        assert!(matches!(decode(&unified_bytes(URL.as_bytes(), Some(tag))), Err(WireError::UnknownPushKind(_))), "{tag}");
    }
    // Trailing byte after the tag, truncation.
    let mut t = unified_bytes(URL.as_bytes(), Some(3));
    t.push(0);
    assert!(decode(&t).is_err());
    let ok = unified_bytes(URL.as_bytes(), Some(3));
    assert!(decode(&ok[..ok.len() - 2]).is_err());
    // Endpoint rules the codec can check.
    let long = format!("https://example.org/{}", "a".repeat(600));
    let cases: Vec<(&[u8], bool)> = vec![
        (b"http://ntfy.example.org/up", false),
        (b"ftp://ntfy.example.org/up", false),
        (b"https://", false),
        (b"https://a.bc", true),
        (b"HTTPS://NTFY.EXAMPLE.ORG/UP", true),
        (b"https://ntfy.example.org/up\r\n", false),
        (b"https://ntfy.example.org/u p", false),
        ("https://ntfy.example.org/\u{e4}".as_bytes(), false),
        (&[0xff; 20], false),
        (long.as_bytes(), false),
    ];
    for (url, ok) in cases {
        assert_eq!(decode(&unified_bytes(url, Some(3))).is_ok(), ok, "{:?}", String::from_utf8_lossy(url));
        assert_eq!(check_unified_push_endpoint(url).is_ok(), ok);
    }
    // The longest allowed endpoint is accepted, one more is not.
    let max = format!("https://example.org/{}", "a".repeat(MAX_UNIFIED_PUSH_ENDPOINT_BYTES - 20));
    assert_eq!(max.len(), MAX_UNIFIED_PUSH_ENDPOINT_BYTES);
    assert!(decode(&unified_bytes(max.as_bytes(), Some(3))).is_ok());
    assert!(decode(&unified_bytes(format!("{max}a").as_bytes(), Some(3))).is_err());
    // Encoding refuses what decoding would.
    assert!(Frame::RegisterPushUnified { endpoint: "http://x.example/up".into() }.encode(4).is_err());
    assert!(Frame::RegisterPushUnified { endpoint: long }.encode(4).is_err());
    // APNs rules still hold with the tag present.
    let mut zero = vec![5u8, 0, 32];
    zero.extend_from_slice(&[0u8; 32]);
    zero.push(1);
    assert!(decode(&zero).is_err());
}

/// The relay without UnifiedPush parses REGISTER_PUSH as `u16blob`, then
/// refuses a body with bytes left over (docs/PROTOCOL.md 7.10, "no trailing
/// bytes"). Model that rule and check the new frames fall on the refusing side,
/// so an old relay drops them without side effects.
#[test]
fn an_old_relay_rule_rejects_the_new_variants() {
    fn old_relay_accepts(body: &[u8]) -> bool {
        if body.len() < 2 {
            return false;
        }
        let n = u16::from_be_bytes([body[0], body[1]]) as usize;
        let value = &body[2..];
        value.len() == n && (16..=64).contains(&n)
    }
    let unified = Frame::RegisterPushUnified { endpoint: URL.to_string() }.encode(4).unwrap();
    assert!(!old_relay_accepts(&unified[1..]));
    let apns = Frame::RegisterPush { token: (1..=32).collect() }.encode(4).unwrap();
    assert!(old_relay_accepts(&apns[1..]));
    // DEREGISTER_PUSH is "a frame of exactly one byte" for the old relay.
    assert_ne!(Frame::DeregisterPushKind { kind: PushKind::UnifiedPush }.encode(4).unwrap().len(), 1);
}

#[test]
fn decoder_never_panics_on_mutated_registrations() {
    let seeds = [
        unified_bytes(URL.as_bytes(), Some(3)),
        unified_bytes(URL.as_bytes(), None),
        vec![11, 3],
        vec![5, 0, 0, 3],
        vec![5, 255, 255],
    ];
    let mut state = 0x1234_5678u32;
    let mut next = || {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        (state >> 24) as u8
    };
    for seed in seeds {
        for _ in 0..2000 {
            let mut b = seed.clone();
            for _ in 0..(1 + next() % 4) {
                match next() % 3 {
                    0 if !b.is_empty() => {
                        let i = next() as usize % b.len();
                        b[i] = next();
                    }
                    1 if !b.is_empty() => {
                        let i = next() as usize % b.len();
                        b.truncate(i);
                    }
                    _ => b.push(next()),
                }
            }
            for v in [3u8, 4] {
                let _ = Frame::decode(Direction::ToRelay, v, &b);
            }
        }
    }
}
