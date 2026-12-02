//! Linked-device addressing (protocol version 4).
//!
//! Version 4 keys every per-recipient piece of relay state by
//! `(peer_id, device_id)` instead of by `peer_id`. This module holds the
//! pieces shared by the connection handler and the four persistent stores:
//!
//! * the device id range and the primary device,
//! * the composite store key `peer_id || device_id` and its on-disk text form,
//! * conversion of frames between the version 3 wire layout and the version 4
//!   layout. The relay keeps every queued frame in the *version 4 layout*
//!   (the "canonical form") and renders it for the connection that receives
//!   it, so an app that speaks version 3 never sees a byte it does not know.
//!
//! The relay learns nothing here beyond the device id a client announces in
//! its HELLO and the device id a sender writes next to the recipient id.

use crate::encrypted_file;

/// Device 1 is the primary device and the device every version 3 client is.
pub const PRIMARY_DEVICE: u8 = 1;
/// A peer id can have at most this many devices (ids `1..=5`). This bound is
/// what limits the live routes, queues, push tokens and chains one peer id can
/// occupy: an out-of-range device id is refused at HELLO and on every
/// addressed frame, so no state can ever exist for a sixth device.
pub const MAX_DEVICES_PER_PEER: u8 = 5;

/// Frame type numbers that the converters understand (kept in step with
/// `main.rs`; duplicated here so this module has no dependency on it).
const T_SEND: u8 = 2;
const T_BUNDLE_REQUEST: u8 = 3;
const T_BUNDLE_RESPONSE: u8 = 4;
const T_ACK: u8 = 6;
const T_CHAIN_SEED_DELIVERY: u8 = 13;

/// Peer ids in routed frames are at most this long (same as `main.rs`).
const MAX_PEER_ID_BYTES: usize = 64;

#[inline]
pub fn is_valid_device(device: u8) -> bool {
    (PRIMARY_DEVICE..=MAX_DEVICES_PER_PEER).contains(&device)
}

// ---------------------------------------------------------------------
// Composite keys
// ---------------------------------------------------------------------

/// In-memory key of a `(peer_id, device_id)` pair: the peer id followed by one
/// device byte. Injective for any peer id length because the last byte is
/// always the device.
pub fn store_key(peer_id: &[u8], device: u8) -> Vec<u8> {
    let mut k = Vec::with_capacity(peer_id.len() + 1);
    k.extend_from_slice(peer_id);
    k.push(device);
    k
}

/// Inverse of [`store_key`].
pub fn split_store_key(key: &[u8]) -> Option<(&[u8], u8)> {
    let (&device, peer) = key.split_last()?;
    Some((peer, device))
}

/// On-disk text form of a composite key: `<peer hex>:<device decimal>`.
pub fn key_to_string(key: &[u8]) -> Option<String> {
    let (peer, device) = split_store_key(key)?;
    Some(format!("{}:{device}", encrypted_file::hex_encode(peer)))
}

/// Parse either on-disk form. A string without a colon is the pre-version-4
/// form (`<peer hex>` only) and means device 1; this is what makes a state
/// directory written by a version 3 relay load without a conversion step.
pub fn key_from_string(s: &str) -> Option<Vec<u8>> {
    match s.split_once(':') {
        None => Some(store_key(&encrypted_file::hex_decode(s)?, PRIMARY_DEVICE)),
        Some((peer_hex, dev)) => {
            let device: u8 = dev.parse().ok()?;
            if !is_valid_device(device) {
                return None;
            }
            Some(store_key(&encrypted_file::hex_decode(peer_hex)?, device))
        }
    }
}

// ---------------------------------------------------------------------
// Frame layouts
// ---------------------------------------------------------------------

/// Which of the three frame shapes a type uses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// `to_id, [to_device], ...` (SEND, ACK)
    ToOnly,
    /// `to_id, [to_device], from_id, [from_device], ...`
    ToFrom,
}

fn shape(frame_type: u8) -> Option<Shape> {
    match frame_type {
        T_SEND | T_ACK => Some(Shape::ToOnly),
        T_BUNDLE_REQUEST | T_BUNDLE_RESPONSE | T_CHAIN_SEED_DELIVERY => Some(Shape::ToFrom),
        _ => None,
    }
}

/// Offset (within the body, i.e. after the type byte) just past a `u16blob`
/// that starts at `at`, or `None` if truncated or longer than a peer id.
fn skip_peer_blob(body: &[u8], at: usize) -> Option<usize> {
    let len_end = at.checked_add(2)?;
    let len = u16::from_be_bytes(body.get(at..len_end)?.try_into().ok()?) as usize;
    if len > MAX_PEER_ID_BYTES {
        return None;
    }
    let end = len_end.checked_add(len)?;
    if end > body.len() {
        return None;
    }
    Some(end)
}

/// Version 3 layout to canonical (version 4) layout. `from_device` is the
/// device byte written next to `from_id` (the sender's device) for the types
/// that carry a sender id. The recipient device is always 1: a version 3
/// sender can only address the primary device.
///
/// Returns `None` if the frame is truncated; callers have already parsed the
/// frame with the version 3 parser, so this only fails on a logic error.
pub fn v3_to_canonical(frame: &[u8], from_device: u8) -> Option<Vec<u8>> {
    let frame_type = *frame.first()?;
    let shape = shape(frame_type)?;
    let body = &frame[1..];
    let after_to = skip_peer_blob(body, 0)?;
    let mut out = Vec::with_capacity(frame.len() + 2);
    out.push(frame_type);
    out.extend_from_slice(&body[..after_to]);
    out.push(PRIMARY_DEVICE);
    match shape {
        Shape::ToOnly => out.extend_from_slice(&body[after_to..]),
        Shape::ToFrom => {
            let after_from = skip_peer_blob(body, after_to)?;
            out.extend_from_slice(&body[after_to..after_from]);
            out.push(from_device);
            out.extend_from_slice(&body[after_from..]);
        }
    }
    Some(out)
}

/// Canonical (version 4) layout to the version 3 layout. Used when the
/// receiving connection speaks version 3. Fails if the frame does not have the
/// canonical shape (never produced by this relay).
pub fn canonical_to_v3(frame: &[u8]) -> Option<Vec<u8>> {
    let frame_type = *frame.first()?;
    let shape = shape(frame_type)?;
    let body = &frame[1..];
    let after_to = skip_peer_blob(body, 0)?;
    // body[after_to] is the to_device byte.
    body.get(after_to)?;
    let mut out = Vec::with_capacity(frame.len());
    out.push(frame_type);
    out.extend_from_slice(&body[..after_to]);
    match shape {
        Shape::ToOnly => out.extend_from_slice(&body[after_to + 1..]),
        Shape::ToFrom => {
            let from_start = after_to + 1;
            let after_from = skip_peer_blob(body, from_start)?;
            body.get(after_from)?;
            out.extend_from_slice(&body[from_start..after_from]);
            out.extend_from_slice(&body[after_from + 1..]);
        }
    }
    Some(out)
}

/// Render a canonical frame for a connection that speaks `version` (3 or 4).
pub fn render_for_version(canonical: &[u8], version: u8) -> Option<Vec<u8>> {
    if version >= 4 {
        Some(canonical.to_vec())
    } else {
        canonical_to_v3(canonical)
    }
}

/// Copy of `tests/fixtures/legacy-state-v3` in a temp directory: a complete
/// relay state directory written by the relay as it was before protocol
/// version 4 (peer `[0x05; 33]`, no device ids anywhere). Used by the
/// migration tests of every store.
#[cfg(test)]
pub fn legacy_fixture_dir() -> tempfile::TempDir {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy-state-v3");
    let dst = tempfile::tempdir().unwrap();
    for entry in std::fs::read_dir(&src).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), dst.path().join(entry.file_name())).unwrap();
    }
    dst
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send_v3(to: &[u8], rest: &[u8]) -> Vec<u8> {
        let mut f = vec![T_SEND];
        f.extend_from_slice(&(to.len() as u16).to_be_bytes());
        f.extend_from_slice(to);
        f.extend_from_slice(rest);
        f
    }

    fn routed_v3(t: u8, to: &[u8], from: &[u8], rest: &[u8]) -> Vec<u8> {
        let mut f = vec![t];
        f.extend_from_slice(&(to.len() as u16).to_be_bytes());
        f.extend_from_slice(to);
        f.extend_from_slice(&(from.len() as u16).to_be_bytes());
        f.extend_from_slice(from);
        f.extend_from_slice(rest);
        f
    }

    #[test]
    fn store_key_round_trips_and_is_injective() {
        let k = store_key(&[1, 2, 3], 4);
        assert_eq!(split_store_key(&k), Some((&[1u8, 2, 3][..], 4)));
        // A peer id that ends in the same byte another peer id plus device
        // would produce is still a different key.
        assert_ne!(store_key(&[1, 2], 3), store_key(&[1, 2, 3], 3));
        assert_ne!(store_key(&[1, 2, 3], 1), store_key(&[1, 2], 3));
    }

    #[test]
    fn key_string_accepts_legacy_and_new_forms() {
        let peer = vec![0x05u8; 33];
        let legacy = encrypted_file::hex_encode(&peer);
        assert_eq!(key_from_string(&legacy), Some(store_key(&peer, 1)));
        let new = key_to_string(&store_key(&peer, 3)).unwrap();
        assert!(new.ends_with(":3"));
        assert_eq!(key_from_string(&new), Some(store_key(&peer, 3)));
        assert_eq!(key_from_string(&format!("{legacy}:0")), None);
        assert_eq!(key_from_string(&format!("{legacy}:6")), None);
        assert_eq!(key_from_string(&format!("{legacy}:x")), None);
        assert_eq!(key_from_string("zz"), None);
    }

    #[test]
    fn send_converts_both_ways() {
        let v3 = send_v3(&[7; 33], b"ttl-token-sealed");
        let c = v3_to_canonical(&v3, 1).unwrap();
        assert_eq!(c.len(), v3.len() + 1);
        assert_eq!(c[1 + 2 + 33], 1, "to_device byte follows to_id");
        assert_eq!(canonical_to_v3(&c).unwrap(), v3);
    }

    #[test]
    fn routed_converts_both_ways_with_sender_device() {
        for t in [T_BUNDLE_REQUEST, T_BUNDLE_RESPONSE, T_CHAIN_SEED_DELIVERY] {
            let v3 = routed_v3(t, &[7; 33], &[8; 33], b"payload");
            let c = v3_to_canonical(&v3, 3).unwrap();
            assert_eq!(c.len(), v3.len() + 2);
            assert_eq!(c[1 + 2 + 33], PRIMARY_DEVICE);
            assert_eq!(c[1 + 2 + 33 + 1 + 2 + 33], 3, "from_device byte");
            assert_eq!(canonical_to_v3(&c).unwrap(), v3);
        }
    }

    #[test]
    fn empty_ids_and_truncation_are_handled() {
        assert!(v3_to_canonical(&[T_SEND], 1).is_none());
        assert!(v3_to_canonical(&[T_SEND, 0], 1).is_none());
        assert!(v3_to_canonical(&[T_SEND, 0, 40, 1, 2], 1).is_none());
        // Oversized peer id is refused.
        let mut big = vec![T_SEND, 0, 65];
        big.extend_from_slice(&[0; 65]);
        assert!(v3_to_canonical(&big, 1).is_none());
        // Unknown type is not an addressed type.
        assert!(v3_to_canonical(&[99, 0, 0], 1).is_none());
        assert!(canonical_to_v3(&[T_SEND, 0, 0]).is_none());
    }

    #[test]
    fn render_follows_connection_version() {
        let v3 = send_v3(&[7; 33], b"x");
        let c = v3_to_canonical(&v3, 1).unwrap();
        assert_eq!(render_for_version(&c, 4).unwrap(), c);
        assert_eq!(render_for_version(&c, 3).unwrap(), v3);
    }

    #[test]
    fn converters_never_panic_on_arbitrary_input() {
        let mut seed = 0x1234_5678u32;
        for _ in 0..4000 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let len = (seed >> 24) as usize % 120;
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                buf.push((seed >> 24) as u8);
            }
            if let Some(b) = buf.first_mut() {
                *b = [T_SEND, T_ACK, 3, 4, 13][(*b as usize) % 5];
            }
            let _ = v3_to_canonical(&buf, 2);
            let _ = canonical_to_v3(&buf);
        }
    }

    #[test]
    fn legacy_fixture_helper_copies_every_file() {
        let dir = legacy_fixture_dir();
        for f in [
            "pending.bin",
            "push_tokens.bin",
            "bundle_req_rate.bin",
            "chain_validators.bin",
            "chain_validators.journal",
        ] {
            assert!(dir.path().join(f).exists(), "{f}");
        }
    }
}
