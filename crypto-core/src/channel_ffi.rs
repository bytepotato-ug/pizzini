//! C ABI of the client side of the post-quantum relay channel (docs/PROTOCOL.md 7.14), for the Swift `RelayClient`.
//!
//! The construction is `pizzini-relay-channel`, one implementation shared with the relay and the Rust client core. Swift
//! cannot use CryptoKit for it: ML-KEM exists there only from iOS 26 and the app targets iOS 18. The calls:
//!
//! 1. `pizzini_relay_channel_start(pinned)` gives msg1 (2313 bytes, send it first) and an opaque handshake state;
//! 2. read exactly 1152 bytes (msg2) and call `pizzini_relay_channel_finish(state, msg2)`: it consumes the state and gives
//!    the session and the 32 byte channel binding the HELLO v5 signs; a failure is final, close the connection;
//! 3. `pizzini_relay_channel_seal` turns plaintext relay frames into records, `pizzini_relay_channel_open` turns received
//!    bytes (any chunking) into plaintext;
//! 4. free the state or the session.
//!
//! A pinned key blob (1217 bytes) is validated here (FIPS 203 input validation of the ML-KEM key) before anything is computed.

use pizzini_relay_channel::{client_start, ClientHandshake, ClientRandom, Opener, PinnedKey, Sealer, MAX_RECORD_PLAINTEXT};

use crate::{copy_or_size_out, PIZZINI_ERR_BAD_SIGNATURE, PIZZINI_ERR_INVALID_ARG, PIZZINI_OK};

/// The client's state between msg1 and msg2.
pub struct RelayChannelHandshake {
    inner: ClientHandshake,
}

/// An established channel: seal outgoing frames, open incoming bytes.
pub struct RelayChannelSession {
    sealer: Sealer,
    opener: Opener,
}

unsafe fn start_with(
    pinned: *const u8,
    pinned_len: usize,
    rnd: ClientRandom,
    out_msg1: *mut u8,
    out_msg1_cap: usize,
    out_msg1_len: *mut usize,
    out_state: *mut *mut RelayChannelHandshake,
) -> i32 {
    if pinned.is_null() || out_msg1.is_null() || out_msg1_len.is_null() || out_state.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let pinned = unsafe { std::slice::from_raw_parts(pinned, pinned_len) };
    let Ok(key) = PinnedKey::from_bytes(pinned) else { return PIZZINI_ERR_INVALID_ARG };
    let Ok((hs, msg1)) = client_start(&key, &rnd) else { return PIZZINI_ERR_INVALID_ARG };
    // The size is checked before the state is handed out, so a too small buffer leaks nothing and can be retried.
    if msg1.len() > out_msg1_cap {
        unsafe { *out_msg1_len = msg1.len() };
        return crate::PIZZINI_ERR_BUFFER_TOO_SMALL;
    }
    let rc = unsafe { copy_or_size_out(&msg1, out_msg1, out_msg1_cap, out_msg1_len) };
    if rc != PIZZINI_OK {
        return rc;
    }
    unsafe { *out_state = Box::into_raw(Box::new(RelayChannelHandshake { inner: hs })) };
    PIZZINI_OK
}

/// Start a handshake against the pinned relay key. Writes msg1 (`MSG1_LEN` = 2313 bytes) and an opaque state.
///
/// # Safety
/// `pinned` readable for `pinned_len`; `out_msg1` writable for `out_msg1_cap`; `out_msg1_len` and `out_state` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_relay_channel_start(
    pinned: *const u8,
    pinned_len: usize,
    out_msg1: *mut u8,
    out_msg1_cap: usize,
    out_msg1_len: *mut usize,
    out_state: *mut *mut RelayChannelHandshake,
) -> i32 {
    unsafe { start_with(pinned, pinned_len, ClientRandom::fresh(), out_msg1, out_msg1_cap, out_msg1_len, out_state) }
}

/// `pizzini_relay_channel_start` with the 128 bytes of randomness given (X25519 secret 32, ML-KEM seed 64, encapsulation 32).
/// For the known-answer vectors only: the app never calls it.
///
/// # Safety
/// As `pizzini_relay_channel_start`; `randomness` readable for 128 bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_relay_channel_start_with_randomness(
    pinned: *const u8,
    pinned_len: usize,
    randomness: *const u8,
    out_msg1: *mut u8,
    out_msg1_cap: usize,
    out_msg1_len: *mut usize,
    out_state: *mut *mut RelayChannelHandshake,
) -> i32 {
    if randomness.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let r = unsafe { std::slice::from_raw_parts(randomness, 128) };
    let mut rnd = ClientRandom { x25519_secret: [0; 32], kem_seed: [0; 64], encaps: [0; 32] };
    rnd.x25519_secret.copy_from_slice(&r[..32]);
    rnd.kem_seed.copy_from_slice(&r[32..96]);
    rnd.encaps.copy_from_slice(&r[96..128]);
    unsafe { start_with(pinned, pinned_len, rnd, out_msg1, out_msg1_cap, out_msg1_len, out_state) }
}

/// Finish the handshake with msg2 (exactly 1152 bytes). Consumes `*state` (set to null, whatever the result). On success
/// writes the 32 byte channel binding and a session. `PIZZINI_ERR_BAD_SIGNATURE`: the relay did not prove it holds the
/// pinned keys, or msg2 was altered; the connection must be closed and never retried in the clear.
///
/// # Safety
/// `state` points to a state from `pizzini_relay_channel_start` (or null); `msg2` readable for `msg2_len`; `out_binding` writable
/// for 32 bytes; `out_session` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_relay_channel_finish(
    state: *mut *mut RelayChannelHandshake,
    msg2: *const u8,
    msg2_len: usize,
    out_binding: *mut u8,
    out_session: *mut *mut RelayChannelSession,
) -> i32 {
    if state.is_null() || msg2.is_null() || out_binding.is_null() || out_session.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let st = unsafe { *state };
    unsafe { *state = std::ptr::null_mut() };
    if st.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let hs = unsafe { Box::from_raw(st) };
    let msg2 = unsafe { std::slice::from_raw_parts(msg2, msg2_len) };
    match hs.inner.finish(msg2) {
        Ok(session) => {
            let binding = session.binding();
            let (sealer, opener) = session.split();
            unsafe {
                std::ptr::copy_nonoverlapping(binding.as_ptr(), out_binding, 32);
                *out_session = Box::into_raw(Box::new(RelayChannelSession { sealer, opener }));
            }
            PIZZINI_OK
        }
        Err(pizzini_relay_channel::ChannelError::Length) => PIZZINI_ERR_INVALID_ARG,
        Err(_) => PIZZINI_ERR_BAD_SIGNATURE,
    }
}

/// Seal plaintext (any length, typically one framed relay frame) into records. The output is at most
/// `len + (len / 16384 + 1) * 18` bytes; a smaller buffer gets `PIZZINI_ERR_BUFFER_TOO_SMALL` and the required size, and
/// nothing is consumed (the record counter does not move).
///
/// # Safety
/// `session` live; `data` readable for `len`; `out` writable for `out_cap`; `out_len` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_relay_channel_seal(
    session: *mut RelayChannelSession,
    data: *const u8,
    len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if session.is_null() || out.is_null() || out_len.is_null() || (data.is_null() && len != 0) {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let need = len + len.div_ceil(MAX_RECORD_PLAINTEXT) * 18;
    if need > out_cap {
        unsafe { *out_len = need };
        return crate::PIZZINI_ERR_BUFFER_TOO_SMALL;
    }
    let data = if len == 0 { &[][..] } else { unsafe { std::slice::from_raw_parts(data, len) } };
    match unsafe { &mut *session }.sealer.seal(data) {
        Ok(w) => unsafe { copy_or_size_out(&w, out, out_cap, out_len) },
        Err(_) => crate::PIZZINI_ERR_INTERNAL,
    }
}

/// Feed bytes received from the socket (any chunking, possibly empty); writes the plaintext of every record that is now
/// complete (at most `len` bytes). `PIZZINI_ERR_BAD_SIGNATURE`: a record did not authenticate or has an impossible length;
/// the connection must be closed.
///
/// # Safety
/// `session` live; `data` readable for `len`; `out` writable for `out_cap` (give at least `len`); `out_len` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_relay_channel_open(
    session: *mut RelayChannelSession,
    data: *const u8,
    len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if session.is_null() || out.is_null() || out_len.is_null() || (data.is_null() && len != 0) {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // The plaintext of the records completed by `len` new bytes is at most `len` plus what was buffered, and a
    // buffered record is at most 16,402 bytes: require room for that so a too small buffer cannot lose plaintext.
    if out_cap < len + MAX_RECORD_PLAINTEXT {
        unsafe { *out_len = len + MAX_RECORD_PLAINTEXT };
        return crate::PIZZINI_ERR_BUFFER_TOO_SMALL;
    }
    let data = if len == 0 { &[][..] } else { unsafe { std::slice::from_raw_parts(data, len) } };
    match unsafe { &mut *session }.opener.push(data) {
        Ok(p) => unsafe { copy_or_size_out(&p, out, out_cap, out_len) },
        Err(_) => PIZZINI_ERR_BAD_SIGNATURE,
    }
}

/// Free a handshake state that was never finished.
///
/// # Safety
/// `state` is a pointer from `pizzini_relay_channel_start`, or null; it is not used afterwards.
#[no_mangle]
pub unsafe extern "C" fn pizzini_relay_channel_free_state(state: *mut RelayChannelHandshake) {
    if !state.is_null() {
        drop(unsafe { Box::from_raw(state) });
    }
}

/// Free a session.
///
/// # Safety
/// `session` is a pointer from `pizzini_relay_channel_finish`, or null; it is not used afterwards.
#[no_mangle]
pub unsafe extern "C" fn pizzini_relay_channel_free_session(session: *mut RelayChannelSession) {
    if !session.is_null() {
        drop(unsafe { Box::from_raw(session) });
    }
}

/// The ML-KEM-768 and X25519 sizes Swift needs to size buffers: `MSG1_LEN`, `MSG2_LEN`, `PINNED_LEN`.
///
/// # Safety
/// The three pointers are writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_relay_channel_sizes(msg1: *mut usize, msg2: *mut usize, pinned: *mut usize) -> i32 {
    if msg1.is_null() || msg2.is_null() || pinned.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe {
        *msg1 = pizzini_relay_channel::MSG1_LEN;
        *msg2 = pizzini_relay_channel::MSG2_LEN;
        *pinned = pizzini_relay_channel::PINNED_LEN;
    }
    PIZZINI_OK
}

#[cfg(test)]
mod tests {
    use super::*;
    use pizzini_relay_channel::{server_accept, RelayKeys, ServerRandom, MSG1_LEN, MSG2_LEN};

    #[test]
    fn the_c_abi_completes_a_handshake_with_the_relay_side_and_carries_records() {
        let keys = [RelayKeys::generate()];
        let pinned = keys[0].public().to_bytes();
        let mut msg1 = vec![0u8; MSG1_LEN];
        let mut n = 0usize;
        let mut state: *mut RelayChannelHandshake = std::ptr::null_mut();
        // Too small a buffer is reported with the size and leaves nothing behind.
        let rc = unsafe { pizzini_relay_channel_start(pinned.as_ptr(), pinned.len(), msg1.as_mut_ptr(), 10, &mut n, &mut state) };
        assert_eq!((rc, n), (crate::PIZZINI_ERR_BUFFER_TOO_SMALL, MSG1_LEN));
        assert!(state.is_null());
        let rc = unsafe { pizzini_relay_channel_start(pinned.as_ptr(), pinned.len(), msg1.as_mut_ptr(), msg1.len(), &mut n, &mut state) };
        assert_eq!((rc, n), (PIZZINI_OK, MSG1_LEN));
        let (msg2, mut server, _) = server_accept(&keys, &msg1, &ServerRandom::fresh()).unwrap();
        assert_eq!(msg2.len(), MSG2_LEN);

        let mut binding = [0u8; 32];
        let mut session: *mut RelayChannelSession = std::ptr::null_mut();
        let rc = unsafe { pizzini_relay_channel_finish(&mut state, msg2.as_ptr(), msg2.len(), binding.as_mut_ptr(), &mut session) };
        assert_eq!(rc, PIZZINI_OK);
        assert!(state.is_null(), "the state is consumed");
        assert_eq!(binding, server.binding());

        // client -> server
        let plain = vec![0x42u8; 40_000];
        let mut wire = vec![0u8; plain.len() + 3 * 18];
        let rc = unsafe { pizzini_relay_channel_seal(session, plain.as_ptr(), plain.len(), wire.as_mut_ptr(), wire.len(), &mut n) };
        assert_eq!(rc, PIZZINI_OK);
        assert_eq!(server.opener.push(&wire[..n]).unwrap(), plain);
        // server -> client, delivered in 5 byte pieces
        let wire = server.sealer.seal(b"hello from the relay").unwrap();
        let mut got = Vec::new();
        for piece in wire.chunks(5) {
            let mut out = vec![0u8; piece.len() + MAX_RECORD_PLAINTEXT];
            let rc = unsafe { pizzini_relay_channel_open(session, piece.as_ptr(), piece.len(), out.as_mut_ptr(), out.len(), &mut n) };
            assert_eq!(rc, PIZZINI_OK);
            got.extend_from_slice(&out[..n]);
        }
        assert_eq!(got, b"hello from the relay");
        // A tampered record is refused.
        let mut bad = server.sealer.seal(b"x").unwrap();
        bad[3] ^= 1;
        let mut out = vec![0u8; bad.len() + MAX_RECORD_PLAINTEXT];
        let rc = unsafe { pizzini_relay_channel_open(session, bad.as_ptr(), bad.len(), out.as_mut_ptr(), out.len(), &mut n) };
        assert_eq!(rc, PIZZINI_ERR_BAD_SIGNATURE);
        unsafe { pizzini_relay_channel_free_session(session) };
    }

    #[test]
    fn a_bad_key_or_a_bad_msg2_is_refused_and_the_state_is_consumed() {
        let mut msg1 = vec![0u8; MSG1_LEN];
        let mut n = 0usize;
        let mut state: *mut RelayChannelHandshake = std::ptr::null_mut();
        // Right version byte, coefficients out of range for ML-KEM: FIPS 203 input validation refuses it.
        let mut junk = vec![0xffu8; 1217];
        junk[0] = 1;
        assert_eq!(unsafe { pizzini_relay_channel_start(junk.as_ptr(), junk.len(), msg1.as_mut_ptr(), msg1.len(), &mut n, &mut state) }, PIZZINI_ERR_INVALID_ARG);
        let keys = RelayKeys::generate();
        let pinned = keys.public().to_bytes();
        assert_eq!(unsafe { pizzini_relay_channel_start(pinned.as_ptr(), pinned.len(), msg1.as_mut_ptr(), msg1.len(), &mut n, &mut state) }, PIZZINI_OK);
        let mut binding = [0u8; 32];
        let mut session: *mut RelayChannelSession = std::ptr::null_mut();
        let msg2 = vec![0u8; MSG2_LEN];
        let rc = unsafe { pizzini_relay_channel_finish(&mut state, msg2.as_ptr(), msg2.len(), binding.as_mut_ptr(), &mut session) };
        assert_eq!(rc, PIZZINI_ERR_BAD_SIGNATURE);
        assert!(state.is_null() && session.is_null());
    }

    #[test]
    fn the_signature_over_a_relay_hello_comes_from_the_store_and_verifies_under_its_certificate() {
        let mut store = crate::DeviceStore::fresh().unwrap();
        let cert = store.pq_certificate().unwrap();
        let pk = &cert[1 + 33..1 + 33 + crate::pq::PK_LEN];
        let msg = b"a hello message";
        let sig = store.pq_sign_relay_hello(msg).unwrap();
        assert!(crate::pq::verify(pk, msg, crate::pq::CTX_RELAY_HELLO, &sig));
        assert!(!crate::pq::verify(pk, msg, crate::pq::CTX_BUNDLE, &sig), "context separated");
    }
}
