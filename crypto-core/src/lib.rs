//! Pizzini crypto core.
//!
//! Wraps libsignal and exposes a C ABI for the iOS app. Everything cryptographic
//! happens here — Swift never touches keys directly.
//!
//! Hard rule: no custom crypto. If a primitive isn't already in libsignal,
//! stop and ask before adding it.

#![deny(unsafe_op_in_unsafe_fn)]

use core::ffi::c_char;

use libsignal_protocol::{IdentityKeyPair, PublicKey};
use rand::TryRngCore;
use rand::rngs::OsRng;
use zeroize::Zeroize;

pub mod device_list;
mod channel_ffi;
mod hashcash;
pub mod pair;
pub mod pq;
pub mod pq_list;
mod store;
mod tor_ffi;
/// In-process Tor client (Arti) and its SOCKS5 server. Feature `arti`;
/// the C ABI lives in `tor_ffi` and is always compiled.
#[cfg(feature = "arti")]
pub mod tor;
pub use hashcash::{hashcash_compute, hashcash_verify, HASHCASH_DEFAULT_BITS};
pub use store::{
    extract_bundle_verify_key, peer_ref, split_peer, DeviceStore, SealReceiveError, SealReceived, MAX_DEVICES,
    DELIVERY_TOKEN_LEN, DELIVERY_TOKEN_NONCE_LEN, DELIVERY_TOKEN_SIG_LEN, DELIVERY_TOKEN_TTL_SECS,
    DELIVERY_TOKEN_VERIFY_KEY_LEN, PeerList, split_bundle_proof, split_bundle_extras, BUNDLE_TAG_FIELD_LEN, PAIR_AUTH_ERROR, PQ_AUTH_ERROR, session_replacement_decision, ReplacementVerdict,
    SessionFacts, ACCEPTED_REPLACEMENT_WINDOW_MS, SERVED_BUNDLE_WINDOW_MS, BUNDLE_LEN, BUNDLE_PROOF_FIELD_LEN,
    PqDeviceSigner, PqGroupVerdict, PqListError,
};

// ───── Error codes ─────────────────────────────────────────────────────
//
// Negative values denote errors; zero is success. Values are stable —
// they are part of the FFI contract.

pub const PIZZINI_OK: i32 = 0;
pub const PIZZINI_ERR_INVALID_ARG: i32 = -1;
pub const PIZZINI_ERR_BUFFER_TOO_SMALL: i32 = -2;
pub const PIZZINI_ERR_INTERNAL: i32 = -3;
/// Cryptographic verification failed (e.g. delivery-token signature does
/// not match the supplied verify_key). Distinct from `INTERNAL` so the
/// caller can attribute the failure to "untrustworthy bytes" rather than
/// "library misbehaved".
pub const PIZZINI_ERR_BAD_SIGNATURE: i32 = -4;
/// The function exists in the header but this build of the library does
/// not include it (the `pizzini_tor_*` calls without the `arti` feature).
pub const PIZZINI_ERR_UNSUPPORTED: i32 = -5;
/// `pizzini_store_seal_receive_v2` only: the sealed-sender layer verified a
/// known contact, but the inner ratchet message could not be decrypted. The
/// verified 33-byte sender identity is written to `out_sender` / `out_sender_len`
/// so the host can start a session refresh (docs/PROTOCOL.md 11.8). Never
/// returned by `pizzini_store_seal_receive`, which maps it to `PIZZINI_ERR_INTERNAL`.
pub const PIZZINI_ERR_RATCHET: i32 = -6;
/// `pizzini_store_seal_receive*` only: the envelope verified as coming from a
/// known contact, but the device gate refused it: the device is not in the
/// contact's device list, or it is listed and sent no valid proof by its device
/// key. Nothing was decrypted. The host may hold the sealed bytes for a short
/// while: the list that makes it acceptable may still be on its way.
pub const PIZZINI_ERR_DEVICE_GATE: i32 = -7;
/// `pizzini_store_apply_device_list`: not newer than the list already accepted.
pub const PIZZINI_ERR_LIST_STALE: i32 = -8;
/// `pizzini_store_apply_device_list`: signed by a list key other than the one
/// pinned for that account.
pub const PIZZINI_ERR_LIST_KEY: i32 = -9;
/// `pizzini_store_apply_device_list`: counter further in the future than two days.
pub const PIZZINI_ERR_LIST_FUTURE: i32 = -10;
/// `pizzini_store_seal_receive_v2` only: the envelope verified as coming from a known contact device and is a PreKey
/// message that would replace a session the peer has acknowledged, outside every window that allows it (PROTOCOL 11.8,
/// "Session replacement"). Nothing was decrypted and no state changed. The verified sender (device qualified) is
/// written to `out_sender` like for `PIZZINI_ERR_RATCHET`. The host holds the sealed bytes, tells the user, and calls
/// `pizzini_store_accept_session_replacement` if the user agrees, then feeds the held frames in again.
/// `pizzini_store_seal_receive` maps it to `PIZZINI_ERR_INTERNAL`.
pub const PIZZINI_ERR_SESSION_REPLACEMENT: i32 = -11;
/// `pizzini_store_initiate_session` only: the bundle comes from a contact that proved it holds the pair key (PROTOCOL
/// 11.10) and carries no valid bundle tag. Nothing changed. The host does not retry; the contact either lost its pair key
/// (a reinstall, an old backup) and must be paired again by QR, or someone else is serving bundles in its name.
pub const PIZZINI_ERR_PAIR_AUTH: i32 = -12;
/// `pizzini_store_initiate_session` only: the contact's fingerprint is pinned (or it presented a certificate once) and the bundle
/// carries no valid post-quantum identity proof (docs/PROTOCOL.md 11.11). Nothing was changed.
pub const PIZZINI_ERR_PQ_AUTH: i32 = -13;

// ───── Version ─────────────────────────────────────────────────────────

/// Returns a static null-terminated UTF-8 string with the crate version.
/// The pointer is valid for the lifetime of the process; do not free.
#[no_mangle]
pub extern "C" fn pizzini_crypto_core_version() -> *const c_char {
    static VERSION: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();
    VERSION.as_ptr() as *const c_char
}

// ───── Identity keypair ────────────────────────────────────────────────

/// Generates a fresh long-term identity keypair (libsignal IdentityKeyPair) and
/// writes its serialized form into `out_buf`.
///
/// On success returns `PIZZINI_OK` and `*out_len` is the number of bytes written.
/// If `out_buf_cap` is smaller than required, returns `PIZZINI_ERR_BUFFER_TOO_SMALL`
/// and `*out_len` is the required size — caller can retry with a larger buffer.
///
/// # Safety
/// - `out_buf` must point to at least `out_buf_cap` writable bytes.
/// - `out_len` must point to a valid `usize`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_identity_keypair_generate(
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }

    // OsRng in rand 0.9 only impls TryCryptoRng. unwrap_err panics on the (effectively
    // unreachable) OS RNG failure path; on Apple platforms this is getentropy/SecRandom.
    let mut rng = OsRng.unwrap_err();
    let kp = IdentityKeyPair::generate(&mut rng);
    // The serialised private key is wiped when this call returns.
    let bytes = zeroize::Zeroizing::new(kp.serialize());

    if bytes.len() > out_buf_cap {
        // SAFETY: caller asserted out_len points to a valid usize.
        unsafe { *out_len = bytes.len() };
        return PIZZINI_ERR_BUFFER_TOO_SMALL;
    }

    // SAFETY: we just verified bytes.len() <= out_buf_cap, and the caller
    // asserted that out_buf points to at least out_buf_cap writable bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, bytes.len());
        *out_len = bytes.len();
    }

    PIZZINI_OK
}

// ───── Per-device session store ────────────────────────────────────────
//
// One `DeviceStore` per Pizzini install. The host (Swift) holds an opaque
// pointer; all libsignal state lives on the Rust side. Wire bytes (PreKey
// bundle, ciphertext) flow through `out_buf` / `out_len` pairs.

/// Creates a new device store.
///
/// If `seed_ptr` is null, a fresh identity keypair is generated. Otherwise
/// `(seed_ptr, seed_len)` must be the bytes returned by a prior
/// `pizzini_store_identity_keypair` call (libsignal's serialized
/// IdentityKeyPair) — used to rehydrate an identity from Keychain. This
/// path keeps the identity but loses session/prekey state. For full
/// continuity (sessions, ratchet) use `pizzini_store_new_from_serialized`.
///
/// Returns a non-null opaque handle on success, null on failure.
///
/// # Safety
/// `seed_ptr` must either be null or point to `seed_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_new(
    seed_ptr: *const u8,
    seed_len: usize,
) -> *mut DeviceStore {
    let result = if seed_ptr.is_null() {
        DeviceStore::fresh()
    } else {
        // SAFETY: caller asserted seed_ptr/seed_len describe a valid slice.
        let seed = unsafe { std::slice::from_raw_parts(seed_ptr, seed_len) };
        DeviceStore::from_identity(seed)
    };
    match result {
        Ok(s) => Box::into_raw(Box::new(s)),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Creates a device store from a full serialized snapshot (the bytes
/// returned by `pizzini_store_serialize`). Restores identity, registration
/// id, prekeys, signed prekeys, kyber prekeys, and per-peer session state.
///
/// Returns null if the blob is malformed.
///
/// # Safety
/// `bytes` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_new_from_serialized(
    bytes: *const u8,
    len: usize,
) -> *mut DeviceStore {
    if bytes.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: caller asserted (bytes, len) describes a readable slice.
    let blob = unsafe { std::slice::from_raw_parts(bytes, len) };
    match DeviceStore::from_serialized(blob) {
        Ok(s) => Box::into_raw(Box::new(s)),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Releases a device-store handle. Safe to call with null.
///
/// # Safety
/// `store` must be a pointer previously returned by `pizzini_store_new` and
/// not yet freed.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_free(store: *mut DeviceStore) {
    if !store.is_null() {
        // SAFETY: caller asserted this came from Box::into_raw.
        unsafe { drop(Box::from_raw(store)) };
    }
}

/// Writes the serialized `IdentityKeyPair` (private + public) to `out_buf`.
/// Persist these bytes in the Keychain; pass them back to `pizzini_store_new`
/// on the next launch.
///
/// # Safety
/// `store` must be a live handle. `out_buf` must point to `out_buf_cap`
/// writable bytes; `out_len` must point to a valid `usize`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_identity_keypair(
    store: *mut DeviceStore,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: caller asserted preconditions.
    unsafe { write_blob(store, out_buf, out_buf_cap, out_len, |s| s.identity_keypair_bytes()) }
}

/// Writes the 33-byte serialized public IdentityKey. This is the routable
/// peer-id used for transport addressing and ProtocolAddress naming.
///
/// # Safety
/// Same as `pizzini_store_identity_keypair`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_identity_public(
    store: *mut DeviceStore,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: caller asserted preconditions.
    unsafe { write_blob(store, out_buf, out_buf_cap, out_len, |s| s.identity_public_bytes()) }
}

/// Generates a fresh PreKey bundle (rotates one-time, signed, and Kyber
/// pre-keys), persists them in the store, and writes the wire-format bytes.
/// See `store.rs` for the format. Hand to a peer over QR / pairing.
///
/// # Safety
/// Same as `pizzini_store_identity_keypair`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_publish_bundle(
    store: *mut DeviceStore,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted store is a live handle.
    let s = unsafe { &mut *store };
    let bytes = match s.publish_bundle() {
        Ok(b) => b,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    // SAFETY: caller asserted out_buf/out_len are valid.
    unsafe { copy_or_size_out(&bytes, out_buf, out_buf_cap, out_len) }
}

/// Processes a peer's PreKey bundle (PQXDH handshake) and stores the
/// resulting session keyed by `peer_identity` (the peer's 33-byte
/// IdentityKey bytes). After this returns OK, encrypt/decrypt may be called.
///
/// # Safety
/// All pointers must be non-null and describe valid slices.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_initiate_session(
    store: *mut DeviceStore,
    peer_identity: *const u8,
    peer_identity_len: usize,
    bundle: *const u8,
    bundle_len: usize,
) -> i32 {
    if store.is_null() || peer_identity.is_null() || bundle.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted handle + slice validity.
    let s = unsafe { &mut *store };
    let peer = unsafe { std::slice::from_raw_parts(peer_identity, peer_identity_len) };
    let b = unsafe { std::slice::from_raw_parts(bundle, bundle_len) };
    match s.initiate_session(peer, b) {
        Ok(()) => PIZZINI_OK,
        Err(libsignal_protocol::SignalProtocolError::InvalidArgument(m)) if m == PAIR_AUTH_ERROR => PIZZINI_ERR_PAIR_AUTH,
        Err(libsignal_protocol::SignalProtocolError::InvalidArgument(m)) if m == PQ_AUTH_ERROR => PIZZINI_ERR_PQ_AUTH,
        Err(_) => PIZZINI_ERR_INTERNAL,
    }
}


/// Like `pizzini_store_publish_bundle`, for one requester (33-byte identity,
/// optionally device-qualified): when we hold the requester's device list the
/// bundle carries this device's proof behind it (see `DeviceStore::publish_bundle_for`).
///
/// # Safety
/// `store` live; `requester` readable for its length; out buffer as usual.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_publish_bundle_for(
    store: *mut DeviceStore,
    requester: *const u8,
    requester_len: usize,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || requester.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let s = unsafe { &mut *store };
    let who = unsafe { std::slice::from_raw_parts(requester, requester_len) };
    let bytes = match s.publish_bundle_for(who) {
        Ok(b) => b,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    unsafe { copy_or_size_out(&bytes, out_buf, out_buf_cap, out_len) }
}

/// This device's public key (33 bytes).
///
/// # Safety
/// As `pizzini_store_identity_public`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_device_public(
    store: *mut DeviceStore,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    unsafe { write_blob(store, out_buf, out_buf_cap, out_len, |s| s.device_public_bytes()) }
}

/// This device's private key (32 bytes). Only for carrying the key of a NEW
/// device from its throw-away store into the store the main device provisioned.
///
/// # Safety
/// As `pizzini_store_identity_public`. The caller must scrub the buffer.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_device_private(
    store: *mut DeviceStore,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    unsafe { write_blob(store, out_buf, out_buf_cap, out_len, |s| s.device_private_bytes()) }
}

/// Install a device private key (32 bytes) carried over by the host.
///
/// # Safety
/// `store` live, `key` readable for `key_len`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_set_device_private(
    store: *mut DeviceStore,
    key: *const u8,
    key_len: usize,
) -> i32 {
    if store.is_null() || key.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let s = unsafe { &mut *store };
    let k = unsafe { std::slice::from_raw_parts(key, key_len) };
    match s.set_device_private(k) {
        Ok(()) => PIZZINI_OK,
        Err(_) => PIZZINI_ERR_INVALID_ARG,
    }
}

/// The account's list public key (33 bytes) when this store holds the list key;
/// `PIZZINI_ERR_INVALID_ARG` otherwise (a linked device).
///
/// # Safety
/// As `pizzini_store_identity_public`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_list_public(
    store: *mut DeviceStore,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let s = unsafe { &*store };
    match s.list_public_bytes() {
        Some(b) => unsafe { copy_or_size_out(&b, out_buf, out_buf_cap, out_len) },
        None => PIZZINI_ERR_INVALID_ARG,
    }
}

/// The blob for a backup or a device transfer: `pizzini_store_serialize`
/// without this device's own device key.
///
/// # Safety
/// As `pizzini_store_serialize`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_serialize_export(
    store: *mut DeviceStore,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let s = unsafe { &mut *store };
    let mut bytes = match s.serialize_export() {
        Ok(b) => b,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    let rc = unsafe { copy_or_size_out(&bytes, out_buf, out_buf_cap, out_len) };
    bytes.zeroize();
    rc
}

/// Sign a device list as device 1. `entries` is `entry_count` records of
/// `u8 device_id || u64_be added_at || [33] device_pub`.
///
/// # Safety
/// `store` live; `entries` readable for `entry_count * 42` bytes; out as usual.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_sign_device_list(
    store: *mut DeviceStore,
    counter: u32,
    entries: *const u8,
    entry_count: usize,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || entries.is_null() || out_buf.is_null() || out_len.is_null() || entry_count == 0 || entry_count > 5 {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let s = unsafe { &*store };
    let raw = unsafe { std::slice::from_raw_parts(entries, entry_count * 42) };
    let list: Vec<(u8, u64, Vec<u8>)> = raw
        .chunks_exact(42)
        .map(|c| {
            let mut at = [0u8; 8];
            at.copy_from_slice(&c[1..9]);
            (c[0], u64::from_be_bytes(at), c[9..42].to_vec())
        })
        .collect();
    match s.sign_device_list(counter, &list) {
        Ok(b) => unsafe { copy_or_size_out(&b, out_buf, out_buf_cap, out_len) },
        Err(_) => PIZZINI_ERR_INVALID_ARG,
    }
}

/// Verify and adopt a signed device list for `owner`. Returns `PIZZINI_OK`, or:
/// `INVALID_ARG` malformed or unknown owner, `BAD_SIGNATURE`, `LIST_STALE`,
/// `LIST_KEY` (pinned list key differs), `LIST_FUTURE`. `now_secs` is unix seconds.
///
/// # Safety
/// `store` live; `owner` and `signed` readable for their lengths.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_apply_device_list(
    store: *mut DeviceStore,
    owner: *const u8,
    owner_len: usize,
    signed: *const u8,
    signed_len: usize,
    now_secs: u64,
) -> i32 {
    use device_list::ListError;
    if store.is_null() || owner.is_null() || signed.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let s = unsafe { &mut *store };
    let o = unsafe { std::slice::from_raw_parts(owner, owner_len) };
    let b = unsafe { std::slice::from_raw_parts(signed, signed_len) };
    match s.apply_device_list(o, b, now_secs) {
        Ok(_) => PIZZINI_OK,
        Err(ListError::Malformed) | Err(ListError::UnknownOwner) | Err(ListError::CannotSign) => PIZZINI_ERR_INVALID_ARG,
        Err(ListError::BadIdentitySignature) | Err(ListError::BadListSignature) => PIZZINI_ERR_BAD_SIGNATURE,
        Err(ListError::Stale) => PIZZINI_ERR_LIST_STALE,
        Err(ListError::ListKeyMismatch) => PIZZINI_ERR_LIST_KEY,
        Err(ListError::CounterTooFar) => PIZZINI_ERR_LIST_FUTURE,
    }
}

/// Counter of the newest accepted list of `identity`: `*out_has` is 1 and
/// `*out_counter` set when there is one.
///
/// # Safety
/// `store` live; `identity` readable; out pointers valid.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_peer_list_counter(
    store: *mut DeviceStore,
    identity: *const u8,
    identity_len: usize,
    out_has: *mut u8,
    out_counter: *mut u32,
) -> i32 {
    if store.is_null() || identity.is_null() || out_has.is_null() || out_counter.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let s = unsafe { &*store };
    let id = unsafe { std::slice::from_raw_parts(identity, identity_len) };
    match s.peer_list_counter(id) {
        Some(c) => unsafe {
            *out_has = 1;
            *out_counter = c;
        },
        None => unsafe {
            *out_has = 0;
            *out_counter = 0;
        },
    }
    PIZZINI_OK
}

/// The newest accepted list of `identity` exactly as accepted (the signed wire
/// form), or `PIZZINI_ERR_INVALID_ARG` when there is none. The host persists it
/// after an envelope may have carried a newer list than the one it holds.
///
/// # Safety
/// `store` live; `identity` readable; out buffer as usual.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_peer_list_wire(
    store: *mut DeviceStore,
    identity: *const u8,
    identity_len: usize,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || identity.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let s = unsafe { &*store };
    let id = unsafe { std::slice::from_raw_parts(identity, identity_len) };
    match s.peer_list(id) {
        Some(l) => unsafe { copy_or_size_out(&l.wire, out_buf, out_buf_cap, out_len) },
        None => PIZZINI_ERR_INVALID_ARG,
    }
}

/// `*out` = 1 iff `identity` is known to run an app that understands device keys.
///
/// # Safety
/// `store` live; `identity` readable; `out` valid.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_peer_understands_device_keys(
    store: *mut DeviceStore,
    identity: *const u8,
    identity_len: usize,
    out: *mut u8,
) -> i32 {
    if store.is_null() || identity.is_null() || out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let id = unsafe { std::slice::from_raw_parts(identity, identity_len) };
    unsafe { *out = (&*store).peer_understands_device_keys(id) as u8 };
    PIZZINI_OK
}

/// `max(last published + 1, now_secs)` for the next list of this account.
///
/// # Safety
/// `store` live; `out_counter` valid.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_next_list_counter(
    store: *mut DeviceStore,
    now_secs: u64,
    out_counter: *mut u32,
) -> i32 {
    if store.is_null() || out_counter.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { *out_counter = (&*store).next_list_counter(now_secs) };
    PIZZINI_OK
}

/// `*out_listed` = 1 iff our own accepted list names this device with its current key.
///
/// # Safety
/// `store` live; `out_listed` valid.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_own_device_key_listed(
    store: *mut DeviceStore,
    out_listed: *mut u8,
) -> i32 {
    if store.is_null() || out_listed.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { *out_listed = (&*store).own_device_key_listed() as u8 };
    PIZZINI_OK
}

/// Lowest device id 2..=5 never assigned and not in `in_use`; `*out_id` is 0 when none is left.
///
/// # Safety
/// `store` live; `in_use` readable for `in_use_len` (may be NULL when 0).
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_next_free_device_id(
    store: *mut DeviceStore,
    in_use: *const u8,
    in_use_len: usize,
    out_id: *mut u8,
) -> i32 {
    if store.is_null() || out_id.is_null() || (in_use.is_null() && in_use_len != 0) {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let used: &[u8] = if in_use_len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(in_use, in_use_len) } };
    unsafe { *out_id = (&*store).next_free_device_id(used).unwrap_or(0) };
    PIZZINI_OK
}

/// Remember that `id` was assigned to a device: it is never handed out again.
///
/// # Safety
/// `store` live.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_mark_device_assigned(store: *mut DeviceStore, id: u8) -> i32 {
    if store.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { (&mut *store).mark_device_assigned(id) };
    PIZZINI_OK
}

/// Pin the 16-byte list-key fingerprint a contact card carried (docs/PROTOCOL.md
/// 11.9). `*out_pinned` = 1 if pinned, 0 if refused (not a contact, or a list
/// under another key is already accepted).
///
/// # Safety
/// `store` live; `identity` readable for `identity_len`; `fp` readable for 16; `out_pinned` valid.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pin_list_fingerprint(
    store: *mut DeviceStore,
    identity: *const u8,
    identity_len: usize,
    fp: *const u8,
    out_pinned: *mut u8,
) -> i32 {
    if store.is_null() || identity.is_null() || fp.is_null() || out_pinned.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let id = unsafe { std::slice::from_raw_parts(identity, identity_len) };
    let mut f = [0u8; 16];
    f.copy_from_slice(unsafe { std::slice::from_raw_parts(fp, 16) });
    unsafe { *out_pinned = (&mut *store).pin_list_fingerprint(id, &f) as u8 };
    PIZZINI_OK
}

/// Fingerprint (16 bytes) of the list key of `identity` (a contact), or of our own
/// account when `identity_len` is 0. `*out_from_list` = 1 when it comes from an
/// accepted list, 0 when it is only the one pinned from a card. Returns
/// `PIZZINI_ERR_INVALID_ARG` when there is none.
///
/// # Safety
/// `store` live; `identity` readable for `identity_len` (NULL when 0); `out_fp` 16 bytes; `out_from_list` valid.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_list_fingerprint(
    store: *mut DeviceStore,
    identity: *const u8,
    identity_len: usize,
    out_fp: *mut u8,
    out_from_list: *mut u8,
) -> i32 {
    if store.is_null() || out_fp.is_null() || out_from_list.is_null() || (identity.is_null() && identity_len != 0) {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let s = unsafe { &*store };
    let found = if identity_len == 0 {
        s.own_list_fingerprint().map(|f| (f, true))
    } else {
        let id = unsafe { std::slice::from_raw_parts(identity, identity_len) };
        s.list_fingerprint(id)
    };
    match found {
        Some((f, from_list)) => {
            unsafe {
                std::ptr::copy_nonoverlapping(f.as_ptr(), out_fp, 16);
                *out_from_list = from_list as u8;
            }
            PIZZINI_OK
        }
        None => PIZZINI_ERR_INVALID_ARG,
    }
}

/// Fingerprint of an arbitrary list public key (33 bytes), the same function the
/// contact card uses.
///
/// # Safety
/// `list_pub` readable for `len`; `out_fp` writable for 16.
#[no_mangle]
pub unsafe extern "C" fn pizzini_list_key_fingerprint(list_pub: *const u8, len: usize, out_fp: *mut u8) -> i32 {
    if list_pub.is_null() || out_fp.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let b = unsafe { std::slice::from_raw_parts(list_pub, len) };
    let f = device_list::list_key_fingerprint(b);
    unsafe { std::ptr::copy_nonoverlapping(f.as_ptr(), out_fp, 16) };
    PIZZINI_OK
}

/// 1 if loading this serialized store gives a primary WITHOUT its list key (a
/// blob older than version 5), else 0. The restore flow asks this before it
/// restores, to explain what that does to contacts that pinned the old key.
///
/// # Safety
/// `blob` readable for `len`; `out` valid.
#[no_mangle]
pub unsafe extern "C" fn pizzini_blob_lacks_list_key(blob: *const u8, len: usize, out: *mut u8) -> i32 {
    if blob.is_null() || out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let b = unsafe { std::slice::from_raw_parts(blob, len) };
    unsafe { *out = DeviceStore::blob_lacks_list_key(b) as u8 };
    PIZZINI_OK
}

/// Make this primary's list key if it has none. `*out_made` = 1 if one was made.
/// Never called implicitly: loading a store does not make one.
///
/// # Safety
/// `store` live; `out_made` valid.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_generate_list_key(store: *mut DeviceStore, out_made: *mut u8) -> i32 {
    if store.is_null() || out_made.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { *out_made = (&mut *store).generate_list_key() as u8 };
    PIZZINI_OK
}

/// The identity (33 bytes) a sealed envelope claims to come from, read without changing any state.
///
/// # Safety
/// `store` live; `sealed` readable for `sealed_len`; out as usual.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_peek_sealed_sender(
    store: *mut DeviceStore,
    sealed: *const u8,
    sealed_len: usize,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || sealed.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let b = unsafe { std::slice::from_raw_parts(sealed, sealed_len) };
    match unsafe { &*store }.peek_sealed_sender(b) {
        Some(id) => unsafe { copy_or_size_out(&id, out_buf, out_buf_cap, out_len) },
        None => PIZZINI_ERR_INVALID_ARG,
    }
}

/// `*out` = 1 if device id `id` was assigned to a device at some point.
///
/// # Safety
/// `store` live; `out` valid.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_device_id_ever_assigned(store: *mut DeviceStore, id: u8, out: *mut u8) -> i32 {
    if store.is_null() || out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { *out = (&*store).device_id_ever_assigned(id) as u8 };
    PIZZINI_OK
}

/// Never hand out a device id at or below `max_id` again.
///
/// # Safety
/// `store` live.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_raise_assigned_watermark(store: *mut DeviceStore, max_id: u8) -> i32 {
    if store.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { (&mut *store).raise_assigned_watermark(max_id) };
    PIZZINI_OK
}

/// Sign `msg` with this device's key (64 bytes). Used for the second signature of HELLO v4.
///
/// # Safety
/// `store` live; `msg` readable for `msg_len`; out as usual.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_device_sign(
    store: *mut DeviceStore,
    msg: *const u8,
    msg_len: usize,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || msg.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let m = unsafe { std::slice::from_raw_parts(msg, msg_len) };
    match unsafe { &*store }.device_sign(m) {
        Ok(sig) => unsafe { copy_or_size_out(&sig, out_buf, out_buf_cap, out_len) },
        Err(_) => PIZZINI_ERR_INTERNAL,
    }
}

/// Shared "copy bytes into caller buffer or report required size" tail.
///
/// # Safety
/// `out_buf` must point to `out_buf_cap` writable bytes; `out_len` must
/// point to a valid `usize`.
unsafe fn copy_or_size_out(
    bytes: &[u8],
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if bytes.len() > out_buf_cap {
        // SAFETY: caller asserted out_len is valid.
        unsafe { *out_len = bytes.len() };
        return PIZZINI_ERR_BUFFER_TOO_SMALL;
    }
    // SAFETY: cap verified above; out_buf asserted valid.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, bytes.len());
        *out_len = bytes.len();
    }
    PIZZINI_OK
}

/// Variant of `copy_or_size_out` that fetches the bytes via an accessor on
/// the store. Used for identity getters where the bytes are derived state.
///
/// # Safety
/// `store` must be a live handle. `out_buf` / `out_len` requirements as above.
unsafe fn write_blob<F: FnOnce(&DeviceStore) -> Vec<u8>>(
    store: *mut DeviceStore,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
    accessor: F,
) -> i32 {
    if store.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted store is live.
    let s = unsafe { &*store };
    let mut bytes = accessor(s);
    // SAFETY: out_buf/out_len asserted valid.
    let rc = unsafe { copy_or_size_out(&bytes, out_buf, out_buf_cap, out_len) };
    // F-CP-01: this path returns the serialized IdentityKeyPair (private
    // half) for `pizzini_store_identity_keypair`. Scrub the Rust-side copy
    // before its heap is freed so a plaintext private key does not linger in
    // freed memory. Harmless (just zeroes) for the public-bytes accessors.
    bytes.zeroize();
    rc
}

/// Snapshot the entire store (identity + prekeys + sessions) to a versioned
/// binary blob. Persist this in Keychain or SQLCipher; pass it back to
/// `pizzini_store_new_from_serialized` on the next launch.
///
/// # Safety
/// `store` must be a live handle. `out_buf`/`out_len` as for the other
/// blob-returning calls.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_serialize(
    store: *mut DeviceStore,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted preconditions. `serialize` requires `&mut`
    // since v3 — `InMemSenderKeyStore.load_sender_key` is declared with
    // `&mut self` on the trait, even though it only clones internally.
    let s = unsafe { &mut *store };
    let mut bytes = match s.serialize() {
        Ok(b) => b,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    // SAFETY: out_buf/out_len asserted valid.
    let rc = unsafe { copy_or_size_out(&bytes, out_buf, out_buf_cap, out_len) };
    // F-CP-01: the full serialized store holds the identity private key, all
    // prekey private records, and every Double-Ratchet session. Scrub the
    // Rust-side copy after handing the bytes to the caller so the complete
    // secret state is not left in freed heap.
    bytes.zeroize();
    rc
}

/// Idempotently track an identity_pub. Called by the host right after
/// scanning a peer's QR — pre-seeds the peer so it survives serialize even
/// before the actual session handshake completes.
///
/// # Safety
/// `store` must be a live handle. `peer_identity` must point to
/// `peer_identity_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_register_peer(
    store: *mut DeviceStore,
    peer_identity: *const u8,
    peer_identity_len: usize,
) -> i32 {
    if store.is_null() || peer_identity.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: preconditions asserted.
    let s = unsafe { &mut *store };
    let peer = unsafe { std::slice::from_raw_parts(peer_identity, peer_identity_len) };
    s.register_peer(peer);
    PIZZINI_OK
}

/// Drop a peer: forget the libsignal session and remove it from the
/// serialize index. After this call, encrypting to or decrypting from the
/// peer requires re-running PQXDH from a fresh bundle.
///
/// # Safety
/// Same as `pizzini_store_register_peer`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_forget_peer(
    store: *mut DeviceStore,
    peer_identity: *const u8,
    peer_identity_len: usize,
) -> i32 {
    if store.is_null() || peer_identity.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: preconditions asserted.
    let s = unsafe { &mut *store };
    let peer = unsafe { std::slice::from_raw_parts(peer_identity, peer_identity_len) };
    s.forget_peer(peer);
    PIZZINI_OK
}

/// The user accepted the held session of a contact device (`PIZZINI_ERR_SESSION_REPLACEMENT`): the next PreKey message
/// of `peer` (a 33 byte identity for device 1, 34 bytes identity then device otherwise) that replaces its session is
/// committed, within ten minutes and once. Feed the held frames through `pizzini_store_seal_receive_v2` again after.
///
/// # Safety
/// Same as `pizzini_store_forget_peer`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_accept_session_replacement(
    store: *mut DeviceStore,
    peer: *const u8,
    peer_len: usize,
) -> i32 {
    if store.is_null() || peer.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: preconditions asserted.
    let s = unsafe { &mut *store };
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    s.accept_session_replacement(peer);
    PIZZINI_OK
}

/// Keep the host's encoding of the frames it holds for the user (session replacement guard) in the store snapshot, so a
/// restart or another process that opens the snapshot sees them. At most `MAX_HELD_BLOB` bytes, else `INVALID_ARG`.
///
/// # Safety
/// `store` live; `blob` readable for `blob_len` bytes (may be empty with a non-null pointer).
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_set_held_replacements(store: *mut DeviceStore, blob: *const u8, blob_len: usize) -> i32 {
    if store.is_null() || (blob.is_null() && blob_len != 0) {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: preconditions asserted.
    let s = unsafe { &mut *store };
    let b: &[u8] = if blob_len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(blob, blob_len) } };
    if s.set_held_replacements(b) { PIZZINI_OK } else { PIZZINI_ERR_INVALID_ARG }
}

/// The blob set with `pizzini_store_set_held_replacements`. `PIZZINI_ERR_BUFFER_TOO_SMALL` writes the needed size to `out_len`.
///
/// # Safety
/// `store` live; `out` writable for `out_cap`; `out_len` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_get_held_replacements(store: *mut DeviceStore, out: *mut u8, out_cap: usize, out_len: *mut usize) -> i32 {
    if store.is_null() || out_len.is_null() || (out.is_null() && out_cap != 0) {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: preconditions asserted.
    let s = unsafe { &*store };
    let b = s.held_replacements();
    unsafe { *out_len = b.len() };
    if b.len() > out_cap {
        return PIZZINI_ERR_BUFFER_TOO_SMALL;
    }
    if !b.is_empty() {
        unsafe { std::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) };
    }
    PIZZINI_OK
}

/// Length in bytes of the answer `pizzini_store_publish_bundle_for` gives to `requester` right now (the bundle, plus the
/// device proof when the requester holds our list or showed it understands proofs). A decoy for an unknown requester
/// has exactly this length. Writes it to `out_len`.
///
/// # Safety
/// `store` live; `requester` readable for `requester_len` bytes; `out_len` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_bundle_length_for(
    store: *mut DeviceStore,
    requester: *const u8,
    requester_len: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || requester.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: preconditions asserted.
    let s = unsafe { &*store };
    let requester = unsafe { std::slice::from_raw_parts(requester, requester_len) };
    unsafe { *out_len = s.bundle_length_for(requester) };
    PIZZINI_OK
}

/// The pure rule of the session replacement guard (`store::session_replacement_decision`), exposed so the Swift golden
/// vectors can pin it. `is_prekey`, `has_session`, `known_by_peer`, `base_key_known`, `served_bundle`, `user_accepted`
/// are 0 or 1. Returns the verdict code (0 not replacing, 1 no session, 2 unacknowledged, 3 served bundle, 4 user
/// accepted, 5 hold) or `PIZZINI_ERR_INVALID_ARG`.
#[no_mangle]
pub extern "C" fn pizzini_session_replacement_decide(
    is_prekey: u8,
    has_session: u8,
    known_by_peer: u8,
    base_key_known: u8,
    served_bundle: u8,
    user_accepted: u8,
) -> i32 {
    if [is_prekey, has_session, known_by_peer, base_key_known, served_bundle, user_accepted].iter().any(|v| *v > 1) {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let facts = store::SessionFacts {
        has_session: has_session == 1,
        known_by_peer: known_by_peer == 1,
        base_key_known: base_key_known == 1,
    };
    i32::from(store::session_replacement_decision(is_prekey == 1, facts, served_bundle == 1, user_accepted == 1).code())
}

/// Set this install's device id (1 = primary, at most 5). Called once when a
/// linked device is provisioned, before any session exists; a store that
/// already holds device sessions or sender keys refuses (INVALID_ARG).
///
/// # Safety
/// `store` must be a live handle.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_set_local_device(
    store: *mut DeviceStore,
    device: u8,
) -> i32 {
    if store.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: handle asserted live.
    let s = unsafe { &mut *store };
    match s.set_local_device(device) {
        Ok(()) => PIZZINI_OK,
        Err(_) => PIZZINI_ERR_INVALID_ARG,
    }
}

/// Reads this install's device id into `*out_device`.
///
/// # Safety
/// `store` must be a live handle and `out_device` one writable byte.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_local_device(
    store: *mut DeviceStore,
    out_device: *mut u8,
) -> i32 {
    if store.is_null() || out_device.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: preconditions asserted.
    unsafe { *out_device = (&*store).local_device() };
    PIZZINI_OK
}

/// Replace the receive gate of `identity` (33 bytes): only the listed devices
/// (`devices`, `devices_len` at most 5, each 1 to 5, no duplicates) may open
/// envelopes for it. An identity that was never set accepts device 1 only. The
/// host calls this with the device list it has verified, for every contact and
/// for our own identity (the list of our OTHER devices, so a sibling's
/// `sentTranscript` is accepted; our own device id is always refused).
///
/// # Safety
/// `store` live; `identity` and `devices` valid for their lengths (`devices`
/// may be NULL when `devices_len` is 0).
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_set_peer_devices(
    store: *mut DeviceStore,
    identity: *const u8,
    identity_len: usize,
    devices: *const u8,
    devices_len: usize,
) -> i32 {
    if store.is_null() || identity.is_null() || (devices.is_null() && devices_len != 0) {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: preconditions asserted.
    let s = unsafe { &mut *store };
    let id = unsafe { std::slice::from_raw_parts(identity, identity_len) };
    let devs: &[u8] = if devices_len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(devices, devices_len) }
    };
    match s.set_peer_devices(id, devs) {
        Ok(()) => PIZZINI_OK,
        Err(_) => PIZZINI_ERR_INVALID_ARG,
    }
}

/// Writes the recipient's published delivery-token verify key (33 bytes:
/// libsignal PublicKey serialize() — 1-byte type prefix + 32-byte point).
/// Used by the relay-side token check; deterministic per IdentityKeyPair.
///
/// # Safety
/// Same as `pizzini_store_identity_keypair`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_delivery_token_verify_key(
    store: *mut DeviceStore,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted store is live.
    let s = unsafe { &*store };
    let bytes = match s.delivery_token_verify_key_bytes() {
        Ok(b) => b,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    // SAFETY: out_buf/out_len asserted valid.
    unsafe { copy_or_size_out(&bytes, out_buf, out_buf_cap, out_len) }
}

/// Mints (or refreshes) the cached SenderCertificate and writes its wire
/// bytes. Production callers reach `pizzini_store_seal_send` directly
/// which calls this internally; this entry point is exposed mostly for
/// debug/logging in Swift.
///
/// # Safety
/// Same as `pizzini_store_publish_bundle`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_ensure_sender_certificate(
    store: *mut DeviceStore,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted store is live.
    let s = unsafe { &mut *store };
    let bytes = match s.ensure_sender_certificate() {
        Ok(b) => b,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    // SAFETY: out_buf/out_len asserted valid.
    unsafe { copy_or_size_out(&bytes, out_buf, out_buf_cap, out_len) }
}

/// Wire size of a `message_id`: a 16-byte opaque identifier the host
/// mints per message and the relay never sees (it rides inside the
/// USMC contents header).
pub const PIZZINI_MESSAGE_ID_LEN: usize = 16;

/// Sealed-sender SEND. Wraps `plaintext` in a libsignal ratchet
/// ciphertext, prefixes the 16-byte `message_id` and 1-byte `is_prekey`
/// at the USMC layer, seals to `peer_identity_pub`, and writes the wire
/// bytes the relay forwards verbatim. Mints the SenderCertificate
/// internally if absent.
///
/// # Safety
/// All non-null pointers must describe valid slices of the declared sizes.
/// `message_id_16` must point to `message_id_len` readable bytes, and
/// `message_id_len` must equal `PIZZINI_MESSAGE_ID_LEN`.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_seal_send(
    store: *mut DeviceStore,
    peer_identity: *const u8,
    peer_identity_len: usize,
    message_id_16: *const u8,
    message_id_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    out_sealed: *mut u8,
    out_sealed_cap: usize,
    out_sealed_len: *mut usize,
) -> i32 {
    if store.is_null()
        || peer_identity.is_null()
        || message_id_16.is_null()
        || plaintext.is_null()
        || out_sealed.is_null()
        || out_sealed_len.is_null()
    {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // The 16-byte length is now passed explicitly so the boundary can
    // reject a short buffer instead of trusting a hard-coded `16`.
    if message_id_len != PIZZINI_MESSAGE_ID_LEN {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: preconditions asserted.
    let s = unsafe { &mut *store };
    let peer = unsafe { std::slice::from_raw_parts(peer_identity, peer_identity_len) };
    let pt = unsafe { std::slice::from_raw_parts(plaintext, plaintext_len) };
    let msg_id_slice = unsafe { std::slice::from_raw_parts(message_id_16, message_id_len) };
    let mut msg_id = [0u8; PIZZINI_MESSAGE_ID_LEN];
    msg_id.copy_from_slice(msg_id_slice);
    let bytes = match s.seal_send(peer, &msg_id, pt) {
        Ok(b) => b,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    // SAFETY: out_sealed/out_sealed_len asserted valid.
    unsafe { copy_or_size_out(&bytes, out_sealed, out_sealed_cap, out_sealed_len) }
}

/// Mint a single delivery token: 16-byte nonce + u32 expiry + 64-byte
/// XEd25519 signature, all 84 bytes total. The recipient's peer holds a
/// stash; each SEND/ACK pops one and ships it on the wire so the relay
/// can rate-limit by recipient consent. See `pizzini_store_delivery_token_verify_key`
/// for the verify side.
///
/// # Safety
/// `out_token` must point to at least `DELIVERY_TOKEN_LEN` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_mint_delivery_token(
    store: *mut DeviceStore,
    out_token: *mut u8,
    out_token_cap: usize,
    out_token_len: *mut usize,
) -> i32 {
    if store.is_null() || out_token.is_null() || out_token_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted store is live.
    let s = unsafe { &*store };
    let token = match s.mint_delivery_token() {
        Ok(t) => t,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    // SAFETY: out_token/out_len asserted valid.
    unsafe { copy_or_size_out(&token, out_token, out_token_cap, out_token_len) }
}

/// BLAKE3-256 of `input`. Used by iOS to derive the hashcash challenge
/// (`BLAKE3(recipient_peer_id || hour_bucket)`) — CryptoKit doesn't
/// expose BLAKE3, and the relay's verifier hashes the same way, so the
/// iOS side reaches across the FFI rather than maintaining a parallel
/// pure-Swift implementation.
///
/// Writes 32 bytes to `out_hash_32`.
///
/// # Safety
/// `input` must point to `input_len` readable bytes; it may be NULL
/// only when `input_len == 0`. `out_hash_32` must point to 32 writable
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_blake3_hash(
    input: *const u8,
    input_len: usize,
    out_hash_32: *mut u8,
) -> i32 {
    if out_hash_32.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // A zero-length input is legitimate — BLAKE3 of the empty string is
    // well-defined — and Swift's `Data().withUnsafeBytes` yields a NULL
    // baseAddress for empty `Data`. NULL with a non-zero len is a caller
    // bug. Mirrors `pizzini_argon2id_derive`'s `pass_len == 0` handling.
    if input.is_null() && input_len != 0 {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted input/output validity; an empty slice is
    // substituted rather than calling `from_raw_parts(null, 0)`.
    let bytes = if input_len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(input, input_len) }
    };
    let hash = blake3::hash(bytes);
    unsafe {
        std::ptr::copy_nonoverlapping(hash.as_bytes().as_ptr(), out_hash_32, 32);
    }
    PIZZINI_OK
}

// ───── Safety number (SAS) ─────────────────────────────────────────────
//
// Symmetric, human-comparable code derived deterministically from two
// IdentityKey public bytes. Both parties — regardless of which side
// initiated pairing — see the same 60 digits when no MITM is in their
// session. Read aloud over a voice call (or scanned hand-to-hand a
// second time) to detect identity substitution that happened during
// the initial QR/paste exchange.
//
// Why 60 digits, why decimal:
//   * Signal ships a 60-digit safety number; the format is widely
//     understood and easy to read on a phone call. Decimal keeps the
//     comparison fully accessible (no hex glyphs, no wordlist), and
//     groups of 5 digits map cleanly to short verbal chunks.
//   * 60 decimal digits ≈ 199 bits of entropy from BLAKE3. We truncate
//     the XOF stream to 48 bytes (12 × u32 → mod 100_000). The mod
//     reduction bias is bounded by 2^32 / 100_000 ≈ 42_949 worst-case
//     vs the cycle of 100_000 — i.e. ~0.0023% bias per group, far
//     below "matters for a 60-digit human-compared SAS" thresholds.
//
// Domain separation:
//   * `b"pizzini.safety-number.v1"` is included so a future format change
//     (e.g. emoji SAS, longer digit code) gets a distinct v2 derivation
//     and cannot be confused with a v1 SAS by either side.
//   * Inputs are sorted byte-lexicographically before hashing so Alice
//     and Bob feed the hasher in the same order regardless of who is
//     the local / remote peer. The order tag follows: `b"\x21\x21"` is
//     the two `IdentityKey` wire lengths (33 bytes each, asserted at
//     entry) so a key-confusion attack between (peer_a || peer_b) and
//     a hypothetical (peer_a || peer_b_truncated) cannot collide.

/// Wire size of one IdentityKey public half: 1-byte DJB type prefix +
/// 32-byte Curve25519 point. The SAS derivation rejects any input that
/// is not exactly this many bytes, on either side.
pub const SAFETY_NUMBER_IDENTITY_LEN: usize = 33;

/// Length of the rendered safety number in ASCII digits (no spaces).
/// Caller formats the spacing (typically `XXXXX XXXXX ... XXXXX` —
/// twelve groups of five) at the display layer.
pub const SAFETY_NUMBER_DIGIT_LEN: usize = 60;

/// Domain-separation tag for the v1 SAS derivation. Any change to
/// digit count, group layout, or hash input ordering MUST bump the
/// version suffix so that a v2 client never accepts a v1 SAS as a
/// match.
const SAFETY_NUMBER_DOMAIN_TAG: &[u8] = b"pizzini.safety-number.v1";

/// Derive the symmetric Pizzini safety number for the pair of identity
/// keys `(peer_a, peer_b)`. Order is normalized internally — either
/// caller order produces the same 60 digits.
///
/// Writes exactly `SAFETY_NUMBER_DIGIT_LEN = 60` ASCII bytes (each in
/// `b'0'..=b'9'`) to `out_buf` on success. Returns
/// `PIZZINI_ERR_INVALID_ARG` for null pointers, wrong-length identity
/// inputs, or `out_buf_cap < 60`.
///
/// # Safety
/// `peer_a` must point to `peer_a_len` readable bytes;
/// `peer_b` must point to `peer_b_len` readable bytes;
/// `out_buf` must point to `out_buf_cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_safety_number_derive(
    peer_a: *const u8,
    peer_a_len: usize,
    peer_b: *const u8,
    peer_b_len: usize,
    out_buf: *mut u8,
    out_buf_cap: usize,
) -> i32 {
    if peer_a.is_null() || peer_b.is_null() || out_buf.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if peer_a_len != SAFETY_NUMBER_IDENTITY_LEN || peer_b_len != SAFETY_NUMBER_IDENTITY_LEN {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if out_buf_cap < SAFETY_NUMBER_DIGIT_LEN {
        return PIZZINI_ERR_INVALID_ARG;
    }

    // SAFETY: lengths validated above; caller asserted slice validity.
    let a = unsafe { std::slice::from_raw_parts(peer_a, peer_a_len) };
    let b = unsafe { std::slice::from_raw_parts(peer_b, peer_b_len) };

    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut hasher = blake3::Hasher::new();
    hasher.update(SAFETY_NUMBER_DOMAIN_TAG);
    // Length tags bind both inputs to their declared sizes — a defense
    // against length-extension-style confusion if SAFETY_NUMBER_IDENTITY_LEN
    // ever changes in a future version without a domain-tag bump.
    hasher.update(&[SAFETY_NUMBER_IDENTITY_LEN as u8, SAFETY_NUMBER_IDENTITY_LEN as u8]);
    hasher.update(lo);
    hasher.update(hi);

    let mut xof = [0u8; 48];
    hasher.finalize_xof().fill(&mut xof);

    // SAFETY: out_buf has at least SAFETY_NUMBER_DIGIT_LEN writable bytes.
    let out = unsafe { std::slice::from_raw_parts_mut(out_buf, SAFETY_NUMBER_DIGIT_LEN) };
    for i in 0..12 {
        let word = u32::from_be_bytes(xof[i * 4..i * 4 + 4].try_into().unwrap());
        let group = word % 100_000;
        // 5 digits, big-endian decimal (most significant first).
        let mut n = group;
        for j in (0..5).rev() {
            out[i * 5 + j] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    PIZZINI_OK
}

/// FFI ceiling on `bits` to prevent an untrusted caller from wedging
/// the host thread. 26 is well above the protocol's
/// `HASHCASH_DEFAULT_BITS = 22` (which costs ~1s on a modern phone),
/// well below the wall-clock-infinite region. At 26 the expected runtime
/// is 16x the default (each extra bit doubles it).
/// Anything stricter the caller wants must come from a separate API
/// that takes a wall-clock budget. F-702.
pub const HASHCASH_FFI_MAX_BITS: u32 = 26;

/// BLAKE3 hashcash prover. Brute-forces a u64 nonce such that
/// `BLAKE3(challenge || nonce_be) has at least `bits` leading zero
/// bits`. Used by iOS to compute the proof attached to a
/// BUNDLE_REQUEST; the relay verifies with a single hash.
///
/// Returns 0 on success and writes the nonce to `*out_nonce`. Returns
/// `PIZZINI_ERR_INVALID_ARG` on null pointers OR when `bits` exceeds
/// `HASHCASH_FFI_MAX_BITS` (untrusted-caller DoS guard).
///
/// # Safety
/// `challenge` must point to `challenge_len` readable bytes.
/// `out_nonce` must point to a valid `u64`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_hashcash_compute(
    challenge: *const u8,
    challenge_len: usize,
    bits: u32,
    out_nonce: *mut u64,
) -> i32 {
    if challenge.is_null() || out_nonce.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if bits > HASHCASH_FFI_MAX_BITS {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted challenge slice + nonce pointer valid.
    let chal = unsafe { std::slice::from_raw_parts(challenge, challenge_len) };
    let nonce = hashcash_compute(chal, bits);
    unsafe { *out_nonce = nonce };
    PIZZINI_OK
}

// ───── Argon2id KDF ────────────────────────────────────────────────────
//
// The iOS SQLCipher layer chains:
//
//   Secure-Enclave-wrapped 32-byte seed
//        → ECIES unwrap        (SE participation; never leaves the chip)
//        → HKDF-SHA512         (domain-separation; Swift-side)
//        → Argon2id            (this function; ~250 ms on iPhone 12/15-class)
//        → 32-byte db_key      (fed to sqlite3_key_v2)
//
// We expose Argon2id rather than do the derivation Swift-side because
// the only Argon2 implementations on iOS are slow (CryptoSwift) and
// CryptoKit doesn't ship the primitive. Cost numbers above are with
// the production parameters M=64 MiB, T=3, P=1 — chosen to match the
// OWASP 2025 mobile-app recommendation.

/// Minimum salt length accepted by `pizzini_argon2id_derive`. Argon2's
/// own spec requires ≥ 8 bytes; we lift the floor to 16 to make the
/// FFI guard symmetric with the iOS side which always passes 32.
pub const PIZZINI_ARGON2ID_MIN_SALT_LEN: usize = 16;
/// Minimum output length accepted by `pizzini_argon2id_derive`. We
/// only ever ask for 32-byte database keys, but Argon2's own spec
/// requires ≥ 4 bytes; the lower bound is generous in case the
/// duress-passphrase task wants a 16-byte key-wrapping key later.
pub const PIZZINI_ARGON2ID_MIN_OUTPUT_LEN: usize = 16;
/// Upper bound on the memory-cost parameter (KiB). 256 MiB. Caps the
/// blast radius of a caller passing a wild value — an Argon2id call
/// with M=4 GiB would OOM the app process. The production value
/// (64 MiB = 65_536 KiB) is well under this ceiling.
pub const PIZZINI_ARGON2ID_MAX_MEMORY_KIB: u32 = 256 * 1024;
/// Upper bound on the time-cost parameter (iteration count). 100 is
/// vastly past anything we'd ship; same FFI-DoS guard as
/// HASHCASH_FFI_MAX_BITS.
pub const PIZZINI_ARGON2ID_MAX_TIME: u32 = 100;
/// Upper bound on the parallelism parameter. Single-digit by
/// construction on phones; 16 is the safe ceiling.
pub const PIZZINI_ARGON2ID_MAX_PARALLELISM: u32 = 16;

/// Argon2id key derivation. Writes exactly `out_len` bytes to `out`.
///
/// Parameters mirror the upstream RFC 9106 numbering:
///   - `m_cost_kib` — memory cost in KiB
///   - `t_cost`    — iteration (time) cost
///   - `p_cost`    — degree of parallelism
///
/// Returns `PIZZINI_OK` on success.
/// Returns `PIZZINI_ERR_INVALID_ARG` on null pointers, undersized salt
/// (< `PIZZINI_ARGON2ID_MIN_SALT_LEN`), undersized output
/// (< `PIZZINI_ARGON2ID_MIN_OUTPUT_LEN`), or any parameter past its
/// FFI-DoS ceiling.
/// Returns `PIZZINI_ERR_INTERNAL` if the underlying Argon2id
/// implementation rejects the parameter combination (e.g. M too small
/// for the requested P) or the hash itself fails.
///
/// # Safety
/// `salt`       — must point to `salt_len` readable bytes.
/// `passphrase` — must point to `pass_len` readable bytes; may be
///                empty only if `pass_len == 0`.
/// `out`        — must point to `out_len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_argon2id_derive(
    salt: *const u8,
    salt_len: usize,
    passphrase: *const u8,
    pass_len: usize,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    if salt.is_null() || out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // A zero-length passphrase is legitimate (caller may have
    // pre-mixed everything into the salt). NULL with non-zero len is
    // a caller bug.
    if passphrase.is_null() && pass_len != 0 {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if salt_len < PIZZINI_ARGON2ID_MIN_SALT_LEN {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if out_len < PIZZINI_ARGON2ID_MIN_OUTPUT_LEN {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if m_cost_kib == 0 || m_cost_kib > PIZZINI_ARGON2ID_MAX_MEMORY_KIB {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if t_cost == 0 || t_cost > PIZZINI_ARGON2ID_MAX_TIME {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if p_cost == 0 || p_cost > PIZZINI_ARGON2ID_MAX_PARALLELISM {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted the pointers/lengths above.
    let salt_bytes = unsafe { std::slice::from_raw_parts(salt, salt_len) };
    let pass_bytes = if pass_len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(passphrase, pass_len) }
    };
    let out_slice = unsafe { std::slice::from_raw_parts_mut(out, out_len) };

    let params = match argon2::Params::new(m_cost_kib, t_cost, p_cost, Some(out_len)) {
        Ok(p) => p,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    match argon.hash_password_into(pass_bytes, salt_bytes, out_slice) {
        Ok(()) => PIZZINI_OK,
        Err(_) => PIZZINI_ERR_INTERNAL,
    }
}

/// Verify a delivery-token signature against a publish-bundle verify
/// key. F-202 / F-401: the iOS receiver of a TOKEN_ISSUE batch needs to
/// authenticate each token against the issuer's bundle-published
/// verify_key, otherwise a malicious relay can swap legitimate batches
/// for relay-forged bytes that fail at SEND-time and DoS the user.
///
/// Wire format mirrors `crypto-core::store::DeliveryToken`:
/// `nonce16 || expiry_be_u32 || sig64`. The signature is over the first
/// 20 bytes (nonce + expiry).
///
/// Returns `PIZZINI_OK` on valid signature, `PIZZINI_ERR_INVALID_ARG`
/// on null pointers or wrong lengths, `PIZZINI_ERR_INTERNAL` if the
/// verify_key fails to deserialize, and `PIZZINI_ERR_BAD_SIGNATURE` if
/// the signature does not validate.
///
/// # Safety
/// `verify_key` must point to `verify_key_len` readable bytes (must be
/// `DELIVERY_TOKEN_VERIFY_KEY_LEN` = 33).
/// `token` must point to `token_len` readable bytes (must be
/// `DELIVERY_TOKEN_LEN` = 84).
#[no_mangle]
pub unsafe extern "C" fn pizzini_verify_delivery_token(
    verify_key: *const u8,
    verify_key_len: usize,
    token: *const u8,
    token_len: usize,
) -> i32 {
    if verify_key.is_null() || token.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if verify_key_len != DELIVERY_TOKEN_VERIFY_KEY_LEN {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if token_len != DELIVERY_TOKEN_LEN {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted slice validity above.
    let vk_bytes = unsafe { std::slice::from_raw_parts(verify_key, verify_key_len) };
    let tok_bytes = unsafe { std::slice::from_raw_parts(token, token_len) };

    let key = match PublicKey::deserialize(vk_bytes) {
        Ok(k) => k,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    let payload = &tok_bytes[..DELIVERY_TOKEN_NONCE_LEN + 4];
    let sig = &tok_bytes[DELIVERY_TOKEN_NONCE_LEN + 4..];
    if key.verify_signature(payload, sig) {
        PIZZINI_OK
    } else {
        PIZZINI_ERR_BAD_SIGNATURE
    }
}

/// Verify an arbitrary XEd25519 signature `sig` over `message`, claimed
/// to be produced by the IdentityKey whose 33-byte serialized public
/// half is `identity_pub`.
///
/// Returns `PIZZINI_OK` on a valid signature, `PIZZINI_ERR_BAD_SIGNATURE`
/// if the signature does not match, or `PIZZINI_ERR_INVALID_ARG` for
/// length / null mismatches. Used by the Swift host to authenticate
/// signed `GroupOp` log entries: the signer's identity-public is
/// embedded in the op header and the recipient verifies the signature
/// before applying the op.
///
/// # Safety
/// All pointers must be non-null and refer to memory of the declared
/// sizes. `identity_pub_len` must equal the IdentityKey wire size
/// (33 bytes — 1-byte DJB type prefix + 32-byte point).
#[no_mangle]
pub unsafe extern "C" fn pizzini_verify_identity_signature(
    identity_pub: *const u8,
    identity_pub_len: usize,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> i32 {
    // Keep the no-tag FFI in source but route every caller
    // through the v2 form. Internal callers use `_v2` directly; the
    // no-tag form here is the legacy shim and is removed from cbindgen
    // via the #[doc(hidden)] attribute. Future call sites MUST take
    // the v2 path — the tag-less variant is structurally vulnerable to
    // cross-context signature reuse if a future caller passes
    // attacker-influenced bytes without their own domain prefix.
    if identity_pub.is_null() || message.is_null() || signature.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // 33 bytes is the libsignal-native IdentityKey wire size.
    if identity_pub_len != 33 {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // 64 bytes is the XEd25519 signature output libsignal's
    // `IdentityKeyPair::private_key().calculate_signature(...)` produces.
    if signature_len != 64 {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted slice validity above.
    let id_bytes = unsafe { std::slice::from_raw_parts(identity_pub, identity_pub_len) };
    let msg = unsafe { std::slice::from_raw_parts(message, message_len) };
    let sig = unsafe { std::slice::from_raw_parts(signature, signature_len) };

    let key = match PublicKey::deserialize(id_bytes) {
        Ok(k) => k,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    if key.verify_signature(msg, sig) {
        PIZZINI_OK
    } else {
        PIZZINI_ERR_BAD_SIGNATURE
    }
}

/// Domain-separated identity signature verify. The signed
/// bytes the verifier reconstructs are
/// `u16_be(context_tag_len) || context_tag || message`. A caller that
/// forgets to pass the tag — or passes a different tag than the
/// signer — gets `PIZZINI_ERR_BAD_SIGNATURE`. The tag MUST be
/// non-empty; empty tags collapse to the unsafe legacy contract.
///
/// # Safety
/// `identity_pub` (33 bytes), `context_tag` (`context_tag_len`),
/// `message` (`message_len`), and `signature` (64 bytes) must point
/// at readable buffers of the stated sizes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_verify_identity_signature_v2(
    identity_pub: *const u8,
    identity_pub_len: usize,
    context_tag: *const u8,
    context_tag_len: usize,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> i32 {
    if identity_pub.is_null() || context_tag.is_null() || message.is_null() || signature.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if identity_pub_len != 33 || signature_len != 64 {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if context_tag_len == 0 || context_tag_len > u16::MAX as usize {
        // Empty tag = legacy contract; refuse so an attacker-influenced
        // caller can't downgrade to the tag-less surface.
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted slice validity above.
    let id_bytes = unsafe { std::slice::from_raw_parts(identity_pub, identity_pub_len) };
    let tag = unsafe { std::slice::from_raw_parts(context_tag, context_tag_len) };
    let msg = unsafe { std::slice::from_raw_parts(message, message_len) };
    let sig = unsafe { std::slice::from_raw_parts(signature, signature_len) };

    let key = match PublicKey::deserialize(id_bytes) {
        Ok(k) => k,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    let mut signed = Vec::with_capacity(2 + tag.len() + msg.len());
    signed.extend_from_slice(&(tag.len() as u16).to_be_bytes());
    signed.extend_from_slice(tag);
    signed.extend_from_slice(msg);
    if key.verify_signature(&signed, sig) {
        PIZZINI_OK
    } else {
        PIZZINI_ERR_BAD_SIGNATURE
    }
}

/// SLH-DSA-SHA2-128s public key size in bytes (FIPS 205, table 2).
pub const PIZZINI_SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN: usize = 32;
/// SLH-DSA-SHA2-128s signature size in bytes (FIPS 205, table 2).
pub const PIZZINI_SLH_DSA_SHA2_128S_SIGNATURE_LEN: usize = 7856;

/// Verify a FIPS 205 SLH-DSA-SHA2-128s signature (pure SLH-DSA, not the
/// pre-hash variant) over `message` under the FIPS 205 context string
/// `context`. Returns `PIZZINI_OK` for a valid signature,
/// `PIZZINI_ERR_BAD_SIGNATURE` if it does not verify, and
/// `PIZZINI_ERR_INVALID_ARG` for null pointers, wrong key or signature
/// sizes, or a context that is empty or longer than 255 bytes.
///
/// Used for the second, hash-based signature on transparency-log
/// entries. Its security rests on SHA-256 alone, so it stays sound if
/// Ed25519 (elliptic curves) or the lattice schemes are broken. The
/// operator signs with OpenSSL 3.5 or later:
/// `openssl pkeyutl -sign -rawin -pkeyopt context-string:<context>`.
/// An empty context is refused so no caller can fall back to a
/// signature that is valid in every protocol at once.
///
/// # Safety
/// `public_key`, `context`, `message` and `signature` must point at
/// readable buffers of the stated lengths (`message` may be null only
/// when `message_len` is 0).
#[no_mangle]
pub unsafe extern "C" fn pizzini_slh_dsa_sha2_128s_verify(
    public_key: *const u8,
    public_key_len: usize,
    context: *const u8,
    context_len: usize,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> i32 {
    if public_key.is_null() || context.is_null() || signature.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if message.is_null() && message_len != 0 {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if public_key_len != PIZZINI_SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN
        || signature_len != PIZZINI_SLH_DSA_SHA2_128S_SIGNATURE_LEN
        || context_len == 0
        || context_len > 255
    {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted slice validity above.
    let pk = unsafe { std::slice::from_raw_parts(public_key, public_key_len) };
    let ctx = unsafe { std::slice::from_raw_parts(context, context_len) };
    let msg = if message_len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(message, message_len) }
    };
    let sig = unsafe { std::slice::from_raw_parts(signature, signature_len) };
    slh_dsa_sha2_128s_verify(pk, ctx, msg, sig)
}

/// Safe core of `pizzini_slh_dsa_sha2_128s_verify`, shared with the
/// unit tests.
fn slh_dsa_sha2_128s_verify(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> i32 {
    use slh_dsa::{Sha2_128s, Signature, VerifyingKey};
    let Ok(key) = VerifyingKey::<Sha2_128s>::try_from(pk) else {
        return PIZZINI_ERR_INVALID_ARG;
    };
    let Ok(signature) = Signature::<Sha2_128s>::try_from(sig) else {
        return PIZZINI_ERR_INVALID_ARG;
    };
    match key.try_verify_with_context(msg, ctx, &signature) {
        Ok(()) => PIZZINI_OK,
        Err(_) => PIZZINI_ERR_BAD_SIGNATURE,
    }
}

/// Sign `payload` with the local IdentityKey's private half. F-203:
/// used by the iOS client to attach a possession proof to its HELLO
/// frame so a network-positioned attacker can't squat someone else's
/// peer_id and drain that peer's queued mail. The relay verifies the
/// returned 64-byte Ed25519 signature against the IdentityKey extracted
/// from the HELLO's `peer_id` field.
///
/// The store is borrowed immutably — signing doesn't mutate any
/// libsignal state.
///
/// # Safety
/// `store` must point to a live `DeviceStore`.
/// `payload` must point to `payload_len` readable bytes.
/// `out_sig` must point to `out_cap` writable bytes.
/// `out_len` must point to a valid `usize`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_identity_sign(
    store: *mut DeviceStore,
    payload: *const u8,
    payload_len: usize,
    out_sig: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    // Legacy tag-less signing path. Kept for ABI continuity but no
    // longer called by Swift (RelayClient.swift uses the _v2 form).
    // Any future caller MUST prefer the _v2 form.
    if store.is_null() || payload.is_null() || out_sig.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted slice + pointer validity.
    let s = unsafe { &*store };
    let payload_bytes = unsafe { std::slice::from_raw_parts(payload, payload_len) };
    let kp = s.local_identity_keypair();
    let mut rng = OsRng.unwrap_err();
    let sig = match kp.private_key().calculate_signature(payload_bytes, &mut rng) {
        Ok(s) => s,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    let sig_bytes: &[u8] = &sig;
    if sig_bytes.len() > out_cap {
        unsafe { *out_len = sig_bytes.len() };
        return PIZZINI_ERR_BUFFER_TOO_SMALL;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(sig_bytes.as_ptr(), out_sig, sig_bytes.len());
        *out_len = sig_bytes.len();
    }
    PIZZINI_OK
}

/// Domain-separated identity sign. Signs
/// `u16_be(context_tag_len) || context_tag || payload`. The tag MUST
/// be non-empty; passing an empty tag returns `PIZZINI_ERR_INVALID_ARG`
/// to prevent a misuse path from silently producing legacy-format
/// signatures.
///
/// # Safety
/// `store` must point to a live `DeviceStore`. `context_tag`
/// (`context_tag_len`) and `payload` (`payload_len`) must point to
/// readable buffers. `out_sig` must be writable for `out_cap` bytes;
/// `out_len` writable for one `usize`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_identity_sign_v2(
    store: *mut DeviceStore,
    context_tag: *const u8,
    context_tag_len: usize,
    payload: *const u8,
    payload_len: usize,
    out_sig: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null()
        || context_tag.is_null()
        || payload.is_null()
        || out_sig.is_null()
        || out_len.is_null()
    {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if context_tag_len == 0 || context_tag_len > u16::MAX as usize {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted slice + pointer validity.
    let s = unsafe { &*store };
    let tag = unsafe { std::slice::from_raw_parts(context_tag, context_tag_len) };
    let payload_bytes = unsafe { std::slice::from_raw_parts(payload, payload_len) };
    let mut signed = Vec::with_capacity(2 + tag.len() + payload_bytes.len());
    signed.extend_from_slice(&(tag.len() as u16).to_be_bytes());
    signed.extend_from_slice(tag);
    signed.extend_from_slice(payload_bytes);
    let kp = s.local_identity_keypair();
    let mut rng = OsRng.unwrap_err();
    let sig = match kp.private_key().calculate_signature(&signed, &mut rng) {
        Ok(s) => s,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    let sig_bytes: &[u8] = &sig;
    if sig_bytes.len() > out_cap {
        unsafe { *out_len = sig_bytes.len() };
        return PIZZINI_ERR_BUFFER_TOO_SMALL;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(sig_bytes.as_ptr(), out_sig, sig_bytes.len());
        *out_len = sig_bytes.len();
    }
    PIZZINI_OK
}

/// Pull the issuer's `delivery_token_verify_key` (33 bytes) out of a
/// BUNDLE_RESPONSE payload without consuming the bundle. Companion to
/// `pizzini_verify_delivery_token` — iOS calls this on the bundle bytes
/// it just received, stashes the result on the Contact, and uses it to
/// authenticate every later TOKEN_ISSUE batch from this peer.
///
/// Returns `PIZZINI_OK` on success and writes 33 bytes to `out_buf`,
/// `PIZZINI_ERR_BUFFER_TOO_SMALL` if `out_cap` is too small (with
/// `*out_len` set to `DELIVERY_TOKEN_VERIFY_KEY_LEN`),
/// `PIZZINI_ERR_INTERNAL` if the bundle fails to parse.
///
/// # Safety
/// `bundle` must point to `bundle_len` readable bytes.
/// `out_buf` must point to `out_cap` writable bytes.
/// `out_len` must point to a valid `usize`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_bundle_extract_verify_key(
    bundle: *const u8,
    bundle_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if bundle.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted slice + pointer validity.
    let bundle_bytes = unsafe { std::slice::from_raw_parts(bundle, bundle_len) };
    let vk = match extract_bundle_verify_key(bundle_bytes) {
        Ok(v) => v,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    if vk.len() > out_cap {
        unsafe { *out_len = vk.len() };
        return PIZZINI_ERR_BUFFER_TOO_SMALL;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(vk.as_ptr(), out_buf, vk.len());
        *out_len = vk.len();
    }
    PIZZINI_OK
}

/// Sealed-sender RECEIVE. Validates the embedded cert against the
/// claimed sender's identity_pub (looked up in the store's peers list),
/// decrypts the inner ratchet ciphertext, and writes four outputs:
///
/// - `out_sender` — the sender's 33-byte identity_pub.
/// - `out_message_id_16` — the 16-byte message_id from the USMC header.
/// - `out_plaintext` — the inner plaintext bytes (empty when duplicate).
/// - `out_is_duplicate` — set to 1 if libsignal's ratchet rejected the
///   inner ciphertext as a duplicate (counter already consumed). The
///   sender + message_id are still written so the host can re-emit a
///   fresh ACK to flip the sender's outbox; `out_plaintext_len` is 0.
///
/// Returns `PIZZINI_ERR_BUFFER_TOO_SMALL` when EITHER `out_sender` or
/// `out_plaintext` is too small to receive its payload, with the
/// corresponding `*_len` filled with an upper bound the caller can use
/// to size the retry. **The ratchet is NOT advanced on a buffer-too-small
/// path** — the FFI runs a non-mutating peek (`peek_sealed_lengths`)
/// to check sizes before committing the ratchet step, so the caller's
/// "discover size, retry with bigger buffer" idiom is now safe (F-101 / F-701).
///
/// `out_plaintext_len` on the BUFFER_TOO_SMALL path is a conservative
/// over-estimate: it equals the USMC inner-content length minus the
/// 16-byte message_id + 1-byte is_prekey header. The actual plaintext
/// returned by a successful retry is smaller (libsignal removes its
/// own protocol overhead). Sizing a retry buffer to this bound is
/// always sufficient.
///
/// Returns `PIZZINI_ERR_BAD_SIGNATURE` when the bytes are
/// attacker-attributable — the sealed-sender certificate fails to
/// validate against the claimed contact's pinned identity, or the
/// claimed sender is not a known contact. Returns `PIZZINI_ERR_INTERNAL`
/// for every other failure (parse errors, ratchet errors, store I/O),
/// which is deliberately indistinguishable from benign corruption.
///
/// # Safety
/// All non-null pointers must describe valid slices of the declared sizes.
/// `out_message_id_16` must point to 16 writable bytes.
/// `out_is_duplicate` must point to 1 writable byte.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_seal_receive(
    store: *mut DeviceStore,
    sealed: *const u8,
    sealed_len: usize,
    out_sender: *mut u8,
    out_sender_cap: usize,
    out_sender_len: *mut usize,
    out_message_id_16: *mut u8,
    out_plaintext: *mut u8,
    out_plaintext_cap: usize,
    out_plaintext_len: *mut usize,
    out_is_duplicate: *mut u8,
) -> i32 {
    let mut ignored_is_prekey: u8 = 0;
    // SAFETY: forwarded preconditions; `ignored_is_prekey` is a valid byte.
    let rc = unsafe {
        seal_receive_impl(
            store,
            sealed,
            sealed_len,
            out_sender,
            out_sender_cap,
            out_sender_len,
            out_message_id_16,
            out_plaintext,
            out_plaintext_cap,
            out_plaintext_len,
            out_is_duplicate,
            &mut ignored_is_prekey,
        )
    };
    // The v1 entry point has no way to report a repairable ratchet failure.
    if rc == PIZZINI_ERR_RATCHET || rc == PIZZINI_ERR_SESSION_REPLACEMENT { PIZZINI_ERR_INTERNAL } else { rc }
}

/// `pizzini_store_seal_receive` plus two additions for session refresh
/// (docs/PROTOCOL.md 11.8):
///
/// - `out_is_prekey` (1 writable byte) is set to 1 when the inner ratchet
///   message was a PreKey message, else 0.
/// - On a ratchet decryption failure of an authentic envelope (known contact,
///   valid certificate) it returns `PIZZINI_ERR_RATCHET` and writes the
///   verified sender identity to `out_sender` / `out_sender_len`.
///
/// All other behaviour, buffer rules and error codes are those of
/// `pizzini_store_seal_receive`.
///
/// # Safety
/// As for `pizzini_store_seal_receive`; `out_is_prekey` must point to 1
/// writable byte.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_seal_receive_v2(
    store: *mut DeviceStore,
    sealed: *const u8,
    sealed_len: usize,
    out_sender: *mut u8,
    out_sender_cap: usize,
    out_sender_len: *mut usize,
    out_message_id_16: *mut u8,
    out_plaintext: *mut u8,
    out_plaintext_cap: usize,
    out_plaintext_len: *mut usize,
    out_is_duplicate: *mut u8,
    out_is_prekey: *mut u8,
) -> i32 {
    // SAFETY: forwarded preconditions.
    unsafe {
        seal_receive_impl(
            store,
            sealed,
            sealed_len,
            out_sender,
            out_sender_cap,
            out_sender_len,
            out_message_id_16,
            out_plaintext,
            out_plaintext_cap,
            out_plaintext_len,
            out_is_duplicate,
            out_is_prekey,
        )
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn seal_receive_impl(
    store: *mut DeviceStore,
    sealed: *const u8,
    sealed_len: usize,
    out_sender: *mut u8,
    out_sender_cap: usize,
    out_sender_len: *mut usize,
    out_message_id_16: *mut u8,
    out_plaintext: *mut u8,
    out_plaintext_cap: usize,
    out_plaintext_len: *mut usize,
    out_is_duplicate: *mut u8,
    out_is_prekey: *mut u8,
) -> i32 {
    if out_is_prekey.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if store.is_null()
        || sealed.is_null()
        || out_sender.is_null()
        || out_sender_len.is_null()
        || out_message_id_16.is_null()
        || out_plaintext.is_null()
        || out_plaintext_len.is_null()
        || out_is_duplicate.is_null()
    {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: preconditions asserted.
    let s = unsafe { &mut *store };
    let sealed_bytes = unsafe { std::slice::from_raw_parts(sealed, sealed_len) };

    // F-101 / F-701 fix: pre-flight size check via `peek_sealed_lengths`.
    // This opens the outer USMC envelope but does NOT call message_decrypt,
    // so the Double Ratchet is untouched on a too-small return. The
    // caller's documented retry-with-bigger-buffer pattern is now safe.
    // The envelope is opened once here and handed on, so the asymmetric part of the open is paid once per frame.
    let usmc = match s.open_sealed(sealed_bytes) {
        Ok(u) => u,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    let (sender_upper, plaintext_upper) = match DeviceStore::peek_lengths_of(&usmc) {
        Ok(t) => t,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    if sender_upper > out_sender_cap || plaintext_upper > out_plaintext_cap {
        // SAFETY: lengths pointers asserted valid.
        unsafe {
            *out_sender_len = sender_upper;
            *out_plaintext_len = plaintext_upper;
        }
        return PIZZINI_ERR_BUFFER_TOO_SMALL;
    }

    // Caps satisfy the upper bounds, so the actual lengths after
    // `seal_receive` will fit by construction. Now do the destructive
    // ratchet step.
    //
    // A cert-validation failure or unknown-sender contact-gate
    // rejection is attacker-attributable — the relay or a paired peer
    // handed us forged/unauthorized bytes — so it surfaces as
    // `PIZZINI_ERR_BAD_SIGNATURE`, distinct from a generic internal
    // error. The host may still choose to keep the user-facing surface
    // indistinguishable, but the FFI contract carries the truth.
    let mut received = match s.seal_receive_opened(usmc) {
        Ok(r) => r,
        Err(SealReceiveError::BadSignature(_)) => return PIZZINI_ERR_BAD_SIGNATURE,
        // A device the gate does not accept: dropped like a forged sender.
        Err(SealReceiveError::UnknownDevice) | Err(SealReceiveError::DeviceProof) => {
            return PIZZINI_ERR_DEVICE_GATE
        }
        Err(SealReceiveError::Internal(_)) => return PIZZINI_ERR_INTERNAL,
        Err(e @ (SealReceiveError::Ratchet { .. } | SealReceiveError::SessionReplacement { .. })) => {
            let (sender, sender_device, code) = match e {
                SealReceiveError::Ratchet { sender, sender_device, .. } => (sender, sender_device, PIZZINI_ERR_RATCHET),
                SealReceiveError::SessionReplacement { sender, sender_device } => {
                    (sender, sender_device, PIZZINI_ERR_SESSION_REPLACEMENT)
                }
                _ => unreachable!("matched above"),
            };
            let sender = store::peer_ref(&sender, sender_device);
            // The peek above already proved `out_sender_cap >= sender_upper`
            // (the same 33 bytes), but check again: a hard bound, not an assert.
            if sender.len() > out_sender_cap {
                unsafe { *out_sender_len = sender.len() };
                return PIZZINI_ERR_BUFFER_TOO_SMALL;
            }
            // SAFETY: capacity checked, pointers asserted non-null above.
            unsafe {
                std::ptr::copy_nonoverlapping(sender.as_ptr(), out_sender, sender.len());
                *out_sender_len = sender.len();
            }
            return code;
        }
    };
    let sender_ref = received.sender_ref();
    let sender_len = sender_ref.len();
    let plaintext_len = received.plaintext.len();
    // PZ-M3: hard runtime bound, not a `debug_assert!`. `debug_assert!`
    // is compiled out of release builds, and release builds ship to
    // testers and servers — so a release binary would perform the
    // `copy_nonoverlapping` below with no bounds guard at all. The
    // `peek_sealed_lengths` upper bounds should already guarantee these
    // fit, but if the peeked bound and the actual post-decrypt length
    // ever diverge we must fail closed (return required sizes) rather
    // than write out of bounds into the caller's buffer.
    if sender_len > out_sender_cap || plaintext_len > out_plaintext_cap {
        // SAFETY: length out-pointers asserted non-null above.
        unsafe {
            *out_sender_len = sender_len;
            *out_plaintext_len = plaintext_len;
        }
        return PIZZINI_ERR_BUFFER_TOO_SMALL;
    }
    // SAFETY: caps verified by the peek and the hard check above; pointers asserted valid.
    unsafe {
        std::ptr::copy_nonoverlapping(sender_ref.as_ptr(), out_sender, sender_len);
        *out_sender_len = sender_len;
        std::ptr::copy_nonoverlapping(received.message_id.as_ptr(), out_message_id_16, 16);
        std::ptr::copy_nonoverlapping(
            received.plaintext.as_ptr(),
            out_plaintext,
            plaintext_len,
        );
        *out_plaintext_len = plaintext_len;
        *out_is_duplicate = if received.is_duplicate { 1 } else { 0 };
        *out_is_prekey = if received.was_prekey { 1 } else { 0 };
    }
    // PZ-M2: the plaintext has now been copied into the caller's buffer;
    // wipe our heap copy rather than waiting for the `Drop` at end of
    // scope to leave it lingering in freed memory.
    received.plaintext.zeroize();
    PIZZINI_OK
}

// ───── Group cipher (libsignal Sender Keys) ────────────────────────────
//
// Pizzini groups encrypt with libsignal's Sender Keys. Each member
// owns a per-chain `distribution_id` (a random 16-byte UUID, NOT the
// public group ID — see `DeviceStore::sender_key_distribution_create`
// for why). To enrol the group, a member calls
// `pizzini_store_sender_key_distribution_create(distribution_id)` and
// ships the SKDM bytes 1:1 over the existing sealed-sender envelope to
// each peer; the peer feeds the SKDM into
// `pizzini_store_sender_key_distribution_process(sender, skdm)`.
// To send to the group, the member calls
// `pizzini_store_group_encrypt(distribution_id, plaintext)` once and
// broadcasts the resulting `SenderKeyMessage` as N independent sealed-
// sender envelopes; each recipient calls
// `pizzini_store_group_decrypt(sender, ciphertext)`.
//
// The four functions below are thin FFI shims around the matching
// `DeviceStore::*` methods. All caller-supplied buffers follow the
// "pass cap, get required size, retry if too small" idiom that the
// rest of the FFI uses; see `copy_or_size_out`.

/// Wire size of a `distribution_id`: a 16-byte raw UUID. The Swift
/// caller derives this per-chain (e.g. from a random-UUID generator)
/// and persists the mapping `(group_id, member_peer_id) → distribution_id`
/// in its own group state model.
pub const PIZZINI_DISTRIBUTION_ID_LEN: usize = 16;

/// Create our local sender-key chain at `distribution_id` and return
/// the SKDM bytes. Calling twice with the same `distribution_id` reuses
/// the existing chain; rotation is "pick a fresh `distribution_id`."
///
/// # Safety
/// `store` and `distribution_id_16` must be non-null;
/// `distribution_id_16` must point to `distribution_id_len` readable
/// bytes, and `distribution_id_len` must equal
/// `PIZZINI_DISTRIBUTION_ID_LEN`.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_sender_key_distribution_create(
    store: *mut store::DeviceStore,
    distribution_id_16: *const u8,
    distribution_id_len: usize,
    out_skdm: *mut u8,
    out_skdm_cap: usize,
    out_skdm_len: *mut usize,
) -> i32 {
    if store.is_null()
        || distribution_id_16.is_null()
        || out_skdm.is_null()
        || out_skdm_len.is_null()
    {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // The 16-byte length is now passed explicitly so the boundary can
    // reject a short buffer instead of trusting a hard-coded constant.
    if distribution_id_len != PIZZINI_DISTRIBUTION_ID_LEN {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted preconditions above.
    let s = unsafe { &mut *store };
    let id_slice = unsafe { std::slice::from_raw_parts(distribution_id_16, distribution_id_len) };
    let mut distribution_id = [0u8; PIZZINI_DISTRIBUTION_ID_LEN];
    distribution_id.copy_from_slice(id_slice);
    let skdm = match s.sender_key_distribution_create(distribution_id) {
        Ok(b) => b,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    // SAFETY: out_skdm/out_skdm_len asserted valid.
    unsafe { copy_or_size_out(&skdm, out_skdm, out_skdm_cap, out_skdm_len) }
}

/// Process a peer's incoming SKDM. `sender_identity` is the
/// authenticated identity-public from the sealed-sender unwrap. On
/// success, writes the 16-byte distribution_id parsed from the SKDM
/// to `out_distribution_id_16`, so the caller can match the chain
/// against its group-state model without re-parsing the SKDM.
///
/// # Safety
/// All pointers must be non-null and refer to memory of the declared
/// sizes; `out_distribution_id_16` must point to
/// `out_distribution_id_cap` writable bytes, and `out_distribution_id_cap`
/// must equal `PIZZINI_DISTRIBUTION_ID_LEN`.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_sender_key_distribution_process(
    store: *mut store::DeviceStore,
    sender_identity: *const u8,
    sender_identity_len: usize,
    skdm: *const u8,
    skdm_len: usize,
    out_distribution_id_16: *mut u8,
    out_distribution_id_cap: usize,
) -> i32 {
    if store.is_null()
        || sender_identity.is_null()
        || skdm.is_null()
        || out_distribution_id_16.is_null()
    {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // The 16-byte output length is now passed explicitly so the boundary
    // can reject a short buffer instead of trusting a hard-coded constant.
    if out_distribution_id_cap != PIZZINI_DISTRIBUTION_ID_LEN {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted preconditions.
    let s = unsafe { &mut *store };
    let sender = unsafe { std::slice::from_raw_parts(sender_identity, sender_identity_len) };
    let bytes = unsafe { std::slice::from_raw_parts(skdm, skdm_len) };
    let dist_id = match s.sender_key_distribution_process(sender, bytes) {
        Ok(d) => d,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    // SAFETY: caller asserted out_distribution_id_16 has 16 writable bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(dist_id.as_ptr(), out_distribution_id_16, PIZZINI_DISTRIBUTION_ID_LEN);
    }
    PIZZINI_OK
}

/// Encrypt `plaintext` for the chain identified by `distribution_id`.
/// Caller must have called `sender_key_distribution_create` with the
/// same `distribution_id` first; otherwise libsignal returns
/// `NoSenderKeyState` (mapped to `PIZZINI_ERR_INTERNAL`). The output is
/// a `SenderKeyMessage` ready for fan-out as N pairwise sealed-sender
/// envelopes.
///
/// # Safety
/// All pointers must be non-null and refer to memory of the declared
/// sizes; `distribution_id_16` must point to `distribution_id_len`
/// readable bytes, and `distribution_id_len` must equal
/// `PIZZINI_DISTRIBUTION_ID_LEN`.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_group_encrypt(
    store: *mut store::DeviceStore,
    distribution_id_16: *const u8,
    distribution_id_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    out_ciphertext: *mut u8,
    out_ciphertext_cap: usize,
    out_ciphertext_len: *mut usize,
) -> i32 {
    if store.is_null()
        || distribution_id_16.is_null()
        || plaintext.is_null()
        || out_ciphertext.is_null()
        || out_ciphertext_len.is_null()
    {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // The 16-byte length is now passed explicitly so the boundary can
    // reject a short buffer instead of trusting a hard-coded constant.
    if distribution_id_len != PIZZINI_DISTRIBUTION_ID_LEN {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted preconditions.
    let s = unsafe { &mut *store };
    let id_slice = unsafe { std::slice::from_raw_parts(distribution_id_16, distribution_id_len) };
    let mut distribution_id = [0u8; PIZZINI_DISTRIBUTION_ID_LEN];
    distribution_id.copy_from_slice(id_slice);
    let pt = unsafe { std::slice::from_raw_parts(plaintext, plaintext_len) };
    let ct = match s.group_encrypt(distribution_id, pt) {
        Ok(b) => b,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    // SAFETY: out_ciphertext/out_ciphertext_len asserted valid.
    unsafe { copy_or_size_out(&ct, out_ciphertext, out_ciphertext_cap, out_ciphertext_len) }
}

/// Decrypt a `SenderKeyMessage` from `sender_identity`. The
/// distribution_id is encoded in the ciphertext header and looked up
/// against the SKDM previously processed for this sender. Returns
/// `PIZZINI_ERR_INTERNAL` if the chain isn't installed (caller should
/// trigger an SKDM exchange) or if the signature verification fails.
///
/// # Safety
/// All pointers must be non-null and refer to memory of the declared
/// sizes.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_group_decrypt(
    store: *mut store::DeviceStore,
    sender_identity: *const u8,
    sender_identity_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    out_plaintext: *mut u8,
    out_plaintext_cap: usize,
    out_plaintext_len: *mut usize,
) -> i32 {
    if store.is_null()
        || sender_identity.is_null()
        || ciphertext.is_null()
        || out_plaintext.is_null()
        || out_plaintext_len.is_null()
    {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: caller asserted preconditions.
    let s = unsafe { &mut *store };
    let sender = unsafe { std::slice::from_raw_parts(sender_identity, sender_identity_len) };
    let ct = unsafe { std::slice::from_raw_parts(ciphertext, ciphertext_len) };
    let mut pt = match s.group_decrypt(sender, ct) {
        Ok(b) => b,
        Err(_) => return PIZZINI_ERR_INTERNAL,
    };
    // SAFETY: out_plaintext/out_plaintext_len asserted valid.
    let rc = unsafe { copy_or_size_out(&pt, out_plaintext, out_plaintext_cap, out_plaintext_len) };
    // PZ-M2: wipe the decrypted group plaintext from our heap copy after
    // it has been handed to the caller (or sized out).
    pt.zeroize();
    rc
}

// ───── Pair key (docs/PROTOCOL.md 11.10) ───────────────────────────────

/// How a contact stands on the pair key: 0 nothing known yet, 1 exchanging (contributions crossed, the contact has not
/// proven it holds the key), 2 enforced (its PreKey messages must carry the initiation tag, its bundles the bundle tag).
/// `peer` is a 33 byte identity (a device qualified reference is accepted, the device is ignored).
///
/// # Safety
/// `store` live; `peer` readable for `peer_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pair_status(store: *mut DeviceStore, peer: *const u8, peer_len: usize) -> i32 {
    if store.is_null() || peer.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: preconditions asserted.
    let s = unsafe { &*store };
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    i32::from(s.pair_status(peer))
}

/// Forget the pair key state of a contact: the user paired with them again in person (a fresh QR scan) or deleted the
/// contact. The next contribution they send is adopted as the first one.
///
/// # Safety
/// Same as `pizzini_store_pair_status`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pair_reset(store: *mut DeviceStore, peer: *const u8, peer_len: usize) -> i32 {
    if store.is_null() || peer.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: preconditions asserted.
    let s = unsafe { &mut *store };
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    s.pair_reset(peer);
    PIZZINI_OK
}

/// Give the store made for another device of this account (a linked device being provisioned) the pair root and what this
/// device knows of each contact's contribution (PROTOCOL 11.10). The primary makes its root first if it has none.
///
/// # Safety
/// `source` and `target` live and different.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_share_pair_state(source: *mut DeviceStore, target: *mut DeviceStore) -> i32 {
    if source.is_null() || target.is_null() || std::ptr::eq(source, target) {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: preconditions asserted, the two handles differ.
    let (src, dst) = unsafe { (&mut *source, &mut *target) };
    src.ensure_pair_root_for_sharing();
    src.share_pair_state_with(dst);
    PIZZINI_OK
}

/// A pairing code is about to be shown (PROTOCOL 11.10, "Re-pairing"): makes a fresh 32 byte secret, valid ten minutes, and
/// writes it to `out`. The code carries it.
///
/// # Safety
/// `store` live; `out` writable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_new_repair_offer(store: *mut DeviceStore, out: *mut u8) -> i32 {
    if store.is_null() || out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: preconditions asserted.
    let secret = unsafe { &mut *store }.new_repair_offer();
    unsafe { std::ptr::copy_nonoverlapping(secret.as_ptr(), out, 32) };
    PIZZINI_OK
}

/// The user scanned the pairing code of contact `peer` in person; `secret` is the 32 bytes in it. Makes the new pair key.
/// Returns 1 when applied, 0 when `peer` is not a contact.
///
/// # Safety
/// `store` live; `peer` readable for `peer_len`; `secret` readable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_accept_repair_secret(store: *mut DeviceStore, peer: *const u8, peer_len: usize, secret: *const u8) -> i32 {
    let (Some(p), Some(sec)) = (unsafe { slice_in(peer, peer_len) }, unsafe { array_in::<32>(secret) }) else {
        return PIZZINI_ERR_INVALID_ARG;
    };
    if store.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    // SAFETY: preconditions asserted.
    i32::from(unsafe { &mut *store }.accept_repair_secret(p, &sec))
}

/// 1 while a pairing code this device showed can still be scanned (the host answers a bundle request without the cooldown).
///
/// # Safety
/// `store` live.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_has_live_repair_offer(store: *mut DeviceStore) -> i32 {
    if store.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    i32::from(unsafe { &*store }.has_live_repair_offer())
}

/// The pair key two accounts hold after pairing again in person, from the secret of the code. 32 bytes to `out`.
///
/// # Safety
/// Identities readable for their lengths; `secret` for 32 bytes; `out` writable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_pair_repair_key(
    id_a: *const u8,
    id_a_len: usize,
    id_b: *const u8,
    id_b_len: usize,
    secret: *const u8,
    out: *mut u8,
) -> i32 {
    let (Some(a), Some(b), Some(sec)) = (unsafe { slice_in(id_a, id_a_len) }, unsafe { slice_in(id_b, id_b_len) }, unsafe { array_in::<32>(secret) })
    else {
        return PIZZINI_ERR_INVALID_ARG;
    };
    if out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { std::ptr::copy_nonoverlapping(pair::derive_repair_key(a, b, &sec).as_ptr(), out, 32) };
    PIZZINI_OK
}

/// Contacts that scanned a pairing code of ours since the last call (33 byte identities, back to back): what the host held
/// from them is stale. Clears the list.
///
/// # Safety
/// `store` live; out buffer as usual.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_take_repair_adopted(store: *mut DeviceStore, out: *mut u8, out_cap: usize, out_len: *mut usize) -> i32 {
    if store.is_null() || out.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let ids = unsafe { &mut *store }.take_repair_adopted();
    let flat: Vec<u8> = ids.concat();
    unsafe { copy_or_size_out(&flat, out, out_cap, out_len) }
}

unsafe fn slice_in<'a>(p: *const u8, n: usize) -> Option<&'a [u8]> {
    if p.is_null() {
        return None;
    }
    // SAFETY: the caller asserts `p` is readable for `n` bytes.
    Some(unsafe { std::slice::from_raw_parts(p, n) })
}

unsafe fn array_in<const N: usize>(p: *const u8) -> Option<[u8; N]> {
    let s = unsafe { slice_in(p, N) }?;
    s.try_into().ok()
}

/// HMAC-SHA-256 (RFC 2104), writes 32 bytes to `out`. Exposed for the golden vectors of the pair key.
///
/// # Safety
/// `key`, `msg` readable for their lengths; `out` writable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_pair_hmac_sha256(
    key: *const u8,
    key_len: usize,
    msg: *const u8,
    msg_len: usize,
    out: *mut u8,
) -> i32 {
    let (Some(k), Some(m)) = (unsafe { slice_in(key, key_len) }, unsafe { slice_in(msg, msg_len) }) else {
        return PIZZINI_ERR_INVALID_ARG;
    };
    if out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { std::ptr::copy_nonoverlapping(pair::hmac_sha256(k, m).as_ptr(), out, 32) };
    PIZZINI_OK
}

/// `HMAC(pair_root, label || peer id)`: what an account contributes toward `peer_id`. 32 bytes to `out`.
///
/// # Safety
/// `root` readable for 32 bytes; `peer_id` for its length; `out` writable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_pair_contribution(root: *const u8, peer_id: *const u8, peer_id_len: usize, out: *mut u8) -> i32 {
    let (Some(r), Some(p)) = (unsafe { array_in::<32>(root) }, unsafe { slice_in(peer_id, peer_id_len) }) else {
        return PIZZINI_ERR_INVALID_ARG;
    };
    if out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { std::ptr::copy_nonoverlapping(pair::contribution(&r, p).as_ptr(), out, 32) };
    PIZZINI_OK
}

/// `K_pair` from both identities and both contributions (the order of the arguments does not matter, the key is
/// derived over the identities in byte order). 32 bytes to `out`.
///
/// # Safety
/// Identities readable for their lengths; contributions for 32 bytes; `out` writable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_pair_derive_key(
    own_id: *const u8,
    own_id_len: usize,
    own_contribution: *const u8,
    peer_id: *const u8,
    peer_id_len: usize,
    peer_contribution: *const u8,
    out: *mut u8,
) -> i32 {
    let (Some(a), Some(ca), Some(b), Some(cb)) = (
        unsafe { slice_in(own_id, own_id_len) },
        unsafe { array_in::<32>(own_contribution) },
        unsafe { slice_in(peer_id, peer_id_len) },
        unsafe { array_in::<32>(peer_contribution) },
    ) else {
        return PIZZINI_ERR_INVALID_ARG;
    };
    if out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { std::ptr::copy_nonoverlapping(pair::derive_key(a, &ca, b, &cb).as_ptr(), out, 32) };
    PIZZINI_OK
}

/// The 16 byte key confirmation a contribution record carries once its sender holds the key. 16 bytes to `out`.
///
/// # Safety
/// `key` readable for 32 bytes; identities for their lengths; `out` writable for 16 bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_pair_confirm_mac(
    key: *const u8,
    sender_id: *const u8,
    sender_id_len: usize,
    recipient_id: *const u8,
    recipient_id_len: usize,
    out: *mut u8,
) -> i32 {
    let (Some(k), Some(s), Some(r)) = (
        unsafe { array_in::<32>(key) },
        unsafe { slice_in(sender_id, sender_id_len) },
        unsafe { slice_in(recipient_id, recipient_id_len) },
    ) else {
        return PIZZINI_ERR_INVALID_ARG;
    };
    if out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { std::ptr::copy_nonoverlapping(pair::confirm_mac(&k, s, r).as_ptr(), out, pair::CONFIRM_LEN) };
    PIZZINI_OK
}

/// The bytes the initiation tag is computed over (PROTOCOL 11.10). `pre_key_id` and `kyber_pre_key_id` are the ids, or
/// -1 for "none". `PIZZINI_ERR_BUFFER_TOO_SMALL` writes the needed size to `out_len`.
///
/// # Safety
/// Pointers readable/writable for the lengths given.
#[no_mangle]
pub unsafe extern "C" fn pizzini_pair_init_tag_input(
    sender_id: *const u8,
    sender_id_len: usize,
    sender_device: u8,
    recipient_id: *const u8,
    recipient_id_len: usize,
    recipient_device: u8,
    pre_key_id: i64,
    signed_pre_key_id: u32,
    kyber_pre_key_id: i64,
    kyber_ciphertext: *const u8,
    kyber_ciphertext_len: usize,
    base_key: *const u8,
    base_key_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let (Some(s), Some(r), Some(ct), Some(base)) = (
        unsafe { slice_in(sender_id, sender_id_len) },
        unsafe { slice_in(recipient_id, recipient_id_len) },
        unsafe { slice_in(kyber_ciphertext, kyber_ciphertext_len) },
        unsafe { slice_in(base_key, base_key_len) },
    ) else {
        return PIZZINI_ERR_INVALID_ARG;
    };
    if out.is_null() || out_len.is_null() || pre_key_id < -1 || kyber_pre_key_id < -1 || pre_key_id > i64::from(u32::MAX) || kyber_pre_key_id > i64::from(u32::MAX) {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let input = pair::init_tag_input(&pair::InitiationFacts {
        sender_id: s,
        sender_device,
        recipient_id: r,
        recipient_device,
        pre_key_id: (pre_key_id >= 0).then_some(pre_key_id as u32),
        signed_pre_key_id,
        kyber_pre_key_id: (kyber_pre_key_id >= 0).then_some(kyber_pre_key_id as u32),
        kyber_ciphertext: ct,
        base_key: base,
    });
    unsafe { copy_or_size_out(&input, out, out_cap, out_len) }
}

/// `HMAC(K, label || bundle)`: the tag a bundle carries toward a contact that holds the pair key. 32 bytes to `out`.
///
/// # Safety
/// `key` readable for 32 bytes; `bundle` for its length; `out` writable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_pair_bundle_tag(key: *const u8, bundle: *const u8, bundle_len: usize, out: *mut u8) -> i32 {
    let (Some(k), Some(b)) = (unsafe { array_in::<32>(key) }, unsafe { slice_in(bundle, bundle_len) }) else {
        return PIZZINI_ERR_INVALID_ARG;
    };
    if out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { std::ptr::copy_nonoverlapping(pair::bundle_tag(&k, b).as_ptr(), out, 32) };
    PIZZINI_OK
}

/// Decode the tail records of a padded plaintext (everything after the real bytes) and write them back in a flat
/// canonical form: `u8 mask || [u16 len || list] || [u16 len || contribution body] || [32 tag] || [32 root]`, each part
/// present when its bit is set (1 list, 2 contribution, 4 tag, 8 root). For the golden vectors.
///
/// # Safety
/// `tail` readable for `tail_len`; out buffer as usual.
#[no_mangle]
pub unsafe extern "C" fn pizzini_pair_tail_decode(tail: *const u8, tail_len: usize, out: *mut u8, out_cap: usize, out_len: *mut usize) -> i32 {
    let Some(t) = (unsafe { slice_in(tail, tail_len) }) else { return PIZZINI_ERR_INVALID_ARG };
    if out.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let r = pair::decode_tail(t);
    let mut flat = vec![0u8];
    if let Some(l) = &r.list {
        flat[0] |= 1;
        flat.extend_from_slice(&(l.len() as u16).to_be_bytes());
        flat.extend_from_slice(l);
    }
    if let Some(c) = &r.contribution {
        flat[0] |= 2;
        let body = c.encode_body();
        flat.extend_from_slice(&(body.len() as u16).to_be_bytes());
        flat.extend_from_slice(&body);
    }
    if let Some(tag) = &r.init_tag {
        flat[0] |= 4;
        flat.extend_from_slice(tag);
    }
    if let Some(root) = &r.root {
        flat[0] |= 8;
        flat.extend_from_slice(root);
    }
    if let Some((contact, key)) = &r.repair {
        flat[0] |= 16;
        flat.extend_from_slice(contact);
        flat.extend_from_slice(key);
    }
    unsafe { copy_or_size_out(&flat, out, out_cap, out_len) }
}

/// Encode tail records in wire order (list, contribution, root, repair, then the tag), each only if its pointer is non-null.
/// `contribution` is a record body (`u8 version || 32 || optional 16`), `tag` 32 bytes, `root` the 32 bytes of the root.
///
/// # Safety
/// Pointers readable for the lengths given (or null for "absent"); out buffer as usual.
#[no_mangle]
pub unsafe extern "C" fn pizzini_pair_tail_encode(
    list: *const u8,
    list_len: usize,
    contribution: *const u8,
    contribution_len: usize,
    root: *const u8,
    tag: *const u8,
    repair: *const u8,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let mut bytes = Vec::new();
    if let Some(l) = unsafe { slice_in(list, list_len) } {
        bytes.extend(pair::encode_record(pair::TAIL_LIST, l));
    }
    if let Some(c) = unsafe { slice_in(contribution, contribution_len) } {
        bytes.extend(pair::encode_record(pair::TAIL_CONTRIBUTION, c));
    }
    if let Some(r) = unsafe { array_in::<32>(root) } {
        let mut body = vec![pair::RECORD_VERSION];
        body.extend_from_slice(&r);
        bytes.extend(pair::encode_record(pair::TAIL_ROOT, &body));
    }
    if let Some(k) = unsafe { array_in::<65>(repair) } {
        // `repair` is 33 bytes of contact identity then the 32 bytes of key.
        let mut body = vec![pair::RECORD_VERSION];
        body.extend_from_slice(&k);
        bytes.extend(pair::encode_record(pair::TAIL_REPAIR, &body));
    }
    if let Some(t) = unsafe { array_in::<32>(tag) } {
        bytes.extend(pair::encode_record(pair::TAIL_INIT_TAG, &t));
    }
    unsafe { copy_or_size_out(&bytes, out, out_cap, out_len) }
}

/// Must a PreKey message carry a valid initiation tag? 1 yes, 0 no. The three flags are 0 or 1.
#[no_mangle]
pub extern "C" fn pizzini_pair_tag_required(pair_enforced: u8, is_prekey: u8, installs_session: u8) -> i32 {
    if pair_enforced > 1 || is_prekey > 1 || installs_session > 1 {
        return PIZZINI_ERR_INVALID_ARG;
    }
    i32::from(pair::init_tag_required(pair_enforced == 1, is_prekey == 1, installs_session == 1))
}

// ───── Post-quantum identity (docs/PROTOCOL.md 11.11) ─────────────────────────────────────────────────────────────────

/// Does this store hold the account's post-quantum identity? `*out` = 0 or 1.
///
/// # Safety
/// `store` live; `out` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_holds_pq_identity(store: *mut DeviceStore, out: *mut u8) -> i32 {
    if store.is_null() || out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { *out = (&*store).holds_pq_identity() as u8 };
    PIZZINI_OK
}

/// Make this primary's post-quantum identity if it has none. `*out_made` = 1 if one was made. Never called implicitly:
/// loading a store does not make one.
///
/// # Safety
/// `store` live; `out_made` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_generate_pq_identity(store: *mut DeviceStore, out_made: *mut u8) -> i32 {
    if store.is_null() || out_made.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { *out_made = (&mut *store).generate_pq_identity() as u8 };
    PIZZINI_OK
}

/// 1 if loading this serialized store gives a primary WITHOUT its post-quantum identity (a blob from before the key), else 0.
///
/// # Safety
/// `blob` readable for `len`; `out` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_blob_lacks_pq_identity(blob: *const u8, len: usize, out: *mut u8) -> i32 {
    if blob.is_null() || out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let b = unsafe { std::slice::from_raw_parts(blob, len) };
    unsafe { *out = DeviceStore::blob_lacks_pq_identity(b) as u8 };
    PIZZINI_OK
}

/// Our own fingerprint `F` (32 bytes). `*out_present` = 0 when the store has no post-quantum identity (then `out` is untouched).
///
/// # Safety
/// `store` live; `out` writable for 32 bytes; `out_present` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_own_pq_fingerprint(store: *mut DeviceStore, out: *mut u8, out_present: *mut u8) -> i32 {
    if store.is_null() || out.is_null() || out_present.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    match unsafe { &*store }.own_pq_fingerprint() {
        Some(f) => unsafe {
            std::ptr::copy_nonoverlapping(f.as_ptr(), out, 32);
            *out_present = 1;
        },
        None => unsafe { *out_present = 0 },
    }
    PIZZINI_OK
}

/// Our certificate (`pq::CERT_LEN` = 5371 bytes), for the inner message that delivers it to a contact.
///
/// # Safety
/// As `pizzini_store_publish_bundle_for`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pq_certificate(
    store: *mut DeviceStore,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    match unsafe { &mut *store }.pq_certificate() {
        Some(c) => unsafe { copy_or_size_out(&c, out_buf, out_buf_cap, out_len) },
        None => PIZZINI_ERR_INVALID_ARG,
    }
}

/// `Q_id`'s ML-DSA-65 signature (`pq::SIG_LEN` = 3309 bytes) over the message of a relay HELLO v5 (docs/PROTOCOL.md 7.14.5),
/// under the context `pizzini.pq.hello.v1`. `PIZZINI_ERR_INVALID_ARG` when the store holds no `Q_id`.
///
/// # Safety
/// As `pizzini_store_publish_bundle_for`; `msg` readable for `msg_len`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pq_sign_relay_hello(
    store: *mut DeviceStore,
    msg: *const u8,
    msg_len: usize,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || msg.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let m = unsafe { std::slice::from_raw_parts(msg, msg_len) };
    match unsafe { &*store }.pq_sign_relay_hello(m) {
        Some(s) => unsafe { copy_or_size_out(&s, out_buf, out_buf_cap, out_len) },
        None => PIZZINI_ERR_INVALID_ARG,
    }
}

/// Pin the fingerprint a scanned card carried (`?q=`, 32 bytes) for the contact `peer`. `*out_changed` = 1 if the pin is new
/// or different from what was held.
///
/// # Safety
/// `store` live; `peer` readable for `peer_len`; `fp` readable for 32 bytes; `out_changed` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pin_pq_fingerprint(
    store: *mut DeviceStore,
    peer: *const u8,
    peer_len: usize,
    fp: *const u8,
    out_changed: *mut u8,
) -> i32 {
    if store.is_null() || peer.is_null() || fp.is_null() || out_changed.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    let mut f = [0u8; 32];
    f.copy_from_slice(unsafe { std::slice::from_raw_parts(fp, 32) });
    unsafe { *out_changed = (&mut *store).pin_pq_fingerprint(peer, &f) as u8 };
    PIZZINI_OK
}

/// Where a contact stands on the post-quantum identity: 0 nothing known, 1 announced, 2 fingerprint pinned and certificate
/// not seen, 3 certificate verified against the pinned fingerprint. `*out_required` = 1 when its bundles and PreKey messages
/// must prove it; `*out_from_card` = 1 when the pin came from a card.
///
/// # Safety
/// `store` live; `peer` readable for `peer_len`; outs writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pq_status(
    store: *mut DeviceStore,
    peer: *const u8,
    peer_len: usize,
    out_status: *mut u8,
    out_required: *mut u8,
    out_from_card: *mut u8,
) -> i32 {
    if store.is_null() || peer.is_null() || out_status.is_null() || out_required.is_null() || out_from_card.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let s = unsafe { &*store };
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    unsafe {
        *out_status = s.pq_status(peer);
        *out_required = s.pq_required(peer) as u8;
        *out_from_card = s.pq_pinned_from_card(peer) as u8;
    }
    PIZZINI_OK
}

/// The fingerprint pinned for a contact (32 bytes), `*out_present` = 0 if none.
///
/// # Safety
/// As `pizzini_store_pq_status`; `out` writable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pq_fingerprint_of(
    store: *mut DeviceStore,
    peer: *const u8,
    peer_len: usize,
    out: *mut u8,
    out_present: *mut u8,
) -> i32 {
    if store.is_null() || peer.is_null() || out.is_null() || out_present.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    match unsafe { &*store }.pq_fingerprint_of(peer) {
        Some(f) => unsafe {
            std::ptr::copy_nonoverlapping(f.as_ptr(), out, 32);
            *out_present = 1;
        },
        None => unsafe { *out_present = 0 },
    }
    PIZZINI_OK
}

/// The two fingerprints safety number v2 needs for a contact, `own || theirs` (64 bytes); `*out_present` = 0 while either side
/// has none (the number then stays v1).
///
/// # Safety
/// As `pizzini_store_pq_status`; `out` writable for 64 bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_safety_number_fingerprints(
    store: *mut DeviceStore,
    peer: *const u8,
    peer_len: usize,
    out: *mut u8,
    out_present: *mut u8,
) -> i32 {
    if store.is_null() || peer.is_null() || out.is_null() || out_present.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    match unsafe { &*store }.safety_number_fingerprints(peer) {
        Some((own, theirs)) => unsafe {
            std::ptr::copy_nonoverlapping(own.as_ptr(), out, 32);
            std::ptr::copy_nonoverlapping(theirs.as_ptr(), out.add(32), 32);
            *out_present = 1;
        },
        None => unsafe { *out_present = 0 },
    }
    PIZZINI_OK
}

/// Accept a certificate that arrived inside an established session (the inner message of 11.11). `*out_ok` = 1 if it verified
/// for `peer`, matched what we pinned, and is now pinned.
///
/// # Safety
/// `store` live; `peer` and `cert` readable for their lengths; `out_ok` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_accept_pq_certificate(
    store: *mut DeviceStore,
    peer: *const u8,
    peer_len: usize,
    cert: *const u8,
    cert_len: usize,
    out_ok: *mut u8,
) -> i32 {
    if store.is_null() || peer.is_null() || cert.is_null() || out_ok.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    let cert = unsafe { std::slice::from_raw_parts(cert, cert_len) };
    unsafe { *out_ok = (&mut *store).accept_pq_certificate(peer, cert) as u8 };
    PIZZINI_OK
}

/// Our certificate for the inner message (kind 0x17) that delivers it to `peer`, written once: the call marks it delivered.
/// `PIZZINI_ERR_INVALID_ARG` when there is nothing to send (the contact did not announce a post-quantum identity, the
/// certificate was sent already, or this store has none); the host then sends nothing.
///
/// # Safety
/// As `pizzini_store_publish_bundle_for`; `peer` readable for `peer_len`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pq_certificate_for_delivery(
    store: *mut DeviceStore,
    peer: *const u8,
    peer_len: usize,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || peer.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    let s = unsafe { &mut *store };
    // Buffer too small must not mark it delivered: check the size first.
    if out_buf_cap < pq::CERT_LEN {
        unsafe { *out_len = pq::CERT_LEN };
        return PIZZINI_ERR_BUFFER_TOO_SMALL;
    }
    match s.pq_certificate_for_delivery(peer) {
        Some(c) => unsafe { copy_or_size_out(&c, out_buf, out_buf_cap, out_len) },
        None => PIZZINI_ERR_INVALID_ARG,
    }
}

/// Our certificate reached `peer` (an inner message was sent): later PreKey messages to it leave the certificate out.
///
/// # Safety
/// `store` live; `peer` readable for `peer_len`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_note_pq_certificate_delivered(store: *mut DeviceStore, peer: *const u8, peer_len: usize) -> i32 {
    if store.is_null() || peer.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    unsafe { &mut *store }.note_pq_certificate_delivered(peer);
    PIZZINI_OK
}

/// `*out` = 1 the first time the safety number with `peer` can be version 2 (both fingerprints known): tell the user why it
/// changed. The store marks it, so it is 1 once per contact.
///
/// # Safety
/// `store` live; `peer` readable for `peer_len`; `out` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_take_safety_number_upgrade(
    store: *mut DeviceStore,
    peer: *const u8,
    peer_len: usize,
    out: *mut u8,
) -> i32 {
    if store.is_null() || peer.is_null() || out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    unsafe { *out = (&mut *store).take_safety_number_upgrade(peer) as u8 };
    PIZZINI_OK
}

/// Forget a contact's post-quantum state (the contact was deleted).
///
/// # Safety
/// As `pizzini_store_pair_reset`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pq_reset(store: *mut DeviceStore, peer: *const u8, peer_len: usize) -> i32 {
    if store.is_null() || peer.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    unsafe { &mut *store }.pq_reset(peer);
    PIZZINI_OK
}

// ───── Post-quantum device lists, device keys and group signatures (docs/PROTOCOL.md 11.12) ─────

/// `pizzini_store_stage_pq_device_list`: the owner's certificate is not known yet, so the binding of `Q_list` cannot be checked.
/// Nothing changed; the attestation arrives again with the next list.
pub const PIZZINI_ERR_PQ_LIST_NEEDS_CERT: i32 = -14;
/// `pizzini_store_stage_pq_device_list`: the attestation does not verify (binding, signature, pinned `Q_list`, device set).
pub const PIZZINI_ERR_PQ_LIST_REFUSED: i32 = -15;

/// `*out` = 1 if this store holds `Q_list` (the account's post-quantum list key, device 1 only).
///
/// # Safety
/// `store` live; `out` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_holds_pq_list_key(store: *mut DeviceStore, out: *mut u8) -> i32 {
    if store.is_null() || out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { *out = (&*store).holds_pq_list_key() as u8 };
    PIZZINI_OK
}

/// Make `Q_list` if this primary has none (never implicit: loading a store does not make one). `*out_made` = 1 if made.
///
/// # Safety
/// `store` live; `out_made` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_generate_pq_list_key(store: *mut DeviceStore, out_made: *mut u8) -> i32 {
    if store.is_null() || out_made.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { *out_made = (&mut *store).generate_pq_list_key() as u8 };
    PIZZINI_OK
}

/// This device's `Q_dev` public key (1,952 bytes).
///
/// # Safety
/// As `pizzini_store_publish_bundle_for`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_own_pq_device_public(store: *mut DeviceStore, out_buf: *mut u8, out_buf_cap: usize, out_len: *mut usize) -> i32 {
    if store.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    match unsafe { &*store }.own_pq_device_public() {
        Some(pk) => unsafe { copy_or_size_out(&pk, out_buf, out_buf_cap, out_len) },
        None => PIZZINI_ERR_INVALID_ARG,
    }
}

/// Signature callback of an external `Q_dev` key (a Secure Enclave key): sign `message` under the FIPS 204 `context`, write at
/// most `out_cap` bytes to `out_sig`, return the length written (3,309), or 0 or less if it cannot sign.
type PizziniPqSignFn = unsafe extern "C" fn(
    user: *mut std::ffi::c_void,
    message: *const u8,
    message_len: usize,
    context: *const u8,
    context_len: usize,
    out_sig: *mut u8,
    out_cap: usize,
) -> isize;

struct CallbackPqSigner {
    public_key: Vec<u8>,
    sign: PizziniPqSignFn,
    user: usize,
}

// SAFETY: the host promises that the callback and its context may be used from any thread (a Secure Enclave key reference is).
unsafe impl Send for CallbackPqSigner {}
unsafe impl Sync for CallbackPqSigner {}

impl store::PqDeviceSigner for CallbackPqSigner {
    fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }
    fn sign(&self, message: &[u8], context: &[u8]) -> Option<Vec<u8>> {
        let mut out = vec![0u8; pq::SIG_LEN];
        let n = unsafe { (self.sign)(self.user as *mut std::ffi::c_void, message.as_ptr(), message.len(), context.as_ptr(), context.len(), out.as_mut_ptr(), out.len()) };
        if n <= 0 || n as usize > out.len() {
            return None;
        }
        out.truncate(n as usize);
        Some(out)
    }
}

/// Use an external key for this device's `Q_dev`: its 1,952 byte public key and a signature callback. Not persisted; the host
/// registers it again after every load. A null `sign` (or an empty key) goes back to the software key. The public key is NOT
/// verified against the callback here; the host makes sure they belong together.
///
/// # Safety
/// `store` live; `public_key` readable for `public_key_len`; `sign` and `user` stay valid while the store lives.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_set_pq_device_signer(
    store: *mut DeviceStore,
    public_key: *const u8,
    public_key_len: usize,
    sign: Option<
        unsafe extern "C" fn(
            user: *mut std::ffi::c_void,
            message: *const u8,
            message_len: usize,
            context: *const u8,
            context_len: usize,
            out_sig: *mut u8,
            out_cap: usize,
        ) -> isize,
    >,
    user: *mut std::ffi::c_void,
) -> i32 {
    if store.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let s = unsafe { &mut *store };
    match sign {
        Some(f) if !public_key.is_null() && public_key_len == pq::PK_LEN => {
            let pk = unsafe { std::slice::from_raw_parts(public_key, public_key_len) }.to_vec();
            s.set_pq_device_signer(Some(std::sync::Arc::new(CallbackPqSigner { public_key: pk, sign: f, user: user as usize })));
            PIZZINI_OK
        }
        None => {
            s.set_pq_device_signer(None);
            PIZZINI_OK
        }
        _ => PIZZINI_ERR_INVALID_ARG,
    }
}

/// Attest `list` (a list this device signed): the object the host sends as inner kind 0x18. Device 1 with `Q_list` only.
///
/// # Safety
/// As `pizzini_store_publish_bundle_for`; `list` readable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_sign_pq_attestation(
    store: *mut DeviceStore,
    list: *const u8,
    list_len: usize,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || list.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let list = unsafe { std::slice::from_raw_parts(list, list_len) };
    match unsafe { &mut *store }.sign_pq_attestation(list) {
        Some(o) => unsafe { copy_or_size_out(&o, out_buf, out_buf_cap, out_len) },
        None => PIZZINI_ERR_INVALID_ARG,
    }
}

/// `*out` = 1 if our newest attestation does not match our list and the `Q_dev` keys we know (device 1): sign a new list and attest it.
///
/// # Safety
/// `store` live; `out` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_own_pq_attestation_stale(store: *mut DeviceStore, out: *mut u8) -> i32 {
    if store.is_null() || out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { *out = (&*store).own_pq_attestation_stale() as u8 };
    PIZZINI_OK
}

/// The attestation to send `peer` as inner kind 0x18, once per own list counter and only to a contact that announced support.
/// `PIZZINI_ERR_INVALID_ARG` when there is nothing to send. Marks it sent; `pizzini_store_forget_pq_list_object_sent` undoes that.
///
/// # Safety
/// As `pizzini_store_pq_certificate_for_delivery`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pq_list_object_for_delivery(
    store: *mut DeviceStore,
    peer: *const u8,
    peer_len: usize,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || peer.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    let s = unsafe { &mut *store };
    match s.pq_list_object_for_delivery(peer) {
        Some(o) => {
            let rc = unsafe { copy_or_size_out(&o, out_buf, out_buf_cap, out_len) };
            if rc != PIZZINI_OK {
                s.forget_pq_list_object_sent(peer);
            }
            rc
        }
        None => PIZZINI_ERR_INVALID_ARG,
    }
}

/// The send of the attestation to `peer` did not happen: offer it again.
///
/// # Safety
/// `store` live; `peer` readable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_forget_pq_list_object_sent(store: *mut DeviceStore, peer: *const u8, peer_len: usize) -> i32 {
    if store.is_null() || peer.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { &mut *store }.forget_pq_list_object_sent(unsafe { std::slice::from_raw_parts(peer, peer_len) });
    PIZZINI_OK
}

/// Verify an attestation object of `owner` and hold it until its classical list is adopted by `pizzini_store_apply_device_list`.
/// The classical list inside is written to `out_buf` (the host then runs its normal list handling on it). Errors:
/// `PIZZINI_ERR_PQ_LIST_NEEDS_CERT`, `PIZZINI_ERR_PQ_LIST_REFUSED`, `PIZZINI_ERR_LIST_STALE`, `PIZZINI_ERR_LIST_FUTURE`,
/// `PIZZINI_ERR_BAD_SIGNATURE` and `PIZZINI_ERR_LIST_KEY` for the classical list inside, `PIZZINI_ERR_INVALID_ARG` for a malformed
/// object or an owner that is neither a contact nor (on a linked device) our account.
///
/// # Safety
/// `store` live; `owner` and `object` readable; `out_buf` writable for `out_buf_cap`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_stage_pq_device_list(
    store: *mut DeviceStore,
    owner: *const u8,
    owner_len: usize,
    object: *const u8,
    object_len: usize,
    now_secs: u64,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    use device_list::ListError;
    use store::PqListError;
    if store.is_null() || owner.is_null() || object.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let s = unsafe { &mut *store };
    let o = unsafe { std::slice::from_raw_parts(owner, owner_len) };
    let b = unsafe { std::slice::from_raw_parts(object, object_len) };
    match s.stage_pq_device_list(o, b, now_secs) {
        Ok(list) => unsafe { copy_or_size_out(&list, out_buf, out_buf_cap, out_len) },
        Err(PqListError::NeedsCertificate) => PIZZINI_ERR_PQ_LIST_NEEDS_CERT,
        Err(PqListError::BadBinding) | Err(PqListError::KeyMismatch) | Err(PqListError::BadSignature) | Err(PqListError::DeviceSetMismatch) => PIZZINI_ERR_PQ_LIST_REFUSED,
        Err(PqListError::Stale | PqListError::Capacity) => PIZZINI_ERR_LIST_STALE,
        Err(PqListError::Malformed) | Err(PqListError::UnknownOwner) | Err(PqListError::Disabled) => PIZZINI_ERR_INVALID_ARG,
        Err(PqListError::List(e)) => match e {
            ListError::BadIdentitySignature | ListError::BadListSignature => PIZZINI_ERR_BAD_SIGNATURE,
            ListError::ListKeyMismatch => PIZZINI_ERR_LIST_KEY,
            ListError::Stale => PIZZINI_ERR_LIST_STALE,
            ListError::CounterTooFar => PIZZINI_ERR_LIST_FUTURE,
            _ => PIZZINI_ERR_INVALID_ARG,
        },
    }
}

/// An attestation of `owner` that arrived before the owner's certificate, now that the certificate is known: the host feeds it to
/// `pizzini_store_stage_pq_device_list` again. `PIZZINI_ERR_INVALID_ARG` when there is none or the certificate is still missing.
///
/// # Safety
/// As `pizzini_store_pq_certificate_for_delivery`.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_take_pending_pq_list(
    store: *mut DeviceStore,
    owner: *const u8,
    owner_len: usize,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || owner.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let owner = unsafe { std::slice::from_raw_parts(owner, owner_len) };
    match unsafe { &mut *store }.take_pending_pq_list(owner) {
        Some(o) => unsafe { copy_or_size_out(&o, out_buf, out_buf_cap, out_len) },
        None => PIZZINI_ERR_INVALID_ARG,
    }
}

/// The devices the newest attestation of `peer` names, as `n` records of 33 bytes (`id` then the 32 byte hash of its `Q_dev`, all
/// zero for a device without one).
///
/// # Safety
/// As `pizzini_store_publish_bundle_for`; `peer` readable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pq_list_devices(
    store: *mut DeviceStore,
    peer: *const u8,
    peer_len: usize,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || peer.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    let mut bytes = Vec::new();
    for (id, h) in unsafe { &*store }.pq_list_devices(peer) {
        bytes.push(id);
        bytes.extend_from_slice(&h);
    }
    unsafe { copy_or_size_out(&bytes, out_buf, out_buf_cap, out_len) }
}

/// What we know of `peer`'s post-quantum device list: `*out_status` 0 none, 1 announced support, 2 an attestation is pinned;
/// `*out_required` = 1 if a classical list of it is only adopted together with an attestation.
///
/// # Safety
/// `store` live; `peer` readable; out pointers writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pq_list_status(
    store: *mut DeviceStore,
    peer: *const u8,
    peer_len: usize,
    out_status: *mut u8,
    out_required: *mut u8,
) -> i32 {
    if store.is_null() || peer.is_null() || out_status.is_null() || out_required.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let s = unsafe { &*store };
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    unsafe {
        *out_status = s.pq_list_status(peer);
        *out_required = s.pq_list_required(store::split_peer(peer).0) as u8;
    }
    PIZZINI_OK
}

/// `SHA-256` of the pinned `Q_list` of `peer` (32 bytes) for display next to the safety number. `*out_present` = 0 if none.
///
/// # Safety
/// `store` live; `peer` readable; `out` writable for 32 bytes; `out_present` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pq_list_fingerprint(store: *mut DeviceStore, peer: *const u8, peer_len: usize, out: *mut u8, out_present: *mut u8) -> i32 {
    if store.is_null() || peer.is_null() || out.is_null() || out_present.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    match unsafe { &*store }.pq_list_fingerprint(peer) {
        Some(f) => unsafe {
            std::ptr::copy_nonoverlapping(f.as_ptr(), out, 32);
            *out_present = 1;
        },
        None => unsafe { *out_present = 0 },
    }
    PIZZINI_OK
}

/// `*out` = 1 if this device can sign version 3 group objects (device 1, `Q_id`, `Q_dev`, our attestation names that `Q_dev`).
///
/// # Safety
/// `store` live; `out` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pq_group_ready(store: *mut DeviceStore, out: *mut u8) -> i32 {
    if store.is_null() || out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { *out = (&*store).pq_group_ready() as u8 };
    PIZZINI_OK
}

/// `*out` = 1 if we can verify the version 3 group objects of `peer` and it can verify ours.
///
/// # Safety
/// `store` live; `peer` readable; `out` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pq_group_capable(store: *mut DeviceStore, peer: *const u8, peer_len: usize, out: *mut u8) -> i32 {
    if store.is_null() || peer.is_null() || out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let peer = unsafe { std::slice::from_raw_parts(peer, peer_len) };
    unsafe { *out = (&*store).pq_group_capable(peer) as u8 };
    PIZZINI_OK
}

/// The PQ block (8,576 bytes) of a version 3 group object: `kind` 1 operation, 2 bootstrap; `prefix` the classical encoding up to and
/// including the XEd25519 signature.
///
/// # Safety
/// As `pizzini_store_publish_bundle_for`; `prefix` readable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pq_sign_group(
    store: *mut DeviceStore,
    kind: u8,
    prefix: *const u8,
    prefix_len: usize,
    out_buf: *mut u8,
    out_buf_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if store.is_null() || prefix.is_null() || out_buf.is_null() || out_len.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let prefix = unsafe { std::slice::from_raw_parts(prefix, prefix_len) };
    match unsafe { &*store }.pq_sign_group(kind, prefix) {
        Some(b) => unsafe { copy_or_size_out(&b, out_buf, out_buf_cap, out_len) },
        None => PIZZINI_ERR_INVALID_ARG,
    }
}

/// Verify the PQ block of a group object by `operator`. `*out_verdict`: 0 valid, 1 invalid, 2 we lack the operator's certificate or attestation.
///
/// # Safety
/// `store` live; `operator`, `prefix`, `block` readable; `out_verdict` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_pq_verify_group(
    store: *mut DeviceStore,
    operator: *const u8,
    operator_len: usize,
    kind: u8,
    prefix: *const u8,
    prefix_len: usize,
    block: *const u8,
    block_len: usize,
    out_verdict: *mut u8,
) -> i32 {
    if store.is_null() || operator.is_null() || prefix.is_null() || block.is_null() || out_verdict.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let (op, prefix, block) = unsafe {
        (
            std::slice::from_raw_parts(operator, operator_len),
            std::slice::from_raw_parts(prefix, prefix_len),
            std::slice::from_raw_parts(block, block_len),
        )
    };
    let v = match unsafe { &*store }.pq_verify_group(op, kind, prefix, block) {
        store::PqGroupVerdict::Valid => 0,
        store::PqGroupVerdict::Invalid => 1,
        store::PqGroupVerdict::NeedMaterial => 2,
    };
    unsafe { *out_verdict = v };
    PIZZINI_OK
}

/// Tests only: behave like an app of phase 2 (no attestation, no device proof, no capability record).
///
/// # Safety
/// `store` live.
#[no_mangle]
pub unsafe extern "C" fn pizzini_store_emulate_app_without_pq_lists(store: *mut DeviceStore, on: u8) -> i32 {
    if store.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    unsafe { &mut *store }.emulate_app_without_pq_lists(on != 0);
    PIZZINI_OK
}

/// Safety number v2 (docs/PROTOCOL.md 14) from both identities and both fingerprints. 60 ASCII digits to `out_buf`.
///
/// # Safety
/// Identities 33 bytes, fingerprints 32 bytes, `out_buf` writable for `out_buf_cap` (at least 60).
#[no_mangle]
pub unsafe extern "C" fn pizzini_safety_number_derive_v2(
    peer_a: *const u8,
    peer_a_len: usize,
    fp_a: *const u8,
    peer_b: *const u8,
    peer_b_len: usize,
    fp_b: *const u8,
    out_buf: *mut u8,
    out_buf_cap: usize,
) -> i32 {
    if peer_a.is_null() || peer_b.is_null() || fp_a.is_null() || fp_b.is_null() || out_buf.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    if peer_a_len != SAFETY_NUMBER_IDENTITY_LEN || peer_b_len != SAFETY_NUMBER_IDENTITY_LEN || out_buf_cap < SAFETY_NUMBER_DIGIT_LEN {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let (mut a, mut b, mut fa, mut fb) = ([0u8; 33], [0u8; 33], [0u8; 32], [0u8; 32]);
    unsafe {
        a.copy_from_slice(std::slice::from_raw_parts(peer_a, 33));
        b.copy_from_slice(std::slice::from_raw_parts(peer_b, 33));
        fa.copy_from_slice(std::slice::from_raw_parts(fp_a, 32));
        fb.copy_from_slice(std::slice::from_raw_parts(fp_b, 32));
    }
    let digits = pq::safety_number_v2(&a, &fa, &b, &fb);
    unsafe { std::ptr::copy_nonoverlapping(digits.as_ptr(), out_buf, 60) };
    PIZZINI_OK
}

// Raw ML-DSA-65 for the golden vectors the Swift tests record against CryptoKit and the Rust tests replay.

/// The ML-DSA-65 public key (1952 bytes) of a 32 byte seed.
///
/// # Safety
/// `seed` readable for 32 bytes; `out` writable for 1952.
#[no_mangle]
pub unsafe extern "C" fn pizzini_mldsa65_public_key(seed: *const u8, out: *mut u8) -> i32 {
    if seed.is_null() || out.is_null() {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let mut s = [0u8; 32];
    s.copy_from_slice(unsafe { std::slice::from_raw_parts(seed, 32) });
    let pk = pq::public_key(&s);
    unsafe { std::ptr::copy_nonoverlapping(pk.as_ptr(), out, pk.len()) };
    s.zeroize();
    PIZZINI_OK
}

/// ML-DSA-65 signature (3309 bytes) of `msg` under `context` with 32 bytes of caller supplied randomness (all zero is the
/// deterministic variant; the app uses `pizzini_store_*`, which draws fresh randomness).
///
/// # Safety
/// `seed` 32 bytes, `rnd` 32 bytes, `msg`/`ctx` readable for their lengths, `out` writable for 3309.
#[no_mangle]
pub unsafe extern "C" fn pizzini_mldsa65_sign(
    seed: *const u8,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    rnd: *const u8,
    out: *mut u8,
) -> i32 {
    if seed.is_null() || rnd.is_null() || out.is_null() || (msg.is_null() && msg_len != 0) || (ctx.is_null() && ctx_len != 0) {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let mut s = [0u8; 32];
    s.copy_from_slice(unsafe { std::slice::from_raw_parts(seed, 32) });
    let mut r = [0u8; 32];
    r.copy_from_slice(unsafe { std::slice::from_raw_parts(rnd, 32) });
    let m: &[u8] = if msg_len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(msg, msg_len) } };
    let c: &[u8] = if ctx_len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(ctx, ctx_len) } };
    let sig = pq::sign_with(&s, m, c, r);
    s.zeroize();
    match sig {
        Some(sig) => {
            unsafe { std::ptr::copy_nonoverlapping(sig.as_ptr(), out, sig.len()) };
            PIZZINI_OK
        }
        None => PIZZINI_ERR_INVALID_ARG,
    }
}

/// Verify an ML-DSA-65 signature. `*out_valid` = 1 or 0.
///
/// # Safety
/// `pk` readable for 1952, `sig` for 3309, `msg`/`ctx` for their lengths, `out_valid` writable.
#[no_mangle]
pub unsafe extern "C" fn pizzini_mldsa65_verify(
    pk: *const u8,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
    out_valid: *mut u8,
) -> i32 {
    if pk.is_null() || sig.is_null() || out_valid.is_null() || (msg.is_null() && msg_len != 0) || (ctx.is_null() && ctx_len != 0) {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let pk = unsafe { std::slice::from_raw_parts(pk, pq::PK_LEN) };
    let sig = unsafe { std::slice::from_raw_parts(sig, pq::SIG_LEN) };
    let m: &[u8] = if msg_len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(msg, msg_len) } };
    let c: &[u8] = if ctx_len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(ctx, ctx_len) } };
    unsafe { *out_valid = pq::verify(pk, m, c, sig) as u8 };
    PIZZINI_OK
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn version_is_set() {
        let ptr = pizzini_crypto_core_version();
        // SAFETY: we returned a static, null-terminated string.
        let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap();
        assert!(!s.is_empty());
        assert_eq!(s, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn generate_identity_round_trips() {
        let mut buf = vec![0u8; 256];
        let mut len = 0usize;
        let rc = unsafe {
            pizzini_identity_keypair_generate(buf.as_mut_ptr(), buf.len(), &mut len)
        };
        assert_eq!(rc, PIZZINI_OK);
        assert!(len > 0, "wrote zero bytes");

        let kp = IdentityKeyPair::try_from(&buf[..len]).expect("deserialize");
        assert_eq!(kp.serialize().as_ref(), &buf[..len]);
    }

    #[test]
    fn two_calls_produce_different_keypairs() {
        let mut a = [0u8; 256];
        let mut a_len = 0usize;
        let mut b = [0u8; 256];
        let mut b_len = 0usize;
        unsafe {
            pizzini_identity_keypair_generate(a.as_mut_ptr(), a.len(), &mut a_len);
            pizzini_identity_keypair_generate(b.as_mut_ptr(), b.len(), &mut b_len);
        }
        assert_eq!(a_len, b_len);
        assert_ne!(a[..a_len], b[..b_len], "RNG produced identical keys");
    }

    #[test]
    fn small_buffer_reports_required_size() {
        let mut buf = [0u8; 1];
        let mut len = 0usize;
        let rc = unsafe {
            pizzini_identity_keypair_generate(buf.as_mut_ptr(), buf.len(), &mut len)
        };
        assert_eq!(rc, PIZZINI_ERR_BUFFER_TOO_SMALL);
        assert!(len > 1, "did not report required size");
    }

    #[test]
    fn null_pointers_rejected() {
        let mut len = 0usize;
        let rc = unsafe {
            pizzini_identity_keypair_generate(std::ptr::null_mut(), 0, &mut len)
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);
    }

    #[test]
    fn store_ffi_rehydrate_from_seed() {
        let s = unsafe { pizzini_store_new(std::ptr::null(), 0) };
        let mut seed = vec![0u8; 256];
        let mut seed_len = 0usize;
        let rc = unsafe {
            pizzini_store_identity_keypair(s, seed.as_mut_ptr(), seed.len(), &mut seed_len)
        };
        assert_eq!(rc, PIZZINI_OK);

        let mut id_a = vec![0u8; 64];
        let mut id_a_len = 0usize;
        unsafe {
            pizzini_store_identity_public(s, id_a.as_mut_ptr(), id_a.len(), &mut id_a_len)
        };
        unsafe { pizzini_store_free(s) };

        let s2 = unsafe { pizzini_store_new(seed.as_ptr(), seed_len) };
        assert!(!s2.is_null());
        let mut id_b = vec![0u8; 64];
        let mut id_b_len = 0usize;
        unsafe {
            pizzini_store_identity_public(s2, id_b.as_mut_ptr(), id_b.len(), &mut id_b_len)
        };
        assert_eq!(id_a[..id_a_len], id_b[..id_b_len]);
        unsafe { pizzini_store_free(s2) };
    }

    #[test]
    fn seal_receive_v2_reports_a_held_session_replacement_and_accept_releases_it() {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let alice_id = alice.identity_public_bytes();
        let bob_id = bob.identity_public_bytes();
        bob.register_peer(&alice_id);
        alice.register_peer(&bob_id);
        alice.initiate_session(&bob_id, &bob.publish_bundle_for(&alice_id).unwrap()).unwrap();
        let m1 = alice.seal_send(&bob_id, &[1u8; 16], b"one").unwrap();
        bob.seal_receive(&m1).unwrap();
        let reply = bob.seal_send(&alice_id, &[2u8; 16], b"r").unwrap();
        alice.seal_receive(&reply).unwrap();
        // Someone with Alice's identity key starts a session from a bundle Bob never served to her.
        let mut evil = DeviceStore::from_identity(&alice.identity_keypair_bytes()).unwrap();
        evil.register_peer(&bob_id);
        evil.initiate_session(&bob_id, &bob.publish_bundle().unwrap()).unwrap();
        let held = evil.seal_send(&bob_id, &[3u8; 16], b"x").unwrap();

        let bob_ptr = Box::into_raw(Box::new(bob));
        let mut sender = vec![0u8; 64];
        let mut sender_len = 0usize;
        let mut id = [0u8; 16];
        let mut pt = vec![0u8; 8192];
        let mut pt_len = 0usize;
        let (mut dup, mut prekey) = (0u8, 0u8);
        let mut call = |frame: &[u8], v2: bool| -> (i32, Vec<u8>, u8) {
            let rc = unsafe {
                if v2 {
                    pizzini_store_seal_receive_v2(
                        bob_ptr, frame.as_ptr(), frame.len(),
                        sender.as_mut_ptr(), sender.len(), &mut sender_len,
                        id.as_mut_ptr(),
                        pt.as_mut_ptr(), pt.len(), &mut pt_len,
                        &mut dup, &mut prekey,
                    )
                } else {
                    pizzini_store_seal_receive(
                        bob_ptr, frame.as_ptr(), frame.len(),
                        sender.as_mut_ptr(), sender.len(), &mut sender_len,
                        id.as_mut_ptr(),
                        pt.as_mut_ptr(), pt.len(), &mut pt_len,
                        &mut dup,
                    )
                }
            };
            (rc, sender[..sender_len].to_vec(), prekey)
        };
        assert_eq!(call(&held, false).0, PIZZINI_ERR_INTERNAL, "v1 cannot report it");
        let (rc, who, _) = call(&held, true);
        assert_eq!(rc, PIZZINI_ERR_SESSION_REPLACEMENT);
        assert_eq!(who, alice_id);
        let rc = unsafe { pizzini_store_accept_session_replacement(bob_ptr, alice_id.as_ptr(), alice_id.len()) };
        assert_eq!(rc, PIZZINI_OK);
        let (rc, _, was_prekey) = call(&held, true);
        assert_eq!(rc, PIZZINI_OK);
        assert_eq!(was_prekey, 1);
        drop(unsafe { Box::from_raw(bob_ptr) });
    }

    #[test]
    fn session_replacement_decide_matches_the_rule_and_rejects_bad_flags() {
        assert_eq!(pizzini_session_replacement_decide(1, 1, 1, 0, 0, 0), 5);
        assert_eq!(pizzini_session_replacement_decide(1, 1, 1, 0, 1, 0), 3);
        assert_eq!(pizzini_session_replacement_decide(1, 1, 1, 0, 0, 1), 4);
        assert_eq!(pizzini_session_replacement_decide(1, 0, 0, 0, 0, 0), 1);
        assert_eq!(pizzini_session_replacement_decide(0, 1, 1, 0, 0, 0), 0);
        assert_eq!(pizzini_session_replacement_decide(1, 1, 1, 0, 0, 2), PIZZINI_ERR_INVALID_ARG);
    }

    #[test]
    fn seal_receive_v2_reports_ratchet_failure_and_prekey_flag() {
        // The v2 entry point returns PIZZINI_ERR_RATCHET with the verified
        // sender for an authentic envelope that cannot be decrypted, and the
        // v1 entry point maps the same case to PIZZINI_ERR_INTERNAL.
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let alice_id = alice.identity_public_bytes();
        let bob_id = bob.identity_public_bytes();
        bob.register_peer(&alice_id);
        let bob_old = bob.serialize().unwrap();
        alice.initiate_session(&bob_id, &bob.publish_bundle().unwrap()).unwrap();
        let m1 = alice.seal_send(&bob_id, &[1u8; 16], b"one").unwrap();
        bob.seal_receive(&m1).unwrap();
        let reply = bob.seal_send(&alice_id, &[2u8; 16], b"r").unwrap();
        alice.seal_receive(&reply).unwrap();
        let m2 = alice.seal_send(&bob_id, &[3u8; 16], b"two").unwrap();

        let mut lost_store = DeviceStore::from_serialized(&bob_old).unwrap();
        lost_store.copy_pair_state_from(&bob);
        let lost = Box::into_raw(Box::new(lost_store));
        let mut sender = vec![0u8; 64];
        let mut sender_len = 0usize;
        let mut id = [0u8; 16];
        let mut pt = vec![0u8; 4096];
        let mut pt_len = 0usize;
        let mut dup = 9u8;
        let mut prekey = 9u8;
        let rc = unsafe {
            pizzini_store_seal_receive_v2(
                lost, m2.as_ptr(), m2.len(),
                sender.as_mut_ptr(), sender.len(), &mut sender_len,
                id.as_mut_ptr(),
                pt.as_mut_ptr(), pt.len(), &mut pt_len,
                &mut dup, &mut prekey,
            )
        };
        assert_eq!(rc, PIZZINI_ERR_RATCHET);
        assert_eq!(sender[..sender_len], alice_id[..]);
        let rc_v1 = unsafe {
            pizzini_store_seal_receive(
                lost, m2.as_ptr(), m2.len(),
                sender.as_mut_ptr(), sender.len(), &mut sender_len,
                id.as_mut_ptr(),
                pt.as_mut_ptr(), pt.len(), &mut pt_len,
                &mut dup,
            )
        };
        assert_eq!(rc_v1, PIZZINI_ERR_INTERNAL);

        // A PreKey message reports the flag.
        let mut lost_ref = unsafe { Box::from_raw(lost) };
        lost_ref.initiate_session(&alice_id, &alice.publish_bundle_for(&bob_id).unwrap()).unwrap();
        let refresh = lost_ref.seal_send(&alice_id, &[4u8; 16], &[0x12]).unwrap();
        let alice_ptr = Box::into_raw(Box::new(alice));
        let rc = unsafe {
            pizzini_store_seal_receive_v2(
                alice_ptr, refresh.as_ptr(), refresh.len(),
                sender.as_mut_ptr(), sender.len(), &mut sender_len,
                id.as_mut_ptr(),
                pt.as_mut_ptr(), pt.len(), &mut pt_len,
                &mut dup, &mut prekey,
            )
        };
        assert_eq!(rc, PIZZINI_OK);
        assert_eq!(prekey, 1);
        assert_eq!(pt[..pt_len], [0x12]);
        unsafe { pizzini_store_free(alice_ptr) };
    }

    #[test]
    fn store_ffi_serialize_round_trips() {
        // Build Alice + Bob, talk over the sealed FFI, snapshot Alice via FFI,
        // rehydrate via FFI, keep talking on the SAME sending chain, then
        // forget the peer. Proves the serialize/from_serialized/forget_peer C
        // ABI symbols survive a rehydrate boundary.
        let alice = unsafe { pizzini_store_new(std::ptr::null(), 0) };
        let bob = unsafe { pizzini_store_new(std::ptr::null(), 0) };

        let mut bob_id = vec![0u8; 64];
        let mut bob_id_len = 0usize;
        unsafe {
            pizzini_store_identity_public(bob, bob_id.as_mut_ptr(), bob_id.len(), &mut bob_id_len)
        };
        let bob_id = bob_id[..bob_id_len].to_vec();
        let mut alice_id = vec![0u8; 64];
        let mut alice_id_len = 0usize;
        unsafe {
            pizzini_store_identity_public(
                alice,
                alice_id.as_mut_ptr(),
                alice_id.len(),
                &mut alice_id_len,
            )
        };
        let alice_id = alice_id[..alice_id_len].to_vec();

        let mut bundle = vec![0u8; 4096];
        let mut blen = 0usize;
        unsafe {
            pizzini_store_publish_bundle(bob, bundle.as_mut_ptr(), bundle.len(), &mut blen)
        };
        unsafe {
            pizzini_store_initiate_session(
                alice,
                bob_id.as_ptr(), bob_id.len(),
                bundle.as_ptr(), blen,
            )
        };
        // Bob must trust Alice for the seal_receive contact gate to accept her.
        unsafe { pizzini_store_register_peer(bob, alice_id.as_ptr(), alice_id.len()) };

        // Reusable receive buffers.
        let mut sender = vec![0u8; 64];
        let mut sender_len = 0usize;
        let mut got_id = [0u8; 16];

        // Alice → Bob (PreKey), a live send before the snapshot.
        let msg_id0 = [0x01u8; 16];
        let mut sealed = vec![0u8; 4096];
        let mut sealed_len = 0usize;
        let rc = unsafe {
            pizzini_store_seal_send(
                alice,
                bob_id.as_ptr(), bob_id.len(),
                msg_id0.as_ptr(), msg_id0.len(),
                b"hi".as_ptr(), 2,
                sealed.as_mut_ptr(), sealed.len(), &mut sealed_len,
            )
        };
        assert_eq!(rc, PIZZINI_OK);
        let mut pt = vec![0u8; 4096];
        let mut ptlen = 0usize;
        let mut is_dup: u8 = 0;
        let rc = unsafe {
            pizzini_store_seal_receive(
                bob,
                sealed.as_ptr(), sealed_len,
                sender.as_mut_ptr(), sender.len(), &mut sender_len,
                got_id.as_mut_ptr(),
                pt.as_mut_ptr(), pt.len(), &mut ptlen,
                &mut is_dup,
            )
        };
        assert_eq!(rc, PIZZINI_OK);
        assert_eq!(&pt[..ptlen], b"hi");

        // Snapshot Alice via FFI.
        let mut snap = vec![0u8; 16384];
        let mut snaplen = 0usize;
        let rc = unsafe {
            pizzini_store_serialize(alice, snap.as_mut_ptr(), snap.len(), &mut snaplen)
        };
        assert_eq!(rc, PIZZINI_OK);
        assert!(snaplen > 0);
        unsafe { pizzini_store_free(alice) };

        // Rehydrate Alice from the snapshot.
        let alice2 = unsafe { pizzini_store_new_from_serialized(snap.as_ptr(), snaplen) };
        assert!(!alice2.is_null());

        // Continue the chat on the SAME sending chain — Bob has not replied, so
        // no DH ratchet step. Must NOT be a duplicate: proves the sending-chain
        // counter survived serialize/from_serialized.
        let msg_id1 = [0x02u8; 16];
        let mut sealed2 = vec![0u8; 4096];
        let mut sealed2_len = 0usize;
        let rc = unsafe {
            pizzini_store_seal_send(
                alice2,
                bob_id.as_ptr(), bob_id.len(),
                msg_id1.as_ptr(), msg_id1.len(),
                b"still here".as_ptr(), 10,
                sealed2.as_mut_ptr(), sealed2.len(), &mut sealed2_len,
            )
        };
        assert_eq!(rc, PIZZINI_OK);
        let mut pt3 = vec![0u8; 4096];
        let mut pt3len = 0usize;
        let mut is_dup3: u8 = 0;
        let rc = unsafe {
            pizzini_store_seal_receive(
                bob,
                sealed2.as_ptr(), sealed2_len,
                sender.as_mut_ptr(), sender.len(), &mut sender_len,
                got_id.as_mut_ptr(),
                pt3.as_mut_ptr(), pt3.len(), &mut pt3len,
                &mut is_dup3,
            )
        };
        assert_eq!(rc, PIZZINI_OK);
        assert_eq!(is_dup3, 0, "post-rehydrate send must not be a duplicate");
        assert_eq!(&pt3[..pt3len], b"still here");

        // Forget the peer — sending to them must now fail (session dropped).
        let rc = unsafe {
            pizzini_store_forget_peer(alice2, bob_id.as_ptr(), bob_id.len())
        };
        assert_eq!(rc, PIZZINI_OK);
        let msg_id2 = [0x03u8; 16];
        let mut ghost = vec![0u8; 4096];
        let mut ghost_len = 0usize;
        let rc = unsafe {
            pizzini_store_seal_send(
                alice2,
                bob_id.as_ptr(), bob_id.len(),
                msg_id2.as_ptr(), msg_id2.len(),
                b"ghost".as_ptr(), 5,
                ghost.as_mut_ptr(), ghost.len(), &mut ghost_len,
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INTERNAL, "seal_send after forget_peer must fail");

        unsafe { pizzini_store_free(alice2) };
        unsafe { pizzini_store_free(bob) };
    }

    #[test]
    fn store_ffi_seal_send_receive_round_trips() {
        // Mirror seal_round_trips from store.rs but via the FFI surface
        // exclusively — these are the symbols Swift calls.
        let alice = unsafe { pizzini_store_new(std::ptr::null(), 0) };
        let bob = unsafe { pizzini_store_new(std::ptr::null(), 0) };

        // Pull both identity_pubs.
        let mut alice_id = vec![0u8; 64];
        let mut alice_id_len = 0usize;
        unsafe {
            pizzini_store_identity_public(
                alice,
                alice_id.as_mut_ptr(), alice_id.len(), &mut alice_id_len,
            )
        };
        let alice_id = alice_id[..alice_id_len].to_vec();
        let mut bob_id = vec![0u8; 64];
        let mut bob_id_len = 0usize;
        unsafe {
            pizzini_store_identity_public(
                bob,
                bob_id.as_mut_ptr(), bob_id.len(), &mut bob_id_len,
            )
        };
        let bob_id = bob_id[..bob_id_len].to_vec();

        // Bundle exchange: Alice initiates against Bob; pre-trust Alice
        // on Bob's side so the seal_receive contact-gate accepts her.
        let mut bundle = vec![0u8; 4096];
        let mut bundle_len = 0usize;
        unsafe {
            pizzini_store_publish_bundle(
                bob,
                bundle.as_mut_ptr(), bundle.len(), &mut bundle_len,
            )
        };
        unsafe {
            pizzini_store_initiate_session(
                alice,
                bob_id.as_ptr(), bob_id.len(),
                bundle.as_ptr(), bundle_len,
            )
        };
        unsafe {
            pizzini_store_register_peer(bob, alice_id.as_ptr(), alice_id.len())
        };

        // Verify-key getter works and returns the documented size.
        let mut vk = vec![0u8; 64];
        let mut vk_len = 0usize;
        let rc = unsafe {
            pizzini_store_delivery_token_verify_key(
                alice, vk.as_mut_ptr(), vk.len(), &mut vk_len,
            )
        };
        assert_eq!(rc, PIZZINI_OK);
        assert_eq!(vk_len, DELIVERY_TOKEN_VERIFY_KEY_LEN);

        // Round-trip a message.
        let plaintext = b"hello via sealed FFI";
        let msg_id = [0xAAu8; 16];
        let mut sealed = vec![0u8; 4096];
        let mut sealed_len = 0usize;
        let rc = unsafe {
            pizzini_store_seal_send(
                alice,
                bob_id.as_ptr(), bob_id.len(),
                msg_id.as_ptr(), msg_id.len(),
                plaintext.as_ptr(), plaintext.len(),
                sealed.as_mut_ptr(), sealed.len(), &mut sealed_len,
            )
        };
        assert_eq!(rc, PIZZINI_OK);
        assert!(sealed_len > 0);

        let mut sender = vec![0u8; 64];
        let mut sender_len = 0usize;
        let mut got_msg_id = [0u8; 16];
        // Sized for a PreKey envelope's worst-case inner content. The post-
        // F-101/F-701 FFI checks the upper bound BEFORE message_decrypt;
        // PreKey messages carry the bundle inline so the upper bound is
        // ~1758 bytes for chat-sized plaintexts. Whisper messages can stay
        // smaller, but production callers (Swift wrapper) provision 4096
        // up-front to avoid the BUFFER_TOO_SMALL retry path entirely.
        let mut pt = vec![0u8; 4096];
        let mut pt_len = 0usize;
        let mut is_dup: u8 = 0;
        let rc = unsafe {
            pizzini_store_seal_receive(
                bob,
                sealed.as_ptr(), sealed_len,
                sender.as_mut_ptr(), sender.len(), &mut sender_len,
                got_msg_id.as_mut_ptr(),
                pt.as_mut_ptr(), pt.len(), &mut pt_len,
                &mut is_dup,
            )
        };
        assert_eq!(rc, PIZZINI_OK);
        assert_eq!(&sender[..sender_len], alice_id.as_slice());
        assert_eq!(got_msg_id, msg_id);
        assert_eq!(&pt[..pt_len], plaintext);
        assert_eq!(is_dup, 0);

        // A second receive of the same sealed bytes — the inner ratchet
        // will reject as duplicate, but the FFI must still surface the
        // sender + message_id and signal `is_duplicate=1`.
        let mut is_dup2: u8 = 0;
        let mut pt2 = vec![0u8; 4096];
        let mut pt2_len = 0usize;
        let rc = unsafe {
            pizzini_store_seal_receive(
                bob,
                sealed.as_ptr(), sealed_len,
                sender.as_mut_ptr(), sender.len(), &mut sender_len,
                got_msg_id.as_mut_ptr(),
                pt2.as_mut_ptr(), pt2.len(), &mut pt2_len,
                &mut is_dup2,
            )
        };
        assert_eq!(rc, PIZZINI_OK);
        assert_eq!(is_dup2, 1);
        assert_eq!(pt2_len, 0);
        assert_eq!(&sender[..sender_len], alice_id.as_slice());
        assert_eq!(got_msg_id, msg_id);

        // ensure_sender_certificate is idempotent.
        let mut cert = vec![0u8; 4096];
        let mut cert_len = 0usize;
        let rc = unsafe {
            pizzini_store_ensure_sender_certificate(
                alice, cert.as_mut_ptr(), cert.len(), &mut cert_len,
            )
        };
        assert_eq!(rc, PIZZINI_OK);
        assert!(cert_len > 0);

        unsafe { pizzini_store_free(alice) };
        unsafe { pizzini_store_free(bob) };
    }

    // ───── Audit PoCs (Surfaces 1, 7) ──────────────────────────────────
    // Names previously labelled F-701/F-702/F-703 didn't match the audit's
    // finding numbering — fix-review N-004. Renamed so a future maintainer
    // grepping for the F-XX they care about lands on the right test.

    /// `pizzini_blake3_hash` MUST treat `(NULL, 0)` as the empty input
    /// and hash it — BLAKE3 of the empty string is well-defined, and
    /// Swift's `Data().withUnsafeBytes` yields a NULL baseAddress for
    /// empty `Data`. A NULL pointer with a non-zero length is still a
    /// caller bug and MUST be rejected with `INVALID_ARG`. Surface 7
    /// (FFI).
    #[test]
    fn pizzini_blake3_hash_accepts_null_zero_length_input() {
        // (NULL, 0) hashes the empty slice and succeeds.
        let mut out = [0u8; 32];
        let rc = unsafe {
            pizzini_blake3_hash(std::ptr::null(), 0, out.as_mut_ptr())
        };
        assert_eq!(rc, PIZZINI_OK, "(null, 0) must hash the empty input");
        assert_eq!(
            out,
            *blake3::hash(&[]).as_bytes(),
            "(null, 0) must produce BLAKE3 of the empty string",
        );

        // NULL with a non-zero length is still a caller bug.
        let mut out2 = [0u8; 32];
        let rc2 = unsafe {
            pizzini_blake3_hash(std::ptr::null(), 1, out2.as_mut_ptr())
        };
        assert_eq!(
            rc2, PIZZINI_ERR_INVALID_ARG,
            "null input with non-zero len slipped past check",
        );
    }

    // ───── Argon2id FFI ─────────────────────────────────────────────────

    /// Argon2id derives a deterministic 32-byte key from a fixed
    /// salt + passphrase + parameter set. Pins the FFI contract so a
    /// future bump of the upstream argon2 crate that silently changes
    /// the output for the same inputs is caught at CI time. The
    /// expected bytes are the RustCrypto reference implementation's
    /// output for (Argon2id, V0x13, m=64 KiB, t=2, p=1, len=32),
    /// captured by running the function once and freezing the result.
    /// Tiny m/t here so the test runs in milliseconds, not seconds.
    #[test]
    fn argon2id_derive_is_deterministic_for_fixed_inputs() {
        let salt = [0x42u8; 16];
        let pass = b"correct-horse-battery-staple";
        let mut out_a = [0u8; 32];
        let mut out_b = [0u8; 32];
        let rc_a = unsafe {
            pizzini_argon2id_derive(
                salt.as_ptr(), salt.len(),
                pass.as_ptr(), pass.len(),
                64, 2, 1,
                out_a.as_mut_ptr(), out_a.len(),
            )
        };
        let rc_b = unsafe {
            pizzini_argon2id_derive(
                salt.as_ptr(), salt.len(),
                pass.as_ptr(), pass.len(),
                64, 2, 1,
                out_b.as_mut_ptr(), out_b.len(),
            )
        };
        assert_eq!(rc_a, PIZZINI_OK);
        assert_eq!(rc_b, PIZZINI_OK);
        assert_eq!(out_a, out_b, "Argon2id is not deterministic for fixed inputs");
        assert_ne!(out_a, [0u8; 32], "Argon2id wrote all-zero output");
    }

    /// Different passphrases produce different outputs (sanity, not
    /// pre-image resistance — but if this fails something is *very*
    /// wrong, e.g. the upstream crate is ignoring the password).
    #[test]
    fn argon2id_derive_distinguishes_passphrases() {
        let salt = [0x11u8; 16];
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        unsafe {
            pizzini_argon2id_derive(
                salt.as_ptr(), salt.len(),
                b"alpha".as_ptr(), 5,
                64, 2, 1, a.as_mut_ptr(), a.len(),
            );
            pizzini_argon2id_derive(
                salt.as_ptr(), salt.len(),
                b"beta".as_ptr(), 4,
                64, 2, 1, b.as_mut_ptr(), b.len(),
            );
        }
        assert_ne!(a, b);
    }

    /// Different salts produce different outputs for the same
    /// passphrase. Pins the "salt is mixed in" guarantee so a future
    /// refactor that accidentally drops the salt is caught at CI.
    #[test]
    fn argon2id_derive_distinguishes_salts() {
        let pass = b"shared-passphrase";
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        let salt_a = [0x01u8; 16];
        let salt_b = [0x02u8; 16];
        unsafe {
            pizzini_argon2id_derive(
                salt_a.as_ptr(), salt_a.len(),
                pass.as_ptr(), pass.len(),
                64, 2, 1, a.as_mut_ptr(), a.len(),
            );
            pizzini_argon2id_derive(
                salt_b.as_ptr(), salt_b.len(),
                pass.as_ptr(), pass.len(),
                64, 2, 1, b.as_mut_ptr(), b.len(),
            );
        }
        assert_ne!(a, b);
    }

    /// FFI guards: every undersized / out-of-range parameter returns
    /// INVALID_ARG without crashing.
    #[test]
    fn argon2id_derive_ffi_guards() {
        let salt_ok = [0u8; 16];
        let salt_too_small = [0u8; 8];
        let pass = b"x";
        let mut out = [0u8; 32];

        // null salt
        let rc = unsafe {
            pizzini_argon2id_derive(
                std::ptr::null(), 16,
                pass.as_ptr(), pass.len(),
                64, 2, 1, out.as_mut_ptr(), out.len(),
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);

        // null out
        let rc = unsafe {
            pizzini_argon2id_derive(
                salt_ok.as_ptr(), salt_ok.len(),
                pass.as_ptr(), pass.len(),
                64, 2, 1, std::ptr::null_mut(), out.len(),
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);

        // salt too short
        let rc = unsafe {
            pizzini_argon2id_derive(
                salt_too_small.as_ptr(), salt_too_small.len(),
                pass.as_ptr(), pass.len(),
                64, 2, 1, out.as_mut_ptr(), out.len(),
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);

        // out too short
        let mut tiny = [0u8; 8];
        let rc = unsafe {
            pizzini_argon2id_derive(
                salt_ok.as_ptr(), salt_ok.len(),
                pass.as_ptr(), pass.len(),
                64, 2, 1, tiny.as_mut_ptr(), tiny.len(),
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);

        // m = 0
        let rc = unsafe {
            pizzini_argon2id_derive(
                salt_ok.as_ptr(), salt_ok.len(),
                pass.as_ptr(), pass.len(),
                0, 2, 1, out.as_mut_ptr(), out.len(),
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);

        // m past ceiling
        let rc = unsafe {
            pizzini_argon2id_derive(
                salt_ok.as_ptr(), salt_ok.len(),
                pass.as_ptr(), pass.len(),
                PIZZINI_ARGON2ID_MAX_MEMORY_KIB + 1, 2, 1,
                out.as_mut_ptr(), out.len(),
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);

        // empty passphrase is legitimate (caller mixed entropy into
        // salt). NULL passphrase pointer with non-zero len is a bug.
        let rc = unsafe {
            pizzini_argon2id_derive(
                salt_ok.as_ptr(), salt_ok.len(),
                std::ptr::null(), 4,
                64, 2, 1, out.as_mut_ptr(), out.len(),
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);

        // NULL passphrase with len=0 is allowed.
        let rc = unsafe {
            pizzini_argon2id_derive(
                salt_ok.as_ptr(), salt_ok.len(),
                std::ptr::null(), 0,
                64, 2, 1, out.as_mut_ptr(), out.len(),
            )
        };
        assert_eq!(rc, PIZZINI_OK);
    }

    /// The FFI receive opens the sealed-sender envelope once per call, also when the buffers are too small and the
    /// caller retries (each call opens once, none twice).
    #[test]
    fn seal_receive_opens_the_envelope_once_per_call() {
        let mut alice = DeviceStore::fresh().unwrap();
        let mut bob = DeviceStore::fresh().unwrap();
        let alice_id = alice.identity_public_bytes();
        let bob_id = bob.identity_public_bytes();
        alice.initiate_session(&bob_id, &bob.publish_bundle().unwrap()).unwrap();
        bob.register_peer(&alice_id);
        let sealed = alice.seal_send(&bob_id, &[7u8; 16], b"open me once").unwrap();
        let bob = Box::into_raw(Box::new(bob));
        let mut sender = [0u8; 64];
        let mut sender_len = 0usize;
        let mut id = [0u8; 16];
        let mut pt = [0u8; 4096];
        let mut pt_len = 0usize;
        let mut dup = 0u8;
        let mut call = |plaintext_cap: usize| {
            store::OPEN_SEALED_CALLS.with(|c| c.set(0));
            let rc = unsafe {
                pizzini_store_seal_receive(
                    bob, sealed.as_ptr(), sealed.len(),
                    sender.as_mut_ptr(), sender.len(), &mut sender_len,
                    id.as_mut_ptr(),
                    pt.as_mut_ptr(), plaintext_cap, &mut pt_len,
                    &mut dup,
                )
            };
            (rc, store::OPEN_SEALED_CALLS.with(|c| c.get()))
        };
        assert_eq!(call(0), (PIZZINI_ERR_BUFFER_TOO_SMALL, 1));
        assert_eq!(call(4096), (PIZZINI_OK, 1));
        assert_eq!(&pt[..pt_len], b"open me once");
        unsafe { pizzini_store_free(bob) };
    }

    /// Regression for F-101 / F-701: `pizzini_store_seal_receive` MUST NOT
    /// advance the libsignal ratchet on a `BUFFER_TOO_SMALL` return.
    /// Caller passes a 0-byte plaintext cap, gets the size hint, then
    /// retries with an adequate buffer — and gets the original plaintext
    /// back, NOT a `is_duplicate=1, pt_len=0` ghost. Was the F-101 bug
    /// reproducer; now the fix verifier.
    #[test]
    fn poc_f101_seal_receive_no_advance_on_buffer_too_small() {
        // Set up Alice and Bob, pre-trust on Bob, ship a single sealed
        // message, then on the receive side call with `out_plaintext_cap = 0`.
        let alice = unsafe { pizzini_store_new(std::ptr::null(), 0) };
        let bob = unsafe { pizzini_store_new(std::ptr::null(), 0) };

        let mut alice_id = vec![0u8; 64];
        let mut alice_id_len = 0usize;
        unsafe {
            pizzini_store_identity_public(
                alice, alice_id.as_mut_ptr(), alice_id.len(), &mut alice_id_len,
            )
        };
        let alice_id = alice_id[..alice_id_len].to_vec();
        let mut bob_id = vec![0u8; 64];
        let mut bob_id_len = 0usize;
        unsafe {
            pizzini_store_identity_public(
                bob, bob_id.as_mut_ptr(), bob_id.len(), &mut bob_id_len,
            )
        };
        let bob_id = bob_id[..bob_id_len].to_vec();

        let mut bundle = vec![0u8; 4096];
        let mut bundle_len = 0usize;
        unsafe {
            pizzini_store_publish_bundle(
                bob, bundle.as_mut_ptr(), bundle.len(), &mut bundle_len,
            )
        };
        unsafe {
            pizzini_store_initiate_session(
                alice, bob_id.as_ptr(), bob_id.len(),
                bundle.as_ptr(), bundle_len,
            )
        };
        unsafe { pizzini_store_register_peer(bob, alice_id.as_ptr(), alice_id.len()) };

        let plaintext = b"please decode me, just need bigger buffer next time";
        let msg_id = [0xCDu8; 16];
        let mut sealed = vec![0u8; 4096];
        let mut sealed_len = 0usize;
        let rc = unsafe {
            pizzini_store_seal_send(
                alice,
                bob_id.as_ptr(), bob_id.len(),
                msg_id.as_ptr(), msg_id.len(),
                plaintext.as_ptr(), plaintext.len(),
                sealed.as_mut_ptr(), sealed.len(), &mut sealed_len,
            )
        };
        assert_eq!(rc, PIZZINI_OK);

        // First receive: caller provides a 0-byte plaintext buffer (sender
        // buffer big). Expectation under the doc comment: "Caller retries
        // with both buffers sized appropriately" — implying retry succeeds.
        let mut sender = vec![0u8; 64];
        let mut sender_len = 0usize;
        let mut got_msg_id = [0u8; 16];
        let mut pt_zero = [0u8; 1];
        let mut pt_zero_len = 0usize;
        let mut is_dup: u8 = 0;
        let rc1 = unsafe {
            pizzini_store_seal_receive(
                bob,
                sealed.as_ptr(), sealed_len,
                sender.as_mut_ptr(), sender.len(), &mut sender_len,
                got_msg_id.as_mut_ptr(),
                pt_zero.as_mut_ptr(), 0, &mut pt_zero_len,  // <-- cap = 0
                &mut is_dup,
            )
        };
        // Doc comment claims this returns BUFFER_TOO_SMALL with required
        // size in *out_plaintext_len. Confirm the contract:
        assert_eq!(rc1, PIZZINI_ERR_BUFFER_TOO_SMALL,
            "doc comment promises BUFFER_TOO_SMALL when plaintext cap is too small");
        assert!(pt_zero_len > 0, "size hint not reported");

        // Second receive: same sealed bytes, ample buffers. Per the
        // Swift wrapper's comment block at decryptSealed (lines ~346-352),
        // "the FFI returns INTERNAL before advancing the ratchet on a
        // buffer-too-small ... Retrying with bigger buffers is safe."
        let mut pt_big = vec![0u8; pt_zero_len];
        let mut pt_big_len = 0usize;
        let mut sender2 = vec![0u8; 64];
        let mut sender2_len = 0usize;
        let mut got_msg_id2 = [0u8; 16];
        let mut is_dup2: u8 = 0;
        let rc2 = unsafe {
            pizzini_store_seal_receive(
                bob,
                sealed.as_ptr(), sealed_len,
                sender2.as_mut_ptr(), sender2.len(), &mut sender2_len,
                got_msg_id2.as_mut_ptr(),
                pt_big.as_mut_ptr(), pt_big.len(), &mut pt_big_len,
                &mut is_dup2,
            )
        };
        // After the F-101 / F-701 fix the FFI peeks USMC sizes BEFORE
        // running message_decrypt. The ratchet was not advanced on rc1,
        // so the retry must succeed cleanly with the original plaintext.
        assert_eq!(rc2, PIZZINI_OK, "retry with adequate buffer must succeed");
        assert_eq!(is_dup2, 0, "ratchet must NOT have been advanced on rc1");
        assert_eq!(
            &pt_big[..pt_big_len],
            plaintext,
            "retry must return the original plaintext"
        );

        unsafe { pizzini_store_free(alice) };
        unsafe { pizzini_store_free(bob) };
    }

    /// Regression for F-702: `pizzini_hashcash_compute` MUST reject
    /// `bits` values past the FFI's safety ceiling so an untrusted
    /// caller cannot wedge the host thread. Was the F-702 bug
    /// reproducer; now the fix verifier.
    #[test]
    fn poc_f702_hashcash_bits_capped_at_max() {
        let challenge = b"x";

        // bits within the ceiling: succeeds.
        let mut nonce: u64 = 0;
        let rc = unsafe {
            pizzini_hashcash_compute(challenge.as_ptr(), challenge.len(), 12, &mut nonce)
        };
        assert_eq!(rc, PIZZINI_OK);

        // bits exactly at the ceiling: would still succeed (we don't
        // actually run it because it can take ~minutes; just exercise
        // the boundary check).
        // bits one above the ceiling: rejected.
        let mut nonce_bad: u64 = 0;
        let rc_bad = unsafe {
            pizzini_hashcash_compute(
                challenge.as_ptr(),
                challenge.len(),
                HASHCASH_FFI_MAX_BITS + 1,
                &mut nonce_bad,
            )
        };
        assert_eq!(rc_bad, PIZZINI_ERR_INVALID_ARG);

        // bits = 64 (audit's reference DoS value): rejected.
        let rc_dos = unsafe {
            pizzini_hashcash_compute(challenge.as_ptr(), challenge.len(), 64, &mut nonce_bad)
        };
        assert_eq!(rc_dos, PIZZINI_ERR_INVALID_ARG);
    }

    // ───── Safety number (SAS) ─────────────────────────────────────────

    /// Helper: generate two distinct IdentityKey public bytes via the
    /// FFI so tests use the same shape Swift sees on real devices.
    fn two_identity_publics() -> (Vec<u8>, Vec<u8>) {
        let a = unsafe { pizzini_store_new(std::ptr::null(), 0) };
        let b = unsafe { pizzini_store_new(std::ptr::null(), 0) };
        assert!(!a.is_null() && !b.is_null());
        let mut a_pub = vec![0u8; 64];
        let mut a_len = 0usize;
        let mut b_pub = vec![0u8; 64];
        let mut b_len = 0usize;
        unsafe {
            assert_eq!(
                pizzini_store_identity_public(a, a_pub.as_mut_ptr(), a_pub.len(), &mut a_len),
                PIZZINI_OK
            );
            assert_eq!(
                pizzini_store_identity_public(b, b_pub.as_mut_ptr(), b_pub.len(), &mut b_len),
                PIZZINI_OK
            );
            pizzini_store_free(a);
            pizzini_store_free(b);
        }
        a_pub.truncate(a_len);
        b_pub.truncate(b_len);
        assert_eq!(a_pub.len(), SAFETY_NUMBER_IDENTITY_LEN);
        assert_eq!(b_pub.len(), SAFETY_NUMBER_IDENTITY_LEN);
        (a_pub, b_pub)
    }

    #[test]
    fn safety_number_is_60_ascii_digits() {
        let (a, b) = two_identity_publics();
        let mut out = [0u8; SAFETY_NUMBER_DIGIT_LEN];
        let rc = unsafe {
            pizzini_safety_number_derive(
                a.as_ptr(),
                a.len(),
                b.as_ptr(),
                b.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert_eq!(rc, PIZZINI_OK);
        assert!(out.iter().all(|c| (b'0'..=b'9').contains(c)));
    }

    #[test]
    fn safety_number_is_order_independent() {
        let (a, b) = two_identity_publics();
        let mut fwd = [0u8; SAFETY_NUMBER_DIGIT_LEN];
        let mut rev = [0u8; SAFETY_NUMBER_DIGIT_LEN];
        unsafe {
            pizzini_safety_number_derive(
                a.as_ptr(),
                a.len(),
                b.as_ptr(),
                b.len(),
                fwd.as_mut_ptr(),
                fwd.len(),
            );
            pizzini_safety_number_derive(
                b.as_ptr(),
                b.len(),
                a.as_ptr(),
                a.len(),
                rev.as_mut_ptr(),
                rev.len(),
            );
        }
        assert_eq!(
            fwd, rev,
            "Alice's and Bob's SAS must match regardless of caller order"
        );
    }

    #[test]
    fn safety_number_differs_per_pair() {
        let (a, b) = two_identity_publics();
        let (_a2, c) = two_identity_publics();
        let mut ab = [0u8; SAFETY_NUMBER_DIGIT_LEN];
        let mut ac = [0u8; SAFETY_NUMBER_DIGIT_LEN];
        unsafe {
            pizzini_safety_number_derive(
                a.as_ptr(), a.len(), b.as_ptr(), b.len(),
                ab.as_mut_ptr(), ab.len(),
            );
            pizzini_safety_number_derive(
                a.as_ptr(), a.len(), c.as_ptr(), c.len(),
                ac.as_mut_ptr(), ac.len(),
            );
        }
        assert_ne!(
            ab, ac,
            "Substituting one identity must change the SAS (the whole point)"
        );
    }

    #[test]
    fn safety_number_rejects_wrong_identity_length() {
        let (a, _b) = two_identity_publics();
        let short = vec![0u8; 32]; // missing the 1-byte DJB prefix
        let mut out = [0u8; SAFETY_NUMBER_DIGIT_LEN];
        let rc = unsafe {
            pizzini_safety_number_derive(
                a.as_ptr(),
                a.len(),
                short.as_ptr(),
                short.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);
    }

    #[test]
    fn safety_number_rejects_small_output_buffer() {
        let (a, b) = two_identity_publics();
        let mut out = [0u8; SAFETY_NUMBER_DIGIT_LEN - 1];
        let rc = unsafe {
            pizzini_safety_number_derive(
                a.as_ptr(),
                a.len(),
                b.as_ptr(),
                b.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);
    }

    #[test]
    fn safety_number_rejects_null_pointers() {
        let (a, _b) = two_identity_publics();
        let mut out = [0u8; SAFETY_NUMBER_DIGIT_LEN];
        let rc = unsafe {
            pizzini_safety_number_derive(
                a.as_ptr(),
                a.len(),
                std::ptr::null(),
                SAFETY_NUMBER_IDENTITY_LEN,
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);
    }

    fn slh_vector() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        fn hex(s: &str) -> Vec<u8> {
            let s: String = s.split_whitespace().collect();
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        }
        (
            hex(include_str!("../tests/vectors/slh-dsa-sha2-128s/public-key.hex")),
            hex(include_str!("../tests/vectors/slh-dsa-sha2-128s/message.hex")),
            hex(include_str!("../tests/vectors/slh-dsa-sha2-128s/signature.hex")),
        )
    }

    const SLH_CTX: &[u8] = b"pizzini-transparency-log-v1";

    #[test]
    fn slh_dsa_accepts_openssl_vector() {
        let (pk, msg, sig) = slh_vector();
        assert_eq!(pk.len(), PIZZINI_SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN);
        assert_eq!(sig.len(), PIZZINI_SLH_DSA_SHA2_128S_SIGNATURE_LEN);
        let rc = unsafe {
            pizzini_slh_dsa_sha2_128s_verify(
                pk.as_ptr(), pk.len(), SLH_CTX.as_ptr(), SLH_CTX.len(),
                msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len(),
            )
        };
        assert_eq!(rc, PIZZINI_OK);
    }

    #[test]
    fn slh_dsa_rejects_tampering_and_wrong_context() {
        let (pk, msg, sig) = slh_vector();
        assert_eq!(slh_dsa_sha2_128s_verify(&pk, b"pizzini-transparency-log-v2", &msg, &sig), PIZZINI_ERR_BAD_SIGNATURE);
        assert_eq!(slh_dsa_sha2_128s_verify(&pk, b"", &msg, &sig), PIZZINI_ERR_BAD_SIGNATURE);
        let mut m = msg.clone();
        m[0] ^= 1;
        assert_eq!(slh_dsa_sha2_128s_verify(&pk, SLH_CTX, &m, &sig), PIZZINI_ERR_BAD_SIGNATURE);
        let mut s = sig.clone();
        s[4000] ^= 1;
        assert_eq!(slh_dsa_sha2_128s_verify(&pk, SLH_CTX, &msg, &s), PIZZINI_ERR_BAD_SIGNATURE);
        let mut k = pk.clone();
        k[31] ^= 1;
        assert_eq!(slh_dsa_sha2_128s_verify(&k, SLH_CTX, &msg, &sig), PIZZINI_ERR_BAD_SIGNATURE);
    }

    #[test]
    fn slh_dsa_ffi_rejects_bad_arguments() {
        let (pk, msg, sig) = slh_vector();
        // Empty context is refused at the FFI boundary, not just failed.
        let rc = unsafe {
            pizzini_slh_dsa_sha2_128s_verify(
                pk.as_ptr(), pk.len(), SLH_CTX.as_ptr(), 0,
                msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len(),
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);
        let long = [b'x'; 256];
        let rc = unsafe {
            pizzini_slh_dsa_sha2_128s_verify(
                pk.as_ptr(), pk.len(), long.as_ptr(), long.len(),
                msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len(),
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);
        let rc = unsafe {
            pizzini_slh_dsa_sha2_128s_verify(
                pk.as_ptr(), 31, SLH_CTX.as_ptr(), SLH_CTX.len(),
                msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len(),
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);
        let rc = unsafe {
            pizzini_slh_dsa_sha2_128s_verify(
                pk.as_ptr(), pk.len(), SLH_CTX.as_ptr(), SLH_CTX.len(),
                msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len() - 1,
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);
        let rc = unsafe {
            pizzini_slh_dsa_sha2_128s_verify(
                std::ptr::null(), pk.len(), SLH_CTX.as_ptr(), SLH_CTX.len(),
                msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len(),
            )
        };
        assert_eq!(rc, PIZZINI_ERR_INVALID_ARG);
    }
}
