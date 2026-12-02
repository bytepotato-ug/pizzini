//! C ABI for the in-process Tor client.
//!
//! The functions are always compiled and always declared in the C header,
//! so the committed header is identical with and without the cargo
//! feature `arti`. Without the feature every call returns
//! `PIZZINI_ERR_UNSUPPORTED`. The implementation lives in `tor/` (feature
//! gated); nothing in that module carries `#[no_mangle]`.

use crate::{PIZZINI_ERR_BUFFER_TOO_SMALL, PIZZINI_ERR_INVALID_ARG, PIZZINI_OK};
// Only the Arti implementation can fail internally.
#[cfg(feature = "arti")]
use crate::PIZZINI_ERR_INTERNAL;

#[cfg(feature = "arti")]
mod imp {
    use super::*;
    use crate::tor;
    use std::path::Path;

    pub fn start(state: &str, cache: &str, socket: &str) -> i32 {
        match tor::start(Path::new(state), Path::new(cache), Path::new(socket)) {
            Ok(()) => PIZZINI_OK,
            Err(tor::StartError::InvalidArg) => PIZZINI_ERR_INVALID_ARG,
            Err(tor::StartError::Internal) => PIZZINI_ERR_INTERNAL,
        }
    }

    pub fn status() -> Option<(u8, bool, bool, &'static str)> {
        let s = tor::status();
        Some((s.percent, s.ready, s.blocked, s.label))
    }

    pub fn retire() -> i32 {
        match tor::retire_circuits() {
            Ok(()) => PIZZINI_OK,
            Err(tor::StartError::InvalidArg) => PIZZINI_ERR_INVALID_ARG,
            Err(tor::StartError::Internal) => PIZZINI_ERR_INTERNAL,
        }
    }

    pub fn stop() -> i32 {
        tor::stop();
        PIZZINI_OK
    }
}

#[cfg(not(feature = "arti"))]
mod imp {
    pub fn start(_: &str, _: &str, _: &str) -> i32 {
        crate::PIZZINI_ERR_UNSUPPORTED
    }
    pub fn status() -> Option<(u8, bool, bool, &'static str)> {
        None
    }
    pub fn retire() -> i32 {
        crate::PIZZINI_ERR_UNSUPPORTED
    }
    pub fn stop() -> i32 {
        crate::PIZZINI_ERR_UNSUPPORTED
    }
}

/// Reads a UTF-8 string passed as (pointer, length). No NUL terminator
/// is needed or assumed.
///
/// # Safety
/// `ptr` must be null or point to `len` readable bytes.
unsafe fn utf8_arg<'a>(ptr: *const u8, len: usize) -> Option<&'a str> {
    if ptr.is_null() || len == 0 {
        return None;
    }
    // SAFETY: the caller asserted (ptr, len) describe a readable slice.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes).ok()
}

/// Starts the in-process Tor client (Arti) and its SOCKS5 server on a Unix
/// domain socket. Idempotent: calling it while running returns
/// `PIZZINI_OK` and changes nothing. Returns once the client exists and
/// the socket is bound; bootstrap continues in the background (poll
/// `pizzini_tor_status`).
///
/// All three strings are UTF-8 (pointer, length), no NUL needed.
/// `socks_socket_path` must be shorter than 104 bytes (Darwin
/// `sockaddr_un`); a longer path returns `PIZZINI_ERR_INVALID_ARG`. The
/// socket is created with mode 0600 inside a 0700 directory.
///
/// Returns `PIZZINI_ERR_UNSUPPORTED` if the library was built without
/// the `arti` feature.
///
/// # Safety
/// Each `(ptr, len)` pair must be null or point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_tor_start(
    state_dir: *const u8,
    state_dir_len: usize,
    cache_dir: *const u8,
    cache_dir_len: usize,
    socks_socket_path: *const u8,
    socks_socket_path_len: usize,
) -> i32 {
    // SAFETY: forwarded from this function's own contract.
    let (state, cache, socket) = unsafe {
        (
            utf8_arg(state_dir, state_dir_len),
            utf8_arg(cache_dir, cache_dir_len),
            utf8_arg(socks_socket_path, socks_socket_path_len),
        )
    };
    match (state, cache, socket) {
        (Some(s), Some(c), Some(p)) => imp::start(s, c, p),
        _ => PIZZINI_ERR_INVALID_ARG,
    }
}

/// Writes the current bootstrap status.
///
/// * `out_percent`: 0 to 100, exactly 100 once `out_ready` is true.
/// * `out_ready`: the client can carry traffic.
/// * `out_blocked`: Arti reports it is stuck (offline, filtered, clock
///   skew) or bootstrap failed.
/// * `out_label`: a short ASCII phase tag (`starting`, `conn`,
///   `loading_status`, `done`, `blocked`, `failed`), not NUL terminated;
///   `*out_label_len` receives its length. If `out_label_cap` is too
///   small the call returns `PIZZINI_ERR_BUFFER_TOO_SMALL` with the
///   required length in `*out_label_len`; the other outputs are still
///   written.
///
/// When Tor is not running the status is 0, not ready, `starting`.
///
/// # Safety
/// All pointers must be non-null; `out_label` must point to
/// `out_label_cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn pizzini_tor_status(
    out_percent: *mut u8,
    out_ready: *mut bool,
    out_blocked: *mut bool,
    out_label: *mut u8,
    out_label_cap: usize,
    out_label_len: *mut usize,
) -> i32 {
    if out_percent.is_null()
        || out_ready.is_null()
        || out_blocked.is_null()
        || out_label.is_null()
        || out_label_len.is_null()
    {
        return PIZZINI_ERR_INVALID_ARG;
    }
    let Some((percent, ready, blocked, label)) = imp::status() else {
        return crate::PIZZINI_ERR_UNSUPPORTED;
    };
    // SAFETY: the caller asserted these point to valid, writable values.
    unsafe {
        *out_percent = percent;
        *out_ready = ready;
        *out_blocked = blocked;
        *out_label_len = label.len();
    }
    if label.len() > out_label_cap {
        return PIZZINI_ERR_BUFFER_TOO_SMALL;
    }
    // SAFETY: label.len() <= out_label_cap and the caller asserted
    // out_label points to out_label_cap writable bytes.
    unsafe { std::ptr::copy_nonoverlapping(label.as_ptr(), out_label, label.len()) };
    PIZZINI_OK
}

/// Retires the circuits new streams would use (network change, recovery
/// after the app was suspended). Existing streams are not touched; the
/// caller drops and redials its own connections. Returns
/// `PIZZINI_ERR_INVALID_ARG` if Tor is not running.
#[no_mangle]
pub extern "C" fn pizzini_tor_retire_circuits() -> i32 {
    imp::retire()
}

/// Stops the Tor client, closes the SOCKS socket and removes its file.
/// Blocks until the runtime is gone (a few hundred milliseconds), so call
/// it off the main thread. Idempotent. A later `pizzini_tor_start` starts
/// a fresh client from the same state directory.
#[no_mangle]
pub extern "C" fn pizzini_tor_stop() -> i32 {
    imp::stop()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_rejects_null_and_empty() {
        // SAFETY: null pointers with zero length are explicitly allowed.
        unsafe {
            assert_eq!(
                pizzini_tor_start(std::ptr::null(), 0, std::ptr::null(), 0, std::ptr::null(), 0),
                PIZZINI_ERR_INVALID_ARG
            );
            let a = b"/tmp/x";
            assert_eq!(
                pizzini_tor_start(a.as_ptr(), a.len(), a.as_ptr(), a.len(), std::ptr::null(), 0),
                PIZZINI_ERR_INVALID_ARG
            );
            // Not UTF-8.
            let bad = [0xffu8, 0xfe];
            assert_eq!(
                pizzini_tor_start(bad.as_ptr(), 2, a.as_ptr(), a.len(), a.as_ptr(), a.len()),
                PIZZINI_ERR_INVALID_ARG
            );
        }
    }

    #[test]
    fn status_rejects_null_pointers() {
        let mut pct = 0u8;
        let mut ready = false;
        let mut blocked = false;
        let mut len = 0usize;
        let mut buf = [0u8; 16];
        // SAFETY: valid pointers except the one deliberately null.
        unsafe {
            assert_eq!(
                pizzini_tor_status(
                    &mut pct, &mut ready, &mut blocked, std::ptr::null_mut(), 16, &mut len
                ),
                PIZZINI_ERR_INVALID_ARG
            );
            let _ = &mut buf;
        }
    }

    #[cfg(not(feature = "arti"))]
    #[test]
    fn stubs_report_unsupported_without_feature() {
        assert_eq!(pizzini_tor_stop(), crate::PIZZINI_ERR_UNSUPPORTED);
        assert_eq!(pizzini_tor_retire_circuits(), crate::PIZZINI_ERR_UNSUPPORTED);
        let a = b"/tmp/x";
        // SAFETY: valid (ptr, len) pairs.
        let rc = unsafe {
            pizzini_tor_start(a.as_ptr(), a.len(), a.as_ptr(), a.len(), a.as_ptr(), a.len())
        };
        assert_eq!(rc, crate::PIZZINI_ERR_UNSUPPORTED);
    }

    #[cfg(feature = "arti")]
    #[test]
    fn status_when_idle_and_label_buffer_checks() {
        // Not started in this test binary's other tests (they never call
        // the real start), so the snapshot is the idle one.
        let mut pct = 9u8;
        let mut ready = true;
        let mut blocked = true;
        let mut len = 0usize;
        let mut buf = [0u8; 16];
        // SAFETY: valid pointers and capacities.
        unsafe {
            let rc = pizzini_tor_status(
                &mut pct, &mut ready, &mut blocked, buf.as_mut_ptr(), buf.len(), &mut len,
            );
            assert_eq!(rc, PIZZINI_OK);
            assert_eq!((pct, ready, blocked), (0, false, false));
            assert_eq!(&buf[..len], b"starting");
            let rc = pizzini_tor_status(
                &mut pct, &mut ready, &mut blocked, buf.as_mut_ptr(), 2, &mut len,
            );
            assert_eq!(rc, PIZZINI_ERR_BUFFER_TOO_SMALL);
            assert_eq!(len, 8);
        }
    }
}
