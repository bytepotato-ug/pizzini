//! First contact hashcash for BUNDLE_REQUEST (PROTOCOL 8.1).
//!
//! ```text
//! hour      = floor(unix_time_seconds / 3600)
//! challenge = BLAKE3("pizzini.hashcash.bundle.v1" || u16_be(len(to_id)) || to_id || u64_be(hour))
//! proof     = nonce with >= 22 leading zero bits in BLAKE3(challenge || u64_be(nonce))
//! ```
//!
//! The prover is `pizzini_crypto_core::hashcash_compute`, the same code the
//! Swift app reaches through the C ABI. The relay accepts the current and the
//! previous hour of its own clock, so the hour is read right before the
//! computation, inside the worker (ChatStore.requestBundleWithHashcash does
//! the same, so a long suspension cannot leave a stale hour behind).

use std::time::{SystemTime, UNIX_EPOCH};

use crate::wire::WireError;

/// `HASHCASH_CHALLENGE_TAG` of the relay.
pub const HASHCASH_CHALLENGE_TAG: &[u8] = b"pizzini.hashcash.bundle.v1";
/// Difficulty the relay enforces (`HASHCASH_BITS`).
pub const HASHCASH_BITS: u32 = pizzini_crypto_core::HASHCASH_DEFAULT_BITS;

/// The 32 byte challenge for a request to `to_id` in hour bucket `hour`.
pub fn hashcash_challenge(to_id: &[u8], hour: u64) -> Result<[u8; 32], WireError> {
    let len = u16::try_from(to_id.len()).map_err(|_| WireError::TooLong("peer id"))?;
    let mut h = blake3::Hasher::new();
    h.update(HASHCASH_CHALLENGE_TAG);
    h.update(&len.to_be_bytes());
    h.update(to_id);
    h.update(&hour.to_be_bytes());
    Ok(*h.finalize().as_bytes())
}

/// Hour bucket of the local clock (0 for a clock before 1970).
pub fn current_hour() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() / 3600).unwrap_or(0)
}

/// Compute the nonce for the current hour. Blocks the calling thread for about
/// a second on a phone (4 million BLAKE3 hashes on average); `bundle_nonce`
/// runs it off the async executor.
pub fn bundle_nonce_blocking(to_id: &[u8], bits: u32) -> Result<(u64, u64), WireError> {
    let hour = current_hour();
    let challenge = hashcash_challenge(to_id, hour)?;
    Ok((hour, pizzini_crypto_core::hashcash_compute(&challenge, bits)))
}

/// `bundle_nonce_blocking` on tokio's blocking pool. Returns the nonce.
pub async fn bundle_nonce(to_id: Vec<u8>, bits: u32) -> Result<u64, WireError> {
    tokio::task::spawn_blocking(move || bundle_nonce_blocking(&to_id, bits).map(|(_, n)| n))
        .await
        .unwrap_or(Err(WireError::BadLength("hashcash worker")))
}

/// Does `nonce` prove work for `to_id` in `hour`? (The relay's check, for tests.)
pub fn verify(to_id: &[u8], hour: u64, nonce: u64, bits: u32) -> bool {
    match hashcash_challenge(to_id, hour) {
        Ok(c) => pizzini_crypto_core::hashcash_verify(&c, nonce, bits),
        Err(_) => false,
    }
}
