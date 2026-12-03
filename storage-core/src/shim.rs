//! The four cryptographic primitives the SQLCipher CommonCrypto provider asks for, for targets that have no
//! CommonCrypto (Android, Linux) and for host tests of that path (feature `cc-shim`).
//!
//! The C side is `third_party/libsqlite3-sys/shim/pizzini_cc_shim.c`: it answers the CommonCrypto calls of the
//! provider code that is inside the vendored amalgamation (the same code the iOS app runs) by calling this table.
//! Nothing here chooses a parameter: SQLCipher decides the algorithm, the key size, the salt and the iteration
//! count; these functions only compute HMAC, PBKDF2 and AES-256-CBC (no padding) and fill random bytes.
//! The known answer tests at the bottom pin each of them against published vectors, and the integration tests
//! open databases that the iOS app wrote with the real CommonCrypto.

#![cfg(any(feature = "cc-shim", not(target_vendor = "apple")))]

use std::num::NonZeroU32;
use std::os::raw::c_int;
use std::sync::Once;

use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use ring::{hmac, pbkdf2, rand::SecureRandom};

// Values of CCHmacAlgorithm in the shim header.
const ALG_SHA1: c_int = 0;
const ALG_SHA256: c_int = 2;
const ALG_SHA512: c_int = 4;

#[repr(C)]
struct Ops {
    random: unsafe extern "C" fn(buf: *mut u8, len: usize) -> c_int,
    hmac: unsafe extern "C" fn(
        alg: c_int,
        key: *const u8,
        key_len: usize,
        m1: *const u8,
        n1: usize,
        m2: *const u8,
        n2: usize,
        out: *mut u8,
    ) -> c_int,
    pbkdf2: unsafe extern "C" fn(
        alg: c_int,
        pass: *const u8,
        pass_len: usize,
        salt: *const u8,
        salt_len: usize,
        rounds: u32,
        out: *mut u8,
        out_len: usize,
    ) -> c_int,
    aes256_cbc: unsafe extern "C" fn(
        encrypt: c_int,
        key: *const u8,
        iv: *const u8,
        input: *const u8,
        len: usize,
        out: *mut u8,
    ) -> c_int,
}

extern "C" {
    fn pizzini_cc_shim_install(ops: *const Ops) -> c_int;
}

/// A slice from a C pointer that may be null when the length is 0.
///
/// # Safety
/// `ptr` must be valid for `len` bytes when `len > 0`.
unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 || ptr.is_null() {
        &[]
    } else {
        // SAFETY: the caller guarantees `len` readable bytes.
        unsafe { std::slice::from_raw_parts(ptr, len) }
    }
}

unsafe extern "C" fn op_random(buf: *mut u8, len: usize) -> c_int {
    if len == 0 {
        return 0;
    }
    // SAFETY: SQLCipher passes a buffer of `len` writable bytes.
    let out = unsafe { std::slice::from_raw_parts_mut(buf, len) };
    match ring::rand::SystemRandom::new().fill(out) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

fn hmac_alg(alg: c_int) -> Option<hmac::Algorithm> {
    match alg {
        ALG_SHA1 => Some(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY),
        ALG_SHA256 => Some(hmac::HMAC_SHA256),
        ALG_SHA512 => Some(hmac::HMAC_SHA512),
        _ => None,
    }
}

/// HMAC over `m1 || m2`.
pub(crate) fn hmac_two(alg: c_int, key: &[u8], m1: &[u8], m2: &[u8]) -> Option<Vec<u8>> {
    let k = hmac::Key::new(hmac_alg(alg)?, key);
    let mut ctx = hmac::Context::with_key(&k);
    ctx.update(m1);
    ctx.update(m2);
    Some(ctx.sign().as_ref().to_vec())
}

pub(crate) fn pbkdf2_derive(alg: c_int, pass: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) -> bool {
    let algorithm = match alg {
        ALG_SHA1 => pbkdf2::PBKDF2_HMAC_SHA1,
        ALG_SHA256 => pbkdf2::PBKDF2_HMAC_SHA256,
        ALG_SHA512 => pbkdf2::PBKDF2_HMAC_SHA512,
        _ => return false,
    };
    let Some(rounds) = NonZeroU32::new(rounds) else { return false };
    pbkdf2::derive(algorithm, rounds, salt, pass, out);
    true
}

pub(crate) fn aes256_cbc(encrypt: bool, key: &[u8; 32], iv: &[u8; 16], input: &[u8], out: &mut [u8]) -> bool {
    if input.len() % 16 != 0 || out.len() < input.len() {
        return false;
    }
    let out = &mut out[..input.len()];
    if encrypt {
        cbc::Encryptor::<aes::Aes256>::new(key.into(), iv.into()).encrypt_padded_b2b::<NoPadding>(input, out).is_ok()
    } else {
        cbc::Decryptor::<aes::Aes256>::new(key.into(), iv.into()).decrypt_padded_b2b::<NoPadding>(input, out).is_ok()
    }
}

unsafe extern "C" fn op_hmac(
    alg: c_int,
    key: *const u8,
    key_len: usize,
    m1: *const u8,
    n1: usize,
    m2: *const u8,
    n2: usize,
    out: *mut u8,
) -> c_int {
    // SAFETY: the shim passes the pointers SQLCipher gave it, valid for the lengths.
    let (key, m1, m2) = unsafe { (bytes(key, key_len), bytes(m1, n1), bytes(m2, n2)) };
    match hmac_two(alg, key, m1, m2) {
        Some(mac) => {
            // SAFETY: SQLCipher's output buffer is the digest size of the algorithm.
            unsafe { std::ptr::copy_nonoverlapping(mac.as_ptr(), out, mac.len()) };
            0
        }
        None => -1,
    }
}

unsafe extern "C" fn op_pbkdf2(
    alg: c_int,
    pass: *const u8,
    pass_len: usize,
    salt: *const u8,
    salt_len: usize,
    rounds: u32,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    if out_len == 0 {
        return -1;
    }
    // SAFETY: as above.
    let (pass, salt, out) =
        unsafe { (bytes(pass, pass_len), bytes(salt, salt_len), std::slice::from_raw_parts_mut(out, out_len)) };
    if pbkdf2_derive(alg, pass, salt, rounds, out) {
        0
    } else {
        -1
    }
}

unsafe extern "C" fn op_aes256_cbc(
    encrypt: c_int,
    key: *const u8,
    iv: *const u8,
    input: *const u8,
    len: usize,
    out: *mut u8,
) -> c_int {
    if len == 0 {
        return 0;
    }
    // SAFETY: the key is 32 bytes and the IV 16 (checked by the shim on creation), the buffers `len` bytes.
    let (key, iv, input, out) = unsafe {
        (
            &*(key as *const [u8; 32]),
            &*(iv as *const [u8; 16]),
            bytes(input, len),
            std::slice::from_raw_parts_mut(out, len),
        )
    };
    if aes256_cbc(encrypt != 0, key, iv, input, out) {
        0
    } else {
        -1
    }
}

/// Install the table once per process. Must happen before the first keyed database is opened.
pub(crate) fn install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let ops = Ops { random: op_random, hmac: op_hmac, pbkdf2: op_pbkdf2, aes256_cbc: op_aes256_cbc };
        // SAFETY: `ops` is copied by the C side.
        let rc = unsafe { pizzini_cc_shim_install(&ops) };
        assert_eq!(rc, 0, "the CommonCrypto stand-in refused its function table");
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn pbkdf2_rfc6070_sha1() {
        // RFC 6070, test 1 and 2 ("password", "salt").
        let mut out = [0u8; 20];
        assert!(pbkdf2_derive(ALG_SHA1, b"password", b"salt", 1, &mut out));
        assert_eq!(out.to_vec(), unhex("0c60c80f961f0e71f3a9b524af6012062fe037a6"));
        assert!(pbkdf2_derive(ALG_SHA1, b"password", b"salt", 2, &mut out));
        assert_eq!(out.to_vec(), unhex("ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"));
    }

    #[test]
    fn pbkdf2_sha512_known_answer() {
        // PBKDF2-HMAC-SHA512("password", "salt", 1, 64), the widely published vector.
        let mut out = [0u8; 64];
        assert!(pbkdf2_derive(ALG_SHA512, b"password", b"salt", 1, &mut out));
        assert_eq!(
            out.to_vec(),
            unhex(
                "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"
            )
        );
    }

    #[test]
    fn hmac_rfc4231_case2() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?", split in two parts.
        let mac256 = hmac_two(ALG_SHA256, b"Jefe", b"what do ya want ", b"for nothing?").unwrap();
        assert_eq!(mac256, unhex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
        let mac512 = hmac_two(ALG_SHA512, b"Jefe", b"what do ya want for nothing?", b"").unwrap();
        assert_eq!(
            mac512,
            unhex("164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737")
        );
        // RFC 2202 test case 2 for SHA-1.
        let mac1 = hmac_two(ALG_SHA1, b"Jefe", b"what do ya want for nothing?", b"").unwrap();
        assert_eq!(mac1, unhex("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"));
    }

    #[test]
    fn aes256_cbc_nist_sp800_38a() {
        // NIST SP 800-38A F.2.5 (CBC-AES256.Encrypt), first two blocks.
        let key: [u8; 32] = unhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4").try_into().unwrap();
        let iv: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let pt = unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let ct = unhex("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d");
        let mut out = vec![0u8; 32];
        assert!(aes256_cbc(true, &key, &iv, &pt, &mut out));
        assert_eq!(out, ct);
        let mut back = vec![0u8; 32];
        assert!(aes256_cbc(false, &key, &iv, &ct, &mut back));
        assert_eq!(back, pt);
        // A length that is not a multiple of the block size is refused, never padded.
        assert!(!aes256_cbc(true, &key, &iv, &pt[..17], &mut out));
    }
}
