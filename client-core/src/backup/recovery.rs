//! The 128 bit recovery key of the encrypted backup (`RecoveryKey.swift`, PROTOCOL 21.2).
//!
//! Shown once as 8 groups of 4 Crockford base32 characters, never stored: the app keeps only the set key derived from it.
//! 20 bytes (the 16 key bytes plus 4 check bytes, the first four of SHA-256("pizzini.recovery-key.v1" || key)) are written as
//! 32 characters. Input is case insensitive, ignores spaces and hyphens, reads `O` as `0` and `I`, `L` as `1`.

use rand::TryRngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub const BYTE_COUNT: usize = 16;
pub const GROUP_COUNT: usize = 8;
pub const GROUP_LENGTH: usize = 4;
pub const CHECK_LENGTH: usize = 4;
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CHECK_TAG: &[u8] = b"pizzini.recovery-key.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    WrongLength,
    InvalidCharacter,
    CheckMismatch,
}

/// A recovery key. The bytes are wiped when the value is dropped.
#[derive(Clone)]
pub struct RecoveryKey {
    bytes: [u8; BYTE_COUNT],
}

/// Compared in constant time.
impl PartialEq for RecoveryKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes.ct_eq(&other.bytes).into()
    }
}

impl Eq for RecoveryKey {}

impl Drop for RecoveryKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryKey(..)")
    }
}

fn check_for(key: &[u8; BYTE_COUNT]) -> [u8; CHECK_LENGTH] {
    let mut h = Sha256::new();
    h.update(CHECK_TAG);
    h.update(key);
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

impl RecoveryKey {
    pub fn from_bytes(bytes: [u8; BYTE_COUNT]) -> Self {
        Self { bytes }
    }

    /// A fresh key from the operating system's random source.
    pub fn generate() -> Self {
        let mut raw = [0u8; BYTE_COUNT];
        rand::rngs::OsRng.try_fill_bytes(&mut raw).expect("the system random source must work");
        Self { bytes: raw }
    }

    pub fn bytes(&self) -> &[u8; BYTE_COUNT] {
        &self.bytes
    }

    /// The 8 display groups, for example `["7K2M", "Q9XD", ...]`.
    pub fn groups(&self) -> Vec<String> {
        let mut payload = Zeroizing::new(Vec::with_capacity(BYTE_COUNT + CHECK_LENGTH));
        payload.extend_from_slice(&self.bytes);
        payload.extend_from_slice(&check_for(&self.bytes));
        let mut acc: u32 = 0;
        let mut bits = 0u32;
        let mut chars = Zeroizing::new(Vec::<u8>::with_capacity(GROUP_COUNT * GROUP_LENGTH));
        for byte in payload.iter() {
            acc = (acc << 8) | u32::from(*byte);
            bits += 8;
            while bits >= 5 {
                chars.push(ALPHABET[((acc >> (bits - 5)) & 31) as usize]);
                bits -= 5;
            }
            acc &= (1 << bits) - 1;
        }
        debug_assert!(bits == 0 && chars.len() == GROUP_COUNT * GROUP_LENGTH);
        chars.chunks(GROUP_LENGTH).map(|c| String::from_utf8(c.to_vec()).unwrap()).collect()
    }

    /// The key as shown to the user: groups separated by spaces.
    pub fn display_string(&self) -> String {
        self.groups().join(" ")
    }

    /// Parse user input. Lenient about case, separators and look alike characters, strict about length and the check value.
    pub fn parse(text: &str) -> Result<RecoveryKey, ParseError> {
        // Sized up front where the input is sane, so that growing leaves no copies behind.
        let mut values = Zeroizing::new(Vec::<u8>::with_capacity(text.len()));
        let upper = Zeroizing::new(text.to_uppercase());
        for c in upper.chars() {
            if c == ' ' || c == '-' || c == '\n' || c == '\t' {
                continue;
            }
            let c = match c {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            };
            let pos = if c.is_ascii() { ALPHABET.iter().position(|a| *a == c as u8) } else { None };
            match pos {
                Some(v) => values.push(v as u8),
                None => return Err(ParseError::InvalidCharacter),
            }
        }
        if values.len() != GROUP_COUNT * GROUP_LENGTH {
            return Err(ParseError::WrongLength);
        }
        let mut acc: u32 = 0;
        let mut bits = 0u32;
        let mut out = Zeroizing::new(Vec::<u8>::with_capacity(BYTE_COUNT + CHECK_LENGTH));
        for &v in values.iter() {
            acc = (acc << 5) | u32::from(v);
            bits += 5;
            if bits >= 8 {
                out.push(((acc >> (bits - 8)) & 0xFF) as u8);
                bits -= 8;
                acc &= (1 << bits) - 1;
            }
        }
        if out.len() != BYTE_COUNT + CHECK_LENGTH {
            return Err(ParseError::WrongLength);
        }
        let mut key = [0u8; BYTE_COUNT];
        key.copy_from_slice(&out[..BYTE_COUNT]);
        if out[BYTE_COUNT..] != check_for(&key) {
            key.zeroize();
            return Err(ParseError::CheckMismatch);
        }
        Ok(RecoveryKey { bytes: key })
    }

    /// Pick `count` distinct group positions (0 based, ascending) the user must type back before backups are enabled.
    pub fn confirmation_positions(count: usize) -> Vec<usize> {
        use rand::Rng;
        let mut positions = std::collections::BTreeSet::new();
        while positions.len() < count.min(GROUP_COUNT) {
            positions.insert(rand::rng().random_range(0..GROUP_COUNT));
        }
        positions.into_iter().collect()
    }

    /// True if `input` is group `index` of this key (same leniency as `parse`, except that only spaces and hyphens are ignored).
    pub fn confirms_group(&self, index: usize, input: &str) -> bool {
        if index >= GROUP_COUNT {
            return false;
        }
        let mut normalized = String::new();
        for c in input.to_uppercase().chars() {
            if c == ' ' || c == '-' {
                continue;
            }
            normalized.push(match c {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            });
        }
        normalized == self.groups()[index]
    }
}
