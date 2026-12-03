//! Encrypted backup, snapshot and phone to phone transfer (docs/ANDROID.md stage 4, docs/PROTOCOL.md 21).
//!
//! The Swift code in `pizzini/pizzini/Backup/` is the specification; `tests/vectors/backup_*.json` holds the exact bytes it
//! writes and `tests/backup_vectors.rs` replays them. Everything here is pure Rust over `std::io` and small traits the
//! platform implements: no sockets, no Bonjour or NSD, no QR rendering, no Keychain or Keystore.
//!
//! | Module | What it holds |
//! |---|---|
//! | [`recovery`] | the 128 bit recovery key, its 8 x 4 Crockford base32 form and the tolerant parser |
//! | [`file`] | the backup file: header, Argon2id set key, HKDF file key, ChaCha20-Poly1305 per 64 KiB chunk, writer and reader |
//! | [`snapshot`] | the snapshot stream: table rules, export plan and producer, verification (pass 1), import (pass 2) |
//! | [`spool`] | chunk sources: in memory, a backup file, the encrypted spool of a transfer |
//! | [`transfer`] | the Noise NKpsk0 channel, frames, QR payload, the byte protocol, both state machines |
//!
//! What the platform provides: a [`snapshot::SnapshotSource`] and [`snapshot::SnapshotTarget`] (the `pizzini-storage` crate
//! implements both for its SQLCipher `Store`), [`snapshot::AttachmentSource`] and [`snapshot::AttachmentSink`] (a directory,
//! see [`snapshot::FsAttachments`]), and for a transfer a [`transfer::Transport`].

pub mod error;
pub mod file;
pub mod recovery;
pub mod restore;
pub mod snapshot;
pub mod spool;
pub mod transfer;

pub use error::{BackupError, SnapshotError, TransferError};

/// Plaintext chunk size of a snapshot stream, of a backup file record and of a transfer CHUNK frame (PROTOCOL 21.1).
pub const CHUNK_SIZE: usize = 64 * 1024;

/// Hard ceiling of a snapshot stream and of a backup's plaintext: 16 GiB.
pub const MAXIMUM_TOTAL_LENGTH: u64 = 16 * 1024 * 1024 * 1024;

/// Big endian writer helpers.
pub(crate) trait PutBe {
    fn put_u16(&mut self, v: u16);
    fn put_u32(&mut self, v: u32);
    fn put_u64(&mut self, v: u64);
}

impl PutBe for Vec<u8> {
    fn put_u16(&mut self, v: u16) {
        self.extend_from_slice(&v.to_be_bytes());
    }
    fn put_u32(&mut self, v: u32) {
        self.extend_from_slice(&v.to_be_bytes());
    }
    fn put_u64(&mut self, v: u64) {
        self.extend_from_slice(&v.to_be_bytes());
    }
}

/// Bounds checked big endian reader over a byte slice. Every failure is `None`.
pub(crate) struct ByteReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    pub(crate) fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.remaining() {
            return None;
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Some(out)
    }
    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    pub(crate) fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_be_bytes(b.try_into().unwrap()))
    }
    pub(crate) fn u64(&mut self) -> Option<u64> {
        self.take(8).map(|b| u64::from_be_bytes(b.try_into().unwrap()))
    }
}

/// Lower case hex, for tests and diagnostics.
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

/// Inverse of [`to_hex`]; `None` for odd length or a non hex digit.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let b = s.as_bytes();
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    b.chunks(2).map(|p| Some(nib(p[0])? << 4 | nib(p[1])?)).collect()
}
