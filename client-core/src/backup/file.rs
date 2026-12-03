//! The encrypted backup file (`BackupFile.swift`, PROTOCOL 21.2).
//!
//! ```text
//! header, 112 bytes, big endian
//!   [8] "PIZZBKUP"   u16 version = 1   u16 flags = 0
//!   u32 argon2id memory KiB   u32 iterations   u32 parallelism
//!   [32] set_salt   [32] file_salt
//!   u32 chunk_size = 65536   u32 chunk_count   u64 total_plaintext_length   u64 created_at_ms
//! records, chunk_count times
//!   u32 ciphertext_length (= plaintext length + 16)   ChaCha20-Poly1305 ciphertext || 16 byte tag
//! ```
//!
//! `set_key = Argon2id(recovery_key[16], set_salt, params)`, `file_key = HKDF-SHA-256(set_key, salt = file_salt,
//! info = "pizzini.backup.v1.file-key")`. Chunk `i`: nonce = `00 00 00 00 || u64_be(i)`, associated data = the 112 header bytes
//! `|| u32_be(i) || u32_be(chunk_count)`. A removed tail, reordered or swapped chunks, chunks of another file and any header
//! change fail authentication.
//!
//! The writer streams over any [`std::io::Write`], the reader is a [`ChunkSource`] over anything that can be opened for
//! reading more than once (verification and import are two passes).

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand::TryRngCore;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use super::error::{BackupError, SnapshotError};
use super::recovery::RecoveryKey;
use super::spool::{ChunkIter, ChunkSource};
use super::{ByteReader, PutBe, CHUNK_SIZE, MAXIMUM_TOTAL_LENGTH};

pub const MAGIC: &[u8; 8] = b"PIZZBKUP";
pub const VERSION: u16 = 1;
pub const HEADER_LENGTH: usize = 112;
pub const SALT_LENGTH: usize = 32;
pub const TAG_LENGTH: usize = 16;

/// Argon2id parameters of a backup (`Argon2id.Params`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

/// Parameters used for new backups: 128 MiB, 4 iterations. The database key uses 64 MiB and 3.
pub const PRODUCTION_PARAMS: Argon2Params = Argon2Params { memory_kib: 128 * 1024, iterations: 4, parallelism: 1 };
/// The floor a reader accepts: the database key's parameters.
pub const MINIMUM_PARAMS: Argon2Params = Argon2Params { memory_kib: 64 * 1024, iterations: 3, parallelism: 1 };
pub const MAXIMUM_MEMORY_KIB: u32 = 256 * 1024;

/// The 32 byte set key. Wiped on drop. The app keeps this (not the recovery key) so a later backup needs no typing.
#[derive(Clone)]
pub struct SetKey(Zeroizing<[u8; 32]>);

impl SetKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        SetKey(Zeroizing::new(bytes))
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    /// `Argon2id(recovery_key, set_salt, params)`. Runs the full KDF: 128 MiB and 4 passes for a new backup.
    pub fn derive(recovery_key: &RecoveryKey, set_salt: &[u8; SALT_LENGTH], params: Argon2Params) -> Result<SetKey, BackupError> {
        let p = Params::new(params.memory_kib, params.iterations, params.parallelism, Some(32))
            .map_err(|_| BackupError::UnacceptableKdfParameters)?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
        let mut out = Zeroizing::new([0u8; 32]);
        argon
            .hash_password_into(recovery_key.bytes(), set_salt, &mut *out)
            .map_err(|_| BackupError::UnacceptableKdfParameters)?;
        Ok(SetKey(out))
    }
}

impl std::fmt::Debug for SetKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SetKey(..)")
    }
}

/// `file_key = HKDF-SHA-256(ikm = set_key, salt = file_salt, info = "pizzini.backup.v1.file-key", 32)`.
pub fn file_key(set_key: &SetKey, file_salt: &[u8; SALT_LENGTH]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(file_salt), set_key.as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(b"pizzini.backup.v1.file-key", &mut *out).expect("32 bytes is a valid HKDF output length");
    out
}

/// Nonce of chunk `index`: four zero bytes, then the index as a big endian u64 (`BackupCrypto.nonce`).
pub fn chunk_nonce(index: u32) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&u64::from(index).to_be_bytes());
    n
}

fn associated_data(header: &[u8], index: u32, count: u32) -> Vec<u8> {
    let mut ad = header.to_vec();
    ad.put_u32(index);
    ad.put_u32(count);
    ad
}

/// Seal one chunk: ciphertext followed by the 16 byte tag.
pub fn seal_chunk(chunk: &[u8], index: u32, count: u32, header: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let ad = associated_data(header, index, count);
    cipher
        .encrypt(Nonce::from_slice(&chunk_nonce(index)), Payload { msg: chunk, aad: &ad })
        .expect("sealing into a vector cannot fail")
}

/// Open one record (`ciphertext || tag`). `None` when it does not authenticate.
pub fn open_chunk(record: &[u8], index: u32, count: u32, header: &[u8], key: &[u8; 32]) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let ad = associated_data(header, index, count);
    cipher.decrypt(Nonce::from_slice(&chunk_nonce(index)), Payload { msg: record, aad: &ad }).ok()
}

/// The 112 byte header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupHeader {
    pub params: Argon2Params,
    pub set_salt: [u8; SALT_LENGTH],
    pub file_salt: [u8; SALT_LENGTH],
    pub chunk_count: u32,
    pub total_plaintext_length: u64,
    pub created_at_ms: u64,
}

impl BackupHeader {
    pub fn encode(&self) -> Vec<u8> {
        let mut d = Vec::with_capacity(HEADER_LENGTH);
        d.extend_from_slice(MAGIC);
        d.put_u16(VERSION);
        d.put_u16(0);
        d.put_u32(self.params.memory_kib);
        d.put_u32(self.params.iterations);
        d.put_u32(self.params.parallelism);
        d.extend_from_slice(&self.set_salt);
        d.extend_from_slice(&self.file_salt);
        d.put_u32(CHUNK_SIZE as u32);
        d.put_u32(self.chunk_count);
        d.put_u64(self.total_plaintext_length);
        d.put_u64(self.created_at_ms);
        debug_assert_eq!(d.len(), HEADER_LENGTH);
        d
    }

    pub fn decode(bytes: &[u8]) -> Result<BackupHeader, BackupError> {
        if bytes.len() != HEADER_LENGTH || &bytes[..8] != MAGIC {
            return Err(BackupError::NotABackup);
        }
        let mut r = ByteReader::new(bytes);
        let bad = || BackupError::MalformedHeader;
        r.take(8).ok_or_else(bad)?;
        let version = r.u16().ok_or_else(bad)?;
        if version != VERSION {
            return Err(BackupError::UnsupportedVersion(version));
        }
        if r.u16().ok_or_else(bad)? != 0 {
            return Err(BackupError::UnsupportedVersion(version));
        }
        let params = Argon2Params {
            memory_kib: r.u32().ok_or_else(bad)?,
            iterations: r.u32().ok_or_else(bad)?,
            parallelism: r.u32().ok_or_else(bad)?,
        };
        let set_salt: [u8; 32] = r.take(SALT_LENGTH).ok_or_else(bad)?.try_into().unwrap();
        let file_salt: [u8; 32] = r.take(SALT_LENGTH).ok_or_else(bad)?.try_into().unwrap();
        if r.u32().ok_or_else(bad)? != CHUNK_SIZE as u32 {
            return Err(BackupError::MalformedHeader);
        }
        let chunk_count = r.u32().ok_or_else(bad)?;
        let total_plaintext_length = r.u64().ok_or_else(bad)?;
        let created_at_ms = r.u64().ok_or_else(bad)?;
        let header = BackupHeader { params, set_salt, file_salt, chunk_count, total_plaintext_length, created_at_ms };
        header.validate_shape()?;
        Ok(header)
    }

    /// Length and parameter sanity, applied before any key derivation: weak parameters are refused (a downgrade would make
    /// the recovery key cheaper to attack), absurd ones too (a memory bomb).
    pub fn validate_shape(&self) -> Result<(), BackupError> {
        let p = self.params;
        if p.memory_kib < MINIMUM_PARAMS.memory_kib
            || p.iterations < MINIMUM_PARAMS.iterations
            || p.parallelism < 1
            || p.memory_kib > MAXIMUM_MEMORY_KIB
            || p.iterations > 10
            || p.parallelism > 4
        {
            return Err(BackupError::UnacceptableKdfParameters);
        }
        if self.total_plaintext_length < 1 || self.total_plaintext_length > MAXIMUM_TOTAL_LENGTH {
            return Err(BackupError::MalformedHeader);
        }
        let expected = self.total_plaintext_length.div_ceil(CHUNK_SIZE as u64);
        if u64::from(self.chunk_count) != expected {
            return Err(BackupError::MalformedHeader);
        }
        Ok(())
    }
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rngs::OsRng.try_fill_bytes(&mut b).expect("the system random source must work");
    b
}

/// A fresh random `set_salt`, to be kept with the set key for all backups made under one recovery key.
pub fn random_set_salt() -> [u8; SALT_LENGTH] {
    random_bytes()
}

// ---------------------------------------------------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------------------------------------------------

/// Streams a backup file. The total plaintext length is needed up front (it is in the authenticated header); the snapshot
/// plan provides it (`SnapshotPlan::total_length`).
pub struct BackupFileWriter<W: Write> {
    out: W,
    header_bytes: Vec<u8>,
    file_key: Zeroizing<[u8; 32]>,
    count: u32,
    total_length: u64,
    written: u32,
    written_length: u64,
}

impl<W: Write> BackupFileWriter<W> {
    /// `file_salt` is random unless given; giving it exists for the golden vectors only.
    pub fn new(
        mut out: W,
        set_key: &SetKey,
        set_salt: [u8; SALT_LENGTH],
        params: Argon2Params,
        total_plaintext_length: u64,
        created_at_ms: u64,
        file_salt: Option<[u8; SALT_LENGTH]>,
    ) -> Result<Self, BackupError> {
        let file_salt = file_salt.unwrap_or_else(random_bytes::<SALT_LENGTH>);
        let chunks = total_plaintext_length.div_ceil(CHUNK_SIZE as u64);
        let header = BackupHeader {
            params,
            set_salt,
            file_salt,
            chunk_count: u32::try_from(chunks).map_err(|_| BackupError::MalformedHeader)?,
            total_plaintext_length,
            created_at_ms,
        };
        header.validate_shape()?;
        let header_bytes = header.encode();
        out.write_all(&header_bytes)?;
        Ok(Self {
            out,
            file_key: file_key(set_key, &header.file_salt),
            header_bytes,
            count: header.chunk_count,
            total_length: total_plaintext_length,
            written: 0,
            written_length: 0,
        })
    }

    /// Append the next plaintext chunk: exactly 64 KiB, except the last, which is 1 to 64 KiB.
    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), BackupError> {
        if self.written >= self.count {
            return Err(BackupError::WriterMisuse);
        }
        let is_last = self.written == self.count - 1;
        if !(chunk.len() == CHUNK_SIZE || (is_last && !chunk.is_empty() && chunk.len() <= CHUNK_SIZE)) {
            return Err(BackupError::ChunkLengthMismatch { index: self.written });
        }
        let sealed = seal_chunk(chunk, self.written, self.count, &self.header_bytes, &self.file_key);
        let mut record = Vec::with_capacity(4 + sealed.len());
        record.put_u32(sealed.len() as u32);
        record.extend_from_slice(&sealed);
        self.out.write_all(&record)?;
        self.written += 1;
        self.written_length += chunk.len() as u64;
        Ok(())
    }

    /// Check that everything promised was written, flush and give the sink back.
    pub fn finish(mut self) -> Result<W, BackupError> {
        if self.written != self.count || self.written_length != self.total_length {
            return Err(BackupError::WriterMisuse);
        }
        self.out.flush()?;
        Ok(self.out)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------------------------------------------------

/// Something that can be opened for reading from the start, more than once.
pub trait ReadOpener: Send + Sync {
    fn open(&self) -> std::io::Result<Box<dyn Read + Send>>;
}

impl ReadOpener for PathBuf {
    fn open(&self) -> std::io::Result<Box<dyn Read + Send>> {
        Ok(Box::new(std::fs::File::open(self)?))
    }
}

impl ReadOpener for Arc<Vec<u8>> {
    fn open(&self) -> std::io::Result<Box<dyn Read + Send>> {
        Ok(Box::new(std::io::Cursor::new(Vec::clone(self))))
    }
}

/// Read exactly `buf.len()` bytes; the number actually read (less only at the end of the input).
fn read_full(r: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Reads a backup file back, chunk by chunk, verifying everything. The set key comes from the recovery key
/// ([`BackupFileReader::open_with_recovery_key`], runs Argon2id) or from a key the app already holds
/// ([`BackupFileReader::open_with_set_key`]).
pub struct BackupFileReader {
    opener: Arc<dyn ReadOpener>,
    header: BackupHeader,
    header_bytes: Vec<u8>,
    file_key: Option<Zeroizing<[u8; 32]>>,
}

impl BackupFileReader {
    pub fn new(opener: Arc<dyn ReadOpener>) -> Result<Self, BackupError> {
        let mut r = opener.open()?;
        let mut head = vec![0u8; HEADER_LENGTH];
        if read_full(&mut *r, &mut head)? != HEADER_LENGTH {
            return Err(BackupError::NotABackup);
        }
        let header = BackupHeader::decode(&head)?;
        Ok(Self { opener, header, header_bytes: head, file_key: None })
    }

    pub fn from_path(path: impl Into<PathBuf>) -> Result<Self, BackupError> {
        Self::new(Arc::new(path.into()))
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, BackupError> {
        Self::new(Arc::new(Arc::new(bytes)))
    }

    pub fn header(&self) -> &BackupHeader {
        &self.header
    }

    /// Derive the keys from the recovery key. Costs one Argon2id run.
    pub fn open_with_recovery_key(&mut self, key: &RecoveryKey) -> Result<(), BackupError> {
        let set_key = SetKey::derive(key, &self.header.set_salt, self.header.params)?;
        self.open_with_set_key(&set_key);
        Ok(())
    }

    pub fn open_with_set_key(&mut self, set_key: &SetKey) {
        self.file_key = Some(file_key(set_key, &self.header.file_salt));
    }

    /// Open and iterate: for callers that read once.
    pub fn chunks(&self) -> Result<Box<dyn ChunkIter>, SnapshotError> {
        self.make_iter()
    }

    fn make_iter(&self) -> Result<Box<dyn ChunkIter>, SnapshotError> {
        let key = self.file_key.as_ref().ok_or(BackupError::WriterMisuse)?;
        let mut r = self.opener.open().map_err(BackupError::from)?;
        let mut skip = vec![0u8; HEADER_LENGTH];
        if read_full(&mut *r, &mut skip).map_err(BackupError::from)? != HEADER_LENGTH {
            return Err(BackupError::Truncated.into());
        }
        Ok(Box::new(FileChunks {
            reader: r,
            header: self.header.clone(),
            header_bytes: self.header_bytes.clone(),
            key: key.clone(),
            index: 0,
            total: 0,
        }))
    }
}

impl ChunkSource for BackupFileReader {
    fn make_iterator(&self) -> Result<Box<dyn ChunkIter>, SnapshotError> {
        self.make_iter()
    }
}

struct FileChunks {
    reader: Box<dyn Read + Send>,
    header: BackupHeader,
    header_bytes: Vec<u8>,
    key: Zeroizing<[u8; 32]>,
    index: u32,
    total: u64,
}

impl ChunkIter for FileChunks {
    fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, SnapshotError> {
        let index = self.index;
        if index == self.header.chunk_count {
            // The last record is done: nothing may follow, and the sizes must add up.
            let mut one = [0u8; 1];
            if read_full(&mut *self.reader, &mut one).map_err(BackupError::from)? != 0 {
                return Err(BackupError::TrailingData.into());
            }
            if self.total != self.header.total_plaintext_length {
                return Err(BackupError::ChunkLengthMismatch { index }.into());
            }
            return Ok(None);
        }
        let mut len_bytes = [0u8; 4];
        if read_full(&mut *self.reader, &mut len_bytes).map_err(BackupError::from)? != 4 {
            return Err(BackupError::Truncated.into());
        }
        let len = u32::from_be_bytes(len_bytes) as usize;
        if len <= TAG_LENGTH || len > CHUNK_SIZE + TAG_LENGTH {
            return Err(BackupError::ChunkLengthMismatch { index }.into());
        }
        let mut record = vec![0u8; len];
        if read_full(&mut *self.reader, &mut record).map_err(BackupError::from)? != len {
            return Err(BackupError::Truncated.into());
        }
        let plain = match open_chunk(&record, index, self.header.chunk_count, &self.header_bytes, &self.key) {
            Some(p) => p,
            None if index == 0 => return Err(BackupError::WrongKeyOrDamaged.into()),
            None => return Err(BackupError::ChunkAuthenticationFailed { index }.into()),
        };
        let is_last = index == self.header.chunk_count - 1;
        if !(plain.len() == CHUNK_SIZE || (is_last && !plain.is_empty())) {
            return Err(BackupError::ChunkLengthMismatch { index }.into());
        }
        self.index += 1;
        self.total += plain.len() as u64;
        Ok(Some(plain))
    }
}

impl Drop for FileChunks {
    fn drop(&mut self) {
        self.header_bytes.zeroize();
    }
}
