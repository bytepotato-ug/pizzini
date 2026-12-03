//! Where a snapshot stream is read from: the plaintext chunks of a backup file, of an in memory test stream, or of the spool a
//! transfer fills (`Snapshot.swift`: `SnapshotChunkSource`, `MemoryChunkSource`, `EncryptedChunkSpool`).

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::TryRngCore;
use zeroize::Zeroizing;

use super::error::SnapshotError;
use super::file::chunk_nonce;
use super::PutBe;

/// One pass over the plaintext chunks of a stream.
pub trait ChunkIter: Send {
    /// The next plaintext chunk, or `None` at the end. Fails on any authentication, ordering or length violation of the
    /// carrier underneath.
    fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, SnapshotError>;
}

/// Something that can be read from the start more than once: a backup file, or the encrypted spool of a transfer.
/// Verification (pass 1) and application (pass 2) each take one iterator.
pub trait ChunkSource: Send + Sync {
    fn make_iterator(&self) -> Result<Box<dyn ChunkIter>, SnapshotError>;
}

/// In memory source, for tests and small streams.
pub struct MemoryChunkSource {
    chunks: Arc<Vec<Vec<u8>>>,
}

impl MemoryChunkSource {
    pub fn new(chunks: Vec<Vec<u8>>) -> Self {
        Self { chunks: Arc::new(chunks) }
    }

    /// Cut a whole stream into 64 KiB chunks.
    pub fn from_stream(stream: &[u8]) -> Self {
        Self::new(stream.chunks(super::CHUNK_SIZE).map(<[u8]>::to_vec).collect())
    }
}

struct MemoryIter {
    chunks: Arc<Vec<Vec<u8>>>,
    next: usize,
}

impl ChunkIter for MemoryIter {
    fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, SnapshotError> {
        let out = self.chunks.get(self.next).cloned();
        if out.is_some() {
            self.next += 1;
        }
        Ok(out)
    }
}

impl ChunkSource for MemoryChunkSource {
    fn make_iterator(&self) -> Result<Box<dyn ChunkIter>, SnapshotError> {
        Ok(Box::new(MemoryIter { chunks: self.chunks.clone(), next: 0 }))
    }
}

struct SpoolState {
    file: Option<File>,
    count: u32,
    plaintext_length: u64,
}

/// Temporary storage for a stream that arrives once (the transfer). Every chunk is sealed with a random key that only lives
/// in memory, so the received snapshot never touches the disk in the clear; the file is removed by [`destroy`](Self::destroy)
/// and when the spool is dropped.
pub struct EncryptedChunkSpool {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    state: Mutex<SpoolState>,
}

impl EncryptedChunkSpool {
    /// Create the spool file in `directory` (the platform's cache or temp directory, excluded from backups).
    pub fn new(directory: &Path) -> Result<Self, SnapshotError> {
        let mut name = [0u8; 16];
        rand::rngs::OsRng.try_fill_bytes(&mut name).expect("the system random source must work");
        let path = directory.join(format!("pizzini-spool-{}", super::to_hex(&name)));
        let file = File::options().write(true).create_new(true).open(&path).map_err(|_| SnapshotError::Storage("spool".into()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.try_fill_bytes(&mut *key).expect("the system random source must work");
        Ok(Self { path, key, state: Mutex::new(SpoolState { file: Some(file), count: 0, plaintext_length: 0 }) })
    }

    pub fn append(&self, chunk: &[u8]) -> Result<(), SnapshotError> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let SpoolState { file, count, plaintext_length } = &mut *st;
        let Some(file) = file.as_mut() else { return Err(SnapshotError::Storage("spool closed".into())) };
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*self.key));
        let sealed = cipher
            .encrypt(Nonce::from_slice(&chunk_nonce(*count)), chunk)
            .map_err(|_| SnapshotError::Storage("spool seal".into()))?;
        let mut rec = Vec::with_capacity(4 + sealed.len());
        rec.put_u32(sealed.len() as u32);
        rec.extend_from_slice(&sealed);
        file.write_all(&rec).map_err(|_| SnapshotError::Storage("spool write".into()))?;
        *count += 1;
        *plaintext_length += chunk.len() as u64;
        Ok(())
    }

    pub fn count(&self) -> u32 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).count
    }

    pub fn plaintext_length(&self) -> u64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).plaintext_length
    }

    /// Path of the spool file (tests check that it holds no plaintext).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Close and remove the file. Safe to call repeatedly.
    pub fn destroy(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.file = None;
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for EncryptedChunkSpool {
    fn drop(&mut self) {
        self.destroy();
    }
}

struct SpoolIter {
    file: Option<File>,
    key: Zeroizing<[u8; 32]>,
    count: u32,
    index: u32,
}

impl ChunkIter for SpoolIter {
    fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, SnapshotError> {
        if self.index >= self.count {
            return Ok(None);
        }
        let truncated = || SnapshotError::Storage("spool truncated".into());
        let file = self.file.as_mut().ok_or_else(truncated)?;
        let mut len_bytes = [0u8; 4];
        file.read_exact(&mut len_bytes).map_err(|_| truncated())?;
        let len = u32::from_be_bytes(len_bytes) as usize;
        if len <= 16 || len > super::CHUNK_SIZE + 16 {
            return Err(truncated());
        }
        let mut rec = vec![0u8; len];
        file.read_exact(&mut rec).map_err(|_| truncated())?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*self.key));
        let plain = cipher
            .decrypt(Nonce::from_slice(&chunk_nonce(self.index)), rec.as_slice())
            .map_err(|_| SnapshotError::Storage("spool damaged".into()))?;
        self.index += 1;
        Ok(Some(plain))
    }
}

impl ChunkSource for EncryptedChunkSpool {
    fn make_iterator(&self) -> Result<Box<dyn ChunkIter>, SnapshotError> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = &st.file {
            let _ = f.sync_all();
        }
        let file = File::open(&self.path).ok();
        Ok(Box::new(SpoolIter { file, key: self.key.clone(), count: st.count, index: 0 }))
    }
}
