//! Encrypted backup, snapshot and phone to phone transfer through UniFFI (docs/ANDROID.md stage 4, PROTOCOL 21).
//!
//! One implementation for Android and iOS: the client core (`pizzini_client_core::backup`) does the cryptography, the file format,
//! the snapshot rules and both transfer state machines; the host provides only what is platform business.
//!
//! * [`PizziniRecoveryKey`]: the 128 bit key, shown as 8 groups of 4 characters, typed back tolerantly.
//! * [`backup_write`], [`PizziniBackupReader`]: a backup file written from, and restored into, a [`PizziniStorage`]. Files go through
//!   paths (the host copies to and from a Storage Access Framework document itself).
//! * [`snapshot_export_plan`], [`PizziniSnapshotImporter`]: the snapshot stream chunk by chunk, for hosts that carry it themselves.
//! * [`PizziniOldPhoneTransfer`], [`PizziniNewPhoneTransfer`]: the two sides of a transfer. The host supplies a [`TransferTransport`]
//!   (a socket found through NSD or Bonjour) and a host object with the platform steps (go offline, wipe, go online, show the
//!   phase). Every method of a host object is called from a worker thread and may block; it returns `Result` so an exception on
//!   the foreign side is an ordinary failure instead of a panic.
//! * [`post_import_run`]: the work towards the contacts after an import (a fresh chain for each, or a session refresh for each).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use pizzini_client_core::backup::error::{BackupError, SnapshotError, TransferError};
use pizzini_client_core::backup::file::{
    self as bfile, Argon2Params, BackupFileReader, BackupFileWriter, SetKey, MINIMUM_PARAMS, PRODUCTION_PARAMS,
};
use pizzini_client_core::backup::recovery::{ParseError, RecoveryKey};
use pizzini_client_core::backup::restore::{run_post_import_task, PostImportTask};
use pizzini_client_core::backup::snapshot::{
    self, is_valid_attachment_path, ApplyOptions, AttachmentSink, AttachmentSource, FsAttachmentSink, FsAttachmentSource, Override,
    Provisioning, SnapshotKind, SnapshotPlan, SnapshotProducer, SnapshotSummary, Value,
};
use pizzini_client_core::backup::spool::{ChunkSource, EncryptedChunkSpool};
use pizzini_client_core::backup::transfer::flows::{
    NewPhase, NewPhoneFlow, NewPhonePlatform, OldPhase, OldPhoneFlow, OldPhonePlatform, TransferFailure, TransferTiming,
};
use pizzini_client_core::backup::transfer::source::source_label;
use pizzini_client_core::backup::transfer::{BoxFut, TransferQrPayload, Transport};
use pizzini_client_core::devices::linking::{LinkPhase, LinkPlatform, LinkProvisioning, LinkSendFlow};
use pizzini_client_core::messenger::PreparedLinking;

use crate::messaging::PizziniMessenger;
use crate::storage::PizziniStorage;

// ───── Errors ──────────────────────────────────────────────────────────

/// What can go wrong in a backup, a snapshot import or a transfer. Mirrors `BackupError`, `SnapshotError` and `TransferError` of the
/// client core; none of them carries key material.
#[derive(Debug, uniffi::Error)]
pub enum PizziniBackupError {
    InvalidArgument { reason: String },
    NotABackup,
    UnsupportedVersion { version: u16 },
    MalformedHeader,
    UnacceptableKdfParameters,
    /// Chunk 0 did not authenticate: almost always the wrong recovery key, otherwise a damaged file.
    WrongKeyOrDamaged,
    ChunkAuthenticationFailed { index: u32 },
    Truncated,
    TrailingData,
    ChunkLengthMismatch { index: u32 },
    WriterMisuse,
    NotASnapshot,
    NewerThanApp { snapshot: u32, app: u32 },
    Malformed { what: String },
    HashMismatch,
    NotEmptyInstall,
    SourceChanged,
    TooLarge,
    ChunkOrderViolation,
    NotEnoughSpace,
    /// The backup predates device keys: restoring renews the list key. Nothing was restored; ask the user.
    ListKeyWouldBeRenewed,
    Storage { reason: String },
    Io { reason: String },
    /// A transfer error that has no case of its own here (`what` is its name).
    Transfer { what: String },
    Internal,
}

impl std::fmt::Display for PizziniBackupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for PizziniBackupError {}

impl From<BackupError> for PizziniBackupError {
    fn from(e: BackupError) -> Self {
        match e {
            BackupError::NotABackup => Self::NotABackup,
            BackupError::UnsupportedVersion(version) => Self::UnsupportedVersion { version },
            BackupError::MalformedHeader => Self::MalformedHeader,
            BackupError::UnacceptableKdfParameters => Self::UnacceptableKdfParameters,
            BackupError::WrongKeyOrDamaged => Self::WrongKeyOrDamaged,
            BackupError::ChunkAuthenticationFailed { index } => Self::ChunkAuthenticationFailed { index },
            BackupError::Truncated => Self::Truncated,
            BackupError::TrailingData => Self::TrailingData,
            BackupError::ChunkLengthMismatch { index } => Self::ChunkLengthMismatch { index },
            BackupError::WriterMisuse => Self::WriterMisuse,
            BackupError::Io(reason) => Self::Io { reason },
        }
    }
}

impl From<SnapshotError> for PizziniBackupError {
    fn from(e: SnapshotError) -> Self {
        match e {
            SnapshotError::NotASnapshot => Self::NotASnapshot,
            SnapshotError::NewerThanApp { snapshot, app } => Self::NewerThanApp { snapshot, app },
            SnapshotError::Malformed(what) => Self::Malformed { what },
            SnapshotError::HashMismatch => Self::HashMismatch,
            SnapshotError::NotEmptyInstall => Self::NotEmptyInstall,
            SnapshotError::SourceChanged => Self::SourceChanged,
            SnapshotError::TooLarge => Self::TooLarge,
            SnapshotError::ChunkOrderViolation => Self::ChunkOrderViolation,
            SnapshotError::Storage(reason) => Self::Storage { reason },
            SnapshotError::NotEnoughSpace => Self::NotEnoughSpace,
            SnapshotError::ListKeyWouldBeRenewed => Self::ListKeyWouldBeRenewed,
            SnapshotError::Backup(b) => b.into(),
        }
    }
}

impl From<TransferError> for PizziniBackupError {
    fn from(e: TransferError) -> Self {
        match e {
            TransferError::Snapshot(s) => s.into(),
            TransferError::HashMismatch => Self::HashMismatch,
            TransferError::NotEnoughSpace => Self::NotEnoughSpace,
            other => Self::Transfer { what: format!("{other:?}") },
        }
    }
}

fn invalid(reason: &str) -> PizziniBackupError {
    PizziniBackupError::InvalidArgument { reason: reason.to_string() }
}

/// What a host object returns when it could not do a step. An exception on the foreign side is converted to this instead of a panic
/// (with `panic = "abort"` a panic in the callback shim would end the process).
#[derive(Debug, uniffi::Error)]
pub enum HostError {
    Failed,
    /// The connection is closed (a transport) or the peer service was not found (a connect).
    Closed,
}

impl std::fmt::Display for HostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for HostError {}

impl From<uniffi::UnexpectedUniFFICallbackError> for HostError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        HostError::Failed
    }
}

// ───── The runtime the flows run on ────────────────────────────────────

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("pizzini-backup")
            .enable_time()
            .build()
            .expect("the backup runtime")
    })
}

// ───── Recovery key ────────────────────────────────────────────────────

/// The 128 bit recovery key of the encrypted backup. Shown once; never stored (the app keeps the set key derived from it).
#[derive(uniffi::Object)]
pub struct PizziniRecoveryKey {
    key: RecoveryKey,
}

#[uniffi::export]
impl PizziniRecoveryKey {
    #[uniffi::constructor]
    pub fn generate() -> Arc<Self> {
        Arc::new(Self { key: RecoveryKey::generate() })
    }

    /// Parse what a person typed: any case, spaces or hyphens between the groups, `O` for `0`, `I` or `L` for `1`.
    #[uniffi::constructor]
    pub fn parse(text: String) -> Result<Arc<Self>, PizziniBackupError> {
        match RecoveryKey::parse(&text) {
            Ok(key) => Ok(Arc::new(Self { key })),
            Err(ParseError::WrongLength) => Err(invalid("wrongLength")),
            Err(ParseError::InvalidCharacter) => Err(invalid("invalidCharacter")),
            Err(ParseError::CheckMismatch) => Err(invalid("checkMismatch")),
        }
    }

    #[uniffi::constructor]
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Arc<Self>, PizziniBackupError> {
        let b: [u8; 16] = bytes.try_into().map_err(|_| invalid("a recovery key is 16 bytes"))?;
        Ok(Arc::new(Self { key: RecoveryKey::from_bytes(b) }))
    }

    /// The 8 display groups.
    pub fn groups(&self) -> Vec<String> {
        self.key.groups()
    }

    /// The groups separated by spaces.
    pub fn display_string(&self) -> String {
        self.key.display_string()
    }

    /// True if `input` is group `index` (0 based) of this key.
    pub fn confirms_group(&self, index: u32, input: String) -> bool {
        self.key.confirms_group(index as usize, &input)
    }

    /// `Argon2id(recovery key, set_salt)`: the 32 byte set key a phone keeps (wrapped by the Keystore) so later backups need no
    /// typing. Costs about a second on a phone with the production parameters.
    pub fn derive_set_key(&self, set_salt: Vec<u8>, params: BackupParamsRecord) -> Result<Vec<u8>, PizziniBackupError> {
        let salt: [u8; 32] = set_salt.try_into().map_err(|_| invalid("the set salt is 32 bytes"))?;
        let key = SetKey::derive(&self.key, &salt, params.into())?;
        Ok(key.as_bytes().to_vec())
    }
}

/// Three distinct group positions (0 based, ascending) the user types back before backups are enabled.
#[uniffi::export]
pub fn recovery_confirmation_positions(count: u32) -> Vec<u32> {
    RecoveryKey::confirmation_positions(count as usize).into_iter().map(|p| p as u32).collect()
}

/// A fresh random set salt, kept with the set key for all backups made under one recovery key.
#[uniffi::export]
pub fn backup_new_set_salt() -> Vec<u8> {
    bfile::random_set_salt().to_vec()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct BackupParamsRecord {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl From<BackupParamsRecord> for Argon2Params {
    fn from(p: BackupParamsRecord) -> Self {
        Argon2Params { memory_kib: p.memory_kib, iterations: p.iterations, parallelism: p.parallelism }
    }
}

impl From<Argon2Params> for BackupParamsRecord {
    fn from(p: Argon2Params) -> Self {
        BackupParamsRecord { memory_kib: p.memory_kib, iterations: p.iterations, parallelism: p.parallelism }
    }
}

/// Parameters of a new backup: 128 MiB, 4 iterations.
#[uniffi::export]
pub fn backup_production_params() -> BackupParamsRecord {
    PRODUCTION_PARAMS.into()
}

/// The weakest parameters a reader accepts (64 MiB, 3 iterations): for tests.
#[uniffi::export]
pub fn backup_minimum_params() -> BackupParamsRecord {
    MINIMUM_PARAMS.into()
}

// ───── Snapshot records ────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SnapshotKindRecord {
    Transfer,
    Backup,
    LinkedDevice,
}

impl From<SnapshotKind> for SnapshotKindRecord {
    fn from(k: SnapshotKind) -> Self {
        match k {
            SnapshotKind::Transfer => Self::Transfer,
            SnapshotKind::Backup => Self::Backup,
            SnapshotKind::LinkedDevice => Self::LinkedDevice,
        }
    }
}

impl From<SnapshotKindRecord> for SnapshotKind {
    fn from(k: SnapshotKindRecord) -> Self {
        match k {
            SnapshotKindRecord::Transfer => SnapshotKind::Transfer,
            SnapshotKindRecord::Backup => SnapshotKind::Backup,
            SnapshotKindRecord::LinkedDevice => SnapshotKind::LinkedDevice,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SnapshotSummaryRecord {
    pub kind: SnapshotKindRecord,
    pub schema_version: u32,
    pub created_at_ms: u64,
    pub total_length: u64,
    pub chunk_count: u64,
    /// SHA-256 the trailer carries.
    pub hash: Vec<u8>,
}

impl From<SnapshotSummary> for SnapshotSummaryRecord {
    fn from(s: SnapshotSummary) -> Self {
        Self {
            kind: s.kind.into(),
            schema_version: s.schema_version,
            created_at_ms: s.created_at_ms,
            total_length: s.total_length,
            chunk_count: s.chunk_count as u64,
            hash: s.hash.to_vec(),
        }
    }
}

fn apply_options(accept_new_list_key: bool, now_ms: u64) -> ApplyOptions {
    ApplyOptions { now_ms: now_ms as i64, accept_new_list_key }
}

fn attachment_dirs(attachments_dir: &str, staging_dir: &str) -> Result<FsAttachmentSink, PizziniBackupError> {
    std::fs::create_dir_all(staging_dir).map_err(|e| PizziniBackupError::Io { reason: e.kind().to_string() })?;
    std::fs::create_dir_all(attachments_dir).map_err(|e| PizziniBackupError::Io { reason: e.kind().to_string() })?;
    Ok(FsAttachmentSink::new(attachments_dir, staging_dir))
}

// ───── Snapshot export and import ──────────────────────────────────────

/// A prepared snapshot export. `next_chunk` yields the stream in chunks of exactly 64 KiB (the last one shorter).
#[derive(uniffi::Object)]
pub struct PizziniSnapshotExport {
    plan: SnapshotPlan,
    producer: Mutex<SnapshotProducer>,
}

#[uniffi::export]
impl PizziniSnapshotExport {
    pub fn kind(&self) -> SnapshotKindRecord {
        self.plan.kind().into()
    }
    pub fn total_length(&self) -> u64 {
        self.plan.total_length()
    }
    pub fn chunk_count(&self) -> u32 {
        self.plan.chunk_count()
    }
    /// The next chunk, `None` after the last.
    pub fn next_chunk(&self) -> Result<Option<Vec<u8>>, PizziniBackupError> {
        Ok(self.producer.lock().map_err(|_| PizziniBackupError::Internal)?.next_chunk()?)
    }
    /// The SHA-256 the trailer carries; available once the last chunk was returned.
    pub fn hash(&self) -> Option<Vec<u8>> {
        self.producer.lock().ok().and_then(|p| p.hash()).map(|h| h.to_vec())
    }
}

/// Read the database (one transaction) and stat the attachment files under `attachments_dir`.
#[uniffi::export]
pub fn snapshot_export_plan(
    storage: Arc<PizziniStorage>,
    attachments_dir: String,
    kind: SnapshotKindRecord,
    now_ms: u64,
) -> Result<Arc<PizziniSnapshotExport>, PizziniBackupError> {
    let files: Arc<dyn AttachmentSource> = Arc::new(FsAttachmentSource::new(attachments_dir));
    let plan = storage.store.export_snapshot_plan(&*files, kind.into(), now_ms, None)?;
    let producer = plan.producer(files);
    Ok(Arc::new(PizziniSnapshotExport { plan, producer: Mutex::new(producer) }))
}

/// Receives a snapshot stream chunk by chunk into an encrypted spool (sealed under a key that only lives in memory), verifies
/// it (pass 1) and imports it into an empty store (pass 2).
#[derive(uniffi::Object)]
pub struct PizziniSnapshotImporter {
    spool: EncryptedChunkSpool,
}

#[uniffi::export]
impl PizziniSnapshotImporter {
    /// `spool_dir`: a cache directory excluded from the platform's backups.
    #[uniffi::constructor]
    pub fn new(spool_dir: String) -> Result<Arc<Self>, PizziniBackupError> {
        std::fs::create_dir_all(&spool_dir).map_err(|e| PizziniBackupError::Io { reason: e.kind().to_string() })?;
        Ok(Arc::new(Self { spool: EncryptedChunkSpool::new(Path::new(&spool_dir))? }))
    }

    pub fn push_chunk(&self, chunk: Vec<u8>) -> Result<(), PizziniBackupError> {
        Ok(self.spool.append(&chunk)?)
    }

    pub fn verify(&self) -> Result<SnapshotSummaryRecord, PizziniBackupError> {
        Ok(snapshot::verify(&self.spool)?.into())
    }

    /// Pass 2. `staging_dir` is a directory on the same volume as `attachments_dir`.
    pub fn apply(
        &self,
        storage: Arc<PizziniStorage>,
        attachments_dir: String,
        staging_dir: String,
        accept_new_list_key: bool,
        now_ms: u64,
    ) -> Result<SnapshotSummaryRecord, PizziniBackupError> {
        let summary = snapshot::verify(&self.spool)?;
        let mut sink = attachment_dirs(&attachments_dir, &staging_dir)?;
        Ok(storage.store.import_snapshot(&self.spool, &summary, &mut sink, apply_options(accept_new_list_key, now_ms))?.into())
    }

    /// Remove the spool file now (it is also removed when this object is dropped).
    pub fn discard(&self) {
        self.spool.destroy();
    }
}

/// After a restored backup: drop every libsignal session, mark each contact as needing a new one, forget the own sender key chains.
/// `backup_restore` does it for you; this is for hosts that import a snapshot of kind backup themselves.
#[uniffi::export]
pub fn storage_invalidate_restored_sessions(storage: Arc<PizziniStorage>) -> Result<(), PizziniBackupError> {
    storage.store.invalidate_restored_sessions().map_err(|e| PizziniBackupError::Storage { reason: e.to_string() })
}

// ───── Backup files ────────────────────────────────────────────────────

#[derive(Debug, Clone, uniffi::Record)]
pub struct BackupInfoRecord {
    pub path: String,
    /// The size of the file.
    pub file_length: u64,
    pub plaintext_length: u64,
    pub chunk_count: u32,
    pub created_at_ms: u64,
    /// The SHA-256 of the snapshot inside.
    pub snapshot_hash: Vec<u8>,
}

/// Write a backup of `storage` (and the attachment files it points at) to `target_path`. `set_key` and `set_salt` come from the
/// recovery key (`PizziniRecoveryKey.derive_set_key`, `backup_new_set_salt`). The file is written next to the target and renamed
/// into place, so an old backup is replaced only by a complete new one.
#[uniffi::export]
pub fn backup_write(
    storage: Arc<PizziniStorage>,
    attachments_dir: String,
    target_path: String,
    set_key: Vec<u8>,
    set_salt: Vec<u8>,
    params: BackupParamsRecord,
    now_ms: u64,
) -> Result<BackupInfoRecord, PizziniBackupError> {
    let set_key = SetKey::from_bytes(set_key.try_into().map_err(|_| invalid("the set key is 32 bytes"))?);
    let salt: [u8; 32] = set_salt.try_into().map_err(|_| invalid("the set salt is 32 bytes"))?;
    let files: Arc<dyn AttachmentSource> = Arc::new(FsAttachmentSource::new(attachments_dir));
    let plan = storage.store.export_snapshot_plan(&*files, SnapshotKind::Backup, now_ms, None)?;
    let part = PathBuf::from(format!("{target_path}.part"));
    let io = |e: std::io::Error| PizziniBackupError::Io { reason: e.kind().to_string() };
    let file = std::fs::File::create(&part).map_err(io)?;
    let result = (|| -> Result<(u64, [u8; 32]), PizziniBackupError> {
        let mut writer = BackupFileWriter::new(std::io::BufWriter::new(file), &set_key, salt, params.into(), plan.total_length(), now_ms, None)?;
        let mut producer = plan.producer(files);
        while let Some(chunk) = producer.next_chunk()? {
            writer.write_chunk(&chunk)?;
        }
        let out = writer.finish()?;
        let f = out.into_inner().map_err(|e| PizziniBackupError::Io { reason: e.error().kind().to_string() })?;
        f.sync_all().map_err(io)?;
        Ok((f.metadata().map_err(io)?.len(), producer.hash().ok_or(PizziniBackupError::Internal)?))
    })();
    match result {
        Ok((file_length, hash)) => {
            std::fs::rename(&part, &target_path).map_err(io)?;
            Ok(BackupInfoRecord {
                path: target_path,
                file_length,
                plaintext_length: plan.total_length(),
                chunk_count: plan.chunk_count(),
                created_at_ms: now_ms,
                snapshot_hash: hash.to_vec(),
            })
        }
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            Err(e)
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct BackupHeaderRecord {
    pub params: BackupParamsRecord,
    pub set_salt: Vec<u8>,
    pub chunk_count: u32,
    pub plaintext_length: u64,
    pub created_at_ms: u64,
}

/// A backup file being read. Open it with the recovery key (one Argon2id run) or with the set key the phone kept.
#[derive(uniffi::Object)]
pub struct PizziniBackupReader {
    reader: Mutex<BackupFileReader>,
}

#[uniffi::export]
impl PizziniBackupReader {
    /// Read and check the header (the KDF parameters are refused when weak or absurd, before any key derivation).
    #[uniffi::constructor]
    pub fn open(path: String) -> Result<Arc<Self>, PizziniBackupError> {
        Ok(Arc::new(Self { reader: Mutex::new(BackupFileReader::from_path(path)?) }))
    }

    pub fn header(&self) -> Result<BackupHeaderRecord, PizziniBackupError> {
        let r = self.reader.lock().map_err(|_| PizziniBackupError::Internal)?;
        let h = r.header();
        Ok(BackupHeaderRecord {
            params: h.params.into(),
            set_salt: h.set_salt.to_vec(),
            chunk_count: h.chunk_count,
            plaintext_length: h.total_plaintext_length,
            created_at_ms: h.created_at_ms,
        })
    }

    pub fn unlock_with_recovery_key(&self, key: Arc<PizziniRecoveryKey>) -> Result<(), PizziniBackupError> {
        Ok(self.reader.lock().map_err(|_| PizziniBackupError::Internal)?.open_with_recovery_key(&key.key)?)
    }

    pub fn unlock_with_set_key(&self, set_key: Vec<u8>) -> Result<(), PizziniBackupError> {
        let k = SetKey::from_bytes(set_key.try_into().map_err(|_| invalid("the set key is 32 bytes"))?);
        self.reader.lock().map_err(|_| PizziniBackupError::Internal)?.open_with_set_key(&k);
        Ok(())
    }

    /// Pass 1: read every chunk, check the trailer. Nothing is written. A wrong key fails here at chunk 0.
    pub fn verify(&self) -> Result<SnapshotSummaryRecord, PizziniBackupError> {
        let r = self.reader.lock().map_err(|_| PizziniBackupError::Internal)?;
        Ok(snapshot::verify(&*r)?.into())
    }

    /// Restore into an EMPTY `storage`: verify, import in one transaction, then drop every restored session (a restored ratchet is
    /// never used). Afterwards open a messenger on the storage and run `post_import_run` with the restore task.
    pub fn restore(
        &self,
        storage: Arc<PizziniStorage>,
        attachments_dir: String,
        staging_dir: String,
        accept_new_list_key: bool,
        now_ms: u64,
    ) -> Result<SnapshotSummaryRecord, PizziniBackupError> {
        let r = self.reader.lock().map_err(|_| PizziniBackupError::Internal)?;
        let summary = snapshot::verify(&*r)?;
        let mut sink = attachment_dirs(&attachments_dir, &staging_dir)?;
        let done = storage.store.import_snapshot(&*r, &summary, &mut sink, apply_options(accept_new_list_key, now_ms))?;
        storage.store.invalidate_restored_sessions().map_err(|e| PizziniBackupError::Storage { reason: e.to_string() })?;
        Ok(done.into())
    }
}

// ───── Attachment files behind the host (the sealed files of Android) ───

/// The attachment files of a host that does not keep them as plain files in a folder (Android keeps each one sealed under a key of
/// the phone). The snapshot format is the same as with a folder (PROTOCOL 21.1: `incoming|outgoing/<dir>/<file>`); only where the
/// bytes come from and go to differs, and the host never writes a plaintext file.
///
/// Export: rows whose attachment has no path of its own (a row made by this app, which keeps no sandbox path) get the virtual path
/// `incoming|outgoing/<row id in hex>/a-<file name>` in the stream (see [`virtual_path_provisioning`]); `file_size` and `read` are
/// asked for that path. Import: `stage_chunk` receives each file in order, `place_staged` is called just before the commit,
/// and after the commit `link` tells the host which row (hex id) each path now belongs to; `done_linking` ends it.
#[uniffi::export(with_foreign)]
pub trait AttachmentFiles: Send + Sync {
    /// The size of the file at `rel`, `None` when this device has no such file.
    fn file_size(&self, rel: String) -> Result<Option<u64>, HostError>;
    /// Exactly `count` bytes from `offset` (the last read of a file may be shorter), blocks of at most 64 KiB are asked for.
    fn read(&self, rel: String, offset: u64, count: u32) -> Result<Vec<u8>, HostError>;
    fn free_space(&self) -> Result<Option<u64>, HostError>;
    fn begin_import(&self) -> Result<(), HostError>;
    /// One block of the file `rel` (`total` bytes in all); an empty file arrives as one empty block at offset 0.
    fn stage_chunk(&self, rel: String, offset: u64, total: u64, chunk: Vec<u8>) -> Result<(), HostError>;
    fn place_staged(&self) -> Result<(), HostError>;
    /// After the commit: the file staged under `rel` belongs to the message row `row_id_hex`, whose attachment is called `filename`
    /// (`mime`, `tier`, `size` as the row has them). Called once per row.
    fn link(&self, rel: String, row_id_hex: String, filename: String, mime: String, tier: String, size: u64) -> Result<(), HostError>;
    /// The import failed: drop everything that was staged or placed.
    fn abort_import(&self) -> Result<(), HostError>;
    /// Every `link` was made: drop what is left over.
    fn done_linking(&self) -> Result<(), HostError>;
}

struct ForeignFilesSource(Arc<dyn AttachmentFiles>);

struct ForeignFileReader {
    files: Arc<dyn AttachmentFiles>,
    rel: String,
    offset: u64,
    size: u64,
}

impl std::io::Read for ForeignFileReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let want = (self.size - self.offset).min(buf.len() as u64).min(64 * 1024) as u32;
        let bytes = self
            .files
            .read(self.rel.clone(), self.offset, want)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "the attachment source failed"))?;
        if bytes.is_empty() || bytes.len() > want as usize {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "the attachment source returned a wrong length"));
        }
        buf[..bytes.len()].copy_from_slice(&bytes);
        self.offset += bytes.len() as u64;
        Ok(bytes.len())
    }
}

impl AttachmentSource for ForeignFilesSource {
    fn file_size(&self, rel: &str) -> Option<u64> {
        if !is_valid_attachment_path(rel) {
            return None;
        }
        self.0.file_size(rel.to_string()).ok().flatten()
    }

    fn open(&self, rel: &str) -> std::io::Result<Box<dyn std::io::Read + Send>> {
        let size = self.file_size(rel).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such attachment"))?;
        Ok(Box::new(ForeignFileReader { files: self.0.clone(), rel: rel.to_string(), offset: 0, size }))
    }
}

struct ForeignFilesSink(Arc<dyn AttachmentFiles>);

impl AttachmentSink for ForeignFilesSink {
    fn free_space(&self) -> Option<u64> {
        self.0.free_space().ok().flatten()
    }

    fn begin_import(&mut self) -> std::io::Result<()> {
        self.0.begin_import().map_err(|_| std::io::Error::other("the attachment store refused to begin"))
    }

    fn stage(&mut self, rel: &str, size: u64, data: &mut dyn std::io::Read) -> std::io::Result<()> {
        let io = |_| std::io::Error::other("the attachment store failed");
        if size == 0 {
            return self.0.stage_chunk(rel.to_string(), 0, 0, Vec::new()).map_err(io);
        }
        let mut offset = 0u64;
        let mut buf = vec![0u8; 64 * 1024];
        while offset < size {
            let want = (size - offset).min(buf.len() as u64) as usize;
            let n = data.read(&mut buf[..want])?;
            if n == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "attachment shorter than announced"));
            }
            self.0.stage_chunk(rel.to_string(), offset, size, buf[..n].to_vec()).map_err(io)?;
            offset += n as u64;
        }
        Ok(())
    }

    fn place_staged(&mut self) -> std::io::Result<()> {
        self.0.place_staged().map_err(|_| std::io::Error::other("the attachment store could not place the files"))
    }

    fn abort_import(&mut self) {
        let _ = self.0.abort_import();
    }

    fn finish_import(&mut self) {
        // The host keeps the files until `link` told it which rows they belong to (`link_attachment_files`).
    }
}

/// The messages table as the snapshot reads it, with a path of the PROTOCOL 21.1 shape for every row that has an attachment: the host
/// that uses it finds its files by row, whatever path another app gave them. Same columns in the same order as `SELECT *` (schema v6).
const VIRTUAL_PATH_MESSAGES_SQL: &str = "SELECT id, contact_id, group_id, side, text, kind, bytes, timestamp, message_id, read_at, \
sender_peer_id, group_message_id, attachment_id, attachment_filename, attachment_byte_size, attachment_mime, attachment_tier, \
CASE WHEN attachment_id IS NOT NULL AND attachment_filename IS NOT NULL THEN \
(CASE WHEN COALESCE(attachment_is_inbound, 0) = 1 THEN 'incoming' ELSE 'outgoing' END) || '/' || lower(hex(id)) || '/a-' || \
substr(replace(replace(attachment_filename, '/', '_'), char(92), '_'), 1, 200) ELSE attachment_sandbox_path END AS attachment_sandbox_path, \
attachment_is_inbound, reply_to, edited_at, deleted_at, ref_id FROM messages";

struct VirtualPaths;

impl Provisioning for VirtualPaths {
    fn select_sql(&self, table: &str, _now_ms: u64) -> Option<String> {
        (table == "messages").then(|| VIRTUAL_PATH_MESSAGES_SQL.to_string())
    }
    fn extra_overrides(&self, _table: &str) -> Vec<(&'static str, Override)> {
        Vec::new()
    }
    fn synthetic_rows(&self, _table: &str, _now_ms: u64) -> Vec<Vec<Value>> {
        Vec::new()
    }
}

/// After an import into `storage` through [`ForeignFilesSink`]: tell the host which row each staged file belongs to, then let it clean up.
fn link_attachment_files(storage: &PizziniStorage, files: &dyn AttachmentFiles) -> Result<(), PizziniBackupError> {
    type Linked = (String, String, String, String, String, u64);
    let rows: Vec<Linked> = storage
        .store
        .with_db(|db| {
            let mut stmt = db
                .conn()
                .prepare(
                    "SELECT lower(hex(id)), attachment_sandbox_path, COALESCE(attachment_filename, ''), COALESCE(attachment_mime, ''), \
                     COALESCE(attachment_tier, ''), COALESCE(attachment_byte_size, 0) FROM messages WHERE attachment_sandbox_path IS NOT NULL",
                )?;
            let it = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, i64>(5)?.max(0) as u64))
            })?;
            Ok(it.collect::<Result<Vec<_>, _>>()?)
        })
        .map_err(|e| PizziniBackupError::Storage { reason: e.to_string() })?;
    for (id, rel, filename, mime, tier, size) in rows {
        if is_valid_attachment_path(&rel) {
            let _ = files.link(rel, id, filename, mime, tier, size);
        }
    }
    let _ = files.done_linking();
    Ok(())
}

/// [`backup_write_to_sink`] with the attachment files behind `files`: the files of every message row that has one go into the stream
/// (read one block at a time), so a backup of an Android phone carries its attachments and an iPhone can restore them.
#[uniffi::export]
pub fn backup_write_to_sink_with_files(
    storage: Arc<PizziniStorage>,
    files: Arc<dyn AttachmentFiles>,
    sink: Arc<dyn BackupSink>,
    set_key: Vec<u8>,
    set_salt: Vec<u8>,
    params: BackupParamsRecord,
    now_ms: u64,
) -> Result<BackupInfoRecord, PizziniBackupError> {
    let set_key = SetKey::from_bytes(set_key.try_into().map_err(|_| invalid("the set key is 32 bytes"))?);
    let salt: [u8; 32] = set_salt.try_into().map_err(|_| invalid("the set salt is 32 bytes"))?;
    let source: Arc<dyn AttachmentSource> = Arc::new(ForeignFilesSource(files));
    let plan = storage.store.export_snapshot_plan(&*source, SnapshotKind::Backup, now_ms, Some(&VirtualPaths))?;
    let mut writer = BackupFileWriter::new(CountingSink { sink: sink.clone(), written: 0 }, &set_key, salt, params.into(), plan.total_length(), now_ms, None)?;
    let mut producer = plan.producer(source);
    while let Some(chunk) = producer.next_chunk()? {
        writer.write_chunk(&chunk)?;
    }
    let out = writer.finish()?;
    sink.finish().map_err(|_| PizziniBackupError::Io { reason: "finish".into() })?;
    Ok(BackupInfoRecord {
        path: String::new(),
        file_length: out.written,
        plaintext_length: plan.total_length(),
        chunk_count: plan.chunk_count(),
        created_at_ms: now_ms,
        snapshot_hash: producer.hash().ok_or(PizziniBackupError::Internal)?.to_vec(),
    })
}

// ───── After an import ─────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PostImportTaskRecord {
    /// Ship a fresh delivery token chain to every contact.
    Transfer,
    /// Start a session refresh towards every contact.
    Restore,
}

/// Carry out the work towards the contacts, one contact every `pacing_ms` (2000 in the app). True when the last contact was handled.
#[uniffi::export]
pub async fn post_import_run(messenger: Arc<PizziniMessenger>, task: PostImportTaskRecord, pacing_ms: u64) -> Result<bool, PizziniBackupError> {
    let task = match task {
        PostImportTaskRecord::Transfer => PostImportTask::Transfer,
        PostImportTaskRecord::Restore => PostImportTask::Restore,
    };
    let m = messenger.messenger.clone();
    messenger
        .handle
        .spawn(async move { run_post_import_task(&m, task, Duration::from_millis(pacing_ms), || true).await })
        .await
        .map_err(|_| PizziniBackupError::Internal)
}

// ───── The transfer: transport and records ─────────────────────────────

/// The byte stream under a transfer channel: a TCP connection found through NSD or Bonjour. Both methods block (they are called
/// on a worker thread); `hang_up` must make a blocked `receive_exact` return `Closed`. (Not called `close`: the generated Kotlin and
/// Swift interface types already have a `close`.)
#[uniffi::export(with_foreign)]
pub trait TransferTransport: Send + Sync {
    fn send(&self, data: Vec<u8>) -> Result<(), HostError>;
    /// Exactly `count` bytes, or `Closed`.
    fn receive_exact(&self, count: u32) -> Result<Vec<u8>, HostError>;
    fn hang_up(&self);
    /// The address the peer connected from (IPv4 or IPv6 text, no port), `None` when unknown. The new phone counts failed
    /// handshakes per source; an IPv6 address counts as its first 64 bits.
    fn remote_label(&self) -> Option<String>;
}

struct ForeignTransport(Arc<dyn TransferTransport>);

impl Transport for ForeignTransport {
    fn send<'a>(&'a self, data: &'a [u8]) -> BoxFut<'a, Result<(), TransferError>> {
        let t = self.0.clone();
        let data = data.to_vec();
        Box::pin(async move {
            match tokio::task::spawn_blocking(move || t.send(data)).await {
                Ok(Ok(())) => Ok(()),
                _ => Err(TransferError::ConnectionClosed),
            }
        })
    }

    fn receive_exact<'a>(&'a self, count: usize) -> BoxFut<'a, Result<Vec<u8>, TransferError>> {
        let t = self.0.clone();
        Box::pin(async move {
            match tokio::task::spawn_blocking(move || t.receive_exact(count as u32)).await {
                Ok(Ok(bytes)) if bytes.len() == count => Ok(bytes),
                _ => Err(TransferError::ConnectionClosed),
            }
        })
    }

    fn close(&self) {
        self.0.hang_up();
    }

    fn remote_label(&self) -> Option<String> {
        self.0.remote_label().and_then(|raw| source_label(&raw))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TransferFailureRecord {
    NotFound,
    Cancelled,
    NumbersDiffer,
    ConnectionLost,
    RejectedByNewPhone,
    NotEmpty,
    NewerThanApp,
    NotOnLocalNetwork,
    NotEnoughSpace,
    TooManyAttempts,
    Other,
}

impl From<TransferFailure> for TransferFailureRecord {
    fn from(f: TransferFailure) -> Self {
        match f {
            TransferFailure::NotFound => Self::NotFound,
            TransferFailure::Cancelled => Self::Cancelled,
            TransferFailure::NumbersDiffer => Self::NumbersDiffer,
            TransferFailure::ConnectionLost => Self::ConnectionLost,
            TransferFailure::RejectedByNewPhone => Self::RejectedByNewPhone,
            TransferFailure::NotEmpty => Self::NotEmpty,
            TransferFailure::NewerThanApp => Self::NewerThanApp,
            TransferFailure::NotOnLocalNetwork => Self::NotOnLocalNetwork,
            TransferFailure::NotEnoughSpace => Self::NotEnoughSpace,
            TransferFailure::TooManyAttempts => Self::TooManyAttempts,
            TransferFailure::Other => Self::Other,
        }
    }
}

/// Where the old phone is.
#[derive(Debug, Clone, PartialEq, uniffi::Enum)]
pub enum OldPhaseRecord {
    Idle,
    Connecting,
    /// Show the six digits and ask the user whether they match the other phone's.
    Checking { number: String },
    Sending { progress: f64 },
    WaitingForNewPhone,
    /// CONFIRMED arrived: this phone erases itself when the countdown ends (the platform shows the countdown and its Stop button).
    Grace { seconds_left: u32 },
    Erasing,
    Finished,
    /// The whole snapshot went out but the new phone's answer never came: stay offline and ask the user.
    MayHaveCompleted { checking: bool },
    HandedOver,
    Failed { failure: TransferFailureRecord },
}

impl From<&OldPhase> for OldPhaseRecord {
    fn from(p: &OldPhase) -> Self {
        match p {
            OldPhase::Idle => Self::Idle,
            OldPhase::Connecting => Self::Connecting,
            OldPhase::Checking { number } => Self::Checking { number: number.clone() },
            OldPhase::Sending { progress } => Self::Sending { progress: *progress },
            OldPhase::WaitingForNewPhone => Self::WaitingForNewPhone,
            OldPhase::Grace { seconds_left } => Self::Grace { seconds_left: *seconds_left },
            OldPhase::Erasing => Self::Erasing,
            OldPhase::Finished => Self::Finished,
            OldPhase::MayHaveCompleted { checking } => Self::MayHaveCompleted { checking: *checking },
            OldPhase::HandedOver => Self::HandedOver,
            OldPhase::Failed(f) => Self::Failed { failure: (*f).into() },
        }
    }
}

/// Where the new phone is.
#[derive(Debug, Clone, PartialEq, uniffi::Enum)]
pub enum NewPhaseRecord {
    Idle,
    /// Show the QR code (`qr_text()`) and listen.
    Waiting,
    Checking { number: String },
    Receiving { progress: f64 },
    Importing,
    Finished,
    /// Committed but the old phone was not told: this phone holds the identity, stays offline, and the old phone must be erased.
    CommittedUnconfirmed,
    Failed { failure: TransferFailureRecord },
}

impl From<&NewPhase> for NewPhaseRecord {
    fn from(p: &NewPhase) -> Self {
        match p {
            NewPhase::Idle => Self::Idle,
            NewPhase::Waiting => Self::Waiting,
            NewPhase::Checking { number } => Self::Checking { number: number.clone() },
            NewPhase::Receiving { progress } => Self::Receiving { progress: *progress },
            NewPhase::Importing => Self::Importing,
            NewPhase::Finished => Self::Finished,
            NewPhase::CommittedUnconfirmed => Self::CommittedUnconfirmed,
            NewPhase::Failed(f) => Self::Failed { failure: (*f).into() },
        }
    }
}

/// The waits of a transfer, in milliseconds. `default_transfer_timing()` is what the app uses.
#[derive(Debug, Clone, Copy, uniffi::Record)]
pub struct TransferTimingRecord {
    pub handshake_timeout_new_ms: u64,
    pub handshake_timeout_old_ms: u64,
    pub connect_timeout_ms: u64,
    pub grace_seconds: u32,
    pub grace_tick_ms: u64,
    pub late_check_interval_ms: u64,
    pub late_check_window_ms: u64,
    pub late_ask_timeout_ms: u64,
    pub late_window_new_ms: u64,
    pub qr_lifetime_ms: u64,
    pub first_byte_timeout_ms: u64,
    pub max_handshakes: u32,
    pub source_failure_limit: u32,
    pub total_failure_limit: u32,
}

impl From<TransferTimingRecord> for TransferTiming {
    fn from(t: TransferTimingRecord) -> Self {
        TransferTiming {
            handshake_timeout_new: Duration::from_millis(t.handshake_timeout_new_ms),
            handshake_timeout_old: Duration::from_millis(t.handshake_timeout_old_ms),
            connect_timeout: Duration::from_millis(t.connect_timeout_ms),
            grace_seconds: t.grace_seconds,
            grace_tick: Duration::from_millis(t.grace_tick_ms),
            late_check_interval: Duration::from_millis(t.late_check_interval_ms),
            late_check_window: Duration::from_millis(t.late_check_window_ms),
            late_ask_timeout: Duration::from_millis(t.late_ask_timeout_ms),
            late_window_new: Duration::from_millis(t.late_window_new_ms),
            qr_lifetime: Duration::from_millis(t.qr_lifetime_ms),
            first_byte_timeout: Duration::from_millis(t.first_byte_timeout_ms),
            max_handshakes: t.max_handshakes as usize,
            source_failure_limit: t.source_failure_limit as usize,
            total_failure_limit: t.total_failure_limit as usize,
        }
    }
}

impl From<TransferTiming> for TransferTimingRecord {
    fn from(t: TransferTiming) -> Self {
        TransferTimingRecord {
            handshake_timeout_new_ms: t.handshake_timeout_new.as_millis() as u64,
            handshake_timeout_old_ms: t.handshake_timeout_old.as_millis() as u64,
            connect_timeout_ms: t.connect_timeout.as_millis() as u64,
            grace_seconds: t.grace_seconds,
            grace_tick_ms: t.grace_tick.as_millis() as u64,
            late_check_interval_ms: t.late_check_interval.as_millis() as u64,
            late_check_window_ms: t.late_check_window.as_millis() as u64,
            late_ask_timeout_ms: t.late_ask_timeout.as_millis() as u64,
            late_window_new_ms: t.late_window_new.as_millis() as u64,
            qr_lifetime_ms: t.qr_lifetime.as_millis() as u64,
            first_byte_timeout_ms: t.first_byte_timeout.as_millis() as u64,
            max_handshakes: t.max_handshakes as u32,
            source_failure_limit: t.source_failure_limit as u32,
            total_failure_limit: t.total_failure_limit as u32,
        }
    }
}

#[uniffi::export]
pub fn default_transfer_timing() -> TransferTimingRecord {
    TransferTiming::default().into()
}

// ───── The old phone ───────────────────────────────────────────────────

/// What the platform does for the old phone (PROTOCOL 21.3). Every method may block; an exception on the foreign side is a
/// `HostError`.
#[uniffi::export(with_foreign)]
pub trait OldPhoneHost: Send + Sync {
    /// Find the new phone's service by name (NSD or Bonjour, local network only) and connect. `Closed` when it was not found.
    fn connect(&self, service_name: String, timeout_ms: u64) -> Result<Arc<dyn TransferTransport>, HostError>;
    /// Fully offline: relays torn down, every reconnect path blocked, nothing can encrypt. Called after both users confirmed the
    /// number and before the snapshot is read. Commit whatever the messenger holds (`PizziniMessenger.flush`) as part of it.
    fn go_offline(&self) -> Result<(), HostError>;
    /// Right before END: persist the "transfer in doubt" flag and the material for a late question (QR text and snapshot hash, only
    /// in the Keystore, 10 minutes).
    fn mark_in_doubt(&self, qr_text: String, snapshot_hash: Vec<u8>) -> Result<(), HostError>;
    /// The transfer demonstrably did not happen: come back online, clear the flag.
    fn resume_after_failed_transfer(&self) -> Result<(), HostError>;
    /// The cryptographic erasure of the duress wipe.
    fn wipe(&self) -> Result<(), HostError>;
    fn reset_identity_and_keep_phone(&self) -> Result<(), HostError>;
    fn on_phase(&self, phase: OldPhaseRecord) -> Result<(), HostError>;
}

struct OldAdapter {
    host: Arc<dyn OldPhoneHost>,
    storage: Arc<PizziniStorage>,
    files: Arc<dyn AttachmentSource>,
    /// The files are behind the host: rows without a path get the virtual one (see [`AttachmentFiles`]).
    virtual_paths: bool,
}

impl OldPhonePlatform for OldAdapter {
    fn connect<'a>(&'a self, service_name: &'a str, timeout: Duration) -> BoxFut<'a, Result<Arc<dyn Transport>, TransferError>> {
        let host = self.host.clone();
        let name = service_name.to_string();
        Box::pin(async move {
            match tokio::task::spawn_blocking(move || host.connect(name, timeout.as_millis() as u64)).await {
                Ok(Ok(t)) => Ok(Arc::new(ForeignTransport(t)) as Arc<dyn Transport>),
                Ok(Err(HostError::Closed)) => Err(TransferError::TimedOut),
                _ => Err(TransferError::TimedOut),
            }
        })
    }
    fn go_offline(&self) {
        let _ = self.host.go_offline();
    }
    fn plan_snapshot(&self) -> Result<(SnapshotPlan, Arc<dyn AttachmentSource>), SnapshotError> {
        let provisioning: Option<&dyn Provisioning> = if self.virtual_paths { Some(&VirtualPaths) } else { None };
        let plan = self.storage.store.export_snapshot_plan(&*self.files, SnapshotKind::Transfer, now_ms(), provisioning)?;
        Ok((plan, self.files.clone()))
    }
    fn mark_in_doubt(&self, payload: &TransferQrPayload, hash: &[u8; 32]) {
        let _ = self.host.mark_in_doubt(payload.encoded(), hash.to_vec());
    }
    fn resume_after_failed_transfer(&self) {
        let _ = self.host.resume_after_failed_transfer();
    }
    fn wipe(&self) {
        let _ = self.host.wipe();
    }
    fn reset_identity_and_keep_phone(&self) {
        let _ = self.host.reset_identity_and_keep_phone();
    }
    fn phase_changed(&self, phase: &OldPhase) {
        let _ = self.host.on_phase(phase.into());
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// The old phone's side of a transfer. Scan the new phone's QR text, show the number, let the user confirm, and the flow does the rest;
/// every phase arrives through `OldPhoneHost.on_phase`.
#[derive(uniffi::Object)]
pub struct PizziniOldPhoneTransfer {
    flow: OldPhoneFlow,
    adapter: Arc<OldAdapter>,
    timing: TransferTiming,
}

#[uniffi::export]
impl PizziniOldPhoneTransfer {
    #[uniffi::constructor]
    pub fn new(host: Arc<dyn OldPhoneHost>, storage: Arc<PizziniStorage>, attachments_dir: String, timing: TransferTimingRecord) -> Arc<Self> {
        let adapter = Arc::new(OldAdapter { host, storage, files: Arc::new(FsAttachmentSource::new(attachments_dir)), virtual_paths: false });
        let timing: TransferTiming = timing.into();
        Arc::new(Self { flow: OldPhoneFlow::new(adapter.clone(), timing), adapter, timing })
    }

    /// [`PizziniOldPhoneTransfer::new`] with the attachment files behind `files` (an Android phone).
    #[uniffi::constructor]
    pub fn with_files(host: Arc<dyn OldPhoneHost>, storage: Arc<PizziniStorage>, files: Arc<dyn AttachmentFiles>, timing: TransferTimingRecord) -> Arc<Self> {
        let adapter = Arc::new(OldAdapter { host, storage, files: Arc::new(ForeignFilesSource(files)), virtual_paths: true });
        let timing: TransferTiming = timing.into();
        Arc::new(Self { flow: OldPhoneFlow::new(adapter.clone(), timing), adapter, timing })
    }

    /// The text of the scanned QR code. Returns at once; the flow runs on its own task.
    pub fn start(&self, qr_text: String) -> Result<(), PizziniBackupError> {
        let payload = TransferQrPayload::parse(&qr_text).map_err(|_| invalid("not a transfer code"))?;
        if payload.device_public.is_some() {
            return Err(invalid("this is the code of a device to be linked, not of a transfer"));
        }
        let flow = self.flow.clone();
        runtime().spawn(async move { flow.run(payload).await });
        Ok(())
    }

    pub fn phase(&self) -> OldPhaseRecord {
        (&self.flow.phase()).into()
    }
    pub fn confirm_check_number(&self) {
        self.flow.confirm_check_number();
    }
    pub fn reject_check_number(&self) {
        self.flow.reject_check_number();
    }
    pub fn cancel(&self) {
        self.flow.cancel();
    }
    /// "Erase now" (during the countdown, or after an unknown outcome the user resolved).
    pub fn erase_now(&self) {
        self.flow.erase_now();
    }
    /// "Stop" during the countdown.
    pub fn stop_after_handover(&self) {
        self.flow.stop_after_handover();
    }
    pub fn reset_identity_and_keep_phone(&self) {
        self.flow.reset_identity_and_keep_phone();
    }
    /// "The transfer did not work on the new phone."
    pub fn transfer_did_not_happen(&self) {
        self.flow.transfer_did_not_happen();
    }
    /// "Ask the new phone again" after an unknown outcome. Returns at once.
    pub fn check_again(&self) {
        let flow = self.flow.clone();
        runtime().spawn(async move { flow.check_again().await });
    }
    /// After a relaunch with the in doubt flag set: the phone is in `MayHaveCompleted` again, with the kept material.
    pub fn resume_in_doubt(&self, qr_text: String, snapshot_hash: Vec<u8>) -> Result<(), PizziniBackupError> {
        let payload = TransferQrPayload::parse(&qr_text).map_err(|_| invalid("not a transfer code"))?;
        let hash: [u8; 32] = snapshot_hash.try_into().map_err(|_| invalid("a snapshot hash is 32 bytes"))?;
        let _guard = runtime().enter();
        self.flow.resume_in_doubt(payload, hash);
        let _ = (&self.adapter, &self.timing);
        Ok(())
    }
}

// ───── The new phone ───────────────────────────────────────────────────

/// What the platform does for the new phone.
#[uniffi::export(with_foreign)]
pub trait NewPhoneHost: Send + Sync {
    /// The fresh install's throw away identity must not stay online: relays stay off from the start of the flow.
    fn hold_relays(&self) -> Result<(), HostError>;
    /// Nothing was committed and the flow is over: the fresh install may be online again.
    fn release_relays_after_failure(&self) -> Result<(), HostError>;
    /// CONFIRMED was sent (or the user said the old phone is erased): connect with the imported identity.
    fn go_online(&self) -> Result<(), HostError>;
    /// Publish the service (NSD or Bonjour) under `service_name` and pass every accepted connection to
    /// `PizziniNewPhoneTransfer.handle_connection`.
    fn start_listening(&self, service_name: String) -> Result<(), HostError>;
    fn stop_listening(&self) -> Result<(), HostError>;
    /// Free bytes where the spool lives, `None` when unknown.
    fn available_space(&self) -> Result<Option<u64>, HostError>;
    /// Right BEFORE the import writes anything. For a transfer, persist the in doubt flag with role new now, so that a process that
    /// dies during the import restarts in doubt, with the relays held. A linking does nothing.
    fn committing(&self, kind: SnapshotKindRecord) -> Result<(), HostError>;
    /// The import failed and rolled back: clear what `committing` persisted.
    fn commit_failed(&self) -> Result<(), HostError>;
    /// Right after the import committed: from here this phone holds the identity. Persist it durably (the in doubt flag with role
    /// new), reload the state from the database and stay offline.
    fn committed(&self, kind: SnapshotKindRecord, snapshot_hash: Vec<u8>) -> Result<(), HostError>;
    fn erase_this_phone(&self) -> Result<(), HostError>;
    /// Linking only: the data was imported but the main device was not told; erase the copy.
    fn abandon_unconfirmed_link(&self) -> Result<(), HostError>;
    fn on_phase(&self, phase: NewPhaseRecord) -> Result<(), HostError>;
}

struct NewAdapter {
    host: Arc<dyn NewPhoneHost>,
    storage: Arc<PizziniStorage>,
    attachments_dir: String,
    staging_dir: String,
    spool_dir: String,
    /// The attachment files go to the host instead of `attachments_dir` (an Android phone).
    files: Option<Arc<dyn AttachmentFiles>>,
}

impl NewPhonePlatform for NewAdapter {
    fn hold_relays(&self) {
        let _ = self.host.hold_relays();
    }
    fn release_relays_after_failure(&self) {
        let _ = self.host.release_relays_after_failure();
    }
    fn go_online(&self) {
        let _ = self.host.go_online();
    }
    fn start_listening(&self, service_name: &str) -> Result<(), TransferError> {
        self.host.start_listening(service_name.to_string()).map_err(|_| TransferError::NotOnLocalNetwork)
    }
    fn stop_listening(&self) {
        let _ = self.host.stop_listening();
    }
    fn spool_dir(&self) -> PathBuf {
        let _ = std::fs::create_dir_all(&self.spool_dir);
        PathBuf::from(&self.spool_dir)
    }
    fn available_space(&self) -> Option<u64> {
        self.host.available_space().ok().flatten()
    }
    fn apply(&self, source: &dyn ChunkSource, summary: &SnapshotSummary) -> Result<(), SnapshotError> {
        if let Some(files) = &self.files {
            let mut sink = ForeignFilesSink(files.clone());
            self.storage.store.import_snapshot(source, summary, &mut sink, ApplyOptions { now_ms: now_ms() as i64, accept_new_list_key: false })?;
            link_attachment_files(&self.storage, &**files).map_err(|_| SnapshotError::Storage("link".into()))?;
            return Ok(());
        }
        std::fs::create_dir_all(&self.staging_dir).map_err(|e| SnapshotError::Storage(e.kind().to_string()))?;
        std::fs::create_dir_all(&self.attachments_dir).map_err(|e| SnapshotError::Storage(e.kind().to_string()))?;
        let mut sink = FsAttachmentSink::new(&self.attachments_dir, &self.staging_dir);
        self.storage.store.import_snapshot(source, summary, &mut sink, ApplyOptions { now_ms: now_ms() as i64, accept_new_list_key: false })?;
        Ok(())
    }
    fn committing(&self, kind: SnapshotKind) {
        let _ = self.host.committing(kind.into());
    }
    fn commit_failed(&self) {
        let _ = self.host.commit_failed();
    }
    fn committed(&self, kind: SnapshotKind, hash: &[u8; 32]) {
        let _ = self.host.committed(kind.into(), hash.to_vec());
    }
    fn erase_this_phone(&self) {
        let _ = self.host.erase_this_phone();
    }
    fn abandon_unconfirmed_link(&self) {
        let _ = self.host.abandon_unconfirmed_link();
    }
    fn phase_changed(&self, phase: &NewPhase) {
        let _ = self.host.on_phase(phase.into());
    }
}

/// What a new phone keeps to listen for the old phone's late question after a relaunch. Secret: keep it sealed, ten minutes at most.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ResumeMaterialRecord {
    pub qr_text: String,
    pub private_key: Vec<u8>,
}

/// The new phone's side of a transfer (or of the provisioning of a linked device, kind `LinkedDevice`). Show `qr_text()`, hand every
/// accepted connection to `handle_connection`, let the user confirm the number.
#[derive(uniffi::Object)]
pub struct PizziniNewPhoneTransfer {
    flow: NewPhoneFlow,
}

#[uniffi::export]
impl PizziniNewPhoneTransfer {
    #[uniffi::constructor]
    pub fn new(
        host: Arc<dyn NewPhoneHost>,
        storage: Arc<PizziniStorage>,
        attachments_dir: String,
        staging_dir: String,
        spool_dir: String,
        timing: TransferTimingRecord,
    ) -> Arc<Self> {
        let adapter = Arc::new(NewAdapter { host, storage, attachments_dir, staging_dir, spool_dir, files: None });
        Arc::new(Self { flow: NewPhoneFlow::new(adapter, timing.into()) })
    }

    /// [`PizziniNewPhoneTransfer::new`] with the attachment files delivered to `files` (an Android phone).
    #[uniffi::constructor]
    pub fn with_files(host: Arc<dyn NewPhoneHost>, storage: Arc<PizziniStorage>, files: Arc<dyn AttachmentFiles>, spool_dir: String, timing: TransferTimingRecord) -> Arc<Self> {
        let adapter = Arc::new(NewAdapter { host, storage, attachments_dir: String::new(), staging_dir: String::new(), spool_dir, files: Some(files) });
        Arc::new(Self { flow: NewPhoneFlow::new(adapter, timing.into()) })
    }

    /// Make the QR material and start listening. `device_public` (33 bytes) is the linking's own device key for the QR code.
    pub fn start(&self, kind: SnapshotKindRecord, device_public: Option<Vec<u8>>) -> Result<(), PizziniBackupError> {
        let dp = match device_public {
            None => None,
            Some(d) => Some(<[u8; 33]>::try_from(d).map_err(|_| invalid("a device public key is 33 bytes"))?),
        };
        if kind == SnapshotKindRecord::Backup {
            return Err(invalid("a transfer or a linking, not a backup"));
        }
        let _guard = runtime().enter();
        self.flow.start(kind.into(), dp);
        Ok(())
    }

    /// The text of the QR code to show while the phase is `Waiting`.
    pub fn qr_text(&self) -> Option<String> {
        self.flow.qr_text()
    }

    pub fn phase(&self) -> NewPhaseRecord {
        (&self.flow.phase()).into()
    }

    /// A connection arrived on the listener. Returns at once; a few handshakes may run at the same time, the first to succeed wins and
    /// the others (and connections of a source that failed too often) are closed.
    pub fn handle_connection(&self, transport: Arc<dyn TransferTransport>) {
        let flow = self.flow.clone();
        runtime().spawn(async move { flow.handle_connection(Arc::new(ForeignTransport(transport))).await });
    }

    pub fn confirm_check_number(&self) {
        self.flow.confirm_check_number();
    }
    pub fn reject_check_number(&self) {
        self.flow.reject_check_number();
    }
    pub fn cancel(&self) {
        self.flow.cancel();
    }
    /// The QR material of this transfer, to be kept sealed with the hash `NewPhoneHost.committed` gave, so that a relaunch can answer the
    /// old phone's late question (`resume_committed`). Valid after `start`.
    pub fn resume_material(&self) -> Option<ResumeMaterialRecord> {
        self.flow.resume_material().map(|(p, private)| ResumeMaterialRecord { qr_text: p.encoded(), private_key: private.to_vec() })
    }

    /// After a relaunch of a phone that committed and could not confirm: listen again, for the late window, with the kept material.
    pub fn resume_committed(&self, qr_text: String, private_key: Vec<u8>, snapshot_hash: Vec<u8>) -> Result<(), PizziniBackupError> {
        let payload = TransferQrPayload::parse(&qr_text).map_err(|_| invalid("not a transfer code"))?;
        let private: [u8; 32] = private_key.try_into().map_err(|_| invalid("the key is 32 bytes"))?;
        let hash: [u8; 32] = snapshot_hash.try_into().map_err(|_| invalid("the hash is 32 bytes"))?;
        let _guard = runtime().enter();
        self.flow.resume_committed(SnapshotKind::Transfer, payload, private, hash);
        Ok(())
    }

    /// "I erased the old phone."
    pub fn old_phone_is_erased(&self) {
        self.flow.old_phone_is_erased();
    }
    /// "Erase this copy and start over."
    pub fn erase_this_phone(&self) {
        self.flow.erase_this_phone();
    }
}

// ───── Linking a device: the main device (PROTOCOL 21.5) ───────────────

/// Where the main device is while it links a new device.
#[derive(Debug, Clone, PartialEq, uniffi::Enum)]
pub enum LinkPhaseRecord {
    Idle,
    Connecting,
    /// Show the six digits and ask whether they match the new device's.
    Checking { number: String },
    Sending { progress: f64 },
    /// Everything was sent; the new device imports and confirms.
    WaitingForNewDevice,
    /// The new device confirmed and the list that names it is published.
    Finished,
    Failed { failure: TransferFailureRecord },
}

impl From<&LinkPhase> for LinkPhaseRecord {
    fn from(p: &LinkPhase) -> Self {
        match p {
            LinkPhase::Idle => Self::Idle,
            LinkPhase::Connecting => Self::Connecting,
            LinkPhase::Checking { number } => Self::Checking { number: number.clone() },
            LinkPhase::Sending { progress } => Self::Sending { progress: *progress },
            LinkPhase::WaitingForNewDevice => Self::WaitingForNewDevice,
            LinkPhase::Finished => Self::Finished,
            LinkPhase::Failed(f) => Self::Failed { failure: (*f).into() },
        }
    }
}

/// What the platform does for the main device while it links (the main device stays online and keeps the identity).
#[uniffi::export(with_foreign)]
pub trait LinkHost: Send + Sync {
    /// Find the new device's service by name (NSD or Bonjour, local network only) and connect. May block.
    fn connect(&self, service_name: String, timeout_ms: u64) -> Result<Arc<dyn TransferTransport>, HostError>;
    fn on_phase(&self, phase: LinkPhaseRecord) -> Result<(), HostError>;
}

struct LinkAdapter {
    host: Arc<dyn LinkHost>,
    messenger: Arc<PizziniMessenger>,
    storage: Arc<PizziniStorage>,
    files: Arc<dyn AttachmentSource>,
}

impl LinkPlatform for LinkAdapter {
    fn connect<'a>(&'a self, service_name: &'a str, timeout: Duration) -> BoxFut<'a, Result<Arc<dyn Transport>, TransferError>> {
        let host = self.host.clone();
        let name = service_name.to_string();
        Box::pin(async move {
            match tokio::task::spawn_blocking(move || host.connect(name, timeout.as_millis() as u64)).await {
                Ok(Ok(t)) => Ok(Arc::new(ForeignTransport(t)) as Arc<dyn Transport>),
                _ => Err(TransferError::TimedOut),
            }
        })
    }
    fn prepare(&self, name: &str, device_public: &[u8]) -> Option<PreparedLinking> {
        self.messenger.messenger.prepare_linking(name, device_public)
    }
    fn plan(&self, provisioning: &LinkProvisioning) -> Result<(SnapshotPlan, Arc<dyn AttachmentSource>), SnapshotError> {
        let plan = self.storage.store.export_snapshot_plan(&*self.files, SnapshotKind::LinkedDevice, now_ms(), Some(provisioning))?;
        Ok((plan, self.files.clone()))
    }
    fn complete<'a>(&'a self, prepared: &'a PreparedLinking) -> BoxFut<'a, bool> {
        let m = self.messenger.messenger.clone();
        let p = prepared.clone();
        let handle = self.messenger.handle.clone();
        Box::pin(async move { handle.spawn(async move { m.complete_linking(&p).await }).await.unwrap_or(false) })
    }
    fn own_identity(&self) -> Vec<u8> {
        self.messenger.messenger.own_identity()
    }
    fn phase_changed(&self, phase: &LinkPhase) {
        let _ = self.host.on_phase(phase.into());
    }
}

/// The main device's side of linking a new device: the same encrypted local network channel and check number as a transfer, but this
/// device stays online and nothing is erased. The new device's side is `PizziniNewPhoneTransfer` with kind `LinkedDevice` and its own
/// key (`new_device_key_pair`) in the QR code. After the new device confirmed, `phase()` is `Finished` and the list that names it is
/// published.
#[derive(uniffi::Object)]
pub struct PizziniLinkSend {
    flow: LinkSendFlow,
}

#[uniffi::export]
impl PizziniLinkSend {
    #[uniffi::constructor]
    pub fn new(
        host: Arc<dyn LinkHost>,
        messenger: Arc<PizziniMessenger>,
        storage: Arc<PizziniStorage>,
        attachments_dir: String,
        timing: TransferTimingRecord,
    ) -> Arc<Self> {
        let adapter = Arc::new(LinkAdapter { host, messenger, storage, files: Arc::new(FsAttachmentSource::new(attachments_dir)) });
        Arc::new(Self { flow: LinkSendFlow::new(adapter, timing.into()) })
    }

    /// The text of the scanned QR code (version 2, with the new device's key). `name` is what the list of devices shows,
    /// `history_days` the text history to copy (none when absent). Returns at once; the flow runs on its own task.
    pub fn start(&self, qr_text: String, name: String, history_days: Option<u32>) -> Result<(), PizziniBackupError> {
        let payload = TransferQrPayload::parse(&qr_text).map_err(|_| invalid("not a link code"))?;
        if payload.device_public.is_none() {
            return Err(invalid("this is the code of a transfer, not of a device to be linked"));
        }
        let _guard = runtime().enter();
        self.flow.start(payload, name, history_days);
        Ok(())
    }

    pub fn phase(&self) -> LinkPhaseRecord {
        (&self.flow.phase()).into()
    }
    pub fn confirm_check_number(&self) {
        self.flow.confirm_check_number();
    }
    pub fn reject_check_number(&self) {
        self.flow.reject_check_number();
    }
    pub fn cancel(&self) {
        self.flow.cancel();
    }
}

// ───── A backup as a stream (the Storage Access Framework) ─────────────

/// Where a backup goes when the platform gives no file path: a stream of the Storage Access Framework, a document provider, a pipe.
/// The bytes arrive in order (header, then the records), `finish` once at the end. A failure aborts the backup; the platform deletes
/// the document it created (there is no rename on a stream).
#[uniffi::export(with_foreign)]
pub trait BackupSink: Send + Sync {
    fn write(&self, data: Vec<u8>) -> Result<(), HostError>;
    /// Everything was written: flush and make it durable.
    fn finish(&self) -> Result<(), HostError>;
}

/// Where a backup comes from when there is no file path: random access, because the reader reads the header first and then the
/// records in order.
#[uniffi::export(with_foreign)]
pub trait BackupSource: Send + Sync {
    /// The size of the whole file.
    fn length(&self) -> Result<u64, HostError>;
    /// Exactly `count` bytes from `offset`, or `Closed`.
    fn read_at(&self, offset: u64, count: u32) -> Result<Vec<u8>, HostError>;
}

struct CountingSink {
    sink: Arc<dyn BackupSink>,
    written: u64,
}

impl std::io::Write for CountingSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.sink.write(buf.to_vec()).map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "the backup sink refused a write"))?;
        self.written += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Write a backup of `storage` to `sink` as a stream, with no file of ours in between: the same bytes as `backup_write`.
#[uniffi::export]
pub fn backup_write_to_sink(
    storage: Arc<PizziniStorage>,
    attachments_dir: String,
    sink: Arc<dyn BackupSink>,
    set_key: Vec<u8>,
    set_salt: Vec<u8>,
    params: BackupParamsRecord,
    now_ms: u64,
) -> Result<BackupInfoRecord, PizziniBackupError> {
    let set_key = SetKey::from_bytes(set_key.try_into().map_err(|_| invalid("the set key is 32 bytes"))?);
    let salt: [u8; 32] = set_salt.try_into().map_err(|_| invalid("the set salt is 32 bytes"))?;
    let files: Arc<dyn AttachmentSource> = Arc::new(FsAttachmentSource::new(attachments_dir));
    let plan = storage.store.export_snapshot_plan(&*files, SnapshotKind::Backup, now_ms, None)?;
    let mut writer = BackupFileWriter::new(CountingSink { sink: sink.clone(), written: 0 }, &set_key, salt, params.into(), plan.total_length(), now_ms, None)?;
    let mut producer = plan.producer(files);
    while let Some(chunk) = producer.next_chunk()? {
        writer.write_chunk(&chunk)?;
    }
    let out = writer.finish()?;
    sink.finish().map_err(|_| PizziniBackupError::Io { reason: "finish".into() })?;
    Ok(BackupInfoRecord {
        path: String::new(),
        file_length: out.written,
        plaintext_length: plan.total_length(),
        chunk_count: plan.chunk_count(),
        created_at_ms: now_ms,
        snapshot_hash: producer.hash().ok_or(PizziniBackupError::Internal)?.to_vec(),
    })
}

/// A backup file that lives behind a foreign `BackupSource`: each pass over the file opens a new sequential reader that asks for
/// blocks of at most 64 KiB, so nothing but one block is in memory.
struct SourceOpener {
    source: Arc<dyn BackupSource>,
}

struct SourceReader {
    source: Arc<dyn BackupSource>,
    offset: u64,
    length: u64,
}

impl std::io::Read for SourceReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.offset >= self.length || buf.is_empty() {
            return Ok(0);
        }
        let want = (self.length - self.offset).min(buf.len() as u64).min(64 * 1024) as u32;
        let bytes = self.source.read_at(self.offset, want).map_err(|_| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "the backup source failed"))?;
        if bytes.is_empty() || bytes.len() > want as usize {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "the backup source returned a wrong length"));
        }
        buf[..bytes.len()].copy_from_slice(&bytes);
        self.offset += bytes.len() as u64;
        Ok(bytes.len())
    }
}

impl bfile::ReadOpener for SourceOpener {
    fn open(&self) -> std::io::Result<Box<dyn std::io::Read + Send>> {
        let length = self.source.length().map_err(|_| std::io::Error::new(std::io::ErrorKind::NotFound, "the backup source has no length"))?;
        Ok(Box::new(SourceReader { source: self.source.clone(), offset: 0, length }))
    }
}

#[uniffi::export]
impl PizziniBackupReader {
    /// Open a backup that is read through `source` (a Storage Access Framework stream) instead of a path. Everything else works as
    /// for `open`: header, unlock, verify, restore.
    #[uniffi::constructor]
    pub fn open_source(source: Arc<dyn BackupSource>) -> Result<Arc<Self>, PizziniBackupError> {
        Ok(Arc::new(Self { reader: Mutex::new(BackupFileReader::new(Arc::new(SourceOpener { source }))?) }))
    }
}

#[uniffi::export]
impl PizziniBackupReader {
    /// [`PizziniBackupReader::restore`] with the attachment files delivered to `files` (blocks, then `link` per row) instead of a folder.
    pub fn restore_with_files(
        &self,
        storage: Arc<PizziniStorage>,
        files: Arc<dyn AttachmentFiles>,
        accept_new_list_key: bool,
        now_ms: u64,
    ) -> Result<SnapshotSummaryRecord, PizziniBackupError> {
        let r = self.reader.lock().map_err(|_| PizziniBackupError::Internal)?;
        let summary = snapshot::verify(&*r)?;
        let mut sink = ForeignFilesSink(files.clone());
        let done = storage.store.import_snapshot(&*r, &summary, &mut sink, apply_options(accept_new_list_key, now_ms))?;
        storage.store.invalidate_restored_sessions().map_err(|e| PizziniBackupError::Storage { reason: e.to_string() })?;
        link_attachment_files(&storage, &*files)?;
        Ok(done.into())
    }
}
