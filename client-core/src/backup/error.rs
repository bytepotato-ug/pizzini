//! The error enums of the backup code. They mirror `BackupError`, `SnapshotError` and `TransferError` of the Swift code case by
//! case, so a decision recorded from Swift names the same case here.

use std::fmt;

/// `BackupError`: the backup file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupError {
    NotABackup,
    UnsupportedVersion(u16),
    MalformedHeader,
    UnacceptableKdfParameters,
    /// Chunk 0 did not authenticate: almost always the wrong recovery key, otherwise a damaged file.
    WrongKeyOrDamaged,
    /// A later chunk did not authenticate: damaged, reordered, swapped or spliced from another file.
    ChunkAuthenticationFailed { index: u32 },
    Truncated,
    TrailingData,
    ChunkLengthMismatch { index: u32 },
    WriterMisuse,
    /// The file could not be read or written (the kind of the I/O error; it never carries key material).
    Io(String),
}

/// `SnapshotError`: the snapshot stream, the import and the carriers it reads from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotError {
    NotASnapshot,
    NewerThanApp { snapshot: u32, app: u32 },
    Malformed(String),
    HashMismatch,
    NotEmptyInstall,
    SourceChanged,
    TooLarge,
    ChunkOrderViolation,
    Storage(String),
    NotEnoughSpace,
    /// The backup was made before devices had keys: restoring it cannot bring back the list key that contacts pinned.
    /// Nothing was restored; the user decides (docs/DEVICES-AND-BACKUP.md section 3).
    ListKeyWouldBeRenewed,
    /// The backup file carrier failed (wrong key, damaged, truncated).
    Backup(BackupError),
}

/// `TransferError`: the channel and the byte protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferError {
    HandshakeFailed,
    FrameAuthenticationFailed,
    FrameTooLarge,
    UnexpectedFrame(u8),
    ConnectionClosed,
    MalformedFrame,
    ChunkOutOfOrder,
    CountMismatch,
    HashMismatch,
    PeerRejected(u8),
    Cancelled,
    TimedOut,
    NotOnLocalNetwork,
    /// Old phone: the whole snapshot including END went out, but the new phone's answer never arrived intact. The new
    /// phone may have committed.
    OutcomeUnknown,
    /// New phone: the snapshot is committed but CONFIRMED could not be sent.
    ConfirmationNotSent,
    /// Too many failed handshakes: someone may be interfering.
    TooManyAttempts,
    NotEnoughSpace,
    /// A snapshot error on the way (the new phone could not import; the old phone was told with REJECTED).
    Snapshot(SnapshotError),
}

impl From<BackupError> for SnapshotError {
    fn from(e: BackupError) -> Self {
        SnapshotError::Backup(e)
    }
}

impl From<SnapshotError> for TransferError {
    fn from(e: SnapshotError) -> Self {
        TransferError::Snapshot(e)
    }
}

impl From<std::io::Error> for BackupError {
    fn from(e: std::io::Error) -> Self {
        BackupError::Io(e.kind().to_string())
    }
}

impl From<std::io::Error> for SnapshotError {
    fn from(e: std::io::Error) -> Self {
        SnapshotError::Storage(e.kind().to_string())
    }
}

impl fmt::Display for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for BackupError {}
impl std::error::Error for SnapshotError {}
impl std::error::Error for TransferError {}
