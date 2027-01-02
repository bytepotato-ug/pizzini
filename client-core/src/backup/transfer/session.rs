//! The conversation of a device transfer on top of the secure channel (`TransferSession.swift`, PROTOCOL 21.3).
//!
//! ```text
//! new phone                            old phone
//!   Noise handshake                     Noise handshake
//!   both show the check number; the user confirms on both
//!   READY            ------------------>
//!                    <------------------ BEGIN(count, length, kind)
//!                    <------------------ CHUNK(i, bytes) ... in order
//!                    <------------------ END(sha256 of the stream)
//!   verify every chunk's position, the length and the hash,
//!   write the snapshot in one transaction, commit
//!   CONFIRMED(hash)  ------------------>
//!                                         compare the hash, then wipe this phone
//! ```
//!
//! If anything fails on the new phone it answers REJECTED (or just closes) and the old phone keeps all its data: the wipe only
//! ever follows CONFIRMED. The platform pieces (the user's confirmations, the import, the persisted "in doubt" flag) are hooks,
//! so the order of events is the same over a socket and over the in memory pipe of the tests.

use subtle::ConstantTimeEq;
use std::sync::Arc;

use super::channel::SecureChannel;
use super::frame::TransferFrame;
use super::BoxFut;
use crate::backup::error::{SnapshotError, TransferError};
use crate::backup::snapshot::{
    self, required_space, AttachmentSource, SnapshotKind, SnapshotPlan, SnapshotSummary, MAXIMUM_TOTAL_STREAM_LENGTH,
};
use crate::backup::spool::{ChunkSource, EncryptedChunkSpool};
use crate::backup::CHUNK_SIZE;

/// The most chunks a BEGIN may announce.
pub const MAXIMUM_CHUNKS: u32 = (MAXIMUM_TOTAL_STREAM_LENGTH / CHUNK_SIZE as u64) as u32 + 1;

/// Why the new phone answered REJECTED (the `u8` of the frame).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RejectReason {
    InvalidStream = 1,
    HashMismatch = 2,
    ImportFailed = 3,
    NotEmpty = 4,
    NewerThanApp = 5,
    NotEnoughSpace = 6,
}

impl RejectReason {
    /// The reason the new phone sends for a failed import (`TransferSession.receive` of Swift).
    pub fn for_error(e: &SnapshotError) -> RejectReason {
        match e {
            SnapshotError::NotEmptyInstall => RejectReason::NotEmpty,
            SnapshotError::NewerThanApp { .. } => RejectReason::NewerThanApp,
            SnapshotError::NotEnoughSpace => RejectReason::NotEnoughSpace,
            SnapshotError::HashMismatch | SnapshotError::Malformed(_) | SnapshotError::NotASnapshot => RejectReason::InvalidStream,
            _ => RejectReason::ImportFailed,
        }
    }
}

fn unexpected(frame: &TransferFrame) -> TransferError {
    TransferError::UnexpectedFrame(frame.type_byte())
}

// ---------------------------------------------------------------------------------------------------------------------
// Old phone
// ---------------------------------------------------------------------------------------------------------------------

/// What the old phone's platform does around [`send`].
pub trait SendHooks: Send {
    /// The old phone's user agreed (the check number matched). Default: nothing to wait for.
    fn user_confirmed(&mut self) -> BoxFut<'_, Result<(), TransferError>> {
        Box::pin(async { Ok(()) })
    }
    /// Right before END, the last point at which the new phone can still not have committed. It gets the stream's hash.
    fn before_end(&mut self, _hash: [u8; 32]) -> BoxFut<'_, Result<(), TransferError>> {
        Box::pin(async { Ok(()) })
    }
    fn progress(&mut self, _fraction: f64) {}
}

/// Hooks that do nothing.
pub struct NoSendHooks;
impl SendHooks for NoSendHooks {}

/// Send the snapshot and wait for the new phone's confirmation. Returns the stream hash once the new phone confirmed the
/// verified, committed snapshot; the caller then wipes. Fails (and the caller must NOT wipe) on every other outcome.
///
/// After `before_end` every failure that is not an explicit answer of the new phone is [`TransferError::OutcomeUnknown`]: the
/// caller must then treat the new phone as possibly holding the identity.
pub async fn send(
    plan: &SnapshotPlan,
    files: Arc<dyn AttachmentSource>,
    channel: &SecureChannel,
    hooks: &mut dyn SendHooks,
) -> Result<[u8; 32], TransferError> {
    // 1. The new phone's user confirmed the check numbers.
    let first = channel.receive().await?;
    match first {
        TransferFrame::Ready => {}
        TransferFrame::Abort => return Err(TransferError::Cancelled),
        other => return Err(unexpected(&other)),
    }
    // 2. Ours did too.
    hooks.user_confirmed().await?;

    // 3. The stream.
    channel
        .send(&TransferFrame::Begin { chunk_count: plan.chunk_count(), total_length: plan.total_length(), kind: plan.kind().raw() })
        .await?;
    let mut producer = plan.producer(files);
    let mut index: u32 = 0;
    while let Some(chunk) = producer.next_chunk()? {
        channel.send(&TransferFrame::Chunk { index, data: chunk }).await?;
        index += 1;
        hooks.progress(f64::from(index) / f64::from(plan.chunk_count().max(1)));
    }
    if index != plan.chunk_count() {
        return Err(TransferError::CountMismatch);
    }
    let hash = producer.hash().ok_or(TransferError::CountMismatch)?;
    hooks.before_end(hash).await?;
    let answer = async {
        channel.send(&TransferFrame::End { hash }).await?;
        // 4. The new phone's answer.
        channel.receive().await
    }
    .await
    // END may have arrived whole: the new phone may have committed.
    .map_err(|_| TransferError::OutcomeUnknown)?;
    match answer {
        TransferFrame::Confirmed { hash: echoed } => {
            if !bool::from(echoed.ct_eq(&hash)) {
                return Err(TransferError::HashMismatch);
            }
            Ok(hash)
        }
        TransferFrame::Rejected { reason } => Err(TransferError::PeerRejected(reason)),
        TransferFrame::Abort => Err(TransferError::Cancelled),
        other => Err(unexpected(&other)),
    }
}

/// Old phone, after `OutcomeUnknown`: a fresh connection (a new handshake with the same QR material) over which the new phone
/// can still say CONFIRMED. Sends CONFIRMED with `expected` as the question "did you commit this snapshot?"; the new phone
/// answers with the same frame only if the hash is the one it committed. Returns `Ok` only on that answer.
pub async fn ask_for_late_confirmation(channel: &SecureChannel, expected: [u8; 32]) -> Result<(), TransferError> {
    channel.send(&TransferFrame::Confirmed { hash: expected }).await?;
    match channel.receive().await? {
        TransferFrame::Confirmed { hash } if bool::from(hash.ct_eq(&expected)) => Ok(()),
        TransferFrame::Confirmed { .. } => Err(TransferError::HashMismatch),
        TransferFrame::Rejected { reason } => Err(TransferError::PeerRejected(reason)),
        TransferFrame::Abort => Err(TransferError::Cancelled),
        _ => Err(TransferError::UnexpectedFrame(0)),
    }
}

/// New phone, committed but unconfirmed: answer the old phone's question on a fresh connection. Only a question carrying the
/// hash of the committed snapshot is answered; anything else just ends the connection.
pub async fn answer_late_confirmation(channel: &SecureChannel, committed_hash: [u8; 32]) -> Result<(), TransferError> {
    match channel.receive().await? {
        TransferFrame::Confirmed { hash } if bool::from(hash.ct_eq(&committed_hash)) => {}
        _ => return Err(TransferError::HashMismatch),
    }
    channel.send(&TransferFrame::Confirmed { hash: committed_hash }).await
}

// ---------------------------------------------------------------------------------------------------------------------
// New phone
// ---------------------------------------------------------------------------------------------------------------------

/// What the new phone's platform does around [`receive`].
pub trait ReceiveHooks: Send {
    fn progress(&mut self, _fraction: f64) {}
    /// All chunks are in; verification and import begin.
    fn importing(&mut self) {}
    /// Free bytes where the spool lives, `None` when unknown.
    fn available_space(&mut self) -> Option<u64> {
        None
    }
    /// Run the import (verified summary in, everything committed or nothing). Only called after every chunk and the total hash
    /// checked out. The confirmation is sent after it returned `Ok`.
    fn apply<'a>(&'a mut self, source: &'a dyn ChunkSource, summary: &'a SnapshotSummary) -> BoxFut<'a, Result<(), SnapshotError>>;
}

/// Receive, verify and import. `expected` restricts the kind a BEGIN may announce (a linking expects kind 3 and refuses
/// every other, and the other way round).
pub async fn receive(
    channel: &SecureChannel,
    spool: &EncryptedChunkSpool,
    hooks: &mut dyn ReceiveHooks,
    expected: Option<SnapshotKind>,
) -> Result<(), TransferError> {
    let mut committed = false;
    let outcome = receive_inner(channel, spool, hooks, expected, &mut committed).await;
    match outcome {
        Ok(()) => {
            spool.destroy();
            Ok(())
        }
        Err(e) => {
            if !committed && !matches!(e, TransferError::Snapshot(_)) {
                let _ = channel.send(&TransferFrame::Abort).await;
            }
            spool.destroy();
            Err(e)
        }
    }
}

async fn receive_inner(
    channel: &SecureChannel,
    spool: &EncryptedChunkSpool,
    hooks: &mut dyn ReceiveHooks,
    expected: Option<SnapshotKind>,
    committed: &mut bool,
) -> Result<(), TransferError> {
    channel.send(&TransferFrame::Ready).await?;
    let (count, total, kind_raw) = match channel.receive().await? {
        TransferFrame::Begin { chunk_count, total_length, kind } => (chunk_count, total_length, kind),
        _ => return Err(TransferError::UnexpectedFrame(0)),
    };
    let announced_kind = SnapshotKind::from_raw(kind_raw);
    let ok = (1..=MAXIMUM_CHUNKS).contains(&count)
        && (1..=MAXIMUM_TOTAL_STREAM_LENGTH).contains(&total)
        && u64::from(count) == total.div_ceil(CHUNK_SIZE as u64)
        && announced_kind.is_some()
        && (expected.is_none() || announced_kind == expected);
    if !ok {
        return Err(TransferError::MalformedFrame);
    }
    // Refuse before the first byte is stored if the phone cannot hold it.
    if let Some(free) = hooks.available_space() {
        if free < required_space(total) {
            let _ = channel.send(&TransferFrame::Rejected { reason: RejectReason::NotEnoughSpace as u8 }).await;
            return Err(SnapshotError::NotEnoughSpace.into());
        }
    }

    let mut expected_index: u32 = 0;
    let mut received: u64 = 0;
    while expected_index < count {
        let frame = channel.receive().await?;
        let TransferFrame::Chunk { index, data } = frame else {
            if matches!(frame, TransferFrame::Abort) {
                return Err(TransferError::Cancelled);
            }
            return Err(unexpected(&frame));
        };
        if index != expected_index {
            return Err(TransferError::ChunkOutOfOrder);
        }
        let is_last = index == count - 1;
        if !(data.len() == CHUNK_SIZE || is_last) {
            return Err(TransferError::MalformedFrame);
        }
        spool.append(&data)?;
        received += data.len() as u64;
        expected_index += 1;
        hooks.progress(f64::from(expected_index) / f64::from(count));
    }
    if received != total {
        return Err(TransferError::CountMismatch);
    }
    let announced_hash = match channel.receive().await? {
        TransferFrame::End { hash } => hash,
        _ => return Err(TransferError::UnexpectedFrame(0)),
    };

    hooks.importing();
    let summary = snapshot::verify(spool).map_err(|_| TransferError::HashMismatch)?;
    if !bool::from(summary.hash.ct_eq(&announced_hash)) || summary.total_length != total || summary.chunk_count != count as usize {
        return Err(TransferError::HashMismatch);
    }
    // BEGIN named a kind (and the caller checked it); the stream's own header must say the same, or a sender could announce a
    // kind this phone accepts and carry another one.
    if Some(summary.kind) != announced_kind {
        return Err(TransferError::MalformedFrame);
    }
    if let Err(error) = hooks.apply(spool, &summary).await {
        let reason = RejectReason::for_error(&error);
        let _ = channel.send(&TransferFrame::Rejected { reason: reason as u8 }).await;
        return Err(error.into());
    }
    *committed = true;
    if channel.send(&TransferFrame::Confirmed { hash: summary.hash }).await.is_err() {
        // Committed, but the old phone was not told. Not a failure the caller may retry: the identity is on this phone now.
        return Err(TransferError::ConfirmationNotSent);
    }
    Ok(())
}
