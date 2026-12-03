//! The transport frames of a transfer (PROTOCOL 21.3, `TransferFrame` of `TransferChannel.swift`).
//!
//! | Type | Name | Body | Direction |
//! |---|---|---|---|
//! | `0x10` | READY | empty | new to old |
//! | `0x01` | BEGIN | `u32 chunk_count \|\| u64 total_length \|\| u8 kind` | old to new |
//! | `0x02` | CHUNK | `u32 index \|\| chunk bytes` | old to new |
//! | `0x03` | END | `[32]` stream hash | old to new |
//! | `0x11` | CONFIRMED | `[32]` the same hash | new to old |
//! | `0x12` | REJECTED | `u8 reason` | new to old |
//! | `0x1F` | ABORT | empty | either |

use crate::backup::error::TransferError;
use crate::backup::{ByteReader, PutBe, CHUNK_SIZE};

/// A decoded frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferFrame {
    /// old to new: snapshot stream announcement.
    Begin { chunk_count: u32, total_length: u64, kind: u8 },
    /// old to new: one plaintext snapshot chunk.
    Chunk { index: u32, data: Vec<u8> },
    /// old to new: SHA-256 over the whole snapshot stream (the trailer's value).
    End { hash: [u8; 32] },
    /// new to old: the user confirmed the check numbers match; send.
    Ready,
    /// new to old: the snapshot was verified AND committed; carries the hash back.
    Confirmed { hash: [u8; 32] },
    /// new to old: the snapshot could not be imported (the old phone keeps everything).
    Rejected { reason: u8 },
    /// either direction: stop.
    Abort,
}

/// Largest body: 128 KiB minus the room for tag and type.
const MAXIMUM_BODY: usize = 128 * 1024 - 64;

impl TransferFrame {
    pub fn type_byte(&self) -> u8 {
        match self {
            TransferFrame::Begin { .. } => 0x01,
            TransferFrame::Chunk { .. } => 0x02,
            TransferFrame::End { .. } => 0x03,
            TransferFrame::Ready => 0x10,
            TransferFrame::Confirmed { .. } => 0x11,
            TransferFrame::Rejected { .. } => 0x12,
            TransferFrame::Abort => 0x1F,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut d = vec![self.type_byte()];
        match self {
            TransferFrame::Begin { chunk_count, total_length, kind } => {
                d.put_u32(*chunk_count);
                d.put_u64(*total_length);
                d.push(*kind);
            }
            TransferFrame::Chunk { index, data } => {
                d.put_u32(*index);
                d.extend_from_slice(data);
            }
            TransferFrame::End { hash } | TransferFrame::Confirmed { hash } => d.extend_from_slice(hash),
            TransferFrame::Rejected { reason } => d.push(*reason),
            TransferFrame::Ready | TransferFrame::Abort => {}
        }
        d
    }

    pub fn decode(bytes: &[u8]) -> Result<TransferFrame, TransferError> {
        let Some((&ty, body)) = bytes.split_first() else { return Err(TransferError::MalformedFrame) };
        if bytes.len() > MAXIMUM_BODY + 16 {
            return Err(TransferError::MalformedFrame);
        }
        let mut r = ByteReader::new(body);
        let bad = || TransferError::MalformedFrame;
        let finish = |r: &ByteReader, f: TransferFrame| if r.remaining() == 0 { Ok(f) } else { Err(TransferError::MalformedFrame) };
        match ty {
            0x01 => {
                let chunk_count = r.u32().ok_or_else(bad)?;
                let total_length = r.u64().ok_or_else(bad)?;
                let kind = r.u8().ok_or_else(bad)?;
                finish(&r, TransferFrame::Begin { chunk_count, total_length, kind })
            }
            0x02 => {
                let index = r.u32().ok_or_else(bad)?;
                let rest = r.take(r.remaining()).ok_or_else(bad)?;
                if rest.is_empty() || rest.len() > CHUNK_SIZE {
                    return Err(TransferError::MalformedFrame);
                }
                Ok(TransferFrame::Chunk { index, data: rest.to_vec() })
            }
            0x03 => {
                let hash: [u8; 32] = r.take(32).ok_or_else(bad)?.try_into().unwrap();
                finish(&r, TransferFrame::End { hash })
            }
            0x10 => finish(&r, TransferFrame::Ready),
            0x11 => {
                let hash: [u8; 32] = r.take(32).ok_or_else(bad)?.try_into().unwrap();
                finish(&r, TransferFrame::Confirmed { hash })
            }
            0x12 => {
                let reason = r.u8().ok_or_else(bad)?;
                finish(&r, TransferFrame::Rejected { reason })
            }
            0x1F => finish(&r, TransferFrame::Abort),
            other => Err(TransferError::UnexpectedFrame(other)),
        }
    }
}
