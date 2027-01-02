//! Attachments, the protocol part (PROTOCOL.md section 12): the `FileChunkEnvelope` codec, the size limits, the
//! filename sanitizer, the tier classifier, the sender side cut into chunks and the receiver state machine. A port of
//! `pizzini/pizzini/Attachments/FileChunkEnvelope.swift`, `AttachmentReassembler.swift`, `AttachmentTier.swift` and
//! `FilenameSanitizer.swift`. Not here: metadata stripping (`MetadataStripper.swift`), the sandbox, the pickers and the
//! previews, which are platform work.
//!
//! There is no attachment encryption layer and no integrity hash of the file: each chunk is one sealed pairwise
//! message (kind `0x05`) or one sender key message (kind `0x0A`), and the only check on the assembled file is that the
//! chunk sizes add up to `total_size` (`AttachmentReassembler.swift:397`).
//!
//! The module does no I/O and reads no clock. Times are unix seconds as `f64`, passed in by the caller. The chunk bytes
//! of an unfinished transfer live behind the [`ChunkStore`] trait: [`MemoryChunkStore`] keeps them in memory (the
//! default), a host that wants to spool to disk like the Swift client implements the trait. The memory caps of Swift
//! are kept (32 open transfers per sender, 256 MiB in flight in total), whatever the store.
//!
//! Group transfers need one more rule that lives in the app, not in the reassembler (`ChatStoreGroups.swift`
//! `handleGroupFileChunk`, `groupAttachmentRouting`): the group id of a transfer is remembered under
//! `sender || attachment_id` on its first chunk, and a later chunk with another group id discards the partial transfer
//! ([`Reassembler::discard`]). Use one `Reassembler` per kind of chat, as Swift does (`ChatStore.swift:467-481`), so the
//! same sender and id in a 1:1 chat and in a group never meet.

use std::collections::{BTreeMap, HashMap};

use icu_normalizer::ComposingNormalizerBorrowed;
use sha2::{Digest, Sha256};
use unicode_segmentation::UnicodeSegmentation;

/// Limits and fixed names, with the Swift constant each one is.
pub mod limits {
    /// File bytes per chunk (`FileChunkEnvelope.swift:44`, `maxChunkPlaintextBytes`).
    pub const MAX_CHUNK_PLAINTEXT_BYTES: usize = 64 * 1024;
    /// `chunk_count` ceiling (:49).
    pub const MAX_CHUNK_COUNT: u32 = 1024;
    /// Wire cap of the filename (:53).
    pub const MAX_FILENAME_BYTES: usize = 1024;
    /// Wire cap of the MIME string (:55).
    pub const MAX_MIME_BYTES: usize = 256;
    /// `MAX_CHUNK_COUNT * MAX_CHUNK_PLAINTEXT_BYTES`, 64 MiB (:64).
    pub const MAX_TOTAL_SIZE: u64 = MAX_CHUNK_COUNT as u64 * MAX_CHUNK_PLAINTEXT_BYTES as u64;
    /// Byte cap of a sanitized filename (`FilenameSanitizer.swift:14`).
    pub const SANITIZER_MAX_LENGTH: usize = 255;
    /// What an empty sanitized name becomes (`FilenameSanitizer.swift:18`).
    pub const SANITIZER_FALLBACK_NAME: &str = "untitled";
    /// Lifetime of an unfinished transfer and of the memory of a finished one, 24 h (`AttachmentReassembler.swift:78`).
    pub const PARTIAL_TTL_SECS: f64 = 24.0 * 60.0 * 60.0;
    /// Open transfers per sender (:87).
    pub const PER_PEER_PENDING_CAP: usize = 32;
    /// Bytes of unfinished transfers across all senders, 256 MiB (:97).
    pub const GLOBAL_IN_FLIGHT_BYTE_BUDGET: u64 = 256 * 1024 * 1024;
}

/// A voice note is an ordinary attachment with this MIME and file name (`VoiceNotes/VoiceNoteViews.swift:4-5`,
/// PROTOCOL.md 12.4).
pub const VOICE_NOTE_MIME: &str = "audio/opus";
pub const VOICE_NOTE_FILENAME: &str = "voice-note.caf";

// ---------------------------------------------------------------------------------------------------------------
// The codec
// ---------------------------------------------------------------------------------------------------------------

/// `FileChunkEnvelope.CodecError` (:66). `name()` is the Swift case name, used by the golden vectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    Truncated,
    OversizedChunkCount,
    OversizedTotalSize,
    OversizedFilename,
    OversizedMime,
    ChunkIndexOutOfRange,
    OversizedChunk,
}

impl CodecError {
    pub fn name(self) -> &'static str {
        match self {
            CodecError::Truncated => "truncated",
            CodecError::OversizedChunkCount => "oversizedChunkCount",
            CodecError::OversizedTotalSize => "oversizedTotalSize",
            CodecError::OversizedFilename => "oversizedFilename",
            CodecError::OversizedMime => "oversizedMime",
            CodecError::ChunkIndexOutOfRange => "chunkIndexOutOfRange",
            CodecError::OversizedChunk => "oversizedChunk",
        }
    }
}

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}
impl std::error::Error for CodecError {}

/// The inner plaintext of a file chunk (`FileChunkEnvelope.swift:5-18`). For 1:1 it follows the kind byte `0x05`, for
/// groups it is the plaintext of the sender key message and has no kind byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChunkEnvelope {
    pub attachment_id: [u8; 16],
    pub total_size: u64,
    pub chunk_index: u32,
    pub chunk_count: u32,
    pub mime: String,
    pub filename: String,
    pub chunk_bytes: Vec<u8>,
}

impl FileChunkEnvelope {
    /// Wire form: `[16] id || u64 total || u32 index || u32 count || u16 mime_len || mime || u16 filename_len ||
    /// filename || chunk bytes` (`:117-135`). Like Swift this does not validate the fields against the decoder's
    /// limits (a receiver rejects them), only that each length fits its `u16`, where Swift would trap.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let mime = self.mime.as_bytes();
        let filename = self.filename.as_bytes();
        let mime_len = u16::try_from(mime.len()).map_err(|_| CodecError::OversizedMime)?;
        let fn_len = u16::try_from(filename.len()).map_err(|_| CodecError::OversizedFilename)?;
        let mut out = Vec::with_capacity(16 + 8 + 4 + 4 + 2 + mime.len() + 2 + filename.len() + self.chunk_bytes.len());
        out.extend_from_slice(&self.attachment_id);
        out.extend_from_slice(&self.total_size.to_be_bytes());
        out.extend_from_slice(&self.chunk_index.to_be_bytes());
        out.extend_from_slice(&self.chunk_count.to_be_bytes());
        out.extend_from_slice(&mime_len.to_be_bytes());
        out.extend_from_slice(mime);
        out.extend_from_slice(&fn_len.to_be_bytes());
        out.extend_from_slice(filename);
        out.extend_from_slice(&self.chunk_bytes);
        Ok(out)
    }

    /// Decode with every rejection of `FileChunkEnvelope.decode` (`:143-170`), in the same order, so the error is the
    /// same one Swift reports: truncation while reading the fixed header, then `chunk_count` outside `1..=1024`, then
    /// `total_size` over 64 MiB, then `chunk_index >= chunk_count`, then the MIME length (checked before its bytes are
    /// read), then the filename length, then the size of the rest. Bytes that are not UTF-8 in the MIME or the
    /// filename decode to the empty string, not to an error.
    pub fn decode(data: &[u8]) -> Result<FileChunkEnvelope, CodecError> {
        let mut c = Cursor { buf: data };
        let attachment_id: [u8; 16] = c.take(16).ok_or(CodecError::Truncated)?.try_into().unwrap();
        let total_size = u64::from_be_bytes(c.take(8).ok_or(CodecError::Truncated)?.try_into().unwrap());
        let chunk_index = u32::from_be_bytes(c.take(4).ok_or(CodecError::Truncated)?.try_into().unwrap());
        let chunk_count = u32::from_be_bytes(c.take(4).ok_or(CodecError::Truncated)?.try_into().unwrap());
        if chunk_count == 0 || chunk_count > limits::MAX_CHUNK_COUNT {
            return Err(CodecError::OversizedChunkCount);
        }
        if total_size > limits::MAX_TOTAL_SIZE {
            return Err(CodecError::OversizedTotalSize);
        }
        if chunk_index >= chunk_count {
            return Err(CodecError::ChunkIndexOutOfRange);
        }
        let mime_len = u16::from_be_bytes(c.take(2).ok_or(CodecError::Truncated)?.try_into().unwrap()) as usize;
        if mime_len > limits::MAX_MIME_BYTES {
            return Err(CodecError::OversizedMime);
        }
        let mime = lossy_empty(c.take(mime_len).ok_or(CodecError::Truncated)?);
        let fn_len = u16::from_be_bytes(c.take(2).ok_or(CodecError::Truncated)?.try_into().unwrap()) as usize;
        if fn_len > limits::MAX_FILENAME_BYTES {
            return Err(CodecError::OversizedFilename);
        }
        let filename = lossy_empty(c.take(fn_len).ok_or(CodecError::Truncated)?);
        let rest = c.buf;
        if rest.len() > limits::MAX_CHUNK_PLAINTEXT_BYTES {
            return Err(CodecError::OversizedChunk);
        }
        Ok(FileChunkEnvelope { attachment_id, total_size, chunk_index, chunk_count, mime, filename, chunk_bytes: rest.to_vec() })
    }
}

/// `String(data:encoding:.utf8) ?? ""`. Foundation drops one leading byte order mark (EF BB BF) from valid UTF-8;
/// the golden vectors `decode_mime_with_bom` and `decode_filename_with_bom` pin that.
fn lossy_empty(b: &[u8]) -> String {
    match String::from_utf8(b.to_vec()) {
        Ok(s) => s.strip_prefix('\u{FEFF}').map(str::to_string).unwrap_or(s),
        Err(_) => String::new(),
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
}
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.buf.len() < n {
            return None;
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Some(head)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Sender side: the cut into chunks
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitError {
    /// More than 1024 chunks, so more than 64 MiB: the sender refuses the file
    /// (`ChatStore.swift:2685`, `ChatStoreGroups.swift:935`).
    TooLarge,
}

/// Chunks of a file of `size` bytes: `ceil(size / 65536)`, at least one, so an empty file is one empty chunk
/// (`ChatStore.swift:2684`, `FileChunkEnvelope.chunkCount(forSize:)`).
pub fn chunk_count_for_size(size: u64) -> u64 {
    let chunk = limits::MAX_CHUNK_PLAINTEXT_BYTES as u64;
    (size.div_ceil(chunk)).max(1)
}

/// Cut `bytes` into the chunk envelopes of one attachment, in index order, each carrying the same id, total size,
/// chunk count, MIME and filename (`FileChunkEnvelope.split`, the loop of `ChatStore.sendFile`,
/// `ChatStore.swift:2682-2700`). The caller picks the 16 random bytes of `attachment_id`, sanitizes the filename
/// ([`sanitize_filename`]), refuses a blocked type ([`is_blocked_at_send`]) and strips metadata first. Every chunk is
/// then one sealed SEND with its own message id and its own delivery token (PROTOCOL.md 12.2); the sender needs at
/// least as many tokens as chunks before it starts.
pub fn split(attachment_id: [u8; 16], mime: &str, filename: &str, bytes: &[u8]) -> Result<Vec<FileChunkEnvelope>, SplitError> {
    let count = chunk_count_for_size(bytes.len() as u64);
    if count > limits::MAX_CHUNK_COUNT as u64 {
        return Err(SplitError::TooLarge);
    }
    let size = limits::MAX_CHUNK_PLAINTEXT_BYTES;
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        let start = i * size;
        let end = (start + size).min(bytes.len());
        out.push(FileChunkEnvelope {
            attachment_id,
            total_size: bytes.len() as u64,
            chunk_index: i as u32,
            chunk_count: count as u32,
            mime: mime.to_string(),
            filename: filename.to_string(),
            chunk_bytes: bytes[start..end].to_vec(),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------------
// Filename sanitizer
// ---------------------------------------------------------------------------------------------------------------

/// `FilenameSanitizer.sanitize` (`FilenameSanitizer.swift:32`): NFC, drop bidi controls (U+202A..U+202E,
/// U+2066..U+2069), `/`, `\`, NUL and the ASCII controls and DEL, strip leading dots, trim Unicode space separators from both ends, `"untitled"` when nothing is left,
/// cap at 255 UTF-8 bytes keeping the last extension, trimming the stem by whole grapheme clusters. Repeated until the
/// name stops changing, which makes it idempotent (the Swift fix described there).
pub fn sanitize_filename(raw: &str) -> String {
    let mut current = sanitize_once(raw);
    for _ in 0..8 {
        let next = sanitize_once(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

/// Characters Foundation's `CharacterSet.whitespaces` holds that survive the control strip: general category Zs
/// (TAB is already gone).
fn is_whitespace(c: char) -> bool {
    matches!(c as u32, 0x20 | 0xA0 | 0x1680 | 0x2000..=0x200A | 0x202F | 0x205F | 0x3000)
}

fn sanitize_once(raw: &str) -> String {
    let normalizer = ComposingNormalizerBorrowed::new_nfc();
    let normalized = normalizer.normalize(raw);
    let mut scrubbed = String::with_capacity(normalized.len());
    for c in normalized.chars() {
        let v = c as u32;
        if matches!(v, 0x202A..=0x202E | 0x2066..=0x2069) {
            continue;
        }
        if c == '/' || c == '\\' || c == '\0' {
            continue;
        }
        if v < 0x20 || v == 0x7F {
            continue;
        }
        scrubbed.push(c);
    }
    // Leading dots, one scalar at a time (`unicodeScalars.first == "."`; the Swift fix, a Character based strip kept
    // the dot of `.` + combining mark).
    let scrubbed = scrubbed.trim_start_matches('.');
    let scrubbed = scrubbed.trim_matches(is_whitespace).to_string();
    if scrubbed.is_empty() || scrubbed == "." || scrubbed == ".." {
        return limits::SANITIZER_FALLBACK_NAME.to_string();
    }
    let max = limits::SANITIZER_MAX_LENGTH;
    if scrubbed.len() <= max {
        return scrubbed;
    }
    let ext = trailing_extension(&scrubbed);
    let ext_with_dot_len = ext.as_ref().map(|e| e.len() + 1).unwrap_or(0);
    if ext_with_dot_len >= max {
        // Stem budget is not positive: cut the whole name by bytes (the Swift fix: it cut by characters).
        return trim_to_bytes(&scrubbed, max);
    }
    let stem_budget = max - ext_with_dot_len;
    let stem = match &ext {
        Some(e) if scrubbed.ends_with(&format!(".{e}")) => &scrubbed[..scrubbed.len() - e.len() - 1],
        _ => scrubbed.as_str(),
    };
    let mut out = trim_to_bytes(stem, stem_budget);
    if let Some(e) = &ext {
        out.push('.');
        out.push_str(e);
    }
    out
}

/// Remove whole grapheme clusters from the end until at most `budget` bytes are left (`String.removeLast()` in a
/// loop).
fn trim_to_bytes(s: &str, budget: usize) -> String {
    let mut graphemes: Vec<&str> = s.graphemes(true).collect();
    let mut len = s.len();
    while len > budget {
        match graphemes.pop() {
            Some(g) => len -= g.len(),
            None => break,
        }
    }
    graphemes.concat()
}

/// `FilenameSanitizer.trailingExtension(of:)` (`:138`): what follows the last `.` (a whole grapheme cluster equal to
/// `"."`), `None` when there is no dot or nothing follows it.
pub fn trailing_extension(name: &str) -> Option<String> {
    let mut offset = None;
    let mut pos = 0;
    for g in name.graphemes(true) {
        if g == "." {
            offset = Some(pos + g.len());
        }
        pos += g.len();
    }
    let ext = &name[offset?..];
    (!ext.is_empty()).then(|| ext.to_string())
}

// ---------------------------------------------------------------------------------------------------------------
// Tier classifier
// ---------------------------------------------------------------------------------------------------------------

/// `AttachmentTier` (`AttachmentTier.swift:26`). `as_str()` is the Swift raw value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentTier {
    TextFamily,
    Archive,
    MediaStripAndWarn,
    AuthorLeakingDoc,
    CodeOnTap,
}

impl AttachmentTier {
    pub fn as_str(self) -> &'static str {
        match self {
            AttachmentTier::TextFamily => "textFamily",
            AttachmentTier::Archive => "archive",
            AttachmentTier::MediaStripAndWarn => "mediaStripAndWarn",
            AttachmentTier::AuthorLeakingDoc => "authorLeakingDoc",
            AttachmentTier::CodeOnTap => "codeOnTap",
        }
    }
}

const DESKTOP_EXECUTE: &[&str] = &["exe", "dll", "bat", "cmd", "command", "applescript", "scpt", "app", "msi", "ps1", "vbs", "jar"];
const IOS_EXECUTE_ON_TAP: &[&str] = &["mobileconfig", "shortcut", "svg"];
const AUTHOR_LEAKING: &[&str] = &["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "iwa", "pages", "numbers", "key", "epub"];
const MEDIA: &[&str] = &["jpg", "jpeg", "heic", "heif", "png", "webp", "tiff", "tif", "gif", "mp4", "mov", "m4v", "mp3", "m4a", "wav", "aac"];
const ARCHIVE: &[&str] = &["zip", "7z", "tar", "gz", "tgz", "bz2", "tbz2", "xz", "rar"];

/// Swift's `lowercased()`: the lowercase mapping of each scalar on its own (no final sigma rule).
fn lowercased(s: &str) -> String {
    s.chars().flat_map(char::to_lowercase).collect()
}

/// The extension `tier(forFilename:)` looks at: after the last `.`, empty when there is none (`:44-50`).
fn tier_extension(lower: &str) -> String {
    trailing_extension(lower).unwrap_or_default()
}

/// The extension the two send and receive gates look at: the LAST non-empty piece of `split(separator: ".")`
/// (`:70`, `:144`). Unlike [`tier_extension`] a name without a dot is its own "extension" (a file called `svg` is
/// blocked) and a trailing dot is ignored (`a.svg.` is blocked). Kept as Swift has it.
fn split_extension(lower: &str) -> String {
    let mut last = String::new();
    let mut piece = String::new();
    for g in lower.graphemes(true) {
        if g == "." {
            if !piece.is_empty() {
                last = std::mem::take(&mut piece);
            }
        } else {
            piece.push_str(g);
        }
    }
    if !piece.is_empty() {
        last = piece;
    }
    last
}

/// `AttachmentTierClassifier.tier(forFilename:)` (`:43`), by the extension of the (sanitized) name. Order: code on tap
/// (the union of both executable sets), author leaking documents, media, archives, text family for everything else.
pub fn tier_for_filename(filename: &str) -> AttachmentTier {
    let ext = tier_extension(&lowercased(filename));
    let ext = ext.as_str();
    if IOS_EXECUTE_ON_TAP.contains(&ext) || DESKTOP_EXECUTE.contains(&ext) {
        AttachmentTier::CodeOnTap
    } else if AUTHOR_LEAKING.contains(&ext) {
        AttachmentTier::AuthorLeakingDoc
    } else if MEDIA.contains(&ext) {
        AttachmentTier::MediaStripAndWarn
    } else if ARCHIVE.contains(&ext) {
        AttachmentTier::Archive
    } else {
        AttachmentTier::TextFamily
    }
}

/// `isBlockedAtSend(filename:)` (`:68`): types that run when tapped on iOS (`.mobileconfig`, `.shortcut`, `.svg`).
/// A sender policy, not a wire rule.
pub fn is_blocked_at_send(filename: &str) -> bool {
    IOS_EXECUTE_ON_TAP.contains(&split_extension(&lowercased(filename)).as_str())
}

/// `isDesktopExecutable(filename:)` (`:142`): the receive side red banner.
pub fn is_desktop_executable(filename: &str) -> bool {
    DESKTOP_EXECUTE.contains(&split_extension(&lowercased(filename)).as_str())
}

// The send side media policy and the received MIME rule live in their own file.
#[path = "attachment_media.rs"]
mod media;
pub use media::{media_policy, safe_mime, sniff_refused, MediaPolicy};

// ---------------------------------------------------------------------------------------------------------------
// Receiver: the reassembler
// ---------------------------------------------------------------------------------------------------------------

/// Why a chunk was dropped (`AttachmentReassembler.Reason`, `:38`). `name()` is the Swift case name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The chunk sizes of a complete set do not add up to `total_size`.
    SizeMismatch,
    /// A field that must stay the same changed (`total_size`, `chunk_count`, `filename`, `mime`), or the index is not
    /// below `chunk_count`.
    AttachmentIdMismatch,
    /// The index was already received, or the transfer already completed in the last 24 hours.
    DuplicateChunk,
    /// The chunk is longer than `total_size`.
    OversizedChunk,
    /// No room: the sender has 32 open transfers, the 256 MiB budget is spent, or the store could not keep the chunk.
    WriteFailed,
}

impl Reason {
    pub fn name(self) -> &'static str {
        match self {
            Reason::SizeMismatch => "sizeMismatch",
            Reason::AttachmentIdMismatch => "attachmentIdMismatch",
            Reason::DuplicateChunk => "duplicateChunk",
            Reason::OversizedChunk => "oversizedChunk",
            Reason::WriteFailed => "writeFailed",
        }
    }
}

/// A finished transfer. The file name is already re-sanitized, the tier classified from it; `mime` is the sender's
/// claim and informational only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completion {
    pub attachment_id: [u8; 16],
    pub sanitized_filename: String,
    pub mime: String,
    pub total_size: u64,
    pub tier: AttachmentTier,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedResult {
    /// Accepted, not complete yet: chunks received so far and `chunk_count`.
    Progress { received: usize, expected: usize },
    Complete(Completion),
    /// Dropped. The caller still acknowledges the message (the ratchet step is done) and shows nothing.
    Rejected(Reason),
}

/// An open transfer past its 24 hours (`staleEntries`). The caller logs it and calls [`Reassembler::discard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleEntry {
    pub peer: Vec<u8>,
    pub attachment_id: [u8; 16],
    pub claimed_filename: String,
}

/// Identity of a transfer: the authenticated sender and the id the sender chose (`peer + attachmentId`, `:150`). The
/// id is always 16 bytes, so the pair is as unambiguous as the Swift concatenation.
pub type TransferKey = (Vec<u8>, [u8; 16]);

/// Where the chunks of unfinished transfers wait. In Swift this is one file per chunk under the sandbox
/// (`chunk-00000.bin`).
pub trait ChunkStore {
    /// Keep the bytes of chunk `index`. `false` when they could not be kept (a full disk): the chunk is rejected as
    /// [`Reason::WriteFailed`].
    fn put(&mut self, key: &TransferKey, index: u32, bytes: &[u8]) -> bool;
    /// Hand back and forget chunk `index`; `None` when it is not there.
    fn take(&mut self, key: &TransferKey, index: u32) -> Option<Vec<u8>>;
    /// Forget everything of one transfer.
    fn remove(&mut self, key: &TransferKey);
}

/// [`ChunkStore`] in memory. Bounded by the reassembler's own 256 MiB budget.
#[derive(Debug, Default)]
pub struct MemoryChunkStore {
    chunks: HashMap<TransferKey, BTreeMap<u32, Vec<u8>>>,
}

impl ChunkStore for MemoryChunkStore {
    fn put(&mut self, key: &TransferKey, index: u32, bytes: &[u8]) -> bool {
        self.chunks.entry(key.clone()).or_default().insert(index, bytes.to_vec());
        true
    }
    fn take(&mut self, key: &TransferKey, index: u32) -> Option<Vec<u8>> {
        self.chunks.get_mut(key)?.remove(&index)
    }
    fn remove(&mut self, key: &TransferKey) {
        self.chunks.remove(key);
    }
}

/// The caps of a [`Reassembler`]. The defaults are the Swift constants; smaller values exist so tests can walk the
/// boundaries without moving 256 MiB.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    pub in_flight_byte_budget: u64,
    pub per_peer_pending_cap: usize,
    pub partial_ttl_secs: f64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            in_flight_byte_budget: limits::GLOBAL_IN_FLIGHT_BYTE_BUDGET,
            per_peer_pending_cap: limits::PER_PEER_PENDING_CAP,
            partial_ttl_secs: limits::PARTIAL_TTL_SECS,
        }
    }
}

/// Would storing `incoming` more bytes push the unfinished data past `budget`? Never forms `in_flight + incoming`
/// (`AttachmentReassembler.wouldExceedDiskBudget`, `:104`). Note `in_flight >= budget` rejects even an empty chunk.
pub fn would_exceed_disk_budget(in_flight: u64, incoming: u64, budget: u64) -> bool {
    in_flight >= budget || incoming > budget - in_flight
}

#[derive(Debug)]
struct Pending {
    total_size: u64,
    chunk_count: u32,
    claimed_filename: String,
    claimed_mime: String,
    received: std::collections::BTreeSet<u32>,
    /// Arrival of the FIRST chunk plus the TTL; later chunks do not extend it.
    expires_at: f64,
    bytes_written: u64,
}

/// The receiver state machine of one kind of chat (`AttachmentReassembler`). One transfer per (sender, attachment
/// id); chunks in any order; a finished transfer is remembered for 24 hours so the same id cannot be opened again
/// (the bytes behind a row the user accepted never change). Nothing here is clock driven: `now` comes from the caller,
/// and an expired transfer stays open and keeps accepting chunks until the caller lists it with
/// [`stale_entries`](Reassembler::stale_entries) and [`discard`](Reassembler::discard)s it (Swift does that every
/// 30 seconds, `ChatStore.swift:5462`).
#[derive(Debug)]
pub struct Reassembler<S: ChunkStore = MemoryChunkStore> {
    store: S,
    limits: Limits,
    pending: HashMap<TransferKey, Pending>,
    /// Finished transfers by completion time.
    completed: HashMap<TransferKey, f64>,
}

impl Default for Reassembler<MemoryChunkStore> {
    fn default() -> Self {
        Reassembler::new(MemoryChunkStore::default())
    }
}

impl<S: ChunkStore> Reassembler<S> {
    pub fn new(store: S) -> Self {
        Reassembler::with_limits(store, Limits::default())
    }

    pub fn with_limits(store: S, limits: Limits) -> Self {
        Reassembler { store, limits, pending: HashMap::new(), completed: HashMap::new() }
    }

    /// Open (incomplete) transfers.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Whether a transfer of `peer` with this id is open. A rejected chunk closes the transfer only when it opened it, so
    /// callers that keep side tables per transfer ask this instead of assuming.
    pub fn is_open(&self, peer: &[u8], attachment_id: &[u8; 16]) -> bool {
        self.pending.contains_key(&(peer.to_vec(), *attachment_id))
    }

    /// Feed one decoded chunk from the authenticated sender `peer` (`feed`, `AttachmentReassembler.swift:159`). The
    /// order of the checks is Swift's, so the reason is too:
    ///
    /// 1. memory of finished transfers older than the TTL is dropped; a chunk for a transfer finished within the TTL
    ///    is `DuplicateChunk` (`:177`);
    /// 2. a chunk that opens a transfer is `WriteFailed` when the sender already has the cap of open transfers
    ///    (`:205`);
    /// 3. `total_size`, `chunk_count`, `filename` and `mime` must equal those of the first chunk, else
    ///    `AttachmentIdMismatch` (`:232`); an index not below the count is `AttachmentIdMismatch` too (`:239`);
    /// 4. a repeated index is `DuplicateChunk` (`:242`);
    /// 5. a chunk longer than `total_size` is `OversizedChunk` (`:254`);
    /// 6. a chunk that would push the unfinished bytes past the budget is `WriteFailed` (`:266`), as is a store
    ///    failure;
    /// 7. when `chunk_count` distinct chunks are in, the file is assembled; if the sizes do not add up to
    ///    `total_size` the whole transfer is dropped (`SizeMismatch`, `:397`, and a resend starts afresh), else it is
    ///    `Complete` and remembered.
    ///
    /// A chunk that opens a transfer and is then rejected leaves no transfer behind (the Swift fix: before, it kept
    /// one of the sender's slots for 24 hours with no bytes in it).
    pub fn feed(&mut self, env: &FileChunkEnvelope, peer: &[u8], now: f64) -> FeedResult {
        let key: TransferKey = (peer.to_vec(), env.attachment_id);
        let ttl = self.limits.partial_ttl_secs;
        self.completed.retain(|_, t| now - *t < ttl);
        if self.completed.contains_key(&key) {
            return FeedResult::Rejected(Reason::DuplicateChunk);
        }
        let mut opened_now = false;
        if !self.pending.contains_key(&key) {
            let for_peer = self.pending.keys().filter(|(p, _)| p.as_slice() == peer).count();
            if for_peer >= self.limits.per_peer_pending_cap {
                return FeedResult::Rejected(Reason::WriteFailed);
            }
            self.pending.insert(
                key.clone(),
                Pending {
                    total_size: env.total_size,
                    chunk_count: env.chunk_count,
                    claimed_filename: env.filename.clone(),
                    claimed_mime: env.mime.clone(),
                    received: Default::default(),
                    expires_at: now + ttl,
                    bytes_written: 0,
                },
            );
            opened_now = true;
        }
        match self.accept(&key, env) {
            Err(reason) => {
                if opened_now {
                    self.pending.remove(&key);
                    self.store.remove(&key);
                }
                FeedResult::Rejected(reason)
            }
            Ok(()) => {
                let entry = &self.pending[&key];
                if entry.received.len() == entry.chunk_count as usize {
                    match self.finalize(&key) {
                        Ok(completion) => {
                            self.completed.insert(key, now);
                            FeedResult::Complete(completion)
                        }
                        Err(reason) => {
                            self.pending.remove(&key);
                            self.store.remove(&key);
                            FeedResult::Rejected(reason)
                        }
                    }
                } else {
                    FeedResult::Progress { received: entry.received.len(), expected: entry.chunk_count as usize }
                }
            }
        }
    }

    /// Checks 3 to 6 and the store, for a transfer that exists.
    fn accept(&mut self, key: &TransferKey, env: &FileChunkEnvelope) -> Result<(), Reason> {
        let entry = &self.pending[key];
        if entry.total_size != env.total_size
            || entry.chunk_count != env.chunk_count
            || entry.claimed_filename != env.filename
            || entry.claimed_mime != env.mime
        {
            return Err(Reason::AttachmentIdMismatch);
        }
        if env.chunk_index >= env.chunk_count {
            return Err(Reason::AttachmentIdMismatch);
        }
        if entry.received.contains(&env.chunk_index) {
            return Err(Reason::DuplicateChunk);
        }
        let len = env.chunk_bytes.len() as u64;
        if len > env.total_size {
            return Err(Reason::OversizedChunk);
        }
        let in_flight = self.pending.values().fold(0u64, |a, p| a.saturating_add(p.bytes_written));
        if would_exceed_disk_budget(in_flight, len, self.limits.in_flight_byte_budget) {
            return Err(Reason::WriteFailed);
        }
        if !self.store.put(key, env.chunk_index, &env.chunk_bytes) {
            return Err(Reason::WriteFailed);
        }
        let entry = self.pending.get_mut(key).unwrap();
        entry.received.insert(env.chunk_index);
        entry.bytes_written += len;
        Ok(())
    }

    /// Assemble the chunks in index order (`finalize`, `:346`): re-sanitize the claimed file name, classify the tier
    /// from it, and check the sizes add up. On success the transfer is removed; on failure the caller drops it.
    fn finalize(&mut self, key: &TransferKey) -> Result<Completion, Reason> {
        let entry = self.pending.get(key).unwrap();
        let (count, total, mime, claimed) = (entry.chunk_count, entry.total_size, entry.claimed_mime.clone(), entry.claimed_filename.clone());
        let safe_name = sanitize_filename(&claimed);
        let tier = tier_for_filename(&safe_name);
        let mut data = Vec::new();
        let mut written: u64 = 0;
        for i in 0..count {
            let chunk = self.store.take(key, i).ok_or(Reason::WriteFailed)?;
            written += chunk.len() as u64;
            data.extend_from_slice(&chunk);
        }
        if written != total {
            return Err(Reason::SizeMismatch);
        }
        self.pending.remove(key);
        Ok(Completion { attachment_id: key.1, sanitized_filename: safe_name, mime, total_size: total, tier, data })
    }

    /// Open transfers whose first chunk is more than the TTL old: `expires_at < now`, strictly (`staleEntries`,
    /// `:327`). A pure read; sorted by (sender, id) where Swift's order is unspecified.
    pub fn stale_entries(&self, now: f64) -> Vec<StaleEntry> {
        let mut out: Vec<StaleEntry> = self
            .pending
            .iter()
            .filter(|(_, p)| p.expires_at < now)
            .map(|((peer, id), p)| StaleEntry { peer: peer.clone(), attachment_id: *id, claimed_filename: p.claimed_filename.clone() })
            .collect();
        out.sort_by(|a, b| (&a.peer, a.attachment_id).cmp(&(&b.peer, b.attachment_id)));
        out
    }

    /// Drop an open transfer and its chunks (`discard`, `:336`). The memory of finished transfers is not touched, so a
    /// discarded id of a FINISHED transfer is still refused.
    pub fn discard(&mut self, peer: &[u8], attachment_id: &[u8; 16]) {
        let key: TransferKey = (peer.to_vec(), *attachment_id);
        self.pending.remove(&key);
        self.store.remove(&key);
    }
}

/// SHA-256, for hosts and tests that want to compare an assembled file without keeping a second copy.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
