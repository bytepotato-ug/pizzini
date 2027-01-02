//! The media policy for files the user sends, and the MIME rule for files received. Both are references for the
//! Swift and Kotlin code, which hold their own copies and replay `tests/vectors/attachment_media_vectors.json`.
//!
//! The send policy answers one question: can the app remove the hidden information from this kind of file? Where it
//! cannot, the file must not leave the phone as a photo, video or recording, so the answer is "refuse" rather than
//! "send as is". The tier classifier (`AttachmentTier`) is separate on purpose: it drives the banners shown on
//! receipt and its lists do not change with this policy.

use super::{lowercased, trailing_extension};

/// What the send side does with a file, decided from its extension (`media_policy`) and its first bytes
/// (`sniff_refused`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaPolicy {
    /// A photo, video or audio format the app can clean.
    Clean,
    /// A photo, video or audio format the app cannot clean: not sent.
    Refuse,
    /// Everything else (text, archives, documents, unknown extensions): handled by the tier rules.
    Other,
}

impl MediaPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            MediaPolicy::Clean => "clean",
            MediaPolicy::Refuse => "refuse",
            MediaPolicy::Other => "other",
        }
    }
}

const POLICY_CLEAN: &[&str] = &[
    "jpg", "jpeg", "jpe", "jfif", "png", "webp", "gif", "heic", "heif", "mp4", "m4v", "mov", "m4a",
    "wav", "mp3", "aac", "caf",
];
const POLICY_REFUSE: &[&str] = &[
    // Images
    "heics", "avif", "tif", "tiff", "bmp", "jp2", "j2k", "jpx", "jxl", "psd", "dng", "cr2", "cr3",
    "nef", "nrw", "arw", "orf", "rw2", "raf", "srw", "pef", "raw", // Video
    "3gp", "3g2", "mkv", "webm", "avi", "wmv", "flv", "mpg", "mpeg", "mts", "m2ts", "qt",
    "ogv", // Audio
    "flac", "ogg", "oga", "opus", "wma", "aiff", "aif", "aifc", "amr", "mid", "midi",
];

/// The policy for a file name: the extension after the last `.`, case-insensitive, as `tier_for_filename` reads it.
pub fn media_policy(filename: &str) -> MediaPolicy {
    let ext = trailing_extension(&lowercased(filename)).unwrap_or_default();
    let ext = ext.as_str();
    if POLICY_CLEAN.contains(&ext) {
        MediaPolicy::Clean
    } else if POLICY_REFUSE.contains(&ext) {
        MediaPolicy::Refuse
    } else {
        MediaPolicy::Other
    }
}

/// True when the first bytes belong to a format the app cannot clean, whatever the file is called. The content is
/// checked before the extension so a renamed file does not slip through.
pub fn sniff_refused(data: &[u8]) -> bool {
    let at = |n: usize, magic: &[u8]| {
        data.len() >= n + magic.len() && &data[n..n + magic.len()] == magic
    };
    // TIFF and the TIFF based raw formats (dng, cr2, nef, arw, orf, rw2).
    at(0, &[0x49, 0x49, 0x2A, 0x00])
        || at(0, &[0x4D, 0x4D, 0x00, 0x2A])
        // Ogg, FLAC, Matroska and WebM, ASF (wma, wmv), MIDI.
        || at(0, b"OggS")
        || at(0, b"fLaC")
        || at(0, &[0x1A, 0x45, 0xDF, 0xA3])
        || at(0, &[0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11])
        || at(0, b"MThd")
        // AVI is RIFF with the form type "AVI "; AIFF and AIFC are FORM with "AIFF" or "AIFC".
        || (at(0, b"RIFF") && at(8, b"AVI "))
        || (at(0, b"FORM") && (at(8, b"AIFF") || at(8, b"AIFC")))
        // JPEG 2000 and JPEG XL (bare codestream and boxed).
        || at(0, &[0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20])
        || at(0, &[0xFF, 0x0A])
        || at(0, &[0x00, 0x00, 0x00, 0x0C, 0x4A, 0x58, 0x4C, 0x20])
}

/// One half of a MIME type: 1 to 127 characters (the limit of RFC 6838 section 4.2), a letter or digit first.
fn mime_part_ok(part: &str) -> bool {
    let b = part.as_bytes();
    !b.is_empty()
        && b.len() <= 127
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'+' | b'_' | b'-')
        })
}

/// The MIME type of a received file as it may be stored or handed to the system. The sender chooses the string, so it
/// is lower-cased (ASCII only) and accepted only as `type/subtype` without parameters; anything else becomes
/// `application/octet-stream`. The wire format and the chunk comparison keep the sender's string unchanged.
pub fn safe_mime(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if let Some((ty, sub)) = lower.split_once('/') {
        if mime_part_ok(ty) && mime_part_ok(sub) {
            return lower;
        }
    }
    "application/octet-stream".to_string()
}
