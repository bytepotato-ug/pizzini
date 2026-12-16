//! Transparency log v2: the strict line grammar and the size limits.
//!
//! The log file is itself canonical: every line has one fixed byte layout and the signed text is a
//! substring of the line, so nothing is ever parsed as JSON and nothing is re-serialised. In
//! particular no number goes through a float: `binary_size` is a run of at most ten digits without a
//! leading zero, which cannot overflow the `u64` it is converted to. Every check in this module runs
//! before any signature is verified, so a hostile line cannot reach the expensive or the fragile
//! part of a verifier. The grammar and the limits are the same in the Swift app, the shell verifier
//! and here (docs/PROTOCOL.md, transparency log).
//!
//! This module covers the file-level limits, the line grammar, the time and the chain links
//! (`seq`, `prev`). The per-kind rules, the signatures and the resulting state are in
//! `transparency_rules`.

use sha2::{Digest, Sha256};

/// The ten lines of the first log format, fixed for good.
pub const LEGACY_LINES: usize = 10;
/// Longest valid line: a `revoke` line with 32 hashes and a 120 character reason is 13,053 bytes.
pub const MAX_LINE_BYTES: usize = 16_384;
/// About seven years at one entry a week.
pub const MAX_LINES: usize = 360;
/// 360 lines of the longest kind fit into this.
pub const MAX_LOG_BYTES: usize = 5_242_880;
/// Hashes per `revoke` line.
pub const MAX_REVOKES: usize = 32;
/// Characters of a reason.
pub const MAX_REASON: usize = 120;

/// Why a log was refused. The names are the codes shared with the other verifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogErrorCode {
    Empty,
    TooLarge,
    TooManyLines,
    BadShape,
    BadTime,
    BadSeq,
    BadPrev,
    BadSignature,
    BadRule,
}

impl LogErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::TooLarge => "too_large",
            Self::TooManyLines => "too_many_lines",
            Self::BadShape => "bad_shape",
            Self::BadTime => "bad_time",
            Self::BadSeq => "bad_seq",
            Self::BadPrev => "bad_prev",
            Self::BadSignature => "bad_signature",
            Self::BadRule => "bad_rule",
        }
    }
}

/// One refusal: the code and the 1-based line it concerns (0 for faults of the whole file).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogError {
    pub code: LogErrorCode,
    pub line: usize,
}

fn fail<T>(code: LogErrorCode, line: usize) -> Result<T, LogError> {
    Err(LogError { code, line })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signer {
    Primary,
    Recovery,
}

/// The entry of a line, by kind. Strings are the exact text of the line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Legacy {
        binary_sha256: String,
        binary_size: u64,
        git_sha: String,
    },
    Build {
        binary: String,
        binary_sha256: String,
        binary_size: u64,
        git_sha: String,
        pins_sha256: String,
        prev: String,
        seq: u32,
        signer: Signer,
    },
    Revoke {
        prev: String,
        reason: String,
        revokes: Vec<String>,
        seq: u32,
        signer: Signer,
    },
    Retire {
        last_good_seq: u32,
        prev: String,
        reason: String,
        seq: u32,
    },
}

/// A line that passed the grammar, the time check and the chain links.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLine {
    /// 1-based position in the file.
    pub number: usize,
    /// SHA-256 of the line bytes without the LF, lowercase hex: the chain anchor of the next line.
    pub raw_hash: String,
    /// The substring between `"entry":` and `,"signed_at"`, as signed.
    pub entry_text: String,
    pub entry: Entry,
    pub signed_at: String,
    /// The base64 text of the Ed25519 signature (86 characters and `==`).
    pub sig_ed_b64: String,
    /// The base64 text of the SLH-DSA signature (10,475 characters and `=`).
    pub sig_slh_b64: String,
}

impl LogLine {
    /// The signed text: the entry substring, a LF, then `signed_at`.
    pub fn signed_message(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(self.entry_text.len() + 1 + self.signed_at.len());
        m.extend_from_slice(self.entry_text.as_bytes());
        m.push(b'\n');
        m.extend_from_slice(self.signed_at.as_bytes());
        m
    }
}

/// SHA-256 of `bytes` as lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest.iter() {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 15)] as char);
    }
    out
}

/// Check the whole file against the limits and the line grammar and return its lines, or the
/// first refusal in file order. No signature is looked at.
pub fn parse_log(data: &[u8]) -> Result<Vec<LogLine>, LogError> {
    let (lines, refusal) = parse_log_prefix(data);
    match refusal {
        Some(e) => Err(e),
        None => Ok(lines),
    }
}

/// Like `parse_log`, but also hands back the lines that passed before the first refusal. The
/// evaluator needs them: a line is judged completely (grammar, time, chain, rules, signatures)
/// before the next one is looked at, so a rule or signature fault on line 5 is reported even when
/// line 8 is malformed.
pub fn parse_log_prefix(data: &[u8]) -> (Vec<LogLine>, Option<LogError>) {
    let mut lines: Vec<LogLine> = Vec::new();
    if data.len() > MAX_LOG_BYTES {
        return (
            lines,
            Some(LogError {
                code: LogErrorCode::TooLarge,
                line: 0,
            }),
        );
    }
    let mut pieces: Vec<&[u8]> = data.split(|b| *b == b'\n').collect();
    // The text after the last LF is empty in a well-formed file; it is not a line.
    if pieces.last().is_some_and(|p| p.is_empty()) {
        pieces.pop();
    }
    if pieces.is_empty() {
        return (
            lines,
            Some(LogError {
                code: LogErrorCode::Empty,
                line: 0,
            }),
        );
    }
    if pieces.len() > MAX_LINES {
        return (
            lines,
            Some(LogError {
                code: LogErrorCode::TooManyLines,
                line: 0,
            }),
        );
    }

    lines.reserve(pieces.len());
    for (idx, raw) in pieces.iter().enumerate() {
        match parse_next(&lines, raw, idx + 1) {
            Ok(parsed) => lines.push(parsed),
            Err(e) => return (lines, Some(e)),
        }
    }
    (lines, None)
}

/// One line of the file: its own grammar, then the time against the line before and, from line 11,
/// `seq` and `prev`.
fn parse_next(lines: &[LogLine], raw: &[u8], number: usize) -> Result<LogLine, LogError> {
    let parsed = parse_line(raw, number)?;
    if let Some(prev_line) = lines.last() {
        if parsed.signed_at < prev_line.signed_at {
            return fail(LogErrorCode::BadTime, number);
        }
    }
    if number > LEGACY_LINES {
        let (seq, prev) = match &parsed.entry {
            Entry::Build { seq, prev, .. }
            | Entry::Revoke { seq, prev, .. }
            | Entry::Retire { seq, prev, .. } => (*seq, prev.as_str()),
            // parse_line only lets legacy entries through in the first ten lines.
            Entry::Legacy { .. } => return fail(LogErrorCode::BadShape, number),
        };
        if usize::try_from(seq).ok() != Some(number) {
            return fail(LogErrorCode::BadSeq, number);
        }
        // number > 10, so a predecessor exists.
        let before = &lines[number - 2];
        if prev != before.raw_hash {
            return fail(LogErrorCode::BadPrev, number);
        }
    }
    Ok(parsed)
}

/// Cursor over one line. Every method either consumes exactly what the grammar names or fails;
/// positions never pass the end, so slicing cannot panic.
struct Cursor<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Cursor<'a> {
    fn lit(&mut self, s: &str) -> Option<()> {
        if self.b[self.p..].starts_with(s.as_bytes()) {
            self.p += s.len();
            Some(())
        } else {
            None
        }
    }

    fn peek_lit(&self, s: &str) -> bool {
        self.b[self.p..].starts_with(s.as_bytes())
    }

    /// Exactly `n` bytes that all satisfy `ok`, as text (the predicates only pass ASCII).
    fn exactly(&mut self, n: usize, ok: impl Fn(u8) -> bool) -> Option<&'a str> {
        let end = self.p.checked_add(n)?;
        let chunk = self.b.get(self.p..end)?;
        if !chunk.iter().all(|c| ok(*c)) {
            return None;
        }
        self.p = end;
        std::str::from_utf8(chunk).ok()
    }

    fn hex(&mut self, n: usize) -> Option<&'a str> {
        self.exactly(n, |c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    }

    /// `[1-9][0-9]{0,max_digits-1}`. A longer run of digits is refused here, so the conversion
    /// below handles at most ten digits and cannot overflow a `u64`.
    fn number(&mut self, max_digits: usize) -> Option<u64> {
        let start = self.p;
        while self.p < self.b.len() && self.b[self.p].is_ascii_digit() {
            self.p += 1;
        }
        let digits = &self.b[start..self.p];
        if digits.is_empty() || digits.len() > max_digits || digits[0] == b'0' {
            return None;
        }
        digits.iter().try_fold(0u64, |acc, d| {
            acc.checked_mul(10)?.checked_add(u64::from(d - b'0'))
        })
    }

    fn seq(&mut self) -> Option<u32> {
        u32::try_from(self.number(4)?).ok()
    }

    fn signer(&mut self) -> Option<Signer> {
        if self.lit("primary").is_some() {
            Some(Signer::Primary)
        } else if self.lit("recovery").is_some() {
            Some(Signer::Recovery)
        } else {
            None
        }
    }

    fn reason(&mut self) -> Option<&'a str> {
        let start = self.p;
        while self.p < self.b.len() && is_reason_byte(self.b[self.p]) {
            self.p += 1;
        }
        let n = self.p - start;
        if n == 0 || n > MAX_REASON {
            return None;
        }
        std::str::from_utf8(&self.b[start..self.p]).ok()
    }

    fn timestamp(&mut self) -> Option<&'a str> {
        // T = dddd-dd-ddTdd:dd:ddZ, the digits and separators at fixed places.
        const SHAPE: &[u8; 20] = b"dddd-dd-ddTdd:dd:ddZ";
        let chunk = self.b.get(self.p..self.p + SHAPE.len())?;
        let fits = chunk.iter().zip(SHAPE.iter()).all(|(c, s)| match s {
            b'd' => c.is_ascii_digit(),
            other => c == other,
        });
        if !fits {
            return None;
        }
        self.p += SHAPE.len();
        std::str::from_utf8(chunk).ok()
    }

    /// The base64 characters of a signature field, counted apart from the rest of the grammar.
    fn base64_run(&mut self, n: usize) -> Option<&'a str> {
        self.exactly(n, |c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    }
}

/// `R`: `[A-Za-z0-9 .,:;_/()+=-]`. No quote, no backslash, nothing that needs JSON escaping.
fn is_reason_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b" .,:;_/()+=-".contains(&c)
}

/// Month 01 to 12, day 01 to 31, hour 00 to 23, minute 00 to 59, second 00 to 59. The text has
/// already passed the digit pattern.
fn calendar_ok(t: &str) -> bool {
    let n = |a: usize, b: usize| t[a..b].parse::<u32>().unwrap_or(u32::MAX);
    (1..=12).contains(&n(5, 7))
        && (1..=31).contains(&n(8, 10))
        && n(11, 13) <= 23
        && n(14, 16) <= 59
        && n(17, 19) <= 59
}

fn parse_line(raw: &[u8], number: usize) -> Result<LogLine, LogError> {
    if raw.len() > MAX_LINE_BYTES {
        return fail(LogErrorCode::BadShape, number);
    }
    let shaped = parse_shape(raw, number <= LEGACY_LINES).ok_or(LogError {
        code: LogErrorCode::BadShape,
        line: number,
    })?;
    if !calendar_ok(&shaped.signed_at) {
        return fail(LogErrorCode::BadTime, number);
    }
    Ok(LogLine {
        number,
        raw_hash: sha256_hex(raw),
        entry_text: shaped.entry_text,
        entry: shaped.entry,
        signed_at: shaped.signed_at,
        sig_ed_b64: shaped.sig_ed_b64,
        sig_slh_b64: shaped.sig_slh_b64,
    })
}

struct Shaped {
    entry_text: String,
    entry: Entry,
    signed_at: String,
    sig_ed_b64: String,
    sig_slh_b64: String,
}

/// `legacy_slot` is true for the first ten lines, which must be `LEGACY`; later lines must not be.
fn parse_shape(raw: &[u8], legacy_slot: bool) -> Option<Shaped> {
    let mut c = Cursor { b: raw, p: 0 };
    c.lit("{\"entry\":")?;
    let entry_start = c.p;
    let entry = if legacy_slot {
        parse_legacy(&mut c)?
    } else if c.peek_lit("{\"binary\":") {
        parse_build(&mut c)?
    } else if c.peek_lit("{\"kind\":\"revoke\"") {
        parse_revoke(&mut c)?
    } else if c.peek_lit("{\"kind\":\"retire\"") {
        parse_retire(&mut c)?
    } else {
        return None;
    };
    let entry_end = c.p;
    c.lit(",\"signed_at\":\"")?;
    let signed_at = c.timestamp()?;
    c.lit("\",\"sig_b64\":\"")?;
    let ed = c.base64_run(86)?;
    c.lit("==\",\"sig_slh_dsa_b64\":\"")?;
    let slh = c.base64_run(10_475)?;
    c.lit("=\"}")?;
    if c.p != raw.len() {
        return None;
    }
    Some(Shaped {
        entry_text: std::str::from_utf8(&raw[entry_start..entry_end])
            .ok()?
            .to_string(),
        entry,
        signed_at: signed_at.to_string(),
        sig_ed_b64: format!("{ed}=="),
        sig_slh_b64: format!("{slh}="),
    })
}

fn parse_legacy(c: &mut Cursor<'_>) -> Option<Entry> {
    c.lit("{\"binary_sha256\":\"")?;
    let binary_sha256 = c.hex(64)?.to_string();
    c.lit("\",\"binary_size\":")?;
    let binary_size = c.number(10)?;
    c.lit(",\"git_sha\":\"")?;
    let git_sha = c.hex(40)?.to_string();
    c.lit("\"}")?;
    Some(Entry::Legacy {
        binary_sha256,
        binary_size,
        git_sha,
    })
}

fn parse_build(c: &mut Cursor<'_>) -> Option<Entry> {
    c.lit("{\"binary\":\"")?;
    let binary = [
        "pizzini-relay",
        "pizzini-review-contact",
        "pizzini-review-probe",
    ]
    .into_iter()
    .find(|name| c.peek_lit(name) && c.b.get(c.p + name.len()) == Some(&b'"'))?;
    c.lit(binary)?;
    c.lit("\",\"binary_sha256\":\"")?;
    let binary_sha256 = c.hex(64)?.to_string();
    c.lit("\",\"binary_size\":")?;
    let binary_size = c.number(10)?;
    c.lit(",\"git_sha\":\"")?;
    let git_sha = c.hex(40)?.to_string();
    c.lit("\",\"kind\":\"build\",\"pins_sha256\":\"")?;
    let pins_sha256 = c.hex(64)?.to_string();
    c.lit("\",\"prev\":\"")?;
    let prev = c.hex(64)?.to_string();
    c.lit("\",\"seq\":")?;
    let seq = c.seq()?;
    c.lit(",\"signer\":\"")?;
    let signer = c.signer()?;
    c.lit("\"}")?;
    Some(Entry::Build {
        binary: binary.to_string(),
        binary_sha256,
        binary_size,
        git_sha,
        pins_sha256,
        prev,
        seq,
        signer,
    })
}

fn parse_revoke(c: &mut Cursor<'_>) -> Option<Entry> {
    c.lit("{\"kind\":\"revoke\",\"prev\":\"")?;
    let prev = c.hex(64)?.to_string();
    c.lit("\",\"reason\":\"")?;
    let reason = c.reason()?.to_string();
    c.lit("\",\"revokes\":[\"")?;
    let mut revokes: Vec<String> = Vec::new();
    loop {
        let h = c.hex(64)?.to_string();
        // Strictly ascending: sorted and without a repeat.
        if revokes.last().is_some_and(|last| h <= *last) {
            return None;
        }
        revokes.push(h);
        if revokes.len() > MAX_REVOKES {
            return None;
        }
        if c.lit("\",\"").is_some() {
            continue;
        }
        c.lit("\"],\"seq\":")?;
        break;
    }
    let seq = c.seq()?;
    c.lit(",\"signer\":\"")?;
    let signer = c.signer()?;
    c.lit("\"}")?;
    Some(Entry::Revoke {
        prev,
        reason,
        revokes,
        seq,
        signer,
    })
}

fn parse_retire(c: &mut Cursor<'_>) -> Option<Entry> {
    c.lit("{\"kind\":\"retire\",\"last_good_seq\":")?;
    let last_good_seq = c.seq()?;
    c.lit(",\"prev\":\"")?;
    let prev = c.hex(64)?.to_string();
    c.lit("\",\"reason\":\"")?;
    let reason = c.reason()?.to_string();
    c.lit("\",\"seq\":")?;
    let seq = c.seq()?;
    c.lit(",\"signer\":\"recovery\"}")?;
    Some(Entry::Retire {
        last_good_seq,
        prev,
        reason,
        seq,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy_line(n: usize, signed_at: &str) -> String {
        format!(
            "{{\"entry\":{{\"binary_sha256\":\"{:064x}\",\"binary_size\":{},\"git_sha\":\"{:040x}\"}},\"signed_at\":\"{}\",\"sig_b64\":\"{}==\",\"sig_slh_dsa_b64\":\"{}=\"}}",
            n,
            1000 + n,
            n,
            signed_at,
            "A".repeat(86),
            "B".repeat(10_475)
        )
    }

    #[test]
    fn a_legacy_line_parses_and_hashes_its_own_bytes() {
        let l = legacy_line(1, "2026-05-11T18:19:35Z");
        let lines = parse_log(format!("{l}\n").as_bytes()).unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].raw_hash, sha256_hex(l.as_bytes()));
        assert!(lines[0].entry_text.starts_with("{\"binary_sha256\":\""));
        assert_eq!(lines[0].signed_message().last(), Some(&b'Z'));
    }

    #[test]
    fn the_empty_tail_after_the_last_lf_is_not_a_line() {
        let l = legacy_line(1, "2026-05-11T18:19:35Z");
        assert!(parse_log(l.as_bytes()).is_ok());
        let err = parse_log(format!("{l}\n\n").as_bytes()).unwrap_err();
        assert_eq!((err.code, err.line), (LogErrorCode::BadShape, 2));
        assert_eq!(parse_log(b"").unwrap_err().code, LogErrorCode::Empty);
    }

    #[test]
    fn a_ten_digit_size_converts_and_an_eleven_digit_one_is_refused() {
        let mut c = Cursor {
            b: b"9999999999,",
            p: 0,
        };
        assert_eq!(c.number(10), Some(9_999_999_999));
        let mut c = Cursor {
            b: b"12345678901,",
            p: 0,
        };
        assert_eq!(c.number(10), None);
        let mut c = Cursor { b: b"0,", p: 0 };
        assert_eq!(c.number(10), None);
    }
}
