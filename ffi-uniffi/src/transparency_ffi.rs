//! The transparency log for the Kotlin side: one call judges the whole file with the four operator keys and
//! returns the state a valid log leads to, or the single refusal (`transparency_rules`). The host never sees a
//! partial state: with one, dropping the line that revokes a build would turn that build valid again.

use crate::transparency_rules::{evaluate_log, OperatorKeys, SignerKeys};
use crate::PizziniError;

/// A build that an effective line of the log recorded. Revoked builds are listed too: `TransparencySnapshot.revoked`
/// decides, and it holds for hashes that were never built.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct TransparencyBuild {
    /// The binary kind; the legacy lines are `pizzini-relay`.
    pub binary: String,
    pub binary_sha256: String,
    pub binary_size: u64,
    pub git_sha: String,
    pub seq: u32,
    pub signed_at: String,
}

/// The state of a log that passed every check.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct TransparencySnapshot {
    /// Effective builds, sorted by `binary_sha256`.
    pub builds: Vec<TransparencyBuild>,
    /// Revoked hashes, sorted.
    pub revoked: Vec<String>,
    /// Number of lines.
    pub head_seq: u32,
    /// SHA-256 of the last line as it stands in the file, lowercase hex.
    pub head_line_sha256: String,
    pub head_signed_at: String,
    /// `last_good_seq` of the `retire` line, if there is one.
    pub retired_after: Option<u32>,
}

fn key32(bytes: Vec<u8>, what: &str) -> Result<[u8; 32], PizziniError> {
    bytes
        .try_into()
        .map_err(|_| PizziniError::InvalidArgument { reason: format!("{what} must be 32 bytes") })
}

/// Judge a whole `transparency-log.ndjson` with the raw 32 byte public keys of both operator pairs (Ed25519 and
/// SLH-DSA-SHA2-128s each). Any refusal is `PizziniError::TransparencyLog` with the code and the line.
#[uniffi::export]
pub fn transparency_evaluate_log(
    log: Vec<u8>,
    ed: Vec<u8>,
    slh: Vec<u8>,
    rec_ed: Vec<u8>,
    rec_slh: Vec<u8>,
) -> Result<TransparencySnapshot, PizziniError> {
    let keys = OperatorKeys {
        primary: SignerKeys { ed25519: key32(ed, "primary Ed25519 key")?, slh_dsa: key32(slh, "primary SLH-DSA key")? },
        recovery: SignerKeys {
            ed25519: key32(rec_ed, "recovery Ed25519 key")?,
            slh_dsa: key32(rec_slh, "recovery SLH-DSA key")?,
        },
    };
    let state = evaluate_log(&log, &keys)
        .map_err(|e| PizziniError::TransparencyLog { code: e.code.as_str().to_string(), line: e.line as u32 })?;
    Ok(TransparencySnapshot {
        builds: state
            .builds
            .into_iter()
            .map(|(binary_sha256, b)| TransparencyBuild {
                binary: b.binary,
                binary_sha256,
                binary_size: b.binary_size,
                git_sha: b.git_sha,
                seq: b.seq,
                signed_at: b.signed_at,
            })
            .collect(),
        revoked: state.revoked.into_iter().collect(),
        head_seq: state.head_seq as u32,
        head_line_sha256: state.head_line_sha256,
        head_signed_at: state.head_signed_at,
        retired_after: state.retired_after,
    })
}
