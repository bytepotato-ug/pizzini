//! Transparency log v2: the rule of every line kind, the two signatures and the resulting state.
//!
//! `transparency` reads the file (limits, grammar, time, chain links). This module judges what the
//! lines mean. A line is judged completely before the next one is looked at, in this order: its
//! grammar, its time, `seq`, `prev`, the rule of its kind, its signatures. The first fault ends the
//! evaluation and no partial state is ever returned: with a partial state, dropping the line that
//! revokes a build would turn that build valid again.
//!
//! Both signatures of a line (Ed25519 and SLH-DSA-SHA2-128s with the context
//! `pizzini-transparency-log-v1`) cover the entry substring, a LF and `signed_at`, and both must
//! verify with the key pair named by the entry's `signer`. The four public keys are arguments: the
//! recovery pair does not exist in the repository, so no key is compiled in or read from a file here.
//!
//! Two keys sign. The primary pair signs the day to day lines (the ten legacy ones, `build`,
//! `revoke`). The recovery pair signs `retire` and `revoke` at any time and `build` only after a
//! `retire`. A `retire` with `last_good_seq = L` takes the effect away from every primary line
//! after `L`, and primary lines behind it are signed but ignored. That is how a stolen primary key
//! is cut off without shipping an app update.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;

use crate::transparency::{
    parse_log_prefix, Entry, LogError, LogErrorCode, LogLine, Signer, LEGACY_LINES,
};

/// FIPS 205 context string of the second signature.
const SLH_CONTEXT: &[u8] = b"pizzini-transparency-log-v1";
/// The binary kind of the ten legacy lines, which carry no `binary` field.
const LEGACY_BINARY: &str = "pizzini-relay";

/// The raw public keys of one signer: Ed25519 and SLH-DSA-SHA2-128s, 32 bytes each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignerKeys {
    pub ed25519: [u8; 32],
    pub slh_dsa: [u8; 32],
}

/// The two key pairs a log is judged with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperatorKeys {
    pub primary: SignerKeys,
    pub recovery: SignerKeys,
}

/// What an effective `build` line recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildRecord {
    pub binary: String,
    pub git_sha: String,
    pub binary_size: u64,
    pub seq: u32,
    pub signed_at: String,
}

/// The state a valid log leads to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogState {
    /// Effective builds by `binary_sha256`.
    pub builds: BTreeMap<String, BuildRecord>,
    /// Revoked hashes, also those that were never entered. A revocation holds for good.
    pub revoked: BTreeSet<String>,
    /// The `last_good_seq` of the `retire` line, if there is one.
    pub retired_after: Option<u32>,
    /// Number of lines.
    pub head_seq: usize,
    /// Raw hash of the last line, the anchor a later log has to contain.
    pub head_line_sha256: String,
    pub head_signed_at: String,
}

impl LogState {
    /// Hashes that were built and are not revoked, of any binary kind, sorted.
    pub fn active(&self) -> Vec<&str> {
        self.builds
            .keys()
            .filter(|h| !self.revoked.contains(*h))
            .map(String::as_str)
            .collect()
    }
}

/// Judge a whole log file with the four operator keys.
pub fn evaluate_log(data: &[u8], keys: &OperatorKeys) -> Result<LogState, LogError> {
    evaluate_with(data, &mut |signer, line| verify_line(keys, signer, line))
}

fn fault<T>(code: LogErrorCode, line: usize) -> Result<T, LogError> {
    Err(LogError { code, line })
}

/// Both signatures of `line` against the key pair of `signer`. Any decoding or verification
/// failure is a failed signature.
fn verify_line(keys: &OperatorKeys, signer: Signer, line: &LogLine) -> bool {
    let pair = match signer {
        Signer::Primary => &keys.primary,
        Signer::Recovery => &keys.recovery,
    };
    let b64 = &base64::engine::general_purpose::STANDARD;
    let (Ok(ed_sig), Ok(slh_sig)) = (b64.decode(&line.sig_ed_b64), b64.decode(&line.sig_slh_b64))
    else {
        return false;
    };
    let message = line.signed_message();
    crate::ed25519_verify(pair.ed25519.to_vec(), message.clone(), ed_sig).is_ok()
        && crate::slh_dsa_sha2_128s_verify(
            pair.slh_dsa.to_vec(),
            SLH_CONTEXT.to_vec(),
            message,
            slh_sig,
        )
        .is_ok()
}

/// What a line did to the state, kept so that a `retire` can take it back.
enum Effect {
    Build(String, BuildRecord),
    Revoke(Vec<String>),
}

struct Applied {
    line: usize,
    signer: Signer,
    effect: Effect,
    live: bool,
}

fn rebuild(applied: &[Applied]) -> (BTreeMap<String, BuildRecord>, BTreeSet<String>) {
    let mut builds = BTreeMap::new();
    let mut revoked = BTreeSet::new();
    for a in applied.iter().filter(|a| a.live) {
        match &a.effect {
            Effect::Build(hash, record) => {
                builds.insert(hash.clone(), record.clone());
            }
            Effect::Revoke(hashes) => revoked.extend(hashes.iter().cloned()),
        }
    }
    (builds, revoked)
}

/// The evaluation with the signature check as a parameter, so the rules can be tested without
/// signed lines.
pub(crate) fn evaluate_with(
    data: &[u8],
    verify: &mut dyn FnMut(Signer, &LogLine) -> bool,
) -> Result<LogState, LogError> {
    let (lines, refusal) = parse_log_prefix(data);
    let mut applied: Vec<Applied> = Vec::new();
    let mut builds: BTreeMap<String, BuildRecord> = BTreeMap::new();
    let mut revoked: BTreeSet<String> = BTreeSet::new();
    let mut retired_after: Option<u32> = None;

    for line in &lines {
        let n = line.number;
        // The signer of the line and what it would do. Legacy lines are primary lines.
        let (signer, effect) = match &line.entry {
            Entry::Legacy {
                binary_sha256,
                binary_size,
                git_sha,
            } => (
                Signer::Primary,
                Some(Effect::Build(
                    binary_sha256.clone(),
                    BuildRecord {
                        binary: LEGACY_BINARY.to_string(),
                        git_sha: git_sha.clone(),
                        binary_size: *binary_size,
                        seq: n as u32,
                        signed_at: line.signed_at.clone(),
                    },
                )),
            ),
            Entry::Build {
                binary,
                binary_sha256,
                binary_size,
                git_sha,
                seq,
                signer,
                ..
            } => (
                *signer,
                Some(Effect::Build(
                    binary_sha256.clone(),
                    BuildRecord {
                        binary: binary.clone(),
                        git_sha: git_sha.clone(),
                        binary_size: *binary_size,
                        seq: *seq,
                        signed_at: line.signed_at.clone(),
                    },
                )),
            ),
            Entry::Revoke {
                revokes, signer, ..
            } => (*signer, Some(Effect::Revoke(revokes.clone()))),
            Entry::Retire { .. } => (Signer::Recovery, None),
        };

        // The rule of the kind. A primary line behind a `retire` is not judged by its content: it
        // is signed but without effect, and only its signatures are checked.
        let ignored = signer == Signer::Primary && retired_after.is_some();
        if !ignored {
            match &line.entry {
                // The recovery key signs builds only once the primary key has been retired.
                Entry::Build {
                    signer: Signer::Recovery,
                    ..
                } if retired_after.is_none() => return fault(LogErrorCode::BadRule, n),
                Entry::Retire {
                    last_good_seq, seq, ..
                } => {
                    let l = *last_good_seq as usize;
                    if retired_after.is_some() || l < LEGACY_LINES || *last_good_seq >= *seq {
                        return fault(LogErrorCode::BadRule, n);
                    }
                }
                _ => {}
            }
            // A hash has one effective build line.
            if let Some(Effect::Build(hash, _)) = &effect {
                if builds.contains_key(hash) {
                    return fault(LogErrorCode::BadRule, n);
                }
            }
        }

        if !verify(signer, line) {
            return fault(LogErrorCode::BadSignature, n);
        }

        match (&line.entry, effect) {
            (Entry::Retire { last_good_seq, .. }, _) => {
                // Primary lines between `last_good_seq` and this line lose their effect; recovery
                // lines in that range keep theirs.
                for a in applied.iter_mut() {
                    if a.signer == Signer::Primary && a.line > *last_good_seq as usize && a.line < n
                    {
                        a.live = false;
                    }
                }
                retired_after = Some(*last_good_seq);
                (builds, revoked) = rebuild(&applied);
            }
            (_, Some(effect)) => {
                if !ignored {
                    match &effect {
                        Effect::Build(hash, record) => {
                            builds.insert(hash.clone(), record.clone());
                        }
                        Effect::Revoke(hashes) => revoked.extend(hashes.iter().cloned()),
                    }
                }
                applied.push(Applied {
                    line: n,
                    signer,
                    effect,
                    live: !ignored,
                });
            }
            (_, None) => {}
        }
    }

    if let Some(e) = refusal {
        return Err(e);
    }
    let Some(head) = lines.last() else {
        return fault(LogErrorCode::Empty, 0);
    };
    Ok(LogState {
        builds,
        revoked,
        retired_after,
        head_seq: lines.len(),
        head_line_sha256: head.raw_hash.clone(),
        head_signed_at: head.signed_at.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transparency::sha256_hex;
    use std::collections::HashSet;

    const T: &str = "2026-12-16T12:00:00Z";

    fn tail() -> String {
        format!(
            ",\"signed_at\":\"{T}\",\"sig_b64\":\"{}==\",\"sig_slh_dsa_b64\":\"{}=\"}}",
            "A".repeat(86),
            "B".repeat(10_475)
        )
    }

    fn legacy(i: usize) -> String {
        format!(
            "{{\"entry\":{{\"binary_sha256\":\"{i:064x}\",\"binary_size\":1000,\"git_sha\":\"{i:040x}\"}}{}",
            tail()
        )
    }

    fn hex(i: usize) -> String {
        format!("{i:064x}")
    }

    fn build(prev: &str, seq: usize, hash: usize, signer: &str) -> String {
        format!(
            "{{\"entry\":{{\"binary\":\"pizzini-relay\",\"binary_sha256\":\"{}\",\"binary_size\":4700000,\"git_sha\":\"{hash:040x}\",\"kind\":\"build\",\"pins_sha256\":\"{}\",\"prev\":\"{prev}\",\"seq\":{seq},\"signer\":\"{signer}\"}}{}",
            hex(hash),
            hex(9),
            tail()
        )
    }

    fn revoke(prev: &str, seq: usize, hashes: &[usize], signer: &str) -> String {
        let list: Vec<String> = hashes.iter().map(|h| format!("\"{}\"", hex(*h))).collect();
        format!(
            "{{\"entry\":{{\"kind\":\"revoke\",\"prev\":\"{prev}\",\"reason\":\"test\",\"revokes\":[{}],\"seq\":{seq},\"signer\":\"{signer}\"}}{}",
            list.join(","),
            tail()
        )
    }

    fn retire(prev: &str, seq: usize, last_good: usize) -> String {
        format!(
            "{{\"entry\":{{\"kind\":\"retire\",\"last_good_seq\":{last_good},\"prev\":\"{prev}\",\"reason\":\"test\",\"seq\":{seq},\"signer\":\"recovery\"}}{}",
            tail()
        )
    }

    type Step = dyn Fn(&str, usize) -> String;

    /// Ten legacy lines followed by the lines `step` makes from the raw hash of the line before
    /// and the 1-based number of the new line.
    fn log(steps: &[&Step]) -> Vec<String> {
        let mut v: Vec<String> = (1..=10).map(legacy).collect();
        for step in steps {
            let prev = sha256_hex(v.last().unwrap().as_bytes());
            let l = step(&prev, v.len() + 1);
            v.push(l);
        }
        v
    }

    fn file(lines: &[String]) -> Vec<u8> {
        lines
            .iter()
            .flat_map(|l| format!("{l}\n").into_bytes())
            .collect()
    }

    /// Every signature verifies except those of the listed lines.
    fn eval(lines: &[String], bad: &[usize]) -> Result<LogState, LogError> {
        let bad: HashSet<usize> = bad.iter().copied().collect();
        evaluate_with(&file(lines), &mut |_, l| !bad.contains(&l.number))
    }

    fn err(r: Result<LogState, LogError>) -> (LogErrorCode, usize) {
        let e = r.unwrap_err();
        (e.code, e.line)
    }

    #[test]
    fn legacy_lines_are_primary_builds_and_the_head_is_the_last_line() {
        let l = log(&[]);
        let mut seen = Vec::new();
        let s = evaluate_with(&file(&l), &mut |signer, line| {
            seen.push((line.number, signer));
            true
        })
        .unwrap();
        assert_eq!(seen.len(), 10);
        assert!(seen.iter().all(|(_, s)| *s == Signer::Primary));
        assert_eq!(s.head_seq, 10);
        assert_eq!(s.head_line_sha256, sha256_hex(l[9].as_bytes()));
        assert_eq!(s.builds.len(), 10);
        assert_eq!(s.builds[&hex(3)].binary, "pizzini-relay");
        assert_eq!(s.retired_after, None);
    }

    #[test]
    fn the_signer_field_selects_the_key_pair_that_is_checked() {
        let l = log(&[&|p, n| build(p, n, 20, "primary"), &|p, n| {
            revoke(p, n, &[20], "recovery")
        }]);
        let mut seen = Vec::new();
        evaluate_with(&file(&l), &mut |signer, line| {
            seen.push((line.number, signer));
            true
        })
        .unwrap();
        assert_eq!(seen[10], (11, Signer::Primary));
        assert_eq!(seen[11], (12, Signer::Recovery));
    }

    #[test]
    fn one_wrong_signature_refuses_the_whole_log() {
        let l = log(&[&|p, n| build(p, n, 20, "primary")]);
        assert_eq!(err(eval(&l, &[11])), (LogErrorCode::BadSignature, 11));
        assert_eq!(err(eval(&l, &[3])), (LogErrorCode::BadSignature, 3));
        assert!(eval(&l, &[]).is_ok());
    }

    #[test]
    fn a_build_from_line_eleven_on_is_effective_with_a_valid_primary_signature() {
        let l = log(&[&|p, n| build(p, n, 20, "primary")]);
        let s = eval(&l, &[]).unwrap();
        assert_eq!(s.head_seq, 11);
        assert_eq!(s.builds.len(), 11);
        assert_eq!(s.builds[&hex(20)].seq, 11);
        assert!(s.active().contains(&hex(20).as_str()));
    }

    #[test]
    fn a_revoke_holds_for_hashes_that_were_never_entered_and_for_later_builds() {
        let l = log(&[&|p, n| revoke(p, n, &[1, 77], "primary"), &|p, n| {
            build(p, n, 77, "primary")
        }]);
        let s = eval(&l, &[]).unwrap();
        assert_eq!(s.revoked, BTreeSet::from([hex(1), hex(77)]));
        let active = s.active();
        assert!(!active.contains(&hex(1).as_str()));
        assert!(!active.contains(&hex(77).as_str()));
        assert!(s.builds.contains_key(&hex(77)));
        assert_eq!(active.len(), 9);
    }

    #[test]
    fn the_recovery_key_may_revoke_at_any_time_but_not_build_before_a_retire() {
        let l = log(&[&|p, n| revoke(p, n, &[2], "recovery")]);
        assert!(eval(&l, &[]).is_ok());
        let l = log(&[&|p, n| build(p, n, 20, "recovery")]);
        assert_eq!(err(eval(&l, &[])), (LogErrorCode::BadRule, 11));
    }

    #[test]
    fn a_retire_takes_back_primary_lines_after_last_good_seq_and_keeps_recovery_lines() {
        let l = log(&[
            &|p, n| build(p, n, 20, "primary"),
            &|p, n| revoke(p, n, &[1], "primary"),
            &|p, n| revoke(p, n, &[2], "recovery"),
            &|p, n| retire(p, n, 10),
            &|p, n| build(p, n, 21, "recovery"),
            &|p, n| build(p, n, 22, "primary"),
        ]);
        let s = eval(&l, &[]).unwrap();
        assert_eq!(s.retired_after, Some(10));
        assert_eq!(s.head_seq, 16);
        // Lines 11 and 12 (primary) lost their effect, line 13 (recovery) kept it.
        assert!(!s.builds.contains_key(&hex(20)));
        assert_eq!(s.revoked, BTreeSet::from([hex(2)]));
        // Line 15 is a recovery build, line 16 a primary build behind the retire: ignored.
        assert!(s.builds.contains_key(&hex(21)));
        assert!(!s.builds.contains_key(&hex(22)));
        assert_eq!(s.builds.len(), 11);
    }

    #[test]
    fn a_retire_keeps_primary_lines_up_to_last_good_seq() {
        let l = log(&[
            &|p, n| build(p, n, 20, "primary"),
            &|p, n| revoke(p, n, &[3], "primary"),
            &|p, n| retire(p, n, 12),
        ]);
        let s = eval(&l, &[]).unwrap();
        assert!(s.builds.contains_key(&hex(20)));
        assert_eq!(s.revoked, BTreeSet::from([hex(3)]));
    }

    #[test]
    fn an_ignored_primary_line_still_needs_valid_signatures() {
        let l = log(&[&|p, n| retire(p, n, 10), &|p, n| build(p, n, 22, "primary")]);
        assert!(eval(&l, &[]).is_ok());
        assert_eq!(err(eval(&l, &[12])), (LogErrorCode::BadSignature, 12));
    }

    #[test]
    fn a_hash_taken_back_by_a_retire_may_be_entered_again_by_the_recovery_key() {
        let l = log(&[
            &|p, n| build(p, n, 20, "primary"),
            &|p, n| retire(p, n, 10),
            &|p, n| build(p, n, 20, "recovery"),
        ]);
        let s = eval(&l, &[]).unwrap();
        assert!(s.builds.contains_key(&hex(20)));
    }

    #[test]
    fn retire_rules() {
        // Primary key cannot sign a retire: the grammar refuses it.
        let l = log(&[&|p, n| retire(p, n, 10).replace("\"recovery\"", "\"primary\"")]);
        assert_eq!(err(eval(&l, &[])), (LogErrorCode::BadShape, 11));
        // last_good_seq below 10, and not below the line itself.
        let l = log(&[&|p, n| retire(p, n, 9)]);
        assert_eq!(err(eval(&l, &[])), (LogErrorCode::BadRule, 11));
        let l = log(&[&|p, n| retire(p, n, n)]);
        assert_eq!(err(eval(&l, &[])), (LogErrorCode::BadRule, 11));
        let l = log(&[&|p, n| retire(p, n, n + 1)]);
        assert_eq!(err(eval(&l, &[])), (LogErrorCode::BadRule, 11));
        // Exactly once.
        let l = log(&[&|p, n| retire(p, n, 10), &|p, n| retire(p, n, 11)]);
        assert_eq!(err(eval(&l, &[])), (LogErrorCode::BadRule, 12));
        // Ten is the lowest and the line before is the highest value.
        let l = log(&[&|p, n| retire(p, n, 10)]);
        assert!(eval(&l, &[]).is_ok());
        let l = log(&[&|p, n| build(p, n, 20, "primary"), &|p, n| {
            retire(p, n, n - 1)
        }]);
        assert!(eval(&l, &[]).is_ok());
    }

    #[test]
    fn a_second_effective_build_of_one_hash_is_refused() {
        let l = log(&[&|p, n| build(p, n, 20, "primary"), &|p, n| {
            build(p, n, 20, "primary")
        }]);
        assert_eq!(err(eval(&l, &[])), (LogErrorCode::BadRule, 12));
        // Also against a legacy line.
        let l = log(&[&|p, n| build(p, n, 4, "primary")]);
        assert_eq!(err(eval(&l, &[])), (LogErrorCode::BadRule, 11));
    }

    #[test]
    fn faults_come_in_the_order_of_the_lines_and_then_of_the_checks() {
        // A signature fault on line 5 beats a malformed line 8.
        let mut l = log(&[]);
        l[7] = "not a line".to_string();
        assert_eq!(err(eval(&l, &[5])), (LogErrorCode::BadSignature, 5));
        assert_eq!(err(eval(&l, &[])), (LogErrorCode::BadShape, 8));
        // A rule fault on line 11 beats a malformed line 12.
        let mut l = log(&[&|p, n| build(p, n, 20, "recovery")]);
        l.push("not a line".to_string());
        assert_eq!(err(eval(&l, &[])), (LogErrorCode::BadRule, 11));
        // On one line: the rule comes before the signature.
        let l = log(&[&|p, n| build(p, n, 20, "recovery")]);
        assert_eq!(err(eval(&l, &[11])), (LogErrorCode::BadRule, 11));
        // Chain links come before the rule: a wrong prev on a recovery build is bad_prev.
        let l = log(&[&|_, n| build(&hex(5), n, 20, "recovery")]);
        assert_eq!(err(eval(&l, &[11])), (LogErrorCode::BadPrev, 11));
        // Time comes before seq and prev.
        let mut l = log(&[]);
        l.push(
            build(&hex(5), 12, 20, "primary")
                .replace("signed_at\":\"2026-12-16", "signed_at\":\"2026-12-15"),
        );
        assert_eq!(err(eval(&l, &[])), (LogErrorCode::BadTime, 11));
        // The first fault in file order wins when a later line is also bad.
        let l = log(&[&|p, n| build(p, n, 4, "primary"), &|p, n| {
            build(p, n, 5, "primary")
        }]);
        assert_eq!(err(eval(&l, &[12])), (LogErrorCode::BadRule, 11));
    }

    #[test]
    fn whole_file_faults_have_no_line() {
        assert_eq!(
            err(evaluate_with(b"", &mut |_, _| true)),
            (LogErrorCode::Empty, 0)
        );
    }
}
