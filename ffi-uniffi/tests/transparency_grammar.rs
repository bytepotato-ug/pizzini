//! The transparency log line grammar and limits (`pizzini_ffi::transparency`): hostile lines are
//! refused as `bad_shape` before any signature is looked at and never crash the checker.

use pizzini_ffi::transparency::{
    parse_log, sha256_hex, Entry, LogErrorCode, MAX_LINES, MAX_LINE_BYTES, MAX_LOG_BYTES,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const ED: &str =
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const T9: &str = "2026-05-09T10:00:00Z";

fn tail(signed_at: &str) -> String {
    format!(
        ",\"signed_at\":\"{signed_at}\",\"sig_b64\":\"{ED}==\",\"sig_slh_dsa_b64\":\"{}=\"}}",
        "B".repeat(10_475)
    )
}

fn line(entry: &str, signed_at: &str) -> String {
    format!("{{\"entry\":{entry}{}", tail(signed_at))
}

fn legacy_entry(i: usize, size: &str) -> String {
    format!("{{\"binary_sha256\":\"{i:064x}\",\"binary_size\":{size},\"git_sha\":\"{i:040x}\"}}")
}

fn base10() -> Vec<String> {
    (1..=10)
        .map(|i| line(&legacy_entry(i, "3521856"), T9))
        .collect()
}

fn build_entry(prev: &str, seq: usize, size: &str) -> String {
    format!(
        "{{\"binary\":\"pizzini-relay\",\"binary_sha256\":\"{:064x}\",\"binary_size\":{size},\"git_sha\":\"{:040x}\",\"kind\":\"build\",\"pins_sha256\":\"{:064x}\",\"prev\":\"{prev}\",\"seq\":{seq},\"signer\":\"primary\"}}",
        7, 7, 9
    )
}

fn file(lines: &[String]) -> Vec<u8> {
    let mut v = Vec::new();
    for l in lines {
        v.extend_from_slice(l.as_bytes());
        v.push(b'\n');
    }
    v
}

fn code_of(lines: &[String]) -> (LogErrorCode, usize) {
    let e = parse_log(&file(lines)).unwrap_err();
    (e.code, e.line)
}

fn with_eleventh(entry: String, signed_at: &str) -> Vec<String> {
    let mut v = base10();
    v.push(line(&entry, signed_at));
    v
}

fn eleventh_build(size: &str) -> Vec<String> {
    let prev = sha256_hex(base10()[9].as_bytes());
    with_eleventh(build_entry(&prev, 11, size), "2026-12-16T12:00:00Z")
}

#[test]
fn ten_legacy_lines_and_a_chained_build_parse() {
    assert_eq!(parse_log(&file(&base10())).unwrap().len(), 10);
    let ok = parse_log(&file(&eleventh_build("4700000"))).unwrap();
    assert_eq!(ok.len(), 11);
    match &ok[10].entry {
        Entry::Build {
            seq, binary_size, ..
        } => assert_eq!((*seq, *binary_size), (11, 4_700_000)),
        other => panic!("not a build: {other:?}"),
    }
}

/// Every value a hostile line may carry in `binary_size`: the trapping float forms of the old
/// parser and the other things that are not a plain decimal of at most ten digits.
#[test]
fn a_hostile_binary_size_is_bad_shape_not_a_crash() {
    for size in [
        "1e30",
        "1e400",
        "99999999999999999999",
        "-1",
        "3.5",
        "true",
        "0",
        "007",
        "12345678901",
        "1E5",
        "+5",
        "\"5\"",
        "null",
        "",
        "5 ",
    ] {
        assert_eq!(
            code_of(&eleventh_build(size)),
            (LogErrorCode::BadShape, 11),
            "binary_size {size:?}"
        );
    }
    assert!(parse_log(&file(&eleventh_build("9999999999"))).is_ok());
}

#[test]
fn a_hostile_size_in_a_legacy_slot_is_refused_at_its_line() {
    let mut l = base10();
    l[4] = line(&legacy_entry(5, "1e30"), T9);
    assert_eq!(code_of(&l), (LogErrorCode::BadShape, 5));
}

#[test]
fn the_kinds_are_tied_to_their_slots() {
    // A legacy entry after line 10 and a build inside the first ten are both refused.
    let mut l = base10();
    l.push(line(&legacy_entry(11, "1"), "2026-12-16T12:00:00Z"));
    assert_eq!(code_of(&l), (LogErrorCode::BadShape, 11));
    let mut l = base10();
    l[4] = line(&build_entry(&"0".repeat(64), 5, "1"), T9);
    assert_eq!(code_of(&l), (LogErrorCode::BadShape, 5));
}

#[test]
fn shape_deviations_are_bad_shape() {
    let prev = sha256_hex(base10()[9].as_bytes());
    let good = eleventh_build("4700000").pop().unwrap();
    let dev: Vec<(&str, String)> = vec![
        (
            "space after colon",
            good.replacen("\"seq\":11", "\"seq\": 11", 1),
        ),
        (
            "space after comma",
            good.replacen("\",\"kind\"", "\", \"kind\"", 1),
        ),
        (
            "extra key",
            good.replacen(
                "\"signer\":\"primary\"}",
                "\"signer\":\"primary\",\"x\":1}",
                1,
            ),
        ),
        ("upper hex", good.replacen(&prev, &prev.to_uppercase(), 1)),
        (
            "leading zero seq",
            good.replacen("\"seq\":11", "\"seq\":011", 1),
        ),
        (
            "five digit seq",
            good.replacen("\"seq\":11", "\"seq\":11000", 1),
        ),
        ("unknown signer", good.replacen("primary", "primaryx", 1)),
        (
            "unknown binary",
            good.replacen("pizzini-relay\"", "pizzini-relayx\"", 1),
        ),
        (
            "prefix of a binary",
            good.replacen("\"pizzini-relay\"", "\"pizzini\"", 1),
        ),
        ("short hash", good.replacen(&prev, &prev[..63], 1)),
        ("non ascii", good.replacen("primary", "primar\u{e9}", 1)),
        ("cr at the end", format!("{good}\r")),
        ("trailing text", format!("{good} ")),
        (
            "short ed signature",
            good.replacen(&format!("{ED}=="), &format!("{}==", &ED[1..]), 1),
        ),
        (
            "ed padding missing",
            good.replacen(&format!("{ED}=="), &format!("{ED}AA"), 1),
        ),
        ("slh long", good.replacen("=\"}", "A=\"}", 1)),
        ("slh non base64", good.replacen("BBB", "B-B", 1)),
        (
            "time without Z",
            good.replacen("T12:00:00Z", "T12:00:00+", 1),
        ),
        ("time short", good.replacen("12:00:00Z", "12:00Z", 1)),
        (
            "keys swapped",
            good.replacen("\"signed_at\"", "\"sig_b64\"", 1),
        ),
    ];
    for (what, bad) in dev {
        let mut l = base10();
        l.push(bad);
        assert_eq!(code_of(&l), (LogErrorCode::BadShape, 11), "{what}");
    }
}

fn revoke_line(revokes: &[String], reason: &str, prev: &str) -> String {
    let list = revokes
        .iter()
        .map(|h| format!("\"{h}\""))
        .collect::<Vec<_>>()
        .join(",");
    let e = format!(
        "{{\"kind\":\"revoke\",\"prev\":\"{prev}\",\"reason\":\"{reason}\",\"revokes\":[{list}],\"seq\":11,\"signer\":\"primary\"}}"
    );
    line(&e, "2026-12-16T12:05:00Z")
}

#[test]
fn revoke_lists_and_reasons_follow_their_rules() {
    let prev = sha256_hex(base10()[9].as_bytes());
    let h = |n: usize| format!("{n:064x}");
    let run = |revokes: Vec<String>, reason: &str| {
        let mut l = base10();
        l.push(revoke_line(&revokes, reason, &prev));
        parse_log(&file(&l)).map_err(|e| (e.code, e.line))
    };
    assert!(run(vec![h(1)], "superseded by seq 11").is_ok());
    assert!(run((1..=32).map(h).collect(), "x").is_ok());
    assert!(run(vec![h(1)], &"r".repeat(120)).is_ok());
    let bad = Err((LogErrorCode::BadShape, 11));
    assert_eq!(run((1..=33).map(h).collect(), "x"), bad);
    assert_eq!(run(vec![], "x"), bad);
    assert_eq!(run(vec![h(2), h(1)], "x"), bad, "unsorted");
    assert_eq!(run(vec![h(1), h(1)], "x"), bad, "duplicate");
    assert_eq!(run(vec![h(1)], ""), bad, "empty reason");
    assert_eq!(run(vec![h(1)], &"r".repeat(121)), bad, "reason too long");
    assert_eq!(run(vec![h(1)], "caf\u{e9}"), bad, "non ascii reason");
    assert_eq!(run(vec![h(1)], "a\\\"b"), bad, "escaped quote");
    assert_eq!(run(vec![h(1)], "a<b"), bad, "character outside the class");
}

#[test]
fn a_retire_line_must_be_signed_by_the_recovery_key() {
    let prev = sha256_hex(base10()[9].as_bytes());
    let retire = |signer: &str| {
        let e = format!(
            "{{\"kind\":\"retire\",\"last_good_seq\":10,\"prev\":\"{prev}\",\"reason\":\"primary key lost\",\"seq\":11,\"signer\":\"{signer}\"}}"
        );
        let mut l = base10();
        l.push(line(&e, "2026-12-16T12:10:00Z"));
        parse_log(&file(&l)).map_err(|e| (e.code, e.line))
    };
    assert!(retire("recovery").is_ok());
    assert_eq!(retire("primary"), Err((LogErrorCode::BadShape, 11)));
}

#[test]
fn blank_and_cr_lines_are_bad_shape() {
    let mut l = base10();
    l.insert(4, String::new());
    assert_eq!(code_of(&l), (LogErrorCode::BadShape, 5));
    let mut l = base10();
    l[2].push('\r');
    assert_eq!(code_of(&l), (LogErrorCode::BadShape, 3));
}

#[test]
fn time_seq_and_prev_are_checked_in_order() {
    let prev = sha256_hex(base10()[9].as_bytes());
    let t = "2026-12-16T12:00:00Z";
    // Earlier than line 10, and a calendar violation.
    assert_eq!(
        code_of(&with_eleventh(
            build_entry(&prev, 11, "1"),
            "2026-05-09T09:59:59Z"
        )),
        (LogErrorCode::BadTime, 11)
    );
    for bad in [
        "2026-13-01T00:00:00Z",
        "2026-12-00T00:00:00Z",
        "2026-12-32T00:00:00Z",
        "2026-12-16T24:00:00Z",
        "2026-12-16T12:60:00Z",
        "2026-12-16T12:00:60Z",
    ] {
        assert_eq!(
            code_of(&with_eleventh(build_entry(&prev, 11, "1"), bad)),
            (LogErrorCode::BadTime, 11),
            "{bad}"
        );
    }
    assert_eq!(
        code_of(&with_eleventh(build_entry(&prev, 12, "1"), t)),
        (LogErrorCode::BadSeq, 11)
    );
    assert_eq!(
        code_of(&with_eleventh(build_entry(&prev, 10, "1"), t)),
        (LogErrorCode::BadSeq, 11)
    );
    let other = sha256_hex(b"other");
    assert_eq!(
        code_of(&with_eleventh(build_entry(&other, 11, "1"), t)),
        (LogErrorCode::BadPrev, 11)
    );
    // A wrong seq wins over a wrong prev on the same line, and an earlier line wins over a later one.
    assert_eq!(
        code_of(&with_eleventh(build_entry(&other, 12, "1"), t)),
        (LogErrorCode::BadSeq, 11)
    );
}

#[test]
fn removing_a_line_from_a_chain_is_caught_at_the_gap() {
    let mut l = eleventh_build("1");
    for n in 12..=13 {
        let prev = sha256_hex(l.last().unwrap().as_bytes());
        l.push(line(&build_entry(&prev, n, "1"), "2026-12-16T12:00:00Z"));
    }
    assert!(parse_log(&file(&l)).is_ok());
    l.remove(11);
    assert_eq!(code_of(&l), (LogErrorCode::BadSeq, 12));
}

#[test]
fn the_file_limits_sit_exactly_at_their_numbers() {
    assert_eq!(parse_log(b"").unwrap_err().code, LogErrorCode::Empty);
    assert_eq!(parse_log(b"").unwrap_err().line, 0);

    // Size: one byte over the limit is refused before any line is read.
    let mut big = vec![b'a'; MAX_LOG_BYTES + 1];
    let e = parse_log(&big).unwrap_err();
    assert_eq!((e.code, e.line), (LogErrorCode::TooLarge, 0));
    // At the limit the size check passes and the content is judged (one huge line: bad_shape).
    big.pop();
    let e = parse_log(&big).unwrap_err();
    assert_eq!((e.code, e.line), (LogErrorCode::BadShape, 1));

    // Lines: 361 lines are too many, 360 get as far as their own grammar.
    let blank = |n: usize| vec![b'\n'; n];
    let e = parse_log(&blank(MAX_LINES + 1)).unwrap_err();
    assert_eq!((e.code, e.line), (LogErrorCode::TooManyLines, 0));
    let e = parse_log(&blank(MAX_LINES)).unwrap_err();
    assert_eq!((e.code, e.line), (LogErrorCode::BadShape, 1));

    // Line length: 16,385 bytes is refused as bad_shape, whatever it contains.
    let long = |n: usize| {
        let mut v = vec![b'x'; n];
        v.push(b'\n');
        v
    };
    for n in [MAX_LINE_BYTES, MAX_LINE_BYTES + 1] {
        let e = parse_log(&long(n)).unwrap_err();
        assert_eq!((e.code, e.line), (LogErrorCode::BadShape, 1));
    }
    // A long line late in the file is reported at its own number.
    let mut v = file(&base10());
    v.extend_from_slice(&long(MAX_LINE_BYTES + 1));
    let e = parse_log(&v).unwrap_err();
    assert_eq!((e.code, e.line), (LogErrorCode::BadShape, 11));
}

#[test]
fn the_real_log_has_ten_legacy_lines_and_the_known_chain_anchor() {
    let data = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../transparency-log.ndjson"
    ))
    .unwrap();
    let lines = parse_log(&data).unwrap();
    assert_eq!(lines.len(), 10);
    assert!(lines
        .iter()
        .all(|l| matches!(l.entry, Entry::Legacy { .. })));
    assert_eq!(
        lines[9].raw_hash,
        "099729e5fecb141cbffd47d051c0d249d8067bdfe1369452fcd04f99379a08ac"
    );
    assert_eq!(
        lines[0].raw_hash,
        "c19ebf29cc2659ab995ada4bd2655bb74a90eaed50ed59e0440427e12c5ce7b5"
    );
}

#[test]
fn the_signed_text_is_the_entry_substring_a_lf_and_the_time() {
    let l = line(&legacy_entry(1, "1"), T9);
    let parsed = parse_log(format!("{l}\n").as_bytes()).unwrap();
    let expected = format!("{}\n{T9}", legacy_entry(1, "1"));
    assert_eq!(parsed[0].signed_message(), expected.as_bytes());
}

/// The checker never crashes: random bytes, and valid lines with bytes replaced, inserted, removed
/// or cut off. The outcome is either a parsed log or a typed refusal.
#[test]
fn random_and_mutated_input_never_crashes_the_checker() {
    let mut rng = StdRng::seed_from_u64(0x7a3e_5eed);
    for _ in 0..150 {
        let n = rng.random_range(0..2000);
        let junk: Vec<u8> = (0..n).map(|_| rng.random()).collect();
        let _ = parse_log(&junk);
    }
    // Junk made of the characters the grammar is built from.
    let alphabet = b"{}[]\":,0123456789abcdefTZ-+eE. \n\r\\";
    for _ in 0..150 {
        let n = rng.random_range(0..4000);
        let junk: Vec<u8> = (0..n)
            .map(|_| alphabet[rng.random_range(0..alphabet.len())])
            .collect();
        let _ = parse_log(&junk);
    }
    let mut seeds = eleventh_build("4700000");
    seeds.push(revoke_line(
        &[format!("{:064x}", 1)],
        "reason",
        &"0".repeat(64),
    ));
    for seed in &seeds {
        let base = seed.as_bytes().to_vec();
        for _ in 0..60 {
            let mut m = base.clone();
            for _ in 0..rng.random_range(1..4) {
                match rng.random_range(0..4) {
                    0 if !m.is_empty() => {
                        let i = rng.random_range(0..m.len());
                        m[i] = rng.random();
                    }
                    1 => {
                        let i = rng.random_range(0..=m.len());
                        m.insert(i, rng.random());
                    }
                    2 if !m.is_empty() => {
                        let i = rng.random_range(0..m.len());
                        m.remove(i);
                    }
                    _ => {
                        let cut = rng.random_range(0..=m.len());
                        m.truncate(cut);
                    }
                }
            }
            let mut f = file(&base10());
            f.extend_from_slice(&m);
            f.push(b'\n');
            let _ = parse_log(&f);
            let _ = parse_log(&m);
        }
    }
}

/// The shared vectors (scripts/testvectors/transparency-log-v2.json): the grammar-level refusals
/// must match code and line exactly; every other case must get through this stage.
#[test]
fn the_shared_vectors_agree_on_the_grammar_stage() {
    let path = std::env::var("PZ_TLOG_VECTORS").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../scripts/testvectors/transparency-log-v2.json"
        )
        .to_string()
    });
    // The vector file is part of the tree, so a missing file is a failure, never a silent skip.
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("shared transparency vectors missing at {path}: {e}"));
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let lines = v["lines"].as_object().unwrap();
    let grammar_codes = [
        "empty",
        "too_large",
        "too_many_lines",
        "bad_shape",
        "bad_time",
        "bad_seq",
        "bad_prev",
    ];
    let mut checked = 0;
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut data = Vec::new();
        for id in case["log"].as_array().unwrap() {
            data.extend_from_slice(lines[id.as_str().unwrap()].as_str().unwrap().as_bytes());
            data.push(b'\n');
        }
        let got = parse_log(&data);
        let expect = &case["expect"];
        if let Some(code) = expect["error"].as_str() {
            if grammar_codes.contains(&code) {
                let e = got.unwrap_err();
                assert_eq!(e.code.as_str(), code, "{name}");
                assert_eq!(e.line as u64, expect["line"].as_u64().unwrap(), "{name}");
            } else {
                assert!(
                    got.is_ok(),
                    "{name}: {code} is decided after the grammar stage, got {got:?}"
                );
            }
        } else {
            let ok = &expect["ok"];
            let parsed = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
            let head = parsed.last().unwrap();
            assert_eq!(
                parsed.len() as u64,
                ok["head_seq"].as_u64().unwrap(),
                "{name}"
            );
            assert_eq!(
                head.raw_hash,
                ok["head_line_sha256"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(
                head.signed_at,
                ok["head_signed_at"].as_str().unwrap(),
                "{name}"
            );
        }
        checked += 1;
    }
    assert!(checked >= 37, "only {checked} cases");
}
