//! The transparency log rules and signatures (`pizzini_ffi::transparency_rules`) against signed
//! lines: the real log, and the shared vectors (scripts/testvectors/transparency-log-v2.json, signed
//! with throwaway key pairs). The rules themselves are covered line by line next to the code.

use pizzini_ffi::public_key_from_pem;
use pizzini_ffi::transparency::{sha256_hex, LogErrorCode};
use pizzini_ffi::transparency_rules::{evaluate_log, OperatorKeys, SignerKeys};

fn repo_text(name: &str) -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(name);
    std::fs::read_to_string(p).unwrap()
}

fn raw(pem: &str) -> [u8; 32] {
    public_key_from_pem(repo_text(pem))
        .unwrap()
        .try_into()
        .unwrap()
}

/// The primary pair is the pinned operator pair. The recovery pair does not exist in the
/// repository, so these tests give it throwaway bytes: it is only ever an argument.
fn real_keys() -> OperatorKeys {
    OperatorKeys {
        primary: SignerKeys {
            ed25519: raw("operator-key.pub.pem"),
            slh_dsa: raw("operator-key-slh-dsa.pub.pem"),
        },
        recovery: SignerKeys {
            ed25519: [7; 32],
            slh_dsa: [9; 32],
        },
    }
}

#[test]
fn the_real_log_has_ten_lines_with_valid_signatures() {
    let data = repo_text("transparency-log.ndjson");
    let s = evaluate_log(data.as_bytes(), &real_keys()).unwrap();
    assert_eq!(s.head_seq, 10);
    assert_eq!(s.builds.len(), 10);
    assert!(s.revoked.is_empty());
    assert_eq!(s.retired_after, None);
    assert_eq!(
        s.head_line_sha256,
        "099729e5fecb141cbffd47d051c0d249d8067bdfe1369452fcd04f99379a08ac"
    );
    assert_eq!(
        s.head_line_sha256,
        sha256_hex(data.lines().nth(9).unwrap().as_bytes())
    );
}

#[test]
fn a_tampered_entry_or_a_wrong_key_pair_is_refused_at_its_line() {
    let data = repo_text("transparency-log.ndjson");
    let keys = real_keys();
    // One digit of the signed entry of line 4 changed, signatures untouched.
    let mut lines: Vec<String> = data.lines().map(str::to_string).collect();
    lines[3] = lines[3].replacen("\"binary_size\":", "\"binary_size\":1", 1);
    let body = lines.join("\n") + "\n";
    let e = evaluate_log(body.as_bytes(), &keys).unwrap_err();
    assert_eq!((e.code, e.line), (LogErrorCode::BadSignature, 4));

    // The recovery pair does not verify a primary line: with the pairs swapped, line 1 fails.
    let swapped_keys = OperatorKeys {
        primary: keys.recovery,
        recovery: keys.primary,
    };
    let e = evaluate_log(data.as_bytes(), &swapped_keys).unwrap_err();
    assert_eq!((e.code, e.line), (LogErrorCode::BadSignature, 1));
    // Either half of the primary pair alone is not enough.
    let mut only_ed = keys;
    only_ed.primary.slh_dsa = [9; 32];
    let e = evaluate_log(data.as_bytes(), &only_ed).unwrap_err();
    assert_eq!((e.code, e.line), (LogErrorCode::BadSignature, 1));
    let mut only_slh = keys;
    only_slh.primary.ed25519 = [7; 32];
    let e = evaluate_log(data.as_bytes(), &only_slh).unwrap_err();
    assert_eq!((e.code, e.line), (LogErrorCode::BadSignature, 1));
}

/// Every case of the shared vectors, with real signatures: same code and line for each refusal,
/// same state for each accepted log.
#[test]
fn the_shared_vectors_agree_on_rules_signatures_and_state() {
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
    use base64::Engine as _;
    let key = |name: &str| -> [u8; 32] {
        base64::engine::general_purpose::STANDARD
            .decode(v["keys"][name].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let keys = OperatorKeys {
        primary: SignerKeys {
            ed25519: key("primary_ed"),
            slh_dsa: key("primary_slh"),
        },
        recovery: SignerKeys {
            ed25519: key("recovery_ed"),
            slh_dsa: key("recovery_slh"),
        },
    };
    let lines = v["lines"].as_object().unwrap();
    let strings = |a: &serde_json::Value| -> Vec<String> {
        a.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect()
    };
    let mut checked = 0;
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut data = Vec::new();
        for id in case["log"].as_array().unwrap() {
            data.extend_from_slice(lines[id.as_str().unwrap()].as_str().unwrap().as_bytes());
            data.push(b'\n');
        }
        let got = evaluate_log(&data, &keys);
        let expect = &case["expect"];
        if let Some(code) = expect["error"].as_str() {
            let e = got.unwrap_err();
            assert_eq!(e.code.as_str(), code, "{name}");
            assert_eq!(e.line as u64, expect["line"].as_u64().unwrap(), "{name}");
        } else {
            let ok = &expect["ok"];
            let s = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(
                s.head_seq as u64,
                ok["head_seq"].as_u64().unwrap(),
                "{name}"
            );
            assert_eq!(
                s.head_line_sha256,
                ok["head_line_sha256"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(
                s.head_signed_at,
                ok["head_signed_at"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(s.active(), strings(&ok["active"]), "{name}");
            assert_eq!(
                s.revoked.iter().cloned().collect::<Vec<_>>(),
                strings(&ok["revoked"]),
                "{name}"
            );
            assert_eq!(
                s.retired_after.map(u64::from),
                ok["retired_after"].as_u64(),
                "{name}"
            );
            let relay: Vec<String> = s
                .builds
                .iter()
                .filter(|(h, b)| b.binary == "pizzini-relay" && !s.revoked.contains(*h))
                .map(|(h, _)| h.clone())
                .collect();
            assert_eq!(relay, strings(&ok["active_relay"]), "{name}");
        }
        checked += 1;
    }
    assert!(checked >= 50, "only {checked} cases");
}
