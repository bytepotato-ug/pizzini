//! `transparency_evaluate_log`, the call the Kotlin side makes, against the shared vectors
//! (scripts/testvectors/transparency-log-v2.json): every case yields the same state, or the same
//! code and line, as the Rust evaluation and the other languages.

use base64::Engine as _;
use pizzini_ffi::{transparency_evaluate_log, PizziniError};

fn strings(a: &serde_json::Value) -> Vec<String> {
    a.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect()
}

#[test]
fn the_shared_vectors_agree_through_the_ffi_call() {
    let path = std::env::var("PZ_TLOG_VECTORS")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../scripts/testvectors/transparency-log-v2.json").to_string());
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("shared transparency vectors missing at {path}: {e}"));
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let key = |name: &str| base64::engine::general_purpose::STANDARD.decode(v["keys"][name].as_str().unwrap()).unwrap();
    let lines = v["lines"].as_object().unwrap();
    let mut checked = 0;
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut data = Vec::new();
        for id in case["log"].as_array().unwrap() {
            data.extend_from_slice(lines[id.as_str().unwrap()].as_str().unwrap().as_bytes());
            data.push(b'\n');
        }
        let got = transparency_evaluate_log(data, key("primary_ed"), key("primary_slh"), key("recovery_ed"), key("recovery_slh"));
        let expect = &case["expect"];
        if let Some(code) = expect["error"].as_str() {
            match got {
                Err(PizziniError::TransparencyLog { code: c, line }) => {
                    assert_eq!(c, code, "{name}");
                    assert_eq!(line as u64, expect["line"].as_u64().unwrap(), "{name}");
                }
                other => panic!("{name}: expected a log refusal, got {other:?}"),
            }
        } else {
            let ok = &expect["ok"];
            let s = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(s.head_seq as u64, ok["head_seq"].as_u64().unwrap(), "{name}");
            assert_eq!(s.head_line_sha256, ok["head_line_sha256"].as_str().unwrap(), "{name}");
            assert_eq!(s.head_signed_at, ok["head_signed_at"].as_str().unwrap(), "{name}");
            assert_eq!(s.retired_after.map(u64::from), ok["retired_after"].as_u64(), "{name}");
            assert_eq!(s.revoked, strings(&ok["revoked"]), "{name}");
            let active: Vec<String> =
                s.builds.iter().filter(|b| !s.revoked.contains(&b.binary_sha256)).map(|b| b.binary_sha256.clone()).collect();
            assert_eq!(active, strings(&ok["active"]), "{name}");
            let relay: Vec<String> = s
                .builds
                .iter()
                .filter(|b| b.binary == "pizzini-relay" && !s.revoked.contains(&b.binary_sha256))
                .map(|b| b.binary_sha256.clone())
                .collect();
            assert_eq!(relay, strings(&ok["active_relay"]), "{name}");
        }
        checked += 1;
    }
    assert!(checked >= 50, "only {checked} cases");
}

#[test]
fn a_key_that_is_not_32_bytes_is_an_invalid_argument() {
    let k = vec![1u8; 32];
    for bad in 0..4 {
        let mut keys = [k.clone(), k.clone(), k.clone(), k.clone()];
        keys[bad] = vec![1u8; 33];
        let [a, b, c, d] = keys;
        assert!(matches!(transparency_evaluate_log(b"x\n".to_vec(), a, b, c, d), Err(PizziniError::InvalidArgument { .. })));
    }
}
