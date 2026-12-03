//! Golden vectors of the session replacement guard (PROTOCOL 11.8, "Session replacement"):
//! `pizzini/pizziniTests/SessionReplacementGoldenVectorTests.swift` writes `tests/vectors/client_replacement.json`, this
//! replays it against the Rust code. Swift is the specification: a failure means the Rust code is wrong, unless Swift was
//! changed on purpose, in which case the vectors are re-recorded and the diff reviewed.

use pizzini_client_core::replacement::{may_show_notice, HeldFrame, HeldReplacements};
use pizzini_crypto_core::{session_replacement_decision, ReplacementVerdict, SessionFacts};
use serde_json::Value;

fn doc() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/client_replacement.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("json")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ms(v: &Value) -> f64 {
    v.as_i64().expect("ms") as f64 / 1000.0
}

fn id(v: &Value) -> Vec<u8> {
    vec![v.as_u64().expect("id") as u8; 33]
}

#[test]
fn the_decision_matches_swift_for_every_input() {
    let d = doc();
    let all = d["decision"].as_array().unwrap();
    assert_eq!(all.len(), 64);
    for v in all {
        let f: Vec<bool> = v["in"].as_array().unwrap().iter().map(|b| b.as_bool().unwrap()).collect();
        let facts = SessionFacts { has_session: f[1], known_by_peer: f[2], base_key_known: f[3] };
        let got = session_replacement_decision(f[0], facts, f[4], f[5]);
        assert_eq!(got.code() as u64, v["out"].as_u64().unwrap(), "inputs {f:?}");
        assert_eq!(ReplacementVerdict::from_code(got.code()), Some(got));
    }
}

#[test]
fn the_notice_rule_matches_swift() {
    for v in doc()["notice"].as_array().unwrap() {
        let last = (!v["last"].is_null()).then(|| ms(&v["last"]));
        assert_eq!(may_show_notice(last, ms(&v["now"])), v["out"].as_bool().unwrap(), "{v}");
    }
}

#[test]
fn held_frames_behave_like_swift() {
    for sc in doc()["held"].as_array().unwrap() {
        let name = sc["name"].as_str().unwrap();
        let mut held = HeldReplacements::default();
        for (n, s) in sc["steps"].as_array().unwrap().iter().enumerate() {
            let now = ms(&s["at"]);
            let want = &s["out"];
            let at = format!("{name} step {n}");
            match s["op"].as_str().unwrap() {
                "hold" => {
                    let k = s["frame"].as_u64().unwrap() as u8;
                    let frame = HeldFrame { sealed: vec![k; 4], chain_seed: k % 2 == 0, held_since: now };
                    let got = held.hold(&id(&s["id"]), s["device"].as_u64().unwrap() as u8, frame, now);
                    assert_eq!(got, want.as_bool().unwrap(), "{at}");
                }
                "devices" => {
                    let got: Vec<Value> = held.devices(now).into_iter().map(|(i, d)| serde_json::json!([hex(&i), d])).collect();
                    assert_eq!(Value::Array(got), *want, "{at}");
                }
                "has" => assert_eq!(held.has_held(&id(&s["id"])), want.as_bool().unwrap(), "{at}"),
                "take" => {
                    let got: Vec<Value> = held
                        .take(&id(&s["id"]), s["device"].as_u64().unwrap() as u8, now)
                        .into_iter()
                        .map(|f| Value::String(format!("{}:{}", hex(&f.sealed), if f.chain_seed { "1" } else { "0" })))
                        .collect();
                    assert_eq!(Value::Array(got), *want, "{at}");
                }
                "encode" => assert_eq!(hex(&held.encode()), want.as_str().unwrap(), "{at}"),
                "reload" => held = HeldReplacements::decode(&held.encode()),
                "forget" => held.forget(&id(&s["id"])),
                other => panic!("unknown op {other}"),
            }
        }
    }
}
