//! The clamp of peer chosen timestamps (`clock_clamp`) against the shared vectors, and through the group entry points that
//! use it. Swift and Kotlin (through this crate) must give the same values for every case in
//! `tests/vectors/clamp_foreign_time.json`.

use pizzini_client_core::clock_clamp::{foreign_millis_to_secs, foreign_secs_to_secs};
use serde_json::Value;

#[test]
fn clamp_vectors_hold() {
    let v: Value = serde_json::from_str(include_str!("vectors/clamp_foreign_time.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 15);
    for c in cases {
        let input: u64 = c["input"].as_str().unwrap().parse().unwrap();
        let now = c["now"].as_f64().unwrap();
        let want = c["expected"].as_f64().unwrap();
        let got = match c["unit"].as_str().unwrap() {
            "millis" => foreign_millis_to_secs(input, now),
            "secs" => foreign_secs_to_secs(input, now),
            u => panic!("unit {u}"),
        };
        assert_eq!(got, want, "{}", c["name"]);
    }
}
