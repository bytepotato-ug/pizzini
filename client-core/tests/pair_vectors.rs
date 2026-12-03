//! Golden vectors of the pair key (PROTOCOL 11.10): `pizzini/pizziniTests/PairKeyGoldenVectorTests.swift` writes
//! `tests/vectors/client_pair.json` through the C ABI, this replays it against the Rust code. Swift is the specification: a
//! failure means the Rust code is wrong, unless Swift was changed on purpose, in which case the vectors are re-recorded and the
//! diff reviewed.

use pizzini_client_core::replacement::{may_show_notice, needs_pair_again};
use pizzini_crypto_core::pair::{self, InitiationFacts};
use serde_json::Value;

fn doc() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/client_pair.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("json")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn arr32(v: &Value) -> [u8; 32] {
    unhex(v).try_into().expect("32 bytes")
}

fn ms(v: &Value) -> f64 {
    v.as_i64().expect("ms") as f64 / 1000.0
}

#[test]
fn hmac_matches_swift() {
    for v in doc()["hmac"].as_array().unwrap() {
        assert_eq!(hex(&pair::hmac_sha256(&unhex(&v["key"]), &unhex(&v["msg"]))), v["out"].as_str().unwrap(), "{v}");
    }
}

#[test]
fn contributions_and_keys_match_swift() {
    let d = doc();
    for v in d["contribution"].as_array().unwrap() {
        assert_eq!(hex(&pair::contribution(&arr32(&v["root"]), &unhex(&v["peer"]))), v["out"].as_str().unwrap(), "{v}");
    }
    for v in d["key"].as_array().unwrap() {
        let k = pair::derive_key(&unhex(&v["own"]), &arr32(&v["own_c"]), &unhex(&v["peer"]), &arr32(&v["peer_c"]));
        assert_eq!(hex(&k), v["out"].as_str().unwrap(), "{v}");
    }
    for v in d["repair_key"].as_array().unwrap() {
        let k = pair::derive_repair_key(&unhex(&v["a"]), &unhex(&v["b"]), &arr32(&v["secret"]));
        assert_eq!(hex(&k), v["out"].as_str().unwrap(), "{v}");
    }
    for v in d["confirm"].as_array().unwrap() {
        let c = pair::confirm_mac(&arr32(&v["key"]), &unhex(&v["sender"]), &unhex(&v["recipient"]));
        assert_eq!(hex(&c), v["out"].as_str().unwrap(), "{v}");
    }
}

#[test]
fn the_initiation_tag_layout_matches_swift() {
    let all = doc()["init_tag"].as_array().unwrap().clone();
    assert!(all.len() >= 12);
    for v in &all {
        let (sender, recipient, ct, base) = (unhex(&v["sender"]), unhex(&v["recipient"]), unhex(&v["ciphertext"]), unhex(&v["base"]));
        let id = |k: &str| v[k].as_i64().filter(|n| *n >= 0).map(|n| n as u32);
        let facts = InitiationFacts {
            sender_id: &sender,
            sender_device: v["sender_device"].as_u64().unwrap() as u8,
            recipient_id: &recipient,
            recipient_device: v["recipient_device"].as_u64().unwrap() as u8,
            pre_key_id: id("pre_key"),
            signed_pre_key_id: v["signed"].as_u64().unwrap() as u32,
            kyber_pre_key_id: id("kyber"),
            kyber_ciphertext: &ct,
            base_key: &base,
        };
        assert_eq!(hex(&pair::init_tag_input(&facts)), v["input"].as_str().unwrap(), "{v}");
        assert_eq!(hex(&pair::init_tag(&arr32(&v["key"]), &facts)), v["tag"].as_str().unwrap(), "{v}");
    }
}

#[test]
fn bundle_tags_match_swift() {
    for v in doc()["bundle_tag"].as_array().unwrap() {
        assert_eq!(hex(&pair::bundle_tag(&arr32(&v["key"]), &unhex(&v["bundle"]))), v["out"].as_str().unwrap(), "{v}");
    }
}

/// The flat form the C ABI writes (`pizzini_pair_tail_decode`): `u8 mask || [u16 len || list] || [u16 len || contribution]
/// || [32 tag] || [32 root]`.
fn flat(tail: &[u8]) -> Vec<u8> {
    let r = pair::decode_tail(tail);
    let mut out = vec![0u8];
    if let Some(l) = &r.list {
        out[0] |= 1;
        out.extend_from_slice(&(l.len() as u16).to_be_bytes());
        out.extend_from_slice(l);
    }
    if let Some(c) = &r.contribution {
        out[0] |= 2;
        let b = c.encode_body();
        out.extend_from_slice(&(b.len() as u16).to_be_bytes());
        out.extend_from_slice(&b);
    }
    if let Some(t) = &r.init_tag {
        out[0] |= 4;
        out.extend_from_slice(t);
    }
    if let Some(root) = &r.root {
        out[0] |= 8;
        out.extend_from_slice(root);
    }
    if let Some((contact, key)) = &r.repair {
        out[0] |= 16;
        out.extend_from_slice(contact);
        out.extend_from_slice(key);
    }
    out
}

#[test]
fn tail_records_encode_and_decode_like_swift() {
    for v in doc()["tail"].as_array().unwrap() {
        match v["op"].as_str().unwrap() {
            "roundtrip" => {
                let mut enc = Vec::new();
                let opt = |k: &str| (!v[k].is_null()).then(|| unhex(&v[k]));
                if let Some(l) = opt("list") {
                    enc.extend(pair::encode_record(pair::TAIL_LIST, &l));
                }
                if let Some(c) = opt("contribution") {
                    enc.extend(pair::encode_record(pair::TAIL_CONTRIBUTION, &c));
                }
                if let Some(r) = opt("root") {
                    let mut body = vec![pair::RECORD_VERSION];
                    body.extend(r);
                    enc.extend(pair::encode_record(pair::TAIL_ROOT, &body));
                }
                if let Some(k) = opt("repair") {
                    let mut body = vec![pair::RECORD_VERSION];
                    body.extend(k);
                    enc.extend(pair::encode_record(pair::TAIL_REPAIR, &body));
                }
                if let Some(t) = opt("tag") {
                    enc.extend(pair::encode_record(pair::TAIL_INIT_TAG, &t));
                }
                assert_eq!(hex(&enc), v["encoded"].as_str().unwrap(), "{v}");
                let mut padded = enc;
                padded.extend_from_slice(&[0u8; 40]);
                assert_eq!(hex(&flat(&padded)), v["decoded"].as_str().unwrap(), "{v}");
            }
            "decode" => assert_eq!(hex(&flat(&unhex(&v["tail"]))), v["decoded"].as_str().unwrap(), "{}", v["name"]),
            other => panic!("unknown op {other}"),
        }
    }
}

#[test]
fn the_tag_requirement_matches_swift_for_every_input() {
    let all = doc()["tag_required"].as_array().unwrap().clone();
    assert_eq!(all.len(), 8);
    for v in all {
        let f: Vec<bool> = v["in"].as_array().unwrap().iter().map(|b| b.as_bool().unwrap()).collect();
        assert_eq!(pair::init_tag_required(f[0], f[1], f[2]), v["out"].as_bool().unwrap(), "{f:?}");
    }
}

#[test]
fn the_banner_policy_matches_swift() {
    let d = doc();
    for v in d["policy"].as_array().unwrap() {
        let now = ms(&v["now"]);
        let last = v["refusal_age"].as_i64().map(|age| now - age as f64 / 1000.0);
        let got = needs_pair_again(v["status"].as_u64().unwrap() as u8, v["held"].as_bool().unwrap(), last, now);
        assert_eq!(got, v["out"].as_bool().unwrap(), "{v}");
    }
    // The refusal row is rate limited like the held-session row, with the same interval.
    for v in d["notice"].as_array().unwrap() {
        let last = (!v["last"].is_null()).then(|| ms(&v["last"]));
        assert_eq!(may_show_notice(last, ms(&v["now"])), v["out"].as_bool().unwrap(), "{v}");
    }
}
