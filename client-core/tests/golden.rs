//! Golden vectors: the exact bytes the Swift implementation produces
//! (`pizzini/pizziniTests/RelayWireGoldenVectorTests.swift` writes
//! `tests/vectors/relay_wire.json`), replayed against the Rust codec. Every
//! encoder vector must come out byte for byte, every decoder vector must give
//! the same fields (or the same refusal), and a decoded frame must re-encode
//! to the same bytes.
//!
//! The Swift implementation is the specification (docs/ANDROID.md 3.1): a
//! failure here means the Rust code is wrong, unless Swift was changed on
//! purpose, in which case the vectors are re-recorded and the diff reviewed.

use std::collections::BTreeMap;

use pizzini_client_core::fleet::{canonical_onion, delivery_token_namespace, relay_fanout_verdict, RelayOutcome, SendVerdict};
use pizzini_client_core::hashcash::hashcash_challenge;
use pizzini_client_core::wire::*;
use serde_json::Value;

/// Vectors where Rust deliberately differs from Swift. Reported in docs/ANDROID.md (stage 1 progress).
/// Vectors where Rust deliberately differs from Swift. Empty since 2026-12-02: the one entry (U+212A KELVIN SIGN in an onion
/// host, accepted by Swift through canonical equivalence) was fixed on the Swift side.
const KNOWN_DIVERGENCES: &[(&str, &str)] = &[];

fn hx(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not a hex string: {v}"));
    assert!(s.len() % 2 == 0);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn n(v: &Value) -> u64 {
    match v {
        Value::Number(x) => x.as_u64().unwrap(),
        Value::String(s) => s.parse().unwrap(),
        _ => panic!("not a number: {v}"),
    }
}
fn arr<const N: usize>(b: Vec<u8>) -> [u8; N] {
    b.try_into().unwrap_or_else(|_| panic!("wrong length"))
}

#[test]
fn every_swift_vector_replays_byte_for_byte() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/relay_wire.json")).expect("vector file");
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["format"], 1);
    let vectors = doc["vectors"].as_array().unwrap();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();

    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let op = v["op"].as_str().unwrap();
        let i = &v["in"];
        let out = &v["out"];
        *seen.entry(op.to_string()).or_default() += 1;
        let ctx = |m: &str| format!("vector {name}: {m}");
        match op {
            "hello_tag" => assert_eq!(hello_tag(n(&i["version"]) as u8), hx(out).as_slice(), "{name}"),
            "hello_signing_payload" => {
                let got = hello_signing_payload(
                    n(&i["version"]) as u8,
                    &hx(&i["peer_id"]),
                    &hx(&i["verify_key"]),
                    n(&i["timestamp"]),
                    &hx(&i["nonce"]),
                    n(&i["device_id"]) as u8,
                    &hx(&i["device_public"]),
                    &hx(&i["list"]),
                )
                .unwrap();
                assert_eq!(got, hx(out), "{name}");
            }
            "hello" => {
                let version = n(&i["version"]) as u8;
                let h = Hello {
                    version,
                    peer_id: hx(&i["peer_id"]),
                    verify_key: hx(&i["verify_key"]),
                    timestamp: n(&i["timestamp"]),
                    nonce: hx(&i["nonce"]),
                    device_id: n(&i["device_id"]) as u8,
                    device_pub: hx(&i["device_public"]),
                    list: hx(&i["list"]),
                    signature: hx(&i["signature"]),
                    device_signature: hx(&i["device_signature"]),
                    q_cert: Vec::new(),
                    q_signature: Vec::new(),
                };
                let enc = Frame::Hello(h.clone()).encode(version).unwrap();
                assert_eq!(enc, hx(out), "{name}");
                // The relay's parser accepts it and gets the same fields back.
                assert_eq!(Frame::decode(Direction::ToRelay, version, &enc).unwrap(), Frame::Hello(h), "{name}");
                // The version argument of encode does not matter for a HELLO.
                assert_eq!(Frame::decode(Direction::ToRelay, 3, &enc).unwrap().encode(3).unwrap(), enc);
            }
            "routed" => {
                let (t, version) = (n(&i["frame_type"]) as u8, n(&i["version"]) as u8);
                let r = Routed {
                    to: hx(&i["to"]),
                    to_device: n(&i["to_device"]) as u8,
                    ttl: n(&i["ttl"]) as u32,
                    token: hx(&i["token"]),
                    sealed: hx(&i["sealed"]),
                };
                let f = if t == 2 { Frame::Send(r.clone()) } else { Frame::Ack(r.clone()) };
                let enc = f.encode(version).unwrap();
                assert_eq!(enc, hx(out), "{name}");
                // Version 3 has no device field: it reads back as device 1.
                let want = Routed { to_device: if version == 3 { 1 } else { r.to_device }, ..r };
                let want = if t == 2 { Frame::Send(want) } else { Frame::Ack(want) };
                for dir in [Direction::FromRelay, Direction::ToRelay] {
                    let got = Frame::decode(dir, version, &enc).unwrap_or_else(|e| panic!("{}", ctx(&e.to_string())));
                    assert_eq!(got, want, "{name} {dir:?}");
                    assert_eq!(got.encode(version).unwrap(), enc, "{name} re-encode");
                }
            }
            "bundle_request" => {
                let version = n(&i["version"]) as u8;
                let b = BundleRequest {
                    to: hx(&i["to"]),
                    to_device: n(&i["to_device"]) as u8,
                    from: hx(&i["from"]),
                    from_device: n(&i["from_device"]) as u8,
                    hashcash_nonce: n(&i["hashcash_nonce"]),
                };
                let enc = Frame::BundleRequest(b.clone()).encode(version).unwrap();
                assert_eq!(enc, hx(out), "{name}");
                let want = if version == 3 { BundleRequest { to_device: 1, from_device: 1, ..b } } else { b };
                for dir in [Direction::FromRelay, Direction::ToRelay] {
                    assert_eq!(Frame::decode(dir, version, &enc).unwrap(), Frame::BundleRequest(want.clone()), "{name}");
                }
            }
            "from_addressed" => {
                let (t, version) = (n(&i["frame_type"]) as u8, n(&i["version"]) as u8);
                let f = FromAddressed {
                    to: hx(&i["to"]),
                    to_device: n(&i["to_device"]) as u8,
                    from: hx(&i["from"]),
                    from_device: n(&i["from_device"]) as u8,
                    rest: hx(&i["rest"]),
                };
                let mk = |f: FromAddressed| if t == 4 { Frame::BundleResponse(f) } else { Frame::ChainSeedDelivery(f) };
                let enc = mk(f.clone()).encode(version).unwrap();
                assert_eq!(enc, hx(out), "{name}");
                let want = if version == 3 { FromAddressed { to_device: 1, from_device: 1, ..f } } else { f };
                for dir in [Direction::FromRelay, Direction::ToRelay] {
                    assert_eq!(Frame::decode(dir, version, &enc).unwrap(), mk(want.clone()), "{name}");
                }
            }
            "register_push" => {
                let f = Frame::RegisterPush { token: hx(&i["token"]) };
                let enc = f.encode(4).unwrap();
                assert_eq!(enc, hx(out), "{name}");
                assert_eq!(Frame::decode(Direction::ToRelay, 4, &enc).unwrap(), f);
            }
            "deregister_push" => {
                assert_eq!(Frame::DeregisterPush.encode(4).unwrap(), hx(out), "{name}");
                assert_eq!(Frame::decode(Direction::ToRelay, 3, &hx(out)).unwrap(), Frame::DeregisterPush);
            }
            "status_request" => {
                assert_eq!(Frame::StatusRequest.encode(4).unwrap(), hx(out), "{name}");
                assert_eq!(Frame::decode(Direction::ToRelay, 3, &hx(out)).unwrap(), Frame::StatusRequest);
            }
            "register_chain" => {
                let f = Frame::RegisterChain { chain_id: arr(hx(&i["chain_id"])), root: arr(hx(&i["root"])), length: n(&i["length"]) as u32, version: 0 };
                let enc = f.encode(4).unwrap();
                assert_eq!(enc, hx(out), "{name}");
                assert_eq!(Frame::decode(Direction::ToRelay, 4, &enc).unwrap(), f);
            }
            "cover" => {
                let f = Frame::Cover { body: hx(&i["body"]) };
                let enc = f.encode(4).unwrap();
                assert_eq!(enc, hx(out), "{name}");
                assert_eq!(enc.len(), 1 + COVER_PAYLOAD_LEN);
                assert_eq!(Frame::decode(Direction::ToRelay, 4, &enc).unwrap(), f);
            }
            "framed" => assert_eq!(encode_framed(&hx(&i["payload"])).unwrap(), hx(out), "{name}"),

            // ---- parsers: body = frame without its type byte ----
            "parse_routed" => {
                let version = n(&i["version"]) as u8;
                let mut payload = vec![frame_type::SEND];
                payload.extend_from_slice(&hx(&i["body"]));
                let got = Frame::decode(Direction::FromRelay, version, &payload);
                match out {
                    Value::Null => {
                        assert!(got.is_err(), "{name}: Swift refuses, Rust accepted {got:?}");
                        assert!(parse_incoming(version, &payload).is_none(), "{name}");
                    }
                    o => {
                        let Frame::Send(r) = got.unwrap_or_else(|e| panic!("{name}: Swift accepts, Rust refused: {e}")) else { panic!() };
                        assert_eq!(
                            (r.to_device as u64, r.ttl as u64, r.token.clone(), r.sealed.clone()),
                            (n(&o["to_device"]), n(&o["ttl"]), hx(&o["token"]), hx(&o["sealed"])),
                            "{name}"
                        );
                        assert_eq!(parse_incoming(version, &payload), Some(Incoming::Send { sealed: r.sealed }), "{name}");
                    }
                }
            }
            "parse_from_addressed" => {
                let version = n(&i["version"]) as u8;
                for t in [frame_type::BUNDLE_RESPONSE, frame_type::CHAIN_SEED_DELIVERY] {
                    let mut payload = vec![t];
                    payload.extend_from_slice(&hx(&i["body"]));
                    let got = Frame::decode(Direction::FromRelay, version, &payload);
                    match out {
                        Value::Null => {
                            assert!(got.is_err(), "{name}");
                            assert!(parse_incoming(version, &payload).is_none(), "{name}");
                        }
                        o => {
                            let f = match got.unwrap_or_else(|e| panic!("{name}: {e}")) {
                                Frame::BundleResponse(f) | Frame::ChainSeedDelivery(f) => f,
                                _ => panic!(),
                            };
                            assert_eq!((f.from.clone(), f.from_device as u64, f.rest.clone()), (hx(&o["from"]), n(&o["from_device"]), hx(&o["rest"])), "{name}");
                            let inc = parse_incoming(version, &payload).unwrap();
                            match inc {
                                Incoming::BundleResponse { from, from_device, bundle } => assert_eq!((from, from_device, bundle), (f.from, f.from_device, f.rest)),
                                Incoming::ChainSeed { from, from_device, sealed } => assert_eq!((from, from_device, sealed), (f.from, f.from_device, f.rest)),
                                o => panic!("{o:?}"),
                            }
                        }
                    }
                }
            }
            "parse_bundle_request" => {
                // The client reads the two ids and ignores the rest (the nonce): `parse_incoming`.
                let version = n(&i["version"]) as u8;
                let mut payload = vec![frame_type::BUNDLE_REQUEST];
                payload.extend_from_slice(&hx(&i["body"]));
                match (parse_incoming(version, &payload), out) {
                    (None, Value::Null) => {}
                    (Some(Incoming::BundleRequest { from, from_device }), o) if !o.is_null() => {
                        assert_eq!((from, from_device as u64), (hx(&o["from"]), n(&o["from_device"])), "{name}")
                    }
                    (got, _) => panic!("{name}: got {got:?}, Swift says {out}"),
                }
            }
            "parse_status_response" => {
                let mut payload = vec![frame_type::STATUS_RESPONSE];
                payload.extend_from_slice(&hx(&i["body"]));
                let got = Frame::decode(Direction::FromRelay, 4, &payload);
                match out {
                    Value::Null => {
                        assert!(got.is_err(), "{name}");
                        assert!(parse_incoming(4, &payload).is_none(), "{name}");
                    }
                    o => {
                        let Frame::StatusResponse(s) = got.unwrap_or_else(|e| panic!("{name}: {e}")) else { panic!() };
                        assert_eq!(
                            (s.protocol_version as u64, s.git_dirty as u64, s.crate_version.clone(), s.git_sha.clone(), s.binary_sha256.to_vec()),
                            (n(&o["protocol_version"]), n(&o["git_dirty"]), hx(&o["crate_version"]), hx(&o["git_sha"]), hx(&o["binary_sha256"])),
                            "{name}"
                        );
                        // What the app shows: strings are lossy (invalid UTF-8 becomes "") as in `String(data:encoding:) ?? ""`.
                        let Some(Incoming::Status(st)) = parse_incoming(4, &payload) else { panic!("{name}") };
                        assert_eq!(st.crate_version, String::from_utf8(hx(&o["crate_version"])).unwrap_or_default());
                        assert_eq!(st.git_sha, String::from_utf8(hx(&o["git_sha"])).unwrap_or_default());
                    }
                }
            }
            "fanout_verdict" => {
                let outcomes: Vec<RelayOutcome> = i["outcomes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|o| {
                        let s = o.as_str().unwrap();
                        match s {
                            "ack" => RelayOutcome::Ack,
                            "timeout" => RelayOutcome::Timeout,
                            "not_attempted" => RelayOutcome::NotAttempted,
                            _ if s.starts_with("nack:") => RelayOutcome::Nack { reason: s[5..].to_string() },
                            _ => RelayOutcome::NetworkError { reason: s[8..].to_string() },
                        }
                    })
                    .collect();
                let got = match relay_fanout_verdict(&outcomes) {
                    SendVerdict::Delivered => serde_json::json!({"kind": "delivered"}),
                    SendVerdict::Pending { retry_after } => serde_json::json!({"kind": "pending", "retry_after": retry_after.as_secs()}),
                    SendVerdict::Failed { reason } => serde_json::json!({"kind": "failed", "reason": reason}),
                };
                assert_eq!(&got, out, "{name}");
            }
            "onion_canonical" => {
                let got = canonical_onion(i["raw"].as_str().unwrap());
                if let Some(why) = KNOWN_DIVERGENCES.iter().find(|(n, _)| *n == name).map(|(_, w)| w) {
                    // Swift accepts, Rust refuses on purpose. Both halves are asserted, so the exception cannot rot.
                    assert!(out.is_string(), "{name}: Swift stopped accepting this input; remove the exception ({why})");
                    assert_eq!(got, None, "{name}: {why}");
                } else {
                    assert_eq!(got.as_deref(), out.as_str(), "{name}");
                }
            }
            "delivery_token_namespace" => {
                assert_eq!(delivery_token_namespace(i["host"].as_str().unwrap(), n(&i["port"]) as u16), hx(out), "{name}")
            }
            "hashcash_challenge_v2" => {
                assert_eq!(hashcash_challenge(&hx(&i["to_id"]), &hx(&i["from_id"]), n(&i["hour"])).unwrap().to_vec(), hx(out), "{name}")
            }
            other => panic!("vector {name}: unknown op {other}; extend golden.rs"),
        }
    }

    // Every op is present and the set is not trivially small.
    let ops = [
        "hello_tag", "hello_signing_payload", "hello", "routed", "bundle_request", "from_addressed", "register_push", "deregister_push",
        "status_request", "register_chain", "cover", "framed", "parse_routed", "parse_from_addressed", "parse_bundle_request",
        "parse_status_response", "fanout_verdict", "onion_canonical", "delivery_token_namespace", "hashcash_challenge_v2",
    ];
    for op in ops {
        assert!(seen.get(op).copied().unwrap_or(0) > 0, "no vector for op {op}");
    }
    assert!(vectors.len() >= 130, "only {} vectors", vectors.len());
    let _ = hex(&[]);
}

#[test]
fn hashcash_challenge_matches_the_relays_own_unit_test_construction() {
    // relay/src/main.rs `f301_challenge_bytes_match_client_encoder` builds the input by hand:
    // tag || u16_be(len(to)) || to || u16_be(len(from)) || from || u64_be(hour), hashed with BLAKE3. Rebuild it independently here.
    let to = vec![0x42u8; 33];
    let from = vec![0x43u8; 33];
    let hour = 123_456u64;
    let mut input = b"pizzini.hashcash.bundle.v2".to_vec();
    input.extend_from_slice(&(to.len() as u16).to_be_bytes());
    input.extend_from_slice(&to);
    input.extend_from_slice(&(from.len() as u16).to_be_bytes());
    input.extend_from_slice(&from);
    input.extend_from_slice(&hour.to_be_bytes());
    assert_eq!(hashcash_challenge(&to, &from, hour).unwrap(), *blake3::hash(&input).as_bytes());
    // A different hour, recipient or requester must change it (domain separation by construction).
    let base = hashcash_challenge(&to, &from, hour).unwrap();
    assert_ne!(hashcash_challenge(&to, &from, hour + 1).unwrap(), base);
    assert_ne!(hashcash_challenge(&from, &to, hour).unwrap(), base);
}

/// The expected values of the design, as fixed strings (computed by hand with a separate BLAKE3, not read from the
/// vector file): the same inputs and nonces every implementation must reproduce.
#[test]
fn hashcash_v2_matches_the_fixed_values_of_the_design() {
    use pizzini_client_core::hashcash::verify;
    let id = |first: u8, fill: u8, len: usize| {
        let mut v = vec![fill; len];
        v[0] = first;
        v
    };
    let to_a = id(0x05, 0x01, 33);
    let from_a = id(0x05, 0x02, 33);
    let cases: [(Vec<u8>, Vec<u8>, u64, &str); 4] = [
        (to_a.clone(), from_a.clone(), 490_000, "c5617a7bf5bee945686763fe3f8e4ef25fe1a1236ee02f61da9b361c2e32f9e5"),
        (to_a.clone(), from_a.clone(), 0, "a4540c332a690f1891fd3b868dba18d87112e8d4d2de8c37a87271fd84225497"),
        (vec![0x05; 33], vec![0x07; 64], u64::MAX, "bff789f08ce4e59b3928c74c73c5d317777ce2905e4acc5558a2c26bee4a701b"),
        (id(0x05, 0x02, 33), id(0x05, 0x01, 33), 490_000, "3450f20f17f91b4bcb99f065a2c0db49ec60238d185cb5012d8921b086e76842"),
    ];
    for (to, from, hour, want) in cases {
        assert_eq!(hex(&hashcash_challenge(&to, &from, hour).unwrap()), want);
    }
    // First valid nonce from 0 for challenge A, and the negative cases.
    assert!(verify(&to_a, &from_a, 490_000, 81, 8));
    assert!(!verify(&to_a, &from_a, 490_000, 81, 12));
    assert!(verify(&to_a, &from_a, 490_000, 2270, 12));
    assert!(verify(&to_a, &from_a, 490_000, 2270, 16));
    // A proof of one requester is worthless for another.
    assert!(!verify(&to_a, &id(0x05, 0x03, 33), 490_000, 2270, 12));
    // The challenge of the old tag is not accepted for the new one.
    assert_ne!(hex(&hashcash_challenge(&to_a, &from_a, 490_000).unwrap()), "61643ca7c0f8fa59a04b42d8a41108bdd407397daeadd98bd5a156571971ca26");
}
