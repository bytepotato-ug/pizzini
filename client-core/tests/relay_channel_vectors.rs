//! Golden vectors of the post-quantum relay channel (docs/PROTOCOL.md 7.14) between the Rust implementation and the Swift app.
//!
//! Two files in `tests/vectors/`, one per direction, like `client_pq_cryptokit.json` / `client_pq_rust.json`:
//!
//! * `relay_channel_rust.json` is WRITTEN by this test (`PIZZINI_RECORD_VECTORS=1 cargo test -p pizzini-client-core --test
//!   relay_channel_vectors`) and compared against when the variable is not set: a fixed relay key, fixed randomness on both
//!   sides, msg1, msg2, the binding and records in both directions. Swift (`RelayChannelTests.swift`) replays it through the
//!   C ABI: its msg1 and binding must be equal, its sealed records equal, its opened records equal.
//! * `relay_channel_swift.json` is WRITTEN by Swift (`TEST_RUNNER_PIZZINI_RECORD_VECTORS=1 xcodebuild test ...
//!   -only-testing:pizziniTests/RelayChannelTests`, twice: nothing in it is random, so the two recordings must be identical,
//!   which the Swift test checks with `compare_recordings`): msg1, the binding, sealed records, and the HELLO v5 bytes Swift
//!   builds. This test replays them against the Rust codec byte for byte.

use pizzini_client_core::wire::{self, Direction, Frame, Hello};
use pizzini_relay_channel::{client_start, hex, server_accept, unhex, ClientRandom, RelayKeys, ServerRandom};
use serde_json::{json, Value};

fn seq(from: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| from.wrapping_add(i as u8)).collect()
}

fn arr<const N: usize>(v: Vec<u8>) -> [u8; N] {
    v.try_into().unwrap()
}

fn relay_keys() -> RelayKeys {
    RelayKeys::from_parts(arr(seq(1, 32)), arr(seq(40, 64)))
}

/// The 128 bytes Swift passes to `RelayChannelHandshake(pinnedKey:randomness:)`.
fn client_random_bytes() -> Vec<u8> {
    let mut r = seq(100, 32);
    r.extend(seq(140, 64));
    r.extend(seq(210, 32));
    r
}

fn client_random() -> ClientRandom {
    let b = client_random_bytes();
    ClientRandom { x25519_secret: arr(b[..32].to_vec()), kem_seed: arr(b[32..96].to_vec()), encaps: arr(b[96..].to_vec()) }
}

fn server_random() -> ServerRandom {
    ServerRandom { x25519_secret: arr(seq(60, 32)), encaps: arr(seq(170, 32)) }
}

fn dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

fn plain_c2s() -> Vec<Vec<u8>> {
    // 16,385 bytes: one byte more than a record holds, so the second record carries a single byte.
    vec![b"first frame".to_vec(), seq(3, 16_385), Vec::new(), b"last".to_vec()]
}

fn plain_s2c() -> Vec<Vec<u8>> {
    vec![b"relay says hello".to_vec(), seq(9, 300)]
}

fn rust_vectors() -> Value {
    let keys = [relay_keys()];
    let pinned = keys[0].public().clone();
    let (cs, msg1) = client_start(&pinned, &client_random()).unwrap();
    let (msg2, server, key_id) = server_accept(&keys, &msg1, &server_random()).unwrap();
    let client = cs.finish(&msg2).unwrap();
    let binding = client.binding();
    assert_eq!(binding, server.binding());
    let (mut c_seal, _c_open) = client.split();
    let (mut s_seal, _s_open) = server.split();
    let mut records = Vec::new();
    for p in plain_c2s() {
        records.push(json!({"dir": "c2s", "plain": hex(&p), "wire": hex(&c_seal.seal(&p).unwrap())}));
    }
    for p in plain_s2c() {
        records.push(json!({"dir": "s2c", "plain": hex(&p), "wire": hex(&s_seal.seal(&p).unwrap())}));
    }
    json!({
        "format": 1,
        "generator": "client-core/tests/relay_channel_vectors.rs",
        "note": "a throwaway test key, fixed randomness on both sides; nothing here is secret",
        "pinned": pinned.to_hex(),
        "key_id": hex(&key_id),
        "fingerprint": hex(&pinned.fingerprint()),
        "client_random": hex(&client_random_bytes()),
        "msg1": hex(&msg1),
        "msg2": hex(&msg2),
        "binding": hex(&binding),
        "records": records,
    })
}

#[test]
fn rust_vectors_are_recorded_and_stable() {
    let fresh = rust_vectors();
    let path = dir().join("relay_channel_rust.json");
    if std::env::var("PIZZINI_RECORD_VECTORS").is_ok() {
        std::fs::write(&path, serde_json::to_string_pretty(&fresh).unwrap() + "\n").unwrap();
        return;
    }
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(&path).expect("relay_channel_rust.json: record it with PIZZINI_RECORD_VECTORS=1")).unwrap();
    assert_eq!(fresh, committed, "the channel output changed: re-record with PIZZINI_RECORD_VECTORS=1 and review the diff (the Swift test replays this file)");
}

/// The values Swift records are the ones Rust computes from the same inputs.
#[test]
fn every_swift_vector_replays_in_rust() {
    let path = dir().join("relay_channel_swift.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{} is missing: record it with the Swift test (see the module comment)", path.display()));
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["format"], 1);
    let rust = rust_vectors();

    // Handshake: msg1 from the same inputs, the binding after msg2, and the records Swift seals (in order, after nothing else).
    let hexv = |x: &Value| unhex(x.as_str().unwrap()).unwrap();
    assert_eq!(hexv(&v["msg1"]), hexv(&rust["msg1"]), "msg1");
    assert_eq!(hexv(&v["binding"]), hexv(&rust["binding"]), "binding");
    let keys = [relay_keys()];
    let (cs, msg1) = client_start(keys[0].public(), &client_random()).unwrap();
    let (msg2, _, _) = server_accept(&keys, &msg1, &server_random()).unwrap();
    let mut sealer = cs.finish(&msg2).unwrap().sealer;
    let mut seen = 0;
    for r in v["sealed"].as_array().unwrap() {
        let plain = hexv(&r["plain"]);
        assert_eq!(hexv(&r["wire"]), sealer.seal(&plain).unwrap(), "sealed record {seen}");
        seen += 1;
    }
    assert!(seen >= 3);

    // HELLO v5.
    let mut n = 0;
    for h in v["hello_v5"].as_array().unwrap() {
        let i = &h["in"];
        let get = |k: &str| hexv(&i[k]);
        let binding: [u8; 32] = arr(get("binding"));
        let cert = get("cert");
        let fp: [u8; 32] = arr(hexv(&h["out"]["fingerprint"]));
        // The fingerprint Swift computes from the certificate is SHA-256("pizzini.pq-id-fp.v1" || body), the one crypto-core uses.
        let body = &cert[..1 + 33 + 1952 + 8];
        let expect_fp = {
            use sha2::{Digest, Sha256};
            let mut s = Sha256::new();
            s.update(b"pizzini.pq-id-fp.v1");
            s.update(body);
            let d: [u8; 32] = s.finalize().into();
            d
        };
        assert_eq!(fp, expect_fp, "fingerprint");
        assert_eq!(hexv(&h["out"]["fingerprint"]), expect_fp);
        let payload = wire::hello_v5_signing_message(
            &get("peer_id"),
            &get("verify_key"),
            i["timestamp"].as_str().unwrap().parse().unwrap(),
            &get("nonce"),
            i["device_id"].as_u64().unwrap() as u8,
            &get("device_public"),
            &get("list"),
            &binding,
            &expect_fp,
        )
        .unwrap();
        assert_eq!(hexv(&h["out"]["tagged_message"]), payload, "the message all three signatures cover");
        let hello = Hello {
            version: 5,
            peer_id: get("peer_id"),
            verify_key: get("verify_key"),
            timestamp: i["timestamp"].as_str().unwrap().parse().unwrap(),
            nonce: get("nonce"),
            device_id: i["device_id"].as_u64().unwrap() as u8,
            device_pub: get("device_public"),
            list: get("list"),
            signature: get("signature"),
            device_signature: get("device_signature"),
            q_cert: cert.clone(),
            q_signature: get("q_signature"),
        };
        let enc = Frame::Hello(hello.clone()).encode(5).unwrap();
        assert_eq!(hexv(&h["out"]["frame"]), enc, "HELLO v5 frame");
        assert_eq!(Frame::decode(Direction::ToRelay, 4, &enc).unwrap(), Frame::Hello(hello));
        n += 1;
    }
    assert!(n >= 2);
    assert_eq!(hexv(&v["tag_v5"]), wire::HELLO_TAG_V5);
}
