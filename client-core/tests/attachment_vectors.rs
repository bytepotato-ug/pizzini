//! Golden vectors of the attachment protocol: what the Swift code produces for the `FileChunkEnvelope` codec, the size
//! limits, the filename sanitizer, the tier classifier, the sender side cut into chunks and the receiver state machine
//! (`pizzini/pizziniTests/AttachmentGoldenVectorTests.swift` writes `tests/vectors/client_attachments.json`), replayed
//! against `pizzini_client_core::attachment`. Every encoder and sanitizer vector must match byte for byte, every
//! decision vector must give the same answer, every reassembler walk must give the same result at every step.
//!
//! Swift is the specification (docs/ANDROID.md 3.1): a failure means the Rust code is wrong, unless Swift was changed
//! on purpose, in which case the vectors are re-recorded and the diff reviewed.

use pizzini_client_core::attachment::*;
use serde_json::{json, Value};

/// Vectors where Rust deliberately differs from Swift, with the reason. Empty: every difference found while writing
/// this was fixed on the Swift side (the sanitizer, the reassembler's first chunk rollback).
const KNOWN_DIVERGENCES: &[(&str, &str)] = &[];

fn hx(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not a hex string: {v}"));
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}
/// A hex encoded UTF-8 string (Swift strings go through hex so controls and lone marks survive JSON).
fn hs(v: &Value) -> String {
    String::from_utf8(hx(v)).unwrap()
}
fn arr16(b: Vec<u8>) -> [u8; 16] {
    b.try_into().unwrap_or_else(|v: Vec<u8>| panic!("wrong id length {}", v.len()))
}
/// `payload(len, fill)` of the Swift test: byte i is `fill + 7 i` mod 256.
fn payload(len: usize, fill: u64) -> Vec<u8> {
    (0..len as u64).map(|i| (fill.wrapping_add(i.wrapping_mul(7)) & 0xFF) as u8).collect()
}

fn fields_json(e: &FileChunkEnvelope) -> Value {
    json!({"attachment_id": hex(&e.attachment_id), "total_size": e.total_size, "chunk_index": e.chunk_index,
           "chunk_count": e.chunk_count, "mime": e.mime, "filename": e.filename, "chunk": hex(&e.chunk_bytes)})
}

fn envelope_from(v: &Value) -> FileChunkEnvelope {
    FileChunkEnvelope {
        attachment_id: arr16(hx(&v["attachment_id"])),
        total_size: u(&v["total_size"]),
        chunk_index: u(&v["chunk_index"]) as u32,
        chunk_count: u(&v["chunk_count"]) as u32,
        mime: v["mime"].as_str().unwrap().to_string(),
        filename: v["filename"].as_str().unwrap().to_string(),
        chunk_bytes: hx(&v["chunk"]),
    }
}

fn decode_json(wire: &[u8]) -> Value {
    match FileChunkEnvelope::decode(wire) {
        Ok(e) => json!({"ok": fields_json(&e)}),
        Err(e) => json!({"err": e.name()}),
    }
}

fn run(op: &str, input: &Value) -> Value {
    match op {
        "constants" => json!({
            "max_chunk_plaintext_bytes": limits::MAX_CHUNK_PLAINTEXT_BYTES,
            "max_chunk_count": limits::MAX_CHUNK_COUNT,
            "max_filename_bytes": limits::MAX_FILENAME_BYTES,
            "max_mime_bytes": limits::MAX_MIME_BYTES,
            "max_total_size": limits::MAX_TOTAL_SIZE,
            "sanitizer_max_length": limits::SANITIZER_MAX_LENGTH,
            "sanitizer_fallback": limits::SANITIZER_FALLBACK_NAME,
            "partial_ttl": limits::PARTIAL_TTL_SECS as u64,
            "per_peer_pending_cap": limits::PER_PEER_PENDING_CAP,
            "global_in_flight_byte_budget": limits::GLOBAL_IN_FLIGHT_BYTE_BUDGET,
        }),
        "budget_exceeded" => json!(would_exceed_disk_budget(u(&input["in_flight"]), u(&input["incoming"]), u(&input["budget"]))),
        "chunk_decode" => decode_json(&hx(&input["wire"])),
        "chunk_encode" => {
            let wire = envelope_from(input).encode().unwrap();
            json!({"wire": hex(&wire), "decoded": decode_json(&wire)})
        }
        "chunk_plan" => {
            let count = chunk_count_for_size(u(&input["size"]));
            json!({"chunk_count": count, "allowed": count <= limits::MAX_CHUNK_COUNT as u64})
        }
        "chunk_split" => {
            let size = u(&input["size"]) as usize;
            let data = payload(size, u(&input["fill"]));
            let aid = arr16(hx(&input["attachment_id"]));
            match split(aid, input["mime"].as_str().unwrap(), input["filename"].as_str().unwrap(), &data) {
                Err(SplitError::TooLarge) => json!({"error": "tooLarge"}),
                Ok(envs) => {
                    let mut joined = Vec::new();
                    let chunks: Vec<Value> = envs
                        .iter()
                        .map(|e| {
                            let wire = e.encode().unwrap();
                            joined.extend_from_slice(&e.chunk_bytes);
                            json!({"header": hex(&wire[..wire.len() - e.chunk_bytes.len()]), "len": e.chunk_bytes.len(),
                                   "sha256": hex(&sha256(&e.chunk_bytes))})
                        })
                        .collect();
                    json!({"chunks": chunks, "joined_sha256": hex(&sha256(&joined))})
                }
            }
        }
        "sanitize" => {
            let out = sanitize_filename(&hs(&input["raw"]));
            let again = sanitize_filename(&out);
            json!({"out": hex(out.as_bytes()), "idempotent": out == again})
        }
        "trailing_extension" => match trailing_extension(&hs(&input["name"])) {
            Some(e) => json!(hex(e.as_bytes())),
            None => Value::Null,
        },
        "tier" => {
            let name = hs(&input["filename"]);
            json!({"tier": tier_for_filename(&name).as_str(), "blocked_at_send": is_blocked_at_send(&name),
                   "desktop_executable": is_desktop_executable(&name)})
        }
        "reassemble" => reassemble(input),
        other => panic!("unknown op {other}"),
    }
}

fn reassemble(input: &Value) -> Value {
    let mut limits = Limits::default();
    if let Some(b) = input.get("budget") {
        limits.in_flight_byte_budget = u(b);
    }
    let mut r = Reassembler::with_limits(MemoryChunkStore::default(), limits);
    let mut out = Vec::new();
    for s in input["steps"].as_array().unwrap() {
        let result = match s["op"].as_str().unwrap() {
            "feed" => {
                let env = FileChunkEnvelope {
                    attachment_id: arr16(hx(&s["attachment_id"])),
                    total_size: u(&s["total_size"]),
                    chunk_index: u(&s["chunk_index"]) as u32,
                    chunk_count: u(&s["chunk_count"]) as u32,
                    mime: s["mime"].as_str().unwrap().to_string(),
                    filename: s["filename"].as_str().unwrap().to_string(),
                    chunk_bytes: payload(u(&s["len"]) as usize, u(&s["fill"])),
                };
                match r.feed(&env, &hx(&s["peer"]), u(&s["now"]) as f64) {
                    FeedResult::Progress { received, expected } => json!({"r": "progress", "received": received, "expected": expected}),
                    FeedResult::Rejected(reason) => json!({"r": "rejected", "reason": reason.name()}),
                    FeedResult::Complete(c) => json!({
                        "r": "complete", "filename": c.sanitized_filename, "mime": c.mime, "total_size": c.total_size,
                        "tier": c.tier.as_str(), "len": c.data.len(), "sha256": hex(&sha256(&c.data)),
                        "attachment_id": hex(&c.attachment_id)}),
                }
            }
            "stale" => {
                let list: Vec<Value> = r
                    .stale_entries(u(&s["now"]) as f64)
                    .iter()
                    .map(|e| json!({"peer": hex(&e.peer), "attachment_id": hex(&e.attachment_id), "filename": e.claimed_filename}))
                    .collect();
                json!({"r": "stale", "entries": list})
            }
            "discard" => {
                r.discard(&hx(&s["peer"]), &arr16(hx(&s["attachment_id"])));
                json!({"r": "ok"})
            }
            other => panic!("unknown step {other}"),
        };
        out.push(result);
    }
    Value::Array(out)
}

#[test]
fn every_attachment_vector_replays() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/client_attachments.json")).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    assert!(vectors.len() > 400, "only {} vectors", vectors.len());
    let mut failures = Vec::new();
    let mut seen_known = 0;
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let got = run(v["op"].as_str().unwrap(), &v["in"]);
        if got != v["out"] {
            if KNOWN_DIVERGENCES.iter().any(|(n, _)| *n == name) {
                seen_known += 1;
                continue;
            }
            failures.push(format!("{name}\n   swift: {}\n   rust:  {}", v["out"], got));
        }
    }
    assert!(failures.is_empty(), "{} of {} vectors differ:\n{}", failures.len(), vectors.len(), failures.iter().take(30).cloned().collect::<Vec<_>>().join("\n"));
    assert_eq!(seen_known, KNOWN_DIVERGENCES.len(), "a KNOWN_DIVERGENCES entry no longer differs: remove it");
}

#[test]
fn vector_names_are_unique_and_every_op_is_covered() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/client_attachments.json")).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    let names: std::collections::BTreeSet<&str> = vectors.iter().map(|v| v["name"].as_str().unwrap()).collect();
    assert_eq!(names.len(), vectors.len());
    let ops: std::collections::BTreeSet<&str> = vectors.iter().map(|v| v["op"].as_str().unwrap()).collect();
    for op in ["constants", "budget_exceeded", "chunk_decode", "chunk_encode", "chunk_plan", "chunk_split", "sanitize", "trailing_extension", "tier", "reassemble"] {
        assert!(ops.contains(op), "no vector for {op}");
    }
}

#[test]
fn the_sanitizer_is_idempotent_and_capped() {
    // Beyond the corpus: a pile of awkward names, each must settle and fit.
    let pieces = ["a", " ", ".", "\u{301}", "\u{202E}", "\u{1F600}", "/", "\u{A0}", "\u{E9}", "e\u{301}", "\0", "\u{3000}", "..", "\u{1F1E9}\u{1F1EA}"];
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..3000 {
        let mut s = String::new();
        let n = (seed % 40) as usize + 1;
        for _ in 0..n {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            s.push_str(pieces[(seed >> 33) as usize % pieces.len()]);
        }
        let once = sanitize_filename(&s);
        assert_eq!(sanitize_filename(&once), once, "not idempotent: {s:?}");
        assert!(once.len() <= 255 && !once.is_empty(), "{s:?} -> {once:?}");
        assert!(!once.contains('/') && !once.contains('\\') && !once.starts_with('.'), "{s:?} -> {once:?}");
    }
}

#[test]
fn a_cut_file_reassembles_in_any_order() {
    let data = payload(3 * 65_536 + 123, 9);
    let aid = [7u8; 16];
    let mut envs = split(aid, "application/pdf", "../x\u{202E}.pdf", &data).unwrap();
    assert_eq!(envs.len(), 4);
    envs.reverse();
    let mut r = Reassembler::default();
    let peer = [5u8; 33];
    let mut done = None;
    for (n, e) in envs.iter().enumerate() {
        let wire = e.encode().unwrap();
        let decoded = FileChunkEnvelope::decode(&wire).unwrap();
        match r.feed(&decoded, &peer, 100.0 + n as f64) {
            FeedResult::Progress { received, expected } => assert_eq!((received, expected), (n + 1, 4)),
            FeedResult::Complete(c) => done = Some(c),
            FeedResult::Rejected(x) => panic!("{x:?}"),
        }
    }
    let c = done.expect("complete");
    assert_eq!(c.data, data);
    assert_eq!(c.sanitized_filename, "x.pdf");
    assert_eq!(c.tier, AttachmentTier::AuthorLeakingDoc);
    assert_eq!(r.pending_count(), 0);
}
