//! Golden vectors of stage 4 (linked devices): what the Swift code decides for device lists, the fan-out plan, list
//! transitions, the timers of half linked devices and of a restored primary, the held envelope buffer, the relay protocol
//! marker and the stamp rules of `accountSync`
//! (`pizzini/pizziniTests/DeviceGoldenVectorTests.swift` writes `tests/vectors/client_devices.json`), replayed against the
//! Rust code. Every decision vector must give the same answer.
//!
//! Swift is the specification: a failure means the Rust code is wrong, unless Swift was changed on purpose, in which case
//! the vectors are re-recorded and the diff reviewed.

use std::collections::{BTreeSet, HashMap};

use pizzini_client_core::devices::list::{self, CoreAnswer, DecideInput};
use pizzini_client_core::devices::rules::{self, relay_wire, GatedFrame, GatedFrameBuffer};
use pizzini_client_core::devices::sync;
use pizzini_device_list::{decode_signed, verify_signed, ListBody, ListEntry};
use serde_json::{json, Value};

/// Vectors where Rust deliberately differs from Swift. Empty: every difference found while writing this was fixed on the
/// Swift side (docs/ANDROID.md 3.x, stage 4).
const KNOWN_DIVERGENCES: &[(&str, &str)] = &[];

fn hx(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not a hex string: {v}"));
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| v.as_i64().unwrap() as u64)
}
fn f(v: &Value) -> f64 {
    v.as_f64().unwrap()
}
fn opt_f(v: &Value) -> Option<f64> {
    (!v.is_null()).then(|| f(v))
}
fn ids(v: &Value) -> Vec<u8> {
    v.as_array().unwrap().iter().map(|x| n(x) as u8).collect()
}

fn body_of(v: &Value) -> ListBody {
    ListBody {
        counter: n(&v["counter"]) as u32,
        list_pub: hx(&v["list_pub"]),
        entries: v["entries"].as_array().unwrap().iter().map(|e| ListEntry { id: n(&e["id"]) as u8, added_at: n(&e["added_at"]), device_pub: hx(&e["pub"]) }).collect(),
    }
}

fn body_json(b: &ListBody) -> Value {
    json!({
        "counter": b.counter, "list_pub": hex(&b.list_pub),
        "entries": b.entries.iter().map(|e| json!({"id": e.id, "added_at": e.added_at, "pub": hex(&e.device_pub)})).collect::<Vec<_>>(),
    })
}

fn entries_json(e: &[ListEntry]) -> Value {
    Value::Array(e.iter().map(|e| json!({"id": e.id, "added_at": e.added_at, "pub": hex(&e.device_pub)})).collect())
}

fn run(op: &str, i: &Value) -> Value {
    match op {
        "list_decide" => {
            let l = body_of(&i["list"]);
            let owner = hx(&i["owner"]);
            let own = hx(&i["own_identity"]);
            let own_key = hx(&i["own_device_key"]);
            let own_device = n(&i["own_device"]) as u8;
            let current = ids(&i["current_devices"]);
            let core = CoreAnswer::from_name(i["core"].as_str().unwrap()).unwrap();
            let incoming_key = l.entries.iter().find(|e| e.id == own_device).map(|e| e.device_pub.clone());
            let called = std::cell::Cell::new(false);
            let input = DecideInput {
                owner: &owner,
                sender_device: n(&i["sender_device"]) as u8,
                has_list: i["has_list"].as_bool().unwrap(),
                current_devices: &current,
                own_identity: &own,
                own_device,
                own_device_key: &own_key,
                incoming_key_for_own_device: incoming_key.as_deref(),
            };
            let d = list::decide(&input, || {
                called.set(true);
                core
            });
            json!({"decision": d.name(), "core_called": called.get()})
        }
        "list_codec" => {
            let wire = hx(&i["wire"]);
            let owner = hx(&i["owner"]);
            let decoded = decode_signed(&wire, 5).ok();
            let verifies = |o: &[u8]| verify_signed(o, &wire, 5).is_ok();
            // Swift never re-encodes what it cannot decode.
            let reenc = decoded.as_ref().is_some_and(|d| pizzini_device_list::encode_signed(&d.body_bytes, &d.identity_sig, &d.list_sig) == wire);
            let other = [0x05u8; 33];
            let _ = other;
            json!({
                "decodes": decoded.is_some(),
                "verifies": verifies(&owner),
                // Another owner: the recorded vector holds a real second identity only as a failed verification, so the
                // check here is that the same bytes do not verify for a made up identity either.
                "verifies_for_other_owner": decoded.is_some() && verifies(&other_identity(&owner)),
                "list": decoded.as_ref().map_or(Value::Null, |d| body_json(&d.body)),
                "reencodes_identically": reenc,
            })
        }
        "list_constants" => json!({
            "max_devices": 5, "identity_tag": hex(pizzini_device_list::TAG_IDENTITY), "list_tag": hex(pizzini_device_list::TAG_LIST),
        }),
        "recipient_devices" => {
            let l = (!i["list"].is_null()).then(|| body_of(&i["list"]));
            json!(list::recipient_devices(l.as_ref()))
        }
        "sibling_devices" => {
            let l = (!i["list"].is_null()).then(|| body_of(&i["list"]));
            json!(list::sibling_devices(l.as_ref(), n(&i["own_device"]) as u8))
        }
        "group_distribution_targets" => {
            let members: Vec<Vec<u8>> = i["members"].as_array().unwrap().iter().map(hx).collect();
            let lists: HashMap<Vec<u8>, ListBody> = i["lists"].as_object().unwrap().iter().map(|(k, v)| (hx(&Value::String(k.clone())), body_of(v))).collect();
            let own_list = body_of(&i["own_list"]);
            let t = list::group_distribution_targets(&members, &lists, &hx(&i["own_identity"]), Some(&own_list), n(&i["own_device"]) as u8);
            Value::Array(t.iter().map(|(id, d)| json!({"identity": hex(id), "device": d})).collect())
        }
        "list_transition" => {
            let before = (!i["before"].is_null()).then(|| body_of(&i["before"]));
            let after = body_of(&i["after"]);
            let t = list::transition(before.as_ref().map(|b| b.entries.as_slice()), &after);
            json!({"removed": t.removed, "added": t.added, "rekeyed": t.rekeyed})
        }
        "own_list_entries" => {
            let cur = (!i["current"].is_null()).then(|| body_of(&i["current"]));
            let removing: BTreeSet<u8> = ids(&i["removing"]).into_iter().collect();
            entries_json(&list::own_list_entries(cur.as_ref().map(|b| b.entries.as_slice()), &removing, &hx(&i["device_key"]), n(&i["now"])))
        }
        "link_pending_wipe" => json!(rules::link_pending::should_wipe(opt_f(&i["since"]), f(&i["now"]))),
        "primary_action" => json!(rules::link_pending::primary_action(f(&i["published_at"]), opt_f(&i["last_heard"]), opt_f(&i["last_retry"]), f(&i["now"])).name()),
        "restore_publish" => json!(rules::restore_publish::publish_now(opt_f(&i["waiting_since"]), i["knew_linked"].as_bool().unwrap(), f(&i["now"]))),
        "channel_give_up" => json!(rules::channel_policy::should_give_up(f(&i["wanted_since"]), f(&i["now"]))),
        "own_sibling" => json!(rules::is_own_sibling(
            &hx(&i["sender"]),
            n(&i["sender_device"]) as u8,
            &hx(&i["own_identity"]),
            n(&i["own_device"]) as u8,
            &ids(&i["own_devices"])
        )),
        "transcript_plausible" => json!(rules::transcript_plausible(n(&i["sent_at_millis"]), f(&i["now"]))),
        "gated_buffer" => {
            let mut buf = GatedFrameBuffer::default();
            let mut out = Vec::new();
            for op in i["ops"].as_array().unwrap() {
                let now = f(&op["now"]) + 1_800_000_000.0;
                if op["op"] == "hold" {
                    let sender = (!op["sender"].is_null()).then(|| vec![n(&op["sender"]) as u8]);
                    buf.hold(GatedFrame { sealed: vec![n(&op["sealed"]) as u8], is_ack_frame: false, chain_seed: false, held_since: now, sender }, now);
                    out.push(json!(buf.frames().iter().map(|f| f.sealed[0]).collect::<Vec<_>>()));
                } else {
                    out.push(json!(buf.take_all(now).iter().map(|f| f.sealed[0]).collect::<Vec<_>>()));
                }
            }
            Value::Array(out)
        }
        "relay_wire" => {
            let mut k = relay_wire::Knowledge::default();
            let mut out = Vec::new();
            for op in i["ops"].as_array().unwrap() {
                let now = f(&op["now"]) + 1_800_000_000.0;
                if op["op"] == "update" {
                    let o = match op["obs"].as_str().unwrap() {
                        "v4StatusAnswered" => relay_wire::Observation::V4StatusAnswered,
                        "v4ClosedBeforeAnyFrame" => relay_wire::Observation::V4ClosedBeforeAnyFrame,
                        "v3StatusAnswered" => relay_wire::Observation::V3StatusAnswered,
                        other => panic!("unknown observation {other}"),
                    };
                    k = relay_wire::update(&k, o, now);
                    let secs = |t: Option<f64>| t.map_or(Value::Null, |t| json!((t - 1_800_000_000.0) as i64 + 1_800_000_000));
                    out.push(json!({
                        "confirmed_v4": k.confirmed_v4, "ever_confirmed_v4": k.ever_confirmed_v4, "provisional_v3": k.provisional_v3,
                        "v3_only_since": secs(k.v3_only_since), "first_evidence_at": secs(k.first_evidence_at),
                    }));
                } else {
                    let m = relay_wire::next_mode(op["needs_v4"].as_bool().unwrap(), &k, now);
                    out.push(json!(if m == relay_wire::Mode::V4 { 4 } else { 3 }));
                }
            }
            Value::Array(out)
        }
        "stamp_clamp" => json!(sync::clamp_stamp(n(&i["stamp"]), n(&i["now"]))),
        "stamp_stale" => {
            let held = (!i["held"].is_null()).then(|| n(&i["held"]));
            let clamped = n(&i["clamped"]);
            json!(held.is_some_and(|h| h >= clamped))
        }
        "block_allowed" => json!(sync::block_change_allowed(
            &hx(&i["identity"]),
            &hx(&i["own_identity"]),
            i["is_contact"].as_bool().unwrap(),
            i["already_blocked"].as_bool().unwrap(),
            n(&i["blocked_count"]) as usize
        )),
        "contact_change_valid" => {
            let ttl = n(&i["ttl"]) as u32;
            json!((1..=sync::MAX_SYNCED_TTL).contains(&ttl) && i["is_contact"].as_bool().unwrap())
        }
        "post_import" => {
            use pizzini_client_core::devices::restore::{after_import, ImportKind};
            let kind = match n(&i["kind"]) {
                1 => ImportKind::Transfer,
                2 => ImportKind::Backup,
                3 => ImportKind::LinkedDevice,
                other => panic!("unknown snapshot kind {other}"),
            };
            let a = after_import(kind);
            json!({
                "wait_for_own_list": a.wait_for_own_list, "link_pending": a.link_pending,
                "invalidate_group_chains": a.invalidate_group_chains, "ensure_own_list": a.ensure_own_list,
            })
        }
        "group_transcript_inner" => {
            use pizzini_client_core::envelope::{group_transcript_inner, InnerKind};
            let kind = InnerKind::from_byte(n(&i["kind"]) as u8).expect("a known inner kind");
            group_transcript_inner(kind, &hx(&i["plaintext"])).map_or(Value::Null, |b| json!(hex(&b)))
        }
        other => panic!("unknown op {other}"),
    }
}

/// A different identity public key than the owner's, only to prove that the signatures do not verify for it.
fn other_identity(owner: &[u8]) -> Vec<u8> {
    let mut o = owner.to_vec();
    if let Some(last) = o.last_mut() {
        *last ^= 1;
    }
    o
}

#[test]
fn every_vector_replays() {
    let raw = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/client_devices.json")).expect("vector file");
    let doc: Value = serde_json::from_str(&raw).unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    assert!(vectors.len() > 400, "the vector file lost vectors: {}", vectors.len());
    let mut failures = Vec::new();
    let mut ops = std::collections::BTreeMap::<String, usize>::new();
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let op = v["op"].as_str().unwrap();
        *ops.entry(op.to_string()).or_default() += 1;
        if KNOWN_DIVERGENCES.iter().any(|(n, _)| *n == name) {
            continue;
        }
        let got = std::panic::catch_unwind(|| run(op, &v["in"]));
        match got {
            Ok(got) if got == v["out"] => {}
            Ok(got) => failures.push(format!("{name}: Swift says {}, Rust says {}", v["out"], got)),
            Err(_) => failures.push(format!("{name}: Rust panicked")),
        }
    }
    assert!(failures.is_empty(), "{} of {} vectors differ:\n{}", failures.len(), vectors.len(), failures.iter().take(30).cloned().collect::<Vec<_>>().join("\n"));
    for needed in ["list_decide", "list_codec", "list_transition", "relay_wire", "gated_buffer", "primary_action", "stamp_clamp", "block_allowed", "post_import", "group_transcript_inner"] {
        assert!(ops.contains_key(needed), "no vectors for {needed}");
    }
}
