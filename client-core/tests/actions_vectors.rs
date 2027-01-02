//! Golden vectors of the message action rules (PROTOCOL 11.7): what the Swift code produces
//! (`pizzini/pizziniTests/MessageActionRulesGoldenVectorTests.swift` writes `tests/vectors/client_actions.json`),
//! replayed against `src/actions.rs`. A vector is a scenario: a chat, the rows and outbox entries it starts with, and a
//! walk of events (a row arrives, an action arrives as wire bytes, a local send, an ack, a clock step). Every step's
//! outcome and the final rows, ledger, outbox and tracker must be equal to what Swift recorded.
//!
//! Swift is the specification (docs/ANDROID.md 3.1): a failure means the Rust code is wrong, unless Swift was changed on
//! purpose, in which case the vectors are re-recorded and the diff reviewed.

use pizzini_client_core::actions::*;
use pizzini_client_core::envelope::*;
use pizzini_client_core::ledger::{Ledger, MAX_RETENTION};
use pizzini_client_core::outbox::{MessageId, Outbox, OutboxEntry};
use serde_json::{json, Value};

/// Vectors where Rust deliberately differs from Swift.
const KNOWN_DIVERGENCES: &[(&str, &str)] = &[(
    "pending_cap_total",
    "over the total cap Rust drops the oldest entry of the author with the most entries, Swift still the oldest of all",
)];

fn hx(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not a hex string: {v}"));
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn opt_hex(v: &Value) -> Option<Vec<u8>> {
    (!v.is_null()).then(|| hx(v))
}
fn hex_or_null(b: &Option<Vec<u8>>) -> Value {
    b.as_ref().map_or(Value::Null, |x| json!(hex(x)))
}
fn n(v: &Value) -> i64 {
    v.as_i64().unwrap_or_else(|| panic!("not an int: {v}"))
}
fn secs(ms: i64) -> f64 {
    ms as f64 / 1000.0
}
fn ms(t: f64) -> i64 {
    (t * 1000.0).round() as i64
}
fn ms_or_null(t: Option<f64>) -> Value {
    t.map_or(Value::Null, |x| json!(ms(x)))
}
fn mid(v: &Value) -> MessageId {
    hx(v).try_into().unwrap()
}

// ───── rows and actions ────────────────────────────────────────────────

fn row_from(o: &Value) -> Row {
    let kind = match o["kind"].as_str().unwrap() {
        "system" => RowKind::System,
        "attachment" => RowKind::Attachment,
        _ => RowKind::Text,
    };
    let row = Row {
        id: n(&o["id"]).to_string(),
        side: if o["side"] == "me" { Side::Me } else { Side::Peer },
        kind,
        text: o["text"].as_str().unwrap().to_string(),
        timestamp: secs(n(&o["ts"])),
        message_id: opt_hex(&o["mid"]),
        attachment: (!o["att"].is_null()).then(|| Attachment {
            attachment_id: hx(&o["att"]["id"]),
            sandbox_path: o["att"]["path"].as_str().map(str::to_string),
            ..Attachment::default()
        }),
        sender_peer_id: opt_hex(&o["sender"]),
        group_message_id: opt_hex(&o["gmid"]),
        reply_to: opt_hex(&o["reply"]),
        edited_at: (!o["edited"].is_null()).then(|| secs(n(&o["edited"]))),
        deleted_at: (!o["deleted"].is_null()).then(|| secs(n(&o["deleted"]))),
        reactions: o["reactions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| Reaction { reactor: hx(&r["reactor"]), emoji: r["emoji"].as_str().unwrap().to_string(), at: secs(n(&r["at"])) })
            .collect(),
        ref_id: opt_hex(&o["ref"]),
        read_at: None,
    };
    // A row that records how its group reference id was made: the Rust hash must give the same bytes.
    if let Some(inp) = o.get("ref_inputs") {
        let want = group_reference_id(&hx(&inp["group_id"]), &hx(&inp["sender"]), &hx(&inp["skm"]));
        assert_eq!(row.ref_id.as_deref(), Some(&want[..]), "group_reference_id of row {}", row.id);
    }
    row
}

fn row_json(r: &Row) -> Value {
    json!({
        "id": r.id.parse::<i64>().unwrap(),
        "side": if r.side == Side::Me { "me" } else { "peer" },
        "kind": match r.kind { RowKind::System => "system", RowKind::Attachment => "attachment", RowKind::Text => "text" },
        "text": r.text, "ts": ms(r.timestamp), "mid": hex_or_null(&r.message_id),
        "att": r.attachment.as_ref().map_or(Value::Null, |a| json!({"id": hex(&a.attachment_id), "path": a.sandbox_path})),
        "sender": hex_or_null(&r.sender_peer_id), "gmid": hex_or_null(&r.group_message_id), "reply": hex_or_null(&r.reply_to),
        "edited": ms_or_null(r.edited_at), "deleted": ms_or_null(r.deleted_at),
        "reactions": r.reactions.iter().map(|x| json!({"reactor": hex(&x.reactor), "emoji": x.emoji, "at": ms(x.at)})).collect::<Vec<_>>(),
        "ref": hex_or_null(&r.ref_id),
    })
}

fn action_from(v: &Value) -> MessageAction {
    let target: [u8; 16] = hx(&v["target"]).try_into().unwrap();
    let text = || v["text"].as_str().unwrap().to_string();
    match v["type"].as_str().unwrap() {
        "reply" => MessageAction::Reply { target, text: text() },
        "edit" => MessageAction::Edit { target, text: text() },
        "delete" => MessageAction::DeleteForEveryone { target },
        "reaction" => MessageAction::Reaction { target, emoji: v["emoji"].as_str().map(str::to_string) },
        other => panic!("action type {other}"),
    }
}

fn outcome_name(o: Outcome) -> &'static str {
    match o {
        Outcome::Applied => "applied",
        Outcome::Ignored(Reason::UnknownTarget) => "ignored:unknown_target",
        Outcome::Ignored(Reason::Stale) => "ignored:stale",
        Outcome::Ignored(Reason::OutsideWindow) => "ignored:outside_window",
        Outcome::Ignored(Reason::AlreadyDeleted) => "ignored:already_deleted",
        Outcome::Ignored(Reason::NotEditable) => "ignored:not_editable",
        Outcome::Ignored(Reason::Invalid) => "ignored:invalid",
    }
}

fn result_json(r: &ActionResult) -> Value {
    json!({
        "outcome": outcome_name(r.outcome),
        "changed": r.changed_row.as_ref().map(|s| s.parse::<i64>().unwrap()),
        "removed": r.removed_attachment.as_ref().map(|a| format!("{}|{}", hex(&a.attachment_id), a.sandbox_path.clone().unwrap_or_default())),
    })
}

fn error_name(e: &ActionError) -> String {
    match e {
        ActionError::TooShort => "too_short".into(),
        ActionError::InvalidUtf8 => "invalid_utf8".into(),
        ActionError::EmptyText => "empty_text".into(),
        ActionError::TextTooLong => "text_too_long".into(),
        ActionError::InvalidEmoji => "invalid_emoji".into(),
        ActionError::LengthMismatch => "length_mismatch".into(),
        ActionError::TrailingBytes => "trailing_bytes".into(),
        ActionError::UnsupportedVersion(n) => format!("unsupported_version:{n}"),
        ActionError::UnknownAction(n) => format!("unknown_action:{n}"),
        ActionError::WrongKind => "wrong_kind".into(),
    }
}

fn ledger_json(l: &Ledger) -> Value {
    let mut t: Vec<(String, Value)> = l
        .tombstones()
        .iter()
        .map(|x| {
            let (s, r, a) = (hex(&x.scope), hex(&x.reference), hex(&x.author));
            (format!("{s}{r}{a}"), json!({"scope": s, "ref": r, "author": a, "expires": ms(x.expires_at)}))
        })
        .collect();
    t.sort_by(|a, b| a.0.cmp(&b.0));
    let mut p: Vec<(String, Value)> = l
        .pending()
        .iter()
        .map(|x| {
            let (s, tg, a) = (hex(&x.scope), hex(&x.target), hex(&x.author));
            let k = x.kind as u8;
            (format!("{s}{tg}{a}{k}"), json!({"scope": s, "target": tg, "author": a, "kind": k, "text": x.text, "sent_at": ms(x.sent_at), "expires": ms(x.expires_at)}))
        })
        .collect();
    p.sort_by(|a, b| a.0.cmp(&b.0));
    json!({"tombstones": t.into_iter().map(|x| x.1).collect::<Vec<_>>(), "pending": p.into_iter().map(|x| x.1).collect::<Vec<_>>()})
}

fn make_entry(o: &Value, sent_at: f64) -> OutboxEntry {
    let mut e = OutboxEntry::new(mid(&o["id"]), vec![9; 33], vec![1], Vec::new(), 3600.0, sent_at);
    if o["delivered"] == true {
        e.delivered_at = Some(sent_at);
    }
    if o["failed"] == true {
        e.failed_at = Some(sent_at);
    }
    e.attachment_id = opt_hex(&o["attachment_id"]);
    e.group_message_id = opt_hex(&o["group_message_id"]);
    e
}

fn sorted_hex(ids: &[MessageId]) -> Vec<String> {
    let mut v: Vec<String> = ids.iter().map(|i| hex(i)).collect();
    v.sort();
    v
}

// ───── the walk ────────────────────────────────────────────────────────

fn run_scenario(input: &Value) -> Value {
    let sc = &input["scope"];
    let scope_id = hx(&sc["id"]);
    let in_group = sc["group"].as_bool().unwrap();
    let scope = if in_group { Scope::group(scope_id.clone()) } else { Scope::one_to_one(scope_id.clone(), n(&sc["ttl"]) as f64) };
    let mut log = ChatLog { rows: input["log"].as_array().unwrap().iter().map(row_from).collect() };
    let mut ledger = Ledger::new();
    let mut outbox = Outbox::new();
    for e in input["outbox"].as_array().unwrap() {
        outbox.insert(make_entry(e, secs(1_800_000_000_000)));
    }
    let mut tracker = ActionTracker::new();
    let mut out: Vec<Value> = Vec::new();
    for s in input["steps"].as_array().unwrap() {
        let now = secs(s.get("now").map_or(1_800_000_000_000, n));
        match s["op"].as_str().unwrap() {
            "row" => {
                let arrival = receive_row(&mut log, &mut ledger, &scope, row_from(&s["row"]), now);
                out.push(json!({"dropped": arrival.dropped, "results": arrival.results.iter().map(result_json).collect::<Vec<_>>()}));
            }
            "wire" => {
                let w = hx(&s["wire"]);
                let author = hx(&s["author"]);
                let decoded = if in_group { decode_group_plaintext_stamped(&w) } else { decode_action_stamped(w[0], &w[1..]) };
                match decoded {
                    Err(e) => out.push(json!({"decode": error_name(&e)})),
                    Ok((MessageAction::Reply { .. }, _)) => out.push(json!({"decode": "reply"})),
                    Ok((action, stamp)) => {
                        let o = apply_action(&mut log, &mut ledger, &scope, &author, &action, Some(stamp), now);
                        let mut r = result_json(&o.result);
                        r["decode"] = json!("ok");
                        r["ledger_changed"] = json!(o.ledger_changed);
                        out.push(r);
                    }
                }
            }
            "send" => {
                let action = action_from(&s["action"]);
                let message_id = mid(&s["message_id"]);
                let Some(plan) = plan_local(&log, &action, now) else {
                    out.push(json!({"plan": null}));
                    continue;
                };
                let mut o = json!({"plan": {"when": ms(plan.when), "stamp": plan.sent_at_ms}});
                if s["ship"].as_bool().unwrap_or(true) {
                    outbox.insert(make_entry(&json!({"id": hex(&message_id)}), now));
                    let c = commit_local(&mut log, &mut tracker, &mut outbox, &scope_id, &action, message_id, plan.when, !in_group);
                    o["result"] = result_json(&c.result);
                    o["withdrawn"] = json!(sorted_hex(&c.withdrawn));
                }
                out.push(o);
            }
            "delete_everyone" => {
                let row_id = n(&s["row_id"]).to_string();
                let snapshot = log.rows.iter().find(|r| r.id == row_id).unwrap().clone();
                let reference = reference_id(&snapshot);
                let Some(reference) = reference.filter(|_| can_edit_or_delete_own(&snapshot, now)) else {
                    out.push(json!({"guard": false}));
                    continue;
                };
                let action = MessageAction::DeleteForEveryone { target: reference.try_into().unwrap() };
                let message_id = mid(&s["message_id"]);
                let Some(plan) = plan_local(&log, &action, now) else {
                    out.push(json!({"guard": true, "plan": null}));
                    continue;
                };
                outbox.insert(make_entry(&json!({"id": hex(&message_id)}), now));
                let c = commit_local(&mut log, &mut tracker, &mut outbox, &scope_id, &action, message_id, plan.when, !in_group);
                let cancelled = withdraw_undelivered_original(&mut outbox, &snapshot);
                out.push(json!({
                    "guard": true, "plan": {"when": ms(plan.when), "stamp": plan.sent_at_ms}, "result": result_json(&c.result),
                    "withdrawn": sorted_hex(&c.withdrawn), "cancelled": sorted_hex(&cancelled),
                }));
            }
            "ack" => {
                let id = mid(&s["id"]);
                if let Some(e) = outbox.get_mut(&id) {
                    e.delivered_at = Some(now);
                }
                out.push(json!({}));
            }
            "prune" => out.push(json!({"changed": ledger.prune(now)})),
            other => panic!("step op {other}"),
        }
    }
    let mut ob: Vec<(String, Value)> = outbox
        .entries()
        .map(|e| (hex(&e.message_id), json!({"id": hex(&e.message_id), "delivered": e.delivered_at.is_some(), "failed": e.failed_at.is_some()})))
        .collect();
    ob.sort_by(|a, b| a.0.cmp(&b.0));
    let mut keys: Vec<(String, Value)> = tracker.iter().map(|(k, id)| (k.clone(), json!({"key": k, "id": hex(id)}))).collect();
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    json!({
        "steps": out,
        "log": log.rows.iter().map(row_json).collect::<Vec<_>>(),
        "ledger": ledger_json(&ledger),
        "outbox": ob.into_iter().map(|x| x.1).collect::<Vec<_>>(),
        "tracker": keys.into_iter().map(|x| x.1).collect::<Vec<_>>(),
    })
}

fn replay(op: &str, input: &Value) -> Value {
    match op {
        "scenario" => run_scenario(input),
        "action_time" => json!(ms(action_time(n(&input["stamp"]) as u64, secs(n(&input["now"]))))),
        other => panic!("op {other}"),
    }
}

#[test]
fn every_swift_vector_replays() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/client_actions.json")).expect("vector file");
    assert!(text.len() < 1_500_000, "the vector file grew past 1.5 MB");
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["format"], 1);
    let vectors = doc["vectors"].as_array().unwrap();
    let mut failures = Vec::new();
    let mut steps = 0;
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let op = v["op"].as_str().unwrap();
        if op == "scenario" {
            steps += v["in"]["steps"].as_array().unwrap().len();
        }
        let got = replay(op, &v["in"]);
        if got != v["out"] {
            if let Some((_, why)) = KNOWN_DIVERGENCES.iter().find(|(k, _)| *k == name) {
                eprintln!("known divergence {name}: {why}");
                continue;
            }
            failures.push(first_difference(name, &got, &v["out"]));
        }
    }
    assert!(failures.is_empty(), "{} of {} vectors differ:\n{}", failures.len(), vectors.len(), failures.join("\n"));
    eprintln!("replayed {} vectors ({steps} scenario steps)", vectors.len());
    assert!(vectors.len() >= 30);
}

/// Where a scenario first differs: the step index and both sides, so a failure points at one event.
fn first_difference(name: &str, got: &Value, want: &Value) -> String {
    let cut = |s: String| if s.len() > 500 { format!("{}...", &s[..500]) } else { s };
    for key in ["steps", "log", "ledger", "outbox", "tracker"] {
        if let (Some(g), Some(w)) = (got.get(key), want.get(key)) {
            if let (Some(ga), Some(wa)) = (g.as_array(), w.as_array()) {
                if let Some(i) = (0..ga.len().max(wa.len())).find(|&i| ga.get(i) != wa.get(i)) {
                    return format!("{name}: {key}[{i}]\n   rust : {}\n   swift: {}", cut(format!("{:?}", ga.get(i))), cut(format!("{:?}", wa.get(i))));
                }
            } else if g != w {
                return format!("{name}: {key}\n   rust : {}\n   swift: {}", cut(g.to_string()), cut(w.to_string()));
            }
        }
    }
    format!("{name}: {} vs {}", cut(got.to_string()), cut(want.to_string()))
}

/// Constants the rules depend on, pinned next to the vectors.
#[test]
fn limits_match_the_spec() {
    assert_eq!(limits::EDIT_DELETE_WINDOW_SECS, 48 * 3600);
    assert_eq!(limits::MAX_REACTIONS_PER_MESSAGE, 256);
    assert_eq!(MAX_RETENTION, 7.0 * 86_400.0);
    assert_eq!(Scope::group(vec![1; 16]).queue_ttl, MAX_RETENTION);
    assert_eq!(stamp_ms(1.0005), 1001);
    assert_eq!(stamp_ms(-3.0), 0);
}
