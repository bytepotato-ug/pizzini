//! Golden vectors of stage 1b: what the Swift code produces for delivery token chains, the contact card, every inner
//! envelope kind, the session refresh limits, the outbox rules and the message action ledger
//! (`pizzini/pizziniTests/ClientCoreGoldenVectorTests.swift` writes `tests/vectors/client_core.json`), replayed against
//! the Rust code. Every encoder vector must match byte for byte, every decision vector must give the same answer.
//!
//! Swift is the specification (docs/ANDROID.md 3.1): a failure means the Rust code is wrong, unless Swift was changed on
//! purpose, in which case the vectors are re-recorded and the diff reviewed.

use std::collections::BTreeMap;

use pizzini_client_core::card::{CardError, ContactCard};
use pizzini_client_core::envelope::*;
use pizzini_client_core::ledger::{Ledger, PendingKind};
use pizzini_client_core::outbox::*;
use pizzini_client_core::refresh::{self, BundleReplayGuard, Decision, ReceiverOutcome};
use pizzini_client_core::token::*;
use serde_json::{json, Value};

/// Vectors where Rust deliberately differs from Swift. Empty: every difference found while writing this was fixed on
/// the Swift side (docs/ANDROID.md 3.4, stage 1b).
const KNOWN_DIVERGENCES: &[(&str, &str)] = &[
    ("ledger_tombstone_total_cap", "over the total cap Rust drops the oldest entry of the author with the most entries, Swift still the oldest of all; remove once Swift follows"),
    ("ledger_pending_total_cap", "over the total cap Rust drops the oldest entry of the author with the most entries, Swift still the oldest of all; remove once Swift follows"),
    ("seed_delivery_decode_good", "the Swift recording predates the 32768 length cap and the root check; remove once Swift re-records"),
    ("chain_decode_max_u32_length", "the Swift recording predates the 32768 length cap and the root check; remove once Swift re-records"),
    ("seed_delivery_decode_max_u32_length", "the Swift recording predates the 32768 length cap and the root check; remove once Swift re-records"),
    ("chain_decode_max_u32_next", "the Swift recording predates the 32768 length cap and the root check; remove once Swift re-records"),
    ("chain_decode_next_len_plus_1_max", "the Swift recording predates the 32768 length cap and the root check; remove once Swift re-records"),
    ("seed_delivery_decode_one_length", "the Swift recording predates the 32768 length cap and the root check; remove once Swift re-records"),
    ("inner_chain_seed", "the Swift recording predates the 32768 length cap and the root check; remove once Swift re-records"),
    ("inner_chat_nul", "the Rust core now cleans foreign text and names on receipt (text_clean), Swift keeps them raw; remove once Swift re-records"),
    ("group_plaintext_reply_trailing", "the Rust core now cleans foreign text and names on receipt (text_clean), Swift keeps them raw; remove once Swift re-records"),
    ("group_plaintext_edit_trailing", "the Rust core now cleans foreign text and names on receipt (text_clean), Swift keeps them raw; remove once Swift re-records"),
];

fn hx(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not a hex string: {v}"));
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn n(v: &Value) -> u64 {
    match v {
        Value::Number(x) => x.as_u64().unwrap_or_else(|| x.as_i64().unwrap() as u64),
        Value::String(s) => s.parse().unwrap(),
        _ => panic!("not a number: {v}"),
    }
}
fn i(v: &Value) -> i64 {
    match v {
        Value::Number(x) => x.as_i64().unwrap(),
        Value::String(s) => s.parse().unwrap(),
        _ => panic!("not a number: {v}"),
    }
}
fn arr<const N: usize>(b: Vec<u8>) -> [u8; N] {
    b.try_into().unwrap_or_else(|v: Vec<u8>| panic!("wrong length {}", v.len()))
}
fn opt_hex(v: &Value) -> Option<Vec<u8>> {
    (!v.is_null()).then(|| hx(v))
}

fn chain_json(c: &Chain) -> Value {
    json!({"chain_id": hex(&c.chain_id), "seed": hex(&c.seed), "root": hex(&c.root), "length": c.length, "next_index": c.next_index})
}

fn action_json(a: &MessageAction) -> Value {
    match a {
        MessageAction::Reply { target, text } => json!({"type": "reply", "target": hex(target), "text": text}),
        MessageAction::Edit { target, text } => json!({"type": "edit", "target": hex(target), "text": text}),
        MessageAction::DeleteForEveryone { target } => json!({"type": "delete", "target": hex(target)}),
        MessageAction::Reaction { target, emoji } => json!({"type": "reaction", "target": hex(target), "emoji": emoji}),
    }
}

fn action_from(v: &Value) -> MessageAction {
    let target = arr::<16>(hx(&v["target"]));
    let text = || v["text"].as_str().unwrap().to_string();
    match v["type"].as_str().unwrap() {
        "reply" => MessageAction::Reply { target, text: text() },
        "edit" => MessageAction::Edit { target, text: text() },
        "delete" => MessageAction::DeleteForEveryone { target },
        "reaction" => MessageAction::Reaction { target, emoji: v["emoji"].as_str().map(str::to_string) },
        other => panic!("action type {other}"),
    }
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

fn account_sync_json(a: &AccountSync) -> Value {
    json!({"encoded": hex(&a.encode()), "type": a.change.type_byte(), "stamp": a.stamp_millis.to_string(), "key": a.last_writer_key()})
}

/// The same shape as `describeInner` in the Swift vector writer.
fn describe(plaintext: &[u8]) -> Value {
    match decode_inner(plaintext) {
        Err(Rejection::UnknownKind(k)) => json!({"result": "unknown_kind", "kind": k}),
        Err(Rejection::Malformed(k)) => json!({"result": "malformed", "kind": k.byte()}),
        Err(Rejection::BadAction(k, e)) => json!({"result": "bad_action", "kind": k.byte(), "error": error_name(&e)}),
        Ok(Inner::Chat { text, was_utf8 }) => json!({"result": "chat", "text": text, "utf8": was_utf8}),
        Ok(Inner::Ack { message_id }) => json!({"result": "ack", "id": hex(&message_id)}),
        Ok(Inner::ReadReceipt { highest }) => json!({"result": "read_receipt", "id": hex(&highest)}),
        Ok(Inner::FileChunk(b)) => json!({"result": "file_chunk", "body": hex(&b)}),
        Ok(Inner::Group { kind, group_id, rest }) => json!({"result": "group", "kind": kind.byte(), "group_id": hex(&group_id), "rest": hex(&rest)}),
        Ok(Inner::GroupOp(b)) => json!({"result": "group_op", "body": hex(&b)}),
        Ok(Inner::ChainSeedDelivery(c)) => json!({"result": "chain_seed", "chain": chain_json(&c)}),
        Ok(Inner::ChainRefreshRequest) => json!({"result": "chain_refresh_request"}),
        Ok(Inner::Action { action, sent_at_ms }) => json!({"result": "action", "action": action_json(&action), "sent_at_ms": sent_at_ms.to_string()}),
        Ok(Inner::SessionRefresh { empty_body }) => json!({"result": "session_refresh", "empty_body": empty_body}),
        Ok(Inner::DeviceList(b)) => json!({"result": "device_list", "body": hex(&b)}),
        Ok(Inner::PqIdentity(b)) => json!({"result": "pq_identity", "body": hex(&b)}),
        Ok(Inner::PqDeviceList(b)) => json!({"result": "pq_device_list", "body": hex(&b)}),
        Ok(Inner::SentTranscript(t)) => {
            json!({"result": "sent_transcript", "encoded": hex(&t.encode()), "message_id": hex(&t.message_id), "sent_at": t.sent_at_millis.to_string()})
        }
        Ok(Inner::ReadSync(r)) => json!({"result": "read_sync", "encoded": hex(&r.encode()), "read_at": r.read_at_millis.to_string()}),
        Ok(Inner::AccountSync(a)) => {
            let mut o = account_sync_json(&a);
            o["result"] = json!("account_sync");
            o
        }
    }
}

fn card_code(e: &CardError) -> &'static str {
    match e {
        CardError::TooLong => "too_long",
        CardError::Empty => "empty",
        CardError::NotPrintableAscii => "not_printable_ascii",
        CardError::BadScheme => "bad_scheme",
        CardError::MissingAt => "missing_at",
        CardError::TooManyAt => "too_many_at",
        CardError::MissingPort => "missing_port",
        CardError::BadListKey => "bad_list_key",
        CardError::BadPqFingerprint => "bad_pq_fingerprint",
        CardError::ColonInHost => "colon_in_host",
        CardError::WrongLength(_) => "wrong_length",
        CardError::NonHex => "non_hex",
        CardError::AllZero => "all_zero",
        CardError::NoEntropy => "no_entropy",
        CardError::BadKeyType => "bad_key_type",
        CardError::BadPort => "bad_port",
    }
}

fn status_name(s: Option<Status>) -> Value {
    match s {
        None => Value::Null,
        Some(Status::Pending) => json!("pending"),
        Some(Status::Relayed) => json!("relayed"),
        Some(Status::Delivered) => json!("delivered"),
        Some(Status::Failed) => json!("failed"),
    }
}

fn row_name(r: ChatRowStatus) -> String {
    match r {
        ChatRowStatus::Pending { retryable } => format!("pending:{retryable}"),
        ChatRowStatus::Sending => "sending".into(),
        ChatRowStatus::Delivered => "delivered".into(),
        ChatRowStatus::Read => "read".into(),
        ChatRowStatus::Expired => "expired".into(),
        ChatRowStatus::Failed => "failed".into(),
    }
}

fn entry_from(o: &Value) -> OutboxEntry {
    let f = |k: &str| (!o[k].is_null()).then(|| i(&o[k]) as f64);
    let companions = o["companions"].as_array().map(|l| {
        l.iter().map(|c| Companion { device: n(&c["device"]) as u8, sealed: hx(&c["sealed"]), token: hx(&c["token"]) }).collect::<Vec<_>>()
    });
    OutboxEntry {
        message_id: arr::<16>(hx(&o["id"])),
        recipient_peer_id: hx(&o["recipient"]),
        sealed: hx(&o["sealed"]),
        token: hx(&o["token"]),
        ttl: i(&o["ttl"]) as f64,
        sent_at: i(&o["sent_at"]) as f64,
        retries: n(&o["retries"]) as u32,
        delivered_at: f("delivered_at"),
        failed_at: f("failed_at"),
        relayed_at: f("relayed_at"),
        attachment_id: opt_hex(&o["attachment_id"]),
        chunk_index: (!o["chunk_index"].is_null()).then(|| n(&o["chunk_index"]) as u32),
        chunk_count: (!o["chunk_count"].is_null()).then(|| n(&o["chunk_count"]) as u32),
        group_message_id: opt_hex(&o["group_message_id"]),
        read_at: f("read_at"),
        recipient_device: None,
        companions,
    }
}

fn entry_state(e: &OutboxEntry, now: f64) -> Value {
    json!({
        "status": status_name(Some(e.status())), "should_retry": e.should_retry(now), "has_expired": e.has_expired(now),
        "row_unread": row_name(row_status(ChatRowStatusInputs::from_entry(e, now, false))),
        "row_read": row_name(row_status(ChatRowStatusInputs::from_entry(e, now, true))),
        "retries": e.retries, "relayed_at": e.relayed_at.map(|t| t as i64), "token": hex(&e.token),
        "companion_tokens": e.companions.as_ref().map(|l| l.iter().map(|c| hex(&c.token)).collect::<Vec<_>>()).unwrap_or_default(),
    })
}

fn ledger_run(ops: &[Value]) -> Value {
    let mut l = Ledger::new();
    let mut results: Vec<Value> = Vec::new();
    for o in ops {
        let scope = hx(&o["scope"]);
        let now = i(&o["now"]) as f64;
        let author = || hx(&o["author"]);
        let refs = || o["refs"].as_array().unwrap().iter().map(hx).collect::<Vec<_>>();
        match o["op"].as_str().unwrap() {
            "add_tombstones" => {
                l.add_tombstones(&scope, &refs(), &author(), now, i(&o["queue_ttl"]) as f64);
                results.push(Value::Null);
            }
            "is_tombstoned" => results.push(json!(l.is_tombstoned_any(&scope, &refs(), &author(), now))),
            "add_pending" => {
                let kind = if n(&o["kind"]) == 1 { PendingKind::Edit } else { PendingKind::Delete };
                results.push(json!(l.add_pending(&scope, &hx(&o["target"]), &author(), kind, o["text"].as_str(), i(&o["sent_at"]) as f64, now, i(&o["queue_ttl"]) as f64)));
            }
            "take_pending" => {
                let taken = l.take_pending(&scope, &author(), &refs(), now);
                results.push(Value::Array(taken.iter().map(|p| json!({"target": hex(&p.target), "kind": p.kind as u8, "text": p.text, "sent_at": p.sent_at as i64})).collect()));
            }
            "prune" => results.push(json!(l.prune(now))),
            "remove_scope" => {
                l.remove_scope(&scope);
                results.push(Value::Null);
            }
            other => panic!("ledger op {other}"),
        }
    }
    let mut t: Vec<(String, Value)> = l
        .tombstones()
        .iter()
        .map(|x| {
            let (s, r, a) = (hex(&x.scope), hex(&x.reference), hex(&x.author));
            (format!("{s}{r}{a}"), json!({"scope": s, "ref": r, "author": a, "expires": x.expires_at as i64}))
        })
        .collect();
    t.sort_by(|a, b| a.0.cmp(&b.0));
    let mut p: Vec<(String, Value)> = l
        .pending()
        .iter()
        .map(|x| {
            let (s, tg, a) = (hex(&x.scope), hex(&x.target), hex(&x.author));
            (
                format!("{s}{tg}{a}{}", x.kind as u8),
                json!({"scope": s, "target": tg, "author": a, "kind": x.kind as u8, "text": x.text, "sent_at": x.sent_at as i64, "expires": x.expires_at as i64}),
            )
        })
        .collect();
    p.sort_by(|a, b| a.0.cmp(&b.0));
    json!({"results": results, "state": {"tombstones": t.into_iter().map(|x| x.1).collect::<Vec<_>>(), "pending": p.into_iter().map(|x| x.1).collect::<Vec<_>>()}})
}

fn outbox_store(i_: &Value) -> Value {
    let now = i(&i_["now"]) as f64;
    let mut store = Outbox::new();
    for e in i_["entries"].as_array().unwrap() {
        store.insert(entry_from(e));
    }
    let ids = |v: Vec<&OutboxEntry>| v.iter().map(|e| hex(&e.message_id)).collect::<Vec<_>>();
    let mut attach = Vec::new();
    for a in i_["attachments"].as_array().unwrap() {
        let aid = hx(a);
        let c = store.attachment_chunk_counts(&aid);
        let row = |read| store.attachment_inputs(&aid, now, read).map(|x| json!(row_name(row_status(x)))).unwrap_or(Value::Null);
        attach.push(json!({"id": a, "counts": [c.total, c.pending, c.relayed, c.delivered, c.failed], "status": status_name(store.attachment_status(&aid)), "row": row(false), "row_read": row(true)}));
    }
    let mut groups = Vec::new();
    for g in i_["groups"].as_array().unwrap() {
        let gid = hx(g);
        groups.push(json!({"id": g, "status": status_name(store.group_message_status(&gid)), "read_by_all": store.group_message_read_by_all(&gid)}));
    }
    let own: Vec<([u8; 16], f64)> = i_["own_rows"].as_array().unwrap().iter().map(|r| (arr::<16>(hx(&r["id"])), i(&r["ts"]) as f64)).collect();
    let mut cutoffs = Vec::new();
    for t in i_["cutoff_ids"].as_array().unwrap() {
        let id = [n(t) as u8; 16];
        cutoffs.push(json!({"id": hex(&id), "cutoff": store.read_receipt_cutoff(&id, &own).map(|c| c as i64)}));
    }
    json!({
        "retryable": ids(store.retryable_entries(now)),
        "by_newest_sent_at": store.by_newest().iter().map(|e| e.sent_at as i64).collect::<Vec<_>>(),
        "attachments": attach, "groups": groups, "cutoffs": cutoffs,
    })
}

fn tier_from(v: &Value) -> OutboxTier {
    match v["kind"].as_str().unwrap() {
        "pending" => OutboxTier::Pending { pending_for: i(&v["pending_for"]) as f64, retries_exhausted: v["exhausted"].as_bool().unwrap() },
        "relayed" => OutboxTier::Relayed,
        "delivered" => OutboxTier::Delivered,
        "failed" => OutboxTier::Failed,
        other => panic!("tier {other}"),
    }
}

fn companions_json(l: &[Companion]) -> Value {
    Value::Array(l.iter().map(|c| json!({"device": c.device, "sealed": hex(&c.sealed), "token": hex(&c.token)})).collect())
}

fn token_from(v: &Value) -> Option<Token> {
    let value = hx(&v["value"]);
    Some(Token { chain_id: hx(&v["chain_id"]).try_into().ok()?, index: n(&v["index"]) as u32, value: value.try_into().ok()? })
}

fn replay(op: &str, input: &Value) -> Value {
    match op {
        "chain_root" => json!(hex(&apply_hash(0, &arr::<32>(hx(&input["seed"])), n(&input["length"]) as u32))),
        "chain_walk" => {
            let mut c = chain_from_parts(arr::<16>(hx(&input["chain_id"])), arr::<32>(hx(&input["seed"])), n(&input["length"]) as u32, 0).unwrap();
            let steps: Vec<Value> = (0..n(&input["steps"]))
                .map(|_| {
                    let t = next_token(&mut c);
                    json!({
                        "token": t.map(|t| json!({"chain_id": hex(&t.chain_id), "index": t.index, "value": hex(&t.value), "wire": hex(&encode_token(&t))})),
                        "next_index": c.next_index, "should_rotate": c.should_rotate(), "is_exhausted": c.is_exhausted(),
                    })
                })
                .collect();
            Value::Array(steps)
        }
        "chain_default_at" => {
            let mut c = Chain {
                chain_id: arr(hx(&input["chain_id"])),
                seed: arr(hx(&input["seed"])),
                length: n(&input["length"]) as u32,
                root: [0; 32],
                next_index: n(&input["next_index"]) as u32,
                version: 0,
            };
            let t = next_token(&mut c);
            json!({"token": t.map(|t| hex(&encode_token(&t))), "next_index": c.next_index, "should_rotate": c.should_rotate(), "is_exhausted": c.is_exhausted()})
        }
        "chain_state" => {
            let c = Chain { chain_id: [0; 16], seed: [0; 32], length: n(&input["length"]) as u32, root: [0; 32], next_index: n(&input["next_index"]) as u32, version: 0 };
            json!({"should_rotate": c.should_rotate(), "is_exhausted": c.is_exhausted()})
        }
        "chain_decode" => decode_chain(&hx(&input["wire"])).map(|c| chain_json(&c)).unwrap_or(Value::Null),
        "seed_delivery_decode" => decode_seed_delivery(&hx(&input["wire"])).map(|c| chain_json(&c)).unwrap_or(Value::Null),
        "token_decode" => decode_token(&hx(&input["wire"])).map(|t| json!({"chain_id": hex(&t.chain_id), "index": t.index, "value": hex(&t.value)})).unwrap_or(Value::Null),
        "scoped_chain_id" => json!(hex(&relay_scoped_chain_id(&arr::<16>(hx(&input["base"])), &hx(&input["namespace"])).unwrap())),
        "scoped_token" => {
            let t = decode_token(&hx(&input["token"])).unwrap();
            json!(hex(&encode_token(&relay_scoped_token(&t, &hx(&input["namespace"])).unwrap())))
        }
        "token_verify" => match token_from(&input["token"]) {
            Some(t) => json!(verify(0, &t, &arr::<32>(hx(&input["root"])), n(&input["length"]) as u32)),
            None => json!(false), // a value that is not 32 bytes cannot verify
        },
        "validator" => {
            let mut v = Validator::new(arr(hx(&input["chain_id"])), arr(hx(&input["root"])), n(&input["length"]) as u32, 0);
            let results: Vec<bool> = input["presentations"].as_array().unwrap().iter().map(|p| token_from(p).is_some_and(|t| v.validate(&t))).collect();
            json!({"results": results, "last_index": v.last_index, "last_value": hex(&v.last_value)})
        }
        "card_validate" => match ContactCard::validate(input["raw"].as_str().unwrap()) {
            Ok(c) => {
                let mut ok = json!({"peer_id": hex(&c.peer_id), "host": c.host, "port": c.port, "list_fp": c.list_fingerprint.map(|f| hex(&f)), "encoded": c.encode(), "fingerprint_short": c.fingerprint_short()});
                // Written only when the card carries one, so the vectors recorded before `?q=` stay as they are.
                if let Some(q) = c.pq_fingerprint {
                    ok["pq_fp"] = json!(hex(&q));
                }
                json!({"ok": ok})
            }
            Err(e) => json!({"err": card_code(&e)}),
        },
        "card_encode" => {
            let c = ContactCard {
                peer_id: arr(hx(&input["peer_id"])),
                host: input["host"].as_str().unwrap().to_string(),
                port: n(&input["port"]) as u16,
                list_fingerprint: opt_hex(&input["list_fp"]).map(arr::<16>),
                pq_fingerprint: opt_hex(&input["pq_fp"]).map(arr::<32>),
            };
            json!({"encoded": c.encode(), "fingerprint_short": c.fingerprint_short()})
        }
        "action_encode" => {
            let a = action_from(&input["action"]);
            let ms = n(&input["sent_at_ms"]);
            match encode_action_inner(&a, ms) {
                Ok(b) => json!({"ok": hex(&b), "group_plaintext": encode_group_plaintext(&a, ms).ok().map(|g| hex(&g))}),
                Err(e) => json!({"err": error_name(&e)}),
            }
        }
        "inner_decode" => describe(&hx(&input["plaintext"])),
        "group_plaintext_decode" => match decode_group_plaintext_stamped(&hx(&input["plaintext"])) {
            Ok((a, ms)) => json!({"ok": {"action": action_json(&a), "sent_at_ms": ms.to_string()}}),
            Err(e) => json!({"err": error_name(&e)}),
        },
        "group_ref" => json!(hex(&group_reference_id(&hx(&input["group_id"]), &hx(&input["sender"]), &hx(&input["skm"])))),
        "emoji_valid" => json!(is_valid_reaction_emoji(&String::from_utf8(hx(&input["utf8"])).unwrap())),
        "trim_set" => Value::Array(pizzini_client_core::card::TRIM_RANGES.iter().map(|&(a, b)| json!([a, b])).collect()),
        "emoji_table" => Value::Array(emoji_ranges().iter().map(|&(a, b)| json!([a, b])).collect()),
        "transcript_plausible" => json!(transcript_plausible(n(&input["sent_at"]), i(&input["now_ms"]))),
        "own_sibling" => {
            let devs: Vec<u8> = input["own_devices"].as_array().unwrap().iter().map(|d| n(d) as u8).collect();
            json!(is_own_sibling(&hx(&input["sender"]), n(&input["sender_device"]) as u8, &hx(&input["own"]), n(&input["own_device"]) as u8, &devs))
        }
        "refresh_decide" => {
            let a: Vec<f64> = input["attempts"].as_array().unwrap().iter().map(|x| i(x) as f64).collect();
            json!(match refresh::decide(&a, i(&input["now"]) as f64) {
                Decision::Allow => "allow",
                Decision::TooSoon => "too_soon",
                Decision::DailyLimit => "daily_limit",
            })
        }
        "refresh_row" => {
            let a: Vec<f64> = input["rows"].as_array().unwrap().iter().map(|x| i(x) as f64).collect();
            json!(refresh::may_show_incoming_row(&a, i(&input["now"]) as f64))
        }
        "refresh_receiver" => json!(match refresh::receiver_outcome(input["empty_body"].as_bool().unwrap(), input["was_prekey"].as_bool().unwrap()) {
            ReceiverOutcome::SessionRenewed => "session_renewed",
            ReceiverOutcome::Ignored => "ignored",
        }),
        "bundle_guard" => {
            let mut g = BundleReplayGuard::default();
            let mut out = Vec::new();
            for o in input["ops"].as_array().unwrap() {
                let (peer, bundle) = (hx(&o["peer"]), hx(&o["bundle"]));
                if o["op"] == "mark" {
                    g.mark_used(&bundle, &peer);
                } else {
                    out.push(g.was_used(&bundle, &peer));
                }
            }
            json!(out)
        }
        "outbox_entry" => entry_state(&entry_from(&input["entry"]), i(&input["now"]) as f64),
        "row_status" => {
            let ack = if input["ack"] == "read" { Ack::Read } else { Ack::Unread };
            let ttl = if input["ttl"] == "expired" { Ttl::Expired } else { Ttl::Active };
            json!(row_name(row_status(ChatRowStatusInputs { outbox: tier_from(&input["outbox"]), ack, ttl })))
        }
        "attachment_progress" => json!(attachment_progress(i(&input["acked"]), i(&input["total"]))),
        "record_retry" => {
            let mut store = Outbox::new();
            let e = entry_from(&input["entry"]);
            let id = e.message_id;
            store.insert(e);
            let now = i(&input["now"]) as f64;
            store.record_retry(&id, input["reached_relay"].as_bool().unwrap(), now);
            entry_state(store.get(&id).unwrap(), now + 1000.0)
        }
        "outbox_store" => outbox_store(input),
        "companions" => {
            let wire = opt_hex(&input["wire"]);
            decode_companions(wire.as_deref()).map(|l| companions_json(&l)).unwrap_or(Value::Null)
        }
        "companions_encode" => {
            let l: Vec<Companion> = input["list"].as_array().unwrap().iter().map(|c| Companion { device: n(&c["device"]) as u8, sealed: hx(&c["sealed"]), token: hx(&c["token"]) }).collect();
            encode_companions(Some(&l)).map(|b| json!(hex(&b))).unwrap_or(Value::Null)
        }
        "ack_scope" => json!(ack_may_mark_entry(&hx(&input["recipient"]), &hx(&input["sender"]))),
        "ledger" => ledger_run(input["ops"].as_array().unwrap()),
        other => panic!("unknown vector op {other}"),
    }
}

/// What a vector's `out` has to match: everything, except the free text of a refusal reason.
fn comparable(op: &str, expected: &Value) -> Value {
    if op == "card_validate" {
        if let Some(code) = expected.get("err") {
            return json!({"err": code});
        }
    }
    expected.clone()
}

fn same(op: &str, got: &Value, want: &Value) -> bool {
    if op == "attachment_progress" {
        return (got.as_f64().unwrap() - want.as_f64().unwrap()).abs() < 1e-12;
    }
    got == want
}

#[test]
fn every_swift_vector_replays() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/client_core.json")).expect("vector file");
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["format"], 1);
    let vectors = doc["vectors"].as_array().unwrap();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut failures = Vec::new();
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let op = v["op"].as_str().unwrap();
        *seen.entry(op.to_string()).or_default() += 1;
        let got = replay(op, &v["in"]);
        let want = comparable(op, &v["out"]);
        if !same(op, &got, &want) {
            if let Some((_, why)) = KNOWN_DIVERGENCES.iter().find(|(k, _)| *k == name) {
                eprintln!("known divergence {name}: {why}");
                continue;
            }
            let (g, w) = (got.to_string(), want.to_string());
            let cut = |s: &str| if s.len() > 400 { format!("{}...", &s[..400]) } else { s.to_string() };
            failures.push(format!("{name} ({op}):\n   rust : {}\n   swift: {}", cut(&g), cut(&w)));
        }
    }
    assert!(failures.is_empty(), "{} of {} vectors differ:\n{}", failures.len(), vectors.len(), failures.join("\n"));
    eprintln!("replayed {} vectors over {} ops: {seen:?}", vectors.len(), seen.len());
    assert!(vectors.len() > 700);
}

/// Limits the vector file leaves out because their inputs are hundreds of kilobytes. Swift pins them in
/// `LinkedDevicesCodecTests` (transcript) and `MessageActionTests`; here the same boundary, built by hand.
#[test]
fn large_boundaries() {
    let id33 = [5u8; 33];
    let mk = |inner_len: usize| {
        let mut inner = vec![0x01u8];
        inner.extend(std::iter::repeat(0x61).take(inner_len - 1));
        SentTranscript { message_id: [1; 16], sent_at_millis: 5, recipient: id33.to_vec(), inner }.encode()
    };
    assert!(SentTranscript::decode(&mk(SentTranscript::MAX_INNER_LEN)).is_some(), "the largest bucket is accepted");
    assert!(SentTranscript::decode(&mk(SentTranscript::MAX_INNER_LEN + 1)).is_none(), "one byte more is refused");
    let big = {
        let mut p = vec![0x01u8];
        p.extend(std::iter::repeat(0x61).take(70_000));
        p
    };
    assert!(matches!(decode_inner(&big), Ok(Inner::Chat { was_utf8: true, .. })), "chat has no limit of its own");
}
