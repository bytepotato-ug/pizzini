//! Golden vectors of the group protocol: what the Swift code produces for the signed `GroupOp` codec and signature
//! domain, the member set root, the bootstrap snapshot, `ChatGroup.apply` with every rule, the sender key bookkeeping and
//! the receive side gates (`pizzini/pizziniTests/GroupGoldenVectorTests.swift` writes `tests/vectors/client_groups.json`),
//! replayed against `pizzini_client_core::group`. Every encoder vector must match byte for byte, every scenario walk must
//! give the same outcome and the same state at every step.
//!
//! Swift is the specification (docs/ANDROID.md 3.1): a failure means the Rust code is wrong, unless Swift was changed on
//! purpose, in which case the vectors are re-recorded and the diff reviewed. The `cache` section of the file (test
//! identities and the signatures made with them) is Swift plumbing and is ignored here.

use std::collections::{BTreeMap, BTreeSet};

use libsignal_protocol::IdentityKeyPair;
use pizzini_client_core::group::*;
use rand::TryRngCore as _;
use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};

/// Vectors where Rust deliberately differs from Swift, with the reason (none at present: every difference found while
/// writing this was fixed on one side, for example a leading byte order mark in a name or a peer listed twice in a
/// bootstrap). The only vector whose input cannot be built is `create_from_create_short_group_id` (a 15 byte group id does not exist
/// in the Rust types); it is answered by the type, see `create_from_create`.
const KNOWN_DIVERGENCES: &[(&str, &str)] = &[("walk_membership_rules", "the Rust core now cleans foreign text and names on receipt (text_clean), Swift keeps them raw; remove once Swift re-records")];

// ───── JSON helpers ─────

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
fn arr<const N: usize>(b: Vec<u8>) -> [u8; N] {
    b.try_into().unwrap_or_else(|v: Vec<u8>| panic!("wrong length {}", v.len()))
}
fn peer(v: &Value) -> PeerId {
    arr(hx(v))
}
fn dist(v: &Value) -> DistId {
    arr(hx(v))
}
fn sha256(b: &[u8]) -> Vec<u8> {
    Sha256::digest(b).to_vec()
}
fn opt_peer(v: &Value) -> Option<PeerId> {
    (!v.is_null()).then(|| peer(v))
}

fn role_name(r: GroupRole) -> &'static str {
    if r == GroupRole::Admin {
        "admin"
    } else {
        "member"
    }
}
fn role_from(s: &str) -> GroupRole {
    if s == "admin" {
        GroupRole::Admin
    } else {
        GroupRole::Member
    }
}
fn status_name(s: MemberStatus) -> &'static str {
    match s {
        MemberStatus::Active => "active",
        MemberStatus::PendingSkdm => "pending",
        MemberStatus::Removed => "removed",
    }
}
fn status_from(s: &str) -> MemberStatus {
    match s {
        "active" => MemberStatus::Active,
        "pending" => MemberStatus::PendingSkdm,
        _ => MemberStatus::Removed,
    }
}

fn member_json(m: &GroupMember) -> Value {
    json!({"peer": hex(&m.peer_id), "name": m.display_name, "role": role_name(m.role), "joined": m.joined_at_epoch,
           "status": status_name(m.status), "added_by": m.added_by.map(|a| hex(&a))})
}
fn member_from(v: &Value) -> GroupMember {
    GroupMember {
        peer_id: peer(&v["peer"]),
        display_name: v["name"].as_str().unwrap().to_string(),
        role: role_from(v["role"].as_str().unwrap()),
        joined_at_epoch: u(&v["joined"]),
        status: status_from(v["status"].as_str().unwrap()),
        added_by: opt_peer(&v["added_by"]),
    }
}

/// A name given literally, or as `repeat` x `count` (the 65535 byte cases).
fn name_of(v: &Value) -> String {
    if let Some(rep) = v.get("repeat") {
        return rep.as_str().unwrap().repeat(v["count"].as_u64().unwrap() as usize);
    }
    v["name"].as_str().unwrap().to_string()
}

fn kind_from(v: &Value) -> GroupOpKind {
    match v["type"].as_str().unwrap() {
        "create" => GroupOpKind::Create {
            name: name_of(v),
            initial_members: v["members"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| InitialMember { peer_id: peer(&m["peer"]), role: role_from(m["role"].as_str().unwrap()), display_name: m["name"].as_str().unwrap().to_string() })
                .collect(),
        },
        "add" => GroupOpKind::AddMember { peer_id: peer(&v["peer"]), role: role_from(v["role"].as_str().unwrap()), display_name: name_of(v) },
        "remove" => GroupOpKind::RemoveMember { peer_id: peer(&v["peer"]) },
        "rename" => GroupOpKind::Rename { new_name: name_of(v) },
        "promote" => GroupOpKind::PromoteAdmin { peer_id: peer(&v["peer"]) },
        "demote" => GroupOpKind::DemoteAdmin { peer_id: peer(&v["peer"]) },
        "rotate" => GroupOpKind::RotateSenderKey { new_distribution_id: dist(&v["dist"]) },
        other => panic!("unknown kind {other}"),
    }
}
fn kind_json(k: &GroupOpKind) -> Value {
    match k {
        GroupOpKind::Create { name, initial_members } => json!({"type": "create", "name": name, "members": initial_members.iter().map(|m| json!({"peer": hex(&m.peer_id), "role": role_name(m.role), "name": m.display_name})).collect::<Vec<_>>()}),
        GroupOpKind::AddMember { peer_id, role, display_name } => json!({"type": "add", "peer": hex(peer_id), "role": role_name(*role), "name": display_name}),
        GroupOpKind::RemoveMember { peer_id } => json!({"type": "remove", "peer": hex(peer_id)}),
        GroupOpKind::Rename { new_name } => json!({"type": "rename", "name": new_name}),
        GroupOpKind::PromoteAdmin { peer_id } => json!({"type": "promote", "peer": hex(peer_id)}),
        GroupOpKind::DemoteAdmin { peer_id } => json!({"type": "demote", "peer": hex(peer_id)}),
        GroupOpKind::RotateSenderKey { new_distribution_id } => json!({"type": "rotate", "dist": hex(new_distribution_id)}),
    }
}

fn op_from(v: &Value) -> GroupOp {
    GroupOp {
        group_id: arr(hx(&v["group_id"])),
        epoch: u(&v["epoch"]),
        parent_digest: arr(hx(&v["parent"])),
        operator_identity: peer(&v["operator"]),
        timestamp_millis: u(&v["ts"]),
        prior_member_set_root: arr(hx(&v["prior"])),
        kind: kind_from(&v["kind"]),
        signature: arr(hx(&v["signature"])),
        version: v.get("version").and_then(Value::as_u64).map_or(2, |n| n as u8),
        pq: v.get("pq").map(hx),
    }
}
fn op_json(o: &GroupOp) -> Value {
    let mut v = json!({"group_id": hex(&o.group_id), "epoch": o.epoch, "parent": hex(&o.parent_digest), "operator": hex(&o.operator_identity),
           "ts": o.timestamp_millis, "prior": hex(&o.prior_member_set_root), "kind": kind_json(&o.kind), "signature": hex(&o.signature)});
    if o.version == 3 || o.pq.is_some() {
        v["version"] = json!(o.version);
        v["pq"] = json!(hex(o.pq.as_deref().unwrap_or(&[])));
    }
    v
}

fn boot_from(v: &Value) -> GroupBootstrap {
    let name = if let Some(rep) = v.get("name_repeat") {
        rep["unit"].as_str().unwrap().repeat(rep["count"].as_u64().unwrap() as usize)
    } else {
        v["name"].as_str().unwrap().to_string()
    };
    GroupBootstrap {
        group_id: arr(hx(&v["group_id"])),
        display_name: name,
        members: v["members"].as_array().unwrap().iter().map(member_from).collect(),
        current_epoch: u(&v["epoch"]),
        last_op_digest: arr(hx(&v["last_digest"])),
        operator_identity: peer(&v["operator"]),
        timestamp_millis: u(&v["ts"]),
        member_set_root: arr(hx(&v["root"])),
        signature: arr(hx(&v["signature"])),
        version: v.get("version").and_then(Value::as_u64).map_or(2, |n| n as u8),
        pq: v.get("pq").map(hx),
    }
}
fn boot_json(b: &GroupBootstrap) -> Value {
    let mut v = json!({"group_id": hex(&b.group_id), "name": b.display_name, "epoch": b.current_epoch, "last_digest": hex(&b.last_op_digest),
           "operator": hex(&b.operator_identity), "ts": b.timestamp_millis, "root": hex(&b.member_set_root), "signature": hex(&b.signature),
           "members": b.members.iter().map(member_json).collect::<Vec<_>>()});
    if b.version == 3 || b.pq.is_some() {
        v["version"] = json!(b.version);
        v["pq"] = json!(hex(b.pq.as_deref().unwrap_or(&[])));
    }
    v
}

// ───── the state as JSON, the same shape the Swift test writes ─────

fn state_json(g: &ChatGroup) -> Value {
    let recent = if g.recent_op_digests.len() <= 40 {
        Value::Array(g.recent_op_digests.iter().map(|(e, d)| json!([e, hex(d)])).collect())
    } else {
        let (min, mind) = g.recent_op_digests.iter().next().unwrap();
        let (max, maxd) = g.recent_op_digests.iter().next_back().unwrap();
        json!({"count": g.recent_op_digests.len(), "min": min, "max": max, "min_digest": hex(mind), "max_digest": hex(maxd)})
    };
    let mut device_recipients: Vec<String> = g.skdm_device_recipients.iter().map(|k| format!("{}:{}", hex(&k.peer), k.device)).collect();
    device_recipients.sort();
    let mut skdm: Vec<String> = g.my_skdm_recipients.iter().map(|p| hex(p)).collect();
    skdm.sort();
    let dists = |m: &BTreeMap<PeerId, DistId>| -> Value { Value::Object(m.iter().map(|(p, d)| (hex(p), json!(hex(d)))).collect::<Map<_, _>>()) };
    json!({
        "id": hex(&g.id), "name": g.display_name, "members": g.members.iter().map(member_json).collect::<Vec<_>>(),
        "created_ms": (g.created_at * 1000.0).round() as i64, "epoch": g.current_epoch, "last_digest": hex(&g.last_op_digest),
        "pending_ops": g.pending_ops.iter().map(|b| hex(&blake3_hash(b)[..8])).collect::<Vec<_>>(),
        "my_dist": g.my_current_distribution_id.map(|d| hex(&d)),
        "member_dist": dists(&g.member_distribution_ids),
        "device_dist": Value::Object(g.device_distribution_ids.iter().map(|(p, m)| (hex(p), Value::Object(m.iter().map(|(d, id)| (d.to_string(), json!(hex(id)))).collect::<Map<_, _>>()))).collect::<Map<_, _>>()),
        "prev_dist": Value::Object(g.previous_member_distribution_ids.iter().map(|(p, h)| (hex(p), json!(h.iter().map(|d| hex(d)).collect::<Vec<_>>()))).collect::<Map<_, _>>()),
        "device_recipients": device_recipients, "sent": g.sent_since_rotation, "last_rotated_ms": (g.last_rotated_at * 1000.0).round() as i64,
        "skdm_recipients": skdm, "invited": g.pending_invitation, "recent": recent,
        "undo": g.undo.epochs(), "lost": g.undo.lost_count(),
    })
}

fn group_from_state(o: &Value) -> ChatGroup {
    let dist_map = |v: &Value| -> BTreeMap<PeerId, DistId> {
        v.as_object().map(|m| m.iter().map(|(k, d)| (arr(hx(&json!(k))), dist(d))).collect()).unwrap_or_default()
    };
    let mut recent = BTreeMap::new();
    for e in o["recent"].as_array().cloned().unwrap_or_default() {
        recent.insert(u(&e[0]), arr(hx(&e[1])));
    }
    ChatGroup {
        id: arr(hx(&o["id"])),
        display_name: o["name"].as_str().unwrap().to_string(),
        members: o["members"].as_array().unwrap().iter().map(member_from).collect(),
        created_at: o["created_ms"].as_i64().unwrap() as f64 / 1000.0,
        current_epoch: u(&o["epoch"]),
        last_op_digest: arr(hx(&o["last_digest"])),
        pending_ops: o["pending_raw"].as_array().map(|a| a.iter().map(hx).collect()).unwrap_or_default(),
        my_current_distribution_id: (!o["my_dist"].is_null()).then(|| dist(&o["my_dist"])),
        member_distribution_ids: dist_map(&o["member_dist"]),
        device_distribution_ids: o["device_dist"]
            .as_object()
            .map(|m| m.iter().map(|(p, devs)| (arr(hx(&json!(p))), devs.as_object().unwrap().iter().map(|(d, id)| (d.parse::<u8>().unwrap(), dist(id))).collect())).collect())
            .unwrap_or_default(),
        skdm_device_recipients: BTreeSet::new(),
        previous_member_distribution_ids: o["prev_dist"]
            .as_object()
            .map(|m| m.iter().map(|(p, h)| (arr(hx(&json!(p))), h.as_array().unwrap().iter().map(dist).collect())).collect())
            .unwrap_or_default(),
        sent_since_rotation: o["sent"].as_u64().unwrap_or(0) as u32,
        last_rotated_at: o["last_rotated_ms"].as_i64().unwrap() as f64 / 1000.0,
        my_skdm_recipients: o["skdm_recipients"].as_array().map(|a| a.iter().map(peer).collect()).unwrap_or_default(),
        pending_invitation: o["invited"].as_bool().unwrap_or(false),
        recent_op_digests: recent,
        undo: Default::default(),
        head_records: Default::default(),
        pq: false,
    }
}

fn outcome_json(o: &ApplyOutcome) -> Value {
    match o {
        ApplyOutcome::Applied { epoch } => json!({"type": "applied", "epoch": epoch}),
        ApplyOutcome::Queued { epoch } => json!({"type": "queued", "epoch": epoch}),
        ApplyOutcome::RejectedDuplicate => json!({"type": "duplicate"}),
        ApplyOutcome::RejectedEquivocation { epoch } => json!({"type": "equivocation", "epoch": epoch}),
        ApplyOutcome::RejectedSignature => json!({"type": "signature"}),
        ApplyOutcome::RejectedAuthorization => json!({"type": "authorization"}),
        ApplyOutcome::RejectedMalformed(r) => json!({"type": "malformed", "reason": r}),
        ApplyOutcome::RejectedMemberSetMismatch { local, claimed } => json!({"type": "mismatch", "local": hex(local), "claimed": hex(claimed)}),
        ApplyOutcome::RejectedPreJoinHistory { epoch } => json!({"type": "prejoin", "epoch": epoch}),
        ApplyOutcome::RejectedLostFork { epoch } => json!({"type": "lost_fork", "epoch": epoch}),
    }
}

fn sx_json(sx: &ApplySideEffects) -> Value {
    let mut new_active: Vec<String> = sx.new_active_members.iter().map(|p| hex(p)).collect();
    new_active.sort();
    json!({"new_active": new_active, "rotate": sx.request_self_rotation, "clear": sx.request_self_chain_clear,
           "equivocation": sx.equivocation_epoch, "roles": sx.roles_changed, "reorg": sx.reorg_epoch,
           "undone": sx.undone_ops.iter().map(|b| hex(&blake3_hash(b))).collect::<Vec<_>>()})
}

// ───── the walks ─────

fn run_walk(input: &Value) -> Value {
    let init = &input["init"];
    let mut g = match init["kind"].as_str().unwrap() {
        "create" => {
            let bytes = hx(&init["op"]);
            let op = GroupOp::decode(&bytes).unwrap();
            let mut g = ChatGroup::create_from_create(&op, &bytes, f64::MAX).unwrap();
            g.pending_invitation = init["invited"].as_bool().unwrap();
            g
        }
        "bootstrap" => GroupBootstrap::decode(&hx(&init["bytes"])).unwrap().into_chat_group(&peer(&init["local"]), f64::MAX).unwrap(),
        _ => group_from_state(&init["state"]),
    };
    let mut outs = Vec::new();
    let mut prev: Option<Value> = None;
    for s in input["steps"].as_array().unwrap() {
        let mut out = Value::Null;
        let p = || peer(&s["peer"]);
        let d = || dist(&s["dist"]);
        let device = || s["device"].as_u64().unwrap() as u8;
        match s["t"].as_str().unwrap() {
            "apply" => {
                let local = opt_peer(&s["local"]);
                let mut sx = ApplySideEffects::new(local, s["device"].as_u64().unwrap() as u8);
                let op = GroupOp::decode(&hx(&s["op"])).unwrap();
                let outcome = g.apply_with(&op, &mut sx);
                out = json!({"outcome": outcome_json(&outcome), "sx": sx_json(&sx)});
            }
            "replay" => g.replay_pending(),
            "clear_undo" => g.undo.clear(),
            "resync" => {
                let local = peer(&s["local"]);
                let contact = s["operator_is_contact"].as_bool().unwrap();
                let mut one = g.clone();
                out = match evaluate_incoming_resync(&hx(&s["payload"]), &peer(&s["sender"]), &local, &|_| contact, &mut one) {
                    Ok(sx) => {
                        g = one;
                        json!({"result": "Ok", "sx": sx_json(&sx)})
                    }
                    Err(e) => json!({"result": format!("{e:?}")}),
                };
            }
            "set_member_dist" => g.set_member_dist_id(d(), &p()),
            "set_device_dist" => g.set_device_dist_id(d(), &p(), device()),
            "forget_chains" => g.forget_chains(&p()),
            "forget_device" => g.forget_device_chain(&p(), device()),
            "record_superseded" => g.record_superseded_dist_id(&p(), d()),
            "record_digest" => g.record_digest(arr(hx(&s["digest"])), u(&s["epoch"])),
            "record_digests" => {
                for e in u(&s["from"])..=u(&s["to"]) {
                    g.record_digest(blake3_hash(&e.to_be_bytes()), e);
                }
            }
            "q_accepts_dist" => out = json!(g.accepts_dist_id(&d(), &p())),
            "q_can_send" => out = json!(g.can_send(&p())),
            "q_accepts_msg" => out = json!(g.accepts_incoming_message(&p())),
            "q_role" => out = g.role_of(&p()).map(|r| json!(role_name(r))).unwrap_or(Value::Null),
            "q_digest" => out = g.digest_for_epoch(u(&s["epoch"])).map(|x| json!(hex(&x))).unwrap_or(Value::Null),
            "q_root" => out = json!(hex(&g.member_set_root())),
            "q_active" => out = json!(g.active_count()),
            "q_current_dist" => out = g.current_dist_id(&p(), device()).map(|x| json!(hex(&x))).unwrap_or(Value::Null),
            "head" => {
                // A chain head received from `peer` (PROTOCOL 13.6): the verdict is judged before the automaton runs.
                let head = Head { epoch: u(&s["epoch"]), last_op_digest: arr(hx(&s["digest"])) };
                let verdict = head_verdict(&g, head.epoch, &head.last_op_digest);
                let ours = (g.current_epoch, g.last_op_digest);
                let warn = g.head_records.observe(&p(), verdict, &head, ours);
                let name = match verdict {
                    HeadVerdict::Ahead => "ahead",
                    HeadVerdict::Unverifiable => "unverifiable",
                    HeadVerdict::Consistent => "consistent",
                    HeadVerdict::Stale => "stale",
                    HeadVerdict::Diverged => "diverged",
                };
                out = json!({"verdict": name, "warn": warn});
            }
            "note_lost" => g.undo.note_lost(arr(hx(&s["digest"]))),
            "set_own" => {
                g.current_epoch = u(&s["epoch"]);
                g.last_op_digest = arr(hx(&s["digest"]));
                g.record_digest(g.last_op_digest, g.current_epoch);
            }
            other => panic!("unknown step {other}"),
        }
        let mut rec = json!({"out": out});
        let now = state_json(&g);
        if s["quiet"].as_bool() != Some(true) && prev.as_ref() != Some(&now) {
            rec["state"] = now.clone();
            prev = Some(now);
        }
        outs.push(rec);
    }
    json!({"steps": outs, "final": state_json(&g)})
}

// ───── the other ops ─────

fn encode_result<T>(r: Result<T, GroupError>, f: impl FnOnce(T) -> Value) -> Value {
    match r {
        Ok(x) => f(x),
        Err(_) => json!({"error": true}),
    }
}

/// The rank of the op described by `{members, operator, kind, digest}` (the shape of the `fork_rank` vectors).
fn fork_rank_of(input: &Value) -> Option<ForkRank> {
    let rows: Vec<GroupMember> = input["members"].as_array().unwrap().iter().map(member_from).collect();
    let op = GroupOp {
        group_id: [0; 16],
        epoch: 0,
        parent_digest: [0; 32],
        operator_identity: peer(&input["operator"]),
        timestamp_millis: 0,
        prior_member_set_root: [0; 32],
        kind: kind_from(&input["kind"]),
        signature: [0; 64],
        version: 2,
        pq: None,
    };
    fork_rank(&rows, &op, &arr(hx(&input["digest"])))
}
fn fork_rank_json(r: &Option<ForkRank>) -> Value {
    match r {
        None => Value::Null,
        Some(r) => json!({"tier": r.tier, "joined": r.seniority.0, "flag": r.seniority.1, "peer": hex(&r.seniority.2), "class": r.class, "digest": hex(&r.digest)}),
    }
}

fn run(op: &str, input: &Value) -> Value {
    match op {
        "constants" => json!({
            "max_members": MAX_MEMBERS, "rotation_time": ROTATION_TIME_THRESHOLD_SECS as u64, "rotation_messages": ROTATION_MESSAGE_THRESHOLD,
            "recent_window": RECENT_OP_DIGESTS_WINDOW, "pending_cap": PENDING_OPS_CAP, "pending_per_operator": PENDING_OPS_PER_OPERATOR_CAP,
            "dist_history": DIST_ID_HISTORY_DEPTH, "op_version": OP_VERSION, "pending_unknown": PENDING_UNKNOWN_OPERATOR_OPS_CAP,
            "pending_unknown_per_operator": PENDING_UNKNOWN_PER_OPERATOR_CAP, "undo_depth": UNDO_DEPTH, "bootstrap_version": BOOTSTRAP_VERSION, "op_version_pq": OP_VERSION_PQ, "pq_block_size": PQ_BLOCK_LEN,
            "tag_op": hex(TAG_GROUP_OP), "tag_bootstrap": hex(TAG_GROUP_BOOTSTRAP), "zero_parent": hex(&ZERO_PARENT_DIGEST),
            "empty_root": hex(&member_set_root(&[])),
        }),
        "op_encode" => {
            let o = op_from(&input["op"]);
            match o.encoded() {
                Ok(enc) => json!({"header": hex(&o.encoded_header().unwrap()), "encoded": hex(&enc), "digest": hex(&o.digest().unwrap())}),
                Err(_) => json!({"error": true}),
            }
        }
        "op_encode_big" => {
            let o = op_from(&input["op"]);
            match o.encoded() {
                Ok(enc) => {
                    let name_bytes = match &o.kind {
                        GroupOpKind::Rename { new_name } => new_name.len(),
                        _ => 0,
                    };
                    json!({"header_len": o.encoded_header().unwrap().len(), "encoded_len": enc.len(), "encoded_sha256": hex(&sha256(&enc)),
                           "digest": hex(&o.digest().unwrap()), "name_bytes": name_bytes})
                }
                Err(_) => json!({"error": true}),
            }
        }
        "op_decode" => GroupOp::decode(&hx(&input["bytes"])).map(|o| op_json(&o)).unwrap_or(Value::Null),
        "op_verify" => {
            let d = GroupOp::decode(&hx(&input["bytes"]));
            json!({"decoded": d.is_some(), "valid": d.map(|o| o.verify_signature()).unwrap_or(false)})
        }
        "op_signed_message" => {
            let o = op_from(&input["op"]);
            let h = o.encoded_header().unwrap();
            let mut msg = (TAG_GROUP_OP.len() as u16).to_be_bytes().to_vec();
            msg.extend_from_slice(TAG_GROUP_OP);
            msg.extend_from_slice(&h);
            json!({"header": hex(&h), "message": hex(&msg), "valid": o.verify_signature()})
        }
        "member_root" => {
            let ms: Vec<GroupMember> = input["members"].as_array().unwrap().iter().map(member_from).collect();
            json!(hex(&member_set_root(&ms)))
        }
        "bootstrap_encode" => {
            let b = boot_from(&input["bootstrap"]);
            encode_result(b.encoded(), |enc| json!({"header": hex(&b.encoded_header().unwrap()), "encoded": hex(&enc)}))
        }
        "bootstrap_decode" => GroupBootstrap::decode(&hx(&input["bytes"])).map(|b| boot_json(&b)).unwrap_or(Value::Null),
        "bootstrap_decode_verify" => {
            let d = GroupBootstrap::decode(&hx(&input["bytes"]));
            let mut out = Map::new();
            out.insert("decoded".into(), json!(d.is_some()));
            if let Some(d) = d {
                out.insert("bootstrap".into(), boot_json(&d));
                out.insert("valid".into(), json!(d.verify_signature()));
                out.insert("root_ok".into(), json!(d.verify_member_set_root()));
                for (i, l) in input["locals"].as_array().unwrap().iter().enumerate() {
                    out.insert(format!("into_group_{i}"), d.into_chat_group(&peer(l), f64::MAX).map(|g| state_json(&g)).unwrap_or(Value::Null));
                }
            }
            Value::Object(out)
        }
        "bootstrap_signed_message" => {
            let b = boot_from(&input["bootstrap"]);
            let mut msg = (TAG_GROUP_BOOTSTRAP.len() as u16).to_be_bytes().to_vec();
            msg.extend_from_slice(TAG_GROUP_BOOTSTRAP);
            msg.extend_from_slice(&b.encoded_header().unwrap());
            json!({"message": hex(&msg)})
        }
        "create_from_create" => {
            // A group id that is not 16 bytes cannot be built in Rust; Swift answers nil for it (`groupIdSize`), so does the type.
            if hx(&input["op"]["group_id"]).len() != 16 {
                return Value::Null;
            }
            let o = op_from(&input["op"]);
            ChatGroup::create_from_create(&o, &hx(&input["signed_bytes"]), f64::MAX).map(|g| state_json(&g)).unwrap_or(Value::Null)
        }
        "walk" => run_walk(input),
        "receive_bootstrap" => {
            let contacts: BTreeSet<PeerId> = input["contacts"].as_array().unwrap().iter().map(peer).collect();
            let existing: BTreeSet<GroupId> = input["existing"].as_array().unwrap().iter().map(|g| arr(hx(g))).collect();
            match evaluate_incoming_bootstrap(&hx(&input["payload"]), &peer(&input["sender"]), &peer(&input["local"]), &|p| contacts.contains(p), &|g| existing.contains(g), f64::MAX) {
                Ok(g) => json!({"result": "Ok", "state": state_json(&g)}),
                Err(e) => json!({"result": format!("{e:?}")}),
            }
        }
        "receive_create" => {
            let op = GroupOp::decode(&hx(&input["op"])).unwrap();
            match evaluate_incoming_create(&op, &peer(&input["sender"]), &peer(&input["local"]), input["operator_is_contact"].as_bool().unwrap(), input["exists"].as_bool().unwrap(), f64::MAX) {
                IncomingCreate::Drop(d) => json!({"result": format!("{d:?}")}),
                IncomingCreate::AdoptOnSibling(g) => json!({"result": "AdoptOnSibling", "state": state_json(&g)}),
                IncomingCreate::Invitation(g) => json!({"result": "Invitation", "state": state_json(&g)}),
            }
        }
        "collides" => {
            let groups: Vec<ChatGroup> = input["groups"].as_array().unwrap().iter().map(group_from_state).collect();
            json!(distribution_id_collides_across_groups(&groups, &arr(hx(&input["target"])), &peer(&input["sender"]), &dist(&input["dist"])))
        }
        "skdm_gate" => {
            let mut groups: Vec<ChatGroup> = input["groups"].as_array().unwrap().iter().map(group_from_state).collect();
            let sender = peer(&input["sender"]);
            match evaluate_incoming_skdm(&hx(&input["body"]), &sender, &groups) {
                Err(e) => json!({"result": format!("{e:?}")}),
                Ok((idx, _gid, _skdm)) => match install_incoming_skdm(&mut groups, idx, &sender, input["device"].as_u64().unwrap() as u8, dist(&input["dist"])) {
                    Err(e) => json!({"result": format!("{e:?}")}),
                    Ok(()) => json!({"result": "Ok", "index": idx, "state": state_json(&groups[idx])}),
                },
            }
        }
        "group_message_gate" => {
            let groups: Vec<ChatGroup> = input["groups"].as_array().unwrap().iter().map(group_from_state).collect();
            match evaluate_incoming_group_message(&hx(&input["body"]), &peer(&input["sender"]), &groups) {
                Ok((idx, show)) => json!({"result": if show { "Show" } else { "Hold" }, "index": idx}),
                Err(GroupMessageDrop::MalformedBody) => json!({"result": "MalformedBody"}),
                Err(GroupMessageDrop::UnknownGroup) => json!({"result": "UnknownGroup"}),
                Err(GroupMessageDrop::SenderNotActiveMember) => json!({"result": "SenderNotActiveMember"}),
                Err(_) => json!({"result": "DistIdRejected"}),
            }
        }
        "seniority" => {
            let rows: Vec<GroupMember> = input["members"].as_array().unwrap().iter().map(member_from).collect();
            seniority(&rows, &peer(&input["peer"])).map(|(joined, flag, p)| json!({"joined": joined, "flag": flag, "peer": hex(&p)})).unwrap_or(Value::Null)
        }
        "authorised_in" => {
            let rows: Vec<GroupMember> = input["members"].as_array().unwrap().iter().map(member_from).collect();
            json!(authorised_in(&rows, &peer(&input["operator"]), &kind_from(&input["kind"])))
        }
        "fork_rank" => fork_rank_json(&fork_rank_of(input)),
        "fork_rank_less" => match (fork_rank_of(&input["a"]), fork_rank_of(&input["b"])) {
            (Some(a), Some(b)) => json!(a < b),
            _ => panic!("fork_rank_less needs two ranks"),
        },
        "head_wrap" => {
            // A digest that is not 32 bytes cannot be built in Rust; Swift answers nil for it, so does the type.
            let digest = hx(&input["digest"]);
            match <Digest>::try_from(digest.as_slice()) {
                Ok(d) => json!(hex(&wrap_head(u(&input["epoch"]), &d, &hx(&input["plaintext"])))),
                Err(_) => Value::Null,
            }
        }
        "head_split" => {
            let bytes = hx(&input["bytes"]);
            split_head(&bytes).map(|(h, rest)| json!({"epoch": h.epoch, "digest": hex(&h.last_op_digest), "rest": hex(rest)})).unwrap_or(Value::Null)
        }
        "distribution_id" => distribution_id_from_sender_key_message(&hx(&input["skm"])).map(|d| json!(hex(&d))).unwrap_or(Value::Null),
        "group_body_decode" => decode_group_body(&hx(&input["payload"])).map(|(g, r)| json!({"group_id": hex(&g), "rest": hex(&r)})).unwrap_or(Value::Null),
        "group_body_encode" => json!(hex(&encode_group_body(&arr(hx(&input["group_id"])), &hx(&input["rest"])))),
        other => panic!("unknown op {other}"),
    }
}

/// Where two values first differ, as a path (the vectors are large; the whole of them does not help to find the line).
fn first_difference(a: &Value, b: &Value, path: &str) -> Option<String> {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            for k in x.keys().chain(y.keys().filter(|k| !x.contains_key(*k))) {
                let p = format!("{path}.{k}");
                match (x.get(k), y.get(k)) {
                    (Some(l), Some(r)) => {
                        if let Some(d) = first_difference(l, r, &p) {
                            return Some(d);
                        }
                    }
                    (l, r) => return Some(format!("{p}: swift {l:?}, rust {r:?}")),
                }
            }
            None
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => x.iter().zip(y).enumerate().find_map(|(i, (l, r))| first_difference(l, r, &format!("{path}[{i}]"))),
        _ if a == b => None,
        _ => Some(format!("{path}: swift {}, rust {}", clip(a), clip(b))),
    }
}

fn clip(v: &Value) -> String {
    let s = v.to_string();
    if s.len() > 1800 {
        format!("{}... ({} bytes)", &s[..1800], s.len())
    } else {
        s
    }
}

fn load() -> Value {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/client_groups.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

#[test]
fn every_group_vector_replays() {
    let doc = load();
    let vectors = doc["vectors"].as_array().unwrap();
    assert!(vectors.len() > 250, "only {} vectors", vectors.len());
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
            failures.push(format!("{name}\n   first difference at {}", first_difference(&v["out"], &got, "").unwrap_or_else(|| "(lengths differ)".into())));
        }
    }
    assert!(failures.is_empty(), "{} of {} vectors differ:\n{}", failures.len(), vectors.len(), failures.iter().take(12).cloned().collect::<Vec<_>>().join("\n"));
    assert_eq!(seen_known, KNOWN_DIVERGENCES.len(), "a KNOWN_DIVERGENCES entry no longer differs: remove it");
}

#[test]
fn vector_names_are_unique_and_every_op_is_covered() {
    let doc = load();
    let vectors = doc["vectors"].as_array().unwrap();
    let names: BTreeSet<&str> = vectors.iter().map(|v| v["name"].as_str().unwrap()).collect();
    assert_eq!(names.len(), vectors.len());
    let ops: BTreeSet<&str> = vectors.iter().map(|v| v["op"].as_str().unwrap()).collect();
    for op in [
        "constants", "op_encode", "op_encode_big", "op_decode", "op_verify", "op_signed_message", "member_root", "bootstrap_encode", "bootstrap_decode",
        "bootstrap_decode_verify", "bootstrap_signed_message", "create_from_create", "walk", "receive_bootstrap", "receive_create", "collides",
        "skdm_gate", "group_message_gate", "distribution_id", "group_body_decode", "group_body_encode", "seniority", "authorised_in", "fork_rank",
        "fork_rank_less", "head_wrap", "head_split",
    ] {
        assert!(ops.contains(op), "no vector for {op}");
    }
}

// ───── what Swift has no pure function for: tested here against the Swift code it transcribes ─────

struct TestSigner {
    kp: IdentityKeyPair,
}
impl TestSigner {
    fn new() -> Self {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        Self { kp: IdentityKeyPair::generate(&mut rng) }
    }
}
impl GroupSigner for TestSigner {
    fn identity_public(&self) -> PeerId {
        arr(self.kp.public_key().serialize().to_vec())
    }
    fn sign_identity_v2(&self, tag: &[u8], payload: &[u8]) -> Option<Signature> {
        let mut m = (tag.len() as u16).to_be_bytes().to_vec();
        m.extend_from_slice(tag);
        m.extend_from_slice(payload);
        let mut rng = rand::rngs::OsRng.unwrap_err();
        self.kp.private_key().calculate_signature(&m, &mut rng).ok()?.to_vec().try_into().ok()
    }
}

fn pid(n: u8) -> PeerId {
    let mut p = [n; 33];
    p[0] = 5;
    p
}

#[test]
fn a_signer_makes_ops_and_bootstraps_that_verify_and_apply() {
    let alice = TestSigner::new();
    let bob = TestSigner::new();
    let (a, b) = (alice.identity_public(), bob.identity_public());
    let gid = [9u8; 16];
    let kind = create_kind(&a, "team", &[(b, "Bob".into())]);
    let create = GroupOp::sign(&alice, gid, 0, ZERO_PARENT_DIGEST, a, 1_700_000_000_000, member_set_root(&[]), kind).unwrap();
    assert!(create.verify_signature());
    let mut g = ChatGroup::create_from_create(&create, &create.encoded().unwrap(), f64::MAX).unwrap();
    assert!(g.pending_invitation);
    let rename = GroupOp::sign(&alice, gid, 1, g.last_op_digest, a, 1_700_000_001_000, g.member_set_root(), GroupOpKind::Rename { new_name: "renamed".into() }).unwrap();
    assert_eq!(g.apply(&rename), ApplyOutcome::Applied { epoch: 1 });
    assert_eq!(g.display_name, "renamed");
    // Bob cannot rename.
    let by_bob = GroupOp::sign(&bob, gid, 2, g.last_op_digest, b, 1, g.member_set_root(), GroupOpKind::Rename { new_name: "x".into() }).unwrap();
    assert_eq!(g.apply(&by_bob), ApplyOutcome::RejectedAuthorization);
    // A bootstrap of the state is accepted by evaluate_incoming_bootstrap and adopts the same epoch and digest.
    let boot = GroupBootstrap::sign(&alice, &g, a, 1_700_000_002_000).unwrap();
    assert!(boot.verify_signature() && boot.verify_member_set_root());
    let body = encode_group_body(&gid, &boot.encoded().unwrap());
    let adopted = evaluate_incoming_bootstrap(&body, &a, &b, &|p| *p == a, &|_| false, f64::MAX).unwrap();
    assert_eq!((adopted.current_epoch, adopted.last_op_digest, adopted.pending_invitation), (1, g.last_op_digest, true));
    assert_eq!(evaluate_incoming_bootstrap(&body, &a, &b, &|_| false, &|_| false, f64::MAX).unwrap_err(), BootstrapDrop::OperatorNotContact);
    // The signature binds the domain: an op signature is no bootstrap signature.
    let mut wrong = boot.clone();
    wrong.signature = rename.signature;
    assert!(!wrong.verify_signature());
}

#[test]
fn the_decisions_of_the_chat_store_that_swift_cannot_run_alone() {
    let (a, b, c, d) = (pid(1), pid(2), pid(3), pid(4));
    let contacts = |p: &PeerId| *p != d;
    // createGroup: ChatStoreGroups.swift:77-91, in check order.
    assert_eq!(validate_create_group("  Team \u{00A0}\n", &[b, c], &contacts), Ok("Team".to_string()));
    assert_eq!(validate_create_group(" \t ", &[b], &contacts), Err(CreateRefusal::EmptyName));
    assert_eq!(validate_create_group("x", &[b, d], &contacts), Err(CreateRefusal::NotAContact));
    assert_eq!(validate_create_group("x", &[b, b], &contacts), Err(CreateRefusal::DuplicateInvitee));
    let many: Vec<PeerId> = (0..50u8).map(|i| pid(100 + i)).collect();
    assert_eq!(validate_create_group("x", &many[..49], &|_| true), Ok("x".into()));
    assert_eq!(validate_create_group("x", &many, &|_| true), Err(CreateRefusal::TooManyMembers));
    // A creator group: a is admin, b member.
    let op = GroupOp {
        group_id: [1; 16],
        epoch: 0,
        parent_digest: ZERO_PARENT_DIGEST,
        operator_identity: a,
        timestamp_millis: 5000,
        prior_member_set_root: member_set_root(&[]),
        kind: create_kind(&a, "g", &[(b, "B".into())]),
        signature: [0; 64],
        version: 2,
        pq: None,
    };
    let mut g = ChatGroup::create_from_create(&op, &[1, 2, 3], f64::MAX).unwrap();
    g.pending_invitation = false;
    assert_eq!(g.created_at, 5.0);
    // The creator enrols: own chain, member active, recipients are the others.
    assert_eq!(g.enrol_own_chain(&a, [7; 16]), Some(vec![b]));
    assert_eq!(g.enrol_own_chain(&a, [8; 16]), None);
    assert!(g.can_send(&a) && !g.can_send(&c));
    assert_eq!(g.members[0].status, MemberStatus::Active);
    assert_eq!(g.skdm_needed(&a), vec![b]);
    g.my_skdm_recipients.insert(b);
    assert!(g.skdm_needed(&a).is_empty());
    // inviteToGroup: admin, contact, room, not active already.
    assert_eq!(can_invite(&g, &a, &c, true), Ok(()));
    assert_eq!(can_invite(&g, &b, &c, true), Err(ActionRefusal::NotAdmin));
    assert_eq!(can_invite(&g, &a, &d, false), Err(ActionRefusal::NotAContact));
    assert_eq!(can_invite(&g, &a, &b, true), Err(ActionRefusal::AlreadyMember));
    assert_eq!(can_act_on_member(&g, &a, &b, MemberAction::Remove), Ok(()));
    assert_eq!(can_act_on_member(&g, &a, &c, MemberAction::Remove), Err(ActionRefusal::TargetNotInGroup));
    assert_eq!(can_rename(&g, &a, "  g  "), Err(ActionRefusal::SameName));
    assert_eq!(can_rename(&g, &a, "  h  "), Ok("h".into()));
    assert_eq!(can_rename(&g, &b, "h"), Err(ActionRefusal::NotAdmin));
    assert_eq!(can_rename(&g, &a, "   "), Err(ActionRefusal::EmptyName));
    // Rotation: 256 messages or 7 days.
    g.last_rotated_at = 1000.0;
    assert!(!g.should_rotate_before_send(1000.0 + ROTATION_TIME_THRESHOLD_SECS - 1.0));
    assert!(g.should_rotate_before_send(1000.0 + ROTATION_TIME_THRESHOLD_SECS));
    g.sent_since_rotation = 255;
    assert!(!g.should_rotate_before_send(1000.0));
    g.sent_since_rotation = 256;
    assert!(g.should_rotate_before_send(1000.0));
    // Own rotation resets the counters and lists whom to tell.
    assert_eq!(g.record_own_rotation(&a, [9; 16], 2000.0, 1), vec![b]);
    assert_eq!((g.sent_since_rotation, g.last_rotated_at, g.my_current_distribution_id), (0, 2000.0, Some([9; 16])));
    assert!(g.my_skdm_recipients.is_empty() && g.can_rotate_own_chain(&a) && !g.can_rotate_own_chain(&c));
    // Accept and decline: an invitation only, the local user not removed.
    let mut inv = ChatGroup::create_from_create(&op, &[1, 2, 3], f64::MAX).unwrap();
    assert!(can_accept_invitation(&inv, &b) && !can_accept_invitation(&inv, &c) && can_decline_invitation(&inv));
    assert_eq!(inv.accept_invitation(&c, [1; 16]), None);
    assert_eq!(inv.accept_invitation(&b, [1; 16]), Some(vec![a]));
    assert!(!inv.pending_invitation && !can_accept_invitation(&inv, &b) && !can_decline_invitation(&inv));
    assert_eq!(inv.role_of(&a), Some(GroupRole::Admin));
    // A SKDM from another device of b: our chain goes to that device once.
    assert_eq!(inv.note_chain_sent_to_device(&b, 2), Some([1; 16]));
    assert_eq!(inv.note_chain_sent_to_device(&b, 2), None);
    assert_eq!(inv.note_chain_sent_to_device(&b, 3), Some([1; 16]));
    // Post mutation plan: removed self clears (and stops), a removal elsewhere asks for a rotation, new members warn.
    let mut sx = ApplySideEffects::new(Some(a), 1);
    sx.new_active_members.insert(c);
    sx.new_active_members.insert(d);
    let mut g2 = g.clone();
    let plan = g2.post_mutation_plan(&sx, &a, 3000.0, [4; 16], &|p| *p == c);
    assert_eq!(plan.warn_unverified, vec![d]);
    assert!(!plan.rotate_own_chain);
    let mut sx = ApplySideEffects::new(Some(a), 1);
    sx.request_self_rotation = true;
    assert!(g2.post_mutation_plan(&sx, &a, 3000.0, [4; 16], &|_| true).rotate_own_chain);
    let mut sx = ApplySideEffects::new(Some(a), 1);
    sx.request_self_chain_clear = true;
    g2.members[0].status = MemberStatus::Removed;
    let plan = g2.post_mutation_plan(&sx, &a, 3000.0, [4; 16], &|_| true);
    assert_eq!(plan, PostMutationPlan::default());
    assert_eq!((g2.my_current_distribution_id, g2.sent_since_rotation), (None, 0));
    // SKDM install flips a pending member.
    let mut gs = vec![g.clone()];
    gs[0].members[1].status = MemberStatus::PendingSkdm;
    assert_eq!(install_incoming_skdm(&mut gs, 0, &b, 1, [5; 16]), Ok(()));
    assert_eq!(gs[0].members[1].status, MemberStatus::Active);
    assert_eq!(gs[0].current_dist_id(&b, 1), Some([5; 16]));
}

/// A Create and a bootstrap whose operator chose a timestamp beyond any real clock end at the receiver's clock, for
/// `created_at` and for `last_rotated_at`, and a past stamp is kept.
#[test]
fn hostile_group_timestamps_are_clamped_to_the_local_clock() {
    let alice = TestSigner::new();
    let bob = TestSigner::new();
    let (a, b) = (alice.identity_public(), bob.identity_public());
    let gid = [9u8; 16];
    let now = 1_700_000_100.5;
    for stamp in [u64::MAX, 1u64 << 63, (1u64 << 63) - 1, 4_000_000_000_000_000] {
        let kind = create_kind(&a, "team", &[(b, "Bob".into())]);
        let create = GroupOp::sign(&alice, gid, 0, ZERO_PARENT_DIGEST, a, stamp, member_set_root(&[]), kind).unwrap();
        let g = ChatGroup::create_from_create(&create, &create.encoded().unwrap(), now).unwrap();
        assert_eq!((g.created_at, g.last_rotated_at), (now, now), "create {stamp}");
        let boot = GroupBootstrap::sign(&alice, &g, a, stamp).unwrap();
        let adopted = boot.into_chat_group(&b, now).unwrap();
        assert_eq!((adopted.created_at, adopted.last_rotated_at), (now, now), "bootstrap {stamp}");
    }
    let kind = create_kind(&a, "team", &[(b, "Bob".into())]);
    let create = GroupOp::sign(&alice, gid, 0, ZERO_PARENT_DIGEST, a, 1_600_000_000_250, member_set_root(&[]), kind).unwrap();
    let g = ChatGroup::create_from_create(&create, &create.encoded().unwrap(), now).unwrap();
    assert_eq!((g.created_at, g.last_rotated_at), (1_600_000_000.25, 1_600_000_000.25));
    let zero = GroupOp::sign(&alice, gid, 0, ZERO_PARENT_DIGEST, a, 0, member_set_root(&[]), create_kind(&a, "team", &[(b, "Bob".into())])).unwrap();
    assert_eq!(ChatGroup::create_from_create(&zero, &zero.encoded().unwrap(), now).unwrap().created_at, 0.0);
}
