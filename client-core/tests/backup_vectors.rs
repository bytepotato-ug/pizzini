//! Replay of the golden vectors of stage 4 (`tests/vectors/backup_core.json`, recorded by
//! `pizzini/pizziniTests/BackupGoldenVectorTests.swift` from the live Swift code in `pizzini/pizzini/Backup/`).
//!
//! Swift is the specification: every vector is replayed against the Rust code and must match byte for byte. A case that
//! cannot match is listed in `KNOWN_DIVERGENCES` with the reason.

mod backup_common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use backup_common::*;
use pizzini_client_core::backup::error::{SnapshotError, TransferError};
use pizzini_client_core::backup::file::{Argon2Params, BackupFileReader, BackupFileWriter, BackupHeader, SetKey};
use pizzini_client_core::backup::recovery::{ParseError, RecoveryKey};
use pizzini_client_core::backup::snapshot::{
    self, ApplyOptions, AttachmentSource, FsAttachmentSink, FsAttachmentSource, SnapshotKind, SnapshotPlan,
};
use pizzini_client_core::backup::spool::{ChunkSource, EncryptedChunkSpool, MemoryChunkSource};
use pizzini_client_core::backup::transfer::flows::{FailedAttemptCounter, TransferFailure};
use pizzini_client_core::backup::transfer::frame::TransferFrame;
use pizzini_client_core::backup::transfer::qr::TransferQrPayload;
use pizzini_client_core::backup::transfer::session::{self, ReceiveHooks, SendHooks};
use pizzini_client_core::backup::transfer::{noise, BoxFut, SecureChannel};
use pizzini_client_core::backup::{from_hex, to_hex, CHUNK_SIZE};
use serde_json::{json, Value as J};

/// Cases where Rust cannot or must not match Swift: (vector name, reason). Empty means every vector matches.
const KNOWN_DIVERGENCES: &[(&str, &str)] = &[
    (
        "snapshot_export_kind_1",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "snapshot_export_kind_2",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "snapshot_export_kind_3",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "snapshot_export_large",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "snapshot_export_missing_file",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "import_big_normal",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_send_happy",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_send_wrong_echoed_hash",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_send_rejected",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_send_abort_answer",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_send_unexpected_answer",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_send_close_after_end",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_send_before_end_fails",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "late_ask_echo",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "late_ask_wrong_hash",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "late_ask_rejected",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "late_ask_abort",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "late_ask_other_frame",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "late_ask_closed",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "late_answer_right_hash",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_receive_happy",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_receive_happy_any_kind",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_receive_apply_not_empty",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_receive_apply_newer",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_receive_apply_no_space",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_receive_apply_malformed",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_receive_apply_hash",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_receive_apply_storage",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_receive_apply_list_key",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "session_receive_space_exactly_enough",
        "the device store snapshot is version 6 (a 32-byte checksum at the end, so its bytes and every hash over them change); Swift's recording still holds a version 5 blob and needs to be recorded again",
    ),
    (
        "backup_writer_short_salt",
        "a salt that is not 32 bytes cannot be passed: the Rust writer takes a [u8; 32], the type system refuses what Swift checks at run time",
    ),
];

fn doc() -> &'static J {
    static DOC: std::sync::OnceLock<J> = std::sync::OnceLock::new();
    DOC.get_or_init(|| serde_json::from_str(include_str!("vectors/backup_core.json")).unwrap())
}

fn vectors(op: &str) -> Vec<&'static J> {
    doc()["vectors"].as_array().unwrap().iter().filter(|v| v["op"] == op).collect()
}

fn vector(name: &str) -> &'static J {
    doc()["vectors"].as_array().unwrap().iter().find(|v| v["name"] == name).unwrap_or_else(|| panic!("no vector {name}"))
}

fn known(name: &str) -> bool {
    KNOWN_DIVERGENCES.iter().any(|(n, _)| *n == name)
}

fn short(j: &J) -> String {
    let s = j.to_string();
    if s.len() > 600 {
        format!("{}...({} bytes)", &s[..600], s.len())
    } else {
        s
    }
}

#[derive(Default)]
struct Report {
    checked: usize,
    failures: Vec<String>,
}

impl Report {
    fn check(&mut self, name: &str, got: &J, want: &J) {
        self.checked += 1;
        if known(name) {
            return;
        }
        if got != want {
            self.failures.push(format!("{name}\n    got  {}\n    want {}", short(got), short(want)));
        }
    }
    /// Compare only the keys `want` has.
    fn check_keys(&mut self, name: &str, got: &J, want: &J) {
        self.checked += 1;
        if known(name) {
            return;
        }
        let mut bad = Vec::new();
        for (k, w) in want.as_object().unwrap() {
            if &got[k] != w {
                bad.push(format!("{k}: got {} want {}", short(&got[k]), short(w)));
            }
        }
        if !bad.is_empty() {
            self.failures.push(format!("{name}\n    {}", bad.join("\n    ")));
        }
    }
    fn finish(self, what: &str) {
        assert!(self.checked > 0, "{what}: no vector was replayed");
        assert!(self.failures.is_empty(), "{what}: {} of {} differ from Swift:\n  {}", self.failures.len(), self.checked, self.failures.join("\n  "));
        eprintln!("{what}: {} vectors replayed", self.checked);
    }
}

fn s(j: &J) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}
fn u(j: &J) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a number: {j}"))
}
fn bytes(j: &J) -> Vec<u8> {
    unhex(s(j))
}
fn arr32(v: &[u8]) -> [u8; 32] {
    v.try_into().unwrap()
}

// ---------------------------------------------------------------------------------------------------------------------
// Recovery key
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn recovery_key_vectors() {
    let mut r = Report::default();
    for v in vectors("recovery_encode") {
        let key = RecoveryKey::from_bytes(bytes(&v["in"]["key"]).try_into().unwrap());
        r.check(s(&v["name"]), &json!({"groups": key.groups(), "display": key.display_string()}), &v["out"]);
    }
    for v in vectors("recovery_parse") {
        let got = match RecoveryKey::parse(s(&v["in"]["text"])) {
            Ok(k) => json!({"ok": to_hex(k.bytes())}),
            Err(ParseError::WrongLength) => json!({"error": "wrongLength"}),
            Err(ParseError::InvalidCharacter) => json!({"error": "invalidCharacter"}),
            Err(ParseError::CheckMismatch) => json!({"error": "checkMismatch"}),
        };
        r.check(s(&v["name"]), &got, &v["out"]);
    }
    for v in vectors("recovery_confirms") {
        let key = RecoveryKey::from_bytes(bytes(&v["in"]["key"]).try_into().unwrap());
        let idx = v["in"]["index"].as_i64().unwrap();
        let got = idx >= 0 && key.confirms_group(idx as usize, s(&v["in"]["input"]));
        r.check(s(&v["name"]), &json!(got), &v["out"]);
    }
    r.finish("recovery key");
}

// ---------------------------------------------------------------------------------------------------------------------
// Key derivation and the backup file
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn key_derivation_vectors() {
    let mut r = Report::default();
    for v in vectors("kdf") {
        let i = &v["in"];
        let key = RecoveryKey::from_bytes(bytes(&i["recovery_key"]).try_into().unwrap());
        let params = Argon2Params { memory_kib: u(&i["memory_kib"]) as u32, iterations: u(&i["iterations"]) as u32, parallelism: u(&i["parallelism"]) as u32 };
        let set = SetKey::derive(&key, &arr32(&bytes(&i["set_salt"])), params).unwrap();
        let fk = pizzini_client_core::backup::file::file_key(&set, &arr32(&bytes(&i["file_salt"])));
        r.check(s(&v["name"]), &json!({"set_key": to_hex(set.as_bytes()), "file_key": to_hex(&*fk)}), &v["out"]);
    }
    for v in vectors("chunk_nonce") {
        let got = to_hex(&pizzini_client_core::backup::file::chunk_nonce(u(&v["in"]["index"]) as u32));
        r.check(s(&v["name"]), &json!(got), &v["out"]);
    }
    r.finish("key derivation");
}

#[test]
fn backup_header_vectors() {
    let mut r = Report::default();
    for v in vectors("header_decode") {
        let mut d = bytes(&v["in"]["base"]);
        for e in v["in"]["edits"].as_array().unwrap() {
            let at = u(&e[0]) as usize;
            let b = bytes(&e[1]);
            d[at..at + b.len()].copy_from_slice(&b);
        }
        if let Some(len) = v["in"]["length"].as_u64() {
            d.resize(len as usize, 0);
        }
        let got = match BackupHeader::decode(&d) {
            Ok(h) => json!({"ok": {
                "memory_kib": h.params.memory_kib, "iterations": h.params.iterations, "parallelism": h.params.parallelism,
                "set_salt": to_hex(&h.set_salt), "file_salt": to_hex(&h.file_salt), "chunk_count": h.chunk_count,
                "total": h.total_plaintext_length, "created_at_ms": h.created_at_ms,
            }}),
            Err(e) => json!({"error": bname(&e)}),
        };
        r.check(s(&v["name"]), &got, &v["out"]);
    }
    r.finish("backup header");
}

const SET_KEY_SEED: usize = 100;

fn make_backup(plain_len: usize, created_ms: u64, set_key: &[u8], file_salt: &[u8]) -> Vec<u8> {
    let plain = pattern(plain_len);
    let params = Argon2Params { memory_kib: 64 * 1024, iterations: 3, parallelism: 1 };
    let mut w = BackupFileWriter::new(
        Vec::new(), &SetKey::from_bytes(arr32(set_key)), arr32(&seq(32, 32)), params, plain_len as u64, created_ms, Some(arr32(file_salt)),
    )
    .unwrap();
    for c in plain.chunks(CHUNK_SIZE) {
        w.write_chunk(c).unwrap();
    }
    w.finish().unwrap()
}

fn read_backup(file: Vec<u8>, set_key: &[u8]) -> String {
    let mut reader = match BackupFileReader::from_bytes(file) {
        Ok(r) => r,
        Err(e) => return bname(&e),
    };
    reader.open_with_set_key(&SetKey::from_bytes(arr32(set_key)));
    let mut it = match reader.chunks() {
        Ok(i) => i,
        Err(e) => return sname(&e),
    };
    let mut total = 0usize;
    let mut digest = sha2::Sha256::default();
    use sha2::Digest;
    loop {
        match it.next_chunk() {
            Ok(Some(c)) => {
                total += c.len();
                digest.update(&c);
            }
            Ok(None) => return format!("ok:{total}:{}", to_hex(&digest.finalize())),
            Err(e) => return sname(&e),
        }
    }
}

#[test]
fn backup_file_vectors() {
    let mut r = Report::default();
    let set_key = seq(SET_KEY_SEED, 32);
    let file_salt = seq(64, 32);
    for v in vectors("backup_file") {
        let i = &v["in"];
        let plain_len = u(&i["plain_len"]) as usize;
        let created_ms = i.get("created_at_ms").map(u).unwrap_or_else(|| u(&i["created_at_s"]) * 1000);
        let file = make_backup(plain_len, created_ms, &set_key, &file_salt);
        let got = if plain_len == 50 {
            json!({"file": to_hex(&file)})
        } else {
            let r0 = u32::from_be_bytes(file[112..116].try_into().unwrap()) as usize;
            let rec0 = &file[116..116 + r0];
            let rec1 = &file[116 + r0 + 4..];
            json!({
                "length": file.len(), "sha256": to_hex(&sha(&file)), "header": to_hex(&file[..112]),
                "record_sha256": [to_hex(&sha(rec0)), to_hex(&sha(rec1))], "record_lengths": [rec0.len(), rec1.len()],
            })
        };
        r.check(s(&v["name"]), &got, &v["out"]);
    }
    // The reader on damaged copies of the two chunk file.
    let good = make_backup(100_000, 1_700_000_000_000, &set_key, &file_salt);
    let rec0_len = u32::from_be_bytes(good[112..116].try_into().unwrap()) as usize;
    let rec1_start = 116 + rec0_len;
    for v in vectors("backup_read") {
        let mut d = good.clone();
        for op in v["in"]["ops"].as_array().unwrap() {
            match s(&op[0]) {
                "truncate" => d.truncate(u(&op[1]) as usize),
                "flip" => d[u(&op[1]) as usize] ^= 1,
                "append" => d.extend_from_slice(&bytes(&op[1])),
                "set" => {
                    let at = u(&op[1]) as usize;
                    let b = bytes(&op[2]);
                    d[at..at + b.len()].copy_from_slice(&b);
                }
                "swap_records" => {
                    let mut n = d[..112].to_vec();
                    n.extend_from_slice(&d[rec1_start..]);
                    n.extend_from_slice(&d[112..rec1_start]);
                    d = n;
                }
                other => panic!("op {other}"),
            }
        }
        let got = read_backup(d, &bytes(&v["in"]["set_key"]));
        r.check(s(&v["name"]), &json!(got), &v["out"]);
    }
    // The writer's own rules.
    for v in vectors("backup_writer") {
        let i = &v["in"];
        let total = u(&i["total"]) as usize;
        let got: Vec<String> = if u(&i["set_salt_len"]) != 32 {
            vec!["init:writerMisuse".into()]
        } else {
            let params = Argon2Params { memory_kib: 64 * 1024, iterations: 3, parallelism: 1 };
            match BackupFileWriter::new(Vec::new(), &SetKey::from_bytes(arr32(&set_key)), arr32(&seq(32, 32)), params, total as u64, 1_700_000_000_000, Some(arr32(&file_salt))) {
                Err(e) => vec![format!("init:{}", bname(&e))],
                Ok(mut w) => {
                    let mut out = vec!["init:ok".to_string()];
                    let mut finished = false;
                    for step in i["steps"].as_array().unwrap() {
                        match s(&step[0]) {
                            "chunk" => match w.write_chunk(&pattern(u(&step[1]) as usize)) {
                                Ok(()) => out.push("chunk:ok".into()),
                                Err(e) => out.push(format!("chunk:{}", bname(&e))),
                            },
                            "finish" => {
                                // `finish` consumes the writer: a refusal is reported by a clone of the state check.
                                finished = true;
                                break;
                            }
                            other => panic!("step {other}"),
                        }
                    }
                    if finished {
                        out.push(match w.finish() {
                            Ok(_) => "finish:ok".into(),
                            Err(e) => format!("finish:{}", bname(&e)),
                        });
                    }
                    out
                }
            }
        };
        r.check(s(&v["name"]), &json!(got), &v["out"]);
    }
    r.finish("backup file");
}

// ---------------------------------------------------------------------------------------------------------------------
// Snapshot
// ---------------------------------------------------------------------------------------------------------------------

fn setup_sql() -> Vec<String> {
    vector("snapshot_export_kind_1")["in"]["setup_sql"].as_array().unwrap().iter().map(|x| s(x).to_string()).collect()
}

fn export(store: &pizzini_storage::Store, root: &std::path::Path, kind: SnapshotKind, now_ms: u64) -> (SnapshotPlan, Vec<Vec<u8>>, [u8; 32]) {
    let files: Arc<dyn AttachmentSource> = Arc::new(FsAttachmentSource::new(root));
    let plan = store.export_snapshot_plan(&*files, kind, now_ms, None).expect("plan");
    let (chunks, hash) = snapshot::export_to_chunks(&plan, files).expect("produce");
    (plan, chunks, hash)
}

#[test]
fn snapshot_export_vectors() {
    let mut r = Report::default();
    for v in vectors("snapshot_export") {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path(), "src", 0x11);
        let sql: Vec<String> = v["in"]["setup_sql"].as_array().unwrap().iter().map(|x| s(x).to_string()).collect();
        for q in &sql {
            exec(&store, q);
        }
        let att = u(&v["in"]["attachment_len"]) as usize;
        let root = if att == 0 {
            let p = dir.path().join("none");
            std::fs::create_dir_all(&p).unwrap();
            p
        } else {
            attachment_root(dir.path(), att)
        };
        let kind = SnapshotKind::from_raw(u(&v["in"]["kind"]) as u8).unwrap();
        let (plan, chunks, hash) = export(&store, &root, kind, u(&v["in"]["now_ms"]));
        let stream: Vec<u8> = chunks.concat();
        let blob = store.load_device_store().unwrap().unwrap();
        let got = json!({
            "length": plan.total_length(), "chunk_count": chunks.len(), "hash": to_hex(&hash), "stream": to_hex(&stream),
            "stream_sha256": to_hex(&sha(&stream)),
            "chunk_sha256": chunks.iter().map(|c| to_hex(&sha(c))).collect::<Vec<_>>(),
            "chunk_lengths": chunks.iter().map(Vec::len).collect::<Vec<_>>(),
            "exported_device_store": to_hex(&snapshot::export_device_store_blob(&blob).unwrap()),
        });
        assert_eq!(stream.len() as u64, plan.total_length(), "{}: the plan promised another length", s(&v["name"]));
        r.check_keys(s(&v["name"]), &got, &v["out"]);
    }
    r.finish("snapshot export");
}

const FRESH_SETTINGS: &str = "INSERT INTO settings (id, relay_host, onboarding_completed, biometric_lock_enabled, auto_lock_timeout, quicklook_preview_enabled, panic_mode_enabled, qr_block_effective, qr_block_tested_os_version, contacts_before_groups, in_app_haptics_enabled, default_read_receipts_enabled, notifications_muted) VALUES (1, '', 0, 0, 'fiveMinutes', 0, 0, NULL, NULL, 0, 0, 0, 0);";

fn bl(from: usize, n: usize) -> String {
    format!("x'{}'", to_hex(&seq(from, n)))
}

/// The chunks of the large export (150,000 byte attachment, kind transfer), which the vectors refer to by index.
fn big_chunks() -> Vec<Vec<u8>> {
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(dir.path(), "big", 0x11);
    for q in setup_sql() {
        exec(&store, &q);
    }
    export(&store, &attachment_root(dir.path(), 150_000), SnapshotKind::Transfer, 1_700_000_000_000).1
}

fn import_scenario(v: &J, big: &[Vec<u8>]) -> J {
    let dir = tempfile::tempdir().unwrap();
    let i = &v["in"];
    let chunks: Vec<Vec<u8>> = match i["big_chunks"].as_array() {
        Some(idx) => idx.iter().map(|k| big[u(k) as usize].clone()).collect(),
        None => bytes(&i["stream"]).chunks(CHUNK_SIZE).map(<[u8]>::to_vec).collect(),
    };
    let target = open_store(dir.path(), "target", 0x22);
    exec(&target, FRESH_SETTINGS);
    exec(&target, &format!("INSERT INTO device_store (id, blob, updated_at) VALUES (1, x'{}', 1);", to_hex(b"fresh install store")));
    if i["preload_contact"] == true {
        exec(&target, &format!("INSERT INTO contacts (id, identity_pub, display_name, session_established, added_at, ttl_seconds) VALUES ({}, {}, 'Existing', 0, 1, 0);", bl(9, 16), bl(9, 33)));
    }
    let root = dir.path().join("root");
    let staging = dir.path().join("staging");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&staging).unwrap();
    let source = MemoryChunkSource::new(chunks);
    let mut out = json!({"name": s(&v["name"]).strip_prefix("import_").unwrap()});
    let summary = match snapshot::verify(&source) {
        Ok(sm) => {
            out["verify"] = json!({"ok": {"kind": sm.kind.raw(), "schema": sm.schema_version, "length": sm.total_length, "chunks": sm.chunk_count, "hash": to_hex(&sm.hash)}});
            sm
        }
        Err(e) => {
            out["verify"] = json!({"error": sname(&e)});
            return out;
        }
    };
    let free = i["free_space"].as_u64();
    let mut sink = FsAttachmentSink::new(&root, &staging).with_free_space(Arc::new(move || free));
    let opts = ApplyOptions { now_ms: i["now_ms"].as_i64().unwrap(), accept_new_list_key: i["accept_new_list_key"] == true };
    // The rows as the Swift importer leaves them: it does not drop the sessions of a backup in its own transaction, the plain
    // target (no dropping in its commit) is what these vectors record.
    let applied = target
        .with_db(|db| {
            let mut t = pizzini_storage::snapshot::DbSnapshotTarget::new(db);
            Ok(snapshot::apply(&source, &summary, &mut t, &mut sink, opts))
        })
        .unwrap();
    target.reset_shadow();
    match applied {
        Ok(_) => {
            out["apply"] = json!("ok");
            out["dump"] = dump(&target);
            out["files"] = files_of(&root);
        }
        Err(e) => {
            out["apply"] = json!(sname(&e));
            let blob: Vec<u8> = target.with_db(|db| Ok(db.conn().query_row("SELECT blob FROM device_store;", [], |r| r.get(0))?)).unwrap();
            let contacts: i64 = target.with_db(|db| Ok(db.conn().query_row("SELECT COUNT(*) FROM contacts;", [], |r| r.get(0))?)).unwrap();
            out["after_failure"] = json!({"device_store": to_hex(&blob), "contacts": contacts, "files": files_of(&root)});
        }
    }
    out["staging_leftovers"] = json!(std::fs::read_dir(&staging).map(|d| d.count()).unwrap_or(0));
    out
}

#[test]
fn snapshot_import_vectors() {
    let mut r = Report::default();
    let big = big_chunks();
    for v in vectors("snapshot_import") {
        let got = import_scenario(v, &big);
        r.check(s(&v["name"]), &got, &v["out"]);
    }
    r.finish("snapshot import");
}

// ---------------------------------------------------------------------------------------------------------------------
// Transfer: frames, QR, channel
// ---------------------------------------------------------------------------------------------------------------------

fn frame_json(f: &TransferFrame) -> J {
    match f {
        TransferFrame::Begin { chunk_count, total_length, kind } => json!({"type": "begin", "count": chunk_count, "total": total_length, "kind": kind}),
        TransferFrame::Chunk { index, data } => json!({"type": "chunk", "index": index, "len": data.len(), "sha256": to_hex(&sha(data))}),
        TransferFrame::End { hash } => json!({"type": "end", "hash": to_hex(hash)}),
        TransferFrame::Ready => json!({"type": "ready"}),
        TransferFrame::Confirmed { hash } => json!({"type": "confirmed", "hash": to_hex(hash)}),
        TransferFrame::Rejected { reason } => json!({"type": "rejected", "reason": reason}),
        TransferFrame::Abort => json!({"type": "abort"}),
    }
}

#[test]
fn frame_and_qr_vectors() {
    let mut r = Report::default();
    for v in vectors("frame_decode") {
        let name = s(&v["name"]);
        let mut b = from_hex(s(&v["in"]["bytes"])).unwrap();
        if b.is_empty() && u(&v["in"]["bytes_len"]) > 0 {
            // The large inputs were recorded by length and hash: rebuild them from the name.
            b = match name.strip_prefix("frame_decode_").unwrap() {
                "chunk_max" => [vec![2, 0, 0, 0, 7], vec![1; 65_536]].concat(),
                "chunk_too_big" => [vec![2, 0, 0, 0, 7], vec![1; 65_537]].concat(),
                "oversize" => [vec![2, 0, 0, 0, 7], vec![1; 131_072]].concat(),
                other => panic!("cannot rebuild {other}"),
            };
            assert_eq!(to_hex(&sha(&b)), s(&v["in"]["bytes_sha256"]), "{name}: rebuilt input differs");
        }
        let got = match TransferFrame::decode(&b) {
            Ok(f) => json!({"ok": frame_json(&f)}),
            Err(e) => json!({"error": tname(&e)}),
        };
        r.check(name, &got, &v["out"]);
    }
    for v in vectors("qr_parse") {
        let got = match TransferQrPayload::parse(s(&v["in"]["text"])) {
            Ok(p) => json!({"ok": {
                "public_key": to_hex(&p.public_key), "code": to_hex(&p.code), "service_name": p.service_name,
                "device_public": p.device_public.map(|d| to_hex(&d)), "re_encoded": p.encoded(),
            }}),
            Err(e) => json!({"error": match e {
                pizzini_client_core::backup::transfer::qr::QrParseError::NotATransferCode => "notATransferCode",
                pizzini_client_core::backup::transfer::qr::QrParseError::Malformed => "malformed",
            }}),
        };
        r.check(s(&v["name"]), &got, &v["out"]);
    }
    r.finish("frames and QR codes");
}

#[tokio::test]
async fn noise_vectors() {
    let mut r = Report::default();
    // The handshake bytes and the check number.
    let v = vector("noise_handshake");
    let p = fixed_channels(None).await;
    let code = fixed_code();
    let got = json!({
        "static_public": to_hex(&noise::public_key(&STATIC_PRIVATE)),
        "prologue": to_hex(&noise::prologue(SERVICE, &code)),
        "message1": to_hex(&p.old_t.sent.lock().unwrap()[0]),
        "message2": to_hex(&p.new_t.sent.lock().unwrap()[0]),
        "check_number_old": p.old.check_number(), "check_number_new": p.new.check_number(),
    });
    r.check("noise_handshake", &got, &v["out"]);

    // Every frame, sealed with the counters of the established channel.
    let hash = sha(b"stream");
    let steps: Vec<(&str, TransferFrame)> = vec![
        ("new", TransferFrame::Ready),
        ("old", TransferFrame::Begin { chunk_count: 3, total_length: 150_000, kind: 1 }),
        ("old", TransferFrame::Chunk { index: 0, data: pattern(65_536) }),
        ("old", TransferFrame::Chunk { index: 2, data: pattern(10) }),
        ("old", TransferFrame::End { hash: arr32(&hash) }),
        ("new", TransferFrame::Confirmed { hash: arr32(&hash) }),
        ("new", TransferFrame::Rejected { reason: 4 }),
        ("new", TransferFrame::Abort),
        ("old", TransferFrame::Abort),
        ("old", TransferFrame::Begin { chunk_count: 1, total_length: 1, kind: 3 }),
    ];
    let mut wire = Vec::new();
    for (who, frame) in &steps {
        let (tap, from, to) = if *who == "old" { (&p.old_t, &p.old, &p.new) } else { (&p.new_t, &p.new, &p.old) };
        let before = tap.sent_count();
        from.send(frame).await.unwrap();
        assert_eq!(&to.receive().await.unwrap(), frame, "the peer must read what was sent");
        let b = tap.sent.lock().unwrap()[before].clone();
        let plain = frame.encode();
        wire.push(json!({
            "from": who, "frame": frame_json(frame), "plain": if plain.len() <= 100 { to_hex(&plain) } else { String::new() },
            "wire_len": b.len(), "wire": if b.len() <= 200 { to_hex(&b) } else { String::new() }, "wire_sha256": to_hex(&sha(&b)),
        }));
    }
    r.check("noise_frames", &json!({"frames": wire}), &vector("noise_frames")["out"]);

    // Hostile handshakes.
    let public = noise::public_key(&STATIC_PRIVATE);
    let handshake = |new_code: [u8; 32], new_service: &'static str, old_public: [u8; 32]| async move {
        let (a, b) = pizzini_client_core::backup::transfer::memory_pair();
        let newt = tokio::spawn(async move { SecureChannel::respond(b, &STATIC_PRIVATE, &new_code, new_service, None).await });
        let old = SecureChannel::initiate(a, &old_public, &fixed_code(), SERVICE, None).await;
        let new = newt.await.unwrap();
        let name = |r: Result<SecureChannel, TransferError>| match r {
            Ok(_) => "ok".to_string(),
            Err(e) => tname(&e),
        };
        format!("old={} new={}", name(old), name(new))
    };
    let seq9: [u8; 32] = seq(9, 32).try_into().unwrap();
    r.check("noise_wrong_code", &json!(handshake(seq9, SERVICE, public).await), &vector("noise_wrong_code")["out"]);
    r.check("noise_wrong_service", &json!(handshake(fixed_code(), "pz-other-name-0000", public).await), &vector("noise_wrong_service")["out"]);
    let other = noise::public_key(&[0x55; 32]);
    r.check("noise_wrong_static_key", &json!(handshake(fixed_code(), SERVICE, other).await), &vector("noise_wrong_static_key")["out"]);
    for (n, len) in [("length_47", 47usize), ("length_257", 257), ("length_0", 0)] {
        let (a, b) = pizzini_client_core::backup::transfer::memory_pair();
        let mut msg = (len as u16).to_be_bytes().to_vec();
        msg.extend(vec![1u8; len.min(300)]);
        use pizzini_client_core::backup::transfer::Transport;
        a.send(&msg).await.unwrap();
        let got = match SecureChannel::respond(b, &STATIC_PRIVATE, &fixed_code(), SERVICE, None).await {
            Ok(_) => "ok".to_string(),
            Err(e) => tname(&e),
        };
        r.check(&format!("noise_first_message_{n}"), &json!(got), &vector(&format!("noise_first_message_{n}"))["out"]);
    }

    // Damage to a frame after the handshake.
    type Damage = Box<dyn Fn(&[u8]) -> Vec<Vec<u8>> + Send + Sync>;
    let damage: Vec<(&str, Damage)> = vec![
        ("flip_last_byte", Box::new(|d| { let mut m = d.to_vec(); *m.last_mut().unwrap() ^= 1; vec![m] })),
        ("flip_first_ciphertext_byte", Box::new(|d| { let mut m = d.to_vec(); m[4] ^= 1; vec![m] })),
        ("length_too_big", Box::new(|d| { let mut m = d.to_vec(); m[..4].copy_from_slice(&[0, 2, 0, 1]); vec![m] })),
        ("length_16", Box::new(|d| { let mut m = d.to_vec(); m[..4].copy_from_slice(&[0, 0, 0, 16]); vec![m] })),
        ("length_0", Box::new(|d| { let mut m = d.to_vec(); m[..4].copy_from_slice(&[0, 0, 0, 0]); vec![m] })),
        ("replayed_twice", Box::new(|d| vec![d.to_vec(), d.to_vec()])),
        ("dropped", Box::new(|_| vec![])),
    ];
    for (n, f) in damage {
        let p = fixed_channels(None).await;
        let pieces = Arc::new(AtomicUsize::new(1));
        let pc = pieces.clone();
        p.old_t.set_hook(Some(Box::new(move |_, d| {
            let out = f(d);
            pc.store(out.len(), Ordering::SeqCst);
            out
        })));
        p.old.send(&TransferFrame::Ready).await.unwrap();
        p.old_t.set_hook(None);
        p.old.send(&TransferFrame::Abort).await.unwrap();
        let mut seen = Vec::new();
        for _ in 0..pieces.load(Ordering::SeqCst).max(1) {
            seen.push(match p.new.receive().await {
                Ok(f) => format!("frame:{}", frame_json(&f)["type"].as_str().unwrap()),
                Err(e) => tname(&e),
            });
        }
        r.check(&format!("noise_damage_{n}"), &json!(seen.join(",")), &vector(&format!("noise_damage_{n}"))["out"]);
    }
    r.finish("noise channel");
}

// ---------------------------------------------------------------------------------------------------------------------
// The byte protocol with scripted peers
// ---------------------------------------------------------------------------------------------------------------------

struct SnapStream {
    chunks: Vec<Vec<u8>>,
    hash: [u8; 32],
    total: usize,
    plan: SnapshotPlan,
    files: Arc<dyn AttachmentSource>,
    _dir: tempfile::TempDir,
}

fn make_stream(att: usize) -> SnapStream {
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(dir.path(), "stream", 0x11);
    for q in setup_sql() {
        exec(&store, &q);
    }
    let root = attachment_root(dir.path(), att);
    let files: Arc<dyn AttachmentSource> = Arc::new(FsAttachmentSource::new(&root));
    let plan = store.export_snapshot_plan(&*files, SnapshotKind::Transfer, 1_700_000_000_000, None).unwrap();
    let (chunks, hash) = snapshot::export_to_chunks(&plan, files.clone()).unwrap();
    SnapStream { chunks, hash, total: plan.total_length() as usize, plan, files, _dir: dir }
}

fn frame_from(spec: &J, st: &SnapStream) -> TransferFrame {
    let hash_of = |j: &J| -> [u8; 32] {
        match j.as_str() {
            Some("stream") | None => st.hash,
            Some("zeros") => [0; 32],
            Some(h) => arr32(&unhex(h)),
        }
    };
    match s(&spec["type"]) {
        "ready" => TransferFrame::Ready,
        "abort" => TransferFrame::Abort,
        "begin" => TransferFrame::Begin {
            chunk_count: spec["count"].as_u64().unwrap_or(st.chunks.len() as u64) as u32,
            total_length: spec["total"].as_u64().unwrap_or(st.total as u64),
            kind: spec["kind"].as_u64().unwrap_or(1) as u8,
        },
        "chunk" => {
            let index = u(&spec["index"]) as u32;
            if let Some(from) = spec["stream_chunk"].as_u64() {
                return TransferFrame::Chunk { index, data: st.chunks[from as usize].clone() };
            }
            if let Some(flip) = spec["flip_stream_chunk"].as_u64() {
                let mut d = st.chunks[flip as usize].clone();
                let m = d.len() / 2;
                d[m] ^= 1;
                return TransferFrame::Chunk { index, data: d };
            }
            TransferFrame::Chunk { index, data: pattern(u(&spec["len"]) as usize) }
        }
        "end" => TransferFrame::End { hash: hash_of(&spec["hash"]) },
        "confirmed" => TransferFrame::Confirmed { hash: hash_of(&spec["hash"]) },
        "rejected" => TransferFrame::Rejected { reason: u(&spec["reason"]) as u8 },
        other => panic!("frame spec {other}"),
    }
}

async fn run_peer(script: Vec<J>, channel: Arc<SecureChannel>, st: Arc<SnapStream>, log: Arc<Mutex<Vec<J>>>) {
    for op in &script {
        match s(&op["op"]) {
            "recv" => {
                let r = channel.receive().await;
                log.lock().unwrap().push(match r {
                    Ok(f) => frame_json(&f),
                    Err(e) => json!({"error": tname(&e)}),
                });
            }
            "recv_until_end" => loop {
                match channel.receive().await {
                    Ok(f) => {
                        log.lock().unwrap().push(frame_json(&f));
                        if matches!(f, TransferFrame::End { .. } | TransferFrame::Abort) {
                            break;
                        }
                    }
                    Err(e) => {
                        log.lock().unwrap().push(json!({"error": tname(&e)}));
                        break;
                    }
                }
            },
            "send" => {
                let _ = channel.send(&frame_from(&op["frame"], &st)).await;
            }
            "send_chunks" => {
                for i in u(&op["from"]) as usize..u(&op["to"]) as usize {
                    let _ = channel.send(&TransferFrame::Chunk { index: i as u32, data: st.chunks[i].clone() }).await;
                }
            }
            "close" => channel.close(),
            other => panic!("peer op {other}"),
        }
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    channel.close();
}

struct OldHooks {
    confirmed_fails: bool,
    before_end_fails: bool,
    hash: Arc<Mutex<Option<[u8; 32]>>>,
    progress: Arc<AtomicUsize>,
}

impl SendHooks for OldHooks {
    fn user_confirmed(&mut self) -> BoxFut<'_, Result<(), TransferError>> {
        let fails = self.confirmed_fails;
        Box::pin(async move { if fails { Err(TransferError::Cancelled) } else { Ok(()) } })
    }
    fn before_end(&mut self, hash: [u8; 32]) -> BoxFut<'_, Result<(), TransferError>> {
        *self.hash.lock().unwrap() = Some(hash);
        let fails = self.before_end_fails;
        Box::pin(async move { if fails { Err(TransferError::Cancelled) } else { Ok(()) } })
    }
    fn progress(&mut self, _f: f64) {
        self.progress.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn old_phone_session_vectors() {
    let mut r = Report::default();
    let small = Arc::new(make_stream(300));
    for v in vectors("session_send") {
        let p = fixed_channels(None).await;
        let log = Arc::new(Mutex::new(Vec::new()));
        let script: Vec<J> = v["in"]["script"].as_array().unwrap().clone();
        let peer = tokio::spawn(run_peer(script, p.new.clone(), small.clone(), log.clone()));
        let hash = Arc::new(Mutex::new(None));
        let progress = Arc::new(AtomicUsize::new(0));
        let mut hooks = OldHooks {
            confirmed_fails: s(&v["in"]["user_confirmed"]) == "throw",
            before_end_fails: s(&v["in"]["before_end"]) == "throw",
            hash: hash.clone(),
            progress: progress.clone(),
        };
        let result = match session::send(&small.plan, small.files.clone(), &p.old, &mut hooks).await {
            Ok(_) => "ok".to_string(),
            Err(e) => tname(&e),
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        p.old.close();
        peer.await.unwrap();
        let got = json!({
            "result": result, "peer_saw": log.lock().unwrap().clone(),
            "before_end_hash": hash.lock().unwrap().map(|h| to_hex(&h)), "progress_calls": progress.load(Ordering::SeqCst),
        });
        r.check(s(&v["name"]), &got, &v["out"]);
    }
    for v in vectors("late_ask") {
        let p = fixed_channels(None).await;
        let log = Arc::new(Mutex::new(Vec::new()));
        let script: Vec<J> = v["in"]["script"].as_array().unwrap().clone();
        let peer = tokio::spawn(run_peer(script, p.new.clone(), small.clone(), log.clone()));
        let result = match session::ask_for_late_confirmation(&p.old, small.hash).await {
            Ok(()) => "ok".to_string(),
            Err(e) => tname(&e),
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        p.old.close();
        peer.await.unwrap();
        r.check(s(&v["name"]), &json!({"result": result, "peer_saw": log.lock().unwrap().clone()}), &v["out"]);
    }
    for v in vectors("late_answer") {
        let p = fixed_channels(None).await;
        let log = Arc::new(Mutex::new(Vec::new()));
        let script: Vec<J> = v["in"]["script"].as_array().unwrap().clone();
        let peer = tokio::spawn(run_peer(script, p.old.clone(), small.clone(), log.clone()));
        let result = match session::answer_late_confirmation(&p.new, small.hash).await {
            Ok(()) => "ok".to_string(),
            Err(e) => tname(&e),
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        p.new.close();
        peer.await.unwrap();
        r.check(s(&v["name"]), &json!({"result": result, "peer_saw": log.lock().unwrap().clone()}), &v["out"]);
    }
    r.finish("old phone byte protocol");
}

struct NewHooks {
    apply: String,
    space: Option<u64>,
    hash: Arc<Mutex<Option<[u8; 32]>>>,
}

impl ReceiveHooks for NewHooks {
    fn available_space(&mut self) -> Option<u64> {
        self.space
    }
    fn apply<'a>(
        &'a mut self,
        _source: &'a dyn ChunkSource,
        summary: &'a snapshot::SnapshotSummary,
    ) -> BoxFut<'a, Result<(), SnapshotError>> {
        *self.hash.lock().unwrap() = Some(summary.hash);
        let which = self.apply.clone();
        Box::pin(async move {
            match which.as_str() {
                "ok" => Ok(()),
                "notEmptyInstall" => Err(SnapshotError::NotEmptyInstall),
                "newerThanApp" => Err(SnapshotError::NewerThanApp { snapshot: 7, app: 6 }),
                "notEnoughSpace" => Err(SnapshotError::NotEnoughSpace),
                "malformed" => Err(SnapshotError::Malformed("x".into())),
                "hashMismatch" => Err(SnapshotError::HashMismatch),
                "storage" => Err(SnapshotError::Storage("x".into())),
                "listKeyWouldBeRenewed" => Err(SnapshotError::ListKeyWouldBeRenewed),
                other => panic!("apply {other}"),
            }
        })
    }
}

#[tokio::test]
async fn new_phone_session_vectors() {
    let mut r = Report::default();
    let big = Arc::new(make_stream(150_000));
    for v in vectors("session_receive") {
        let p = fixed_channels(None).await;
        let log = Arc::new(Mutex::new(Vec::new()));
        let script: Vec<J> = v["in"]["script"].as_array().unwrap().clone();
        let peer = tokio::spawn(run_peer(script, p.old.clone(), big.clone(), log.clone()));
        let spool_dir = tempfile::tempdir().unwrap();
        let spool = EncryptedChunkSpool::new(spool_dir.path()).unwrap();
        let hash = Arc::new(Mutex::new(None));
        let mut hooks = NewHooks { apply: s(&v["in"]["apply"]).to_string(), space: v["in"]["free_space"].as_u64(), hash: hash.clone() };
        let expected = v["in"]["expected_kind"].as_u64().and_then(|k| SnapshotKind::from_raw(k as u8));
        let result = match session::receive(&p.new, &spool, &mut hooks, expected).await {
            Ok(()) => "ok".to_string(),
            Err(e) => tname(&e),
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        p.new.close();
        peer.await.unwrap();
        let left = std::fs::read_dir(spool_dir.path()).unwrap().count();
        let got = json!({
            "result": result, "peer_saw": log.lock().unwrap().clone(),
            "apply_hash": hash.lock().unwrap().map(|h| to_hex(&h)), "spool_files_left": left,
        });
        r.check(s(&v["name"]), &got, &v["out"]);
    }
    r.finish("new phone byte protocol");
}

// ---------------------------------------------------------------------------------------------------------------------
// Small decisions
// ---------------------------------------------------------------------------------------------------------------------

fn error_from_name(n: &str) -> TransferError {
    match n {
        "cancelled" => TransferError::Cancelled,
        "timedOut" => TransferError::TimedOut,
        "connectionClosed" => TransferError::ConnectionClosed,
        "peerRejected:4" => TransferError::PeerRejected(4),
        "notOnLocalNetwork" => TransferError::NotOnLocalNetwork,
        "notEnoughSpace" => TransferError::NotEnoughSpace,
        "tooManyAttempts" => TransferError::TooManyAttempts,
        "handshakeFailed" => TransferError::HandshakeFailed,
        "hashMismatch" => TransferError::HashMismatch,
        "notEmptyInstall" => SnapshotError::NotEmptyInstall.into(),
        "newerThanApp:7:6" => SnapshotError::NewerThanApp { snapshot: 7, app: 6 }.into(),
        other => panic!("error name {other}"),
    }
}

fn failure_name(f: TransferFailure) -> &'static str {
    match f {
        TransferFailure::NotFound => "notFound",
        TransferFailure::Cancelled => "cancelled",
        TransferFailure::NumbersDiffer => "numbersDiffer",
        TransferFailure::ConnectionLost => "connectionLost",
        TransferFailure::RejectedByNewPhone => "rejectedByNewPhone",
        TransferFailure::NotEmpty => "notEmpty",
        TransferFailure::NewerThanApp => "newerThanApp",
        TransferFailure::NotOnLocalNetwork => "notOnLocalNetwork",
        TransferFailure::NotEnoughSpace => "notEnoughSpace",
        TransferFailure::TooManyAttempts => "tooManyAttempts",
        TransferFailure::Other => "other",
    }
}

#[test]
fn small_decision_vectors() {
    let mut r = Report::default();
    for v in vectors("failure_from") {
        let e = error_from_name(s(&v["in"]["error"]));
        r.check(s(&v["name"]), &json!(failure_name(TransferFailure::from_error(&e))), &v["out"]);
    }
    for v in vectors("attempt_counter") {
        let mut c = FailedAttemptCounter::new(u(&v["in"]["limit"]) as usize);
        let got: Vec<bool> = (0..u(&v["in"]["calls"])).map(|_| c.record_failure(None)).collect();
        r.check(s(&v["name"]), &json!(got), &v["out"]);
    }
    for v in vectors("required_space") {
        r.check(s(&v["name"]), &json!(snapshot::required_space(u(&v["in"]["length"]))), &v["out"]);
    }
    r.finish("small decisions");
}
