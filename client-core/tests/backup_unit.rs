//! Rules of the backup code that the golden vectors do not reach: random recovery keys, a provisioning (snapshot kind 3), an
//! import that fails after the attachment files were moved, a source that changes under the export, big backups over a real file.

mod backup_common;

use std::collections::HashSet;
use std::sync::Arc;

use backup_common::*;
use pizzini_client_core::backup::error::{BackupError, SnapshotError};
use pizzini_client_core::backup::file::{random_set_salt, BackupFileReader, BackupFileWriter, SetKey, MINIMUM_PARAMS};
use pizzini_client_core::backup::recovery::{ParseError, RecoveryKey};
use pizzini_client_core::backup::snapshot::{
    self, ApplyOptions, AttachmentSource, FsAttachmentSink, FsAttachmentSource, Override, Provisioning, SnapshotKind, SnapshotSummary,
    SnapshotTarget, Value,
};
use pizzini_client_core::backup::spool::MemoryChunkSource;
use pizzini_storage::snapshot::DbSnapshotTarget;
use pizzini_storage::Store;

fn fixed_sql() -> Vec<String> {
    let doc: serde_json::Value = serde_json::from_str(include_str!("vectors/backup_core.json")).unwrap();
    let v = doc["vectors"].as_array().unwrap().iter().find(|v| v["name"] == "snapshot_export_kind_1").unwrap();
    v["in"]["setup_sql"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect()
}

fn source_store(dir: &std::path::Path) -> Store {
    let s = open_store(dir, "src", 0x11);
    for q in fixed_sql() {
        exec(&s, &q);
    }
    s
}

fn export_chunks(store: &Store, root: &std::path::Path, kind: SnapshotKind, prov: Option<&dyn Provisioning>) -> Vec<Vec<u8>> {
    let files: Arc<dyn AttachmentSource> = Arc::new(FsAttachmentSource::new(root));
    let plan = store.export_snapshot_plan(&*files, kind, 1_700_000_000_000, prov).unwrap();
    snapshot::export_to_chunks(&plan, files).unwrap().0
}

fn import(store: &Store, chunks: Vec<Vec<u8>>, dir: &std::path::Path, accept: bool) -> Result<SnapshotSummary, SnapshotError> {
    let source = MemoryChunkSource::new(chunks);
    let summary = snapshot::verify(&source)?;
    std::fs::create_dir_all(dir.join("staging")).unwrap();
    let mut sink = FsAttachmentSink::new(dir.join("attachments-out"), dir.join("staging"));
    store.import_snapshot(&source, &summary, &mut sink, ApplyOptions { now_ms: 1_700_000_100_000, accept_new_list_key: accept })
}

#[test]
fn recovery_keys_are_random_round_trip_and_never_print() {
    let mut seen = HashSet::new();
    for _ in 0..200 {
        let k = RecoveryKey::generate();
        assert!(seen.insert(*k.bytes()), "two keys were equal");
        let shown = k.display_string();
        assert_eq!(shown.split(' ').count(), 8);
        assert!(shown.split(' ').all(|g| g.len() == 4 && g.chars().all(|c| "0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(c))));
        assert_eq!(RecoveryKey::parse(&shown).unwrap().bytes(), k.bytes());
        assert_eq!(RecoveryKey::parse(&shown.to_lowercase().replace(' ', "")).unwrap().bytes(), k.bytes());
        assert!(!format!("{k:?}").contains(&shown));
    }
    // Every single character typo is caught by the check value (the letters O, I and L read as digits, so skip them).
    let k = RecoveryKey::generate();
    let shown: Vec<char> = k.display_string().replace(' ', "").chars().collect();
    let alphabet: Vec<char> = "0123456789ABCDEFGHJKMNPQRSTVWXYZ".chars().collect();
    for i in 0..shown.len() {
        for c in &alphabet {
            if *c == shown[i] {
                continue;
            }
            let mut t = shown.clone();
            t[i] = *c;
            let r = RecoveryKey::parse(&t.iter().collect::<String>());
            assert_eq!(r.err(), Some(ParseError::CheckMismatch), "a typo at {i} ({c}) was not caught");
        }
    }
    let pos = RecoveryKey::confirmation_positions(3);
    assert_eq!(pos.len(), 3);
    assert!(pos.windows(2).all(|w| w[0] < w[1]) && pos.iter().all(|p| *p < 8));
    assert_eq!(RecoveryKey::confirmation_positions(20).len(), 8);
}

#[test]
fn a_big_backup_streams_over_a_real_file_and_reads_back_on_a_second_pass() {
    let dir = tempfile::tempdir().unwrap();
    let store = source_store(dir.path());
    let root = attachment_root(dir.path(), 400_000);
    let files: Arc<dyn AttachmentSource> = Arc::new(FsAttachmentSource::new(&root));
    let plan = store.export_snapshot_plan(&*files, SnapshotKind::Backup, 1_700_000_000_000, None).unwrap();
    assert!(plan.chunk_count() >= 7);
    let recovery = RecoveryKey::generate();
    let salt = random_set_salt();
    let key = SetKey::derive(&recovery, &salt, MINIMUM_PARAMS).unwrap();
    let path = dir.path().join("big.pzbk");
    let mut w = BackupFileWriter::new(std::fs::File::create(&path).unwrap(), &key, salt, MINIMUM_PARAMS, plan.total_length(), 1, None).unwrap();
    let mut p = plan.producer(files);
    while let Some(c) = p.next_chunk().unwrap() {
        w.write_chunk(&c).unwrap();
    }
    drop(w.finish().unwrap());
    // Read with the set key the phone kept, verify, then import: two passes over the file.
    let mut r = BackupFileReader::from_path(&path).unwrap();
    r.open_with_set_key(&key);
    let summary = snapshot::verify(&r).unwrap();
    assert_eq!(summary.hash, p.hash().unwrap());
    let target = open_store(dir.path(), "target", 0x22);
    std::fs::create_dir_all(dir.path().join("staging")).unwrap();
    let mut sink = FsAttachmentSink::new(dir.path().join("restored"), dir.path().join("staging"));
    target.import_snapshot(&r, &summary, &mut sink, ApplyOptions { now_ms: 1_700_000_000_000, accept_new_list_key: false }).unwrap();
    assert_eq!(files_of(&dir.path().join("restored"))["incoming/abc123/photo.jpg"], hexs(&sha(&pattern(400_000))));
    // A flipped byte in the middle of the file is caught by the chunk it is in, never by the importer.
    let mut bytes = std::fs::read(&path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    let mut damaged = BackupFileReader::from_bytes(bytes).unwrap();
    damaged.open_with_set_key(&key);
    match snapshot::verify(&damaged) {
        Err(SnapshotError::Backup(BackupError::ChunkAuthenticationFailed { index })) => assert!(index > 0),
        other => panic!("expected a chunk authentication failure, got {other:?}"),
    }
}

#[test]
fn a_source_that_changes_under_the_export_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let store = source_store(dir.path());
    let root = attachment_root(dir.path(), 1000);
    let files: Arc<dyn AttachmentSource> = Arc::new(FsAttachmentSource::new(&root));
    let plan = store.export_snapshot_plan(&*files, SnapshotKind::Transfer, 1_700_000_000_000, None).unwrap();
    let file = root.join("incoming/abc123/photo.jpg");
    std::fs::write(&file, pattern(900)).unwrap();
    assert_eq!(snapshot::export_to_chunks(&plan, files.clone()).err(), Some(SnapshotError::SourceChanged), "it shrank");
    std::fs::write(&file, pattern(1100)).unwrap();
    assert_eq!(snapshot::export_to_chunks(&plan, files.clone()).err(), Some(SnapshotError::SourceChanged), "it grew");
    std::fs::remove_file(&file).unwrap();
    assert_eq!(snapshot::export_to_chunks(&plan, files).err(), Some(SnapshotError::SourceChanged), "it vanished");
}

/// A provisioning like the one of a linked device (PROTOCOL 21.5): nothing of the main device's sessions, its own device lists.
struct LinkLike;

impl Provisioning for LinkLike {
    fn select_sql(&self, table: &str, _now_ms: u64) -> Option<String> {
        match table {
            "outbox" | "held_messages" | "device_peers" | "device_store" | "linked_devices" | "messages" | "message_reactions" => {
                Some(format!("SELECT * FROM {table} WHERE 0;"))
            }
            _ => None,
        }
    }
    fn extra_overrides(&self, table: &str) -> Vec<(&'static str, Override)> {
        if table == "contacts" { vec![("session_established", Override::Int(0))] } else { vec![] }
    }
    fn synthetic_rows(&self, table: &str, now_ms: u64) -> Vec<Vec<Value>> {
        match table {
            "device_store" => vec![vec![Value::Int(1), Value::Blob(vec![9, 9, 9]), Value::Int(now_ms as i64)]],
            "linked_devices" => vec![
                vec![Value::Int(1), Value::Text("Main".into()), Value::Int(1), Value::Int(0)],
                vec![Value::Int(2), Value::Text("New".into()), Value::Int(2), Value::Int(1)],
            ],
            _ => vec![],
        }
    }
}

#[test]
fn a_provisioning_reshapes_the_export_and_a_linked_device_imports_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = source_store(dir.path());
    let root = attachment_root(dir.path(), 300);
    let chunks = export_chunks(&store, &root, SnapshotKind::LinkedDevice, Some(&LinkLike));
    let summary = snapshot::verify(&MemoryChunkSource::new(chunks.clone())).unwrap();
    assert_eq!(summary.kind, SnapshotKind::LinkedDevice);
    let target = open_store(dir.path(), "new-device", 0x22);
    // The synthetic store blob is not a libsignal store of version below 5: accept the list key note by being version 9? It is
    // only three bytes, so the version byte is 9 and the list key check passes.
    import(&target, chunks, dir.path(), false).unwrap();
    let d = dump(&target);
    let rows = |t: &str| d[t]["rows"].as_array().unwrap().len();
    assert_eq!(rows("contacts"), 2, "the contacts come along");
    assert_eq!(rows("messages"), 0, "no history unless the user chose it");
    assert_eq!(rows("outbox") + rows("held_messages") + rows("device_peers"), 0);
    assert_eq!(rows("device_store"), 1);
    assert_eq!(d["device_store"]["rows"][0][1], serde_json::json!(["b", "090909"]), "the synthetic row is written as given, not stripped");
    assert_eq!(rows("linked_devices"), 2);
    // Every contact starts without a session.
    for row in d["contacts"]["rows"].as_array().unwrap() {
        let cols = d["contacts"]["columns"].as_array().unwrap();
        let i = cols.iter().position(|c| c == "session_established").unwrap();
        assert_eq!(row[i], serde_json::json!(["i", 0]));
    }
    // A row with the wrong number of cells is refused when the plan is made.
    struct Bad;
    impl Provisioning for Bad {
        fn select_sql(&self, _t: &str, _n: u64) -> Option<String> {
            None
        }
        fn extra_overrides(&self, _t: &str) -> Vec<(&'static str, Override)> {
            vec![]
        }
        fn synthetic_rows(&self, t: &str, _n: u64) -> Vec<Vec<Value>> {
            if t == "linked_devices" { vec![vec![Value::Int(1)]] } else { vec![] }
        }
    }
    let files: Arc<dyn AttachmentSource> = Arc::new(FsAttachmentSource::new(&root));
    assert!(matches!(store.export_snapshot_plan(&*files, SnapshotKind::LinkedDevice, 1, Some(&Bad)), Err(SnapshotError::Malformed(_))));
}

/// A target whose commit fails after everything was written: the import must roll back and take the moved files with it.
struct FailingCommit<'a>(DbSnapshotTarget<'a>);

impl SnapshotTarget for FailingCommit<'_> {
    fn schema_version(&mut self) -> Result<u32, SnapshotError> {
        self.0.schema_version()
    }
    fn begin(&mut self) -> Result<(), SnapshotError> {
        self.0.begin()
    }
    fn count_rows(&mut self, t: &str) -> Result<i64, SnapshotError> {
        self.0.count_rows(t)
    }
    fn clear_tables(&mut self, t: &[&str]) -> Result<(), SnapshotError> {
        self.0.clear_tables(t)
    }
    fn local_columns(&mut self, t: &str) -> Result<Vec<String>, SnapshotError> {
        self.0.local_columns(t)
    }
    fn begin_table(&mut self, t: &str, c: &[String]) -> Result<(), SnapshotError> {
        self.0.begin_table(t, c)
    }
    fn insert(&mut self, r: &[Value]) -> Result<(), SnapshotError> {
        self.0.insert(r)
    }
    fn device_store_blob(&mut self) -> Result<Option<Vec<u8>>, SnapshotError> {
        self.0.device_store_blob()
    }
    fn commit(&mut self) -> Result<(), SnapshotError> {
        Err(SnapshotError::Storage("the disk is full".into()))
    }
    fn rollback(&mut self) {
        self.0.rollback()
    }
}

#[test]
fn a_failed_commit_rolls_back_the_rows_and_removes_the_moved_files() {
    let dir = tempfile::tempdir().unwrap();
    let store = source_store(dir.path());
    let root = attachment_root(dir.path(), 300);
    let chunks = export_chunks(&store, &root, SnapshotKind::Transfer, None);
    let source = MemoryChunkSource::new(chunks);
    let summary = snapshot::verify(&source).unwrap();
    let target = open_store(dir.path(), "target", 0x22);
    exec(&target, "INSERT INTO device_store (id, blob, updated_at) VALUES (1, x'0102', 1);");
    std::fs::create_dir_all(dir.path().join("staging")).unwrap();
    let out_root = dir.path().join("restored");
    let mut sink = FsAttachmentSink::new(&out_root, dir.path().join("staging"));
    let result = target
        .with_db(|db| {
            let mut t = FailingCommit(DbSnapshotTarget::new(db));
            Ok(snapshot::apply(&source, &summary, &mut t, &mut sink, ApplyOptions { now_ms: 1_700_000_100_000, accept_new_list_key: false }))
        })
        .unwrap();
    assert_eq!(result.err(), Some(SnapshotError::Storage("the disk is full".into())));
    let blob: Vec<u8> = target.with_db(|db| Ok(db.conn().query_row("SELECT blob FROM device_store", [], |r| r.get(0))?)).unwrap();
    assert_eq!(blob, vec![1, 2], "the install is as it was");
    assert_eq!(files_of(&out_root), serde_json::json!({}), "the attachment file that was moved into place is gone again");
    assert_eq!(std::fs::read_dir(dir.path().join("staging")).unwrap().count(), 0, "the staging area is gone");
}

#[test]
fn a_restore_drops_every_session_in_the_database_and_marks_the_contacts() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(dir.path(), "restored", 0x33);
    // A contact with a session and a chain, a group with its own chain, and a real libsignal blob.
    let blob = unhex(std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/backup_device_store.hex")).unwrap().trim());
    store.save_device_store(&blob).unwrap();
    exec(&store, "INSERT INTO contacts (id, identity_pub, display_name, session_established, added_at, ttl_seconds, outbound_token_chain) VALUES (x'01010101010101010101010101010101', x'0505050505050505050505050505050505050505050505050505050505050505', 'P', 1, 1, 0, x'aabb');");
    exec(&store, "INSERT INTO groups (id, display_name, created_at, current_epoch, last_op_digest, my_current_distribution_id, sent_since_rotation, last_rotated_at, my_skdm_recipients, pending_invitation) VALUES (x'02020202020202020202020202020202', 'G', 1, 1, x'00', x'03030303030303030303030303030303', 7, 1, x'0505', 0);");
    store.invalidate_restored_sessions().unwrap();
    let (sess, chain): (i64, Option<Vec<u8>>) =
        store.with_db(|db| Ok(db.conn().query_row("SELECT session_established, outbound_token_chain FROM contacts", [], |r| Ok((r.get(0)?, r.get(1)?)))?)).unwrap();
    assert_eq!((sess, chain), (0, None));
    let (dist, rec, sent): (Option<Vec<u8>>, Vec<u8>, i64) = store
        .with_db(|db| Ok(db.conn().query_row("SELECT my_current_distribution_id, my_skdm_recipients, sent_since_rotation FROM groups", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?))
        .unwrap();
    assert_eq!((dist, rec, sent), (None, vec![], 0), "the own sender key chain is forgotten");
    // The blob still loads and still knows the peer.
    let after = store.load_device_store().unwrap().unwrap();
    assert!(pizzini_crypto_core::DeviceStore::from_serialized(&after).is_ok());
    // Doing it twice changes nothing.
    store.invalidate_restored_sessions().unwrap();
    assert_eq!(store.load_device_store().unwrap().unwrap(), after);
}

#[test]
fn a_restored_backup_is_not_a_rollback() {
    // Rollback detection (storage-core `rollback.rs`): an import runs through the guarded connection, so it only raises the
    // generation. The next open of the restored database is quiet, and a database that is really older is still caught.
    use pizzini_storage::{FileCounter, RollbackVerdict};
    let dir = tempfile::tempdir().unwrap();
    let store = source_store(dir.path());
    let root = attachment_root(dir.path(), 300);
    let chunks = export_chunks(&store, &root, SnapshotKind::Backup, None);
    let counter_path = dir.path().join("generation");
    let path = dir.path().join("target.sqlite");
    let open = || Store::open_guarded(&path, &[0x44; 32], Arc::new(FileCounter::new(&counter_path))).unwrap();
    let target = open();
    // The fresh install has some state of its own (settings, an identity), which an import replaces.
    let before = target.generation().unwrap().unwrap();
    exec(&target, "INSERT INTO device_store (id, blob, updated_at) VALUES (1, x'0102', 1);");
    import(&target, chunks, dir.path(), false).unwrap();
    target.invalidate_restored_sessions().ok();
    let after = target.generation().unwrap().unwrap();
    assert!(after > before, "the import raised the generation");
    assert_eq!(std::fs::read_to_string(&counter_path).unwrap().trim(), after.to_string(), "and the counter followed");
    drop(target);
    let again = open();
    let st = again.rollback_status().unwrap();
    assert_eq!(st.verdict, RollbackVerdict::InSync, "a restore is not a rollback");
    assert!(!st.notice_pending && !st.task_pending);
}

fn put_issued(store: &Store, id: u8, root: u8) {
    store
        .with_db(|db| {
            db.conn()
                .execute(
                    "INSERT INTO issued_chains (base_chain_id, owner_identity, owner_device, root, length, step_version, state, issued_at, changed_at)
                     VALUES (?1, ?2, 1, ?3, 16384, 1, 0, 1, 1)",
                    rusqlite::params![[id; 16].as_slice(), [5u8; 33].as_slice(), [root; 32].as_slice()],
                )
                .unwrap();
            Ok(())
        })
        .unwrap();
}

fn issued_ids(store: &Store) -> Vec<Vec<u8>> {
    store
        .with_db(|db| {
            let mut s = db.conn().prepare("SELECT base_chain_id FROM issued_chains ORDER BY base_chain_id").unwrap();
            Ok(s.query_map([], |r| r.get::<_, Vec<u8>>(0)).unwrap().map(|x| x.unwrap()).collect())
        })
        .unwrap()
}

/// The register of issued chains never travels: not in a backup, not in a transfer, not to a linked device, and a restored
/// install does not take over the register of the one it replaces. A restored register would announce chains that were
/// replaced or revoked since the backup was made.
#[test]
fn the_register_of_issued_chains_is_left_out_of_every_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let store = source_store(dir.path());
    let root = attachment_root(dir.path(), 400);
    // Distinctive bytes, so the stream can be searched for them.
    put_issued(&store, 0xa1, 0xc3);
    for kind in [SnapshotKind::Backup, SnapshotKind::Transfer] {
        let chunks = export_chunks(&store, &root, kind, None);
        let all: Vec<u8> = chunks.concat();
        assert!(!all.windows(16).any(|w| w == [0xa1u8; 16]), "{kind:?}: the chain id is in the stream");
        assert!(!all.windows(32).any(|w| w == [0xc3u8; 32]), "{kind:?}: the root is in the stream");
        // The receiving install holds a row of its own: the import neither adds to it nor removes it.
        let target_dir = tempfile::tempdir().unwrap();
        let target = open_store(target_dir.path(), "dst", 0x22);
        put_issued(&target, 0xd4, 0xf6);
        import(&target, chunks, target_dir.path(), true).unwrap();
        assert_eq!(issued_ids(&target), vec![vec![0xd4u8; 16]], "{kind:?}: the register of the receiving install is untouched");
    }
    let chunks = export_chunks(&store, &root, SnapshotKind::LinkedDevice, Some(&LinkLike));
    let all: Vec<u8> = chunks.concat();
    assert!(!all.windows(16).any(|w| w == [0xa1u8; 16]) && !all.windows(32).any(|w| w == [0xc3u8; 32]), "linked device stream");
    assert_eq!(issued_ids(&store), vec![vec![0xa1u8; 16]], "the export leaves the source alone");
}
