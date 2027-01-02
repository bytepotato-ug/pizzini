//! A restored backup drops its sessions inside the transaction of the import, and the rollback fail-safe writes its baseline,
//! notice and task in one transaction. A crash or an error can then never leave a half done state behind (PROTOCOL 11.8).

mod backup_common;

use std::path::Path;
use std::sync::Arc;

use backup_common::*;
use pizzini_client_core::backup::error::SnapshotError;
use pizzini_client_core::backup::snapshot::{self, ApplyOptions, AttachmentSource, FsAttachmentSink, FsAttachmentSource, SnapshotKind, SnapshotSummary};
use pizzini_client_core::backup::spool::MemoryChunkSource;
use pizzini_crypto_core::{peer_ref, DeviceStore};
use pizzini_storage::{FileCounter, RollbackVerdict, Store};

fn fixed_sql() -> Vec<String> {
    let doc: serde_json::Value = serde_json::from_str(include_str!("vectors/backup_core.json")).unwrap();
    let v = doc["vectors"].as_array().unwrap().iter().find(|v| v["name"] == "snapshot_export_kind_1").unwrap();
    v["in"]["setup_sql"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect()
}

fn source_store(dir: &Path) -> Store {
    let s = open_store(dir, "src", 0x11);
    for q in fixed_sql() {
        exec(&s, &q);
    }
    s
}

fn export_chunks(store: &Store, root: &Path, kind: SnapshotKind) -> Vec<Vec<u8>> {
    let files: Arc<dyn AttachmentSource> = Arc::new(FsAttachmentSource::new(root));
    let plan = store.export_snapshot_plan(&*files, kind, 1_700_000_000_000, None).unwrap();
    snapshot::export_to_chunks(&plan, files).unwrap().0
}

fn import(store: &Store, chunks: Vec<Vec<u8>>, dir: &Path) -> Result<SnapshotSummary, SnapshotError> {
    let source = MemoryChunkSource::new(chunks);
    let summary = snapshot::verify(&source)?;
    std::fs::create_dir_all(dir.join("staging")).unwrap();
    let mut sink = FsAttachmentSink::new(dir.join("attachments-out"), dir.join("staging"));
    store.import_snapshot(&source, &summary, &mut sink, ApplyOptions { now_ms: 1_700_000_100_000, accept_new_list_key: false })
}

fn query<T: rusqlite::types::FromSql>(s: &Store, sql: &str) -> Vec<T> {
    s.with_db(|db| {
        let mut st = db.conn().prepare(sql)?;
        let rows = st.query_map([], |r| r.get::<_, T>(0))?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
    .unwrap()
}

fn id(n: u8) -> [u8; 16] {
    [n; 16]
}

/// A store with a session to the own sibling (device 2) and to a contact, as a real libsignal blob.
fn blob_with_sibling_session() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut a1 = DeviceStore::fresh().unwrap();
    let a_id = a1.identity_public_bytes();
    let mut a2 = DeviceStore::from_identity(&a1.identity_keypair_bytes()).unwrap();
    a2.set_local_device(2).unwrap();
    let mut b1 = DeviceStore::fresh().unwrap();
    let b_id = b1.identity_public_bytes();
    a1.set_peer_devices(&b_id, &[1]).unwrap();
    a1.set_peer_devices(&a_id, &[2]).unwrap();
    let bundle = b1.publish_bundle().unwrap();
    a1.initiate_session(&b_id, &bundle).unwrap();
    let a2_bundle = a2.publish_bundle().unwrap();
    a1.initiate_session(&peer_ref(&a_id, 2), &a2_bundle).unwrap();
    (a1.serialize().unwrap(), a_id, b_id)
}

fn can_send(blob: &[u8], to: &[u8]) -> bool {
    DeviceStore::from_serialized(blob).unwrap().seal_send(to, &id(9), b"x").is_ok()
}

fn insert_group(s: &Store, id: u8, recipients: &[u8]) {
    let hex: String = recipients.iter().map(|b| format!("{b:02x}")).collect();
    exec(
        s,
        &format!(
            "INSERT INTO groups (id, display_name, created_at, current_epoch, last_op_digest, my_current_distribution_id, sent_since_rotation, last_rotated_at, my_skdm_recipients, pending_invitation)
             VALUES (x'{id:02x}{id:02x}{id:02x}{id:02x}{id:02x}{id:02x}{id:02x}{id:02x}{id:02x}{id:02x}{id:02x}{id:02x}{id:02x}{id:02x}{id:02x}{id:02x}', 'G', 1, 1, zeroblob(32), x'03030303030303030303030303030303', 7, 1, x'{hex}', 0);"
        ),
    );
}

#[test]
fn a_version_three_group_keeps_its_marker_and_forgets_only_its_chain() {
    let dir = tempfile::tempdir().unwrap();
    let s = open_store(dir.path(), "g", 0x33);
    let mut with_marker = vec![0x11u8; 66];
    with_marker.push(3);
    insert_group(&s, 1, &with_marker); // version 3, two recipients
    insert_group(&s, 2, &[0x11u8; 66]); // version 2, two recipients
    let mut odd = vec![0x22u8; 32];
    odd.push(3);
    insert_group(&s, 3, &odd); // 33 bytes that end in 3: one recipient, no marker
    let mut four = vec![0x22u8; 33];
    four.push(4);
    insert_group(&s, 4, &four); // 34 bytes ending in 4
    insert_group(&s, 5, &[3]); // version 3, no recipient
    s.invalidate_restored_sessions().unwrap();
    let rows: Vec<(i64, Vec<u8>, Option<Vec<u8>>, i64)> = s
        .with_db(|db| {
            let mut st = db.conn().prepare("SELECT substr(hex(id), 1, 2), my_skdm_recipients, my_current_distribution_id, sent_since_rotation FROM groups ORDER BY id")?;
            let v = st
                .query_map([], |r| Ok((i64::from_str_radix(&r.get::<_, String>(0)?, 16).unwrap(), r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(v)
        })
        .unwrap();
    let expect: [(i64, Vec<u8>); 5] = [(1, vec![3]), (2, vec![]), (3, vec![]), (4, vec![]), (5, vec![3])];
    for ((n, rec, dist, sent), (en, erec)) in rows.iter().zip(expect.iter()) {
        assert_eq!((n, rec), (en, erec), "group {n}");
        assert_eq!((dist.as_ref(), *sent), (None, 0), "group {n} forgot its own chain");
    }
    // Read back the way the messenger does: a version 3 group is still version 3, the other one is not.
    let loaded = s.load_all().unwrap();
    let pq_of = |n: u8| loaded.groups.iter().find(|g| g.id[0] == n).map(|g| g.pq);
    assert_eq!((pq_of(1), pq_of(2), pq_of(5)), (Some(true), Some(false), Some(true)));
    assert!(loaded.groups.iter().all(|g| g.my_skdm_recipients.is_empty()));
}

#[test]
fn a_restored_backup_has_no_session_left_without_a_second_call() {
    let dir = tempfile::tempdir().unwrap();
    let src = source_store(dir.path());
    let (blob, a_id, b_id) = blob_with_sibling_session();
    src.with_db(|db| Ok(db.conn().execute("UPDATE device_store SET blob = ?1", [blob.clone()])?)).unwrap();
    assert!(can_send(&blob, &peer_ref(&a_id, 2)) && can_send(&blob, &b_id));
    let root = attachment_root(dir.path(), 300);
    let chunks = export_chunks(&src, &root, SnapshotKind::Backup);
    let target = open_store(dir.path(), "target", 0x22);
    import(&target, chunks, dir.path()).unwrap();
    // Nothing else is called: the import itself dropped them, in its transaction.
    let restored = target.load_device_store().unwrap().unwrap();
    assert!(!can_send(&restored, &peer_ref(&a_id, 2)), "the session to the own sibling is gone");
    assert_eq!(query::<i64>(&target, "SELECT count(*) FROM contacts WHERE session_established <> 0"), vec![0]);
    assert_eq!(query::<i64>(&target, "SELECT count(*) FROM device_peers WHERE session_established <> 0"), vec![0]);
    assert!(query::<i64>(&target, "SELECT count(*) FROM device_peers")[0] > 0, "the rows themselves stay");
    assert_eq!(query::<i64>(&target, "SELECT count(*) FROM contacts WHERE outbound_token_chain IS NOT NULL"), vec![0]);
    // Doing it once more changes nothing.
    target.invalidate_restored_sessions().unwrap();
    assert_eq!(target.load_device_store().unwrap().unwrap(), restored);
}

#[test]
fn a_transfer_keeps_the_sessions_it_carries() {
    let dir = tempfile::tempdir().unwrap();
    let src = source_store(dir.path());
    let (blob, a_id, _b) = blob_with_sibling_session();
    src.with_db(|db| Ok(db.conn().execute("UPDATE device_store SET blob = ?1", [blob.clone()])?)).unwrap();
    let root = attachment_root(dir.path(), 300);
    let chunks = export_chunks(&src, &root, SnapshotKind::Transfer);
    let target = open_store(dir.path(), "target", 0x22);
    import(&target, chunks, dir.path()).unwrap();
    assert!(can_send(&target.load_device_store().unwrap().unwrap(), &peer_ref(&a_id, 2)));
    assert!(query::<i64>(&target, "SELECT count(*) FROM device_peers WHERE session_established <> 0")[0] > 0);
}

#[test]
fn a_failure_while_dropping_the_sessions_undoes_the_whole_import() {
    let dir = tempfile::tempdir().unwrap();
    let src = source_store(dir.path());
    let root = attachment_root(dir.path(), 300);
    let chunks = export_chunks(&src, &root, SnapshotKind::Backup);
    let target = open_store(dir.path(), "target", 0x22);
    // The import only inserts; a trigger that refuses every update of the contacts makes the dropping of the sessions fail inside it.
    exec(&target, "CREATE TRIGGER refuse_update BEFORE UPDATE ON contacts BEGIN SELECT RAISE(ABORT, 'no'); END;");
    let before = dump(&target);
    let err = import(&target, chunks, dir.path()).err().expect("the import fails as a whole");
    assert!(matches!(err, SnapshotError::Storage(_)), "{err:?}");
    assert_eq!(dump(&target), before, "the database is as it was before the import");
    assert_eq!(files_of(&dir.path().join("attachments-out")), serde_json::json!({}), "no attachment file was left behind");
    assert_eq!(std::fs::read_dir(dir.path().join("staging")).unwrap().count(), 0);
}

// ───── the rollback fail-safe ──────────────────────────────────────────────────────────────────────────────────────────

const K: [u8; 32] = [9u8; 32];

fn real_blob() -> Vec<u8> {
    unhex(std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/backup_device_store.hex")).unwrap().trim())
}

fn open_guarded(dir: &Path) -> Result<Store, pizzini_storage::Error> {
    Store::open_guarded(&dir.join("p.db"), &K, Arc::new(FileCounter::new(dir.join("outside-gen"))))
}

/// A database that is older than this device's commits: the file of an earlier moment put back, the counter left where it was.
/// `trap` is run on the old file first (it is opened without the guard).
fn rolled_back(dir: &Path, trap: &dyn Fn(&Store)) {
    let s = open_guarded(dir).unwrap();
    s.save_device_store(&real_blob()).unwrap();
    exec(&s, "INSERT INTO contacts (id, identity_pub, display_name, session_established, added_at, ttl_seconds, outbound_token_chain) VALUES (x'01010101010101010101010101010101', x'0505050505050505050505050505050505050505050505050505050505050505', 'P', 1, 1, 0, x'aabb');");
    s.with_db(|db| db.checkpoint_truncate()).unwrap();
    let image = dir.join("image.db");
    std::fs::copy(dir.join("p.db"), &image).unwrap();
    for i in 0..5u8 {
        s.meta_put("later", &[i]).unwrap();
    }
    drop(s);
    {
        // The trap goes into the old image only.
        let plain = Store::open(&image, &K).unwrap();
        trap(&plain);
        plain.with_db(|db| db.checkpoint_truncate()).unwrap();
    }
    std::fs::copy(&image, dir.join("p.db")).unwrap();
    let _ = std::fs::remove_file(dir.join("p.db-wal"));
    let _ = std::fs::remove_file(dir.join("p.db-shm"));
}

#[test]
fn the_fail_safe_writes_baseline_notice_and_task_together_or_not_at_all() {
    let dir = tempfile::tempdir().unwrap();
    // A trigger that refuses the task row: the last of the fail-safe's writes fails.
    rolled_back(dir.path(), &|s| {
        exec(s, "CREATE TRIGGER refuse_task BEFORE INSERT ON meta WHEN NEW.key = 'rollback.task' BEGIN SELECT RAISE(ABORT, 'no'); END;");
    });
    let outside_before = std::fs::read_to_string(dir.path().join("outside-gen")).unwrap();
    assert!(open_guarded(dir.path()).is_err(), "the open reports the failure");
    // Nothing of the fail-safe is left: no baseline above the old generation, no notice, the sessions as they were. Look with an
    // unguarded open, after the trap is removed.
    let plain = Store::open(&dir.path().join("p.db"), &K).unwrap();
    assert_eq!(query::<i64>(&plain, "SELECT count(*) FROM meta WHERE key IN ('rollback.notice', 'rollback.task')"), vec![0]);
    assert_eq!(query::<i64>(&plain, "SELECT session_established FROM contacts"), vec![1]);
    assert_eq!(plain.load_device_store().unwrap().unwrap(), real_blob());
    let seen: u64 = outside_before.trim().parse().unwrap();
    assert!(plain.generation().unwrap().unwrap() < seen, "the baseline was not written");
    exec(&plain, "DROP TRIGGER refuse_task;");
    drop(plain);
    // The next open finds the same rollback and does everything, together.
    let s = open_guarded(dir.path()).unwrap();
    let st = s.rollback_status().unwrap();
    assert!(st.verdict.is_regression());
    assert!(st.notice_pending && st.task_pending);
    assert_eq!(query::<i64>(&s, "SELECT session_established FROM contacts"), vec![0]);
    assert!(s.generation().unwrap().unwrap() > seen);
    drop(s);
    let s = open_guarded(dir.path()).unwrap();
    let st = s.rollback_status().unwrap();
    assert_eq!(st.verdict, RollbackVerdict::InSync);
    assert!(st.notice_pending && st.task_pending, "owed work stays owed after a restart");
}
