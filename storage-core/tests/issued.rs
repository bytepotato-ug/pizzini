//! The register of issued chains (`issued_chains`): what a commit writes is what `load_all` reads after a restart, only the
//! rows that changed are written, rows that left the view (aged out) are deleted, the emergency wipe takes the table with the
//! database, and every table of the schema is decided for the snapshot (copied or left out on purpose).

use std::collections::HashSet;

use pizzini_client_core::backup::snapshot::{EXCLUDED_TABLES, TABLES};
use pizzini_client_core::issued::{self, ChainState, IssuedChain};
use pizzini_client_core::state::StateView;
use pizzini_storage::Store;

const K: [u8; 32] = [6u8; 32];

fn who(n: u8) -> Vec<u8> {
    let mut v = vec![0x05];
    v.extend_from_slice(&[n; 32]);
    v
}

fn row(n: u8, owner: u8, device: u8, at: i64) -> IssuedChain {
    IssuedChain::new([n; 16], who(owner), device, [n ^ 0x5a; 32], 16384, 1, at)
}

fn view(rows: &[IssuedChain]) -> StateView {
    StateView { issued: rows.to_vec(), ..Default::default() }
}

fn stored(store: &Store) -> Vec<(Vec<u8>, i64, i64)> {
    store
        .with_db(|db| {
            let mut s = db.conn().prepare("SELECT base_chain_id, state, changed_at FROM issued_chains ORDER BY base_chain_id")?;
            let found = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<Vec<_>, _>>()?;
            Ok(found)
        })
        .unwrap()
}

#[test]
fn the_register_survives_a_restart_in_every_state() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("i.db");
    let mut rows = vec![row(1, 1, 1, 1_000), row(2, 1, 1, 2_000), row(3, 2, 3, 3_000)];
    issued::supersede(&mut rows, &who(1), 1, &[2; 16], 5_000);
    issued::revoke_contact(&mut rows, &who(2), 6_000);
    {
        let s = Store::open(&path, &K).unwrap();
        s.load_all().unwrap();
        s.commit_state(None, &view(&rows)).unwrap();
    }
    let mut want = rows.clone();
    issued::normalize(&mut want);
    let loaded = Store::open(&path, &K).unwrap().load_all().unwrap().issued;
    assert_eq!(loaded, want);
    assert_eq!(loaded.iter().map(|r| r.state).collect::<Vec<_>>(), vec![ChainState::Superseded, ChainState::Active, ChainState::Revoked]);
}

#[test]
fn only_changed_rows_are_written_and_missing_rows_are_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(&dir.path().join("w.db"), &K).unwrap();
    s.load_all().unwrap();
    let mut rows = vec![row(1, 1, 1, 10), row(2, 2, 1, 10)];
    s.commit_state(None, &view(&rows)).unwrap();
    // Hide a change from the shadow: a row edited behind the store's back is not rewritten by an unchanged view...
    s.with_db(|db| Ok(db.conn().execute("UPDATE issued_chains SET changed_at = 777 WHERE base_chain_id = ?1", [[1u8; 16].as_slice()]).map(|_| ())?)).unwrap();
    s.commit_state(None, &view(&rows)).unwrap();
    assert_eq!(stored(&s)[0].2, 777, "an unchanged row is not written again");
    // ...while a changed row is.
    rows[0].state = ChainState::Superseded;
    rows[0].changed_at = 20;
    s.commit_state(None, &view(&rows)).unwrap();
    assert_eq!(stored(&s)[0], (vec![1u8; 16], 1, 20));
    // A row that left the view is deleted, the other stays.
    rows.remove(0);
    s.commit_state(None, &view(&rows)).unwrap();
    assert_eq!(stored(&s), vec![(vec![2u8; 16], 0, 10)]);
    // A commit after a reload agrees with what is stored: the same view writes nothing, an empty view deletes.
    let again = Store::open(&dir.path().join("w.db"), &K).unwrap();
    assert_eq!(again.load_all().unwrap().issued.len(), 1);
    again.commit_state(None, &view(&[])).unwrap();
    assert!(stored(&again).is_empty());
}

#[test]
fn a_store_that_loaded_nothing_never_deletes_by_absence() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("n.db");
    {
        let s = Store::open(&path, &K).unwrap();
        s.load_all().unwrap();
        s.commit_state(None, &view(&[row(1, 1, 1, 10)])).unwrap();
    }
    let s = Store::open(&path, &K).unwrap();
    s.commit_state(None, &view(&[])).unwrap();
    assert_eq!(stored(&s).len(), 1, "the shadow was never filled, so nothing counts as removed");
}

#[test]
fn an_emergency_wipe_leaves_an_empty_register_and_a_usable_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.db");
    {
        let s = Store::open(&path, &K).unwrap();
        s.load_all().unwrap();
        s.commit_state(None, &view(&[row(1, 1, 1, 10), row(2, 1, 2, 10)])).unwrap();
        assert_eq!(stored(&s).len(), 2);
    }
    // The wipe removes the database files; nothing is sent, the table goes with the file.
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    let fresh = Store::open(&path, &K).unwrap();
    let loaded = fresh.load_all().unwrap();
    assert!(loaded.issued.is_empty() && loaded.contacts.is_empty());
    assert!(stored(&fresh).is_empty());
    fresh.commit_state(None, &view(&[row(3, 1, 1, 11)])).unwrap();
    assert_eq!(stored(&fresh).len(), 1, "the fresh database takes new rows");
}

#[test]
fn rows_with_unusable_values_are_skipped_or_revoked_on_load() {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(&dir.path().join("b.db"), &K).unwrap();
    s.with_db(|db| {
        let ins = "INSERT INTO issued_chains (base_chain_id, owner_identity, owner_device, root, length, step_version, state, issued_at, changed_at)
                   VALUES (?1, ?2, ?3, ?4, 16384, 1, ?5, 1, 1)";
        let (id, owner, root) = ([1u8; 16], who(1), [2u8; 32]);
        db.conn().execute(ins, rusqlite::params![id.as_slice(), owner, 1, root.as_slice(), 9])?; // unknown state
        db.conn().execute(ins, rusqlite::params![[2u8; 15].as_slice(), who(1), 1, root.as_slice(), 0])?; // short id
        db.conn().execute(ins, rusqlite::params![[3u8; 16].as_slice(), who(1), 1, [2u8; 31].as_slice(), 0])?; // short root
        db.conn().execute(ins, rusqlite::params![[4u8; 16].as_slice(), who(1), 300, root.as_slice(), 0])?; // device past u8
        Ok(())
    })
    .unwrap();
    let loaded = s.load_all().unwrap().issued;
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].state, ChainState::Revoked, "an unknown state is withdrawn, never announced");
}

#[test]
fn every_table_of_the_schema_is_either_in_a_snapshot_or_left_out_on_purpose() {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(&dir.path().join("t.db"), &K).unwrap();
    let tables: Vec<String> = s
        .with_db(|db| {
            let mut q = db.conn().prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")?;
            let found = q.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
            Ok(found)
        })
        .unwrap();
    let copied: HashSet<&str> = TABLES.iter().map(|t| t.name).collect();
    let left_out: HashSet<&str> = EXCLUDED_TABLES.iter().copied().collect();
    assert!(copied.is_disjoint(&left_out), "a table is either copied or left out");
    for t in &tables {
        assert!(copied.contains(t.as_str()) || left_out.contains(t.as_str()), "table {t} is not decided for snapshots: add it to TABLES or EXCLUDED_TABLES");
    }
    for t in copied.iter().chain(left_out.iter()) {
        assert!(tables.iter().any(|x| x == t), "{t} is listed but the schema has no such table");
    }
    assert!(left_out.contains("issued_chains"));
}

#[test]
fn the_fresh_schema_has_the_register_table_and_its_index() {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(&dir.path().join("s.db"), &K).unwrap();
    assert_eq!(s.user_version().unwrap(), 7);
    let (table, index): (i64, i64) = s
        .with_db(|db| {
            let n = |kind: &str, name: &str| -> i64 {
                db.conn().query_row("SELECT count(*) FROM sqlite_master WHERE type = ?1 AND name = ?2", [kind, name], |r| r.get(0)).unwrap()
            };
            Ok((n("table", "issued_chains"), n("index", "issued_chains_owner")))
        })
        .unwrap();
    assert_eq!((table, index), (1, 1));
}
