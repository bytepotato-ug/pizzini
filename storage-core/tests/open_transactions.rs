//! A commit that fails can leave its transaction open (a deferred foreign key violation does). The store must never carry
//! such a transaction into the next use, where a single statement write would join it and be reported as done.

use pizzini_client_core::state::StateView;
use pizzini_storage::{repo, Database, Store};

const K: [u8; 32] = [5u8; 32];

/// Insert a message whose contact does not exist, with the foreign key check deferred to the commit.
fn begin_with_dangling_row(conn: &rusqlite::Connection) {
    conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
    conn.execute_batch("PRAGMA defer_foreign_keys = ON;").unwrap();
    conn.execute_batch(
        "INSERT INTO messages (id, contact_id, side, text, kind, bytes, timestamp) VALUES (x'01', x'02', 'me', 't', 'text', 0, 0);",
    )
    .unwrap();
}

fn path() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("p.db");
    (dir, p)
}

#[test]
fn a_deferred_violation_leaves_the_transaction_open_for_a_plain_commit() {
    let (_d, p) = path();
    Store::open(&p, &K).unwrap();
    let db = Database::open(&p, &K).unwrap();
    begin_with_dangling_row(db.conn());
    assert!(db.conn().execute_batch("COMMIT;").is_err());
    // The premise of the fix: SQLite keeps the transaction open after this failure.
    assert!(!db.conn().is_autocommit());
}

#[test]
fn repo_commit_rolls_back_a_failed_commit_and_later_writes_are_durable() {
    let (_d, p) = path();
    Store::open(&p, &K).unwrap();
    let db = Database::open(&p, &K).unwrap();
    begin_with_dangling_row(db.conn());
    assert!(repo::commit(db.conn()).is_err());
    assert!(db.conn().is_autocommit());
    repo::meta_put(db.conn(), "k", b"v").unwrap();
    let other = Database::open(&p, &K).unwrap();
    assert_eq!(repo::meta_get(other.conn(), "k").unwrap().as_deref(), Some(&b"v"[..]));
    let n: i64 = other.conn().query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 0);
}

#[test]
fn a_leaked_transaction_is_healed_and_single_writers_land_outside_it() {
    let (_d, p) = path();
    let store = Store::open(&p, &K).unwrap();
    assert_eq!(store.healed_transactions(), 0);
    store
        .with_db(|db| {
            begin_with_dangling_row(db.conn());
            Ok(())
        })
        .unwrap();
    assert_eq!(store.healed_transactions(), 1);
    store.save_device_store(b"x").unwrap();
    store.meta_put("m", b"y").unwrap();
    let other = Database::open(&p, &K).unwrap();
    assert_eq!(repo::load_device_store(other.conn()).unwrap().as_deref(), Some(&b"x"[..]));
    assert_eq!(repo::meta_get(other.conn(), "m").unwrap().as_deref(), Some(&b"y"[..]));
    let n: i64 = other.conn().query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 0);
    assert_eq!(store.healed_transactions(), 1);
}

#[test]
fn commit_state_and_invalidation_work_after_a_leak() {
    let (_d, p) = path();
    let store = Store::open(&p, &K).unwrap();
    store
        .with_db(|db| {
            db.conn().execute_batch("BEGIN IMMEDIATE;").unwrap();
            Ok(())
        })
        .unwrap();
    store.commit_state(None, &StateView::default()).unwrap();
    store.with_db(|db| {
        db.conn().execute_batch("BEGIN IMMEDIATE;").unwrap();
        Ok(())
    })
    .unwrap();
    store.invalidate_restored_sessions().unwrap();
    assert_eq!(store.healed_transactions(), 2);
}
