//! Rollback detection (`src/rollback.rs`): the generation in the database, the counter outside it, the comparison at open and
//! what the store does when the database is older than this device's own commits.
//!
//! The real rollback test copies the database FILE back (what a forensic restore of the app container does) and leaves the
//! counter where it is, which is what a counter outside the container does.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;
use std::time::Instant;

use pizzini_client_core::state::StateView;
use pizzini_storage::{CounterRead, CounterStore, FileCounter, RollbackVerdict, Store};

const K: [u8; 32] = [9u8; 32];

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// A real libsignal store blob (the vector the backup tests use).
fn blob() -> Vec<u8> {
    unhex(std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../client-core/tests/vectors/backup_device_store.hex")).unwrap().trim())
}

/// A counter that can be told to fail, as a keychain or a disk can.
struct Flaky {
    inner: FileCounter,
    fail: Arc<AtomicBool>,
}

impl CounterStore for Flaky {
    fn load(&self) -> CounterRead {
        self.inner.load()
    }
    fn store(&self, g: u64) -> Result<(), String> {
        if self.fail.load(SeqCst) {
            return Err("the keychain is busy".into());
        }
        self.inner.store(g)
    }
}

struct Rig {
    dir: tempfile::TempDir,
}

impl Rig {
    fn new() -> Self {
        let r = Rig { dir: tempfile::tempdir().unwrap() };
        std::fs::create_dir_all(r.dir.path().join("outside")).unwrap();
        r
    }
    fn db(&self) -> PathBuf {
        self.dir.path().join("p.db")
    }
    fn counter_path(&self) -> PathBuf {
        self.dir.path().join("outside").join("gen")
    }
    fn open(&self) -> Store {
        Store::open_guarded(&self.db(), &K, Arc::new(FileCounter::new(self.counter_path()))).unwrap()
    }
    fn outside(&self) -> Option<u64> {
        std::fs::read_to_string(self.counter_path()).ok().and_then(|t| t.trim().parse().ok())
    }
}

fn exec(s: &Store, sql: &str) {
    s.with_db(|db| Ok(db.conn().execute_batch(sql)?)).unwrap();
}

fn add_contact_with_session(s: &Store) {
    s.save_device_store(&blob()).unwrap();
    exec(s, "INSERT INTO contacts (id, identity_pub, display_name, session_established, added_at, ttl_seconds, outbound_token_chain) VALUES (x'01010101010101010101010101010101', x'0505050505050505050505050505050505050505050505050505050505050505', 'P', 1, 1, 0, x'aabb');");
}

fn session_established(s: &Store) -> i64 {
    s.with_db(|db| Ok(db.conn().query_row("SELECT session_established FROM contacts", [], |r| r.get(0))?)).unwrap()
}

/// Copy the database as one file (the WAL folded in), like a file level backup of the container.
fn image_of(s: &Store, path: &Path, to: &Path) {
    s.with_db(|db| db.checkpoint_truncate()).unwrap();
    std::fs::copy(path, to).unwrap();
}

fn put_back(image: &Path, path: &Path) {
    std::fs::copy(image, path).unwrap();
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

#[test]
fn a_new_database_starts_a_generation_and_the_counter_follows_every_commit() {
    let rig = Rig::new();
    let s = rig.open();
    assert_eq!(s.rollback_status().unwrap().verdict, RollbackVerdict::Initialized);
    let g0 = s.generation().unwrap().unwrap();
    assert_eq!(rig.outside(), Some(g0));
    s.save_device_store(b"one").unwrap();
    let g1 = s.generation().unwrap().unwrap();
    assert!(g1 > g0, "a write raises the generation");
    assert_eq!(rig.outside(), Some(g1), "and the counter follows once it is committed");
    // A read changes nothing.
    let _ = s.load_device_store().unwrap();
    let _ = s.meta_get("x").unwrap();
    assert_eq!(s.generation().unwrap(), Some(g1));
    // Every kind of write counts, also the ones that go through the host's own access (an import runs like this).
    for sql in ["INSERT INTO blocked_identities (identity_pub, blocked_at) VALUES (x'aa', 1)", "DELETE FROM blocked_identities"] {
        let before = s.generation().unwrap().unwrap();
        exec(&s, sql);
        assert!(s.generation().unwrap().unwrap() > before, "{sql}");
        assert_eq!(rig.outside(), s.generation().unwrap());
    }
}

#[test]
fn message_rows_alone_do_not_raise_the_generation_but_everything_else_does() {
    // The two tables with the message rows are the bulk of an import and carry no ratchet or token state (`UNCOUNTED_TABLES`).
    let rig = Rig::new();
    let s = rig.open();
    add_contact_with_session(&s);
    let g = s.generation().unwrap();
    exec(&s, "INSERT INTO messages (id, contact_id, side, text, kind, bytes, timestamp) VALUES (x'aa', x'01010101010101010101010101010101', 'me', 'hi', 'text', 2, 1);");
    exec(&s, "INSERT INTO message_reactions (message_id, reactor, emoji, reacted_at) VALUES (x'aa', x'bb', 'x', 1);");
    exec(&s, "UPDATE messages SET text = 'edited';");
    exec(&s, "DELETE FROM message_reactions; DELETE FROM messages;");
    assert_eq!(s.generation().unwrap(), g);
    for sql in [
        "UPDATE contacts SET display_name = 'Q'",
        "UPDATE device_store SET updated_at = updated_at + 1",
        "INSERT INTO session_refresh_log (peer, kind, attempted_at) VALUES (x'01', 0, 5)",
    ] {
        let before = s.generation().unwrap().unwrap();
        exec(&s, sql);
        assert!(s.generation().unwrap().unwrap() > before, "{sql}");
    }
}

#[test]
fn the_meta_rows_of_the_guard_do_not_count_themselves() {
    let rig = Rig::new();
    let s = rig.open();
    s.save_device_store(&blob()).unwrap();
    let before = s.generation().unwrap();
    s.rollback_notice_seen().unwrap();
    s.meta_put("rollback.gen", before.unwrap().to_string().as_bytes()).unwrap();
    assert_eq!(s.generation().unwrap(), before);
}

#[test]
fn the_outside_value_is_never_ahead_of_the_database() {
    // The order is commit first, counter second: whatever the counter holds, the database has at least that.
    let rig = Rig::new();
    let s = rig.open();
    for i in 0..30u32 {
        s.meta_put("k", &i.to_be_bytes()).unwrap();
        assert!(rig.outside().unwrap() <= s.generation().unwrap().unwrap());
    }
}

#[test]
fn a_real_rollback_of_the_database_file_is_detected_and_every_session_is_dropped() {
    let rig = Rig::new();
    let s = rig.open();
    add_contact_with_session(&s);
    assert_eq!(session_established(&s), 1);
    let image = rig.dir.path().join("image.db");
    image_of(&s, &rig.db(), &image);
    // The device goes on: more commits, the ratchet moves.
    for i in 0..5u8 {
        s.save_device_store(&blob()).unwrap();
        s.meta_put("later", &[i]).unwrap();
    }
    let newest = s.generation().unwrap().unwrap();
    assert_eq!(rig.outside(), Some(newest));
    drop(s);
    // The old file goes back; the counter outside does not.
    put_back(&image, &rig.db());
    let s = rig.open();
    let st = s.rollback_status().unwrap();
    match st.verdict {
        RollbackVerdict::Regressed { database: Some(d), seen: Some(seen) } => {
            assert!(d < seen);
            assert_eq!(seen, newest);
        }
        other => panic!("expected a regression, got {other:?}"),
    }
    assert!(st.notice_pending && st.task_pending, "the user is told once and the refresh is owed");
    // Fail safe: no session is left that could encrypt with the old ratchet.
    assert_eq!(session_established(&s), 0);
    let dropped = s.load_device_store().unwrap().unwrap();
    assert_ne!(dropped, blob(), "the libsignal blob was rewritten without the sessions");
    s.invalidate_restored_sessions().unwrap();
    assert_eq!(s.load_device_store().unwrap().unwrap(), dropped, "a blob without sessions parses and stays as it is");
    // The database is the baseline now, above everything this device ever wrote down; the next open is quiet, but the work that is
    // owed stays owed until it is done.
    assert_eq!(rig.outside(), s.generation().unwrap());
    assert!(s.generation().unwrap().unwrap() > newest, "no older copy can pass as in sync later");
    drop(s);
    let s = rig.open();
    let st = s.rollback_status().unwrap();
    assert_eq!(st.verdict, RollbackVerdict::InSync);
    assert!(st.notice_pending && st.task_pending);
    let before_done = s.generation().unwrap();
    s.rollback_task_done().unwrap();
    s.rollback_notice_seen().unwrap();
    let st = s.rollback_status().unwrap();
    assert!(!st.notice_pending && !st.task_pending);
    assert_eq!(s.generation().unwrap(), before_done, "the guard's own meta rows do not raise the generation");
    // The same old file again is caught again (the baseline is not the old generation).
    drop(s);
    put_back(&image, &rig.db());
    assert!(rig.open().rollback_status().unwrap().verdict.is_regression());
}

#[test]
fn a_rollback_that_also_takes_the_counter_is_not_seen_here() {
    // The limit of a counter outside the database: when the copy takes it along, nothing differs. The apps keep it where a copy of
    // the data directory does not reach (a device only keychain item; on Android a Keystore key that is deleted every epoch).
    let rig = Rig::new();
    let s = rig.open();
    add_contact_with_session(&s);
    let image = rig.dir.path().join("image.db");
    image_of(&s, &rig.db(), &image);
    let counter_then = std::fs::read(rig.counter_path()).unwrap();
    s.save_device_store(b"later").unwrap();
    drop(s);
    put_back(&image, &rig.db());
    std::fs::write(rig.counter_path(), counter_then).unwrap();
    assert_eq!(rig.open().rollback_status().unwrap().verdict, RollbackVerdict::InSync);
}

#[test]
fn a_crash_between_the_commit_and_the_counter_write_is_no_alarm() {
    let rig = Rig::new();
    let fail = Arc::new(AtomicBool::new(false));
    let flaky = || Arc::new(Flaky { inner: FileCounter::new(rig.counter_path()), fail: fail.clone() });
    let s = Store::open_guarded(&rig.db(), &K, flaky()).unwrap();
    s.save_device_store(b"a").unwrap();
    let synced = rig.outside().unwrap();
    // The keychain write fails (or the process dies right after COMMIT): the database is ahead of the counter.
    fail.store(true, SeqCst);
    s.save_device_store(b"b").unwrap();
    s.meta_put("k", b"v").unwrap();
    assert!(s.rollback_status().unwrap().counter_failing, "the host can see that the protection is off");
    assert_eq!(rig.outside(), Some(synced));
    drop(s);
    fail.store(false, SeqCst);
    let s = Store::open_guarded(&rig.db(), &K, flaky()).unwrap();
    let st = s.rollback_status().unwrap();
    assert_eq!(st.verdict, RollbackVerdict::CaughtUp, "no false alarm");
    assert!(!st.notice_pending && !st.task_pending);
    assert_eq!(rig.outside(), s.generation().unwrap(), "the counter caught up");
    assert_eq!(s.load_device_store().unwrap().unwrap(), b"b", "nothing was touched");
    // And the counter works again at the next commit after a failure.
    fail.store(true, SeqCst);
    s.meta_put("k", b"w").unwrap();
    fail.store(false, SeqCst);
    s.meta_put("k", b"x").unwrap();
    assert_eq!(rig.outside(), s.generation().unwrap());
    assert!(!s.rollback_status().unwrap().counter_failing);
}

#[test]
fn a_crash_before_the_commit_leaves_both_sides_as_they_were() {
    let rig = Rig::new();
    let s = rig.open();
    s.save_device_store(b"a").unwrap();
    let g = s.generation().unwrap();
    // Changes inside a transaction that never commits (the process is killed): the trigger's bump is part of it and goes too.
    exec(&s, "BEGIN IMMEDIATE; UPDATE device_store SET blob = x'bb'; INSERT INTO blocked_identities (identity_pub, blocked_at) VALUES (x'aa', 1);");
    drop(s);
    let s = rig.open();
    assert_eq!(s.rollback_status().unwrap().verdict, RollbackVerdict::InSync);
    assert_eq!(s.generation().unwrap(), g);
    assert_eq!(s.load_device_store().unwrap().unwrap(), b"a");
}

#[test]
fn a_commit_that_fails_halfway_raises_nothing() {
    let rig = Rig::new();
    let s = rig.open();
    s.save_device_store(b"a").unwrap();
    let g = s.generation().unwrap();
    let outside = rig.outside();
    // A foreign key failure rolls the whole transaction back, the bump included.
    let r = s.with_db(|db| Ok(db.conn().execute_batch("BEGIN; INSERT INTO blocked_identities (identity_pub, blocked_at) VALUES (x'aa', 1); INSERT INTO messages (id) VALUES (x'00'); COMMIT;")));
    assert!(r.unwrap().is_err());
    // The failed commit left its transaction open; the store rolls it back when the use ends.
    assert_eq!(s.healed_transactions(), 1);
    assert_eq!(s.generation().unwrap(), g);
    assert_eq!(rig.outside(), outside);
}

#[test]
fn a_counter_that_vanished_or_was_changed_fails_safe() {
    let rig = Rig::new();
    let s = rig.open();
    add_contact_with_session(&s);
    drop(s);
    std::fs::remove_file(rig.counter_path()).unwrap();
    let s = rig.open();
    assert!(matches!(s.rollback_status().unwrap().verdict, RollbackVerdict::Regressed { database: Some(_), seen: None }));
    assert_eq!(session_established(&s), 0);
    drop(s);
    std::fs::write(rig.counter_path(), "garbage").unwrap();
    assert!(rig.open().rollback_status().unwrap().verdict.is_regression());
}

#[test]
fn an_install_that_predates_the_guard_takes_over_quietly() {
    // A database written by an older build has an identity and no generation, and the device has no counter yet.
    let rig = Rig::new();
    {
        let s = Store::open(&rig.db(), &K).unwrap(); // unguarded: the row appears, the counter does not
        add_contact_with_session(&s);
        s.meta_delete("rollback.gen").unwrap();
    }
    let s = rig.open();
    assert_eq!(s.rollback_status().unwrap().verdict, RollbackVerdict::Initialized);
    assert_eq!(session_established(&s), 1, "nothing was dropped");
    assert_eq!(rig.outside(), s.generation().unwrap());
}

#[test]
fn a_wipe_and_a_fresh_database_are_not_a_rollback() {
    let rig = Rig::new();
    let s = rig.open();
    add_contact_with_session(&s);
    drop(s);
    // A duress wipe or an identity reset unlinks the database; the counter outside may still hold the old value.
    for ext in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{ext}", rig.db().display()));
    }
    let s = rig.open();
    assert_eq!(s.rollback_status().unwrap().verdict, RollbackVerdict::Initialized);
    assert_eq!(rig.outside(), s.generation().unwrap());
}

#[test]
fn what_a_commit_costs_with_and_without_the_guard() {
    // The cost of the trigger and of the counter write per commit, by a commit of the ratchet snapshot. Printed; asserts only a
    // loose bound. The counter here is a file with fsync, which is more than a keychain item costs.
    let dir = tempfile::tempdir().unwrap();
    let n = 300u32;
    // 0: no guard, 1: trigger only (a counter that costs nothing), 2: trigger and a counter file with fsync.
    let run = |mode: u8| -> f64 {
        let path = dir.path().join(format!("m{mode}.db"));
        let s = match mode {
            0 => Store::open(&path, &K).unwrap(),
            1 => Store::open_guarded(&path, &K, Arc::new(pizzini_storage::rollback::NoCounter)).unwrap(),
            _ => Store::open_guarded(&path, &K, Arc::new(FileCounter::new(dir.path().join("gen")))).unwrap(),
        };
        let b = blob();
        let mut times = Vec::new();
        for _ in 0..n {
            let t = Instant::now();
            // A commit that really changes the snapshot, so a row is written every time.
            let mut c = b.clone();
            c.extend_from_slice(&times.len().to_be_bytes());
            s.commit_state(Some(&c), &StateView::default()).unwrap();
            times.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        times[times.len() / 2]
    };
    let (plain, trigger, guarded) = (run(0), run(1), run(2));
    println!(
        "commit of the ratchet snapshot, median over {n}: no guard {plain:.3} ms, trigger only {trigger:.3} ms, trigger and counter file with fsync {guarded:.3} ms"
    );
    assert!(guarded < 50.0);
}

#[test]
fn the_weekly_rekey_and_the_triggers_live_together() {
    // The iOS app re-encrypts the live database under a new key every week; the TEMP triggers are not part of the file.
    let rig = Rig::new();
    let s = rig.open();
    add_contact_with_session(&s);
    let g = s.generation().unwrap();
    s.rekey(&[3u8; 32]).unwrap();
    assert_eq!(s.generation().unwrap(), g, "re-encrypting is no state change");
    s.save_device_store(b"after the rekey").unwrap();
    assert!(s.generation().unwrap() > g && rig.outside() == s.generation().unwrap());
    drop(s);
    let s = Store::open_guarded(&rig.db(), &[3u8; 32], Arc::new(FileCounter::new(rig.counter_path()))).unwrap();
    assert_eq!(s.rollback_status().unwrap().verdict, RollbackVerdict::InSync);
}

#[test]
fn what_a_bulk_write_costs_with_the_triggers() {
    // An import writes tens of thousands of rows in one transaction. Message rows are not counted (they are the bulk); rows of the
    // other tables fire the trigger once each. Compared with the same inserts on a plain connection (no triggers). Printed.
    const CONTACT: &str = "INSERT INTO contacts (id, identity_pub, display_name, session_established, added_at, ttl_seconds) VALUES (x'01010101010101010101010101010101', x'0505050505050505050505050505050505050505050505050505050505050505', 'P', 1, 1, 0);";
    let dir = tempfile::tempdir().unwrap();
    let rows = 20_000u32;
    let fill = |conn: &rusqlite::Connection, sql: &str| -> f64 {
        let t = Instant::now();
        conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
        let mut ins = conn.prepare(sql).unwrap();
        for i in 0..rows {
            let mut k = vec![0u8; 16];
            k[..4].copy_from_slice(&i.to_be_bytes());
            ins.execute([k]).unwrap();
        }
        drop(ins);
        conn.execute_batch("COMMIT;").unwrap();
        t.elapsed().as_secs_f64() * 1000.0
    };
    let msg = "INSERT INTO messages (id, contact_id, side, text, kind, bytes, timestamp) VALUES (?1, x'01010101010101010101010101010101', 'me', 'hello', 'text', 5, 1)";
    let blocked = "INSERT INTO blocked_identities (identity_pub, blocked_at) VALUES (?1, 1)";
    let plain_db = pizzini_storage::Database::open(&dir.path().join("plain.db"), &K).unwrap();
    pizzini_storage::schema::migrate(plain_db.conn()).unwrap();
    plain_db.conn().execute_batch(CONTACT).unwrap();
    let (plain_msg, plain_other) = (fill(plain_db.conn(), msg), fill(plain_db.conn(), blocked));
    let guarded = Store::open(&dir.path().join("g.db"), &K).unwrap();
    exec(&guarded, CONTACT);
    let (with_msg, with_other) = guarded.with_db(|db| Ok((fill(db.conn(), msg), fill(db.conn(), blocked)))).unwrap();
    println!(
        "{rows} rows in one transaction, debug build: message rows plain {plain_msg:.0} ms, guarded {with_msg:.0} ms; rows of a counted table plain {plain_other:.0} ms, guarded {with_other:.0} ms"
    );
    assert!(with_msg < plain_msg * 1.5 + 50.0, "message rows are not counted");
}
