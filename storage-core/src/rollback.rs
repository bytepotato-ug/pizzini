//! Detecting that the local state went back in time (docs/ANDROID-APP.md "Security posture", docs/PROTOCOL.md 21.6).
//!
//! The problem: somebody (a forensic tool, a careless file level restore, an attacker with the phone) puts an older copy of the
//! encrypted database back. The messenger would then reuse the ratchet state it had at that moment: message keys and SPQR
//! state used again for new plaintext, delivery token indexes the relay already saw, a removed device, a block and a duress
//! wipe undone. The database is encrypted, so this needs access to the device, but backups of the app container make it real.
//!
//! The design, which the Swift app (`RollbackGuard.swift`) follows step by step:
//!
//! * **A generation inside the database.** The `meta` row `rollback.gen` (an ASCII decimal in the blob) is raised by TEMP
//!   triggers on every insert, update and delete of every table except the two with message rows ([`UNCOUNTED_TABLES`]), in the very
//!   transaction of the change. So it is raised by
//!   every commit that writes, whoever writes (the messenger, the host, an import), and it is never raised without the data it
//!   belongs to, and an older copy of the file carries an older value. TEMP triggers live only on the connection (they are not
//!   in `sqlite_master`, so the schema, the iOS fixtures and the schema comparison with `Schema.swift` stay as they are) and are
//!   made again at every open.
//! * **The same number outside the database**, kept by the host through [`CounterStore`] where the database copy does not go:
//!   a keychain item that is `ThisDeviceOnly` on iOS, an authenticated file whose key lives in the Android Keystore. It is
//!   written AFTER each commit that raised the generation (see [`Store`](crate::Store): the guard that every use of the
//!   connection goes through reads the generation and writes it out).
//! * **Compared at open.** `database >= outside`: fine. A lower database generation means the file is older than something this
//!   device already committed: [`Verdict::Regressed`]. A database that is AHEAD is the normal result of a crash between the commit
//!   and the write outside (the order is commit first, so the outside value can only lag, never lead), no alarm.
//!
//! What the store does on a regression ("fail safe", the same steps as after a restored backup, PROTOCOL 21.4): every libsignal
//! session is dropped, every contact needs a new PreKey session, delivery token chains and the own group chains are forgotten
//! ([`Store::invalidate_restored_sessions`](crate::Store)), so no code path can encrypt with an old ratchet. It then records a
//! task (`rollback.task`, a session refresh towards every contact, run by the host as `post_import_run(Restore)`) and a notice
//! (`rollback.notice`, shown once, calmly), and takes the database as the new baseline.
//!
//! A legitimate restore is not a rollback: an import (backup, transfer, provisioning) goes through the same connection, so it only
//! raises the generation. A wipe or a first install starts a database without the row and without an identity: the outside value
//! is simply replaced.

use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension};

use crate::error::Result;

/// The `meta` row with the generation.
pub const GEN_KEY: &str = "rollback.gen";
/// The `meta` row that says a session refresh towards every contact is still owed after a detected regression.
pub const TASK_KEY: &str = "rollback.task";
/// The `meta` row with the unseen notice (`<detected at ms>,<database generation>,<outside generation>`).
pub const NOTICE_KEY: &str = "rollback.notice";

/// The two tables with the message rows. They are the bulk of an import (a row costs a trigger of its own, measured at about 25 us in a
/// debug build) and they carry no ratchet, token, device, block, group or ledger state; every commit that matters for the purpose here
/// writes one of the other tables as well (the libsignal blob, a contact, the outbox, the ledger). A commit that changed only message
/// bodies or reactions therefore does not raise the generation by itself.
pub const UNCOUNTED_TABLES: [&str; 2] = ["messages", "message_reactions"];

/// What the host's counter holds. `Invalid` is something that is there but cannot be authenticated (a changed file, a Keystore
/// epoch key that is gone): it is treated like a regression, because the one who can make it is also the one who can roll back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterRead {
    Missing,
    Value(u64),
    Invalid,
}

/// The number kept OUTSIDE the database. Implemented by the host (a keychain item, a file with a Keystore key).
pub trait CounterStore: Send + Sync {
    fn load(&self) -> CounterRead;
    /// Durable when it returns `Ok`. A failure leaves the old value; the store reports it and tries again at the next commit.
    fn store(&self, generation: u64) -> std::result::Result<(), String>;
}

/// A counter that remembers nothing and never complains: the stores of tests and of hosts that do not use the guard.
pub struct NoCounter;

impl CounterStore for NoCounter {
    fn load(&self) -> CounterRead {
        CounterRead::Missing
    }
    fn store(&self, _generation: u64) -> std::result::Result<(), String> {
        Ok(())
    }
}

/// A counter in a file (decimal text, replaced atomically). Not authenticated and not out of reach of whoever copies the data
/// directory: for tests, and as the shape of what a host stores. The apps keep theirs in the keychain (iOS) or in a file that is
/// signed with a Keystore key (Android).
pub struct FileCounter {
    path: std::path::PathBuf,
}

impl FileCounter {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl CounterStore for FileCounter {
    fn load(&self) -> CounterRead {
        match std::fs::read_to_string(&self.path) {
            Ok(t) => t.trim().parse::<u64>().map_or(CounterRead::Invalid, CounterRead::Value),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => CounterRead::Missing,
            Err(_) => CounterRead::Invalid,
        }
    }
    fn store(&self, generation: u64) -> std::result::Result<(), String> {
        use std::io::Write;
        let tmp = self.path.with_extension("tmp");
        let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(generation.to_string().as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())
    }
}

/// What the comparison at open found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// A new database (or a wiped one, or one that predates the guard): the outside value now follows it.
    Initialized,
    /// Equal, nothing to do.
    InSync,
    /// The database is ahead of the outside value (a crash between the commit and the write): the outside value caught up.
    CaughtUp,
    /// The database is older than what this device committed, or the outside value cannot be trusted. The store has dropped every
    /// session and recorded the task and the notice. `database` is `None` when the database has no generation at all.
    Regressed { database: Option<u64>, seen: Option<u64> },
}

impl Verdict {
    pub fn is_regression(&self) -> bool {
        matches!(self, Verdict::Regressed { .. })
    }
}

/// The pure decision. `identity` is true when the database holds an identity (a `device_store` row).
pub fn decide(database: Option<u64>, outside: CounterRead, identity: bool) -> Verdict {
    match (database, outside) {
        (None, CounterRead::Missing) => Verdict::Initialized,
        // No generation in the file: a fresh or wiped database has no identity either and simply replaces the outside value;
        // a database with an identity and no generation, while the device has a counter, is a copy from before the guard existed.
        (None, _) if !identity => Verdict::Initialized,
        (None, CounterRead::Value(s)) => Verdict::Regressed { database: None, seen: Some(s) },
        (None, _) => Verdict::Regressed { database: None, seen: None },
        // A counter that vanished next to a database that has one: somebody removed it, or the host lost it. Fail safe.
        (Some(d), CounterRead::Missing) => Verdict::Regressed { database: Some(d), seen: None },
        (Some(d), CounterRead::Invalid) => Verdict::Regressed { database: Some(d), seen: None },
        (Some(d), CounterRead::Value(s)) if d < s => Verdict::Regressed { database: Some(d), seen: Some(s) },
        (Some(d), CounterRead::Value(s)) if d == s => Verdict::InSync,
        (Some(_), CounterRead::Value(_)) => Verdict::CaughtUp,
    }
}

/// Everything the host may want to know after the open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub verdict: Verdict,
    /// The notice has not been shown yet.
    pub notice_pending: bool,
    /// The session refresh towards every contact is still owed.
    pub task_pending: bool,
    /// The write of the outside value failed at the last attempt (the protection is off until it works again).
    pub counter_failing: bool,
}

pub(crate) fn read_gen(conn: &Connection) -> Result<Option<u64>> {
    let v: Option<Vec<u8>> = conn.query_row("SELECT value FROM meta WHERE key = ?1", [GEN_KEY], |r| r.get(0)).optional()?;
    Ok(v.and_then(|b| std::str::from_utf8(&b).ok().and_then(|s| s.parse::<u64>().ok())))
}

pub(crate) fn has_identity(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row("SELECT 1 FROM device_store WHERE id = 1", [], |_| Ok(())).optional()?.is_some())
}

/// Make sure the row exists, with at least `floor` in it, and return the value.
pub(crate) fn ensure_row(conn: &Connection, floor: u64) -> Result<u64> {
    let have = read_gen(conn)?;
    let want = have.unwrap_or(0).max(floor).max(1);
    if have != Some(want) {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, CAST(?2 AS BLOB)) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            rusqlite::params![GEN_KEY, want.to_string()],
        )?;
    }
    Ok(want)
}

/// Make the connection raise the generation on every write. Idempotent; runs at every open, after the migrations (the tables
/// have to exist) and before the first write.
pub(crate) fn install_triggers(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("SELECT name FROM main.sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name")?;
    let tables: Vec<String> = stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<std::result::Result<_, _>>()?;
    drop(stmt);
    // By rowid: a lookup in the table itself, not through the index on `key`; it is the cost of every changed row of an import.
    let rowid: i64 = conn.query_row("SELECT rowid FROM meta WHERE key = ?1", [GEN_KEY], |r| r.get(0))?;
    let raise = format!("UPDATE meta SET value = CAST(CAST(value AS INTEGER) + 1 AS BLOB) WHERE rowid = {rowid};");
    let mut sql = String::new();
    for t in tables.into_iter().filter(|t| !UNCOUNTED_TABLES.contains(&t.as_str())) {
        let q = t.replace('"', "\"\"");
        for (name, event, when) in [("i", "INSERT", "NEW.key"), ("u", "UPDATE", "NEW.key"), ("d", "DELETE", "OLD.key")] {
            // The guard's own rows (generation, notice, task) never raise the generation.
            let guard = if t == "meta" { format!(" WHEN {when} NOT LIKE 'rollback.%'") } else { String::new() };
            sql.push_str(&format!(
                "CREATE TEMP TRIGGER IF NOT EXISTS \"pz_rb_{name}_{t}\" AFTER {event} ON main.\"{q}\"{guard} BEGIN {raise} END;\n"
            ));
        }
    }
    conn.execute_batch(&sql)?;
    Ok(())
}

/// The counter plus the bookkeeping of the last write, shared by the store's guard.
pub(crate) struct Tracker {
    pub counter: Arc<dyn CounterStore>,
    /// `sqlite3_total_changes` at the last look: a use of the connection that changed rows moved it.
    pub seen_changes: std::sync::atomic::AtomicI64,
    /// The last generation handed to the counter (0 = none yet).
    pub written: std::sync::atomic::AtomicU64,
    pub failing: std::sync::atomic::AtomicBool,
    /// While the fail-safe of a regression runs the outside value must stay where it is: the database is older than it, and a
    /// push of the database's generation after a failed attempt would lower it and make the next open look in sync.
    pub held: std::sync::atomic::AtomicBool,
}

impl Tracker {
    pub fn new(counter: Arc<dyn CounterStore>) -> Self {
        Self {
            counter,
            seen_changes: std::sync::atomic::AtomicI64::new(0),
            written: std::sync::atomic::AtomicU64::new(0),
            failing: std::sync::atomic::AtomicBool::new(false),
            held: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Write `generation` out if it is new. Never fails the caller: a counter that does not work must not stop the messenger, it is
    /// reported through [`Status::counter_failing`] and tried again at the next commit.
    pub fn push(&self, generation: u64) {
        use std::sync::atomic::Ordering::SeqCst;
        if self.held.load(SeqCst) {
            return;
        }
        if self.written.load(SeqCst) == generation && !self.failing.load(SeqCst) {
            return;
        }
        match self.counter.store(generation) {
            Ok(()) => {
                self.written.store(generation, SeqCst);
                self.failing.store(false, SeqCst);
            }
            Err(_) => self.failing.store(true, SeqCst),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_table() {
        use CounterRead::*;
        assert_eq!(decide(None, Missing, false), Verdict::Initialized);
        assert_eq!(decide(None, Missing, true), Verdict::Initialized);
        assert_eq!(decide(None, Value(9), false), Verdict::Initialized);
        assert_eq!(decide(None, Value(9), true), Verdict::Regressed { database: None, seen: Some(9) });
        assert_eq!(decide(None, Invalid, true), Verdict::Regressed { database: None, seen: None });
        assert_eq!(decide(Some(5), Value(5), true), Verdict::InSync);
        assert_eq!(decide(Some(6), Value(5), true), Verdict::CaughtUp);
        assert_eq!(decide(Some(4), Value(5), true), Verdict::Regressed { database: Some(4), seen: Some(5) });
        assert_eq!(decide(Some(4), Missing, true), Verdict::Regressed { database: Some(4), seen: None });
        assert_eq!(decide(Some(4), Invalid, false), Verdict::Regressed { database: Some(4), seen: None });
    }
}
