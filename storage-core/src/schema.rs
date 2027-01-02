//! The schema and its migration history, ported from `pizzini/pizzini/Schema.swift`.
//!
//! The SQL lives in `migrations/*.sql`, extracted from the Swift source with the same indentation rule Swift applies
//! to a multi line string literal, so the text SQLite stores in `sqlite_master` is identical to what the iOS app
//! writes. A test (`schema_matches_swift_source`) compares every file with `Schema.swift` whenever the Swift source is
//! next to the crate, so the two cannot drift unnoticed. Rules carried over unchanged:
//!
//! * `PRAGMA user_version` is the applied schema version; every step past it runs in order inside ONE transaction
//!   (`BEGIN IMMEDIATE`), so a torn upgrade leaves the version at the last fully applied step.
//! * A published migration is never edited, new ones are appended.
//! * A database whose version is ahead of this code is refused and nothing is changed (`SchemaCompatibility`).

use rusqlite::Connection;

use crate::error::{Error, Result};

/// Current schema version. Same number as `Schema.currentVersion` in Swift.
pub const CURRENT_VERSION: i32 = 7;

pub struct Migration {
    pub from: i32,
    pub to: i32,
    pub sql: &'static str,
}

/// Index `i` is the step from version `i` to `i + 1`.
pub const MIGRATIONS: [Migration; 7] = [
    Migration { from: 0, to: 1, sql: include_str!("migrations/v1_initial.sql") },
    Migration { from: 1, to: 2, sql: include_str!("migrations/v2_message_actions.sql") },
    Migration { from: 2, to: 3, sql: include_str!("migrations/v3_action_ledger.sql") },
    Migration { from: 3, to: 4, sql: include_str!("migrations/v4_session_refresh_log.sql") },
    Migration { from: 4, to: 5, sql: include_str!("migrations/v5_held_messages.sql") },
    Migration { from: 5, to: 6, sql: include_str!("migrations/v6_linked_devices.sql") },
    Migration { from: 6, to: 7, sql: include_str!("migrations/v7_issued_chains.sql") },
];

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Compatibility {
    Open,
    Migrate,
    RefuseNewerData,
}

/// `SchemaCompatibility.decide` of Swift.
pub fn decide(on_disk: i32, code: i32) -> Compatibility {
    if on_disk > code {
        Compatibility::RefuseNewerData
    } else if on_disk == code {
        Compatibility::Open
    } else {
        Compatibility::Migrate
    }
}

pub fn user_version(conn: &Connection) -> Result<i32> {
    Ok(conn.query_row("PRAGMA user_version;", [], |r| r.get(0))?)
}

/// `Migrator.run(on:target:)`: bring the schema to `target`, in one transaction.
pub fn migrate_to(conn: &Connection, target: i32) -> Result<()> {
    let current = user_version(conn)?;
    match decide(current, target) {
        Compatibility::RefuseNewerData => return Err(Error::NewerThanCode { on_disk: current, code: target }),
        Compatibility::Open => return Ok(()),
        Compatibility::Migrate => {}
    }
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let run = || -> Result<()> {
        for m in MIGRATIONS.iter().filter(|m| m.from >= current && m.to <= target) {
            conn.execute_batch(m.sql)?;
            conn.execute_batch(&format!("PRAGMA user_version = {};", m.to))?;
        }
        Ok(())
    };
    match run() {
        Ok(()) => {
            conn.execute_batch("COMMIT;")?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

pub fn migrate(conn: &Connection) -> Result<()> {
    migrate_to(conn, CURRENT_VERSION)
}
