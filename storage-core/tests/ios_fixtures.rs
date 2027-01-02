//! Databases the iOS app code wrote (`tests/fixtures/ios`, produced by `StorageFixtureTests.swift` with the real
//! `Database`, `Migrator` and `SQLiteStorage` on the simulator) opened by the Rust crate, every table read and compared
//! with the dump Swift wrote next to it, migrated forward from every historic schema version, and the cipher parameters
//! compared with what the iOS connection reported (`cipher.json`).

mod common;

use common::*;
use pizzini_storage::{schema, Database, Error};
use serde_json::Value;

#[test]
fn opens_every_historic_ios_database_and_reads_every_table() {
    for v in 1..=6 {
        let (_dir, path) = copy_of(&format!("v{v}.db"));
        let db = Database::open(&path, &key()).unwrap_or_else(|e| panic!("v{v}: {e}"));
        assert_eq!(schema::user_version(db.conn()).unwrap(), v);
        assert_eq!(dump(&db), expected(&format!("v{v}.dump.json")), "v{v} differs from the Swift dump");
        assert!(db.cipher_integrity_check().unwrap().is_empty(), "v{v}: a page fails its HMAC");
        assert_eq!(db.integrity_check().unwrap(), vec!["ok".to_string()]);
    }
}

#[test]
fn cipher_parameters_equal_what_the_ios_connection_reported() {
    let ios = expected("cipher.json");
    let (_dir, path) = copy_of("v6.db");
    let db = Database::open(&path, &key()).unwrap();
    let pragma = |name: &str| -> String {
        db.conn().query_row(&format!("PRAGMA {name};"), [], |r| r.get::<_, rusqlite::types::Value>(0)).map(|v| match v {
            rusqlite::types::Value::Text(t) => t,
            rusqlite::types::Value::Integer(i) => i.to_string(),
            other => format!("{other:?}"),
        })
        .unwrap_or_default()
    };
    // The values that decide the file format, and the connection settings Database.swift applies.
    for name in [
        "cipher_version",
        "cipher_page_size",
        "kdf_iter",
        "cipher_kdf_algorithm",
        "cipher_hmac_algorithm",
        "cipher_use_hmac",
        "cipher_plaintext_header_size",
        "cipher_hmac_pgno",
        "cipher_hmac_salt_mask",
        "cipher_default_kdf_iter",
        "cipher_default_page_size",
        "journal_mode",
        "synchronous",
        "foreign_keys",
        "secure_delete",
        "busy_timeout",
        "cipher_memory_security",
        "encoding",
    ] {
        assert_eq!(Value::String(pragma(name)), ios[name], "PRAGMA {name}");
    }
    // The same SQLite, from the same amalgamation.
    let v: String = db.conn().query_row("SELECT sqlite_version()", [], |r| r.get(0)).unwrap();
    assert_eq!(Value::String(v), ios["sqlite_version"]);
    // The provider name is a constant of the amalgamation's CommonCrypto provider on both sides.
    assert_eq!(Value::String(pragma("cipher_provider")), ios["cipher_provider"]);
    // The file header: 16 bytes of salt, then ciphertext: no plaintext SQLite header (that would be a plaintext database).
    for v in 1..=6 {
        let bytes = std::fs::read(fixtures().join(format!("v{v}.db"))).unwrap();
        assert_ne!(&bytes[..16], b"SQLite format 3\0", "v{v} is encrypted from byte 0");
        assert_eq!(bytes.len() % 4096, 0, "v{v}: whole pages of the cipher page size");
        assert_eq!(Value::String(hex(&bytes[..16])), ios["fixtures"][format!("v{v}.db")]["header16_hex"]);
    }
}

#[test]
fn a_fresh_rust_database_has_the_same_schema_text_as_the_ios_one() {
    // Not only the same tables: the very same CREATE statements, as sqlite_master keeps them.
    let objects = |db: &Database| -> Vec<(String, String, Option<String>)> {
        let mut s = db.conn().prepare("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name").unwrap();
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().collect::<Result<_, _>>().unwrap()
    };
    let (_d, ios_path) = copy_of("v6.db");
    let ios = Database::open(&ios_path, &key()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let rust = Database::open(&dir.path().join("fresh.db"), &[9u8; 32]).unwrap();
    // The newest fixture Swift wrote is version 6: compare at that step. Later steps are covered by the next test.
    schema::migrate_to(rust.conn(), 6).unwrap();
    assert_eq!(objects(&rust), objects(&ios));
    assert_eq!(schema::user_version(rust.conn()).unwrap(), 6);
}

#[test]
fn wrong_key_is_refused() {
    let (_dir, path) = copy_of("v6.db");
    let mut wrong = key();
    wrong[31] ^= 1;
    match Database::open(&path, &wrong) {
        Err(Error::WrongKeyOrNotADatabase) => {}
        other => panic!("expected a wrong key error, got {:?}", other.err()),
    }
}

#[test]
fn a_damaged_first_page_is_refused_and_a_damaged_later_page_is_detected() {
    // First page: the HMAC fails, SQLCipher reports "not a database", which is the same answer as a wrong key.
    let (_d1, p1) = copy_of("v6.db");
    let mut bytes = std::fs::read(&p1).unwrap();
    bytes[1000] ^= 0x55;
    std::fs::write(&p1, &bytes).unwrap();
    assert!(matches!(Database::open(&p1, &key()), Err(Error::WrongKeyOrNotADatabase)));

    // A later page: the database opens (page 1 is fine) but the page check reports it, and reading it fails.
    let (_d2, p2) = copy_of("v6.db");
    let mut bytes = std::fs::read(&p2).unwrap();
    let off = 4096 * 5 + 300;
    bytes[off] ^= 0x55;
    std::fs::write(&p2, &bytes).unwrap();
    let db = Database::open(&p2, &key()).expect("page 1 is intact");
    let bad = db.cipher_integrity_check().unwrap();
    assert!(!bad.is_empty(), "the HMAC of the damaged page must fail");
    assert_ne!(db.integrity_check().map(|v| v == vec!["ok".to_string()]).unwrap_or(false), true);
}

#[test]
fn migrates_each_historic_version_forward_to_the_current_one() {
    for v in 1..=5 {
        let (_dir, path) = copy_of(&format!("v{v}.db"));
        let db = Database::open(&path, &key()).unwrap();
        schema::migrate(db.conn()).unwrap();
        assert_eq!(schema::user_version(db.conn()).unwrap(), schema::CURRENT_VERSION);
        // Every table of the current schema exists, and every row that was there at version v is unchanged.
        let before = expected(&format!("v{v}.dump.json"));
        let after = dump(&db);
        for (table, old) in before["tables"].as_object().unwrap() {
            let new = &after["tables"][table];
            let old_cols = old["columns"].as_array().unwrap();
            let new_cols = new["columns"].as_array().unwrap();
            assert_eq!(&new_cols[..old_cols.len()], &old_cols[..], "v{v}: columns of {table} changed order or name");
            let old_rows = old["rows"].as_array().unwrap();
            let new_rows = new["rows"].as_array().unwrap();
            assert_eq!(old_rows.len(), new_rows.len(), "v{v}: rows of {table}");
            for (o, n) in old_rows.iter().zip(new_rows) {
                let o = o.as_array().unwrap();
                let n = n.as_array().unwrap();
                assert_eq!(&n[..o.len()], &o[..], "v{v}: a row of {table} changed");
                assert!(n[o.len()..].iter().all(Value::is_null), "v{v}: a new column of {table} is not NULL");
            }
        }
        // Tables that only exist since a later version are empty.
        for (table, t) in after["tables"].as_object().unwrap() {
            if before["tables"].get(table).is_none() {
                assert!(t["rows"].as_array().unwrap().is_empty(), "v{v}: new table {table} is not empty");
            }
        }
    }
}

/// Each single step of the history, from each version to the next, on the databases Swift wrote: the file of version
/// `v` stepped to `v + 1` only, then to the end.
#[test]
fn every_single_migration_step_runs_on_the_database_swift_wrote_for_it() {
    for v in 1..=5 {
        let (_dir, path) = copy_of(&format!("v{v}.db"));
        let db = Database::open(&path, &key()).unwrap();
        schema::migrate_to(db.conn(), v + 1).unwrap();
        assert_eq!(schema::user_version(db.conn()).unwrap(), v + 1, "step {v} to {}", v + 1);
        // The result of the single step has exactly the tables the next Swift fixture has (empty or not).
        let next = expected(&format!("v{}.dump.json", v + 1));
        let got = dump(&db);
        let names = |d: &Value| d["tables"].as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        assert_eq!(names(&got), names(&next), "tables after step {v} to {}", v + 1);
        for (t, nt) in next["tables"].as_object().unwrap() {
            assert_eq!(got["tables"][t]["columns"], nt["columns"], "columns of {t} after step {v} to {}", v + 1);
        }
    }
}

#[test]
fn v1_migrated_by_rust_equals_v1_migrated_by_swift() {
    let (_dir, path) = copy_of("v1.db");
    let db = Database::open(&path, &key()).unwrap();
    // The Swift dump was taken at version 6, the last step Swift fixtures exist for.
    schema::migrate_to(db.conn(), 6).unwrap();
    assert_eq!(dump(&db), expected("v1_migrated_to_v6.dump.json"));
}

#[test]
fn a_torn_migration_leaves_the_version_untouched() {
    // One transaction: a failing step rolls back every step before it. A trigger makes the v6 step fail on a v4 file.
    let (_dir, path) = copy_of("v4.db");
    let db = Database::open(&path, &key()).unwrap();
    // `held_messages` is created by step 5: block it by creating a table of the same name.
    db.conn().execute_batch("CREATE TABLE held_messages (x INTEGER);").unwrap();
    assert!(schema::migrate(db.conn()).is_err());
    assert_eq!(schema::user_version(db.conn()).unwrap(), 4, "the version stays at the last fully applied state");
    let tables: i64 = db.conn().query_row("SELECT count(*) FROM sqlite_master WHERE name = 'device_lists'", [], |r| r.get(0)).unwrap();
    assert_eq!(tables, 0, "no later step ran");
}

#[test]
fn newer_database_is_refused_and_untouched() {
    let (_dir, path) = copy_of("v6.db");
    let db = Database::open(&path, &key()).unwrap();
    db.conn().execute_batch("PRAGMA user_version = 8;").unwrap();
    match schema::migrate(db.conn()) {
        Err(Error::NewerThanCode { on_disk: 8, code: 7 }) => {}
        other => panic!("{:?}", other.err()),
    }
    assert_eq!(schema::user_version(db.conn()).unwrap(), 8);
}

/// The SQL files are the Swift source: whenever the Swift file is next to the crate, every migration is compared with it.
#[test]
fn migrations_match_the_swift_source() {
    let swift = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../pizzini/pizzini/Schema.swift");
    let Ok(src) = std::fs::read_to_string(&swift) else { return };
    assert!(src.contains("static let currentVersion: Int32 = 7"), "the Swift schema and this crate must name the same version");
    let want: [(&str, &str); 7] = [
        ("v1InitialSchema", schema::MIGRATIONS[0].sql),
        ("v2MessageActions", schema::MIGRATIONS[1].sql),
        ("v3ActionLedger", schema::MIGRATIONS[2].sql),
        ("v4SessionRefreshLog", schema::MIGRATIONS[3].sql),
        ("v5HeldMessages", schema::MIGRATIONS[4].sql),
        ("v6LinkedDevices", schema::MIGRATIONS[5].sql),
        ("v7IssuedChains", schema::MIGRATIONS[6].sql),
    ];
    for (name, sql) in want {
        let start = src.find(&format!("static let {name} = \"\"\"\n")).unwrap_or_else(|| panic!("{name} not found")) + format!("static let {name} = \"\"\"\n").len();
        let end = start + src[start..].find("\n    \"\"\"").unwrap();
        let body: String = src[start..end].lines().map(|l| l.strip_prefix("    ").unwrap_or(l)).collect::<Vec<_>>().join("\n");
        assert_eq!(body, sql, "{name} differs from Schema.swift");
    }
}
