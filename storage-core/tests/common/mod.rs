#![allow(dead_code)]
//! Shared by the integration tests: fixture paths, the key, the neutral dump of `StorageFixtureTests.swift`.

use std::path::{Path, PathBuf};

use pizzini_storage::Database;
use rusqlite::types::ValueRef;
use serde_json::{json, Map, Value};

pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ios")
}

pub fn rust_fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rust")
}

/// The test key of the fixtures: 0x00 .. 0x1f.
pub fn key() -> [u8; 32] {
    let hex = std::fs::read_to_string(fixtures().join("key.hex")).unwrap();
    let hex = hex.trim();
    assert_eq!(hex.len(), 64);
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    k
}

/// A copy in a temporary folder: opening a database creates -wal and -shm next to it, and the fixture must stay as is.
pub fn copy_of(name: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let to = dir.path().join(name);
    std::fs::copy(fixtures().join(name), &to).unwrap();
    (dir, to)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The neutral dump: every table of sqlite_master (not `sqlite_%`), rows ordered by the primary key or rowid;
/// null -> null, integer -> number, text -> {"t"}, blob -> {"b": hex}.
pub fn dump(db: &Database) -> Value {
    let conn = db.conn();
    let user_version: i64 = conn.query_row("PRAGMA user_version;", [], |r| r.get(0)).unwrap();
    let mut names = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    names.sort();
    let mut tables = Map::new();
    for t in names {
        let pk: Vec<String> = {
            let mut s = conn.prepare(&format!("SELECT name FROM pragma_table_info('{t}') WHERE pk > 0 ORDER BY pk")).unwrap();
            s.query_map([], |r| r.get::<_, String>(0)).unwrap().collect::<Result<_, _>>().unwrap()
        };
        let order = if pk.is_empty() { "rowid".to_string() } else { pk.join(", ") };
        let mut stmt = conn.prepare(&format!("SELECT * FROM \"{t}\" ORDER BY {order}")).unwrap();
        let columns: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
        let n = columns.len();
        let rows: Vec<Value> = stmt
            .query_map([], |r| {
                let mut row = Vec::new();
                for i in 0..n {
                    row.push(match r.get_ref(i).unwrap() {
                        ValueRef::Null => Value::Null,
                        ValueRef::Integer(v) => json!(v),
                        ValueRef::Real(v) => json!(v),
                        ValueRef::Text(v) => json!({ "t": String::from_utf8_lossy(v) }),
                        ValueRef::Blob(v) => json!({ "b": hex(v) }),
                    });
                }
                Ok(Value::Array(row))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        tables.insert(t, json!({ "columns": columns, "rows": rows }));
    }
    json!({ "user_version": user_version, "tables": tables })
}

pub fn expected(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(fixtures().join(name)).unwrap()).unwrap()
}
