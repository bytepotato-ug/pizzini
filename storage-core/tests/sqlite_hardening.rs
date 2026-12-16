//! One hardening set for SQLite and SQLCipher on every platform. Package.swift (iOS, Mac), the patched libsqlite3-sys
//! build script (Android, the Rust core, Arti's directory cache) and the two opening routines (`Database.init` in Swift,
//! `Database::open` here) must say the same thing. The parity tests read the files as text, so a switch that is added
//! on one side only fails here with its name; the behaviour tests prove that the compiled library really has them.

mod common;

use common::*;
use pizzini_storage::Database;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// The compile switches both build descriptions must carry, with the value the C compiler sees (`-DNAME` is `1`).
const HARDENING: [(&str, &str); 14] = [
    ("SQLITE_HAS_CODEC", "1"),
    ("SQLCIPHER_CRYPTO_CC", "1"),
    ("SQLITE_TEMP_STORE", "2"),
    ("SQLITE_THREADSAFE", "1"),
    ("SQLITE_DEFAULT_MEMSTATUS", "0"),
    ("NDEBUG", "1"),
    ("SQLITE_DQS", "0"),
    ("SQLITE_DEFAULT_DEFENSIVE", "1"),
    ("SQLITE_TRUSTED_SCHEMA", "0"),
    ("SQLITE_DEFAULT_FOREIGN_KEYS", "1"),
    ("SQLITE_OMIT_LOAD_EXTENSION", "1"),
    ("SQLCIPHER_OMIT_DEFAULT_LOGGING", "1"),
    ("SQLCIPHER_OMIT_LOG_DEVICE", "1"),
    ("SQLITE_OS_UNIX", "1"),
];

fn repo_file(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// `.define("NAME")` and `.define("NAME", to: "VALUE")` of the PizziniSQLCipher target.
fn swift_defines(package: &str) -> BTreeMap<String, String> {
    let start = package.find("name: \"PizziniSQLCipher\"").expect("target PizziniSQLCipher");
    let end = package[start..].find("name: \"PizziniDB\"").expect("target PizziniDB") + start;
    let mut out = BTreeMap::new();
    for line in package[start..end].lines().map(str::trim) {
        let Some(rest) = line.strip_prefix(".define(\"") else { continue };
        let (name, rest) = rest.split_once('"').unwrap();
        let value = match rest.split_once("to: \"") {
            Some((_, v)) => v.split_once('"').unwrap().0,
            None => "1",
        };
        out.insert(name.to_string(), value.to_string());
    }
    out
}

/// The tuples `("NAME", "VALUE"),` of the define loop and the `build.define("NAME", ...)` calls of build.rs.
fn rust_defines(build_rs: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in build_rs.lines().map(str::trim) {
        let Some(rest) = line.strip_prefix("(\"").or_else(|| line.strip_prefix("build.define(\"")) else {
            continue;
        };
        let (name, rest) = rest.split_once('"').unwrap();
        let rest = rest.trim_start_matches(',').trim();
        let value = if rest.starts_with("None") {
            "1"
        } else if let Some(v) = rest.strip_prefix('"') {
            v.split_once('"').unwrap().0
        } else {
            continue;
        };
        out.insert(name.to_string(), value.to_string());
    }
    out
}

#[test]
fn the_compile_switches_are_the_same_in_package_swift_and_the_build_script() {
    let swift = swift_defines(&repo_file("Package.swift"));
    let rust = rust_defines(&repo_file("third_party/libsqlite3-sys/build.rs"));
    for (name, value) in HARDENING {
        assert_eq!(swift.get(name).map(String::as_str), Some(value), "Package.swift: {name}");
        assert_eq!(rust.get(name).map(String::as_str), Some(value), "build.rs: {name}");
    }
}

#[test]
fn the_opening_pragmas_are_the_same_in_database_swift_and_db_rs() {
    // Swift: the tuples of the `opening` array of `Database.init`.
    let swift_src = repo_file("swift/Sources/PizziniDB/Database.swift");
    let from = swift_src.find("let opening: [(String, String)] = [").expect("opening array");
    let to = swift_src[from..].find("\n        ]").expect("end of the opening array") + from;
    let swift: Vec<(String, String)> = swift_src[from..to]
        .lines()
        .map(str::trim)
        .filter_map(|l| l.strip_prefix("(\""))
        .map(|l| {
            let (name, rest) = l.split_once('"').unwrap();
            let value = rest.split_once('"').unwrap().1.split_once('"').unwrap().0;
            (name.to_string(), value.to_string())
        })
        .collect();

    // Rust: `"PRAGMA name = VALUE;",` lines of OPENING_PRAGMAS.
    let rust_src = repo_file("storage-core/src/db.rs");
    let from = rust_src.find("const OPENING_PRAGMAS").expect("OPENING_PRAGMAS");
    let to = rust_src[from..].find("\n];").expect("end of OPENING_PRAGMAS") + from;
    let rust: Vec<(String, String)> = rust_src[from..to]
        .lines()
        .map(str::trim)
        .filter_map(|l| l.strip_prefix("\"PRAGMA "))
        .map(|l| {
            let (name, value) = l.split_once(" = ").unwrap();
            (name.to_string(), value.split_once(';').unwrap().0.to_string())
        })
        .collect();

    assert_eq!(rust.len(), 8, "the opening routine runs eight pragmas");
    assert_eq!(swift, rust, "Database.swift and db.rs must run the same pragmas in the same order");
}

fn pragma_int(conn: &rusqlite::Connection, name: &str) -> i64 {
    conn.query_row(&format!("PRAGMA {name};"), [], |r| r.get(0)).unwrap()
}

#[test]
fn an_opened_database_is_hardened() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(&dir.path().join("h.db"), &key()).unwrap();
    let conn = db.conn();
    assert_eq!(pragma_int(conn, "trusted_schema"), 0);
    assert_eq!(pragma_int(conn, "cell_size_check"), 1);
    assert_eq!(pragma_int(conn, "foreign_keys"), 1);
    assert_eq!(pragma_int(conn, "secure_delete"), 1);

    // Defensive mode: the switch for raw schema edits does not stick.
    conn.execute_batch("PRAGMA writable_schema = ON;").unwrap();
    assert_eq!(pragma_int(conn, "writable_schema"), 0);

    // A double-quoted string is an identifier only, never a literal.
    let err = conn.query_row("SELECT \"abc\";", [], |r| r.get::<_, String>(0)).unwrap_err().to_string();
    assert!(err.contains("no such column"), "{err}");

    // No loadable extensions, so the function is not even registered.
    let err = conn.query_row("SELECT load_extension('x');", [], |r| r.get::<_, String>(0)).unwrap_err().to_string();
    assert!(err.contains("no such function"), "{err}");

    let options: Vec<String> = conn
        .prepare("PRAGMA compile_options;")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    for want in ["OMIT_LOAD_EXTENSION", "DQS=0", "DEFAULT_FOREIGN_KEYS"] {
        assert!(options.iter().any(|o| o == want), "compile option {want} missing in {options:?}");
    }
}

#[test]
fn the_compile_default_turns_foreign_keys_on_before_any_pragma() {
    // A raw connection that never ran our pragmas, such as the one of Arti's directory cache.
    let raw = rusqlite::Connection::open_in_memory().unwrap();
    assert_eq!(pragma_int(&raw, "foreign_keys"), 1);
    assert_eq!(pragma_int(&raw, "trusted_schema"), 0);
}
