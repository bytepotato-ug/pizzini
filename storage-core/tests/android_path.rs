//! The committed `rust/rust_v6.db` was written with the Android crypto path (`--features cc-shim`: ring, aes and cbc behind the
//! CommonCrypto stand-in, see `third_party/libsqlite3-sys/shim`). Every build opens it and compares it with its dump: with the
//! feature it is the code that wrote it, without it on a Mac it is Apple's own CommonCrypto reading what the stand-in wrote, and
//! `StorageFixtureTests.readsRustDatabase` makes the iOS code read it as well.
//!
//! Regenerate: `cargo test -p pizzini-storage --features cc-shim --test store -- --ignored write_rust_fixture_for_swift`.

mod common;

use common::*;
use pizzini_storage::Database;

#[test]
fn the_database_the_android_crypto_path_wrote_opens_and_matches_its_dump() {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("rust_v6.db");
    std::fs::copy(rust_fixtures().join("rust_v6.db"), &copy).unwrap();
    let db = Database::open(&copy, &key()).unwrap();
    let want: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(rust_fixtures().join("rust_v6.dump.json")).unwrap()).unwrap();
    assert_eq!(dump(&db), want);
    assert!(db.cipher_integrity_check().unwrap().is_empty());
    assert_eq!(db.integrity_check().unwrap(), vec!["ok".to_string()]);
}
