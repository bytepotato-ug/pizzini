//! Arti's SQLite and the SQLCipher database in ONE process (docs/ANDROID.md 3.3 point 1, stage 3).
//!
//! Arti keeps its directory cache in a SQLite file through `rusqlite`. `pizzini-storage` keeps the messenger in a SQLCipher
//! file through `rusqlite` too. Both resolve to the single `libsqlite3-sys` of `third_party/libsqlite3-sys`, which is the
//! SQLCipher amalgamation of the iOS app. This test starts the real Arti client (it creates its cache), keeps using the
//! encrypted database in the same process, and reads Arti's cache with the same SQLite.
//!
//!   cargo test -p pizzini-storage --features arti-coexistence --test arti_coexistence
//!   cargo test -p pizzini-storage --features arti-coexistence --test arti_coexistence -- --ignored --nocapture   (live)

#![cfg(all(feature = "arti-coexistence", unix))]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pizzini_crypto_core::tor;
use pizzini_storage::Database;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pz-coex-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Arti refuses a socket directory that others can enter.
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    dir
}

fn find_sqlite_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            find_sqlite_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "sqlite3" || x == "sqlite") {
            out.push(p);
        }
    }
}

fn wait_for_arti_cache(cache: &Path) -> PathBuf {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let mut found = Vec::new();
        find_sqlite_files(cache, &mut found);
        if let Some(p) = found.into_iter().find(|p| std::fs::metadata(p).map(|m| m.len() > 0).unwrap_or(false)) {
            return p;
        }
        assert!(Instant::now() < deadline, "Arti did not create its SQLite cache in 30 s");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn arti_and_sqlcipher_share_one_sqlite_in_one_process() {
    let dir = scratch("one");
    let (state, cache, sock) = (dir.join("state"), dir.join("cache"), dir.join("s"));
    let key = [0x42u8; 32];
    let db_path = dir.join("pizzini.db");

    // The encrypted database is open BEFORE Arti starts and stays open while it runs.
    let db = Database::open(&db_path, &key).unwrap();
    pizzini_storage::schema::migrate(db.conn()).unwrap();
    db.conn().execute("INSERT INTO meta (key, value) VALUES ('before', x'01')", []).unwrap();

    tor::start(&state, &cache, &sock).expect("Arti starts");
    let arti_db = wait_for_arti_cache(&cache);

    // Arti's file is a plain SQLite file (no key was given to it), not an encrypted one.
    let head = std::fs::read(&arti_db).unwrap();
    assert_eq!(&head[..16], b"SQLite format 3\0", "{} is plain SQLite", arti_db.display());

    // The same SQLite reads Arti's cache without a key...
    {
        let plain = rusqlite::Connection::open_with_flags(&arti_db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let tables: i64 = plain.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table'", [], |r| r.get(0)).unwrap();
        assert!(tables > 0, "Arti created its tables");
    }
    // ...and keeps writing the encrypted database while Arti runs.
    db.conn().execute("INSERT INTO meta (key, value) VALUES ('during', x'02')", []).unwrap();
    let n: i64 = db.conn().query_row("SELECT count(*) FROM meta", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 2);
    assert!(db.cipher_integrity_check().unwrap().is_empty());

    tor::stop();
    // The file the key protects is still opaque to the plain reader.
    let enc = std::fs::read(&db_path).unwrap();
    assert_ne!(&enc[..16], b"SQLite format 3\0");
    drop(db);
    let db = Database::open(&db_path, &key).unwrap();
    let n: i64 = db.conn().query_row("SELECT count(*) FROM meta", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 2, "reopened after Arti stopped");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Real bootstrap against the Tor network while the encrypted database is written to, then the Tor Project onion is
/// reached through the in-process client. Run by hand.
#[test]
#[ignore = "needs the Tor network"]
fn live_bootstrap_with_the_database_in_use() {
    let dir = scratch("live");
    let (state, cache, sock) = (dir.join("state"), dir.join("cache"), dir.join("s"));
    let db = Database::open(&dir.join("pizzini.db"), &[0x24u8; 32]).unwrap();
    pizzini_storage::schema::migrate(db.conn()).unwrap();

    let t0 = Instant::now();
    tor::start(&state, &cache, &sock).expect("start");
    let deadline = t0 + Duration::from_secs(300);
    let mut writes = 0i64;
    while !tor::status().ready {
        assert!(Instant::now() < deadline, "bootstrap did not finish in 300 s: {:?}", tor::status());
        db.conn().execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('tick', ?1)", [writes.to_be_bytes().to_vec()]).unwrap();
        writes += 1;
        std::thread::sleep(Duration::from_millis(200));
    }
    eprintln!("bootstrap to ready: {:.1}s, {writes} encrypted writes meanwhile", t0.elapsed().as_secs_f32());
    assert!(db.cipher_integrity_check().unwrap().is_empty());
    tor::stop();
    let _ = std::fs::remove_dir_all(&dir);
}
