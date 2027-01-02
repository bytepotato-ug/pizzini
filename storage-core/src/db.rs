//! One SQLCipher connection, opened exactly the way `swift/Sources/PizziniDB/Database.swift` opens it.
//!
//! The cipher parameters are SQLCipher 4's defaults and nothing is set explicitly, as on iOS (measured from a database the
//! iOS test code wrote, `tests/fixtures/ios/cipher.json`): page size 4096, AES-256-CBC, HMAC-SHA512 per page,
//! KDF PBKDF2-HMAC-SHA512 with 256000 iterations (not used for the page key, see below), plaintext header size 0.
//! The key is the 32 bytes the host derived (Argon2id over a hardware wrapped seed on iOS) and goes in as the raw key
//! `x'<64 hex>'` through `sqlite3_key_v2`, never through `PRAGMA key` text and never as a passphrase: a passphrase
//! would be stretched again with PBKDF2 and give a different cipher key.

use std::ffi::{c_char, c_int, c_void};
use std::path::Path;

use rusqlite::{Connection, OpenFlags};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

extern "C" {
    // SQLCipher's keying call. The patched libsqlite3-sys compiles the amalgamation with the codec, so it exists.
    fn sqlite3_key_v2(db: *mut libsqlite3_sys::sqlite3, z_db_name: *const c_char, key: *const c_void, n_key: c_int)
        -> c_int;
    fn sqlite3_rekey_v2(
        db: *mut libsqlite3_sys::sqlite3,
        z_db_name: *const c_char,
        key: *const c_void,
        n_key: c_int,
    ) -> c_int;
}

/// The pragmas of `Database.init`, in the same order. `trusted_schema` and `cell_size_check` are the second line of
/// defence for a manipulated but correctly keyed file: schema objects may not call unsafe functions, and every cell
/// is bounds checked when a page is loaded.
const OPENING_PRAGMAS: [&str; 8] = [
    "PRAGMA cipher_memory_security = ON;",
    "PRAGMA foreign_keys = ON;",
    "PRAGMA secure_delete = ON;",
    "PRAGMA trusted_schema = OFF;",
    "PRAGMA cell_size_check = ON;",
    "PRAGMA journal_mode = WAL;",
    "PRAGMA synchronous = FULL;",
    "PRAGMA busy_timeout = 5000;",
];

pub struct Database {
    conn: Connection,
}

/// `x'<64 hex>'` plus a NUL, in a buffer that is wiped on drop (PZ-M9 of the Swift code).
fn raw_key_literal(key: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = Zeroizing::new(Vec::with_capacity(68));
    buf.extend_from_slice(b"x'");
    for b in key {
        buf.push(HEX[(b >> 4) as usize]);
        buf.push(HEX[(b & 15) as usize]);
    }
    buf.push(b'\'');
    buf.push(0);
    buf
}

impl Database {
    /// Open or create the encrypted database at `path` with the 32 byte raw key. The key is only read.
    ///
    /// A wrong key (or a file that is not a database) is reported as [`Error::WrongKeyOrNotADatabase`] at once: the
    /// constructor reads a page that needs decryption before it returns.
    pub fn open(path: &Path, key: &[u8; 32]) -> Result<Self> {
        #[cfg(any(feature = "cc-shim", not(target_vendor = "apple")))]
        crate::shim::install();

        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_FULL_MUTEX;
        let conn = Connection::open_with_flags(path, flags)?;
        let literal = raw_key_literal(key);
        // SAFETY: the handle is the open connection, the buffer is `literal.len() - 1` readable bytes plus a NUL.
        let rc = unsafe {
            sqlite3_key_v2(conn.handle(), std::ptr::null(), literal.as_ptr() as *const c_void, (literal.len() - 1) as c_int)
        };
        drop(literal);
        if rc != libsqlite3_sys::SQLITE_OK {
            return Err(Error::Invalid("sqlite3_key_v2 refused the key"));
        }
        for p in OPENING_PRAGMAS {
            conn.execute_batch(p)?;
        }
        // `sqlite3_open_v2` is lazy: a wrong key only shows on the first read of an encrypted page.
        let smoke: std::result::Result<i64, rusqlite::Error> =
            conn.query_row("SELECT count(*) FROM sqlite_master;", [], |r| r.get(0));
        smoke?;
        Ok(Self { conn })
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Re-encrypt the whole database under `new_key` (`Database.rekey` of Swift). On failure the database is in an
    /// indeterminate state: close it and open it again with the OLD key, never with the new one.
    pub fn rekey(&self, new_key: &[u8; 32]) -> Result<()> {
        let literal = raw_key_literal(new_key);
        // SAFETY: as in `open`.
        let rc = unsafe {
            sqlite3_rekey_v2(
                self.conn.handle(),
                std::ptr::null(),
                literal.as_ptr() as *const c_void,
                (literal.len() - 1) as c_int,
            )
        };
        if rc != libsqlite3_sys::SQLITE_OK {
            return Err(Error::Invalid("sqlite3_rekey_v2 refused the key"));
        }
        Ok(())
    }

    /// `PRAGMA cipher_integrity_check`: every page's HMAC. Empty means all pages verify.
    pub fn cipher_integrity_check(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare("PRAGMA cipher_integrity_check;")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// `PRAGMA integrity_check`; `["ok"]` when the b-trees are fine.
    pub fn integrity_check(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare("PRAGMA integrity_check;")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Fold the WAL into the main file, so the database is one file (backup, fixtures, a copy to another device).
    pub fn checkpoint_truncate(&self) -> Result<()> {
        self.conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |_| Ok(()))?;
        Ok(())
    }
}
