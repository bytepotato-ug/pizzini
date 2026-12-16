// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Thin SQLCipher wrapper for Pizzini. Three goals, in order:
//
//   1. No new third-party Swift dependencies. Talks to the vendored
//      SQLCipher amalgamation in `PizziniSQLCipher` via the same
//      `sqlite3_*` C ABI used by every other SQLite consumer on the
//      planet. The wrapper layer is intentionally thin so the audit
//      surface stays small.
//   2. Production discipline. Connections are opened with
//      `sqlite3_key_v2(raw_key, 32)` — we bypass SQLCipher's
//      built-in PBKDF2 because the key is already stretched by
//      Argon2id upstream of this layer. WAL + FULL fsync + foreign
//      keys + cipher_memory_security ON are set on every connection.
//   3. No accidental misuse. Statements are reset and finalized on
//      deinit. Transactions are scoped — the closure form
//      auto-rollbacks on throw. Bind helpers refuse to compile if
//      you pass a Swift type SQLite can't store.
//
// Threading: a `Database` is `final class` and NOT `Sendable`. Callers
// own their own serialization (`@MainActor` for the iOS app's use of
// it today, an actor in a follow-up if/when DB work moves off-main).

import Foundation
import PizziniSQLCipher

public final class Database {
    /// The raw SQLite handle. Never crosses the FFI boundary as
    /// anything other than an `OpaquePointer` — `sqlite3` is opaque
    /// in the upstream header and we keep it that way.
    @usableFromInline let handle: OpaquePointer

    /// Open an existing encrypted database, or create one at `path`
    /// and key it with `rawKey` (32 bytes). Subsequent opens must
    /// supply the same key; SQLCipher's `sqlite3_key_v2` rejects
    /// mismatches at the first byte read.
    ///
    /// - Parameters:
    ///   - path: absolute filesystem path. Caller is responsible for
    ///     ensuring the parent directory exists and has the right
    ///     iOS file-protection class applied.
    ///   - rawKey: exactly 32 bytes. Caller is responsible for
    ///     deriving it (Argon2id from a Secure-Enclave-unwrapped
    ///     seed, per the project's key-derivation design).
    public init(path: String, rawKey: Data) throws {
        precondition(rawKey.count == 32, "Database key must be 32 bytes; caller derives via Argon2id")

        var dbHandle: OpaquePointer?
        let flags: Int32 = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        let rc = sqlite3_open_v2(path, &dbHandle, flags, nil)
        guard rc == SQLITE_OK, let dbHandle else {
            if let dbHandle { sqlite3_close_v2(dbHandle) }
            throw DatabaseError.openFailed(code: rc)
        }
        self.handle = dbHandle

        // SQLCipher's "raw key" path requires the `x'<64-hex>'`
        // wrapping — `sqlite3_key_v2` with bare 32 bytes routes
        // through PBKDF2 and produces a DIFFERENT cipher key than
        // the hex-PRAGMA form would. The two forms are NOT
        // interchangeable; any existing database keyed via PRAGMA
        // would become un-decryptable if opened via the bare-bytes
        // path. The fix uses the C API + hex form so the SQL
        // never reaches `sqlite3_exec` (and can't be captured into
        // a thrown `DatabaseError.executeFailed.sql` that an NSLog
        // caller would dump to the unified log).
        //
        // PZ-M9: the hex form is built in a byte buffer we
        // explicitly memset on scope exit (see
        // `withSQLCipherKeyCString`). The previous Swift-`String`
        // path comment claimed the hex string "lives only on the
        // local Swift stack" — that was wrong: `String` storage
        // for any 64-char ASCII string is heap-allocated (the
        // small-string optimisation tops out at 15 bytes), so the
        // raw key was lingering in unzeroed heap memory until ARC
        // ran. It no longer is.
        let keyingRC: Int32 = Self.withSQLCipherKeyCString(rawKey) { cstr, len in
            sqlite3_key_v2(dbHandle, nil, cstr, len)
        }
        guard keyingRC == SQLITE_OK else {
            throw DatabaseError.keyingFailed(code: keyingRC)
        }

        // PRAGMAs in order: cipher hardening first, then app-side
        // durability + integrity. Memory security on first so the
        // page cache is wiped after use; foreign_keys before any
        // table creation so the cascade rules in the schema take
        // effect; journal_mode=WAL pairs with synchronous=FULL for
        // crash-safe writes on every commit (we persist the libsignal
        // ratchet state on every encrypt/decrypt, so a torn write
        // here would silently lose session continuity).
        let opening: [(String, String)] = [
            ("cipher_memory_security", "ON"),
            ("foreign_keys", "ON"),
            // Overwrite deleted content with zeros instead of leaving it
            // in freed pages (a deleted message, an erased reaction).
            // The file stays encrypted either way; this limits what an
            // examiner with the key could still read from free space.
            // Pages already in the WAL are zeroed when the WAL is
            // checkpointed into the main file.
            ("secure_delete", "ON"),
            // Schema objects (views, triggers, CHECK) may only call
            // innocuous functions, and a corrupt cell size is an error
            // instead of an out-of-range read.
            ("trusted_schema", "OFF"),
            ("cell_size_check", "ON"),
            ("journal_mode", "WAL"),
            ("synchronous", "FULL"),
            ("busy_timeout", "5000"),
        ]
        for (name, value) in opening {
            try execute("PRAGMA \(name) = \(value);")
        }

        // Smoke-test the key by reading something that requires
        // page decryption to succeed. `sqlite3_open_v2` is lazy —
        // a wrong key only surfaces on the first read. We force
        // that read here so the constructor either succeeds with
        // a known-good key or throws immediately.
        let smoke = try prepare("SELECT count(*) FROM sqlite_master;")
        guard try smoke.step() else {
            throw DatabaseError.keyingFailed(code: SQLITE_NOTADB)
        }
    }

    deinit {
        sqlite3_close_v2(handle)
    }

    /// Re-encrypt the entire database under `newRawKey`. Used by
    /// Timed key erasure — the host derives a fresh
    /// 32-byte key from a fresh Argon2id salt on a weekly cadence
    /// and calls this to rotate the at-rest encryption. After a
    /// successful `rekey` followed by `VACUUM`, the previous key
    /// can no longer decrypt any persisted page; an attacker who
    /// recovers the *current* key only reads data written since
    /// the most recent rotation.
    ///
    /// Same `x'<hex>'` discipline as the constructor — bare-bytes
    /// `sqlite3_rekey_v2` would route through PBKDF2 and produce
    /// a different cipher key than the hex form, leaving the DB
    /// in a permanently-un-openable state.
    ///
    /// PZ-M9: the hex form is built in a byte buffer we explicitly
    /// memset on scope exit (see `withSQLCipherKeyCString`), so the
    /// new raw key isn't left sitting in unzeroed heap memory after
    /// the rekey returns.
    ///
    /// `newRawKey` must be exactly 32 bytes (a `kSecRandomDefault`-
    /// quality output of the same shape as `DBKey.deriveKey`).
    /// Returns on success; throws `DatabaseError.keyingFailed`
    /// with the SQLite return code if SQLCipher refused the rekey
    /// — the DB is then in an indeterminate state and the caller
    /// must close + re-open with the old key, never with the new
    /// one.
    public func rekey(newRawKey: Data) throws {
        precondition(newRawKey.count == 32, "rekey requires a 32-byte key")
        let rc: Int32 = Self.withSQLCipherKeyCString(newRawKey) { cstr, len in
            sqlite3_rekey_v2(handle, nil, cstr, len)
        }
        guard rc == SQLITE_OK else {
            throw DatabaseError.keyingFailed(code: rc)
        }
    }

    /// PZ-M9: build SQLCipher's `x'<64-hex>'` keying string in a heap
    /// byte buffer we explicitly zero on scope exit, then hand a
    /// NUL-terminated C pointer to `body`. The Swift `String` form
    /// previously used here allocates heap storage we cannot memset
    /// (and the small-string optimisation tops out at 15 ASCII bytes,
    /// so a 64-char hex string never gets the in-line representation
    /// the previous comment claimed). Building it as a `[UInt8]` lets
    /// us defer-wipe the bytes once `sqlite3_key_v2` /
    /// `sqlite3_rekey_v2` has consumed them.
    private static func withSQLCipherKeyCString<R>(
        _ rawKey: Data,
        _ body: (UnsafePointer<CChar>, Int32) throws -> R
    ) rethrows -> R {
        // Layout: "x'" + 64 hex chars + "'" + NUL = 68 bytes.
        var buf = [UInt8](repeating: 0, count: 68)
        defer {
            buf.withUnsafeMutableBufferPointer { p in
                if let base = p.baseAddress {
                    _ = memset(base, 0, p.count)
                }
            }
        }
        rawKey.withUnsafeBytes { (rawBuf: UnsafeRawBufferPointer) in
            let key = rawBuf.bindMemory(to: UInt8.self)
            buf[0] = UInt8(ascii: "x")
            buf[1] = UInt8(ascii: "'")
            for i in 0..<32 {
                let b = key[i]
                buf[2 + i * 2]     = nibbleToHexAscii(b >> 4)
                buf[2 + i * 2 + 1] = nibbleToHexAscii(b & 0x0F)
            }
            buf[66] = UInt8(ascii: "'")
            // buf[67] stays 0 (the NUL terminator).
        }
        return try buf.withUnsafeBufferPointer { p in
            let cstr = UnsafeRawPointer(p.baseAddress!)
                .assumingMemoryBound(to: CChar.self)
            // 67 = strlen("x'<64hex>'"); the count arg excludes NUL.
            return try body(cstr, 67)
        }
    }

    @inline(__always)
    private static func nibbleToHexAscii(_ n: UInt8) -> UInt8 {
        return n < 10 ? (UInt8(ascii: "0") + n) : (UInt8(ascii: "a") + n - 10)
    }

    /// Run a single statement with no parameters and no result
    /// iteration. Used for DDL, PRAGMA, and one-shot DML. Throws
    /// `DatabaseError.executeFailed` carrying the SQLite error
    /// message on any non-OK return.
    public func execute(_ sql: String) throws {
        var errMsg: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(handle, sql, nil, nil, &errMsg)
        if rc != SQLITE_OK {
            let message = errMsg.flatMap { String(cString: $0) } ?? "unknown"
            if let errMsg { sqlite3_free(errMsg) }
            throw DatabaseError.executeFailed(code: rc, sql: redactSensitiveSQL(sql), message: message)
        }
        settle()
    }

    // MARK: - Commit observer (rollback detection)

    /// Called after a statement (or a `COMMIT`) that changed rows has finished and no transaction is open any more, that is when what
    /// was written is durable (`synchronous = FULL`). Not called for reads, not inside an open transaction, not for a rolled back one.
    /// `RollbackGuard` uses it to write the generation of the database to the Keychain AFTER the commit.
    public var onCommitted: ((Database) -> Void)?
    private var settledChanges: Int32 = 0
    private var settling = false

    /// Install [observer] and count what is already there as seen.
    public func observeCommits(_ observer: @escaping (Database) -> Void) {
        settledChanges = sqlite3_total_changes(handle)
        onCommitted = observer
    }

    /// Rows changed on this connection since it was opened, rows changed by triggers included.
    public var totalChanges: Int { Int(sqlite3_total_changes(handle)) }

    @usableFromInline func settle() {
        guard let observer = onCommitted, !settling, sqlite3_get_autocommit(handle) != 0 else { return }
        let n = sqlite3_total_changes(handle)
        if n == settledChanges { return }
        settledChanges = n
        settling = true
        defer { settling = false }
        observer(self)
        // The observer itself reads (and the Keychain write is not a database write), so nothing it did moved the count; if it did
        // write, count that as seen too instead of calling itself again.
        settledChanges = sqlite3_total_changes(handle)
    }

    /// Compile `sql` into a reusable prepared statement. The
    /// caller-side lifecycle is straightforward: bind, step (or
    /// `run`), and let ARC finalize. Holding onto a `Statement` for
    /// repeated execution is the right pattern when the same shape
    /// fires many times in a loop (e.g. row-by-row migration insert).
    public func prepare(_ sql: String) throws -> Statement {
        var stmt: OpaquePointer?
        let rc = sqlite3_prepare_v3(handle, sql, -1, UInt32(SQLITE_PREPARE_PERSISTENT), &stmt, nil)
        guard rc == SQLITE_OK, let stmt else {
            if let stmt { sqlite3_finalize(stmt) }
            throw DatabaseError.prepareFailed(
                code: rc,
                sql: redactSensitiveSQL(sql),
                message: String(cString: sqlite3_errmsg(handle)),
            )
        }
        return Statement(stmt: stmt, database: self)
    }

    /// Defense-in-depth redaction for the `sql` field of thrown
    /// `DatabaseError`s. The raw key is no longer built into a SQL
    /// string (see `init`'s `sqlite3_key_v2` path) but a future
    /// regression could re-introduce one, and the error gets
    /// `String(describing:)`-ed by NSLog callers. Substituting
    /// "<redacted>" for any SQL whose first non-space tokens look
    /// like a keying / rekeying PRAGMA closes that future window.
    private func redactSensitiveSQL(_ sql: String) -> String {
        let trimmed = sql.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        // Match "pragma key", "pragma rekey", "pragma cipher_..." —
        // anything that touches the encryption key gets redacted.
        if trimmed.hasPrefix("pragma key")
            || trimmed.hasPrefix("pragma rekey")
            || trimmed.hasPrefix("pragma cipher_")
        {
            return "<redacted: keying PRAGMA>"
        }
        return sql
    }

    /// Run `body` inside a `BEGIN IMMEDIATE` … `COMMIT` /
    /// `ROLLBACK` envelope. Any throw rolls back; a normal return
    /// commits. `IMMEDIATE` (rather than the default `DEFERRED`)
    /// acquires the reserved lock up front, so two callers racing
    /// for the writer fail-fast at `BEGIN` time rather than at
    /// the first write — matters for the migration path where we
    /// want a hard guarantee that nothing else is writing.
    ///
    /// **Reentrant.** If a transaction is already active on this
    /// connection (`sqlite3_get_autocommit` returns 0), `body` is
    /// run inline against the existing one — no nested `BEGIN`
    /// (SQLite would error: "cannot start a transaction within a
    /// transaction"), no nested commit. The outer transaction's
    /// COMMIT / ROLLBACK still atomically covers every nested
    /// caller. A throw from a nested body propagates and the
    /// outer transaction will roll back. The migration path leans
    /// on this — `StorageMigration.run` wraps the whole replay in
    /// one transaction, and the per-row helpers it calls
    /// (`upsertGroup`, `replaceDeliveryTokens`, …) each open their
    /// own transaction in non-migration contexts.
    @discardableResult
    public func transaction<T>(_ body: (Database) throws -> T) throws -> T {
        // sqlite3_get_autocommit returns NONZERO when autocommit is
        // on (i.e. no transaction is active), and 0 when a
        // transaction is active. We invert into "inTransaction".
        let inTransaction = sqlite3_get_autocommit(handle) == 0
        if inTransaction {
            // A throw still propagates — the outer-most caller
            // sees it and triggers its ROLLBACK.
            return try body(self)
        }
        try execute("BEGIN IMMEDIATE;")
        do {
            let result = try body(self)
            try execute("COMMIT;")
            return result
        } catch {
            // Best-effort rollback — if this fails (e.g. SQLite is
            // already in autocommit because the connection died),
            // we still want to surface the original error rather
            // than this secondary one.
            try? execute("ROLLBACK;")
            throw error
        }
    }

    /// Last `INSERT` rowid for the current connection. Wraps
    /// `sqlite3_last_insert_rowid`. Use immediately after the insert
    /// statement returns DONE; SQLCipher serializes within a
    /// connection so a subsequent insert on the same connection
    /// overwrites this value.
    public var lastInsertRowid: Int64 {
        sqlite3_last_insert_rowid(handle)
    }

    /// Rows modified by the most recent `INSERT` / `UPDATE` /
    /// `DELETE` on this connection.
    public var changes: Int {
        Int(sqlite3_changes(handle))
    }
}

/// Errors surfaced across the SQLCipher boundary. The `code` is the
/// SQLite primary result code (e.g. `SQLITE_NOTADB`, `SQLITE_BUSY`)
/// so call sites can switch on it. `message` is the human-readable
/// detail from `sqlite3_errmsg` where available.
public enum DatabaseError: Error, Sendable, Equatable {
    case openFailed(code: Int32)
    case keyingFailed(code: Int32)
    case executeFailed(code: Int32, sql: String, message: String)
    case prepareFailed(code: Int32, sql: String, message: String)
    case stepFailed(code: Int32, message: String)
    case bindFailed(code: Int32, parameterIndex: Int32)
    case typeMismatch(column: Int32, expected: String)
}
