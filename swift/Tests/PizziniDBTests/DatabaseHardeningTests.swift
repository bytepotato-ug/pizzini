// SPDX-License-Identifier: AGPL-3.0-or-later

import Foundation
import Testing
import PizziniSQLCipher
@testable import PizziniDB

/// The compile switches of the PizziniSQLCipher target and the PRAGMAs of `Database.init` form one hardening set that
/// the Rust core carries as well. These tests prove that the compiled library really has it.
@Suite("PizziniDB hardening")
struct DatabaseHardeningTests {
    private func single(_ db: Database, _ sql: String) throws -> Int64 {
        let s = try db.prepare(sql)
        let hasRow = try s.step()
        #expect(hasRow)
        return s.columnInt64(0)
    }

    @Test("opening PRAGMAs are in force on a fresh connection")
    func openingPragmas() throws {
        try withTempDB(rawKey: Data(repeating: 0x11, count: 32)) { db in
            let v1 = try single(db, "PRAGMA trusted_schema;")
            #expect(v1 == 0)
            let v2 = try single(db, "PRAGMA cell_size_check;")
            #expect(v2 == 1)
            let v3 = try single(db, "PRAGMA foreign_keys;")
            #expect(v3 == 1)
            let v4 = try single(db, "PRAGMA secure_delete;")
            #expect(v4 == 1)
        }
    }

    @Test("defensive mode refuses writable_schema")
    func defensive() throws {
        try withTempDB(rawKey: Data(repeating: 0x12, count: 32)) { db in
            try db.execute("PRAGMA writable_schema = ON;")
            let v5 = try single(db, "PRAGMA writable_schema;")
            #expect(v5 == 0)
        }
    }

    @Test("double quotes are identifiers only (DQS=0)")
    func noDoubleQuotedStrings() throws {
        try withTempDB(rawKey: Data(repeating: 0x13, count: 32)) { db in
            #expect(throws: (any Error).self) { _ = try db.prepare("SELECT \"abc\";") }
        }
    }

    @Test("extension loading is compiled out")
    func noLoadExtension() throws {
        try withTempDB(rawKey: Data(repeating: 0x14, count: 32)) { db in
            #expect(throws: (any Error).self) { _ = try db.prepare("SELECT load_extension('x');") }
        }
    }

    @Test("compile options carry the switches")
    func compileOptions() throws {
        try withTempDB(rawKey: Data(repeating: 0x15, count: 32)) { db in
            let s = try db.prepare("PRAGMA compile_options;")
            var options: [String] = []
            while try s.step() { options.append(s.columnText(0) ?? "") }
            #expect(options.contains("OMIT_LOAD_EXTENSION"))
            #expect(options.contains("DQS=0"))
        }
    }

    @Test("a raw connection enforces foreign keys by default")
    func foreignKeysDefault() {
        var raw: OpaquePointer?
        #expect(sqlite3_open(":memory:", &raw) == SQLITE_OK)
        defer { sqlite3_close(raw) }
        var stmt: OpaquePointer?
        #expect(sqlite3_prepare_v2(raw, "PRAGMA foreign_keys;", -1, &stmt, nil) == SQLITE_OK)
        defer { sqlite3_finalize(stmt) }
        #expect(sqlite3_step(stmt) == SQLITE_ROW)
        #expect(sqlite3_column_int(stmt, 0) == 1)
    }

    private func withTempDB(rawKey: Data, _ body: (Database) throws -> Void) throws {
        let path = NSTemporaryDirectory() + "pizzini-test-\(UUID()).db"
        defer {
            for suffix in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: path + suffix) }
        }
        let db = try Database(path: path, rawKey: rawKey)
        try body(db)
    }
}
