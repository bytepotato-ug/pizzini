import Foundation
import Testing
@testable import pizzini

/// `-wal` and `-shm` do not exist when the first reassert runs, so bootstrap
/// runs it again after its first writes.
@MainActor
struct ReassertAfterFirstWriteTests {
    private func excluded(_ path: String) -> Bool {
        (try? URL(fileURLWithPath: path).resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup) == true
    }

    @Test func aSecondPassCoversSidecarsThatAppearedAfterTheFirst() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("pz-reassert-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let db = dir.appendingPathComponent("pizzini.sqlite").path
        try Data("main".utf8).write(to: URL(fileURLWithPath: db))

        SQLiteStorage.reassertFileAttributes(databasePath: db)
        #expect(excluded(db))

        // The first write creates the sidecars; the first pass could not see them.
        try Data("wal".utf8).write(to: URL(fileURLWithPath: db + "-wal"))
        try Data("shm".utf8).write(to: URL(fileURLWithPath: db + "-shm"))
        #expect(!excluded(db + "-wal") && !excluded(db + "-shm"))

        SQLiteStorage.reassertFileAttributes(databasePath: db)
        #expect(excluded(db + "-wal") && excluded(db + "-shm"))
    }

    @Test func bootstrapRunsTheReassertAgainAfterItsFirstWrites() throws {
        let source = try String(
            contentsOfFile: ((#filePath as NSString).deletingLastPathComponent as NSString).deletingLastPathComponent + "/pizzini/SQLiteStorage.swift",
            encoding: .utf8,
        )
        let calls = source.components(separatedBy: "try? inst.reassertDatabaseFileAttributes()").count - 1
        #expect(calls == 2)
        let rotation = try #require(source.range(of: "DBKey.rotationDue()"))
        let last = try #require(source.range(of: "try? inst.reassertDatabaseFileAttributes()", options: .backwards))
        #expect(last.lowerBound > rotation.lowerBound, "the second pass comes after the migration and a possible rotation")
    }
}
