import CryptoKit
import Foundation
import PizziniCryptoCore
import PizziniDB
import Testing
@testable import pizzini

/// A backup file written by the Rust client core (`client-core/tests/fixtures/rust/backup.pzbk`, written by
/// `write_rust_backup_fixture_for_swift` in `client-core/tests/backup_e2e.rs`: a real conversation of a Rust messenger on a real
/// SQLCipher store, fixed recovery key, fixed salts) must restore in the Swift app: the reader opens it with the typed recovery
/// key, the importer writes every table exactly as the Rust importer wrote it, and the loaders and libsignal read the result.
@MainActor
@Suite("Backup: a file written by Rust restores in Swift", .serialized)
struct BackupRustFixtureTests {
    private static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    private static let fixtures = root.appendingPathComponent("client-core/tests/fixtures/rust", isDirectory: true)

    private static func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

    /// The neutral dump of the vector writer: `["i", n]`, `["t", s]`, `["b", hex]`, `["r", bits]`, `["n"]`.
    private static func dump(_ db: Database) throws -> [String: Any] {
        var out: [String: Any] = [:]
        for t in SnapshotRules.tables {
            let info = try db.prepare("SELECT name FROM pragma_table_info('\(t.name)');")
            var cols: [String] = []
            while try info.step() { cols.append(info.columnText(0) ?? "") }
            let s = try db.prepare("SELECT * FROM \(t.name) ORDER BY rowid;")
            var rows: [[Any]] = []
            while try s.step() {
                var row: [Any] = []
                for i in 0..<s.columnCount {
                    switch s.columnKind(i) {
                    case .null: row.append(["n"])
                    case .integer: row.append(["i", Int(s.columnInt64(i))])
                    case .real: row.append(["r", String(s.columnDouble(i).bitPattern)])
                    case .text: row.append(["t", s.columnText(i) ?? ""])
                    case .blob: row.append(["b", hex(s.columnBlob(i) ?? Data())])
                    }
                }
                rows.append(row)
            }
            out[t.name] = ["columns": cols, "rows": rows] as [String: Any]
        }
        return out
    }

    private static func canonical(_ o: Any) throws -> Data {
        try JSONSerialization.data(withJSONObject: o, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    @Test("the Rust backup opens with the typed recovery key, imports to the recorded tables and the loaders read it")
    func readsRustBackup() throws {
        SealingTestSupport.install()
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("pz-rust-backup-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let keyText = try String(contentsOf: Self.fixtures.appendingPathComponent("backup.recovery-key.txt"), encoding: .utf8)
        // Typed the way a person does: lower case, hyphens.
        let typed = keyText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().replacingOccurrences(of: " ", with: "-")
        guard case .success(let recovery) = RecoveryKey.parse(typed) else { Issue.record("the recovery key does not parse"); return }

        let reader = try BackupFileReader(url: Self.fixtures.appendingPathComponent("backup.pzbk"))
        #expect(reader.header.params == BackupCrypto.minimumParams)
        try reader.open(recoveryKey: recovery)
        let summary = try SnapshotImporter.verify(reader)
        #expect(summary.kind == .backup)
        #expect(summary.createdAt == Date(timeIntervalSince1970: 1_700_000_000))

        let store = try SQLiteStorage._bootstrapForTesting(path: tmp.appendingPathComponent("restored.sqlite").path, rawKey: Data(repeating: 0x22, count: 32))
        defer { SQLiteStorage._resetForTesting() }
        let attachments = tmp.appendingPathComponent("attachments", isDirectory: true)
        try FileManager.default.createDirectory(at: attachments, withIntermediateDirectories: true)
        try SnapshotImporter.apply(
            reader, verified: summary, db: store.db, attachmentsRoot: attachments, stagingParent: tmp,
            now: Date(timeIntervalSince1970: 1_700_000_100),
        )

        // The same tables, row by row, as the Rust importer wrote them.
        let expectedData = try Data(contentsOf: Self.fixtures.appendingPathComponent("backup.expected-import.json"))
        let expected = try JSONSerialization.jsonObject(with: expectedData)
        #expect(try Self.canonical(Self.dump(store.db)) == Self.canonical(expected), "Swift restored other rows than Rust did")

        // What the app does next: the loaders work and the libsignal store parses.
        let contacts = try store.loadContacts()
        #expect(contacts.count == 1)
        #expect(contacts.first?.sessionEstablished == true)
        #expect(contacts.first?.outboundTokenChain == nil, "the chain cursor is not part of a snapshot")
        let blob = try #require(try store.loadDeviceStore())
        let session = try Session(serialized: blob)
        #expect(try session.identityPublic().count == 33)
    }

    @Test("a wrong recovery key is refused at chunk 0 and nothing is imported")
    func wrongKey() throws {
        let reader = try BackupFileReader(url: Self.fixtures.appendingPathComponent("backup.pzbk"))
        try reader.open(recoveryKey: RecoveryKey(bytes: Data(repeating: 9, count: 16)))
        #expect(throws: BackupError.wrongKeyOrDamaged) { _ = try SnapshotImporter.verify(reader) }
    }
}
