import CryptoKit
import Foundation
import Testing
@testable import pizzini

/// Backups and the device move carry the plaintext of stored attachments in
/// their (encrypted) stream, but the files on disk are sealed: export opens
/// them, import seals them again at their new path.
@MainActor
@Suite("Snapshot and sealed attachment files", .serialized)
struct SnapshotSealedFilesTests {
    private let rel = "incoming/abc123/photo.jpg"

    private func exportStream(_ f: SnapshotTests.Fixture) async throws -> [Data] {
        let plan = try SnapshotExporter.plan(db: f.old.db, kind: .transfer, attachmentsRoot: f.oldRoot)
        var chunks: [Data] = []
        try await plan.produce { chunks.append($0) }
        return chunks
    }

    private func importStream(_ f: SnapshotTests.Fixture, _ chunks: [Data], sealingKey: (() throws -> SymmetricKey)? = nil) throws {
        let source = MemoryChunkSource(chunks)
        let summary = try SnapshotImporter.verify(source)
        let parent = f.newRoot.deletingLastPathComponent()
        if let sealingKey {
            try SnapshotImporter.apply(source, verified: summary, db: f.new.db, attachmentsRoot: f.newRoot, stagingParent: parent, sealingKey: sealingKey)
        } else {
            try SnapshotImporter.apply(source, verified: summary, db: f.new.db, attachmentsRoot: f.newRoot, stagingParent: parent)
        }
    }

    @Test func exportSizesAndCarriesThePlaintextNotTheSealBytes() async throws {
        let f = try SnapshotTests().makeFixture()
        let onDisk = f.oldRoot.appendingPathComponent(rel)
        #expect(SealedFile.isSealed(onDisk))
        let plan = try SnapshotExporter.plan(db: f.old.db, kind: .transfer, attachmentsRoot: f.oldRoot)
        var stream = Data()
        try await plan.produce { stream.append($0) }
        #expect(stream.range(of: f.attachmentBytes) != nil, "the stream holds the file's plaintext")
        let raw = try Data(contentsOf: onDisk)
        #expect(stream.range(of: raw.prefix(SealedFile.magic.count + 1 + SealedFile.nonceLength)) == nil, "never the sealed bytes")
        #expect(Int(plan.totalLength) == stream.count)
    }

    @Test func aFileThatIsNotSealedIsLeftOutOfTheExport() async throws {
        let f = try SnapshotTests().makeFixture()
        try f.attachmentBytes.write(to: f.oldRoot.appendingPathComponent(rel))
        let chunks = try await exportStream(f)
        #expect(chunks.reduce(Data(), +).range(of: f.attachmentBytes) == nil, "a plaintext leftover is never read or sent")
    }

    @Test func aSealedFileCopiedFromAnotherPathIsDetectedAtExport() async throws {
        let f = try SnapshotTests().makeFixture()
        // Valid seal, same size, but bound to a different path: swapped in for the stored file.
        let other = f.oldRoot.appendingPathComponent("incoming/zzz/photo.jpg")
        try FileManager.default.createDirectory(at: other.deletingLastPathComponent(), withIntermediateDirectories: true)
        try SealedFile.write(f.attachmentBytes, to: other, root: f.oldRoot, key: SealingTestSupport.key)
        let stored = f.oldRoot.appendingPathComponent(rel)
        try FileManager.default.removeItem(at: stored)
        try FileManager.default.copyItem(at: other, to: stored)
        let plan = try SnapshotExporter.plan(db: f.old.db, kind: .transfer, attachmentsRoot: f.oldRoot)
        await #expect(throws: SnapshotError.sourceChanged) { try await plan.produce { _ in } }
    }

    @Test func importSealsTheFileAtItsNewPathAndLeavesNoPlaintext() async throws {
        let f = try SnapshotTests().makeFixture()
        let chunks = try await exportStream(f)
        try importStream(f, chunks)
        let placed = f.newRoot.appendingPathComponent(rel)
        #expect(SealedFile.isSealed(placed))
        #expect(try SealedFile.read(url: placed, root: f.newRoot, key: SealingTestSupport.key) == f.attachmentBytes)
        let raw = try Data(contentsOf: placed)
        #expect(raw.range(of: f.attachmentBytes.prefix(64)) == nil, "the file on disk holds no plaintext")
        // No staging folder (it held the plaintext copy) is left beside the tree.
        let siblings = try FileManager.default.contentsOfDirectory(atPath: f.newRoot.deletingLastPathComponent().path)
        #expect(!siblings.contains { $0.hasPrefix("pizzini-import-") })
        // The path is bound: the same bytes under another name do not open.
        let moved = f.newRoot.appendingPathComponent("incoming/abc123/other.jpg")
        try FileManager.default.copyItem(at: placed, to: moved)
        #expect(throws: SealedFile.SealError.authenticationFailed) { _ = try SealedFile.read(url: moved, root: f.newRoot, key: SealingTestSupport.key) }
    }

    @Test func importWithoutAKeyFailsAndLeavesNothingInTheTree() async throws {
        let f = try SnapshotTests().makeFixture()
        let chunks = try await exportStream(f)
        struct NoKey: Error {}
        #expect(throws: (any Error).self) { try importStream(f, chunks, sealingKey: { throw NoKey() }) }
        #expect(try FileManager.default.contentsOfDirectory(atPath: f.newRoot.path).isEmpty, "no plaintext fallback")
        let siblings = try FileManager.default.contentsOfDirectory(atPath: f.newRoot.deletingLastPathComponent().path)
        #expect(!siblings.contains { $0.hasPrefix("pizzini-import-") })
        #expect(try f.new.loadContacts().isEmpty, "the database import was rolled back as well")
    }
}
