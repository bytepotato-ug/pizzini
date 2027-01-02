import CryptoKit
import Foundation
import Testing
@testable import pizzini

/// The start-up pass that seals the plaintext files an earlier build left in
/// the attachment tree and drops the partial pieces of an interrupted receive.
nonisolated struct AttachmentMigrationTests {
    private let key = SymmetricKey(data: Data(repeating: 9, count: 32))

    private func makeRoot() throws -> URL {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("pz-migrate-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return root
    }

    private func put(_ bytes: Data, at rel: String, in root: URL) throws -> URL {
        let url = root.appendingPathComponent(rel)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try bytes.write(to: url)
        return url
    }

    private func marker(_ root: URL) -> Bool {
        FileManager.default.fileExists(atPath: root.appendingPathComponent(AttachmentSandbox.sealedMarkerName).path)
    }

    private let clear = Data("PZ-CLEARTEXT-MIGRATION-".utf8) + Data(repeating: 0x41, count: 400)

    @Test func sealsPlaintextFilesDropsChunksAndSetsTheMarker() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let photo = try put(clear, at: "incoming/aa/photo.jpg", in: root)
        let sent = try put(clear + Data([1]), at: "outgoing/bb/doc.pdf", in: root)
        let chunkA = try put(clear, at: "incoming/aa/chunk-00000.bin", in: root)
        let chunkOnly = try put(clear, at: "incoming/cc/chunk-00001.bin", in: root)
        let already = root.appendingPathComponent("incoming/dd/kept.bin")
        try FileManager.default.createDirectory(at: already.deletingLastPathComponent(), withIntermediateDirectories: true)
        try SealedFile.write(clear, to: already, root: root, key: key)
        let alreadyBefore = try Data(contentsOf: already)

        #expect(AttachmentSandbox.migrateToSealed(root: root, key: { key }))

        #expect(SealedFile.isSealed(photo) && SealedFile.isSealed(sent))
        #expect(try SealedFile.read(url: photo, root: root, key: key) == clear)
        #expect(try SealedFile.read(url: sent, root: root, key: key) == clear + Data([1]))
        #expect(try Data(contentsOf: photo).range(of: Data("PZ-CLEARTEXT".utf8)) == nil, "no plaintext remains in the file")
        #expect(!FileManager.default.fileExists(atPath: chunkA.path))
        #expect(!FileManager.default.fileExists(atPath: chunkOnly.path))
        #expect(!FileManager.default.fileExists(atPath: chunkOnly.deletingLastPathComponent().path), "an emptied folder goes too")
        #expect(try Data(contentsOf: already) == alreadyBefore, "a sealed file is not sealed twice")
        #expect(marker(root))

        // A second run changes nothing in the files.
        let photoBytes = try Data(contentsOf: photo)
        #expect(AttachmentSandbox.migrateToSealed(root: root, key: { key }))
        #expect(try Data(contentsOf: photo) == photoBytes)
    }

    @Test func aFailedPassLeavesNoMarkerAndTheNextStartFinishesIt() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let photo = try put(clear, at: "incoming/aa/photo.jpg", in: root)
        struct KeyLocked: Error {}

        #expect(!AttachmentSandbox.migrateToSealed(root: root, key: { throw KeyLocked() }))
        #expect(!marker(root))
        #expect(!SealedFile.isSealed(photo), "the file stays as it was until a key is available")

        #expect(AttachmentSandbox.migrateToSealed(root: root, key: { key }))
        #expect(marker(root))
        #expect(try SealedFile.read(url: photo, root: root, key: key) == clear)
    }

    @Test func everyStartDropsPartialPiecesEvenAfterTheMarker() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        #expect(AttachmentSandbox.migrateToSealed(root: root, key: { key }))
        #expect(marker(root))
        // A receive that was cut off by a crash after the migration ran once.
        let piece = root.appendingPathComponent("incoming/ee/chunk-00002.bin")
        try FileManager.default.createDirectory(at: piece.deletingLastPathComponent(), withIntermediateDirectories: true)
        try SealedFile.write(clear, to: piece, root: root, key: key)
        let finished = try put(clear, at: "incoming/ee/photo.jpg", in: root)
        #expect(AttachmentSandbox.migrateToSealed(root: root, key: { key }))
        #expect(!FileManager.default.fileExists(atPath: piece.path))
        #expect(FileManager.default.fileExists(atPath: finished.path), "only the pieces go, not a finished file")
    }

    @Test func aSymbolicLinkIsNotFollowedAndAnOversizedFileDoesNotStayAsPlaintext() throws {
        let root = try makeRoot()
        let outside = try makeRoot()
        defer {
            try? FileManager.default.removeItem(at: root)
            try? FileManager.default.removeItem(at: outside)
        }
        let target = try put(clear, at: "secret.txt", in: outside)
        let link = root.appendingPathComponent("incoming/ff/link.bin")
        try FileManager.default.createDirectory(at: link.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
        let huge = try put(Data(count: SealedFile.maxPlainBytes + 1), at: "incoming/ff/huge.bin", in: root)

        #expect(AttachmentSandbox.migrateToSealed(root: root, key: { key }))
        #expect(try Data(contentsOf: target) == clear, "the file the link points to is untouched")
        #expect(!SealedFile.isSealed(target))
        #expect(!FileManager.default.fileExists(atPath: huge.path), "a file that cannot be sealed is removed, not left in the clear")
    }

    @Test func anEmptyOrMissingTreeIsFine() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        #expect(AttachmentSandbox.migrateToSealed(root: root, key: { throw CocoaError(.fileReadUnknown) }), "nothing to seal needs no key")
        #expect(marker(root))
    }
}
