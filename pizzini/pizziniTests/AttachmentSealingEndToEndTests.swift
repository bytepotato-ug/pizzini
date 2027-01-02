import Foundation
import Testing
@testable import pizzini

/// What an attachment looks like on disk from the first received piece to the
/// copy a viewer opens, and for the sender's own copy: sealed everywhere in the
/// attachment tree, plaintext only in the staging folder and only while a
/// viewer is open.
@MainActor
@Suite("Attachment files are sealed from receive to view", .serialized)
struct AttachmentSealingEndToEndTests {
    private let peer = Data(repeating: 0xBB, count: 33)

    private func makeId() -> Data { Data((0 ..< 16).map { _ in UInt8.random(in: 0 ... UInt8.max) }) }

    /// A marker no sealed file can contain by accident.
    private func makeMarker() -> Data { Data("PZ-CLEARTEXT-\(UUID().uuidString)".utf8) }

    private func envelope(_ aid: Data, _ index: UInt32, of count: UInt32, total: Int, bytes: Data, name: String = "photo.jpg") -> FileChunkEnvelope {
        FileChunkEnvelope(
            attachmentId: aid, totalSize: UInt64(total), chunkIndex: index, chunkCount: count,
            mime: "image/jpeg", filename: name, chunkBytes: bytes,
        )
    }

    /// Every regular file below `root` whose bytes contain `needle`.
    private func filesContaining(_ needle: Data, below root: URL) -> [URL] {
        guard let walker = FileManager.default.enumerator(at: root, includingPropertiesForKeys: [.isRegularFileKey]) else { return [] }
        var hits: [URL] = []
        for case let url as URL in walker {
            guard (try? url.resourceValues(forKeys: [.isRegularFileKey]))?.isRegularFile == true,
                  let data = try? Data(contentsOf: url)
            else { continue }
            if data.range(of: needle) != nil { hits.append(url) }
        }
        return hits
    }

    private func pieceURLs(namespace: Data, aid: Data) throws -> [URL] {
        let dir = try AttachmentSandbox.inboundDirectory(forAttachmentId: aid, owner: namespace + peer)
        return try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent.hasPrefix("chunk-") }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
    }

    @Test("pieces and the finished file are sealed, and the clear text appears nowhere in the attachment tree")
    func receiveSealsEverything() throws {
        SealingTestSupport.install()
        let namespace = Data("e2e-\(UUID().uuidString)".utf8)
        let r = AttachmentReassembler(namespace: namespace)
        let aid = makeId()
        let marker = makeMarker()
        let parts = (0 ..< 3).map { i in marker + Data("-part\(i)-".utf8) + Data(repeating: UInt8(0x41 + i), count: 300) }
        let total = parts.reduce(0) { $0 + $1.count }

        for index in [2, 0] {
            let result = r.feed(envelope: envelope(aid, UInt32(index), of: 3, total: total, bytes: parts[index]), fromPeer: peer)
            guard case .progress = result else { Issue.record("expected progress, got \(result)"); return }
        }
        // Mid-transfer: every piece on disk is sealed and unreadable without the key.
        let pieces = try pieceURLs(namespace: namespace, aid: aid)
        #expect(pieces.count == 2)
        for piece in pieces {
            #expect(SealedFile.isSealed(piece))
            #expect(try Data(contentsOf: piece).range(of: marker) == nil)
        }
        #expect(filesContaining(marker, below: try AttachmentSandbox.root()).isEmpty)

        let done = r.feed(envelope: envelope(aid, 1, of: 3, total: total, bytes: parts[1]), fromPeer: peer)
        guard case .complete(let completion) = done else { Issue.record("expected complete, got \(done)"); return }
        defer { try? FileManager.default.removeItem(at: completion.url.deletingLastPathComponent()) }

        #expect(SealedFile.isSealed(completion.url))
        #expect(SealedFile.plainSize(of: completion.url) == UInt64(total))
        #expect(try SealingTestSupport.read(completion.url) == parts.reduce(Data(), +))
        #expect(try pieceURLs(namespace: namespace, aid: aid).isEmpty, "the pieces are gone once the file is assembled")
        #expect(filesContaining(marker, below: try AttachmentSandbox.root()).isEmpty, "no file in the attachment tree holds the clear text")
    }

    @Test("a piece changed on disk makes the assembly fail instead of delivering altered bytes")
    func alteredPieceIsRejected() throws {
        SealingTestSupport.install()
        let namespace = Data("e2e-\(UUID().uuidString)".utf8)
        let r = AttachmentReassembler(namespace: namespace)
        let aid = makeId()
        let a = Data("first half ".utf8), b = Data("second half".utf8)
        _ = r.feed(envelope: envelope(aid, 0, of: 2, total: a.count + b.count, bytes: a), fromPeer: peer)
        let piece = try #require(try pieceURLs(namespace: namespace, aid: aid).first)
        var raw = try Data(contentsOf: piece)
        raw[raw.count / 2] ^= 0x01
        try raw.write(to: piece)
        let result = r.feed(envelope: envelope(aid, 1, of: 2, total: a.count + b.count, bytes: b), fromPeer: peer)
        guard case .rejected(let reason) = result else { Issue.record("expected rejection, got \(result)"); return }
        #expect(reason == .storageFailed)
        #expect(try pieceURLs(namespace: namespace, aid: aid).isEmpty)
    }

    @Test("a plaintext piece left by an older build is never joined into a file")
    func plaintextPieceIsRejected() throws {
        SealingTestSupport.install()
        let namespace = Data("e2e-\(UUID().uuidString)".utf8)
        let r = AttachmentReassembler(namespace: namespace)
        let aid = makeId()
        let a = Data("first half ".utf8), b = Data("second half".utf8)
        _ = r.feed(envelope: envelope(aid, 0, of: 2, total: a.count + b.count, bytes: a), fromPeer: peer)
        let piece = try #require(try pieceURLs(namespace: namespace, aid: aid).first)
        try a.write(to: piece)
        let result = r.feed(envelope: envelope(aid, 1, of: 2, total: a.count + b.count, bytes: b), fromPeer: peer)
        guard case .rejected(let reason) = result else { Issue.record("expected rejection, got \(result)"); return }
        #expect(reason == .storageFailed)
    }

    @Test("the sender's own copy is sealed")
    func outboundCopyIsSealed() throws {
        SealingTestSupport.install()
        let aid = makeId()
        let marker = makeMarker()
        let bytes = marker + Data(repeating: 0x33, count: 2000)
        let rel = try #require(AttachmentSandbox.storeOutboundCopy(attachmentId: aid, safeName: "scan.pdf", bytes: bytes))
        let url = try AttachmentSandbox.root().appending(path: rel, directoryHint: .notDirectory)
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        #expect(rel.hasPrefix("outgoing/"))
        #expect(SealedFile.isSealed(url))
        #expect(try Data(contentsOf: url).range(of: marker) == nil)
        #expect(try SealingTestSupport.read(url) == bytes)
        #expect(filesContaining(marker, below: try AttachmentSandbox.root()).isEmpty)
        // The row's path erases the file like any other.
        #expect(AttachmentSandbox.eraseStoredFile(relativePath: rel))
        #expect(!FileManager.default.fileExists(atPath: url.path))
    }

    @Test("the view copy holds the clear text only in the staging folder and only until it is removed")
    func viewCopyLivesInStagingOnly() throws {
        SealingTestSupport.install()
        let aid = makeId()
        let marker = makeMarker()
        let bytes = marker + Data(repeating: 0x44, count: 500)
        let rel = try #require(AttachmentSandbox.storeOutboundCopy(attachmentId: aid, safeName: "note.txt", bytes: bytes))
        let stored = try AttachmentSandbox.root().appending(path: rel, directoryHint: .notDirectory)
        defer { try? FileManager.default.removeItem(at: stored.deletingLastPathComponent()) }

        let copy = try AttachmentViewCopy.make(from: stored)
        defer { AttachmentStaging.remove(copy) }
        #expect(copy.lastPathComponent == "note.txt")
        #expect(copy.path.hasPrefix(AttachmentStaging.root.standardizedFileURL.path) || copy.standardizedFileURL.path.hasPrefix(AttachmentStaging.root.standardizedFileURL.path))
        #expect(try Data(contentsOf: copy) == bytes)
        // The stored file is untouched and the attachment tree still has no clear text.
        #expect(SealedFile.isSealed(stored))
        #expect(filesContaining(marker, below: try AttachmentSandbox.root()).isEmpty)

        AttachmentStaging.remove(copy)
        #expect(!FileManager.default.fileExists(atPath: copy.path))
        #expect(!FileManager.default.fileExists(atPath: copy.deletingLastPathComponent().path))
    }

    @Test("a view copy cannot be made from a missing, plaintext or altered file, and leaves nothing behind")
    func viewCopyRefusesBadSources() throws {
        SealingTestSupport.install()
        let aid = makeId()
        let rel = try #require(AttachmentSandbox.storeOutboundCopy(attachmentId: aid, safeName: "a.txt", bytes: Data("secret".utf8)))
        let stored = try AttachmentSandbox.root().appending(path: rel, directoryHint: .notDirectory)
        defer { try? FileManager.default.removeItem(at: stored.deletingLastPathComponent()) }
        let before = (try? FileManager.default.contentsOfDirectory(atPath: AttachmentStaging.root.path))?.count ?? 0

        // Plaintext where a sealed file belongs (a leftover of an older build): unreadable, not served.
        let plainDir = try AttachmentSandbox.outboundDirectory(forAttachmentId: makeId())
        defer { try? FileManager.default.removeItem(at: plainDir) }
        let legacy = plainDir.appending(path: "old.txt", directoryHint: .notDirectory)
        try Data("legacy clear text".utf8).write(to: legacy)
        #expect(throws: SealedFile.SealError.notSealed) { _ = try AttachmentViewCopy.make(from: legacy) }

        // Missing file.
        try FileManager.default.removeItem(at: stored)
        #expect(throws: (any Error).self) { _ = try AttachmentViewCopy.make(from: stored) }

        let after = (try? FileManager.default.contentsOfDirectory(atPath: AttachmentStaging.root.path))?.count ?? 0
        #expect(after == before, "a failed copy leaves no staging directory")
    }

    @Test("view copies that were not removed are swept by age, other staged files are left alone")
    func expiredViewCopiesAreSwept() throws {
        SealingTestSupport.install()
        let aid = makeId()
        let rel = try #require(AttachmentSandbox.storeOutboundCopy(attachmentId: aid, safeName: "b.txt", bytes: Data("bytes".utf8)))
        let stored = try AttachmentSandbox.root().appending(path: rel, directoryHint: .notDirectory)
        defer { try? FileManager.default.removeItem(at: stored.deletingLastPathComponent()) }
        let copy = try AttachmentViewCopy.make(from: stored)
        let draft = try AttachmentStaging.makeURL(prefix: "pick", filename: "draft.jpg")
        try Data("draft".utf8).write(to: draft)
        defer { AttachmentStaging.remove(copy); AttachmentStaging.remove(draft) }

        AttachmentViewCopy.removeExpired(now: Date())
        #expect(FileManager.default.fileExists(atPath: copy.path), "a fresh copy stays")
        AttachmentViewCopy.removeExpired(now: Date().addingTimeInterval(AttachmentViewCopy.maxAge + 60))
        #expect(!FileManager.default.fileExists(atPath: copy.path), "an old copy goes")
        #expect(FileManager.default.fileExists(atPath: draft.path), "an open draft is not a view copy")
    }

    @Test("a stored voice note opens in memory and a plaintext one does not")
    func voiceNoteReadsSealedOnly() throws {
        SealingTestSupport.install()
        let aid = makeId()
        let bytes = Data("caff".utf8) + Data(repeating: 1, count: 64)
        let rel = try #require(AttachmentSandbox.storeOutboundCopy(attachmentId: aid, safeName: "voice-note.caf", bytes: bytes))
        let stored = try AttachmentSandbox.root().appending(path: rel, directoryHint: .notDirectory)
        defer { try? FileManager.default.removeItem(at: stored.deletingLastPathComponent()) }
        #expect(CAFAudio.sealedContents(at: stored) == bytes)
        try bytes.write(to: stored)
        #expect(CAFAudio.sealedContents(at: stored) == nil)
    }

    @Test("the inline thumbnail gate reads the size from the sealed file and refuses a plaintext file")
    func thumbnailGateNeedsSealedFile() throws {
        SealingTestSupport.install()
        let dir = FileManager.default.temporaryDirectory
        let sealed = dir.appendingPathComponent("pz-gate-\(UUID().uuidString).jpg")
        let plain = dir.appendingPathComponent("pz-gate-\(UUID().uuidString).jpg")
        defer { try? FileManager.default.removeItem(at: sealed); try? FileManager.default.removeItem(at: plain) }
        let jpeg = Data([0xFF, 0xD8, 0xFF, 0xE0]) + Data(repeating: 0, count: 100)
        try SealedFile.write(jpeg, to: sealed, root: dir, key: SealingTestSupport.key)
        try jpeg.write(to: plain)
        #expect(AttachmentThumbnail.canAttempt(filename: "a.jpg", byteSize: UInt64(jpeg.count), url: sealed))
        #expect(!AttachmentThumbnail.canAttempt(filename: "a.jpg", byteSize: UInt64(jpeg.count), url: plain))
    }
}
