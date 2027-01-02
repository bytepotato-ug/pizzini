import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

private let sender = Data(repeating: 0x05, count: 33)

private func piece(_ attachment: Data, index: UInt32 = 0, of count: UInt32 = 2) -> FileChunkEnvelope {
    FileChunkEnvelope(
        attachmentId: attachment, totalSize: UInt64(count) * 4, chunkIndex: index, chunkCount: count,
        mime: "application/octet-stream", filename: "a.bin", chunkBytes: Data(repeating: UInt8(index + 1), count: 4))
}

private func freshId() -> Data { Data((0..<16).map { _ in UInt8.random(in: 0...255) }) }

@MainActor
private func freshStore() throws -> ChatStore {
    SealingTestSupport.install()
    SQLiteStorage._resetForTesting()
    let path = NSTemporaryDirectory() + "pizzini-receive-\(UUID()).sqlite"
    _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC7, count: 32))
    return ChatStore()
}

@MainActor
@Suite("Group attachment routing", .serialized)
struct GroupRoutingTests {
    private let group = Data(repeating: 1, count: 16), other = Data(repeating: 2, count: 16)

    @Test("an entry exists exactly while the transfer is open")
    func entryFollowsTheTransfer() throws {
        let store = try freshStore()
        let aid = freshId(), key = sender + aid
        let overlong = FileChunkEnvelope(
            attachmentId: aid, totalSize: 2, chunkIndex: 0, chunkCount: 2, mime: "x/y",
            filename: "a.bin", chunkBytes: Data(repeating: 1, count: 4))
        _ = store.feedGroupChunk(overlong, fromPeer: sender, groupId: group)
        #expect(store.groupAttachmentRouting[key] == nil, "a rejected opener leaves nothing")
        _ = store.feedGroupChunk(piece(aid), fromPeer: sender, groupId: group)
        #expect(store.groupAttachmentRouting[key] == group)
        _ = store.feedGroupChunk(piece(aid), fromPeer: sender, groupId: group)
        #expect(store.groupAttachmentRouting[key] == group, "a duplicate keeps the open transfer bound")
        _ = store.feedGroupChunk(piece(aid, index: 1), fromPeer: sender, groupId: group)
        #expect(store.groupAttachmentRouting[key] == nil)
        _ = store.feedGroupChunk(piece(aid, index: 1), fromPeer: sender, groupId: group)
        #expect(store.groupAttachmentRouting[key] == nil, "a late duplicate adds nothing")
    }

    @Test("changing the group mid-transfer drops the transfer, also after a duplicate")
    func flip() throws {
        let store = try freshStore()
        let aid = freshId()
        _ = store.feedGroupChunk(piece(aid), fromPeer: sender, groupId: group)
        _ = store.feedGroupChunk(piece(aid), fromPeer: sender, groupId: group)
        #expect(store.feedGroupChunk(piece(aid, index: 1), fromPeer: sender, groupId: other) == nil)
        #expect(!store.groupReassembler.isOpen(peer: sender, attachmentId: aid))
        #expect(store.groupAttachmentRouting[sender + aid] == nil)
    }
}

@MainActor
@Suite("A file that cannot be stored is reported", .serialized)
struct AttachmentStorageFailureTests {
    @Test("a failed write is told apart from a cap and reported once")
    func writeFailure() throws {
        SealingTestSupport.install()
        let aid = freshId()
        let reassembler = AttachmentReassembler(namespace: Data("t".utf8))
        // A directory where the piece belongs makes the write fail.
        let dir = try AttachmentSandbox.inboundDirectory(forAttachmentId: aid, owner: Data("t".utf8) + sender)
        try FileManager.default.createDirectory(
            at: dir.appendingPathComponent("chunk-00001.bin/x"), withIntermediateDirectories: true)
        _ = reassembler.feed(envelope: piece(aid), fromPeer: sender)
        guard case .rejected(let reason) = reassembler.feed(envelope: piece(aid, index: 1), fromPeer: sender) else {
            Issue.record("the chunk was accepted")
            return
        }
        #expect(reason == .storageFailed)
        let store = try freshStore()
        #expect(store.shouldReportStorageFailure(aid))
        #expect(!store.shouldReportStorageFailure(aid))
    }
}

@MainActor
@Suite("Received files stay within a budget", .serialized)
struct AttachmentBudgetTests {
    private func item(_ sender: UInt8, _ size: UInt64, _ age: TimeInterval, _ path: String) -> AttachmentBudget.Item {
        .init(sender: Data([sender]), size: size, date: Date(timeIntervalSince1970: 1_000 - age), path: path)
    }

    @Test("a sender over the limit loses their own oldest files")
    func perSender() {
        let items = [item(1, 60, 30, "old"), item(1, 60, 20, "mid"), item(1, 60, 10, "new"), item(2, 60, 99, "other")]
        #expect(AttachmentBudget.evictions(items, perSender: 130, total: 1_000) == ["old"])
    }

    @Test("over the total, whoever holds most loses first")
    func total() {
        let items = [item(1, 50, 20, "a-old"), item(1, 50, 10, "a-new"), item(2, 40, 99, "b")]
        #expect(AttachmentBudget.evictions(items, perSender: 100, total: 100) == ["a-old"])
    }

    @Test("the only file of a sender is kept however large")
    func onlyFile() {
        #expect(AttachmentBudget.evictions([item(1, 500, 1, "x")], perSender: 100, total: 1_000).isEmpty)
    }

    @Test("the store deletes the bytes and keeps the row")
    func storeEvicts() throws {
        let store = try freshStore()
        let reassembler = AttachmentReassembler(namespace: Data("budget".utf8))
        var contact = Contact(identityPub: sender, displayName: "S", sessionEstablished: true, addedAt: Date())
        var urls: [URL] = []
        for age in [20.0, 10.0] {
            let aid = freshId()
            guard case .complete(let done) = reassembler.feed(envelope: piece(aid, of: 1), fromPeer: sender) else {
                Issue.record("not assembled")
                return
            }
            urls.append(done.url)
            let info = AttachmentInfo(
                attachmentId: aid, filename: "a.bin", byteSize: 4, mime: "x/y", tier: done.tier,
                sandboxRelativePath: store.sandboxRelativePath(forURL: done.url), isInbound: true)
            contact.log.append(PersistedMessage(
                side: .peer, text: "", kind: .attachment, bytes: 4,
                timestamp: Date().addingTimeInterval(-age), attachment: info))
        }
        store.state.contacts.append(contact)
        store.enforceReceivedAttachmentBudget(perSender: 6, total: 100)
        #expect(!FileManager.default.fileExists(atPath: urls[0].path))
        #expect(FileManager.default.fileExists(atPath: urls[1].path))
        #expect(store.state.contacts[0].log.count == 2)
    }
}

@Suite("Received media types are cleaned")
struct AttachmentMimeTests {
    struct Row: Decodable, Sendable { let input: String; let expected: String }

    static let rows: [Row] = {
        struct File: Decodable { let safe_mime: [Row] }
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("client-core/tests/vectors/attachment_media_vectors.json")
        return (try? JSONDecoder().decode(File.self, from: Data(contentsOf: url)))?.safe_mime ?? []
    }()

    @Test("the shared vectors are present")
    func present() { #expect(Self.rows.count >= 20) }

    @Test("safe_mime vectors", arguments: rows)
    func replay(_ row: Row) {
        #expect(AttachmentMime.safe(row.input) == row.expected)
    }

    @Test("a received group file is stored with the cleaned type")
    func groupRow() {
        var group = ChatGroup(
            id: Data(repeating: 1, count: 16), displayName: "g", members: [], createdAt: Date(), currentEpoch: 0,
            lastOpDigest: Data(repeating: 0, count: 32), pendingOps: [], log: [], lastSeenAt: nil, lastMessageAt: nil,
            myCurrentDistributionId: nil, memberDistributionIds: [:], sentSinceRotation: 0, lastRotatedAt: Date(),
            recentOpDigests: [:])
        let row = group.appendIncomingAttachment(
            attachmentId: Data(repeating: 2, count: 16), filename: "a.png", byteSize: 1,
            mime: "image/png; x=\n", tier: .mediaStripAndWarn, sandboxRelativePath: nil, senderPeerId: sender)
        #expect(row.attachment?.mime == AttachmentMime.fallback)
    }
}
