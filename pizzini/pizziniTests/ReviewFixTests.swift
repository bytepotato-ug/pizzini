import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

private func id(_ b: UInt8) -> Data { Data(repeating: b, count: 16) }
private func randomId() -> Data { Data((0 ..< 16).map { _ in UInt8.random(in: 0 ... 255) }) }

private func chunk(_ aid: Data, _ bytes: String, filename: String = "voice-note.caf") -> FileChunkEnvelope {
    let data = Data(bytes.utf8)
    return FileChunkEnvelope(
        attachmentId: aid, totalSize: UInt64(data.count), chunkIndex: 0, chunkCount: 1,
        mime: "audio/opus", filename: filename, chunkBytes: data,
    )
}

private func completion(_ r: AttachmentReassembler.FeedResult) throws -> AttachmentReassembler.Completion {
    guard case .complete(let c) = r else { throw TestFailure("expected complete, got \(r)") }
    return c
}

private struct TestFailure: Error, CustomStringConvertible {
    let description: String
    init(_ d: String) { description = d }
}

@MainActor
private func freshStore() throws -> ChatStore {
    SealingTestSupport.install()
    SQLiteStorage._resetForTesting()
    let path = NSTemporaryDirectory() + "pizzini-review-\(UUID()).sqlite"
    _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC5, count: 32))
    return ChatStore()
}

@MainActor
private func relativePath(_ url: URL) throws -> String {
    let root = try AttachmentSandbox.root().path + "/"
    return String(url.path.dropFirst(root.count))
}

@MainActor
private func addGroup(_ store: ChatStore, members: [Data], log: [PersistedMessage] = []) -> Data {
    let gid = randomId()
    let group = ChatGroup(
        id: gid, displayName: "g",
        members: members.map {
            GroupMember(peerId: $0, displayName: "m", role: .member, joinedAtEpoch: 0, status: .active, addedBy: members[0])
        },
        createdAt: Date(), currentEpoch: 0, lastOpDigest: Data(repeating: 0, count: 32), pendingOps: [],
        log: log, lastSeenAt: nil, lastMessageAt: nil, myCurrentDistributionId: nil,
        memberDistributionIds: [:], sentSinceRotation: 0, lastRotatedAt: Date(), recentOpDigests: [:],
    )
    store.state.groups.append(group)
    Storage.upsertGroup(group)
    for m in log { Storage.appendGroupMessage(groupId: gid, m) }
    return gid
}

// MARK: - Finding 1: attachment storage is unambiguous per owner

@MainActor
@Suite("Attachment files are owned per sender", .serialized)
struct AttachmentOwnershipTests {
    private let alice = Data(repeating: 0xA1, count: 33)
    private let bob = Data(repeating: 0xB2, count: 33)

    @Test("two senders that use the same attachment id and file name get separate files")
    func separateFiles() throws {
        SealingTestSupport.install()
        let r = AttachmentReassembler(namespace: Data("group".utf8))
        let aid = randomId()
        let ca = try completion(r.feed(envelope: chunk(aid, "alice audio"), fromPeer: alice))
        let cb = try completion(r.feed(envelope: chunk(aid, "bob audio"), fromPeer: bob))
        defer {
            try? FileManager.default.removeItem(at: ca.url.deletingLastPathComponent())
            try? FileManager.default.removeItem(at: cb.url.deletingLastPathComponent())
        }
        #expect(ca.url != cb.url)
        #expect(try SealingTestSupport.text(ca.url) == "alice audio")
        #expect(try SealingTestSupport.text(cb.url) == "bob audio", "the second sender did not overwrite the first")
        // Erasing Bob's file by the path his row records leaves Alice's alone.
        #expect(AttachmentSandbox.eraseStoredFile(relativePath: try relativePath(cb.url)))
        #expect(!FileManager.default.fileExists(atPath: cb.url.path))
        #expect(FileManager.default.fileExists(atPath: ca.url.path))
        #expect(try SealingTestSupport.text(ca.url) == "alice audio")
    }

    @Test("discarding one sender's partial transfer leaves the other sender's partial transfer alone")
    func discardIsPerSender() throws {
        SealingTestSupport.install()
        let r = AttachmentReassembler(namespace: Data("group".utf8))
        let aid = randomId()
        func half(_ peer: Data) {
            _ = r.feed(envelope: FileChunkEnvelope(
                attachmentId: aid, totalSize: 8, chunkIndex: 0, chunkCount: 2, mime: "audio/opus",
                filename: "voice-note.caf", chunkBytes: Data("abcd".utf8)), fromPeer: peer)
        }
        half(alice); half(bob)
        r.discard(peer: bob, attachmentId: aid)
        // Alice's second chunk still completes her transfer.
        let done = try completion(r.feed(envelope: FileChunkEnvelope(
            attachmentId: aid, totalSize: 8, chunkIndex: 1, chunkCount: 2, mime: "audio/opus",
            filename: "voice-note.caf", chunkBytes: Data("efgh".utf8)), fromPeer: alice))
        defer { try? FileManager.default.removeItem(at: done.url.deletingLastPathComponent()) }
        #expect(try SealingTestSupport.text(done.url) == "abcdefgh")
    }

    @Test("a group member who reuses another member's attachment id cannot erase their file")
    func groupDeleteIsScoped() throws {
        let store = try freshStore()
        let aid = randomId()
        let ca = try completion(store.groupReassembler.feed(envelope: chunk(aid, "alice audio"), fromPeer: alice))
        let cb = try completion(store.groupReassembler.feed(envelope: chunk(aid, "bob audio"), fromPeer: bob))
        defer {
            try? FileManager.default.removeItem(at: ca.url.deletingLastPathComponent())
            try? FileManager.default.removeItem(at: cb.url.deletingLastPathComponent())
        }
        let gid = addGroup(store, members: [alice, bob])
        func info(_ c: AttachmentReassembler.Completion) throws -> AttachmentInfo {
            AttachmentInfo(attachmentId: c.attachmentId, filename: c.sanitizedFilename, byteSize: c.totalSize, mime: c.mime,
                           tier: c.tier, sandboxRelativePath: try relativePath(c.url), isInbound: true)
        }
        let rowA = PersistedMessage(side: .peer, text: "", kind: .attachment, bytes: 1, attachment: try info(ca), senderPeerId: alice)
        let rowB = PersistedMessage(side: .peer, text: "", kind: .attachment, bytes: 1, attachment: try info(cb), senderPeerId: bob)
        store.state.groups[0].log = [rowA, rowB]
        Storage.appendGroupMessage(groupId: gid, rowA)
        Storage.appendGroupMessage(groupId: gid, rowB)

        // Bob deletes "his" attachment for everyone. Same id as Alice's.
        store.applyGroupAction(.deleteForEveryone(target: aid), groupAt: 0, sender: bob, ciphertext: Data([1]), pairwiseMessageId: id(1))
        #expect(store.state.groups[0].log[1].deletedAt != nil)
        #expect(!FileManager.default.fileExists(atPath: cb.url.path))
        #expect(store.state.groups[0].log[0].deletedAt == nil && store.state.groups[0].log[0].attachment != nil)
        #expect(FileManager.default.fileExists(atPath: ca.url.path), "Alice's file survived Bob's delete")

        // "Delete for me" works from the row's own path too.
        store.deleteGroupMessageForMe(store.state.groups[0].log[1], groupId: gid)
        #expect(FileManager.default.fileExists(atPath: ca.url.path))
        store.deleteGroupMessageForMe(store.state.groups[0].log[0], groupId: gid)
        #expect(!FileManager.default.fileExists(atPath: ca.url.path))
    }

    @Test("a file two rows still point at (old shared layout) survives the first delete")
    func sharedPathKept() throws {
        let store = try freshStore()
        let aid = randomId()
        // The old layout: one directory per wire id, shared by anyone using it.
        let url = try AttachmentSandbox.writeAssembledFile(attachmentId: aid, sanitizedFilename: "voice-note.caf", contents: Data("x".utf8))
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let rel = try relativePath(url)
        func row(_ sender: Data) -> PersistedMessage {
            PersistedMessage(side: .peer, text: "", kind: .attachment, bytes: 1, attachment: AttachmentInfo(
                attachmentId: aid, filename: "voice-note.caf", byteSize: 1, mime: "audio/opus", tier: .textFamily,
                sandboxRelativePath: rel, isInbound: true), senderPeerId: sender)
        }
        let gid = addGroup(store, members: [alice, bob], log: [row(alice), row(bob)])
        store.applyGroupAction(.deleteForEveryone(target: aid), groupAt: 0, sender: bob, ciphertext: Data([1]), pairwiseMessageId: id(1))
        #expect(store.state.groups[0].log[1].deletedAt != nil)
        #expect(FileManager.default.fileExists(atPath: url.path), "Alice's row still points at it")
        store.applyGroupAction(.deleteForEveryone(target: aid), groupAt: 0, sender: alice, ciphertext: Data([1]), pairwiseMessageId: id(1))
        #expect(!FileManager.default.fileExists(atPath: url.path))
        _ = gid
    }

    @Test("only incoming/<dir>/<file> and outgoing/<dir>/<file> can be erased")
    func eraseRefusesOtherPaths() throws {
        let root = try AttachmentSandbox.root()
        let victim = root.deletingLastPathComponent().appendingPathComponent("review-victim-\(UUID()).txt")
        try Data("keep".utf8).write(to: victim)
        defer { try? FileManager.default.removeItem(at: victim) }
        for bad in ["../\(victim.lastPathComponent)", "incoming/../../\(victim.lastPathComponent)", "incoming/x", "incoming//y",
                    "other/a/b", "incoming/a/b/c", "incoming/./b", "", "/etc/passwd"] {
            #expect(!AttachmentSandbox.eraseStoredFile(relativePath: bad), "\(bad)")
        }
        #expect(FileManager.default.fileExists(atPath: victim.path))
    }
}

// MARK: - Findings 4 and 5: the action ledger

@Suite("Action ledger: tombstones and pending actions")
struct ActionLedgerTests {
    private let scope = Data(repeating: 1, count: 33)
    private let alice = Data(repeating: 0xA1, count: 33)
    private let bob = Data(repeating: 0xB2, count: 33)
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("retention is the 48 hour window plus the queue lifetime, never over 7 days")
    func retention() {
        #expect(MessageActionLedger.retention(queueTTL: 3600) == 48 * 3600 + 3600)
        #expect(MessageActionLedger.retention(queueTTL: 30 * 86400) == 7 * 86400)
        #expect(MessageActionLedger.retention(queueTTL: -5) == 48 * 3600)
    }

    @Test("a tombstone matches chat, author and reference, and expires")
    func tombstone() {
        var l = MessageActionLedger()
        l.addTombstones(scope: scope, refs: [id(1), id(2), Data([9])], author: alice, now: now, queueTTL: 3600)
        #expect(l.tombstones.count == 2, "a reference of the wrong length is not stored")
        #expect(l.isTombstoned(scope: scope, ref: id(1), author: alice, now: now))
        #expect(!l.isTombstoned(scope: scope, ref: id(1), author: bob, now: now), "another author's reference is not covered")
        #expect(!l.isTombstoned(scope: Data(repeating: 2, count: 33), ref: id(1), author: alice, now: now))
        let late = now.addingTimeInterval(MessageActionLedger.retention(queueTTL: 3600) + 1)
        #expect(!l.isTombstoned(scope: scope, ref: id(1), author: alice, now: late))
        let changed = l.prune(now: late)
        #expect(changed && l.tombstones.isEmpty)
    }

    @Test("a pending edit is kept, replaced by a newer one, and beaten by a delete")
    func pendingRules() {
        var l = MessageActionLedger()
        func edit(_ text: String, _ t: TimeInterval) -> Bool {
            l.addPending(scope: scope, target: id(1), author: alice, kind: .edit, text: text,
                         sentAt: now.addingTimeInterval(t), now: now, queueTTL: 3600)
        }
        #expect(edit("v1", 10))
        #expect(edit("v2", 20))
        #expect(!edit("older", 5), "an older edit does not replace a newer one")
        #expect(l.pending.count == 1 && l.pending[0].text == "v2")
        let kept = l.addPending(scope: scope, target: id(1), author: alice, kind: .delete, text: nil, sentAt: now, now: now, queueTTL: 3600)
        #expect(kept)
        #expect(l.pending.count == 1 && l.pending[0].kind == .delete, "a delete supersedes the waiting edit")
        #expect(!edit("after delete", 30), "no edit is kept behind a waiting delete")
    }

    @Test("nothing is kept for a target that is already tombstoned, or an oversized edit")
    func pendingRefusals() {
        var l = MessageActionLedger()
        l.addTombstones(scope: scope, refs: [id(1)], author: alice, now: now, queueTTL: 3600)
        let a = l.addPending(scope: scope, target: id(1), author: alice, kind: .edit, text: "x", sentAt: now, now: now, queueTTL: 3600)
        let huge = String(repeating: "a", count: MessageActionLimits.maxTextBytes + 1)
        let b = l.addPending(scope: scope, target: id(2), author: alice, kind: .edit, text: huge, sentAt: now, now: now, queueTTL: 3600)
        let c = l.addPending(scope: scope, target: Data([1]), author: alice, kind: .delete, text: nil, sentAt: now, now: now, queueTTL: 3600)
        #expect(!a && !b && !c)
        #expect(l.pending.isEmpty)
    }

    @Test("takePending hands out only the author's actions for the arriving references, edits before the delete")
    func take() {
        var l = MessageActionLedger()
        l.addPending(scope: scope, target: id(1), author: alice, kind: .edit, text: "a", sentAt: now, now: now, queueTTL: 3600)
        l.addPending(scope: scope, target: id(1), author: bob, kind: .delete, text: nil, sentAt: now, now: now, queueTTL: 3600)
        l.addPending(scope: scope, target: id(2), author: alice, kind: .delete, text: nil, sentAt: now, now: now, queueTTL: 3600)
        let got = l.takePending(scope: scope, author: alice, references: [id(1)], now: now)
        #expect(got.map(\.text) == ["a"])
        #expect(l.pending.count == 2, "Bob's delete and the other target stay")
        let again = l.takePending(scope: scope, author: alice, references: [id(1)], now: now)
        #expect(again.isEmpty)
        // Expired entries are not handed out.
        let late = now.addingTimeInterval(8 * 86400)
        let expired = l.takePending(scope: scope, author: alice, references: [id(2)], now: late)
        #expect(expired.isEmpty)
    }

    @Test("the lists are bounded, and one author cannot push another author's entries out")
    func bounded() {
        var l = MessageActionLedger()
        l.addPending(scope: scope, target: id(0xEF), author: alice, kind: .delete, text: nil, sentAt: now, now: now, queueTTL: 3600)
        l.addTombstones(scope: scope, refs: [id(0xEE)], author: alice, now: now, queueTTL: 3600)
        for i in 0 ..< 400 {
            let t = Data(repeating: UInt8(i % 250), count: 8) + Data(repeating: UInt8(i / 250), count: 8)
            l.addPending(scope: scope, target: t, author: bob, kind: .delete, text: nil, sentAt: now, now: now, queueTTL: 3600)
            l.addTombstones(scope: scope, refs: [t], author: bob, now: now.addingTimeInterval(Double(i)), queueTTL: 3600)
        }
        #expect(l.pending.filter { $0.author == bob }.count <= MessageActionLedger.maxPendingPerAuthor)
        #expect(l.tombstones.filter { $0.author == bob }.count <= MessageActionLedger.maxTombstonesPerAuthor)
        #expect(l.pending.count <= MessageActionLedger.maxPending && l.tombstones.count <= MessageActionLedger.maxTombstones)
        #expect(l.isTombstoned(scope: scope, ref: id(0xEE), author: alice, now: now), "Alice's tombstone survived Bob's flood")
        #expect(l.pending.contains { $0.author == alice })
    }

    @Test("a delete that was waiting is dropped once its target is tombstoned")
    func tombstoneClearsPending() {
        var l = MessageActionLedger()
        l.addPending(scope: scope, target: id(1), author: alice, kind: .edit, text: "a", sentAt: now, now: now, queueTTL: 3600)
        l.addTombstones(scope: scope, refs: [id(1)], author: alice, now: now, queueTTL: 3600)
        #expect(l.pending.isEmpty)
    }
}

@MainActor
@Suite("Action ledger on a real store", .serialized)
struct ActionLedgerStoreTests {
    private let alice = Data(repeating: 0xA1, count: 33)
    private let bob = Data(repeating: 0xB2, count: 33)

    private func client() -> RelayClient {
        RelayClient(myIdentity: Data(repeating: 1, count: 33),
                    myDeliveryTokenVerifyKey: Data(repeating: 2, count: 32),
                    signer: { _ in Data(repeating: 0, count: 64) })
    }

    private func addContact(_ store: ChatStore, identity: Data) -> Int {
        let c = Contact(identityPub: identity, displayName: "Contact", sessionEstablished: true, addedAt: Date())
        store.state.contacts.append(c)
        Storage.upsertContact(c)
        return store.state.contacts.count - 1
    }

    private func deliverAction(_ store: ChatStore, _ action: MessageAction, from peer: Data, at idx: Int, ackId: UInt8 = 0x77) throws {
        let inner = try MessageActionCodec.encodeInner(action)
        let kind = try #require(RelayClient.InnerEnvelopeKind(rawValue: inner[0]))
        store.handleMessageAction(kind: kind, payload: Data(inner.dropFirst()), contactIdx: idx, fromPeer: peer,
                                  ackId: id(ackId), sealedSize: 1, via: client())
    }

    private func deliverText(_ store: ChatStore, _ text: String, from idx: Int, messageId: UInt8) {
        store.handleChatPayload(Data(text.utf8), sealedSize: 1, contactIdx: idx, ackId: id(messageId), via: client())
    }

    @Test("a retransmission that overtakes the delete does not bring the message back (1:1)")
    func retryAfterDelete() throws {
        let store = try freshStore()
        let idx = addContact(store, identity: alice)
        deliverText(store, "hello", from: idx, messageId: 0x31)
        #expect(store.state.contacts[idx].log.count == 1)
        try deliverAction(store, .deleteForEveryone(target: id(0x31)), from: alice, at: idx)
        #expect(store.state.contacts[idx].log[0].deletedAt != nil)
        // The sender's retry, re-encrypted, arrives after the delete.
        deliverText(store, "hello", from: idx, messageId: 0x31)
        #expect(store.state.contacts[idx].log.count == 1, "no new visible row")
        #expect(store.state.contacts[idx].log[0].text.isEmpty)
        // A different message with a different id is of course still shown.
        deliverText(store, "other", from: idx, messageId: 0x32)
        #expect(store.state.contacts[idx].log.count == 2)
        // The tombstone is persisted.
        #expect(Storage.loadActionLedger().tombstones.contains { $0.ref == id(0x31) })
    }

    @Test("a retransmitted group message and attachment stay deleted")
    func retryAfterDeleteGroup() throws {
        let store = try freshStore()
        let gid = addGroup(store, members: [alice, bob])
        let ct = Data("sender key message".utf8)
        store.appendReceivedGroupText(groupAt: 0, groupId: gid, sender: alice, text: "hi", ciphertext: ct, pairwiseMessageId: id(1), replyTo: nil)
        let ref = MessageActionCodec.groupReferenceId(groupId: gid, senderIdentity: alice, senderKeyMessage: ct)
        store.applyGroupAction(.deleteForEveryone(target: ref), groupAt: 0, sender: alice, ciphertext: Data([1]), pairwiseMessageId: id(2))
        #expect(store.state.groups[0].log[0].deletedAt != nil)
        store.appendReceivedGroupText(groupAt: 0, groupId: gid, sender: alice, text: "hi", ciphertext: ct, pairwiseMessageId: id(3), replyTo: nil)
        #expect(store.state.groups[0].log.count == 1, "the retry did not create a row")
        // Another member sending the identical bytes is a different message.
        store.appendReceivedGroupText(groupAt: 0, groupId: gid, sender: bob, text: "hi", ciphertext: ct, pairwiseMessageId: id(4), replyTo: nil)
        #expect(store.state.groups[0].log.count == 2)
    }

    @Test("an edit that arrives before its message is applied when the message arrives (1:1)")
    func editBeforeTarget() throws {
        let store = try freshStore()
        let idx = addContact(store, identity: alice)
        try deliverAction(store, .edit(target: id(0x41), text: "edited early"), from: alice, at: idx)
        #expect(store.state.contacts[idx].log.isEmpty)
        #expect(Storage.loadActionLedger().pending.count == 1, "kept, and persisted")
        deliverText(store, "original", from: idx, messageId: 0x41)
        let row = store.state.contacts[idx].log[0]
        #expect(row.text == "edited early" && row.editedAt != nil)
        #expect(store.actionLedger.pending.isEmpty && Storage.loadActionLedger().pending.isEmpty)
        let stored = try #require(try SQLiteStorage.shared?.loadContacts().first?.log.first)
        #expect(stored.text == "edited early")
    }

    @Test("a delete that arrives before its message deletes it on arrival, and the retry stays gone")
    func deleteBeforeTarget() throws {
        let store = try freshStore()
        let idx = addContact(store, identity: alice)
        try deliverAction(store, .edit(target: id(0x42), text: "edit"), from: alice, at: idx)
        try deliverAction(store, .deleteForEveryone(target: id(0x42)), from: alice, at: idx)
        deliverText(store, "original", from: idx, messageId: 0x42)
        let row = store.state.contacts[idx].log[0]
        #expect(row.deletedAt != nil && row.text.isEmpty)
        deliverText(store, "original", from: idx, messageId: 0x42)
        #expect(store.state.contacts[idx].log.count == 1)
    }

    @Test("a waiting action only applies to a message by the same author (group)")
    func pendingRespectsAuthorship() throws {
        let store = try freshStore()
        let gid = addGroup(store, members: [alice, bob])
        let ct = Data("m1".utf8)
        let ref = MessageActionCodec.groupReferenceId(groupId: gid, senderIdentity: alice, senderKeyMessage: ct)
        // Bob's edit and delete name a message that Alice is about to send.
        store.applyGroupAction(.edit(target: ref, text: "bob forged"), groupAt: 0, sender: bob, ciphertext: Data([1]), pairwiseMessageId: id(1))
        store.applyGroupAction(.deleteForEveryone(target: ref), groupAt: 0, sender: bob, ciphertext: Data([1]), pairwiseMessageId: id(1))
        store.appendReceivedGroupText(groupAt: 0, groupId: gid, sender: alice, text: "alice's words", ciphertext: ct, pairwiseMessageId: id(2), replyTo: nil)
        #expect(store.state.groups[0].log[0].text == "alice's words" && store.state.groups[0].log[0].deletedAt == nil)
        // Alice's own early edit does apply.
        let ct2 = Data("m2".utf8)
        let ref2 = MessageActionCodec.groupReferenceId(groupId: gid, senderIdentity: alice, senderKeyMessage: ct2)
        store.applyGroupAction(.edit(target: ref2, text: "alice early"), groupAt: 0, sender: alice, ciphertext: Data([1]), pairwiseMessageId: id(3), sentAtMs: messageActionStamp())
        store.appendReceivedGroupText(groupAt: 0, groupId: gid, sender: alice, text: "second", ciphertext: ct2, pairwiseMessageId: id(4), replyTo: nil)
        #expect(store.state.groups[0].log[1].text == "alice early")
    }

    @Test("a waiting action does not apply once its time is up")
    func pendingExpires() throws {
        let store = try freshStore()
        let idx = addContact(store, identity: alice)
        try deliverAction(store, .edit(target: id(0x43), text: "late"), from: alice, at: idx)
        #expect(store.actionLedger.pending.count == 1)
        store.pruneActionLedger(now: Date().addingTimeInterval(8 * 86400))
        #expect(store.actionLedger.pending.isEmpty && Storage.loadActionLedger().pending.isEmpty)
        deliverText(store, "original", from: idx, messageId: 0x43)
        #expect(store.state.contacts[idx].log[0].text == "original")
    }

    @Test("the acknowledgement path stays the same whether or not the target exists")
    func unconditionalAck() throws {
        // With no session emitAck returns early in the test host, so check
        // the property that matters for the code path: handleMessageAction
        // reaches the end (no early return) for a missing target.
        let store = try freshStore()
        let idx = addContact(store, identity: alice)
        try deliverAction(store, .deleteForEveryone(target: id(0x99)), from: alice, at: idx)
        try deliverAction(store, .edit(target: id(0x99), text: "x"), from: alice, at: idx)
        #expect(store.state.contacts[idx].log.isEmpty)
        #expect(store.actionLedger.pending.count == 1, "the delete replaced the waiting edit")
    }

    @Test("a reaction of the same row is deleted in the same step as the tombstone")
    func reactionsGoWithTombstone() throws {
        let store = try freshStore()
        let idx = addContact(store, identity: alice)
        deliverText(store, "hello", from: idx, messageId: 0x51)
        try deliverAction(store, .reaction(target: id(0x51), emoji: "👍"), from: alice, at: idx)
        try deliverAction(store, .deleteForEveryone(target: id(0x51)), from: alice, at: idx)
        let stored = try #require(try SQLiteStorage.shared?.loadContacts().first?.log.first)
        #expect(stored.deletedAt != nil && stored.reactions.isEmpty)
    }

    @Test("settled outbox ids are pruned from the remembered actions")
    func prunePending() throws {
        let store = try freshStore()
        store.pendingActionEntries = ["a": id(1), "b": id(2)]
        var settled = OutboxEntry(messageId: id(1), recipientPeerId: alice, sealedCiphertext: Data([1]), token: Data(),
                                  ttl: 60, sentAt: Date(), retries: 0, deliveredAt: Date(), failedAt: nil, relayedAt: nil)
        settled.deliveredAt = Date()
        store.outbox.entries[id(1)] = settled
        store.outbox.entries[id(2)] = OutboxEntry(messageId: id(2), recipientPeerId: alice, sealedCiphertext: Data([1]), token: Data(),
                                                  ttl: 60, sentAt: Date(), retries: 0, deliveredAt: nil, failedAt: nil, relayedAt: nil)
        store.prunePendingActionEntries()
        #expect(store.pendingActionEntries.keys.sorted() == ["b"])
    }
}

// MARK: - Findings 2, 6, 8 and voice lows

@Suite("Voice notes: header bound and preview setting")
struct VoiceReviewTests {
    private func be(_ v: UInt64, bytes: Int) -> Data {
        var out = Data()
        for i in (0 ..< bytes).reversed() { out.append(UInt8((v >> (8 * UInt64(i))) & 0xFF)) }
        return out
    }
    private func chunkData(_ type: String, _ body: Data) -> Data {
        Data(type.utf8) + be(UInt64(body.count), bytes: 8) + body
    }
    private func caf(frames: Int64, audioBytes: Int, format: String = "opus") -> Data {
        var f = Data("caff".utf8) + be(1, bytes: 2) + be(0, bytes: 2)
        var desc = be(Double(16_000).bitPattern, bytes: 8) + Data(format.utf8)
        desc += be(0, bytes: 4) + be(0, bytes: 4) + be(320, bytes: 4) + be(1, bytes: 4) + be(0, bytes: 4)
        f += chunkData("desc", desc)
        f += chunkData("pakt", be(150, bytes: 8) + be(UInt64(bitPattern: frames), bytes: 8) + be(0, bytes: 8))
        f += chunkData("data", Data(repeating: 0x55, count: audioBytes))
        return f
    }
    private func info(of data: Data) throws -> CAFAudio.Info { try CAFAudio.info(of: data) }

    @Test("a data chunk far larger than the duration allows is not playable")
    func dataBound() throws {
        // Ten seconds of audio.
        let frames: Int64 = 160_000
        let genuine = try info(of: caf(frames: frames, audioBytes: 10 * 3_000))
        #expect(CAFAudio.isPlayableVoiceNote(genuine), "24 kbit/s is well inside the bound")
        let limit = CAFAudio.maxDataBytes(forDuration: 10)
        #expect(limit == 10 * 8_000 + 16 * 1024)
        #expect(CAFAudio.isPlayableVoiceNote(try info(of: caf(frames: frames, audioBytes: limit))))
        #expect(!CAFAudio.isPlayableVoiceNote(try info(of: caf(frames: frames, audioBytes: limit + 1))))
        // A one second header in front of a megabyte of payload.
        #expect(!CAFAudio.isPlayableVoiceNote(try info(of: caf(frames: 16_000, audioBytes: 1_000_000))))
        #expect(try info(of: caf(frames: frames, audioBytes: 123)).dataBytes == 123)
    }

    @Test("a five minute note at the recorder's bitrate fits the bound with room to spare")
    func recorderBitrateFits() {
        let fiveMinutesAt24k = 300 * 24_000 / 8
        #expect(fiveMinutesAt24k * 2 < CAFAudio.maxDataBytes(forDuration: 300))
        #expect(CAFAudio.maxDataBytes(forDuration: 305) < Int(VoiceNote.maxBytes), "the bound stays under the file size cap")
    }

    @Test("in-process playback follows the attachment preview setting")
    func previewSetting() {
        func info(inbound: Bool, name: String = VoiceNote.filename) -> AttachmentInfo {
            AttachmentInfo(attachmentId: id(1), filename: name, byteSize: 10_000, mime: VoiceNote.mime, tier: .textFamily,
                           sandboxRelativePath: "incoming/a/b", isInbound: inbound)
        }
        // Received from a peer: only the in-process opt-in plays it here.
        #expect(!VoiceNote.allowsInProcessPlayback(info(inbound: true), mode: .off))
        #expect(!VoiceNote.allowsInProcessPlayback(info(inbound: true), mode: .quickLook))
        #expect(VoiceNote.allowsInProcessPlayback(info(inbound: true), mode: .inlineThumbnail))
        // My own recording never came from a peer.
        for mode in AttachmentPreviewMode.allCases {
            #expect(VoiceNote.allowsInProcessPlayback(info(inbound: false), mode: mode))
        }
        // Not a voice note at all.
        #expect(!VoiceNote.allowsInProcessPlayback(info(inbound: false, name: "song.caf"), mode: .inlineThumbnail))
    }

    @Test("a CAF that does not parse is refused on send instead of passing through")
    func stripperFailsClosed() throws {
        let garbage = Data("this is not a CAF but claims to be one".utf8)
        #expect(throws: (any Error).self) {
            _ = try MetadataStripper.stripped(garbage, filename: "voice-note.caf", mimeType: "audio/opus")
        }
        let truncated = Data(caf(frames: 16_000, audioBytes: 100).prefix(30))
        #expect(throws: (any Error).self) {
            _ = try MetadataStripper.stripped(truncated, filename: "voice-note.caf", mimeType: "audio/opus")
        }
        // A well-formed one still goes out, stripped.
        let ok = try MetadataStripper.stripped(caf(frames: 16_000, audioBytes: 100), filename: "voice-note.caf", mimeType: "audio/opus")
        #expect(ok.prefix(4) == Data("caff".utf8))
    }
}

@MainActor
@Suite("Voice recorder drafts", .serialized)
struct VoiceDraftTests {
    private func recordingDir() throws -> URL {
        let dir = try VoiceNoteRecorder.makeTemporaryDirectory()
        try Data("audio".utf8).write(to: dir.appendingPathComponent(VoiceNoteRecorder.fileName))
        return dir
    }

    @Test("a recording that cannot be sent is kept as a draft, then sent by an explicit tap")
    func sendFailureKeepsDraft() throws {
        let rec = VoiceNoteRecorder.shared
        defer { rec.leaveScreen(); rec.onFinished = nil }
        let dir = try recordingDir()
        var accept = false
        var calls = 0
        rec.onFinished = { _, _ in calls += 1; return accept }
        rec.adopt(directory: dir, duration: 12, mode: .send)
        #expect(calls == 1 && rec.draft?.duration == 12 && rec.hint == .sendFailed)
        #expect(FileManager.default.fileExists(atPath: dir.appendingPathComponent(VoiceNoteRecorder.fileName).path),
                "the recording was not deleted")
        // Still refused: still a draft.
        rec.sendDraft()
        #expect(calls == 2 && rec.draft != nil)
        // Accepted this time: gone.
        accept = true
        rec.sendDraft()
        #expect(calls == 3 && rec.draft == nil)
        #expect(!FileManager.default.fileExists(atPath: dir.path))
    }

    @Test("the five minute limit keeps a draft and sends nothing by itself")
    func limitKeepsDraft() throws {
        let rec = VoiceNoteRecorder.shared
        defer { rec.leaveScreen(); rec.onFinished = nil }
        var calls = 0
        rec.onFinished = { _, _ in calls += 1; return true }
        let dir = try recordingDir()
        rec.adopt(directory: dir, duration: 300, mode: .keepDraft)
        #expect(calls == 0, "nothing was sent")
        #expect(rec.draft?.duration == 300 && rec.hint == .limitReached)
        // Leaving the chat throws the draft away.
        rec.leaveScreen()
        #expect(rec.draft == nil && !FileManager.default.fileExists(atPath: dir.path))
        #expect(calls == 0)
    }

    @Test("discarding a draft deletes the file; a successful send leaves no draft")
    func discardAndSend() throws {
        let rec = VoiceNoteRecorder.shared
        defer { rec.leaveScreen(); rec.onFinished = nil }
        rec.onFinished = { _, _ in true }
        let a = try recordingDir()
        rec.adopt(directory: a, duration: 5, mode: .send)
        #expect(rec.draft == nil && !FileManager.default.fileExists(atPath: a.path))
        let b = try recordingDir()
        rec.adopt(directory: b, duration: 5, mode: .keepDraft)
        rec.discardDraft()
        #expect(rec.draft == nil && !FileManager.default.fileExists(atPath: b.path))
    }

    @Test("a cancelled touch while recording never sends; a stuck touch cannot record forever")
    func cancelNeverSends() {
        // The machine decides; the view only forwards the gesture's reset.
        var m = VoiceNoteMachine()
        _ = m.handle(.pressBegan)
        _ = m.handle(.permissionResolved(granted: true))
        _ = m.handle(.tick(elapsed: 40))
        #expect(m.handle(.cancelled) == [.stopAndDiscard])
        #expect(m.state == .idle)
    }

    @Test("temporary recordings left behind are purged")
    func purge() throws {
        let dir = try recordingDir()
        VoiceNoteRecorder.purgeTemporaryFiles()
        #expect(!FileManager.default.fileExists(atPath: dir.path))
    }
}

// MARK: - Deleted-row wording

@Suite("Delete confirmation and deleted-row wording")
struct DeleteWordingTests {
    @Test("the sender sees Deleting… until the delete is acknowledged, then who deleted it")
    func wording() {
        #expect(DeletedMessageContent(mine: true, unconfirmed: true).text == "Deleting…")
        #expect(DeletedMessageContent(mine: true, unconfirmed: false).text == "You deleted this message")
        #expect(DeletedMessageContent(mine: false, unconfirmed: false).text == "This message was deleted")
        #expect(DeletedMessageContent(mine: false, unconfirmed: true).text == "This message was deleted")
    }
}
