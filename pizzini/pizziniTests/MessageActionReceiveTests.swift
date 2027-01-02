import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

private func id(_ b: UInt8) -> Data { Data(repeating: b, count: 16) }

/// Host-level coverage of the receive paths: a real `ChatStore` over a
/// real SQLCipher store, fed the actual wire bodies. Everything the
/// receiver rules promise is checked through the same functions the
/// relay dispatch calls, including what reaches the database.
@MainActor
@Suite("Message actions: receive path")
struct MessageActionReceiveTests {
    private let alice = Data(repeating: 0xA1, count: 33)
    private let mallory = Data(repeating: 0xEE, count: 33)

    private func freshStore() throws -> ChatStore {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-actions-recv-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC4, count: 32))
        return ChatStore()
    }

    private func client() -> RelayClient {
        RelayClient(myIdentity: Data(repeating: 1, count: 33),
                    myDeliveryTokenVerifyKey: Data(repeating: 2, count: 32),
                    signer: { _ in Data(repeating: 0, count: 64) })
    }

    private func addContact(_ store: ChatStore, identity: Data, log: [PersistedMessage]) -> Int {
        var c = Contact(identityPub: identity, displayName: "Contact", sessionEstablished: true, addedAt: Date())
        c.log = log
        store.state.contacts.append(c)
        Storage.upsertContact(c)
        for m in log { Storage.appendContactMessage(contactId: c.id, m) }
        return store.state.contacts.count - 1
    }

    private func deliver(_ store: ChatStore, _ action: MessageAction, from peer: Data, at idx: Int, ackId: UInt8 = 0x77) throws {
        let inner = try MessageActionCodec.encodeInner(action)
        let kind = try #require(RelayClient.InnerEnvelopeKind(rawValue: inner[0]))
        store.handleMessageAction(
            kind: kind, payload: Data(inner.dropFirst()), contactIdx: idx, fromPeer: peer,
            ackId: id(ackId), sealedSize: 321, via: client(),
        )
    }

    /// The stored log, in the order of the in-memory one (the database
    /// sorts rows with equal timestamps by random row id).
    private func persisted(_ store: ChatStore, _ idx: Int) throws -> [PersistedMessage] {
        let cid = store.state.contacts[idx].id
        let stored = try #require(try SQLiteStorage.shared?.loadContacts().first { $0.id == cid }).log
        return store.state.contacts[idx].log.compactMap { m in stored.first { $0.id == m.id } }
    }

    @Test("edit, delete and reaction from the peer land, persist, and respect authorship")
    func oneToOne() throws {
        let store = try freshStore()
        let now = Date()
        let mine = PersistedMessage(side: .me, text: "my words", kind: .whisper, bytes: 1, timestamp: now, messageId: id(1))
        let theirs = PersistedMessage(side: .peer, text: "their words", kind: .whisper, bytes: 1, timestamp: now, messageId: id(2))
        let idx = addContact(store, identity: alice, log: [mine, theirs])

        // Reaction on my message and on theirs, stored under the peer's identity.
        try deliver(store, .reaction(target: id(1), emoji: "👍"), from: alice, at: idx)
        try deliver(store, .reaction(target: id(2), emoji: "❤️"), from: alice, at: idx)
        #expect(store.state.contacts[idx].log[0].reactions.map(\.emoji) == ["👍"])
        #expect(store.state.contacts[idx].log[0].reactions.first?.reactor == alice)
        var db = try persisted(store, idx)
        #expect(db[0].reactions.map(\.emoji) == ["👍"] && db[1].reactions.map(\.emoji) == ["❤️"])
        // The peer takes it back.
        try deliver(store, .reaction(target: id(1), emoji: nil), from: alice, at: idx)
        #expect(store.state.contacts[idx].log[0].reactions.visible.isEmpty)

        // Edit: allowed on their own message, refused on mine.
        try deliver(store, .edit(target: id(1), text: "forged"), from: alice, at: idx)
        #expect(store.state.contacts[idx].log[0].text == "my words")
        try deliver(store, .edit(target: id(2), text: "their edited words"), from: alice, at: idx)
        #expect(store.state.contacts[idx].log[1].text == "their edited words")
        #expect(store.state.contacts[idx].log[1].editedAt != nil)
        db = try persisted(store, idx)
        #expect(db[1].text == "their edited words" && db[1].editedAt != nil && db[0].text == "my words")

        // Delete: refused on mine, tombstone on theirs, final.
        try deliver(store, .deleteForEveryone(target: id(1)), from: alice, at: idx)
        #expect(store.state.contacts[idx].log[0].deletedAt == nil)
        try deliver(store, .deleteForEveryone(target: id(2)), from: alice, at: idx)
        let t = store.state.contacts[idx].log[1]
        #expect(t.deletedAt != nil && t.text.isEmpty)
        try deliver(store, .edit(target: id(2), text: "resurrected"), from: alice, at: idx)
        #expect(store.state.contacts[idx].log[1].text.isEmpty)
        db = try persisted(store, idx)
        #expect(db[1].deletedAt != nil && db[1].text.isEmpty)
        #expect(db[0].text == "my words" && db[0].deletedAt == nil)
    }

    @Test("a reply becomes a normal peer row that points at its target")
    func reply() throws {
        let store = try freshStore()
        let mine = PersistedMessage(side: .me, text: "question?", kind: .whisper, bytes: 1, messageId: id(1))
        let idx = addContact(store, identity: alice, log: [mine])
        try deliver(store, .reply(target: id(1), text: "answer!"), from: alice, at: idx, ackId: 0x55)
        let log = store.state.contacts[idx].log
        #expect(log.count == 2)
        #expect(log[1].side == .peer && log[1].text == "answer!" && log[1].replyTo == id(1))
        #expect(log[1].messageId == id(0x55), "later actions can target the reply by its message id")
        #expect(try persisted(store, idx)[1].replyTo == id(1))
        // A reply to something we never saw is still shown (quote says unavailable).
        try deliver(store, .reply(target: id(9), text: "orphan"), from: alice, at: idx, ackId: 0x56)
        #expect(store.state.contacts[idx].log.count == 3)
    }

    @Test("delete for everyone erases the stored attachment bytes")
    func deleteErasesAttachment() throws {
        SealingTestSupport.install()
        let store = try freshStore()
        let aid = id(0x33)
        let url = try AttachmentSandbox.writeAssembledFile(attachmentId: aid, sanitizedFilename: "voice-note.caf", contents: Data("audio".utf8))
        let info = AttachmentInfo(attachmentId: aid, filename: "voice-note.caf", byteSize: 5, mime: "audio/opus",
                                  tier: .textFamily, sandboxRelativePath: store.sandboxRelativePath(forURL: url), isInbound: true)
        let row = PersistedMessage(side: .peer, text: "", kind: .attachment, bytes: 5, attachment: info)
        let idx = addContact(store, identity: alice, log: [row])
        #expect(FileManager.default.fileExists(atPath: url.path))
        // Someone else's delete cannot reach it (a different contact's log is not consulted).
        let other = addContact(store, identity: mallory, log: [])
        try deliver(store, .deleteForEveryone(target: aid), from: mallory, at: other)
        #expect(FileManager.default.fileExists(atPath: url.path))
        #expect(store.state.contacts[idx].log[0].deletedAt == nil)
        // The author's delete does.
        try deliver(store, .deleteForEveryone(target: aid), from: alice, at: idx)
        #expect(!FileManager.default.fileExists(atPath: url.path))
        #expect(store.state.contacts[idx].log[0].attachment == nil)
        let db = try persisted(store, idx)
        #expect(db[0].attachment == nil && db[0].deletedAt != nil)
    }

    @Test("malformed or hostile bodies change nothing and never crash")
    func malformed() throws {
        let store = try freshStore()
        let theirs = PersistedMessage(side: .peer, text: "keep", kind: .whisper, bytes: 1, messageId: id(2))
        let idx = addContact(store, identity: alice, log: [theirs])
        let bad: [(RelayClient.InnerEnvelopeKind, Data)] = [
            (.edit, Data()), (.edit, id(2)), (.edit, id(2) + Data([0xFF])),
            (.deleteForEveryone, id(2) + Data([1])), (.deleteForEveryone, Data(count: 3)),
            (.reaction, id(2)), (.reaction, id(2) + Data([5, 0x41])),
            (.reaction, id(2) + Data([1, 0x61])), (.reply, id(2)), (.reply, Data()),
        ]
        for (kind, body) in bad {
            store.handleMessageAction(kind: kind, payload: body, contactIdx: idx, fromPeer: alice,
                                      ackId: id(0x77), sealedSize: 1, via: client())
        }
        let log = store.state.contacts[idx].log
        #expect(log.count == 1 && log[0].text == "keep" && log[0].reactions.isEmpty && log[0].deletedAt == nil)
    }

    @Test("edits and deletes outside the 48 hour window are refused")
    func window() throws {
        let store = try freshStore()
        let old = PersistedMessage(side: .peer, text: "old", kind: .whisper, bytes: 1,
                                   timestamp: Date().addingTimeInterval(-MessageActionLimits.editDeleteWindow - 60), messageId: id(2))
        let idx = addContact(store, identity: alice, log: [old])
        try deliver(store, .edit(target: id(2), text: "late"), from: alice, at: idx)
        try deliver(store, .deleteForEveryone(target: id(2)), from: alice, at: idx)
        #expect(store.state.contacts[idx].log[0].text == "old" && store.state.contacts[idx].log[0].deletedAt == nil)
        // Reactions have no window.
        try deliver(store, .reaction(target: id(2), emoji: "👍"), from: alice, at: idx)
        #expect(store.state.contacts[idx].log[0].reactions.count == 1)
    }

    @Test("group actions: authorship is the sender-key sender; reply rows carry the group reference")
    func groupActions() throws {
        let store = try freshStore()
        let bob = Data(repeating: 0xB2, count: 33)
        let gid = id(0xAA)
        var a = PersistedMessage(side: .peer, text: "alice says", kind: .whisper, bytes: 1, timestamp: Date(), messageId: id(0x31), senderPeerId: alice)
        a.refId = id(0x41)
        let mine = PersistedMessage(side: .me, text: "mine", kind: .whisper, bytes: 1, timestamp: Date(), groupMessageId: id(0x51), replyTo: nil, refId: id(0x61))
        let group = ChatGroup(
            id: gid, displayName: "g",
            members: [
                GroupMember(peerId: alice, displayName: "Alice", role: .admin, joinedAtEpoch: 0, status: .active, addedBy: alice),
                GroupMember(peerId: bob, displayName: "Bob", role: .member, joinedAtEpoch: 0, status: .active, addedBy: alice),
            ],
            createdAt: Date(), currentEpoch: 0, lastOpDigest: Data(repeating: 0, count: 32), pendingOps: [],
            log: [a, mine], lastSeenAt: nil, lastMessageAt: nil, myCurrentDistributionId: nil,
            memberDistributionIds: [:], sentSinceRotation: 0, lastRotatedAt: Date(), recentOpDigests: [:],
        )
        store.state.groups.append(group)
        Storage.upsertGroup(group)
        for m in group.log { Storage.appendGroupMessage(groupId: gid, m) }

        // Bob tries to rewrite Alice's and my messages.
        for target in [id(0x41), id(0x61)] {
            store.applyGroupAction(.edit(target: target, text: "bob was here"), groupAt: 0, sender: bob, ciphertext: Data([1]), pairwiseMessageId: id(1))
            store.applyGroupAction(.deleteForEveryone(target: target), groupAt: 0, sender: bob, ciphertext: Data([1]), pairwiseMessageId: id(1))
        }
        #expect(store.state.groups[0].log[0].text == "alice says" && store.state.groups[0].log[0].deletedAt == nil)
        #expect(store.state.groups[0].log[1].text == "mine" && store.state.groups[0].log[1].deletedAt == nil)
        // Alice may.
        store.applyGroupAction(.edit(target: id(0x41), text: "alice edited"), groupAt: 0, sender: alice, ciphertext: Data([1]), pairwiseMessageId: id(1))
        #expect(store.state.groups[0].log[0].text == "alice edited")
        // Bob reacts to my message; the reaction is stored under Bob.
        store.applyGroupAction(.reaction(target: id(0x61), emoji: "🎉"), groupAt: 0, sender: bob, ciphertext: Data([1]), pairwiseMessageId: id(1))
        #expect(store.state.groups[0].log[1].reactions.first?.reactor == bob)
        // The database orders rows with equal timestamps by random row id, so look rows up by id.
        func stored(_ rowId: UUID) throws -> PersistedMessage {
            try #require(try SQLiteStorage.shared?.loadGroups().first?.log.first { $0.id == rowId })
        }
        #expect(try stored(group.log[1].id).reactions.map(\.emoji) == ["🎉"])
        // Bob replies; the row carries the hash reference and Bob as sender.
        let ct = Data("sender key message".utf8)
        store.applyGroupAction(.reply(target: id(0x41), text: "re: alice"), groupAt: 0, sender: bob, ciphertext: ct, pairwiseMessageId: id(9))
        let reply = store.state.groups[0].log[2]
        #expect(reply.senderPeerId == bob && reply.replyTo == id(0x41) && reply.text == "re: alice")
        #expect(reply.refId == MessageActionCodec.groupReferenceId(groupId: gid, senderIdentity: bob, senderKeyMessage: ct))
        // Alice deletes hers for everyone; the tombstone persists.
        store.applyGroupAction(.deleteForEveryone(target: id(0x41)), groupAt: 0, sender: alice, ciphertext: Data([1]), pairwiseMessageId: id(1))
        #expect(try stored(group.log[0].id).deletedAt != nil)
    }
}
