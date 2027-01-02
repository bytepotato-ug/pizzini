import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

private func id(_ b: UInt8) -> Data { Data(repeating: b, count: 16) }

/// The own-device sync at host level: a real `ChatStore` over a real SQLCipher
/// store, fed the actual wire bodies of `sentTranscript`, `readSync` and
/// `accountSync` the way `handleSiblingEnvelope` hands them on, and the other
/// way round: what a change on this device puts into the sibling backlog.
@MainActor
@Suite("Own-device sync: receive and send at host level")
struct SiblingSyncReceiveTests {
    private let alice = Data(repeating: 0xA1, count: 33)
    private let bob = Data(repeating: 0xB2, count: 33)

    private func freshStore() throws -> ChatStore {
        SealingTestSupport.install()
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-sibling-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC7, count: 32))
        return ChatStore()
    }

    @discardableResult
    private func addContact(_ store: ChatStore, _ identity: Data, log: [PersistedMessage] = [], ttl: UInt32 = 86_400) -> Int {
        var c = Contact(identityPub: identity, displayName: "Contact", sessionEstablished: true, addedAt: Date())
        c.log = log
        c.ttlSeconds = ttl
        store.state.contacts.append(c)
        Storage.upsertContact(c)
        for m in log { Storage.appendContactMessage(contactId: c.id, m) }
        return store.state.contacts.count - 1
    }

    private func addGroup(_ store: ChatStore, pending: Bool = false, id gid: Data = Data(repeating: 0x47, count: 16)) throws -> Int {
        let admin = try Session()
        let adminId = try admin.identityPublic()
        let own = try #require(store.myIdentityPublicCached)
        let op = try realSignedCreate(by: admin, groupId: gid, name: "team", members: [(adminId, .admin, "A"), (own, .member, "")])
        var g = try #require(ChatGroup.create(fromCreate: op, signedBytes: try op.encoded(), localIdentityPub: own))
        g.pendingInvitation = pending
        store.state.groups.append(g)
        Storage.upsertGroup(g)
        return store.state.groups.count - 1
    }

    private func now(_ offset: TimeInterval = 0) -> UInt64 { UInt64((Date().timeIntervalSince1970 + offset) * 1000) }

    private func transcript(to scope: Data, id mid: Data, inner: Data, at ms: UInt64? = nil) -> Data {
        SentTranscript(messageId: mid, sentAtMillis: ms ?? now(), recipient: scope, inner: inner).encode()
    }

    private func chat(_ text: String) -> Data { Data([0x01]) + Data(text.utf8) }

    private func action(_ a: MessageAction, stamp: UInt64? = nil) throws -> Data {
        try MessageActionCodec.encodeInner(a, sentAtMs: stamp ?? now())
    }

    private func sync(_ change: AccountSync.Change, at ms: UInt64? = nil) -> Data {
        AccountSync(stampMillis: ms ?? now(), change: change).encode()
    }

    /// Give the store a second device (the sibling) so that what it sends lands in the backlog.
    private func withSibling(_ store: ChatStore) throws -> Data {
        let own = try #require(store.myIdentityPublicCached)
        store.devices.lists[own] = try SignedDeviceList.testList(counter: 5, for: try #require(store.session), ids: [1, 2])
        return own
    }

    private func backlogged(_ own: Data) -> [Data] { Storage.backlog(peer: own, device: 2).map(\.inner) }

    private func backloggedSyncs(_ own: Data) -> [AccountSync] {
        backlogged(own).compactMap { inner in
            inner.first == RelayClient.InnerEnvelopeKind.accountSync.rawValue ? AccountSync.decode(Data(inner.dropFirst())) : nil
        }
    }

    // MARK: Messages

    @Test("a sibling's chat text and reply become our own rows, once, in time order, with the reply link intact")
    func textAndReply() throws {
        let store = try freshStore()
        let idx = addContact(store, alice, log: [PersistedMessage(side: .peer, text: "question", kind: .whisper, bytes: 1, timestamp: Date().addingTimeInterval(-60), messageId: id(1))])
        let t0 = now(-30)
        store.handleSentTranscript(transcript(to: alice, id: id(2), inner: chat("from the iPad"), at: t0))
        store.handleSentTranscript(transcript(to: alice, id: id(2), inner: chat("from the iPad"), at: t0))   // the same copy again
        store.handleSentTranscript(transcript(to: alice, id: id(3), inner: try action(.reply(target: id(1), text: "the answer")), at: now(-20)))
        let log = store.state.contacts[idx].log
        #expect(log.count == 3, "no duplicate")
        #expect(log[1].side == .me && log[1].text == "from the iPad" && log[1].messageId == id(2))
        // The old code kept the 8 stamp bytes in the text of a reply.
        #expect(log[2].side == .me && log[2].text == "the answer" && log[2].replyTo == id(1) && log[2].messageId == id(3))
        let stored = try #require(try SQLiteStorage.shared?.loadContacts().first { $0.id == store.state.contacts[idx].id }).log
        #expect(stored.count == 3 && stored.contains { $0.text == "the answer" })
        // Our own row never counts as unread.
        #expect(store.state.contacts[idx].lastSeenAt == nil)
    }

    @Test("a sibling's edit, reaction and delete land on our own rows with the 1:1 ordering rules")
    func actionsOneToOne() throws {
        let store = try freshStore()
        let mine = PersistedMessage(side: .me, text: "first", kind: .whisper, bytes: 1, timestamp: Date().addingTimeInterval(-60), messageId: id(1))
        let theirs = PersistedMessage(side: .peer, text: "theirs", kind: .whisper, bytes: 1, timestamp: Date().addingTimeInterval(-50), messageId: id(2))
        let idx = addContact(store, alice, log: [mine, theirs])
        let c = { store.state.contacts[idx].log }

        store.handleSentTranscript(transcript(to: alice, id: id(9), inner: try action(.edit(target: id(1), text: "edited"), stamp: now(-10))))
        #expect(c()[0].text == "edited" && c()[0].editedAt != nil)
        // An older edit arriving later is stale.
        store.handleSentTranscript(transcript(to: alice, id: id(9), inner: try action(.edit(target: id(1), text: "older"), stamp: now(-40))))
        #expect(c()[0].text == "edited")
        // An edit cannot touch the contact's message.
        store.handleSentTranscript(transcript(to: alice, id: id(9), inner: try action(.edit(target: id(2), text: "forged"))))
        #expect(c()[1].text == "theirs")

        // Reactions are ours (empty reactor), on either side's message, and can be taken back.
        store.handleSentTranscript(transcript(to: alice, id: id(9), inner: try action(.reaction(target: id(2), emoji: "👍"), stamp: now(-9))))
        #expect(c()[1].reactions.visible.count == 1 && c()[1].reactions.first?.isMine == true)
        store.handleSentTranscript(transcript(to: alice, id: id(9), inner: try action(.reaction(target: id(2), emoji: nil), stamp: now(-8))))
        #expect(c()[1].reactions.visible.isEmpty)
        let stored = try #require(try SQLiteStorage.shared?.loadContacts().first { $0.id == store.state.contacts[idx].id }).log
        #expect(stored.first { $0.messageId == id(1) }?.text == "edited")

        // Delete for everyone: a tombstone, final.
        store.handleSentTranscript(transcript(to: alice, id: id(9), inner: try action(.deleteForEveryone(target: id(1)))))
        #expect(c()[0].deletedAt != nil && c()[0].text.isEmpty)
        store.handleSentTranscript(transcript(to: alice, id: id(9), inner: try action(.edit(target: id(1), text: "resurrected"))))
        #expect(c()[0].text.isEmpty)
        // And the copy of that message arriving late is not shown again.
        store.handleSentTranscript(transcript(to: alice, id: id(1), inner: chat("first")))
        #expect(c().filter { $0.messageId == id(1) }.count == 1)
    }

    @Test("an edit or delete that overtook its message is kept and applied when the message arrives")
    func actionBeforeMessage() throws {
        let store = try freshStore()
        let idx = addContact(store, alice)
        store.handleSentTranscript(transcript(to: alice, id: id(9), inner: try action(.edit(target: id(5), text: "edited early"))))
        store.handleSentTranscript(transcript(to: alice, id: id(5), inner: chat("original")))
        #expect(store.state.contacts[idx].log.first?.text == "edited early")
        store.handleSentTranscript(transcript(to: alice, id: id(9), inner: try action(.deleteForEveryone(target: id(6)))))
        store.handleSentTranscript(transcript(to: alice, id: id(6), inner: chat("will not show")))
        let late = store.state.contacts[idx].log.first { $0.messageId == id(6) }
        #expect(late?.deletedAt != nil && late?.text.isEmpty == true, "the copy arrives already deleted")
    }

    @Test("a sibling's voice note and file arrive as our own attachment rows, stored like the sender's copy")
    func attachments() throws {
        let store = try freshStore()
        let idx = addContact(store, alice)
        let aid = id(0x61)
        let parts = [Data("voice".utf8), Data("note".utf8)]
        for (i, part) in parts.enumerated() {
            let env = FileChunkEnvelope(attachmentId: aid, totalSize: 9, chunkIndex: UInt32(i), chunkCount: 2, mime: "audio/x-caf", filename: "voice-note.caf", chunkBytes: part)
            store.handleSentTranscript(transcript(to: alice, id: id(UInt8(0x70 + i)), inner: Data([0x05]) + env.encode()))
        }
        let row = try #require(store.state.contacts[idx].log.first)
        #expect(row.side == .me && row.kind == .attachment)
        let info = try #require(row.attachment)
        #expect(info.attachmentId == aid && info.byteSize == 9 && info.isInbound == false, "behaves like the sender's own copy")
        let url = try #require(store.attachmentURL(for: info))
        #expect(try SealingTestSupport.read(url) == Data("voicenote".utf8))
        // The same chunks again add nothing.
        for (i, part) in parts.enumerated() {
            let env = FileChunkEnvelope(attachmentId: aid, totalSize: 9, chunkIndex: UInt32(i), chunkCount: 2, mime: "audio/x-caf", filename: "voice-note.caf", chunkBytes: part)
            store.handleSentTranscript(transcript(to: alice, id: id(UInt8(0x70 + i)), inner: Data([0x05]) + env.encode()))
        }
        #expect(store.state.contacts[idx].log.count == 1)
        // Delete for everyone from the sibling erases the bytes here too.
        store.handleSentTranscript(transcript(to: alice, id: id(9), inner: try action(.deleteForEveryone(target: aid))))
        #expect(!FileManager.default.fileExists(atPath: url.path))
        #expect(store.state.contacts[idx].log[0].attachment == nil && store.state.contacts[idx].log[0].deletedAt != nil)
        // Malformed chunk bytes add nothing.
        store.handleSentTranscript(transcript(to: alice, id: id(0x80), inner: Data([0x05, 1, 2, 3])))
        #expect(store.state.contacts[idx].log.count == 1)
    }

    @Test("group messages, replies and actions of a sibling land in the group under the same reference id")
    func groupTranscripts() throws {
        let store = try freshStore()
        let gid = Data(repeating: 0x47, count: 16)
        let gIdx = try addGroup(store, id: gid)
        let ref = id(0x31)
        store.handleSentTranscript(transcript(to: gid, id: ref, inner: chat("hello group")))
        store.handleSentTranscript(transcript(to: gid, id: ref, inner: chat("hello group")))
        var log = store.state.groups[gIdx].log
        #expect(log.count == 1 && log[0].side == .me && log[0].refId == ref && log[0].text == "hello group")
        // The row is addressed the way the sender addresses it.
        #expect(MessageActionRules.referenceId(of: log[0]) == ref)
        store.handleSentTranscript(transcript(to: gid, id: id(0x32), inner: try action(.edit(target: ref, text: "hello team"))))
        store.handleSentTranscript(transcript(to: gid, id: id(0x33), inner: try action(.reaction(target: ref, emoji: "🎉"))))
        store.handleSentTranscript(transcript(to: gid, id: id(0x34), inner: try action(.reply(target: ref, text: "and a reply"))))
        log = store.state.groups[gIdx].log
        #expect(log.count == 2)
        #expect(log.first { $0.refId == ref }?.text == "hello team" && log.first { $0.refId == ref }?.reactions.visible.count == 1)
        #expect(log.first { $0.refId == id(0x34) }?.replyTo == ref)
        store.handleSentTranscript(transcript(to: gid, id: id(0x35), inner: try action(.deleteForEveryone(target: ref))))
        #expect(store.state.groups[gIdx].log.first { $0.refId == ref }?.deletedAt != nil)
        // Persisted.
        let stored = try #require(try SQLiteStorage.shared?.loadGroups().first { $0.id == gid })
        #expect(stored.log.count == 2)
        // A group we do not have is ignored.
        store.handleSentTranscript(transcript(to: Data(repeating: 0x99, count: 16), id: id(0x40), inner: chat("nobody's")))
        #expect(store.state.groups.count == 1 && store.state.groups[0].log.count == 2)
    }

    @Test("a transcript refuses what it must: bad bytes, a wrong time, an unknown contact, ourselves")
    func transcriptRules() throws {
        let store = try freshStore()
        let own = try #require(store.myIdentityPublicCached)
        let idx = addContact(store, alice)
        store.handleSentTranscript(Data([1, 2, 3]))
        store.handleSentTranscript(transcript(to: alice, id: id(1), inner: chat("far future"), at: now(3 * 86_400)))
        store.handleSentTranscript(transcript(to: alice, id: id(2), inner: chat("ancient"), at: now(-9 * 86_400)))
        store.handleSentTranscript(transcript(to: bob, id: id(3), inner: chat("unknown contact")))
        store.handleSentTranscript(transcript(to: own, id: id(4), inner: chat("to myself")))
        // A kind that does not belong in a transcript (a group key) never reaches the decoder's output.
        store.handleSentTranscript(transcript(to: alice, id: id(5), inner: Data([0x07, 1, 2])))
        // Non UTF-8 text is not shown as text.
        store.handleSentTranscript(transcript(to: alice, id: id(6), inner: Data([0x01, 0xFF, 0xFE])))
        #expect(store.state.contacts[idx].log.isEmpty)
    }

    // MARK: Read state

    @Test("read sync moves the last seen mark of a contact and of a group forward, never back, never into the future")
    func readSync() throws {
        let store = try freshStore()
        let past = Date().addingTimeInterval(-3600)
        let idx = addContact(store, alice)
        store.state.contacts[idx].lastSeenAt = past
        let gid = Data(repeating: 0x47, count: 16)
        let gIdx = try addGroup(store, id: gid)
        let readAt = now(-60)
        store.handleReadSync(ReadSync(scope: alice, upToMessageId: id(1), readAtMillis: readAt).encode())
        #expect(abs((store.state.contacts[idx].lastSeenAt ?? .distantPast).timeIntervalSince1970 - Double(readAt) / 1000) < 0.01)
        store.handleReadSync(ReadSync(scope: alice, upToMessageId: id(1), readAtMillis: now(-600)).encode())
        #expect(abs((store.state.contacts[idx].lastSeenAt ?? .distantPast).timeIntervalSince1970 - Double(readAt) / 1000) < 0.01, "not backwards")
        store.handleReadSync(ReadSync(scope: alice, upToMessageId: id(1), readAtMillis: now(5 * 86_400)).encode())
        #expect((store.state.contacts[idx].lastSeenAt ?? .distantFuture) <= Date(), "never beyond now")
        // A group.
        store.handleReadSync(ReadSync(scope: gid, upToMessageId: Data(count: 16), readAtMillis: readAt).encode())
        #expect(store.state.groups[gIdx].lastSeenAt != nil && store.state.groups[gIdx].lastSeenAt! <= Date())
        // Unknown scopes and odd lengths change nothing.
        store.handleReadSync(ReadSync(scope: bob, upToMessageId: id(1), readAtMillis: readAt).encode())
        store.handleReadSync(Data([0, 5, 1, 2, 3, 4, 5]))
    }

    // MARK: Account level state

    @Test("a cleared chat loses the rows up to its time and keeps a message that arrived after it")
    func chatCleared() throws {
        let store = try freshStore()
        let old = PersistedMessage(side: .peer, text: "old", kind: .whisper, bytes: 1, timestamp: Date().addingTimeInterval(-600), messageId: id(1))
        let newer = PersistedMessage(side: .peer, text: "arrived later", kind: .whisper, bytes: 1, timestamp: Date().addingTimeInterval(60), messageId: id(2))
        let idx = addContact(store, alice, log: [old, newer])
        store.handleAccountSync(sync(.chatCleared(scope: alice), at: now()))
        #expect(store.state.contacts[idx].log.map(\.text) == ["arrived later"])
        let stored = try #require(try SQLiteStorage.shared?.loadContacts().first { $0.id == store.state.contacts[idx].id }).log
        #expect(stored.map(\.text) == ["arrived later"])
        // A group.
        let gid = Data(repeating: 0x47, count: 16)
        let gIdx = try addGroup(store, id: gid)
        store.handleSentTranscript(transcript(to: gid, id: id(0x31), inner: chat("in the group"), at: now(-5)))
        #expect(store.state.groups[gIdx].log.count == 1)
        store.handleAccountSync(sync(.chatCleared(scope: gid), at: now()))
        #expect(store.state.groups[gIdx].log.isEmpty)
    }

    @Test("delete for me removes the same message here, by its reference")
    func messageRemoved() throws {
        let store = try freshStore()
        let a = PersistedMessage(side: .me, text: "keep", kind: .whisper, bytes: 1, messageId: id(1))
        let b = PersistedMessage(side: .me, text: "drop", kind: .whisper, bytes: 1, messageId: id(2))
        let idx = addContact(store, alice, log: [a, b])
        store.handleAccountSync(sync(.messageRemoved(scope: alice, reference: id(2))))
        #expect(store.state.contacts[idx].log.map(\.text) == ["keep"])
        store.handleAccountSync(sync(.messageRemoved(scope: alice, reference: id(2))))   // idempotent
        store.handleAccountSync(sync(.messageRemoved(scope: bob, reference: id(1))))     // unknown scope
        #expect(store.state.contacts[idx].log.count == 1)
    }

    @Test("a contact's name, timer and receipt mode follow, last writer wins, verification and mute stay per device, and bad values change nothing")
    func contactChanged() throws {
        let store = try freshStore()
        let idx = addContact(store, alice)
        func state(_ name: String, verified: UInt64 = 0, muted: UInt64 = 0, ttl: UInt32 = 3600, mode: UInt8 = 1) -> AccountSync.Change {
            .contactChanged(.init(identity: alice, verifiedAtMillis: verified, mutedAtMillis: muted, ttlSeconds: ttl, receiptsMode: mode, name: name))
        }
        let t1 = now(-100), t2 = now(-50)
        store.handleAccountSync(sync(state("Newer", verified: 1_700_000_000_000, muted: 1_700_000_000_000, ttl: 7200, mode: 2), at: t2))
        let c = store.state.contacts[idx]
        #expect(c.displayName == "Newer" && c.verifiedAt == nil && c.mutedAt == nil && c.ttlSeconds == 7200 && c.readReceiptsMode == .alwaysOff)
        // An older change that arrives later does not undo it; neither does the same one again.
        store.handleAccountSync(sync(state("Older"), at: t1))
        #expect(store.state.contacts[idx].displayName == "Newer")
        store.handleAccountSync(sync(state("Same stamp"), at: t2))
        #expect(store.state.contacts[idx].displayName == "Newer")
        // A newer one changes name, timer and mode again.
        store.handleAccountSync(sync(state("Newest", verified: 0, muted: 0, ttl: 60, mode: 0), at: now(-10)))
        let d = store.state.contacts[idx]
        #expect(d.displayName == "Newest" && d.verifiedAt == nil && d.mutedAt == nil && d.readReceiptsMode == .followDefault && d.ttlSeconds == 60)
        #expect(try #require(try SQLiteStorage.shared?.loadContacts().first { $0.id == d.id }).displayName == "Newest")
        // A timer the relay would refuse is ignored; so is an unknown contact.
        store.handleAccountSync(sync(state("Bad timer", ttl: 0), at: now(-5)))
        store.handleAccountSync(sync(state("Bad timer", ttl: 9_999_999), at: now(-4)))
        store.handleAccountSync(sync(.contactChanged(.init(identity: bob, verifiedAtMillis: 0, mutedAtMillis: 0, ttlSeconds: 60, receiptsMode: 0, name: "Nobody")), at: now()))
        #expect(store.state.contacts[idx].displayName == "Newest" && store.state.contacts.count == 1)
        // A change that was refused leaves no stamp behind (second review, finding 8): the one for a
        // contact we do not hold, and the ones with a timer that cannot be used.
        #expect(Storage.syncStamp("contact." + bob.map { String(format: "%02x", $0) }.joined()) == nil)
        store.handleAccountSync(sync(state("Good again"), at: now(-3)))
        #expect(store.state.contacts[idx].displayName == "Good again", "a refused newer change did not pin the object")
        // A time stamped days ahead is clamped to five minutes ahead of this clock, not trusted: it
        // applies, but the object is pinned for five minutes at most and the stored stamp says so.
        store.handleAccountSync(sync(state("Future"), at: now(3 * 86_400)))
        let key = "contact." + alice.map { String(format: "%02x", $0) }.joined()
        let stored = try #require(Storage.syncStamp(key))
        #expect(stored <= now(5 * 60 + 5), "clamped to now + 5 minutes, not days")
    }

    @Test("a chat cleared with a stamp in the future does not move the last seen mark into the future")
    func chatClearedStampInTheFuture() throws {
        let store = try freshStore()
        let idx = addContact(store, alice)
        store.state.contacts[idx].lastSeenAt = Date().addingTimeInterval(-3600)
        store.handleAccountSync(sync(.chatCleared(scope: alice), at: now(3 * 86_400)))
        #expect((store.state.contacts[idx].lastSeenAt ?? .distantFuture) <= Date())
    }

    @Test("blocks of identities nobody knows are bounded, and leave no stamp when refused")
    func blockBounded() throws {
        let store = try freshStore()
        for n in 0..<ChatStore.maximumSyncedBlocks {
            store.handleAccountSync(sync(.blockChanged(identity: Data(repeating: UInt8(n + 1), count: 33), blocked: true), at: now(-1000 + Double(n))))
        }
        #expect(store.state.blockedIdentities.count == ChatStore.maximumSyncedBlocks)
        let extra = Data(repeating: 0xEE, count: 33)
        store.handleAccountSync(sync(.blockChanged(identity: extra, blocked: true), at: now(-1)))
        #expect(!store.isIdentityBlocked(extra))
        #expect(Storage.syncStamp("block." + extra.map { String(format: "%02x", $0) }.joined()) == nil)
        // A contact we hold can still be blocked.
        addContact(store, alice)
        store.handleAccountSync(sync(.blockChanged(identity: alice, blocked: true), at: now(-1)))
        #expect(store.isIdentityBlocked(alice))
    }

    @Test("a sibling's block removes the contact here and an unblock lifts it; the older of two changes loses")
    func block() throws {
        let store = try freshStore()
        addContact(store, alice)
        store.handleAccountSync(sync(.blockChanged(identity: alice, blocked: true), at: now(-20)))
        #expect(store.isIdentityBlocked(alice) && store.state.contacts.isEmpty)
        store.handleAccountSync(sync(.blockChanged(identity: alice, blocked: false), at: now(-30)))
        #expect(store.isIdentityBlocked(alice), "older than the block")
        store.handleAccountSync(sync(.blockChanged(identity: alice, blocked: false), at: now(-10)))
        #expect(!store.isIdentityBlocked(alice))
        // Blocking ourselves is refused.
        let own = try #require(store.myIdentityPublicCached)
        store.handleAccountSync(sync(.blockChanged(identity: own, blocked: true)))
        #expect(!store.isIdentityBlocked(own))
    }

    @Test("a contact added or removed on the sibling is added or removed here")
    func contactAddedAndRemoved() throws {
        let store = try freshStore()
        let own = try #require(store.myIdentityPublicCached)
        store.handleAccountSync(sync(.contactAdded(identity: alice, source: 0, addedAtMillis: 1_700_000_000_000, name: "Alice", deviceList: Data())))
        let idx = try #require(store.contactIndex(forIdentity: alice))
        #expect(store.state.contacts[idx].displayName == "Alice" && !store.state.contacts[idx].sessionEstablished, "this device builds its own session")
        #expect(store.state.contacts[idx].addedVia == .pastedText, "the origin the sibling names is not taken")
        // Again, ourselves, a blocked identity, a garbage list: nothing more.
        store.handleAccountSync(sync(.contactAdded(identity: alice, source: 0, addedAtMillis: 1, name: "Dup", deviceList: Data())))
        store.handleAccountSync(sync(.contactAdded(identity: own, source: 0, addedAtMillis: 1, name: "Me", deviceList: Data())))
        store.blockIdentity(bob, syncToSiblings: false)
        store.handleAccountSync(sync(.contactAdded(identity: bob, source: 0, addedAtMillis: 1, name: "Blocked", deviceList: Data())))
        store.handleAccountSync(sync(.contactAdded(identity: Data(repeating: 0xC3, count: 33), source: 0, addedAtMillis: 1, name: "Junk list", deviceList: Data([1, 2, 3]))))
        #expect(store.state.contacts.map(\.displayName).sorted() == ["Alice", "Junk list"])
        store.handleAccountSync(sync(.contactRemoved(identity: alice)))
        #expect(store.contactIndex(forIdentity: alice) == nil)
        store.handleAccountSync(sync(.contactRemoved(identity: own)))
    }

    @Test("verification and mute are never taken from a sibling, and an out-of-range time neither crashes nor changes them")
    func verificationAndMuteStayLocal() throws {
        let store = try freshStore()
        let idx = addContact(store, alice)
        let verified = Date(timeIntervalSince1970: 1_700_000_000)
        store.state.contacts[idx].verifiedAt = verified
        let huge = UInt64(Int64.max) + 1   // 2^63 ms: traps when it reaches the database as a date
        store.handleAccountSync(sync(.contactChanged(.init(identity: alice, verifiedAtMillis: huge, mutedAtMillis: huge, ttlSeconds: 120, receiptsMode: 0, name: "Still fine")), at: now(-5)))
        let c = store.state.contacts[idx]
        #expect(c.verifiedAt == verified && c.mutedAt == nil, "neither field is adopted")
        #expect(c.displayName == "Still fine" && c.ttlSeconds == 120)
        // A sibling that says "not verified" does not strip a local verification either.
        store.handleAccountSync(sync(.contactChanged(.init(identity: alice, verifiedAtMillis: 0, mutedAtMillis: 0, ttlSeconds: 120, receiptsMode: 0, name: "Still fine")), at: now(-4)))
        #expect(store.state.contacts[idx].verifiedAt == verified)
        let stored = try #require(try SQLiteStorage.shared?.loadContacts().first { $0.id == c.id })
        #expect(stored.verifiedAt == verified && stored.mutedAt == nil)
    }

    @Test("a contact a sibling adds is on the lowest trust rung whatever origin it names, and the chat says where it came from")
    func siblingContactIsUnverifiedWithOrigin() throws {
        let store = try freshStore()
        store.handleAccountSync(sync(.contactAdded(identity: alice, source: 0, addedAtMillis: 1_700_000_000_000, name: "Mama", deviceList: Data())))
        let idx = try #require(store.contactIndex(forIdentity: alice))
        let c = store.state.contacts[idx]
        #expect(c.addedVia == .pastedText && c.verifiedAt == nil)
        let rows = c.log.filter { $0.kind == .system }
        #expect(rows.count == 1 && rows[0].text == AccountSyncRules.siblingAddedRowText())
        let stored = try #require(try SQLiteStorage.shared?.loadContacts().first { $0.id == c.id })
        #expect(stored.addedVia == .pastedText && stored.log.contains { $0.kind == .system })
    }

    @Test("the mark after a cleared chat never lies beyond now, held or not, for a contact and a group (shared vectors)")
    func lastSeenAfterClearRule() throws {
        func at(_ s: Double) -> Date { Date(timeIntervalSince1970: s) }
        let cases: [(Double?, Double, Double, Double)] = [
            (nil, 100, 50, 50), (10, 100, 50, 50), (60, 100, 50, 60), (nil, 40, 50, 40), (45, 40, 50, 45),
        ]
        for (held, cutoff, nowS, want) in cases {
            #expect(AccountSyncRules.lastSeenAfterClear(held: held.map(at), cutoff: at(cutoff), now: at(nowS)) == at(want))
        }
        // Through the receiver: a clear stamped a few minutes ahead, no mark held.
        let store = try freshStore()
        let idx = addContact(store, alice)
        let gIdx = try addGroup(store)
        let gid = store.state.groups[gIdx].id
        store.handleAccountSync(sync(.chatCleared(scope: alice), at: now(240)))
        store.handleAccountSync(sync(.chatCleared(scope: gid), at: now(240)))
        #expect(try #require(store.state.contacts[idx].lastSeenAt) <= Date())
        #expect(try #require(store.state.groups[gIdx].lastSeenAt) <= Date())
    }

    @Test("the block limit counts every blocked identity, contacts and unknown ones together (shared vectors)")
    func blockLimitCountsAll() {
        let x = Data(repeating: 0x11, count: 33), y = Data(repeating: 0x22, count: 33)
        func allowed(_ count: Int) -> Bool {
            AccountSyncRules.blockChangeAllowed(identity: x, ownIdentity: y, isContact: false, alreadyBlocked: false, blockedCount: count)
        }
        #expect(allowed(99) && !allowed(100))
        #expect(allowed(60 + 39) && !allowed(60 + 40))
    }

    @Test("the read receipt default follows; an older setting does not, and a stamp in the future counts as five minutes ahead only")
    func settings() throws {
        let store = try freshStore()
        store.state.defaultReadReceiptsEnabled = true
        store.handleAccountSync(sync(.settings([(1, 0)]), at: now(-20)))
        #expect(store.state.defaultReadReceiptsEnabled == false)
        store.handleAccountSync(sync(.settings([(1, 1)]), at: now(-30)))
        #expect(store.state.defaultReadReceiptsEnabled == false, "older")
        // Stamped days ahead: clamped to now + 5 minutes. It applies, but it pins the setting for five
        // minutes at most (a stamp of years ahead would otherwise make the setting unchangeable).
        store.handleAccountSync(sync(.settings([(1, 1)]), at: now(3 * 86_400)))
        #expect(store.state.defaultReadReceiptsEnabled == true)
        let stamp = try #require(Storage.syncStamp("settings"))
        #expect(stamp <= now(5 * 60 + 5) && stamp >= now(5 * 60 - 5), "clamped to now + 5 minutes")
        store.handleAccountSync(sync(.settings([(1, 0)]), at: now(-10)))
        #expect(store.state.defaultReadReceiptsEnabled == true, "an ordinary change is older than the clamped stamp for those five minutes")
        #expect(try #require(try SQLiteStorage.shared?.loadSettings()).defaultReadReceiptsEnabled == true)
    }

    @Test("an invitation accepted or declined on the sibling is accepted or declined here; leaving removes the group")
    func groupDecisions() throws {
        let store = try freshStore()
        let g1 = Data(repeating: 0x41, count: 16), g2 = Data(repeating: 0x42, count: 16), g3 = Data(repeating: 0x43, count: 16)
        let i1 = try addGroup(store, pending: true, id: g1)
        _ = try addGroup(store, pending: true, id: g2)
        _ = try addGroup(store, pending: false, id: g3)
        _ = i1
        store.handleAccountSync(sync(.groupDecision(groupId: g1, decision: .accepted)))
        let accepted = try #require(store.groupIndex(forId: g1))
        #expect(!store.state.groups[accepted].pendingInvitation, "joined")
        #expect(store.state.groups[accepted].myCurrentDistributionId != nil, "with a chain of this device's own")
        store.handleAccountSync(sync(.groupDecision(groupId: g2, decision: .declined)))
        #expect(store.groupIndex(forId: g2) == nil)
        // A decline cannot remove a group that is already joined; a leave can.
        store.handleAccountSync(sync(.groupDecision(groupId: g3, decision: .declined)))
        #expect(store.groupIndex(forId: g3) != nil)
        store.handleAccountSync(sync(.groupDecision(groupId: g3, decision: .left)))
        #expect(store.groupIndex(forId: g3) == nil)
        #expect(try SQLiteStorage.shared?.loadGroups().contains { $0.id == g3 } == false)
        // Unknown groups and a repeated accept do nothing.
        store.handleAccountSync(sync(.groupDecision(groupId: Data(repeating: 0x77, count: 16), decision: .accepted)))
        let dist = store.state.groups[accepted].myCurrentDistributionId
        store.handleAccountSync(sync(.groupDecision(groupId: g1, decision: .accepted)))
        #expect(store.state.groups[accepted].myCurrentDistributionId == dist)
    }

    @Test("malformed account syncs change nothing")
    func malformedAccountSync() throws {
        let store = try freshStore()
        let idx = addContact(store, alice, log: [PersistedMessage(side: .me, text: "keep", kind: .whisper, bytes: 1, messageId: id(1))])
        for bytes in [Data(), Data([1]), Data([9, 1, 0, 0, 0, 0, 0, 0, 0, 0]), sync(.chatCleared(scope: alice)).dropLast(), sync(.chatCleared(scope: alice)) + Data([0])] {
            store.handleAccountSync(bytes)
        }
        #expect(store.state.contacts[idx].log.count == 1)
    }

    // MARK: What this device sends

    @Test("every account level change made here goes to the sibling, with what the receiver needs")
    func sendingSide() throws {
        let store = try freshStore()
        let own = try withSibling(store)
        store.state.defaultReadReceiptsEnabled = true
        let idx = addContact(store, alice, log: [
            PersistedMessage(side: .me, text: "mine", kind: .whisper, bytes: 1, messageId: id(1)),
            PersistedMessage(side: .peer, text: "theirs", kind: .whisper, bytes: 1, messageId: id(2)),
        ])
        let contact = store.state.contacts[idx]
        store.rename(contact, to: "Alice A.")
        store.markVerified(contactId: contact.id)
        store.setContactMuted(contact, muted: true)
        store.setContactTTL(contact, seconds: 3600)
        store.setReadReceiptsMode(contact, mode: .alwaysOff)
        store.setDefaultReadReceipts(false)
        store.deleteForMe(store.state.contacts[idx].log[0], contact: store.state.contacts[idx])
        store.deleteChat(store.state.contacts[idx])
        let syncs = backloggedSyncs(own)
        let changed = syncs.compactMap { s -> AccountSync.ContactState? in if case .contactChanged(let c) = s.change { c } else { nil } }
        #expect(changed.count == 5)
        let last = try #require(changed.last)
        #expect(last.identity == alice && last.name == "Alice A." && last.verifiedAtMillis != 0 && last.mutedAtMillis != 0 && last.ttlSeconds == 3600 && last.receiptsMode == 2)
        #expect(syncs.contains { if case .settings(let p) = $0.change { p.first?.key == 1 && p.first?.value == 0 } else { false } })
        #expect(syncs.contains { $0.change == .messageRemoved(scope: alice, reference: id(1)) })
        #expect(syncs.contains { $0.change == .chatCleared(scope: alice) })
        // The newest local change is the one a late older change from the sibling must lose against.
        let key = try #require(syncs.last { if case .contactChanged = $0.change { true } else { false } }?.lastWriterKey)
        #expect(Storage.syncStamp(key) != nil)
        store.handleAccountSync(sync(.contactChanged(.init(identity: alice, verifiedAtMillis: 0, mutedAtMillis: 0, ttlSeconds: 60, receiptsMode: 0, name: "Stale")), at: now(-3600)))
        #expect(store.state.contacts[idx].displayName == "Alice A.")

        store.blockIdentity(alice)
        #expect(backloggedSyncs(own).contains { $0.change == .blockChanged(identity: alice, blocked: true) })
        store.unblockIdentity(alice)
        #expect(backloggedSyncs(own).contains { $0.change == .blockChanged(identity: alice, blocked: false) })
        addContact(store, bob)
        store.deleteContact(store.state.contacts[0])
        #expect(backloggedSyncs(own).contains { $0.change == .contactRemoved(identity: bob) })
        // Everything in the backlog is a well formed envelope of the right kind.
        #expect(backlogged(own).allSatisfy { $0.first == RelayClient.InnerEnvelopeKind.accountSync.rawValue })
    }

    @Test("without a sibling nothing is sent and nothing is kept")
    func noSiblingNoTraffic() throws {
        let store = try freshStore()
        let own = try #require(store.myIdentityPublicCached)
        let idx = addContact(store, alice)
        store.rename(store.state.contacts[idx], to: "Solo")
        store.setDefaultReadReceipts(false)
        #expect(Storage.backlog(peer: own, device: 2).isEmpty)
        #expect(store.devices.siblings(ownIdentity: own).isEmpty)
    }
}
