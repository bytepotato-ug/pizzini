import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

private func id(_ b: UInt8) -> Data { Data(repeating: b, count: 16) }

/// The three devices of `MultiDeviceConversationTests` (A1, A2 share an identity,
/// B1 is a contact) through the own-device sync: real libsignal stores carry the
/// bytes, the device gate and `isOwnSibling` decide who may speak, and what A2 holds
/// afterwards is compared with what A1 holds.
@MainActor
@Suite("Own-device sync: A2 shows what A1 does, with real libsignal stores")
struct OwnDeviceSyncThreeDeviceTests {
    typealias World = MultiDeviceConversationTests.World

    /// A1 has a session with B1 and with A2, A2 has one with B1 and with A1.
    private func connected() throws -> World {
        SealingTestSupport.install()
        let w = try World()
        try w.installLists()
        try w.connect(asker: w.a1, answerer: w.b1, answererIdentity: w.bId)
        try w.connect(asker: w.a2, answerer: w.b1, answererIdentity: w.bId)
        try w.a1.initiateSession(peerIdentity: Session.peerReference(identity: w.aId, device: 2), bundle: try w.a2.publishBundle(for: w.aId))
        return w
    }

    private func freshStore() throws -> ChatStore {
        SealingTestSupport.install()
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-3dev-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC9, count: 32))
        return ChatStore()
    }

    /// What A1 sends to its sibling for one inner message: one sealed envelope, as `sendToSibling` does.
    private func transcriptEnvelope(_ w: World, to recipient: Data, id mid: Data, inner: Data, at ms: UInt64) throws -> Data {
        var plain = Data([RelayClient.InnerEnvelopeKind.sentTranscript.rawValue])
        plain.append(SentTranscript(messageId: mid, sentAtMillis: ms, recipient: recipient, inner: inner).encode())
        return try w.a1.encryptSealed(peer: Session.peerReference(identity: w.aId, device: 2), messageId: id(0xEE), plaintext: plain)
    }

    /// A2's receive path as `handleSealedFrame` runs it: decrypt, the sibling gate, the dispatch by kind.
    private func receiveAtA2(_ w: World, sealed: Data, store: ChatStore) throws {
        let got = try w.a2.decryptSealed(sealed)
        guard DeviceReceiveRules.isOwnSibling(sender: got.peer, senderDevice: got.device, ownIdentity: w.aId, ownDevice: 2, ownDevices: [1, 2]) else { return }
        let payload = Data(got.plaintext.dropFirst())
        switch RelayClient.InnerEnvelopeKind(rawValue: got.plaintext[0]) {
        case .sentTranscript: store.handleSentTranscript(payload)
        case .readSync: store.handleReadSync(payload)
        case .accountSync: store.handleAccountSync(payload)
        default: Issue.record("unexpected kind \(got.plaintext[0])")
        }
    }

    @Test("A1 sends, edits, reacts, sends a voice note and a file and deletes; A2 ends with the same conversation, B1 gets every envelope too")
    func oneToOneEverything() throws {
        let w = try connected()
        let a2Host = try freshStore()
        var c = Contact(identityPub: w.bId, displayName: "B", sessionEstablished: true, addedAt: Date())
        c.log = []
        a2Host.state.contacts.append(c)
        Storage.upsertContact(c)
        let t0 = UInt64(Date().timeIntervalSince1970 * 1000) - 60_000
        func t(_ s: UInt64) -> UInt64 { t0 + s * 1000 }

        // What A1 holds: the rows its own send path builds, changed by its own local rules.
        var a1Log: [PersistedMessage] = []
        func row(_ text: String, _ mid: Data, _ s: UInt64) -> PersistedMessage {
            PersistedMessage(side: .me, text: text, kind: .whisper, bytes: 1, timestamp: Date(timeIntervalSince1970: Double(t(s)) / 1000), messageId: mid)
        }
        func deliver(_ inner: Data, mid: Data, at ms: UInt64) throws {
            // B1 gets it from A1 (device 1) and opens it ...
            let toB = try w.a1.encryptSealed(peer: w.bId, messageId: mid, plaintext: inner)
            let atB = try w.b1.decryptSealed(toB)
            #expect(atB.plaintext == inner && atB.peer == w.aId && atB.device == 1)
            // ... A2 gets the transcript.
            try receiveAtA2(w, sealed: try transcriptEnvelope(w, to: w.bId, id: mid, inner: inner, at: ms), store: a2Host)
        }

        // A text and a reply to it.
        let first = row("hello", id(1), 0)
        a1Log.append(first)
        try deliver(Data([0x01]) + Data("hello".utf8), mid: id(1), at: t(0))
        let reply = PersistedMessage(side: .me, text: "and more", kind: .whisper, bytes: 1, timestamp: Date(timeIntervalSince1970: Double(t(1)) / 1000), messageId: id(2), replyTo: id(1))
        a1Log.append(reply)
        try deliver(try MessageActionCodec.encodeInner(.reply(target: id(1), text: "and more"), sentAtMs: t(1)), mid: id(2), at: t(1))

        // Edit, reaction (and removing it), a second message that is deleted for everyone.
        let a3 = row("oops", id(3), 2)
        a1Log.append(a3)
        try deliver(Data([0x01]) + Data("oops".utf8), mid: id(3), at: t(2))
        for (action, stamp) in [(MessageAction.edit(target: id(1), text: "hello (edited)"), t(10)), (.reaction(target: id(3), emoji: "👍"), t(11)), (.reaction(target: id(3), emoji: nil), t(12)), (.reaction(target: id(2), emoji: "❤️"), t(13)), (.deleteForEveryone(target: id(3)), t(14))] {
            _ = MessageActionRules.apply(action, to: &a1Log, actor: .local, now: Date(), sentAt: Date(timeIntervalSince1970: Double(stamp) / 1000))
            try deliver(try MessageActionCodec.encodeInner(action, sentAtMs: stamp), mid: id(0x40), at: stamp)
        }

        // A voice note (two chunks) and a file (one chunk).
        for (n, (aid, name, mime, parts)) in [(id(0x61), "voice-note.caf", "audio/x-caf", [Data("aaa".utf8), Data("bb".utf8)]), (id(0x62), "report.txt", "text/plain", [Data("report body".utf8)])].enumerated() {
            let total = parts.reduce(0) { $0 + $1.count }
            let at = t(20 + UInt64(n))
            for (i, part) in parts.enumerated() {
                let env = FileChunkEnvelope(attachmentId: aid, totalSize: UInt64(total), chunkIndex: UInt32(i), chunkCount: UInt32(parts.count), mime: mime, filename: name, chunkBytes: part)
                try deliver(Data([0x05]) + env.encode(), mid: id(UInt8(0x50 + i)), at: at)
            }
            let info = AttachmentInfo(attachmentId: aid, filename: name, byteSize: UInt64(total), mime: mime, tier: AttachmentTierClassifier.tier(forFilename: name), sandboxRelativePath: nil, isInbound: false)
            a1Log.append(PersistedMessage(side: .me, text: "", kind: .attachment, bytes: total, timestamp: Date(timeIntervalSince1970: Double(at) / 1000), attachment: info))
        }

        // The same conversation on both devices, row for row.
        let a2Log = a2Host.state.contacts[0].log
        func summary(_ log: [PersistedMessage]) -> [String] {
            log.filter { $0.kind != .system }.sorted { $0.timestamp < $1.timestamp }.map { r in
                "\(r.side)|\(r.attachment?.filename ?? "")|\(r.deletedAt == nil ? r.text : "<deleted>")|\(r.editedAt == nil ? "" : "edited")|\(r.reactions.visible.map(\.emoji).joined())|\(r.replyTo == nil ? "" : "reply")"
            }
        }
        #expect(summary(a1Log) == [
            "me||hello (edited)|edited||",
            "me||and more||\u{2764}\u{FE0F}|reply",
            "me||<deleted>|||",
            "me|voice-note.caf||||",
            "me|report.txt||||",
        ])
        #expect(summary(a2Log) == summary(a1Log))
        let voice = try #require(a2Log.first { $0.attachment?.filename == "voice-note.caf" }?.attachment)
        #expect(try SealingTestSupport.read(try #require(a2Host.attachmentURL(for: voice))) == Data("aaabb".utf8) && !voice.isInbound)
        let file = try #require(a2Log.first { $0.attachment?.filename == "report.txt" }?.attachment)
        #expect(try SealingTestSupport.read(try #require(a2Host.attachmentURL(for: file))) == Data("report body".utf8))
        // Reactions are marked as ours.
        #expect(a2Log.first { $0.messageId == id(2) }?.reactions.first?.isMine == true)
    }

    @Test("a contact cannot make A2 show a message as sent by us, change a setting or clear a chat: the sibling gate refuses it")
    func contactCannotSpeakAsSibling() throws {
        let w = try connected()
        // B1 gets a session to A2 and sends it every sync kind.
        try w.b1.initiateSession(peerIdentity: Session.peerReference(identity: w.aId, device: 2), bundle: try w.a2.publishBundle(for: w.bId))
        let host = try freshStore()
        host.state.contacts.append(Contact(identityPub: w.bId, displayName: "B", sessionEstablished: true, addedAt: Date()))
        let kinds: [(RelayClient.InnerEnvelopeKind, Data)] = [
            (.sentTranscript, SentTranscript(messageId: id(1), sentAtMillis: UInt64(Date().timeIntervalSince1970 * 1000), recipient: w.bId, inner: Data([0x01, 0x41])).encode()),
            (.readSync, ReadSync(scope: w.bId, upToMessageId: id(1), readAtMillis: 1).encode()),
            (.accountSync, AccountSync(stampMillis: UInt64(Date().timeIntervalSince1970 * 1000), change: .chatCleared(scope: w.bId)).encode()),
        ]
        for (kind, body) in kinds {
            let sealed = try w.b1.encryptSealed(peer: Session.peerReference(identity: w.aId, device: 2), messageId: id(9), plaintext: Data([kind.rawValue]) + body)
            let got = try w.a2.decryptSealed(sealed)
            #expect(got.peer == w.bId)
            #expect(!DeviceReceiveRules.isOwnSibling(sender: got.peer, senderDevice: got.device, ownIdentity: w.aId, ownDevice: 2, ownDevices: [1, 2]), "\(kind)")
        }
        #expect(host.state.contacts[0].log.isEmpty)
    }

    @Test("a device that was removed from the list can no longer speak: the gate refuses its envelopes and the sibling rule its identity")
    func removedDeviceCannotSync() throws {
        let w = try connected()
        // A1 publishes a list without device 2 and B1 narrows its gate.
        let removed = try SignedDeviceList.sign(counter: w.a1.nextListCounter() + 5, entries: [.init(id: 1, addedAt: 1, devicePub: try w.a1.devicePublic())], with: w.a1)
        try w.b1.applyDeviceList(owner: w.aId, signed: removed.encode())
        try w.a1.applyDeviceList(owner: w.aId, signed: removed.encode())
        // On A1, device 2 is gone: its transcript is refused by the core gate before any rule is asked.
        var plain = Data([RelayClient.InnerEnvelopeKind.accountSync.rawValue])
        plain.append(AccountSync(stampMillis: 1, change: .chatCleared(scope: w.bId)).encode())
        try w.a2.initiateSession(peerIdentity: Session.peerReference(identity: w.aId, device: 1), bundle: try w.a1.publishBundle(for: w.aId))
        let sealed = try w.a2.encryptSealed(peer: Session.peerReference(identity: w.aId, device: 1), messageId: id(7), plaintext: plain)
        #expect(throws: CryptoCoreError.deviceGate) { _ = try w.a1.decryptSealed(sealed) }
        // And the host rule alone, with the list that no longer names it.
        #expect(!DeviceReceiveRules.isOwnSibling(sender: w.aId, senderDevice: 2, ownIdentity: w.aId, ownDevice: 1, ownDevices: [1]))
        // B1 refuses its envelopes to contacts as before.
        let toB = try w.a2.encryptSealed(peer: w.bId, messageId: id(8), plaintext: Data([0x01, 0x41]))
        #expect(throws: CryptoCoreError.deviceGate) { _ = try w.b1.decryptSealed(toB) }
    }

    @Test("read state, a cleared chat and a setting travel over the real channel and apply on the other device")
    func accountLevelOverTheWire() throws {
        let w = try connected()
        let host = try freshStore()
        var c = Contact(identityPub: w.bId, displayName: "B", sessionEstablished: true, addedAt: Date())
        c.log = [PersistedMessage(side: .peer, text: "unread", kind: .whisper, bytes: 1, timestamp: Date().addingTimeInterval(-300), messageId: id(1))]
        host.state.contacts.append(c)
        Storage.upsertContact(c)
        host.state.defaultReadReceiptsEnabled = true
        let ms = UInt64(Date().timeIntervalSince1970 * 1000)
        func send(_ kind: RelayClient.InnerEnvelopeKind, _ body: Data) throws {
            let sealed = try w.a1.encryptSealed(peer: Session.peerReference(identity: w.aId, device: 2), messageId: id(0xAB), plaintext: Data([kind.rawValue]) + body)
            try receiveAtA2(w, sealed: sealed, store: host)
        }
        try send(.readSync, ReadSync(scope: w.bId, upToMessageId: id(1), readAtMillis: ms - 1000).encode())
        #expect(host.state.contacts[0].lastSeenAt != nil)
        try send(.accountSync, AccountSync(stampMillis: ms, change: .settings([(1, 0)])).encode())
        #expect(host.state.defaultReadReceiptsEnabled == false)
        try send(.accountSync, AccountSync(stampMillis: ms + 1, change: .chatCleared(scope: w.bId)).encode())
        #expect(host.state.contacts[0].log.isEmpty)
    }
}
