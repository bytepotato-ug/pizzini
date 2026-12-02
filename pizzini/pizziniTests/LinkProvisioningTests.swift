import Foundation
import PizziniCryptoCore
import PizziniDB
import Testing
@testable import pizzini

/// The provisioning snapshot a main device sends a new linked device
/// (docs/PROTOCOL.md 21.5): what travels, what does not, and that the result is
/// a working second device.
@MainActor
@Suite("Linking: provisioning snapshot", .serialized)
struct LinkProvisioningTests {
    private func dir() throws -> URL {
        let u = FileManager.default.temporaryDirectory.appendingPathComponent("pz-link-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
        return u
    }

    @Test("the new device gets the identity under its own id, the contacts without sessions, and the new list; the main device's state stays")
    func provisioning() async throws {
        SQLiteStorage._resetForTesting()
        let d = try dir()
        let old = try SQLiteStorage._bootstrapForTesting(path: d.appendingPathComponent("old.sqlite").path, rawKey: Data(repeating: 0x11, count: 32))
        let new = try SQLiteStorage._bootstrapForTesting(path: d.appendingPathComponent("new.sqlite").path, rawKey: Data(repeating: 0x22, count: 32))

        // The main device: real store, one contact with an established session and a chain.
        let main = try Session(), peer = try Session()
        let mainId = try main.identityPublic(), peerId = try peer.identityPublic()
        try main.registerPeer(peerIdentity: peerId)
        try peer.registerPeer(peerIdentity: mainId)
        try main.initiateSession(peerIdentity: peerId, bundle: try peer.publishBundle())
        try old.saveDeviceStore(try main.serialize())
        try old.upsertSettings(AppState(relayHost: "", onboardingCompleted: true, biometricLockEnabled: true,
                                        autoLockTimeout: .fiveMinutes, attachmentPreviewMode: .inlineThumbnail, panicModeEnabled: false))
        var contact = Contact(identityPub: peerId, displayName: "Peer", sessionEstablished: true, addedAt: Date(timeIntervalSince1970: 1_700_000_000))
        contact.outboundTokenChain = HashChainToken.mintChain(length: 64)
        contact.peerVerifyKey = Data(repeating: 0x33, count: 33)
        try old.upsertContact(contact)
        try old.appendContactMessage(contactId: contact.id, PersistedMessage(side: .peer, text: "recent", kind: .whisper, bytes: 6, messageId: Data(repeating: 9, count: 16)))
        try old.appendContactMessage(contactId: contact.id, PersistedMessage(side: .peer, text: "ancient", kind: .whisper, bytes: 7, timestamp: Date(timeIntervalSince1970: 1_000_000_000)))
        try old.upsertOutboxEntry(OutboxEntry(
            messageId: Data(repeating: 4, count: 16), recipientPeerId: peerId, sealedCiphertext: Data([1]), token: Data(),
            ttl: 60, sentAt: Date(), retries: 0, deliveredAt: nil, failedAt: nil, relayedAt: nil,
        ))
        // A list the peer holds for itself: carried to the new device.
        let peerList = try SignedDeviceList.testList(counter: 1, for: peer)
        try old.saveDeviceList(peerList, for: peerId)

        // What `prepareLinking` builds for device 2.
        let fresh = try Session(identitySeed: try main.identityKeypairBytes())
        try fresh.setLocalDevice(2)
        try fresh.registerPeer(peerIdentity: peerId)
        try fresh.applyDeviceList(owner: peerId, signed: peerList.encode())
        let newList = try SignedDeviceList.testList(counter: 1, for: main, keys: [2: try fresh.devicePublic()])
        try fresh.registerPeer(peerIdentity: mainId)
        try fresh.applyDeviceList(owner: mainId, signed: newList.encode())
        let prov = LinkProvisioning(
            deviceStoreBlob: try fresh.serializeExport(), ownIdentity: mainId, newDeviceID: 2,
            newDevicePub: try fresh.devicePublic(), newList: newList,
            ownDevices: [.init(id: 1, name: "iPhone", addedAt: Date(timeIntervalSince1970: 10)), .init(id: 2, name: "iPad", addedAt: Date(timeIntervalSince1970: 20))],
            historyDays: nil,
        )
        let plan = try SnapshotExporter.plan(db: old.db, kind: .linkedDevice, attachmentsRoot: nil, now: Date(), provisioning: prov)
        #expect(plan.kind == .linkedDevice)
        var chunks: [Data] = []
        _ = try await plan.produce { chunks.append($0) }
        let source = MemoryChunkSource(chunks)
        let summary = try SnapshotImporter.verify(source)
        try SnapshotImporter.apply(source, verified: summary, db: new.db, attachmentsRoot: d.appendingPathComponent("att"), stagingParent: d)

        // The new device holds the identity as device 2 and none of the main device's sessions.
        let blob = try #require(try new.loadDeviceStore())
        let session = try Session(serialized: blob)
        #expect(try session.identityPublic() == mainId)
        #expect(try session.localDevice() == 2)
        #expect(throws: CryptoCoreError.self) {
            _ = try session.encryptSealed(peer: peerId, messageId: Data(repeating: 1, count: 16), plaintext: Data([1]))
        }
        // Contacts arrive without a session, without the chain.
        let contacts = try new.loadContacts()
        #expect(contacts.count == 1)
        #expect(contacts[0].sessionEstablished == false)
        #expect(contacts[0].outboundTokenChain == nil)
        #expect(contacts[0].peerVerifyKey != nil, "kept, so the app knows a session has to be rebuilt")
        // No history by default; nothing of the main device's delivery state.
        #expect(contacts[0].log.isEmpty)
        #expect(try new.loadOutbox().entries.isEmpty)
        // The directory: contact list, OUR new list byte for byte, names, local flag.
        let dirNew = try new.loadDeviceDirectory()
        #expect(dirNew.lists[peerId] == peerList)
        #expect(dirNew.lists[mainId] == newList)
        #expect(dirNew.localDevice == 2)
        #expect(dirNew.ownDevices.map(\.name) == ["iPhone", "iPad"])
        #expect(dirNew.siblings(ownIdentity: mainId) == [1])
        // The receive gates came with the store: the new device accepts the contact's device 2.
        #expect(dirNew.devices(of: peerId) == [1, 2])
        // The main device's own database is untouched by the export.
        #expect(try old.loadOutbox().entries.count == 1)
        #expect(try old.loadContacts()[0].sessionEstablished)
    }

    @Test("with history, the recent text messages travel and attachments never do")
    func history() async throws {
        SQLiteStorage._resetForTesting()
        let d = try dir()
        let old = try SQLiteStorage._bootstrapForTesting(path: d.appendingPathComponent("old.sqlite").path, rawKey: Data(repeating: 0x11, count: 32))
        let new = try SQLiteStorage._bootstrapForTesting(path: d.appendingPathComponent("new.sqlite").path, rawKey: Data(repeating: 0x22, count: 32))
        let main = try Session(), peer = try Session()
        let peerId = try peer.identityPublic()
        try old.saveDeviceStore(try main.serialize())
        try old.upsertSettings(AppState())
        let contact = Contact(identityPub: peerId, displayName: "Peer", sessionEstablished: true, addedAt: Date())
        try old.upsertContact(contact)
        try old.appendContactMessage(contactId: contact.id, PersistedMessage(side: .peer, text: "recent", kind: .whisper, bytes: 6))
        try old.appendContactMessage(contactId: contact.id, PersistedMessage(side: .peer, text: "old", kind: .whisper, bytes: 3, timestamp: Date(timeIntervalSince1970: 1_000_000_000)))
        try old.appendContactMessage(contactId: contact.id, PersistedMessage(
            side: .peer, text: "", kind: .attachment, bytes: 5,
            attachment: AttachmentInfo(attachmentId: Data(repeating: 5, count: 16), filename: "a.jpg", byteSize: 5, mime: "image/jpeg", tier: .mediaStripAndWarn, sandboxRelativePath: nil, isInbound: true),
        ))
        let fresh = try Session(identitySeed: try main.identityKeypairBytes())
        try fresh.setLocalDevice(2)
        let list = try SignedDeviceList.testList(counter: 1, for: main, keys: [2: try fresh.devicePublic()])
        let prov = LinkProvisioning(
            deviceStoreBlob: try fresh.serializeExport(), ownIdentity: try main.identityPublic(), newDeviceID: 2,
            newDevicePub: try fresh.devicePublic(), newList: list,
            ownDevices: [.init(id: 1, name: "a", addedAt: Date()), .init(id: 2, name: "b", addedAt: Date())], historyDays: 30,
        )
        let plan = try SnapshotExporter.plan(db: old.db, kind: .linkedDevice, attachmentsRoot: nil, provisioning: prov)
        var chunks: [Data] = []
        _ = try await plan.produce { chunks.append($0) }
        let source = MemoryChunkSource(chunks)
        let summary = try SnapshotImporter.verify(source)
        try SnapshotImporter.apply(source, verified: summary, db: new.db, attachmentsRoot: d.appendingPathComponent("att"), stagingParent: d)
        let log = try new.loadContacts()[0].log
        #expect(log.map(\.text) == ["recent"])
    }

    @Test("a receiving flow refuses a snapshot of another kind than it expects")
    func kindMismatch() async throws {
        let (payload, key) = TransferQRPayload.make()
        let (oldT, newT) = PipeTransport.pair()
        async let n = TransferSecureChannel.respond(over: newT, staticKey: key, code: payload.code, serviceName: payload.serviceName)
        let old = try await TransferSecureChannel.initiate(over: oldT, responderStatic: payload.publicKey, code: payload.code, serviceName: payload.serviceName)
        let new = try await n
        // The new device expects a linked-device provisioning; the sender announces a plain transfer.
        async let outcome: Result<Void, Error> = {
            let spool = try EncryptedChunkSpool()
            defer { spool.destroy() }
            do {
                try await TransferSession.receive(over: new, spool: spool, progress: { _ in }, importing: {}, expectedKind: .linkedDevice, apply: { _, _ in })
                return .success(())
            } catch { return .failure(error) }
        }()
        _ = try await old.receive()   // READY
        try await old.send(.begin(chunkCount: 1, totalLength: 1, kind: SnapshotKind.transfer.rawValue))
        switch try await outcome {
        case .success: Issue.record("a transfer must not be accepted as a linked-device provisioning")
        case .failure(let e): #expect(e as? TransferError == .malformedFrame)
        }
    }
}
