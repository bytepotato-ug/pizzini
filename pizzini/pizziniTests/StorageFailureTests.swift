import Foundation
import PizziniCryptoCore
import PizziniDB
import Testing
@testable import pizzini

/// A database that takes no writes (`PRAGMA query_only`) must not lose what
/// the app holds in memory without saying so.
@MainActor
@Suite("Failed writes are visible, retried and never acknowledged", .serialized)
struct StorageFailureTests {
    private struct World {
        let store: ChatStore
        let db: Database
        let contact: Contact

        func readOnly(_ on: Bool) throws {
            try db.execute("PRAGMA query_only = \(on ? "ON" : "OFF");")
        }

        func count(_ sql: String) throws -> Int64 {
            let s = try db.prepare(sql)
            _ = try s.step()
            return s.columnInt64(0)
        }
    }

    private func world() throws -> World {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-fail-\(UUID()).sqlite"
        let storage = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC7, count: 32))
        let store = ChatStore()
        let peer = try Session()
        let contact = Contact(identityPub: try peer.identityPublic(), displayName: "P", sessionEstablished: true, addedAt: Date())
        store.state.contacts.append(contact)
        #expect(Storage.upsertContact(contact))
        return World(store: store, db: storage.db, contact: contact)
    }

    private func row(_ text: String) -> PersistedMessage {
        PersistedMessage(side: .peer, text: text, kind: .whisper, bytes: 1)
    }

    @Test("a failed write reports false and raises the banner until a write succeeds")
    func failureIsReported() throws {
        let w = try world()
        try w.readOnly(true)
        #expect(!Storage.appendContactMessage(contactId: w.contact.id, row("a")))
        #expect(Storage.writeFailing)
        #expect(w.store.storageWriteFailing)
        try w.readOnly(false)
        #expect(Storage.upsertContact(w.contact))
        #expect(!w.store.storageWriteFailing)
    }

    @Test("a message that could not be saved is not reported as saved and is written once storage works again")
    func savedLater() throws {
        let w = try world()
        try w.readOnly(true)
        let lost = row("first")
        w.store.state.contacts[0].log.append(lost)
        #expect(!w.store.persistContactSliceAndAppended(lost, at: 0), "no acknowledgement for this one")
        try w.readOnly(false)
        #expect(try w.count("SELECT count(*) FROM messages;") == 0)
        let next = row("second")
        w.store.state.contacts[0].log.append(next)
        #expect(w.store.persistContactSliceAndAppended(next, at: 0))
        #expect(try w.count("SELECT count(*) FROM messages;") == 2)
    }

    /// An acknowledgement without an outbound chain asks for one, once per
    /// cooldown. A first request still being allowed means no acknowledgement
    /// was attempted.
    @Test("a received message that could not be saved is not acknowledged", arguments: [true, false])
    func noAckWithoutSave(storageFails: Bool) throws {
        let w = try world()
        let client = RelayClient(
            myIdentity: Data(repeating: 1, count: 33), myDeliveryTokenVerifyKey: Data(repeating: 1, count: 33),
            signer: { _ in nil })
        if storageFails { try w.readOnly(true) }
        w.store.handleChatPayload(Data("hi".utf8), sealedSize: 2, contactIdx: 0, ackId: Data(repeating: 7, count: 16), via: client)
        try w.readOnly(false)
        #expect(w.store.state.contacts[0].log.contains { $0.text == "hi" }, "shown either way")
        #expect(w.store.recoverChainAfterExhaustion(forContactAt: 0, request: { _ in }) == storageFails)
    }

    @Test("a deletion that cannot be stored removes nothing")
    func deletionNeedsTheWrite() throws {
        let w = try world()
        let kept = row("keep")
        w.store.state.contacts[0].log.append(kept)
        #expect(w.store.persistContactSliceAndAppended(kept, at: 0))
        try w.readOnly(true)
        w.store.deleteForMe(kept, contact: w.contact)
        w.store.deleteChat(w.contact)
        w.store.deleteContact(w.contact)
        #expect(w.store.state.contacts.count == 1)
        #expect(w.store.state.contacts[0].log.contains { $0.id == kept.id })
        #expect(w.store.state.contacts[0].log.contains { $0.kind == .system && $0.text == ChatStore.notDeletedText() })
        try w.readOnly(false)
        w.store.deleteForMe(kept, contact: w.contact)
        #expect(!w.store.state.contacts[0].log.contains { $0.id == kept.id })
        #expect(try w.count("SELECT count(*) FROM messages WHERE text = 'keep';") == 0)
    }

    @Test("a block that cannot be stored still applies and is written later")
    func blockSurvives() throws {
        let w = try world()
        try w.readOnly(true)
        w.store.blockIdentity(w.contact.identityPub)
        #expect(w.store.isIdentityBlocked(w.contact.identityPub))
        try w.readOnly(false)
        #expect(try w.count("SELECT count(*) FROM blocked_identities;") == 0)
        w.store.retryFailedWritesIfNeeded()
        #expect(try w.count("SELECT count(*) FROM blocked_identities;") == 1)
    }

    @Test("a block that cannot be lifted on disk stays")
    func unblockNeedsTheWrite() throws {
        let w = try world()
        w.store.blockIdentity(w.contact.identityPub)
        try w.readOnly(true)
        w.store.unblockIdentity(w.contact.identityPub)
        #expect(w.store.isIdentityBlocked(w.contact.identityPub))
        try w.readOnly(false)
        w.store.unblockIdentity(w.contact.identityPub)
        #expect(!w.store.isIdentityBlocked(w.contact.identityPub))
    }
}
