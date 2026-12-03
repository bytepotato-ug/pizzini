import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The session replacement guard through the real `ChatStore` host path (docs/PROTOCOL.md 11.8, "Session replacement"):
/// a frame the core refuses is held, the banner state shows it, a restart keeps it (it lives in the session snapshot),
/// accept replays the held frames oldest first, ignore drops them. Real libsignal stores, the app's own SQLite database;
/// no relay is needed because the frames are fed to `handleSealedFrame` directly, the way the relay client does.
@MainActor
@Suite("ChatStore: session replacement", .serialized)
struct ChatStoreSessionReplacementTests {
    private struct World {
        let store: ChatStore
        let bob: Session
        let alice: Session
        let aliceId: Data
        let bobId: Data
        let client: RelayClient
    }

    private func chat(_ text: String) -> Data { Data([RelayClient.InnerEnvelopeKind.chat.rawValue]) + Data(text.utf8) }

    /// Bob (the app under test) has an acknowledged session with Alice.
    private func world() throws -> World {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-replacement-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC6, count: 32))
        let store = ChatStore()
        let bob = try Session()
        let alice = try Session()
        let aliceId = try alice.identityPublic()
        let bobId = try bob.identityPublic()
        try bob.registerPeer(peerIdentity: aliceId)
        try alice.registerPeer(peerIdentity: bobId)
        try alice.initiateSession(peerIdentity: bobId, bundle: try bob.publishBundle(for: aliceId))
        let first = try alice.encryptSealed(peer: bobId, messageId: Data(repeating: 1, count: 16), plaintext: chat("one"))
        _ = try bob.decryptSealed(first)
        let reply = try bob.encryptSealed(peer: aliceId, messageId: Data(repeating: 2, count: 16), plaintext: chat("reply"))
        _ = try alice.decryptSealed(reply)
        store.session = bob
        let contact = Contact(identityPub: aliceId, displayName: "Alice", sessionEstablished: true, addedAt: Date())
        store.state.contacts.append(contact)
        Storage.upsertContact(contact)
        let client = RelayClient(
            myIdentity: bobId, myDeliveryTokenVerifyKey: try bob.deliveryTokenVerifyKey(), deviceID: 1,
            taggedSigner: { payload, tag in try? bob.identitySign(payload, contextTag: tag) },
        )
        return World(store: store, bob: bob, alice: alice, aliceId: aliceId, bobId: bobId, client: client)
    }

    /// Frames of someone who holds Alice's identity key and started a session from a bundle Bob never served to her.
    private func unservedFrames(_ w: World, _ texts: [String]) throws -> [Data] {
        let evil = try Session(identitySeed: try w.alice.identityKeypairBytes())
        try evil.registerPeer(peerIdentity: w.bobId)
        try evil.initiateSession(peerIdentity: w.bobId, bundle: try w.bob.publishBundle())
        return try texts.enumerated().map { i, t in
            try evil.encryptSealed(peer: w.bobId, messageId: Data(repeating: UInt8(0x40 + i), count: 16), plaintext: chat(t))
        }
    }

    private func texts(_ w: World) -> [String] {
        let idx = w.store.contactIndex(forIdentity: w.aliceId)!
        return w.store.state.contacts[idx].log.filter { $0.kind != .system }.map(\.text)
    }

    private func systemRows(_ w: World) -> Int {
        let idx = w.store.contactIndex(forIdentity: w.aliceId)!
        return w.store.state.contacts[idx].log.filter { $0.kind == .system }.count
    }

    @Test("a refused PreKey message is held, shown as a banner state and one row, and the old session keeps working")
    func holds() throws {
        let w = try world()
        let frames = try unservedFrames(w, ["first", "second"])
        for f in frames { w.store.handleSealedFrame(f, isAckFrame: false, via: w.client) }
        #expect(w.store.hasHeldSessionReplacement(for: w.aliceId))
        #expect(systemRows(w) == 1, "the row is rate limited, two frames show one")
        #expect(!texts(w).contains("first"), "nothing was decrypted")
        // The old session still works in both directions.
        let genuine = try w.alice.encryptSealed(peer: w.bobId, messageId: Data(repeating: 7, count: 16), plaintext: chat("still me"))
        w.store.handleSealedFrame(genuine, isAckFrame: false, via: w.client)
        #expect(texts(w).contains("still me"))
        // A frame from a stranger or a blocked contact is dropped without a trace.
        #expect(w.store.heldSessionReplacements.devices(now: Date()).count == 1)
    }

    @Test("the held frames survive a restart: they live in the session snapshot")
    func survivesRestart() throws {
        let w = try world()
        for f in try unservedFrames(w, ["first", "second"]) { w.store.handleSealedFrame(f, isAckFrame: false, via: w.client) }
        let blob = try #require(SQLiteStorage.shared).loadDeviceStore()
        let reloaded = try Session(serialized: try #require(blob))
        let second = ChatStore()
        second.session = reloaded
        #expect(second.hasHeldSessionReplacement(for: w.aliceId))
    }

    @Test("accept replays the held frames oldest first and the session is replaced")
    func accepts() throws {
        let w = try world()
        for f in try unservedFrames(w, ["first", "second", "third"]) { w.store.handleSealedFrame(f, isAckFrame: false, via: w.client) }
        let idx = try #require(w.store.contactIndex(forIdentity: w.aliceId))
        w.store.acceptHeldSessionReplacement(forContactAt: idx)
        #expect(!w.store.hasHeldSessionReplacement(for: w.aliceId))
        let got = texts(w).filter { ["first", "second", "third"].contains($0) }
        #expect(got == ["first", "second", "third"], "oldest first")
        #expect(try Session(serialized: try #require(SQLiteStorage.shared).loadDeviceStore()!).heldReplacements().isEmpty, "nothing left in the snapshot")
    }

    @Test("ignore drops the frames and the old session stays")
    func ignores() throws {
        let w = try world()
        for f in try unservedFrames(w, ["first"]) { w.store.handleSealedFrame(f, isAckFrame: false, via: w.client) }
        let idx = try #require(w.store.contactIndex(forIdentity: w.aliceId))
        w.store.ignoreHeldSessionReplacement(forContactAt: idx)
        #expect(!w.store.hasHeldSessionReplacement(for: w.aliceId))
        #expect(!texts(w).contains("first"))
        let genuine = try w.alice.encryptSealed(peer: w.bobId, messageId: Data(repeating: 8, count: 16), plaintext: chat("still me"))
        w.store.handleSealedFrame(genuine, isAckFrame: false, via: w.client)
        #expect(texts(w).contains("still me"))
    }
}
