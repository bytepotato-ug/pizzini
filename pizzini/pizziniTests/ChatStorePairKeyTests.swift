import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The pair key through the real `ChatStore` host path (docs/PROTOCOL.md 11.10): a contact that proved it holds the key
/// cannot start a new session without the initiation tag, not even with a bundle the app served (variant b of the session
/// replacement guard). The banner then offers the QR scan and not "accept"; scanning the contact's code again in person is
/// the way back. Real libsignal stores, the app's own SQLite database, frames fed to `handleSealedFrame` directly.
@MainActor
@Suite("ChatStore: pair key", .serialized)
struct ChatStorePairKeyTests {
    private struct World {
        let store: ChatStore
        let bob: Session
        let alice: Session
        let aliceId: Data
        let bobId: Data
        let client: RelayClient
    }

    private func chat(_ text: String) -> Data { Data([RelayClient.InnerEnvelopeKind.chat.rawValue]) + Data(text.utf8) }

    /// Bob (the app under test) and Alice have exchanged a few envelopes: both hold the pair key and require it.
    private func world() throws -> World {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-pairkey-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC7, count: 32))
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
        for i in 0..<6 {
            let r = try bob.encryptSealed(peer: aliceId, messageId: Data(repeating: UInt8(0x10 + i), count: 16), plaintext: chat("r\(i)"))
            _ = try alice.decryptSealed(r)
            let m = try alice.encryptSealed(peer: bobId, messageId: Data(repeating: UInt8(0x20 + i), count: 16), plaintext: chat("m\(i)"))
            _ = try bob.decryptSealed(m)
        }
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

    /// Someone who holds Alice's identity key and took over her route: Bob serves them a bundle (the window of the session
    /// replacement guard opens), they start a session from it.
    private func servedForgery(_ w: World, _ texts: [String]) throws -> [Data] {
        let evil = try Session(identitySeed: try w.alice.identityKeypairBytes())
        try evil.registerPeer(peerIdentity: w.bobId)
        try evil.initiateSession(peerIdentity: w.bobId, bundle: try w.bob.publishBundle(for: w.aliceId))
        return try texts.enumerated().map { i, t in
            try evil.encryptSealed(peer: w.bobId, messageId: Data(repeating: UInt8(0x40 + i), count: 16), plaintext: chat(t))
        }
    }

    private func texts(_ w: World) -> [String] {
        let idx = w.store.contactIndex(forIdentity: w.aliceId)!
        return w.store.state.contacts[idx].log.filter { $0.kind != .system }.map(\.text)
    }

    @Test("both sides require the key after a few envelopes")
    func established() throws {
        let w = try world()
        #expect(w.bob.pairStatus(peer: w.aliceId) == 2)
        #expect(w.alice.pairStatus(peer: w.bobId) == 2)
    }

    @Test("variant b: a served bundle does not open the door for a session without the tag; the banner offers the scan")
    func variantBIsHeld() throws {
        let w = try world()
        for f in try servedForgery(w, ["take over", "second"]) { w.store.handleSealedFrame(f, isAckFrame: false, via: w.client) }
        #expect(w.store.hasHeldSessionReplacement(for: w.aliceId))
        #expect(w.store.needsPairAgain(for: w.aliceId), "no accept button for a contact that proved the key")
        #expect(!texts(w).contains("take over"), "nothing was decrypted")
        // The old session still works both ways.
        let genuine = try w.alice.encryptSealed(peer: w.bobId, messageId: Data(repeating: 7, count: 16), plaintext: chat("still me"))
        w.store.handleSealedFrame(genuine, isAckFrame: false, via: w.client)
        #expect(texts(w).contains("still me"))
    }

    @Test("a genuine refresh with the key, after a restore, needs no prompt")
    func genuineRefreshWithKey() throws {
        let w = try world()
        let restored = try Session(serialized: try w.alice.serializeExport())
        try restored.forgetPeer(peerIdentity: w.bobId)
        try restored.registerPeer(peerIdentity: w.bobId)
        #expect(restored.pairStatus(peer: w.bobId) == 2, "the backup carries the key")
        try restored.initiateSession(peerIdentity: w.bobId, bundle: try w.bob.publishBundle(for: w.aliceId))
        let frame = try restored.encryptSealed(peer: w.bobId, messageId: Data(repeating: 0x50, count: 16), plaintext: chat("back again"))
        w.store.handleSealedFrame(frame, isAckFrame: false, via: w.client)
        #expect(!w.store.hasHeldSessionReplacement(for: w.aliceId))
        #expect(texts(w).contains("back again"))
    }

    @Test("pairing again in person adopts NOT the held session: it drops it and makes a new session tagged under a new key")
    func pairAgainWithCode() throws {
        let w = try world()
        let evilFrames = try servedForgery(w, ["take over"])
        for f in evilFrames { w.store.handleSealedFrame(f, isAckFrame: false, via: w.client) }
        #expect(w.store.needsPairAgain(for: w.aliceId))
        // Alice reinstalled (identity restored, nothing else) and shows a pairing code; Bob's phone scans it.
        let alice2 = try Session(identitySeed: try w.alice.identityKeypairBytes())
        try alice2.registerPeer(peerIdentity: w.bobId)
        let secret = try #require(alice2.newRepairOffer())
        let card = ContactCard(peerId: w.aliceId, host: "", port: 7777)
        let code = RepairCode.make(secret: secret, card: card.encoded)
        #expect(w.store.pairAgain(withCode: code))
        #expect(!w.store.hasHeldSessionReplacement(for: w.aliceId), "everything held is dropped")
        #expect(!texts(w).contains("take over"), "the held frame was never adopted")
        #expect(w.bob.pairStatus(peer: w.aliceId) == 2, "the new key is in force")
        // The new session: Bob asks for Alice's bundle (tagged under the code's key) and starts it.
        try w.bob.initiateSession(peerIdentity: w.aliceId, bundle: try alice2.publishBundle(for: w.bobId))
        let hello = try w.bob.encryptSealed(peer: w.aliceId, messageId: Data(repeating: 0x61, count: 16), plaintext: chat("hello again"))
        _ = try alice2.decryptSealed(hello)
        #expect(alice2.pairStatus(peer: w.bobId) == 2)
        #expect(alice2.takeRepairAdopted() == [w.bobId])
        // The attacker's frame, delivered again, is refused (and quietly, for ten minutes: it is stale).
        for f in evilFrames { w.store.handleSealedFrame(f, isAckFrame: false, via: w.client) }
        #expect(!texts(w).contains("take over"))
    }

    @Test("text that is no pairing code of a contact changes nothing")
    func noCode() throws {
        let w = try world()
        #expect(!w.store.pairAgain(withCode: "hello"))
        #expect(!w.store.pairAgain(withCode: "pizzini-repair1:00:pizzini1://x"))
        #expect(w.bob.pairStatus(peer: w.aliceId) == 2)
    }

    @Test("a pairing code parses and round trips")
    func codeText() throws {
        let secret = Data((0..<32).map { UInt8($0) })
        let text = RepairCode.make(secret: secret, card: "pizzini1://abc")
        let parsed = try #require(RepairCode.parse(text))
        #expect(parsed.secret == secret && parsed.card == "pizzini1://abc")
        #expect(RepairCode.parse("pizzini1://abc") == nil)
    }

    @Test("a refused bundle shows the banner once and ignore ends it")
    func refusedBundle() throws {
        let w = try world()
        #expect(!w.store.needsPairAgain(for: w.aliceId))
        w.store.notePairBundleRefusal(from: w.aliceId)
        #expect(w.store.needsPairAgain(for: w.aliceId))
        let idx = try #require(w.store.contactIndex(forIdentity: w.aliceId))
        let rows = w.store.state.contacts[idx].log.filter { $0.kind == .system }.count
        w.store.notePairBundleRefusal(from: w.aliceId)
        #expect(w.store.state.contacts[idx].log.filter { $0.kind == .system }.count == rows, "the row is rate limited")
        w.store.ignoreHeldSessionReplacement(forContactAt: idx)
        #expect(!w.store.needsPairAgain(for: w.aliceId))
    }

    @Test("a bundle without the tag from a contact that proved the key is refused by the core")
    func bundleWithoutTag() throws {
        let w = try world()
        // Bob serves Alice a bundle: with the key it carries the tag, and Alice (who holds the key) uses it.
        let tagged = try w.bob.publishBundle(for: w.aliceId)
        let plain = try w.bob.publishBundle()
        // Both sides announced a post-quantum identity with their first envelopes, so the answer also carries the PQ trailer (8,695 bytes).
        #expect(tagged.count == plain.count + 66 + 34 + 8695)
        let restored = try Session(serialized: try w.alice.serializeExport())
        try restored.forgetPeer(peerIdentity: w.bobId)
        try restored.registerPeer(peerIdentity: w.bobId)
        #expect(throws: CryptoCoreError.pairAuth) { try restored.initiateSession(peerIdentity: w.bobId, bundle: plain) }
        try restored.initiateSession(peerIdentity: w.bobId, bundle: tagged)
    }
}
