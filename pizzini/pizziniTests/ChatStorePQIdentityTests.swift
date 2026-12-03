import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The post-quantum identity through the real `ChatStore` host path (docs/PROTOCOL.md 11.11): a contact whose fingerprint the user
/// pinned from its card cannot serve a bundle or start a session without proving it, not even with the identity key and a bundle
/// the app served. The banner then offers the QR scan and not "accept". Real libsignal stores, the app's own SQLite database,
/// frames fed to `handleSealedFrame` directly. The pair key (11.10) is taken out of the picture so that the proof alone decides.
@MainActor
@Suite("ChatStore: post-quantum identity", .serialized)
struct ChatStorePQIdentityTests {
    private struct World {
        let store: ChatStore
        let bob: Session
        let alice: Session
        let aliceId: Data
        let bobId: Data
        let client: RelayClient
    }

    private func chat(_ text: String) -> Data { Data([RelayClient.InnerEnvelopeKind.chat.rawValue]) + Data(text.utf8) }

    /// Bob (the app under test) scanned Alice's card (`?q=` pinned) and they exchanged a few envelopes.
    private func world() throws -> World {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-pq-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC8, count: 32))
        let store = ChatStore()
        let bob = try Session()
        let alice = try Session()
        let aliceId = try alice.identityPublic()
        let bobId = try bob.identityPublic()
        try bob.registerPeer(peerIdentity: aliceId)
        try alice.registerPeer(peerIdentity: bobId)
        #expect(bob.pinPQFingerprint(identity: aliceId, fingerprint: try #require(alice.ownPQFingerprint)))
        #expect(alice.pinPQFingerprint(identity: bobId, fingerprint: try #require(bob.ownPQFingerprint)))
        try alice.initiateSession(peerIdentity: bobId, bundle: try bob.publishBundle(for: aliceId))
        let first = try alice.encryptSealed(peer: bobId, messageId: Data(repeating: 1, count: 16), plaintext: chat("one"))
        _ = try bob.decryptSealed(first)
        for i in 0..<4 {
            let r = try bob.encryptSealed(peer: aliceId, messageId: Data(repeating: UInt8(0x10 + i), count: 16), plaintext: chat("r\(i)"))
            _ = try alice.decryptSealed(r)
            let m = try alice.encryptSealed(peer: bobId, messageId: Data(repeating: UInt8(0x20 + i), count: 16), plaintext: chat("m\(i)"))
            _ = try bob.decryptSealed(m)
        }
        // Alone: the pair key is not what holds the attacker below.
        try bob.pairReset(peer: aliceId)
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

    private func texts(_ w: World) -> [String] {
        let idx = w.store.contactIndex(forIdentity: w.aliceId)!
        return w.store.state.contacts[idx].log.filter { $0.kind != .system }.map(\.text)
    }

    @Test("a card with ?q= round trips, and the card for older apps leaves it out")
    func cardRoundTrip() throws {
        let id = Data([5] + (0..<32).map { UInt8($0 + 1) })
        let fp = Data((0..<32).map { UInt8($0 + 50) })
        let card = ContactCard(peerId: id, host: "", port: 7777, listFingerprint: Data(repeating: 7, count: 16), pqFingerprint: fp)
        let parsed = try ContactCard.validate(card.encoded)
        #expect(parsed == card)
        #expect(card.encoded.contains("?l=") && card.encoded.contains("&q="))
        let alone = ContactCard(peerId: id, host: "", port: 7777, pqFingerprint: fp)
        #expect(try ContactCard.validate(alone.encoded) == alone)
        #expect(throws: ContactCardDecodeError.self) { try ContactCard.validate("pizzini1://" + id.map { String(format: "%02x", $0) }.joined() + "@:7777?q=00") }
        #expect(throws: ContactCardDecodeError.self) { try ContactCard.validate(card.encoded + "&q=" + fp.map { String(format: "%02x", $0) }.joined()) }
    }

    @Test("the core needs the card fingerprint: a forged bundle without or with another post-quantum identity is refused")
    func forgedBundleRefused() throws {
        let alice = try Session(), bob = try Session()
        let aliceId = try alice.identityPublic(), bobId = try bob.identityPublic()
        try alice.registerPeer(peerIdentity: bobId)
        try bob.registerPeer(peerIdentity: aliceId)
        #expect(alice.pinPQFingerprint(identity: bobId, fingerprint: try #require(bob.ownPQFingerprint)))
        #expect(bob.pinPQFingerprint(identity: aliceId, fingerprint: try #require(alice.ownPQFingerprint)))
        #expect(alice.pqStatus(peer: bobId) == Session.PQStatus(level: 2, required: true, fromCard: true))
        // Someone with Bob's identity key and a post-quantum identity of its own.
        let evil = try Session(identitySeed: try bob.identityKeypairBytes())
        try evil.registerPeer(peerIdentity: aliceId)
        evil.pinPQFingerprint(identity: aliceId, fingerprint: try #require(alice.ownPQFingerprint))
        #expect(throws: CryptoCoreError.pqAuth) { try alice.initiateSession(peerIdentity: bobId, bundle: try evil.publishBundle(for: aliceId)) }
        #expect(alice.pqStatus(peer: bobId).level == 2, "nothing was pinned or changed")
        // The real Bob is accepted, and the certificate then verifies against the card.
        try alice.initiateSession(peerIdentity: bobId, bundle: try bob.publishBundle(for: aliceId))
        #expect(alice.pqStatus(peer: bobId).level == 3)
        // Safety number v2 needs both fingerprints, and both sides agree.
        let (own, theirs) = try #require(alice.safetyNumberFingerprints(peer: bobId))
        #expect(own == alice.ownPQFingerprint && theirs == bob.ownPQFingerprint)
    }

    @Test("a served bundle does not open the door for a session without the proof; the banner offers the scan, not accept")
    func variantBIsHeld() throws {
        let w = try world()
        // Someone who holds Alice's identity key and took over her route: Bob serves them a bundle, they start a session.
        let evil = try Session(identitySeed: try w.alice.identityKeypairBytes())
        try evil.registerPeer(peerIdentity: w.bobId)
        evil.pinPQFingerprint(identity: w.bobId, fingerprint: try #require(w.bob.ownPQFingerprint))
        try evil.initiateSession(peerIdentity: w.bobId, bundle: try w.bob.publishBundle(for: w.aliceId))
        let frame = try evil.encryptSealed(peer: w.bobId, messageId: Data(repeating: 0x40, count: 16), plaintext: chat("take over"))
        w.store.handleSealedFrame(frame, isAckFrame: false, via: w.client)
        #expect(w.store.hasHeldSessionReplacement(for: w.aliceId))
        #expect(w.store.needsPairAgain(for: w.aliceId), "no accept button for a contact whose post-quantum identity is pinned")
        #expect(!texts(w).contains("take over"), "nothing was decrypted")
        // The old session still works.
        let genuine = try w.alice.encryptSealed(peer: w.bobId, messageId: Data(repeating: 7, count: 16), plaintext: chat("still me"))
        w.store.handleSealedFrame(genuine, isAckFrame: false, via: w.client)
        #expect(texts(w).contains("still me"))
    }

    @Test("a genuine refresh after a restore carries the proof and needs no prompt")
    func genuineRefresh() throws {
        let w = try world()
        let restored = try Session(serialized: try w.alice.serializeExport())
        try restored.forgetPeer(peerIdentity: w.bobId)
        try restored.registerPeer(peerIdentity: w.bobId)
        // Bob took the pair key out of the picture (see `world`), so Alice's copy of it goes too: the proof alone decides here.
        try restored.pairReset(peer: w.bobId)
        #expect(restored.ownPQFingerprint == w.alice.ownPQFingerprint, "the backup carries Q_id")
        #expect(restored.pqStatus(peer: w.bobId).level == 3, "and the pin")
        try restored.initiateSession(peerIdentity: w.bobId, bundle: try w.bob.publishBundle(for: w.aliceId))
        let frame = try restored.encryptSealed(peer: w.bobId, messageId: Data(repeating: 0x50, count: 16), plaintext: chat("back again"))
        w.store.handleSealedFrame(frame, isAckFrame: false, via: w.client)
        #expect(!w.store.hasHeldSessionReplacement(for: w.aliceId))
        #expect(texts(w).contains("back again"))
    }

    @Test("a contact of an older app is never required to prove anything")
    func olderApp() throws {
        let alice = try Session()
        #expect(alice.pqStatus(peer: Data([5] + Array(repeating: 9, count: 32))) == Session.PQStatus(level: 0, required: false, fromCard: false))
        #expect(alice.holdsPQIdentity)
        let old = try Session(serialized: try alice.serialize())
        #expect(old.ownPQFingerprint == alice.ownPQFingerprint)
    }
}
