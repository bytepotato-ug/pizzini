import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// A known contact's pins are replaced only by a scan in person, and a verified mark does not outlive the safety number it was
/// given for (docs/PROTOCOL.md 4.1 and 11.11). Real libsignal stores and the app's own SQLite database.
@MainActor
@Suite("ChatStore: contact card pins and the verified mark", .serialized)
struct ContactCardPinTests {
    private struct World {
        let store: ChatStore
        let me: Session
        let peer: Session
        let peerId: Data
        let firstPin: Data
    }

    /// A contact whose post-quantum fingerprint is pinned and who is marked verified.
    private func world(verified: Bool = true, pinned: Bool = true) throws -> World {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-pin-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC9, count: 32))
        let store = ChatStore()
        let me = try Session()
        let peer = try Session()
        let peerId = try peer.identityPublic()
        store.session = me
        store.myIdentityPublicCached = try me.identityPublic()
        try me.registerPeer(peerIdentity: peerId)
        let firstPin = try #require(peer.ownPQFingerprint)
        if pinned { #expect(me.pinPQFingerprint(identity: peerId, fingerprint: firstPin)) }
        var contact = Contact(identityPub: peerId, displayName: "Peer", sessionEstablished: true, addedAt: Date())
        if verified { contact.verifiedAt = Date() }
        store.state.contacts.append(contact)
        Storage.upsertContact(contact)
        return World(store: store, me: me, peer: peer, peerId: peerId, firstPin: firstPin)
    }

    /// A session with the contact in which its post-quantum certificate was accepted: the number is version 2 from here on.
    private func establish(_ w: World) throws {
        let meId = try w.me.identityPublic()
        try w.peer.registerPeer(peerIdentity: meId)
        #expect(w.peer.pinPQFingerprint(identity: meId, fingerprint: try #require(w.me.ownPQFingerprint)))
        try w.me.initiateSession(peerIdentity: w.peerId, bundle: try w.peer.publishBundle(for: meId))
        #expect(w.store.safetyNumberWithVersion(for: w.store.state.contacts[0])?.isV2 == true)
    }

    private func otherFingerprint() throws -> Data { try #require(Session().ownPQFingerprint) }

    private func systemLines(_ w: World) -> [String] {
        let idx = w.store.contactIndex(forIdentity: w.peerId)!
        return w.store.state.contacts[idx].log.filter { $0.kind == .system }.map(\.text)
    }

    @Test("a pasted card for a known contact changes no pin and keeps the verified mark")
    func pastedCardDoesNotReplacePin() throws {
        let w = try world()
        let card = ContactCard(peerId: w.peerId, host: "x.onion", port: 7777, listFingerprint: Data(repeating: 9, count: 16), pqFingerprint: try otherFingerprint())
        if case .alreadyPaired = w.store.evaluatePastedContact(card.encoded) {} else { Issue.record("a known contact must be reported as already paired") }
        w.store.addContact(card: card, displayName: "Mallory", source: .pastedText)
        #expect(w.me.pqFingerprint(of: w.peerId) == w.firstPin)
        #expect(w.me.listFingerprint(identity: w.peerId) == nil, "no list key pinned from pasted text")
        let c = try #require(w.store.state.contacts.first)
        #expect(c.verifiedAt != nil)
        #expect(c.displayName == "Peer")
    }

    @Test("the safety number going from version 1 to 2 removes the verified mark")
    func upgradeClearsVerified() throws {
        let w = try world(pinned: false)
        let idx = 0
        #expect(w.store.safetyNumberWithVersion(for: w.store.state.contacts[idx])?.isV2 == false)
        try establish(w)
        w.store.noteSafetyNumberUpgrade(forContactAt: idx)
        #expect(w.store.state.contacts[idx].verifiedAt == nil)
        #expect(systemLines(w).count == 1)
    }

    @Test("a scan in person with a different fingerprint replaces the pin and removes the verified mark")
    func scanReplacingPinClearsVerified() throws {
        let w = try world()
        try establish(w)
        _ = w.me.takeSafetyNumberUpgrade(peer: w.peerId)
        let replacement = try otherFingerprint()
        let card = ContactCard(peerId: w.peerId, host: "x.onion", port: 7777, pqFingerprint: replacement)
        w.store.addContact(card: card, displayName: nil, source: .qrScan)
        #expect(w.me.pqFingerprint(of: w.peerId) == replacement)
        #expect(w.store.state.contacts[0].verifiedAt == nil)
        #expect(systemLines(w).count == 1)
    }

    @Test("a pairing code scanned in person with a different fingerprint removes the verified mark")
    func pairAgainReplacingPinClearsVerified() throws {
        let w = try world()
        try establish(w)
        _ = w.me.takeSafetyNumberUpgrade(peer: w.peerId)
        let replacement = try otherFingerprint()
        let secret = try #require(w.peer.newRepairOffer())
        let card = ContactCard(peerId: w.peerId, host: "x.onion", port: 7777, pqFingerprint: replacement)
        #expect(w.store.pairAgain(withCode: RepairCode.make(secret: secret, card: card.encoded)))
        #expect(w.me.pqFingerprint(of: w.peerId) == replacement)
        #expect(w.store.state.contacts[0].verifiedAt == nil)
        #expect(systemLines(w).contains(PQIdentityPolicy.safetyNumberChangedByScanRowText()))
    }

    @Test("a scan in person with the same fingerprint keeps the verified mark")
    func scanWithSamePinKeepsVerified() throws {
        let w = try world()
        try establish(w)
        let card = ContactCard(peerId: w.peerId, host: "x.onion", port: 7777, pqFingerprint: w.firstPin)
        w.store.addContact(card: card, displayName: nil, source: .qrScan)
        #expect(w.store.state.contacts[0].verifiedAt != nil)
        #expect(systemLines(w).isEmpty)
    }
}
