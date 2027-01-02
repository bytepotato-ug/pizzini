import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// An unsolicited pre-key bundle must not replace a session that is in place.
/// The field with the peer's delivery-token key is not signed, so a changed
/// value proves nothing about the peer.
@MainActor
@Suite("Session bundle gate", .serialized)
struct SessionBundleGateTests {
    @Test("a session is only replaced for a refresh we asked for")
    func truthTable() {
        #expect(SessionBundleGate.mayInitiate(isRefresh: false, sessionEstablished: false))
        #expect(SessionBundleGate.mayInitiate(isRefresh: true, sessionEstablished: false))
        #expect(SessionBundleGate.mayInitiate(isRefresh: true, sessionEstablished: true))
        #expect(!SessionBundleGate.mayInitiate(isRefresh: false, sessionEstablished: true))
    }

    /// `keyByteFlipped` changes the last byte of the bundle, which is part of
    /// the delivery-token key. `storedKey` is what the contact row holds.
    @Test(
        "an unsolicited bundle leaves the session, the chain and the stored key alone",
        arguments: [(true, true), (false, true), (false, false), (true, false)]
    )
    func unsolicitedBundle(keyByteFlipped: Bool, hasStoredKey: Bool) async throws {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-gate-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC7, count: 32))
        let store = ChatStore()
        let me = try Session(), peer = try Session()
        let myId = try me.identityPublic(), peerId = try peer.identityPublic()
        try me.registerPeer(peerIdentity: peerId)
        try peer.registerPeer(peerIdentity: myId)
        try me.initiateSession(peerIdentity: peerId, bundle: try peer.publishBundle(for: myId))
        store.session = me
        var contact = Contact(identityPub: peerId, displayName: "P", sessionEstablished: true, addedAt: Date())
        let storedKey: Data? = hasStoredKey ? try peer.deliveryTokenVerifyKey() : nil
        contact.peerVerifyKey = storedKey
        let chain = HashChainToken.Chain(
            chainID: Data(repeating: 1, count: 16), seed: Data(repeating: 2, count: 32), length: 64,
            root: Data(repeating: 3, count: 32), nextIndex: 3)
        contact.outboundTokenChain = chain
        store.state.contacts.append(contact)
        Storage.upsertContact(contact)
        let client = RelayClient(
            myIdentity: myId, myDeliveryTokenVerifyKey: try me.deliveryTokenVerifyKey(), deviceID: 1,
            taggedSigner: { payload, tag in try? me.identitySign(payload, contextTag: tag) })

        var bundle = try peer.publishBundle(for: myId)
        if keyByteFlipped { bundle[bundle.index(before: bundle.endIndex)] ^= 0x01 }
        let before = try me.serialize()
        store.relayClient(client, didReceiveBundleFrom: peerId, bundle: bundle)
        try await Task.sleep(for: .milliseconds(300))

        let row = try #require(store.contactIndex(forIdentity: peerId).map { store.state.contacts[$0] })
        #expect(row.outboundTokenChain == chain)
        #expect(row.peerVerifyKey == storedKey)
        #expect(try me.serialize() == before, "no new session was started")
    }
}
