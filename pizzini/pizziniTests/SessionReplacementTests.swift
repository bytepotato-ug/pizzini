import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Session replacement guard (docs/PROTOCOL.md 11.8, "Session replacement"): a PreKey message that would replace a
/// session the peer has acknowledged is refused, with nothing decrypted and nothing changed, unless we served the bundle
/// it uses or the user accepted it. Two real libsignal stores, the same scenarios as the Rust store tests.
@Suite("Session replacement guard")
struct SessionReplacementTests {
    /// Alice and Bob with an acknowledged session in both directions.
    private func acknowledgedPair() throws -> (alice: Session, bob: Session, aliceId: Data, bobId: Data) {
        let alice = try Session()
        let bob = try Session()
        let aliceId = try alice.identityPublic()
        let bobId = try bob.identityPublic()
        try bob.registerPeer(peerIdentity: aliceId)
        try alice.registerPeer(peerIdentity: bobId)
        try alice.initiateSession(peerIdentity: bobId, bundle: try bob.publishBundle(for: aliceId))
        let first = try alice.encryptSealed(peer: bobId, messageId: Data(repeating: 1, count: 16), plaintext: Data("one".utf8))
        #expect(try bob.decryptSealed(first).wasPrekey)
        let reply = try bob.encryptSealed(peer: aliceId, messageId: Data(repeating: 2, count: 16), plaintext: Data("reply".utf8))
        #expect(try alice.decryptSealed(reply).wasPrekey == false)
        return (alice, bob, aliceId, bobId)
    }

    /// Someone who holds Alice's identity key and has started a session with Bob from `bundle`.
    private func impostor(of alice: Session, toward bobId: Data, bundle: Data) throws -> Session {
        let e = try Session(identitySeed: try alice.identityKeypairBytes())
        try e.registerPeer(peerIdentity: bobId)
        try e.initiateSession(peerIdentity: bobId, bundle: bundle)
        return e
    }

    private func isHeld(_ body: () throws -> Void, from aliceId: Data) -> Bool {
        do {
            try body()
            return false
        } catch CryptoCoreError.sessionReplacement(let peer, let device) {
            return peer == aliceId && device == 1
        } catch {
            return false
        }
    }

    @Test("a replacement with a bundle we did not serve is held and changes nothing")
    func heldWithoutServedBundle() throws {
        let (alice, bob, aliceId, bobId) = try acknowledgedPair()
        let attacker = try impostor(of: alice, toward: bobId, bundle: try bob.publishBundle())
        let evil = try attacker.encryptSealed(peer: bobId, messageId: Data(repeating: 9, count: 16), plaintext: Data([RelayClient.InnerEnvelopeKind.sessionRefresh.rawValue]))
        #expect(isHeld({ _ = try bob.decryptSealed(evil) }, from: aliceId))
        #expect(isHeld({ _ = try bob.decryptSealed(evil) }, from: aliceId), "nothing was consumed")
        // The genuine session is untouched in both directions.
        let genuine = try alice.encryptSealed(peer: bobId, messageId: Data(repeating: 3, count: 16), plaintext: Data("still me".utf8))
        #expect(try bob.decryptSealed(genuine).plaintext == Data("still me".utf8))
        let back = try bob.encryptSealed(peer: aliceId, messageId: Data(repeating: 4, count: 16), plaintext: Data("hi alice".utf8))
        #expect(try alice.decryptSealed(back).plaintext == Data("hi alice".utf8))
    }

    @Test("a refresh the contact started with the bundle we served is committed")
    func servedBundleOpensTheDoorOnce() throws {
        let (alice, bob, aliceId, bobId) = try acknowledgedPair()
        let served = try bob.publishBundle(for: aliceId)
        let alice2 = try impostor(of: alice, toward: bobId, bundle: served)
        let refresh = try alice2.encryptSealed(peer: bobId, messageId: Data(repeating: 5, count: 16), plaintext: Data([RelayClient.InnerEnvelopeKind.sessionRefresh.rawValue]))
        #expect(try bob.decryptSealed(refresh).wasPrekey)
        // The same bundle cannot be used again once Bob's session with Alice is acknowledged by her.
        let ack = try bob.encryptSealed(peer: aliceId, messageId: Data(repeating: 6, count: 16), plaintext: Data("ack".utf8))
        #expect(try alice2.decryptSealed(ack).plaintext == Data("ack".utf8))
        let alice3 = try impostor(of: alice, toward: bobId, bundle: served)
        let again = try alice3.encryptSealed(peer: bobId, messageId: Data(repeating: 7, count: 16), plaintext: Data([1]))
        #expect(throws: (any Error).self) { _ = try bob.decryptSealed(again) }
    }

    @Test("a bundle served to another device of the contact does not open the door for device 1")
    func bundleForDeviceTwoDoesNotCount() throws {
        let (alice, bob, aliceId, bobId) = try acknowledgedPair()
        let toDevice2 = try bob.publishBundle(for: Session.peerReference(identity: aliceId, device: 2))
        let removed = try impostor(of: alice, toward: bobId, bundle: toDevice2)
        let evil = try removed.encryptSealed(peer: bobId, messageId: Data(repeating: 9, count: 16), plaintext: Data([1]))
        #expect(isHeld({ _ = try bob.decryptSealed(evil) }, from: aliceId))
    }

    @Test("accepting commits the held session once")
    func acceptance() throws {
        let (alice, bob, aliceId, bobId) = try acknowledgedPair()
        let alice2 = try impostor(of: alice, toward: bobId, bundle: try bob.publishBundle())
        let held = try alice2.encryptSealed(peer: bobId, messageId: Data(repeating: 9, count: 16), plaintext: Data("new session".utf8))
        #expect(isHeld({ _ = try bob.decryptSealed(held) }, from: aliceId))
        try bob.acceptSessionReplacement(peer: aliceId)
        #expect(try bob.decryptSealed(held).plaintext == Data("new session".utf8))
        // Spent: another start from the same identity is held again once Alice's new session is acknowledged.
        let ack = try bob.encryptSealed(peer: aliceId, messageId: Data(repeating: 1, count: 16), plaintext: Data("ack".utf8))
        _ = try alice2.decryptSealed(ack)
        let alice3 = try impostor(of: alice, toward: bobId, bundle: try bob.publishBundle())
        let again = try alice3.encryptSealed(peer: bobId, messageId: Data(repeating: 2, count: 16), plaintext: Data([1]))
        #expect(isHeld({ _ = try bob.decryptSealed(again) }, from: aliceId))
    }

    @Test("first contact, a forgotten session and a simultaneous start are not held")
    func legitimateCases() throws {
        // First contact: no session.
        let alice = try Session()
        let bob = try Session()
        let aliceId = try alice.identityPublic()
        let bobId = try bob.identityPublic()
        try bob.registerPeer(peerIdentity: aliceId)
        try alice.registerPeer(peerIdentity: bobId)
        try alice.initiateSession(peerIdentity: bobId, bundle: try bob.publishBundle())
        let m1 = try alice.encryptSealed(peer: bobId, messageId: Data(repeating: 1, count: 16), plaintext: Data("one".utf8))
        #expect(try bob.decryptSealed(m1).wasPrekey)
        // Bob forgets the session (the user reset the channel): the next initiation is a first contact again.
        try bob.forgetPeer(peerIdentity: aliceId)
        try bob.registerPeer(peerIdentity: aliceId)
        let alice2 = try impostor(of: alice, toward: bobId, bundle: try bob.publishBundle())
        let m2 = try alice2.encryptSealed(peer: bobId, messageId: Data(repeating: 2, count: 16), plaintext: Data("two".utf8))
        #expect(try bob.decryptSealed(m2).wasPrekey)
        // Simultaneous start: each side started a session the other has not answered, then the PreKey messages cross.
        let a = try Session()
        let b = try Session()
        let aId = try a.identityPublic()
        let bId = try b.identityPublic()
        try a.registerPeer(peerIdentity: bId)
        try b.registerPeer(peerIdentity: aId)
        try b.initiateSession(peerIdentity: aId, bundle: try a.publishBundle())
        try a.initiateSession(peerIdentity: bId, bundle: try b.publishBundle())
        let fromA = try a.encryptSealed(peer: bId, messageId: Data(repeating: 3, count: 16), plaintext: Data("hello".utf8))
        #expect(try b.decryptSealed(fromA).wasPrekey)
    }

    // MARK: - Host side

    @Test("the notice is shown once per interval and device")
    func noticeRate() {
        var held = HeldSessionReplacements()
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let peer = Data(repeating: 1, count: 33)
        func frame(_ n: UInt8, _ at: Date) -> HeldSessionReplacements.Frame {
            .init(sealed: Data(repeating: n, count: 4), isAckFrame: false, chainSeed: false, heldSince: at, client: nil)
        }
        let shown = [
            held.hold(identity: peer, device: 1, frame: frame(1, t0), now: t0),
            held.hold(identity: peer, device: 1, frame: frame(2, t0), now: t0.addingTimeInterval(5)),
            held.hold(identity: peer, device: 1, frame: frame(3, t0), now: t0.addingTimeInterval(599)),
            held.hold(identity: peer, device: 1, frame: frame(4, t0), now: t0.addingTimeInterval(600)),
            held.hold(identity: peer, device: 2, frame: frame(5, t0), now: t0.addingTimeInterval(601)),
        ]
        #expect(shown == [true, false, false, true, true])
        #expect(held.hasHeld(for: peer))
        let taken = held.take(identity: peer, device: 1, now: t0.addingTimeInterval(602))
        #expect(taken.count == 4)
        #expect(held.hasHeld(for: peer), "device 2 is still held")
    }

    @Test("the system rows name no dash and say the old session stays")
    func rowTexts() {
        for t in [SessionReplacementPolicy.heldRowText(), SessionReplacementPolicy.acceptedRowText(), SessionReplacementPolicy.ignoredRowText()] {
            #expect(!t.contains("\u{2014}") && !t.contains("\u{2013}") && !t.contains(" - "))
        }
        #expect(SessionReplacementPolicy.heldRowText().contains("on hold"))
        #expect(SessionReplacementPolicy.heldRowText().contains("current session stays"))
    }

    // MARK: - Decoy length

    @Test("a decoy has the length of the first answer to a contact known from a card (post-quantum bundle)")
    func decoyLengthIsTheRealLength() throws {
        let me = try Session()
        let stranger = try Session().identityPublic()
        let real = try me.publishBundle(for: stranger)
        let decoy = ChatStore.makeDecoyBundle(session: me, requester: stranger)
        // A stranger is only ever answered with a decoy; a real bundle for one is the plain one (1867 bytes). A contact whose
        // card carried `?q=` gets the proof of the device key and the post-quantum trailer (docs/PROTOCOL.md 5.4, 11.11).
        #expect(real.count == 1867)
        let carded = try Session()
        let cardedId = try carded.identityPublic()
        try me.registerPeer(peerIdentity: cardedId)
        me.pinPQFingerprint(identity: cardedId, fingerprint: try #require(carded.ownPQFingerprint))
        let firstAnswer = try me.publishBundle(for: cardedId)
        #expect(firstAnswer.count == 1867 + 66 + 8695)
        #expect(decoy.count == firstAnswer.count)
        #expect(try me.bundleLength(for: stranger) == firstAnswer.count)
        #expect(try me.bundleLength(for: cardedId) == firstAnswer.count)
        #expect(ChatStore.decoyBundleLength(session: nil, requester: stranger) == ChatStore.decoyBundleFallbackSize)
        #expect(ChatStore.decoyBundleFallbackSize == real.count)
        #expect(decoy != Data(count: decoy.count), "random bytes, not zeros")
    }
}

/// The same measurement on the wire: the real `RelayClient` against a real `pizzini-relay`, BUNDLE_RESPONSE lengths as the
/// requester receives them (needs a relay, see `RelayLinkedDevicesIntegrationTests`).
private let decoyRelayPort: UInt16? = ProcessInfo.processInfo.environment["PIZZINI_TEST_RELAY_PORT"].flatMap { UInt16($0) }

@MainActor
@Suite("Decoy and real BUNDLE_RESPONSE on a local relay", .serialized, .enabled(if: decoyRelayPort != nil))
struct DecoyLengthWireTests {
    @Test("the relay delivers a decoy and a real answer with the same length")
    func sameLengthOnTheWire() async throws {
        let helper = RelayLinkedDevicesIntegrationTests()
        let server = try Session()
        let contact = try Session()
        let stranger = try Session()
        let s = try helper.endpoint(session: server, device: 1, version: 3)
        let c = try helper.endpoint(session: contact, device: 1, version: 3)
        let x = try helper.endpoint(session: stranger, device: 1, version: 3)
        let all = [s, c, x]
        try await helper.eventually("three connections") { all.allSatisfy { $0.client.state == .connected } }
        for e in all { e.client.requestStatus() }
        try await helper.eventually("STATUS answers") { all.allSatisfy { e in e.collector.lock.withLock { !e.collector.statuses.isEmpty } } }

        let real = try server.publishBundle(for: c.identity)
        s.client.sendBundle(toPeer: c.identity, bundle: real)
        s.client.sendBundle(toPeer: x.identity, bundle: ChatStore.makeDecoyBundle(session: server, requester: x.identity))
        try await helper.eventually("both answers") {
            c.collector.lock.withLock { !c.collector.bundles.isEmpty } && x.collector.lock.withLock { !x.collector.bundles.isEmpty }
        }
        let realLen = c.collector.lock.withLock { c.collector.bundles[0].bundle.count }
        let decoyLen = x.collector.lock.withLock { x.collector.bundles[0].bundle.count }
        print("MEASURED on the wire (Swift): real BUNDLE_RESPONSE \(realLen) bytes, decoy \(decoyLen) bytes")
        #expect(realLen == 1867)
        #expect(decoyLen == realLen)
        for e in all { e.client.disconnect() }
    }
}
