import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Three real libsignal stores through the app's own codecs and rules:
/// A1 (primary) and A2 (linked) share an identity, B1 is a contact with one
/// device. Nothing here is mocked below the relay.
@Suite("Linked devices: three-device conversation with real libsignal stores")
struct MultiDeviceConversationTests {
    final class World {
        let a1: Session, a2: Session, b1: Session
        let aId: Data, bId: Data
        /// A's list naming both devices (counter c2) and the earlier one naming device 1 only (c1).
        var listA: SignedDeviceList
        var listA1Only: SignedDeviceList
        var listB: SignedDeviceList

        init() throws {
            a1 = try Session()
            aId = try a1.identityPublic()
            // The linked device is provisioned with the identity key pair only.
            a2 = try Session(identitySeed: try a1.identityKeypairBytes())
            try a2.setLocalDevice(2)
            b1 = try Session()
            bId = try b1.identityPublic()
            #expect(try a2.identityPublic() == aId)
            #expect(try a2.localDevice() == 2)
            let k1 = try a1.devicePublic(), k2 = try a2.devicePublic()
            let now = UInt64(Date().timeIntervalSince1970)
            listA1Only = try SignedDeviceList.sign(counter: a1.nextListCounter(), entries: [.init(id: 1, addedAt: now, devicePub: k1)], with: a1)
            listA = try SignedDeviceList.sign(counter: a1.nextListCounter() + 1, entries: [.init(id: 1, addedAt: now, devicePub: k1), .init(id: 2, addedAt: now, devicePub: k2)], with: a1)
            listB = try SignedDeviceList.sign(counter: b1.nextListCounter(), entries: [.init(id: 1, addedAt: now, devicePub: try b1.devicePublic())], with: b1)
        }

        /// Install what each party would hold after the lists were distributed.
        func installLists(a: SignedDeviceList? = nil) throws {
            let la = a ?? listA
            try b1.registerPeer(peerIdentity: aId)
            try b1.applyDeviceList(owner: aId, signed: la.encode())
            try a1.registerPeer(peerIdentity: bId)
            try a2.registerPeer(peerIdentity: bId)
            try a1.registerPeer(peerIdentity: aId)
            try a2.registerPeer(peerIdentity: aId)
            try a1.applyDeviceList(owner: aId, signed: la.encode())
            try a2.applyDeviceList(owner: aId, signed: la.encode())
            try a1.applyDeviceList(owner: bId, signed: listB.encode())
            try a2.applyDeviceList(owner: bId, signed: listB.encode())
        }

        /// Bundle exchange the way the channels do it: the answering device
        /// publishes for the asker (with its proof when the asker understands
        /// lists), the asking device initiates against (identity, bundle device).
        func connect(asker: Session, answerer: Session, answererIdentity: Data) throws {
            try asker.initiateSession(peerIdentity: answererIdentity, bundle: try answerer.publishBundle(for: try asker.identityPublic()))
        }
    }

    private func id(_ n: UInt8) -> Data { Data(repeating: n, count: 16) }

    @Test("A1 sends, B1 receives, A2 gets the transcript, B1 replies and A1 and A2 both decrypt")
    func conversation() throws {
        let w = try World()
        try w.installLists()
        try w.connect(asker: w.a1, answerer: w.b1, answererIdentity: w.bId)
        try w.connect(asker: w.a2, answerer: w.b1, answererIdentity: w.bId)
        // Sibling channel: A1 reaches A2 (a bundle that names device 2).
        let a2Bundle = try w.a2.publishBundle(for: w.aId)
        #expect(Session.bundleDevice(a2Bundle) == 2)
        try w.a1.initiateSession(peerIdentity: Session.peerReference(identity: w.aId, device: 2), bundle: a2Bundle)

        // A1 composes "hello": one envelope for B1, one transcript for A2.
        let messageId = id(1)
        let inner = Data([0x01]) + Data("hello from A1".utf8)
        let toB = try w.a1.encryptSealed(peer: w.bId, messageId: messageId, plaintext: inner)
        let transcript = SentTranscript(messageId: messageId, sentAtMillis: 1_800_000_000_000, recipient: w.bId, inner: inner)
        var transcriptPlain = Data([RelayClient.InnerEnvelopeKind.sentTranscript.rawValue]); transcriptPlain.append(transcript.encode())
        let toA2 = try w.a1.encryptSealed(peer: w.aId, device: 2, messageId: id(2), plaintext: transcriptPlain)

        let atB = try w.b1.decryptSealed(toB)
        #expect(atB.plaintext == inner)
        #expect(atB.peer == w.aId && atB.device == 1)

        let atA2 = try w.a2.decryptSealed(toA2)
        #expect(atA2.peer == w.aId, "the sibling is our own identity")
        #expect(atA2.device == 1)
        #expect(DeviceReceiveRules.isOwnSibling(sender: atA2.peer, senderDevice: atA2.device, ownIdentity: w.aId, ownDevice: 2, ownDevices: [1, 2]))
        let decoded = try #require(SentTranscript.decode(Data(atA2.plaintext.dropFirst())))
        #expect(decoded.messageId == messageId)
        #expect(decoded.recipient == w.bId)
        #expect(decoded.inner == inner)

        // A2 talks to B1 as well (a PreKey message from device 2).
        let fromA2 = try w.a2.encryptSealed(peer: w.bId, messageId: id(7), plaintext: Data([0x01, 0x42]))
        let atB2 = try w.b1.decryptSealed(fromA2)
        #expect(atB2.peer == w.aId && atB2.device == 2)

        // B1 replies to every device of A, one envelope each.
        let reply = Data([0x01]) + Data("hi A".utf8)
        let replyA1 = try w.b1.encryptSealed(peer: w.aId, device: 1, messageId: id(3), plaintext: reply)
        let replyA2 = try w.b1.encryptSealed(peer: w.aId, device: 2, messageId: id(3), plaintext: reply)
        #expect(replyA1 != replyA2)
        #expect(try w.a1.decryptSealed(replyA1).plaintext == reply)
        #expect(try w.a2.decryptSealed(replyA2).plaintext == reply)

        // The envelope for A2 is useless at A1: wrong ratchet, but the verified
        // sender is still reported so the host can react.
        let again = try w.b1.encryptSealed(peer: w.aId, device: 2, messageId: id(4), plaintext: reply)
        #expect(throws: CryptoCoreError.self) { _ = try w.a1.decryptSealed(again) }
    }

    @Test("A2 sends first: B1 holds the envelope until the list names device 2, then it opens")
    func unlistedDeviceIsDroppedThenAccepted() throws {
        let w = try World()
        try w.installLists(a: w.listA1Only)   // B has only the list that names device 1
        try w.connect(asker: w.a2, answerer: w.b1, answererIdentity: w.bId)
        let inner = Data([0x01]) + Data("from A2".utf8)
        let sealed = try w.a2.encryptSealed(peer: w.bId, messageId: id(1), plaintext: inner)
        // The gate answers with its own error, distinct from a forgery, so the host can hold the frame.
        #expect(throws: CryptoCoreError.deviceGate) { _ = try w.b1.decryptSealed(sealed) }
        // The list arrives (decided like the receiver does, the core verifies it) and the same
        // envelope now opens: the refusal consumed no ratchet state.
        let decision = DeviceListPolicy.decide(
            incoming: w.listA, owner: w.aId, senderDevice: 1, hasList: true, currentDevices: [1],
            ownIdentity: w.bId, ownDevice: 1, ownDeviceKey: try w.b1.devicePublic(),
            core: { l in
                do { try w.b1.applyDeviceList(owner: w.aId, signed: l.encode()); return .applied }
                catch { return DeviceListPolicy.CoreAnswer(error) }
            },
        )
        #expect(decision == .accept)
        let got = try w.b1.decryptSealed(sealed)
        #expect(got.device == 2 && got.plaintext == inner)
    }

    @Test("a removed device with the identity key and its own key cannot speak as device 1 or 2")
    func removedDeviceCannotImpersonate() throws {
        let w = try World()
        try w.installLists()
        // R holds the shared identity key, made its own device key, and is not listed.
        let r = try Session(identitySeed: try w.a1.identityKeypairBytes())
        try r.registerPeer(peerIdentity: w.bId)
        try r.initiateSession(peerIdentity: w.bId, bundle: try w.b1.publishBundle(for: w.aId))
        let forgedAsOne = try r.encryptSealed(peer: w.bId, messageId: id(1), plaintext: Data([0x01, 0x41]))
        #expect(throws: CryptoCoreError.deviceGate) { _ = try w.b1.decryptSealed(forgedAsOne) }
        let r2 = try Session(identitySeed: try w.a1.identityKeypairBytes())
        try r2.setLocalDevice(2)
        try r2.registerPeer(peerIdentity: w.bId)
        try r2.initiateSession(peerIdentity: w.bId, bundle: try w.b1.publishBundle(for: w.aId))
        let forgedAsTwo = try r2.encryptSealed(peer: w.bId, messageId: id(2), plaintext: Data([0x01, 0x41]))
        #expect(throws: CryptoCoreError.deviceGate) { _ = try w.b1.decryptSealed(forgedAsTwo) }
        // It cannot publish a list (no list key) and its own forged list is refused.
        #expect(r.listPublic() == nil)
        #expect(throws: (any Error).self) {
            _ = try r.signDeviceList(counter: r.nextListCounter(), entries: [.init(id: 1, addedAt: 1, devicePublic: try r.devicePublic())])
        }
        // The real devices are unaffected.
        try w.connect(asker: w.a2, answerer: w.b1, answererIdentity: w.bId)
        let ok = try w.a2.encryptSealed(peer: w.bId, messageId: id(3), plaintext: Data([0x01, 0x42]))
        #expect(try w.b1.decryptSealed(ok).device == 2)
    }

    @Test("a backup or transfer export drops the device key, keeps the list key, and a restore makes a new key")
    func exportDropsDeviceKey() throws {
        let w = try World()
        try w.installLists()
        let blob = try w.a1.serialize()
        let export = try Session.exportBlob(blob)
        let restored = try Session(serialized: export)
        #expect(try restored.devicePublic() != w.a1.devicePublic())
        #expect(restored.listPublic() == w.a1.listPublic(), "a restored primary keeps the list key")
        #expect(!restored.ownDeviceKeyListed(), "the stale list names the old key: the primary republishes")
        // The local blob keeps its key.
        #expect(try Session(serialized: blob).devicePublic() == w.a1.devicePublic())
        // The restored primary publishes with the clock, so contacts accept it.
        let entries: [DeviceList.Entry] = [.init(id: 1, addedAt: 1, devicePub: try restored.devicePublic()), .init(id: 2, addedAt: 1, devicePub: try w.a2.devicePublic())]
        let signed = try SignedDeviceList.sign(counter: restored.nextListCounter(), entries: entries, with: restored)
        #expect(signed.list.counter > w.listA.list.counter)
        try w.b1.applyDeviceList(owner: w.aId, signed: signed.encode())
        // A linked device never has the list key, whatever it restores.
        #expect(try Session(serialized: try Session.exportBlob(try w.a2.serialize())).listPublic() == nil)
    }

    @Test("a transcript from a foreign identity is rejected by the rules")
    func foreignTranscript() throws {
        let w = try World()
        try w.installLists()
        // B1 (a contact) sends A2 a well-formed transcript; the store opens it
        // (B is a contact) but the rule refuses to show it as sent by us.
        try w.b1.initiateSession(peerIdentity: Session.peerReference(identity: w.aId, device: 2), bundle: try w.a2.publishBundle(for: w.bId))
        let t = SentTranscript(messageId: id(9), sentAtMillis: 1_800_000_000_000, recipient: w.bId, inner: Data([0x01, 0x41]))
        var plain = Data([RelayClient.InnerEnvelopeKind.sentTranscript.rawValue]); plain.append(t.encode())
        let sealed = try w.b1.encryptSealed(peer: w.aId, device: 2, messageId: id(9), plaintext: plain)
        let got = try w.a2.decryptSealed(sealed)
        #expect(got.peer == w.bId)
        #expect(!DeviceReceiveRules.isOwnSibling(sender: got.peer, senderDevice: got.device, ownIdentity: w.aId, ownDevice: 2, ownDevices: [1, 2]))
    }

    @Test("removing a device: the new list wipes A2 and B1 stops accepting it")
    func removal() throws {
        let w = try World()
        try w.installLists()
        try w.connect(asker: w.a2, answerer: w.b1, answererIdentity: w.bId)
        // A1 publishes [1] with the next counter.
        let removed = try SignedDeviceList.sign(
            counter: w.a1.nextListCounter() + 5,
            entries: [.init(id: 1, addedAt: 1, devicePub: try w.a1.devicePublic())], with: w.a1,
        )
        // A2 sees it as its own account's list from device 1.
        let atA2 = DeviceListPolicy.decide(
            incoming: removed, owner: w.aId, senderDevice: 1, hasList: true, currentDevices: [1, 2],
            ownIdentity: w.aId, ownDevice: 2, ownDeviceKey: try w.a2.devicePublic(),
            core: { l in do { try w.a2.applyDeviceList(owner: w.aId, signed: l.encode()); return .applied } catch { return .init(error) } },
        )
        #expect(atA2 == .removedFromAccount)
        // B1 sees it as a contact's list and narrows its gate.
        let atB = DeviceListPolicy.decide(
            incoming: removed, owner: w.aId, senderDevice: 1, hasList: true, currentDevices: [1, 2],
            ownIdentity: w.bId, ownDevice: 1, ownDeviceKey: try w.b1.devicePublic(),
            core: { l in do { try w.b1.applyDeviceList(owner: w.aId, signed: l.encode()); return .applied } catch { return .init(error) } },
        )
        #expect(atB == .accept)
        let sealed = try w.a2.encryptSealed(peer: w.bId, messageId: id(5), plaintext: Data([0x01, 0x41]))
        #expect(throws: CryptoCoreError.deviceGate) { _ = try w.b1.decryptSealed(sealed) }
        // A replayed older list is stale.
        let replay = DeviceListPolicy.decide(
            incoming: w.listA, owner: w.aId, senderDevice: 1, hasList: true, currentDevices: [1],
            ownIdentity: w.bId, ownDevice: 1, ownDeviceKey: try w.b1.devicePublic(),
            core: { l in do { try w.b1.applyDeviceList(owner: w.aId, signed: l.encode()); return .applied } catch { return .init(error) } },
        )
        #expect(replay == .ignoreStale)
        // The host drops the removed device's session on its side.
        try w.b1.forgetPeer(peerIdentity: w.aId, device: 2)
        #expect(throws: (any Error).self) { _ = try w.b1.encryptSealed(peer: w.aId, device: 2, messageId: id(6), plaintext: Data([0x01])) }
    }

    @Test("group sender keys: A2's chain reaches B1 under device 2 and survives a snapshot")
    func groupDistribution() throws {
        let w = try World()
        try w.installLists()
        let dist = UUID()
        let skdm = try w.a2.senderKeyDistributionCreate(distributionId: dist)
        let got = try w.b1.senderKeyDistributionProcess(senderIdentity: w.aId, senderDevice: 2, skdm: skdm)
        #expect(got == dist)
        let ct = try w.a2.groupEncrypt(distributionId: dist, plaintext: Data("group hi".utf8))
        #expect(try w.b1.groupDecrypt(senderIdentity: w.aId, senderDevice: 2, ciphertext: ct) == Data("group hi".utf8))
        #expect(throws: CryptoCoreError.self) { _ = try w.b1.groupDecrypt(senderIdentity: w.aId, senderDevice: 1, ciphertext: ct) }
        // Snapshot round trip keeps the device chain.
        let b1Again = try Session(serialized: try w.b1.serialize())
        let ct2 = try w.a2.groupEncrypt(distributionId: dist, plaintext: Data("second".utf8))
        #expect(try b1Again.groupDecrypt(senderIdentity: w.aId, senderDevice: 2, ciphertext: ct2) == Data("second".utf8))
    }

    @Test("a contact on an older app (no list) is device 1 only and keeps working")
    func version3Contact() throws {
        let w = try World()
        // B never published a list: A addresses device 1 and B's envelopes come from device 1.
        try w.connect(asker: w.a1, answerer: w.b1, answererIdentity: w.bId)
        try w.b1.registerPeer(peerIdentity: w.aId)
        let inner = Data([0x01, 0x41])
        #expect(try w.b1.decryptSealed(try w.a1.encryptSealed(peer: w.bId, messageId: id(1), plaintext: inner)).plaintext == inner)
        #expect(DeviceFanout.recipientDevices(contactList: nil) == [1])
        // And a plain 33-byte reference is device 1 on every call.
        #expect(Session.peerReference(identity: w.bId, device: 1) == w.bId)
        #expect(Session.splitPeerReference(w.bId).device == 1)
    }
}
