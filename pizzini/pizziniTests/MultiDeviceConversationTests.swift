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
        var listA: SignedDeviceList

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
            listA = try SignedDeviceList.sign(DeviceList(counter: 1, devices: [.init(id: 1, addedAt: 1), .init(id: 2, addedAt: 2)]), with: a1)
        }

        /// Install what each party would hold after the list was distributed.
        func installLists() throws {
            // B holds A's list; A's devices hold their own account's list.
            try b1.setPeerDevices(identity: aId, devices: listA.list.deviceIDs)
            try a1.setPeerDevices(identity: aId, devices: [2])
            try a2.setPeerDevices(identity: aId, devices: [1])
            try a1.setPeerDevices(identity: bId, devices: [1])
            try a2.setPeerDevices(identity: bId, devices: [1])
        }

        /// Bundle exchange the way the channels do it: the answering device
        /// publishes, the asking device initiates against (identity, bundle device).
        func connect(asker: Session, answerer: Session, answererIdentity: Data) throws {
            try asker.initiateSession(peerIdentity: answererIdentity, bundle: try answerer.publishBundle())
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
        let a2Bundle = try w.a2.publishBundle()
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

    @Test("A2 sends first: B1 accepts it only once the list names device 2")
    func unlistedDeviceIsDroppedThenAccepted() throws {
        let w = try World()
        try w.installLists()
        try w.b1.setPeerDevices(identity: w.aId, devices: [1])   // list not delivered yet
        try w.connect(asker: w.a2, answerer: w.b1, answererIdentity: w.bId)
        let inner = Data([0x01]) + Data("from A2".utf8)
        let sealed = try w.a2.encryptSealed(peer: w.bId, messageId: id(1), plaintext: inner)
        #expect(throws: CryptoCoreError.self) { _ = try w.b1.decryptSealed(sealed) }
        // The list arrives (verified like the receiver does) and the same
        // envelope now opens: the refusal consumed no ratchet state.
        let decision = DeviceListPolicy.decide(
            incoming: w.listA, owner: w.aId, senderDevice: 1, currentCounter: nil, currentDevices: [1],
            ownIdentity: w.bId, ownDevice: 1, verify: { $0.verify(identity: $1) },
        )
        #expect(decision == .accept)
        try w.b1.setPeerDevices(identity: w.aId, devices: w.listA.list.deviceIDs)
        let got = try w.b1.decryptSealed(sealed)
        #expect(got.device == 2 && got.plaintext == inner)
    }

    @Test("a transcript from a foreign identity is rejected by the rules")
    func foreignTranscript() throws {
        let w = try World()
        try w.installLists()
        // B1 (a contact) sends A2 a well-formed transcript; the store opens it
        // (B is a contact) but the rule refuses to show it as sent by us.
        try w.a2.registerPeer(peerIdentity: w.bId)
        try w.a2.setPeerDevices(identity: w.bId, devices: [1])
        try w.b1.setPeerDevices(identity: w.aId, devices: [1, 2])
        try w.b1.initiateSession(peerIdentity: Session.peerReference(identity: w.aId, device: 2), bundle: try w.a2.publishBundle())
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
        // A1 publishes [1] with counter 2.
        let removed = try SignedDeviceList.sign(DeviceList(counter: 2, devices: [.init(id: 1, addedAt: 1)]), with: w.a1)
        // A2 sees it as its own account's list from device 1.
        let atA2 = DeviceListPolicy.decide(
            incoming: removed, owner: w.aId, senderDevice: 1, currentCounter: 1, currentDevices: [1, 2],
            ownIdentity: w.aId, ownDevice: 2, verify: { $0.verify(identity: $1) },
        )
        #expect(atA2 == .removedFromAccount)
        // B1 sees it as a contact's list and narrows its gate.
        let atB = DeviceListPolicy.decide(
            incoming: removed, owner: w.aId, senderDevice: 1, currentCounter: 1, currentDevices: [1, 2],
            ownIdentity: w.bId, ownDevice: 1, verify: { $0.verify(identity: $1) },
        )
        #expect(atB == .accept)
        try w.b1.setPeerDevices(identity: w.aId, devices: removed.list.deviceIDs)
        let sealed = try w.a2.encryptSealed(peer: w.bId, messageId: id(5), plaintext: Data([0x01, 0x41]))
        #expect(throws: CryptoCoreError.self) { _ = try w.b1.decryptSealed(sealed) }
        // A replayed older list (counter 1) is stale.
        let replay = DeviceListPolicy.decide(
            incoming: w.listA, owner: w.aId, senderDevice: 1, currentCounter: 2, currentDevices: [1],
            ownIdentity: w.bId, ownDevice: 1, verify: { $0.verify(identity: $1) },
        )
        #expect(replay == .ignoreStale)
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
        try w.b1.setPeerDevices(identity: w.aId, devices: [1])
        let inner = Data([0x01, 0x41])
        #expect(try w.b1.decryptSealed(try w.a1.encryptSealed(peer: w.bId, messageId: id(1), plaintext: inner)).plaintext == inner)
        #expect(DeviceFanout.recipientDevices(contactList: nil) == [1])
        // And a plain 33-byte reference is device 1 on every call.
        #expect(Session.peerReference(identity: w.bId, device: 1) == w.bId)
        #expect(Session.splitPeerReference(w.bId).device == 1)
    }
}
