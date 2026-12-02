import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Codecs and receiver rules of linked devices (docs/PROTOCOL.md 11.9, 7.13).
@Suite("Linked devices: codecs and receiver rules")
struct LinkedDevicesCodecTests {
    private func list(_ counter: UInt32, _ ids: [UInt8]) -> DeviceList {
        DeviceList(counter: counter, devices: ids.map { .init(id: $0, addedAt: 1_800_000_000 + UInt64($0)) })
    }

    // MARK: Device list format

    @Test("a device list round-trips and has one encoding")
    func listRoundTrip() {
        let l = list(7, [1, 3, 5])
        let bytes = l.encode()
        #expect(bytes.count == 6 + 3 * 9)
        #expect(bytes[0] == 1)
        #expect(DeviceList.decode(bytes) == l)
        // Entries are written in ascending order whatever the in-memory order.
        let shuffled = DeviceList(counter: 7, devices: l.devices.reversed())
        #expect(shuffled.encode() == bytes)
    }

    @Test("the strict decoder refuses every malformed list")
    func listMalformed() {
        let good = list(1, [1, 2]).encode()
        #expect(DeviceList.decode(good) != nil)
        // Wrong version.
        var v = good; v[0] = 2
        #expect(DeviceList.decode(v) == nil)
        // Truncated and with trailing bytes.
        #expect(DeviceList.decode(good.dropLast()) == nil)
        #expect(DeviceList.decode(good + Data([0])) == nil)
        // No devices, six devices.
        #expect(DeviceList.decode(Data([1, 0, 0, 0, 1, 0])) == nil)
        let six = DeviceList(counter: 1, devices: (1...6).map { .init(id: UInt8($0), addedAt: 0) }).encode()
        #expect(DeviceList.decode(six) == nil)
        // Device id 0 and 6; duplicate; descending.
        for ids in [[0, 1], [1, 6], [1, 1], [2, 1]] as [[UInt8]] {
            var raw = Data([1, 0, 0, 0, 1, UInt8(ids.count)])
            for id in ids { raw.append(id); raw.append(Data(count: 8)) }
            #expect(DeviceList.decode(raw) == nil, "ids \(ids)")
        }
        // Device 1 is mandatory.
        var noPrimary = Data([1, 0, 0, 0, 1, 1, 2]); noPrimary.append(Data(count: 8))
        #expect(DeviceList.decode(noPrimary) == nil)
    }

    @Test("a list of five devices is the maximum")
    func listMaximum() {
        #expect(DeviceList.decode(list(1, [1, 2, 3, 4, 5]).encode()) != nil)
        #expect(DeviceList.maxDevices == 5)
    }

    // MARK: Signature

    @Test("the signature binds the list to the identity")
    func signature() throws {
        let a = try Session(), other = try Session()
        let aId = try a.identityPublic(), otherId = try other.identityPublic()
        let signed = try SignedDeviceList.sign(list(1, [1, 2]), with: a)
        #expect(signed.verify(identity: aId))
        #expect(!signed.verify(identity: otherId), "another identity's key does not verify it")
        // Tampering with the counter or a device breaks it.
        let tampered = SignedDeviceList(list: list(2, [1, 2]), signature: signed.signature)
        #expect(!tampered.verify(identity: aId))
        let extra = SignedDeviceList(list: list(1, [1, 2, 3]), signature: signed.signature)
        #expect(!extra.verify(identity: aId))
        // Wire round trip, and truncated or extended wire forms are refused.
        let wire = signed.encode()
        #expect(SignedDeviceList.decode(wire) == signed)
        #expect(SignedDeviceList.decode(wire.dropLast()) == nil)
        #expect(SignedDeviceList.decode(wire + Data([0])) == nil)
        // The signature is domain separated: it does not verify under another tag.
        let otherTag = (try? Session.verifyIdentitySignature(
            identityPub: aId, message: signed.list.signedPayload, signature: signed.signature,
            contextTag: Data("pizzini.hello.v4".utf8),
        )) ?? false
        #expect(!otherTag)
    }

    // MARK: List policy

    private func decide(
        _ incoming: SignedDeviceList, owner: Data, senderDevice: UInt8 = 1, currentCounter: UInt32? = nil,
        currentDevices: [UInt8] = [1], own: Data, ownDevice: UInt8 = 1, valid: Bool = true,
    ) -> DeviceListPolicy.Decision {
        DeviceListPolicy.decide(
            incoming: incoming, owner: owner, senderDevice: senderDevice, currentCounter: currentCounter,
            currentDevices: currentDevices, ownIdentity: own, ownDevice: ownDevice, verify: { _, _ in valid },
        )
    }

    @Test("counter must strictly increase")
    func policyCounter() {
        let owner = Data(repeating: 7, count: 33), me = Data(repeating: 1, count: 33)
        let s = SignedDeviceList(list: list(5, [1, 2]), signature: Data(count: 64))
        #expect(decide(s, owner: owner, currentCounter: nil, own: me) == .accept)
        #expect(decide(s, owner: owner, currentCounter: 4, currentDevices: [1], own: me) == .accept)
        #expect(decide(s, owner: owner, currentCounter: 5, currentDevices: [1, 2], own: me) == .ignoreStale)
        #expect(decide(s, owner: owner, currentCounter: 9, currentDevices: [1, 2], own: me) == .ignoreStale)
    }

    @Test("a bad signature, a sender that is not device 1, an unlisted sender device")
    func policyRejections() {
        let owner = Data(repeating: 7, count: 33), me = Data(repeating: 1, count: 33)
        let s = SignedDeviceList(list: list(5, [1, 2]), signature: Data(count: 64))
        #expect(decide(s, owner: owner, own: me, valid: false) == .reject(.badSignature))
        // Only device 1 publishes, for any account.
        #expect(decide(s, owner: owner, senderDevice: 2, currentCounter: 3, currentDevices: [1, 2], own: me) == .reject(.notFromPrimary))
        // Device 3 is not in the list we hold for the owner.
        #expect(decide(s, owner: owner, senderDevice: 3, currentCounter: 3, currentDevices: [1, 2], own: me) == .reject(.senderDeviceNotListed))
        // A contact without a list can only have sent as device 1.
        #expect(decide(s, owner: owner, senderDevice: 2, currentCounter: nil, own: me) == .reject(.senderDeviceNotListed))
    }

    @Test("our own list that no longer names this device removes the device")
    func policyOwnRemoval() {
        let me = Data(repeating: 1, count: 33)
        let without = SignedDeviceList(list: list(6, [1, 3]), signature: Data(count: 64))
        #expect(decide(without, owner: me, currentCounter: 5, currentDevices: [1, 2, 3], own: me, ownDevice: 2) == .removedFromAccount)
        // Still named: an ordinary update.
        #expect(decide(without, owner: me, currentCounter: 5, currentDevices: [1, 2, 3], own: me, ownDevice: 3) == .accept)
        // The rule never fires for a CONTACT's list that lacks our own device id.
        let owner = Data(repeating: 7, count: 33)
        #expect(decide(without, owner: owner, currentCounter: 5, currentDevices: [1, 3], own: me, ownDevice: 2) == .accept)
        // And a forged removal (bad signature) wipes nothing.
        #expect(decide(without, owner: me, currentCounter: 5, currentDevices: [1, 2, 3], own: me, ownDevice: 2, valid: false) == .reject(.badSignature))
        // From a device other than 1: rejected, no wipe.
        #expect(decide(without, owner: me, senderDevice: 3, currentCounter: 5, currentDevices: [1, 2, 3], own: me, ownDevice: 2) == .reject(.notFromPrimary))
    }

    // MARK: Transcript and read sync

    private let mid = Data((0..<16).map { UInt8($0) })

    @Test("sentTranscript round-trips for a contact and for a group")
    func transcriptRoundTrip() {
        let inner = Data([0x01]) + Data("hello".utf8)
        for recipient in [Data(repeating: 9, count: 33), Data(repeating: 3, count: 16)] {
            let t = SentTranscript(messageId: mid, sentAtMillis: 1_800_000_123_456, recipient: recipient, inner: inner)
            let bytes = t.encode()
            #expect(SentTranscript.decode(bytes) == t)
        }
        let t = SentTranscript(messageId: mid, sentAtMillis: 1, recipient: Data(repeating: 9, count: 33), inner: inner)
        if case .peer? = t.scope {} else { Issue.record("scope") }
    }

    @Test("sentTranscript refuses malformed bytes and kinds that could tunnel")
    func transcriptMalformed() {
        let peer = Data(repeating: 9, count: 33)
        let ok = SentTranscript(messageId: mid, sentAtMillis: 1, recipient: peer, inner: Data([0x01, 0x41])).encode()
        #expect(SentTranscript.decode(ok) != nil)
        #expect(SentTranscript.decode(ok.prefix(20)) == nil)
        // Recipient length other than 33 or 16.
        var bad = Data(mid) + Data(count: 8) + Data([0, 20]) + Data(count: 20) + Data([0x01])
        #expect(SentTranscript.decode(bad) == nil)
        // Empty inner.
        bad = Data(mid) + Data(count: 8) + Data([0, 33]) + peer
        #expect(SentTranscript.decode(bad) == nil)
        // Kinds that must never travel inside a transcript.
        for kind: UInt8 in [0x02, 0x04, 0x0B, 0x0C, 0x12, 0x13, 0x14, 0x15, 0x07, 0x08, 0x00, 0xFF] {
            let t = SentTranscript(messageId: mid, sentAtMillis: 1, recipient: peer, inner: Data([kind, 0, 0]))
            #expect(SentTranscript.decode(t.encode()) == nil, "kind \(kind)")
        }
    }

    @Test("readSync round-trips and is strict")
    func readSyncCodec() {
        let s = ReadSync(scope: Data(repeating: 9, count: 33), upToMessageId: mid, readAtMillis: 99)
        #expect(ReadSync.decode(s.encode()) == s)
        #expect(ReadSync.decode(s.encode().dropLast()) == nil)
        #expect(ReadSync.decode(s.encode() + Data([0])) == nil)
        let weird = ReadSync(scope: Data(repeating: 1, count: 5), upToMessageId: mid, readAtMillis: 1)
        #expect(ReadSync.decode(weird.encode()) == nil)
    }

    @Test("transcripts and read syncs come only from our own other devices")
    func siblingRule() {
        let me = Data(repeating: 1, count: 33), other = Data(repeating: 2, count: 33)
        // The sibling: our identity, another device, named in our list.
        #expect(DeviceReceiveRules.isOwnSibling(sender: me, senderDevice: 1, ownIdentity: me, ownDevice: 2, ownDevices: [1, 2]))
        // A contact claiming to be a sibling.
        #expect(!DeviceReceiveRules.isOwnSibling(sender: other, senderDevice: 1, ownIdentity: me, ownDevice: 2, ownDevices: [1, 2]))
        // Ourselves (same device).
        #expect(!DeviceReceiveRules.isOwnSibling(sender: me, senderDevice: 2, ownIdentity: me, ownDevice: 2, ownDevices: [1, 2]))
        // A device our list does not name.
        #expect(!DeviceReceiveRules.isOwnSibling(sender: me, senderDevice: 4, ownIdentity: me, ownDevice: 2, ownDevices: [1, 2]))
    }

    @Test("transcript timestamps must be plausible")
    func plausibility() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        func ms(_ d: TimeInterval) -> UInt64 { UInt64((now.timeIntervalSince1970 + d) * 1000) }
        #expect(DeviceReceiveRules.isPlausible(sentAtMillis: ms(-3600), now: now))
        #expect(!DeviceReceiveRules.isPlausible(sentAtMillis: ms(3 * 86_400), now: now))
        #expect(!DeviceReceiveRules.isPlausible(sentAtMillis: ms(-9 * 86_400), now: now))
    }

    // MARK: Fan-out planning

    @Test("a contact without a list has exactly device 1; with a list, its devices")
    func fanoutTargets() {
        #expect(DeviceFanout.recipientDevices(contactList: nil) == [1])
        #expect(DeviceFanout.recipientDevices(contactList: list(2, [1, 2, 4])) == [1, 2, 4])
        #expect(DeviceFanout.siblingDevices(ownList: nil, ownDevice: 1).isEmpty)
        #expect(DeviceFanout.siblingDevices(ownList: list(1, [1, 2, 3]), ownDevice: 2) == [1, 3])
    }

    @Test("group sender keys go to every device of every member and to our other devices")
    func groupTargets() {
        let me = Data(repeating: 1, count: 33), b = Data(repeating: 2, count: 33), c = Data(repeating: 3, count: 33)
        let t = DeviceFanout.groupDistributionTargets(
            members: [me, b, c], lists: [b: list(1, [1, 2]), me: list(1, [1, 2])],
            ownIdentity: me, ownList: list(1, [1, 2]), ownDevice: 1,
        )
        let flat = t.map { "\($0.identity.first!):\($0.device)" }
        #expect(flat == ["2:1", "2:2", "3:1", "1:2"])
    }

    // MARK: Relay protocol detection

    @Test("version 4 is used only when needed, version 3 stays the default")
    func wireDecisionDefaults() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(RelayWireDecision.nextMode(needsV4: false, knowledge: .init(), now: now) == .v3)
        #expect(RelayWireDecision.nextMode(needsV4: true, knowledge: .init(), now: now) == .v4)
    }

    @Test("a v4 HELLO that is closed unanswered is held against v4 only after v3 works")
    func wireDecisionFallback() {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        var k = RelayWireDecision.Knowledge()
        // The relay closed the v4 HELLO without any frame: try v3 next, nothing is recorded yet.
        k = RelayWireDecision.update(k, after: .v4ClosedBeforeAnyFrame, now: t0)
        #expect(k.v3OnlySince == nil)
        #expect(RelayWireDecision.nextMode(needsV4: true, knowledge: k, now: t0) == .v3)
        // The v3 connection stayed up and answered STATUS: the relay is v3 only.
        k = RelayWireDecision.update(k, after: .v3StatusAnswered, now: t0)
        #expect(k.v3OnlySince == t0)
        #expect(RelayWireDecision.nextMode(needsV4: true, knowledge: k, now: t0.addingTimeInterval(3600)) == .v3)
        // After the re-probe interval version 4 is tried again.
        #expect(RelayWireDecision.nextMode(needsV4: true, knowledge: k, now: t0.addingTimeInterval(RelayWireDecision.reprobeInterval + 1)) == .v4)
        // A v4 STATUS answer clears everything.
        k = RelayWireDecision.update(k, after: .v4StatusAnswered, now: t0)
        #expect(k.confirmedV4 && k.v3OnlySince == nil && !k.provisionalV3)
        #expect(RelayWireDecision.nextMode(needsV4: true, knowledge: k, now: t0) == .v4)
        // A v3 STATUS without a preceding v4 failure records nothing.
        let fresh = RelayWireDecision.update(.init(), after: .v3StatusAnswered, now: t0)
        #expect(fresh.v3OnlySince == nil)
    }
}
