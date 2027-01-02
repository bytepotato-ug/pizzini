import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Codecs and receiver rules of linked devices (docs/PROTOCOL.md 11.9, 7.13).
@Suite("Linked devices: codecs and receiver rules")
struct LinkedDevicesCodecTests {
    private let listKey = Data([5]) + Data(repeating: 9, count: 32)

    private func list(_ counter: UInt32, _ ids: [UInt8]) -> DeviceList {
        DeviceList(
            counter: counter, listPub: listKey,
            devices: ids.map { .init(id: $0, addedAt: 1_800_000_000 + UInt64($0), devicePub: Data([5]) + Data(repeating: $0, count: 32)) },
        )
    }

    // MARK: Device list format

    @Test("a device list round-trips and has one encoding")
    func listRoundTrip() {
        let l = list(7, [1, 3, 5])
        let bytes = l.encode()
        #expect(bytes.count == 6 + 33 + 3 * 42)
        #expect(bytes[0] == 2)
        #expect(DeviceList.decode(bytes) == l)
        // Entries are written in ascending order whatever the in-memory order.
        let shuffled = DeviceList(counter: 7, listPub: listKey, devices: l.devices.reversed())
        #expect(shuffled.encode() == bytes)
    }

    @Test("the strict decoder refuses every malformed list")
    func listMalformed() {
        let good = list(1, [1, 2]).encode()
        #expect(DeviceList.decode(good) != nil)
        // Wrong version (the old format 1 included).
        for version: UInt8 in [1, 3] {
            var v = good; v[0] = version
            #expect(DeviceList.decode(v) == nil)
        }
        // Truncated and with trailing bytes.
        #expect(DeviceList.decode(good.dropLast()) == nil)
        #expect(DeviceList.decode(good + Data([0])) == nil)
        // No devices, six devices.
        var empty = Data([2, 0, 0, 0, 1]); empty.append(listKey); empty.append(0)
        #expect(DeviceList.decode(empty) == nil)
        let six = DeviceList(counter: 1, listPub: listKey, devices: (1...6).map { .init(id: UInt8($0), addedAt: 0, devicePub: Data([5]) + Data(repeating: 1, count: 32)) }).encode()
        #expect(DeviceList.decode(six) == nil)
        // Device id 0 and 6; duplicate; descending.
        for ids in [[0, 1], [1, 6], [1, 1], [2, 1]] as [[UInt8]] {
            var raw = Data([2, 0, 0, 0, 1]); raw.append(listKey); raw.append(UInt8(ids.count))
            for id in ids { raw.append(id); raw.append(Data(count: 8)); raw.append(Data([5]) + Data(repeating: 1, count: 32)) }
            #expect(DeviceList.decode(raw) == nil, "ids \(ids)")
        }
        // Device 1 is mandatory.
        var noPrimary = Data([2, 0, 0, 0, 1]); noPrimary.append(listKey); noPrimary.append(1)
        noPrimary.append(2); noPrimary.append(Data(count: 8)); noPrimary.append(Data([5]) + Data(repeating: 1, count: 32))
        #expect(DeviceList.decode(noPrimary) == nil)
    }

    @Test("a list of five devices is the maximum")
    func listMaximum() {
        #expect(DeviceList.decode(list(1, [1, 2, 3, 4, 5]).encode()) != nil)
        #expect(DeviceList.maxDevices == 5)
    }

    // MARK: Signature

    @Test("both signatures bind the list to the identity and to the list key")
    func signature() throws {
        let a = try Session(), other = try Session()
        let aId = try a.identityPublic(), otherId = try other.identityPublic()
        let aKey = try a.devicePublic()
        let entries: [DeviceList.Entry] = [
            .init(id: 1, addedAt: 10, devicePub: aKey),
            .init(id: 2, addedAt: 20, devicePub: try other.devicePublic()),
        ]
        let signed = try SignedDeviceList.sign(counter: 5, entries: entries, with: a)
        #expect(signed.verify(identity: aId))
        #expect(signed.list.listPub == a.listPublic())
        #expect(!signed.verify(identity: otherId), "another identity's key does not verify it")
        // Tampering with the counter or a device breaks both signatures.
        let tampered = SignedDeviceList(list: list(6, [1, 2]), identitySignature: signed.identitySignature, listSignature: signed.listSignature)
        #expect(!tampered.verify(identity: aId))
        let swapped = SignedDeviceList(list: signed.list, identitySignature: signed.listSignature, listSignature: signed.identitySignature)
        #expect(!swapped.verify(identity: aId), "the two signatures are not interchangeable")
        // Wire round trip, and truncated or extended wire forms are refused.
        let wire = signed.encode()
        #expect(SignedDeviceList.decode(wire) == signed)
        #expect(SignedDeviceList.decode(wire.dropLast()) == nil)
        #expect(SignedDeviceList.decode(wire + Data([0])) == nil)
        // The signature is domain separated: it does not verify under another tag.
        let otherTag = (try? Session.verifyIdentitySignature(
            identityPub: aId, message: signed.list.signedPayload, signature: signed.identitySignature,
            contextTag: Data("pizzini.hello.v4".utf8),
        )) ?? false
        #expect(!otherTag)
        // A linked device (no list key) cannot sign, and device 1 must carry the signer's key.
        let linked = try Session(identitySeed: try a.identityKeypairBytes())
        try linked.setLocalDevice(2)
        #expect(throws: (any Error).self) { try SignedDeviceList.sign(counter: 6, entries: entries, with: linked) }
        let wrongKey: [DeviceList.Entry] = [.init(id: 1, addedAt: 10, devicePub: try other.devicePublic())]
        #expect(throws: (any Error).self) { try SignedDeviceList.sign(counter: 6, entries: wrongKey, with: a) }
    }

    // MARK: List policy

    private let ownKey = Data([5]) + Data(repeating: 2, count: 32)

    private func decide(
        _ incoming: SignedDeviceList, owner: Data, senderDevice: UInt8 = 1, hasList: Bool = false,
        currentDevices: [UInt8] = [1], own: Data, ownDevice: UInt8 = 1,
        core: DeviceListPolicy.CoreAnswer = .applied,
    ) -> DeviceListPolicy.Decision {
        DeviceListPolicy.decide(
            incoming: incoming, owner: owner, senderDevice: senderDevice, hasList: hasList,
            currentDevices: currentDevices, ownIdentity: own, ownDevice: ownDevice, ownDeviceKey: ownKey,
            core: { _ in core },
        )
    }

    private func signedStub(_ counter: UInt32, _ ids: [UInt8]) -> SignedDeviceList {
        SignedDeviceList(list: list(counter, ids), identitySignature: Data(count: 64), listSignature: Data(count: 64))
    }

    @Test("what the core says about the counter decides: applied, stale, too far ahead")
    func policyCounter() {
        let owner = Data(repeating: 7, count: 33), me = Data(repeating: 1, count: 33)
        let s = signedStub(5, [1, 2])
        #expect(decide(s, owner: owner, own: me) == .accept)
        #expect(decide(s, owner: owner, hasList: true, currentDevices: [1], own: me) == .accept)
        #expect(decide(s, owner: owner, hasList: true, currentDevices: [1, 2], own: me, core: .stale) == .ignoreStale)
        #expect(decide(s, owner: owner, own: me, core: .counterTooFar) == .reject(.counterTooFar))
    }

    @Test("a bad signature, a different list key, a sender that is not device 1, an unlisted sender device")
    func policyRejections() {
        let owner = Data(repeating: 7, count: 33), me = Data(repeating: 1, count: 33)
        let s = signedStub(5, [1, 2])
        #expect(decide(s, owner: owner, own: me, core: .badSignature) == .reject(.badSignature))
        #expect(decide(s, owner: owner, hasList: true, own: me, core: .listKeyMismatch) == .reject(.listKeyChanged))
        #expect(decide(s, owner: owner, own: me, core: .invalid) == .reject(.malformed))
        // Only device 1 publishes, for any account.
        #expect(decide(s, owner: owner, senderDevice: 2, hasList: true, currentDevices: [1, 2], own: me) == .reject(.notFromPrimary))
        // Device 3 is not in the list we hold for the owner.
        #expect(decide(s, owner: owner, senderDevice: 3, hasList: true, currentDevices: [1, 2], own: me) == .reject(.senderDeviceNotListed))
        // A contact without a list can only have sent as device 1.
        #expect(decide(s, owner: owner, senderDevice: 2, hasList: false, own: me) == .reject(.senderDeviceNotListed))
    }

    @Test("the core is asked only after the host rules passed")
    func policyCoreOrder() {
        let owner = Data(repeating: 7, count: 33), me = Data(repeating: 1, count: 33)
        var asked = 0
        let d = DeviceListPolicy.decide(
            incoming: signedStub(5, [1, 2]), owner: owner, senderDevice: 2, hasList: true, currentDevices: [1, 2],
            ownIdentity: me, ownDevice: 1, ownDeviceKey: ownKey, core: { _ in asked += 1; return .applied },
        )
        #expect(d == .reject(.notFromPrimary) && asked == 0, "the core adopts a list, so it must not see one the host would drop")
    }

    @Test("device 1 is never removed by a list: a restored primary adopts the newer own list a linked device sends")
    func policyPrimaryNeverWiped() {
        let me = Data(repeating: 1, count: 33)
        // The newest own list names devices 1, 2, 3, but device 1 with another key than this (restored) one.
        let newer = signedStub(9, [1, 2, 3])
        // Device 1 (the key of this install is 2s, the list names 1s for device 1).
        #expect(decide(newer, owner: me, hasList: true, currentDevices: [1, 2], own: me, ownDevice: 1) == .primaryKeyNotListed)
        // It may arrive from a linked device (the primary learns the newest own list from its devices) ...
        #expect(decide(newer, owner: me, senderDevice: 2, hasList: true, currentDevices: [1, 2], own: me, ownDevice: 1) == .primaryKeyNotListed)
        // ... but a contact's list only from the contact's device 1, and a linked device only from the primary.
        let owner = Data(repeating: 7, count: 33)
        #expect(decide(newer, owner: owner, senderDevice: 2, hasList: true, currentDevices: [1, 2], own: me, ownDevice: 1) == .reject(.notFromPrimary))
        #expect(decide(newer, owner: me, senderDevice: 2, hasList: true, currentDevices: [1, 2], own: me, ownDevice: 3) == .reject(.notFromPrimary))
        // A device other than 1 that is not named any more is still removed.
        #expect(decide(newer, owner: me, hasList: true, currentDevices: [1, 2], own: me, ownDevice: 4) == .removedFromAccount)
    }

    @Test("our own list that no longer names this device with its key removes the device")
    func policyOwnRemoval() {
        let me = Data(repeating: 1, count: 33)
        // Entries carry key bytes equal to their id, ownKey is 05 then 2s: device 2 with key 2s is "us".
        let without = signedStub(6, [1, 3])
        #expect(decide(without, owner: me, hasList: true, currentDevices: [1, 2, 3], own: me, ownDevice: 2) == .removedFromAccount)
        // Still named with our key: an ordinary update.
        let withUs = signedStub(6, [1, 2])
        #expect(decide(withUs, owner: me, hasList: true, currentDevices: [1, 2, 3], own: me, ownDevice: 2) == .accept)
        // Named, but with a key that is not ours: not our device any more.
        let otherKey = SignedDeviceList(
            list: DeviceList(counter: 6, listPub: listKey, devices: [.init(id: 1, addedAt: 1, devicePub: Data([5]) + Data(repeating: 1, count: 32)), .init(id: 2, addedAt: 1, devicePub: Data([5]) + Data(repeating: 9, count: 32))]),
            identitySignature: Data(count: 64), listSignature: Data(count: 64),
        )
        #expect(decide(otherKey, owner: me, hasList: true, currentDevices: [1, 2], own: me, ownDevice: 2) == .removedFromAccount)
        // The rule never fires for a CONTACT's list that lacks our own device id.
        let owner = Data(repeating: 7, count: 33)
        #expect(decide(without, owner: owner, hasList: true, currentDevices: [1, 3], own: me, ownDevice: 2) == .accept)
        // A forged removal (core refuses it) wipes nothing.
        #expect(decide(without, owner: me, hasList: true, currentDevices: [1, 2, 3], own: me, ownDevice: 2, core: .badSignature) == .reject(.badSignature))
        #expect(decide(without, owner: me, hasList: true, currentDevices: [1, 2, 3], own: me, ownDevice: 2, core: .listKeyMismatch) == .reject(.listKeyChanged))
        // From a device other than 1: rejected, no wipe.
        #expect(decide(without, owner: me, senderDevice: 3, hasList: true, currentDevices: [1, 2, 3], own: me, ownDevice: 2) == .reject(.notFromPrimary))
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

    @Test("once a relay confirmed version 4 it is never dialled with version 3 again: the relay pins the device key and refuses it")
    func wireDecisionStaysV4() {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        var k = RelayWireDecision.update(.init(), after: .v4StatusAnswered, now: t0)
        k = RelayWireDecision.update(k, after: .v4ClosedBeforeAnyFrame, now: t0.addingTimeInterval(5))
        #expect(k.provisionalV3 && !k.confirmedV4 && k.everConfirmedV4)
        #expect(RelayWireDecision.nextMode(needsV4: true, knowledge: k, now: t0.addingTimeInterval(6)) == .v4, "a dropped connection does not send us back to version 3")
        #expect(RelayWireDecision.nextMode(needsV4: false, knowledge: k, now: t0) == .v3, "a device that never needed it is not affected")
    }

    @Test("a relay is held against v4 only after two failed attempts a minute apart, each followed by a v3 STATUS answer")
    func wireDecisionFallback() {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        var k = RelayWireDecision.Knowledge()
        // First attempt: the v4 HELLO is closed unanswered, v3 works next, but one dropped
        // connection proves nothing.
        k = RelayWireDecision.update(k, after: .v4ClosedBeforeAnyFrame, now: t0)
        #expect(k.v3OnlySince == nil)
        #expect(RelayWireDecision.nextMode(needsV4: true, knowledge: k, now: t0) == .v3)
        k = RelayWireDecision.update(k, after: .v3StatusAnswered, now: t0)
        #expect(k.v3OnlySince == nil && k.firstEvidenceAt == t0)
        #expect(RelayWireDecision.nextMode(needsV4: true, knowledge: k, now: t0.addingTimeInterval(5)) == .v4, "v4 is tried again at once")
        // A second failure within the same minute is the same event.
        k = RelayWireDecision.update(k, after: .v4ClosedBeforeAnyFrame, now: t0.addingTimeInterval(10))
        k = RelayWireDecision.update(k, after: .v3StatusAnswered, now: t0.addingTimeInterval(20))
        #expect(k.v3OnlySince == nil)
        // A second, independent failure a minute or more later marks the relay.
        k = RelayWireDecision.update(k, after: .v4ClosedBeforeAnyFrame, now: t0.addingTimeInterval(120))
        k = RelayWireDecision.update(k, after: .v3StatusAnswered, now: t0.addingTimeInterval(130))
        #expect(k.v3OnlySince == t0.addingTimeInterval(130))
        let marked = t0.addingTimeInterval(130)
        #expect(RelayWireDecision.nextMode(needsV4: true, knowledge: k, now: marked.addingTimeInterval(600)) == .v3)
        // After 15 minutes (not six hours) version 4 is tried again.
        #expect(RelayWireDecision.reprobeInterval == 15 * 60)
        #expect(RelayWireDecision.nextMode(needsV4: true, knowledge: k, now: marked.addingTimeInterval(RelayWireDecision.reprobeInterval + 1)) == .v4)
        // A v4 STATUS answer clears everything.
        k = RelayWireDecision.update(k, after: .v4StatusAnswered, now: marked)
        #expect(k.confirmedV4 && k.v3OnlySince == nil && !k.provisionalV3 && k.firstEvidenceAt == nil)
        #expect(RelayWireDecision.nextMode(needsV4: true, knowledge: k, now: marked) == .v4)
        // A v3 STATUS without a preceding v4 failure records nothing.
        let fresh = RelayWireDecision.update(.init(), after: .v3StatusAnswered, now: t0)
        #expect(fresh.v3OnlySince == nil && fresh.firstEvidenceAt == nil)
    }

    @Test("a healthy v4 relay that dropped one HELLO is not marked, and old evidence expires")
    func wireDecisionTransient() {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        var k = RelayWireDecision.Knowledge()
        k = RelayWireDecision.update(k, after: .v4ClosedBeforeAnyFrame, now: t0)
        k = RelayWireDecision.update(k, after: .v3StatusAnswered, now: t0)
        // The next v4 attempt works: nothing is held against the relay, evidence is cleared.
        k = RelayWireDecision.update(k, after: .v4StatusAnswered, now: t0.addingTimeInterval(30))
        #expect(k.v3OnlySince == nil && k.firstEvidenceAt == nil)
        // A single failure hours later is a new first piece of evidence, not the second.
        var k2 = RelayWireDecision.Knowledge()
        k2 = RelayWireDecision.update(k2, after: .v4ClosedBeforeAnyFrame, now: t0)
        k2 = RelayWireDecision.update(k2, after: .v3StatusAnswered, now: t0)
        let later = t0.addingTimeInterval(3 * 3600)
        k2 = RelayWireDecision.update(k2, after: .v4ClosedBeforeAnyFrame, now: later)
        k2 = RelayWireDecision.update(k2, after: .v3StatusAnswered, now: later)
        #expect(k2.v3OnlySince == nil && k2.firstEvidenceAt == later)
    }
}

@Suite("Device list key type byte")
struct DeviceListKeyTypeTests {
    private func raw(listType: UInt8 = 5, deviceType: UInt8 = 5, deviceKeyLength: Int = 33) -> Data {
        var d = Data([2, 0, 0, 0, 1])
        d.append(listType); d.append(Data(repeating: 9, count: 32))
        d.append(1)
        d.append(1); d.append(Data(count: 8))
        d.append(deviceType); d.append(Data(repeating: 1, count: deviceKeyLength - 1))
        return d
    }

    @Test("a list whose keys carry the type byte 0x05 is accepted")
    func accepted() {
        #expect(DeviceList.decode(raw()) != nil)
    }

    @Test("another type byte on the list key or a device key is refused, as the core refuses it")
    func refused() {
        for bad: UInt8 in [0, 4, 6, 0xFF] {
            #expect(DeviceList.decode(raw(listType: bad)) == nil, "list key type \(bad)")
            #expect(DeviceList.decode(raw(deviceType: bad)) == nil, "device key type \(bad)")
        }
        // A device key of 32 bytes shifts the entry and is refused by the length rule.
        #expect(DeviceList.decode(raw(deviceKeyLength: 32)) == nil)
    }
}
