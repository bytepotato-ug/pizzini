import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Host rules around per-device keys (docs/DEVICES-AND-BACKUP.md section 3):
/// the half-linked timer, the main device's retries, gated envelopes, phantom
/// devices, the QR code of a device to be linked.
@MainActor
@Suite("Linked devices: device keys, half-linked devices, gated envelopes")
struct DeviceKeysTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("a linked device that never heard from device 1 erases itself after 15 minutes")
    func halfLinkedWipe() {
        #expect(LinkPendingRules.deadline == 15 * 60)
        #expect(!LinkPendingRules.shouldWipe(pendingSince: nil, now: t0), "a confirmed or ordinary device is never wiped")
        #expect(!LinkPendingRules.shouldWipe(pendingSince: t0, now: t0.addingTimeInterval(14 * 60 + 59)))
        #expect(LinkPendingRules.shouldWipe(pendingSince: t0, now: t0.addingTimeInterval(15 * 60)))
        #expect(LinkPendingRules.shouldWipe(pendingSince: t0, now: t0.addingTimeInterval(24 * 3600)), "also after a long time off")
    }

    @Test("the pending mark survives in the database and is cleared by a confirmation")
    func pendingMarkPersists() throws {
        SQLiteStorage._resetForTesting()
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("pz-pending-\(UUID().uuidString).sqlite").path
        let store = try SQLiteStorage._bootstrapForTesting(path: d, rawKey: Data(repeating: 0x55, count: 32))
        #expect(try store.loadLinkPending() == nil)
        try store.saveLinkPending(t0)
        #expect(try store.loadLinkPending() == t0)
        try store.saveLinkPending(nil)
        #expect(try store.loadLinkPending() == nil)
    }

    @Test("the main device repeats, waits, and removes a device that never answered")
    func primaryRetries() {
        let published = t0
        func action(_ elapsed: TimeInterval, heard: TimeInterval? = nil, retried: TimeInterval? = nil) -> LinkPendingRules.PrimaryAction {
            LinkPendingRules.primaryAction(
                publishedAt: published, lastHeard: heard.map { published.addingTimeInterval($0) },
                lastRetry: retried.map { published.addingTimeInterval($0) }, now: published.addingTimeInterval(elapsed),
            )
        }
        #expect(action(1) == .retry, "first retry right away")
        #expect(action(30, retried: 1) == .wait, "not more often than once a minute")
        #expect(action(70, retried: 1) == .retry)
        #expect(action(300, heard: 100) == .wait, "answered: nothing more to do")
        #expect(action(20 * 60) == .removeUnanswered, "the device has erased itself by now")
        #expect(action(20 * 60, heard: 5 * 60) == .wait)
        // Something heard BEFORE the publish (an old session) is not an answer.
        #expect(LinkPendingRules.primaryAction(publishedAt: published, lastHeard: published.addingTimeInterval(-60), lastRetry: nil, now: published.addingTimeInterval(5)) == .retry)
    }

    @Test("a phantom device a contact lists is given up after a week")
    func phantomDevices() {
        #expect(!DeviceChannelPolicy.shouldGiveUp(wantedSince: t0, now: t0.addingTimeInterval(7 * 86_400 - 1)))
        #expect(DeviceChannelPolicy.shouldGiveUp(wantedSince: t0, now: t0.addingTimeInterval(7 * 86_400)))
    }

    @Test("the backlog of a device that never answers keeps only the newest copies")
    func backlogCap() throws {
        SQLiteStorage._resetForTesting()
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("pz-backlog-\(UUID().uuidString).sqlite").path
        let store = try SQLiteStorage._bootstrapForTesting(path: d, rawKey: Data(repeating: 0x56, count: 32))
        let peer = Data(repeating: 3, count: 33)
        for i in 0..<(SQLiteStorage.maximumBacklogPerDevice + 20) {
            try store.appendBacklog(peer: peer, device: 2, messageId: Data(repeating: UInt8(i % 250), count: 16), inner: Data([UInt8(i % 250)]), ttl: 60)
        }
        #expect(try store.backlog(peer: peer, device: 2).count == SQLiteStorage.maximumBacklogPerDevice)
        try store.appendBacklog(peer: peer, device: 3, messageId: Data(count: 16), inner: Data([1]), ttl: 60)
        #expect(try store.backlog(peer: peer, device: 3).count == 1, "the cap is per device")
    }

    @Test("a store from before device keys has no list key, and loading it never makes one")
    func olderStoreHasNoListKeyAndLoadingKeepsItThatWay() throws {
        let s = try Session()
        #expect(s.listPublic() != nil)
        var blob = try s.serialize()
        #expect(!Session.blobLacksListKey(blob))
        blob.removeLast(79)   // device key, list key, assigned ids and the four trailing counts of a fresh store
        blob[0] = 4
        #expect(Session.blobLacksListKey(blob))
        let old = try Session(serialized: blob)
        #expect(old.listPublic() == nil, "a restore must not silently make a key contacts have never seen")
        #expect(old.generateListKey() && old.listPublic() != nil, "only the host's explicit call does")
        #expect(!old.generateListKey(), "an existing key is never replaced")
    }

    @Test("a list-key fingerprint from a card is pinned, and a list under another key is refused")
    func fingerprintPinAndOwnFingerprint() throws {
        let a = try Session(), b = try Session()
        let aID = try a.identityPublic()
        try b.registerPeer(peerIdentity: aID)
        let fp = try #require(a.listFingerprint(identity: nil)).fingerprint
        #expect(fp.count == 16)
        #expect(b.pinListFingerprint(identity: aID, fingerprint: fp))
        #expect(b.listFingerprint(identity: aID)?.fromList == false)
        #expect(!b.pinListFingerprint(identity: Data(repeating: 9, count: 33), fingerprint: fp), "not a contact")
        let entries = [Session.DeviceListEntryInput(id: 1, addedAt: 1, devicePublic: try a.devicePublic())]
        let list = try a.signDeviceList(counter: 10, entries: entries)
        try b.applyDeviceList(owner: aID, signed: list)
        #expect(b.listFingerprint(identity: aID)?.fingerprint == fp && b.listFingerprint(identity: aID)?.fromList == true)
        // A thief with the identity key and a list key of its own, reaching a contact that pinned the card's fingerprint.
        let c = try Session()
        try c.registerPeer(peerIdentity: aID)
        #expect(c.pinListFingerprint(identity: aID, fingerprint: fp))
        let thief = try Session(identitySeed: try a.identityKeypairBytes())
        thief.generateListKey()
        let evil = try thief.signDeviceList(counter: 11, entries: [.init(id: 1, addedAt: 1, devicePublic: try thief.devicePublic())])
        #expect(throws: CryptoCoreError.self) { try c.applyDeviceList(owner: aID, signed: evil) }
    }

    @Test("one claimed account cannot push the frames of the others out of the gated buffer")
    func gatedBufferPerSender() {
        var b = GatedFrameBuffer()
        let honest = Data(repeating: 1, count: 33), flooder = Data(repeating: 2, count: 33)
        func frame(_ n: UInt8, from: Data) -> GatedFrameBuffer.Frame {
            .init(sealed: Data([n]), isAckFrame: false, chainSeed: n == 1, heldSince: t0, client: nil, sender: from)
        }
        b.hold(frame(1, from: honest), now: t0)
        for n in 2...60 { b.hold(frame(UInt8(n), from: flooder), now: t0) }
        #expect(b.frames.filter { $0.sender == flooder }.count == GatedFrameBuffer.perSenderCapacity)
        #expect(b.frames.contains { $0.sealed == Data([1]) }, "the honest frame (a chain seed) is still there")
    }

    @Test("a restored primary that knew linked devices waits for the newest own list, then publishes")
    func restoreWait() {
        let t = t0
        #expect(RestorePublishRules.publishNow(waitingSince: nil, backupKnewLinkedDevices: true, now: t), "not a restore")
        #expect(RestorePublishRules.publishNow(waitingSince: t, backupKnewLinkedDevices: false, now: t), "no linked device was known: nothing to wait for")
        #expect(!RestorePublishRules.publishNow(waitingSince: t, backupKnewLinkedDevices: true, now: t.addingTimeInterval(60)))
        #expect(RestorePublishRules.publishNow(waitingSince: t, backupKnewLinkedDevices: true, now: t.addingTimeInterval(RestorePublishRules.grace)))
    }

    @Test("gated envelopes are held for an hour, once each, and at most twenty")
    func gatedBuffer() {
        var b = GatedFrameBuffer()
        func frame(_ n: UInt8, at: Date) -> GatedFrameBuffer.Frame {
            .init(sealed: Data([n]), isAckFrame: false, chainSeed: false, heldSince: at, client: nil)
        }
        b.hold(frame(1, at: t0), now: t0)
        b.hold(frame(1, at: t0), now: t0)
        #expect(b.frames.count == 1, "a duplicate is not held twice")
        for n in 2...30 { b.hold(frame(UInt8(n), at: t0), now: t0) }
        #expect(b.frames.count == GatedFrameBuffer.capacity)
        #expect(!b.frames.contains { $0.sealed == Data([1]) }, "the oldest is dropped")
        let later = t0.addingTimeInterval(GatedFrameBuffer.lifetime + 1)
        #expect(b.takeAll(now: later).isEmpty, "expired frames are not tried")
        b.hold(frame(40, at: later), now: later)
        let taken = b.takeAll(now: later.addingTimeInterval(60))
        #expect(taken.count == 1 && b.frames.isEmpty)
    }

    @Test("the QR code of a device to be linked carries its device key; the plain code is unchanged")
    func qrCarriesDeviceKey() throws {
        var (payload, _) = TransferQRPayload.make()
        let plain = payload.encoded()
        #expect(try TransferQRPayload.parse(plain).devicePublic == nil)
        let key = Data([5]) + Data(repeating: 7, count: 32)
        payload.devicePublic = key
        let parsed = try TransferQRPayload.parse(payload.encoded())
        #expect(parsed.devicePublic == key)
        #expect(parsed.serviceName == payload.serviceName && parsed.code == payload.code && parsed.publicKey == payload.publicKey)
        // A version 2 code that is cut short, or a plain code with trailing key bytes, is refused.
        let cut = String(payload.encoded().dropLast(60))
        #expect(throws: (any Error).self) { try TransferQRPayload.parse(cut) }
    }

    @Test("a device id that was ever assigned is not handed out again, and the list counter follows the clock")
    func idsAndCounters() throws {
        let a = try Session()
        #expect(a.nextFreeDeviceID(inUse: [1]) == 2)
        a.markDeviceAssigned(2)
        #expect(a.nextFreeDeviceID(inUse: [1]) == 3, "device 2 was removed, its id stays burnt")
        for id: UInt8 in [3, 4, 5] { a.markDeviceAssigned(id) }
        #expect(a.nextFreeDeviceID(inUse: [1]) == nil)
        // Clock-derived counters: after a list at `now`, the next one is at least one higher.
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let first = a.nextListCounter(now: now)
        #expect(first == 1_800_000_000)
        let list = try SignedDeviceList.sign(counter: first, entries: [.init(id: 1, addedAt: 1, devicePub: try a.devicePublic())], with: a)
        try a.applyDeviceList(owner: try a.identityPublic(), signed: list.encode(), now: now)
        #expect(a.nextListCounter(now: now) == first + 1, "two lists in one second")
        #expect(a.nextListCounter(now: now.addingTimeInterval(3600)) == first + 3600)
        #expect(a.peerListCounter(identity: try a.identityPublic()) == first)
    }
}
