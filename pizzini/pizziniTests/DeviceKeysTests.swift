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

    @Test("gated envelopes are held for ten minutes, once each, and at most twenty")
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
