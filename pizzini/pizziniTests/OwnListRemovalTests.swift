import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Publishing our own device list after a removal: the three outcomes, the rebuilt relay connections, and the repeated offer
/// of the list while the removal window is open.
@MainActor
@Suite("Own device list: removal outcome, reconnect and repeated offer", .serialized)
struct OwnListRemovalTests {
    private let t0 = Date(timeIntervalSince1970: 1_000_000)

    @Test("the repeat rule: only inside the window and at most once per six hours")
    func repeatRule() {
        let until = t0.addingTimeInterval(OwnListRemovalRules.window)
        #expect(OwnListRemovalRules.window == 2_592_000 && OwnListRemovalRules.minRepeat == 21_600)
        #expect(!OwnListRemovalRules.repeatDue(removalUntil: nil, lastOffer: nil, now: t0))
        #expect(OwnListRemovalRules.repeatDue(removalUntil: until, lastOffer: nil, now: t0))
        #expect(!OwnListRemovalRules.repeatDue(removalUntil: until, lastOffer: t0, now: t0.addingTimeInterval(21_599)))
        #expect(OwnListRemovalRules.repeatDue(removalUntil: until, lastOffer: t0, now: t0.addingTimeInterval(21_600)))
        #expect(!OwnListRemovalRules.repeatDue(removalUntil: until, lastOffer: nil, now: t0.addingTimeInterval(2_592_000)))
        #expect(!OwnListRemovalRules.repeatDue(removalUntil: until, lastOffer: Date(timeIntervalSince1970: 0), now: until.addingTimeInterval(1)))
    }

    /// A main device with a stored database, a list key, and linked devices 2 and 3 already published.
    private func mainDevice() throws -> (ChatStore, Data, Session) {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-ownlist-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0x5B, count: 32))
        let store = ChatStore()
        let session = try Session()
        if session.listPublic() == nil { #expect(session.generateListKey()) }
        store.session = session
        let own = try session.identityPublic()
        store.myIdentityPublicCached = own
        #expect(store.publishOwnDeviceList() == .published)
        for id: UInt8 in [2, 3] {
            let key = try Session().devicePublic()
            #expect(store.publishOwnDeviceList(adding: (id, "D\(id)", key)) == .published)
        }
        return (store, own, session)
    }

    @Test("a storage failure after the core took the list still sends it, reconnects, and is stored again later")
    func publishedNotSaved() throws {
        let (store, own, session) = try mainDevice()
        var restarts = 0
        store.listOffers.restartRelays = { _ in restarts += 1 }
        store.listOffers.saveList = { _, _ in false }
        let before = Storage.backlog(peer: own, device: 3).count

        let result = store.removeLinkedDevice(2)

        #expect(result == .publishedNotSaved)
        #expect(restarts == 1, "the relay connections are rebuilt once so every HELLO carries the new list")
        #expect(store.listOffers.listUnsaved)
        #expect(store.devices.lists[own]?.list.deviceIDs == [1, 3], "the host follows the core")
        #expect(try Data(#require(session.peerListWire(identity: own))) == store.devices.lists[own]?.encode())
        #expect(Storage.backlog(peer: own, device: 3).count > before, "the remaining sibling is sent the list despite the storage failure")
        let until = try #require(store.listOffers.removalUntil)
        #expect(until.timeIntervalSinceNow > 29 * 86_400)
        #expect(Storage.ownListRemovalUntil() != nil, "the window is stored")

        var saved: [SignedDeviceList] = []
        store.listOffers.saveList = { list, _ in saved.append(list); return true }
        store.retryUnsavedOwnDeviceList()
        #expect(!store.listOffers.listUnsaved)
        #expect(saved.count == 1 && saved.first?.encode() == store.devices.lists[own]?.encode())
        store.retryUnsavedOwnDeviceList()
        #expect(saved.count == 1, "nothing is stored twice")
    }

    @Test("a clean removal reports published, a refused one reports failed, adding a device does not reconnect")
    func otherOutcomes() throws {
        let (store, own, _) = try mainDevice()
        var restarts = 0
        store.listOffers.restartRelays = { _ in restarts += 1 }
        #expect(store.removeLinkedDevice(1) == .failed)
        #expect(store.removeLinkedDevice(3) == .published)
        #expect(restarts == 1 && !store.listOffers.listUnsaved)
        #expect(store.devices.lists[own]?.list.deviceIDs == [1, 2])
        #expect(store.publishOwnDeviceList(adding: (3, "Again", try Session().devicePublic())) == .published)
        #expect(restarts == 1)
        store.myIdentityPublicCached = nil
        #expect(store.removeAllOtherDevices() == .failed)
    }

    @Test("a sibling is offered the list again inside the window, at most every six hours, never a removed device")
    func siblingOffer() throws {
        let (store, own, _) = try mainDevice()
        store.listOffers.restartRelays = { _ in }
        #expect(store.removeLinkedDevice(2) == .published)
        let start = Date()
        func count(_ d: UInt8) -> Int { Storage.backlog(peer: own, device: d).count }
        let atRemoval = count(3)
        store.offerListToSiblingIfDue(3, now: start.addingTimeInterval(3_600))
        #expect(count(3) == atRemoval, "the first send at removal counts: no second one within six hours")
        store.offerListToSiblingIfDue(3, now: start.addingTimeInterval(7 * 3_600))
        let afterOffer = count(3)
        #expect(afterOffer > atRemoval)
        store.offerListToSiblingIfDue(3, now: start.addingTimeInterval(8 * 3_600))
        #expect(count(3) == afterOffer)
        let removedBefore = count(2)
        store.offerListToSiblingIfDue(2, now: start.addingTimeInterval(7 * 3_600))
        #expect(count(2) == removedBefore, "a device that is not in the list is never offered it")
        store.offerListToSiblingIfDue(3, now: start.addingTimeInterval(31 * 86_400))
        #expect(count(3) == afterOffer, "after thirty days the old rule applies again")
    }

    @Test("contacts: the receive path repeats the list and the attestation under the same rule")
    func contactWiring() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("pizzini/ChatStore.swift")
        let source = try String(contentsOf: url, encoding: .utf8)
        #expect(source.contains("listOffers.repeatDue(forContact: received.peer)"))
        #expect(source.contains("forgetPQListObjectSent(peer: received.peer)"))
    }
}
