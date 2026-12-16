import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// A restored primary republishes its device list from the backup only for devices that proved themselves during the wait.
@MainActor
@Suite("Restored primary: only proven devices stay on the list", .serialized)
struct RestoreProofTests {
    @Test("the rule keeps device 1 and the proven devices the backup names")
    func rule() {
        let backup: Set<UInt8> = [1, 2, 3]
        #expect(RestorePublishRules.entriesToKeep(backupIDs: backup, proven: []) == [1])
        #expect(RestorePublishRules.entriesToKeep(backupIDs: backup, proven: [3]) == [1, 3])
        #expect(RestorePublishRules.entriesToKeep(backupIDs: backup, proven: [2, 3]) == [1, 2, 3])
        #expect(RestorePublishRules.entriesToKeep(backupIDs: backup, proven: [4]) == [1], "an id the backup does not name is not taken in")
        #expect(RestorePublishRules.entriesToKeep(backupIDs: [], proven: [2]) == [1])
    }

    @Test("the stored bytes: ids 2 to 5 only, at most four, a longer or malformed line reads as nothing")
    func codec() {
        #expect(RestoreProofCodec.decodeProven(RestoreProofCodec.encodeProven([3, 2])) == [2, 3])
        #expect(RestoreProofCodec.decodeProven(Data([1, 2, 9, 5])) == [2, 5])
        #expect(RestoreProofCodec.decodeProven(Data([2, 3, 4, 5, 2])).isEmpty)
        let report = RestoreReport(kept: [2], dropped: [3, 4])
        #expect(RestoreReport.decode(report.encoded()) == report)
        #expect(report.encoded() == Data([1, 2, 3, 4]))
        #expect(RestoreReport.decode(Data([3, 2])) == nil, "more kept ids announced than present")
        #expect(RestoreReport.decode(Data([0, 1])) == nil, "device 1 is never reported")
        #expect(RestoreReport.decode(Data([0])) == nil)
        #expect(RestoreReport.decode(Data([1, 2, 2])) == nil)
    }

    /// A main device holding the list of its backup (devices 1, 2 and 3) with a NEW device key, as after a restore.
    private func restoredMain(waitSince: Date?) throws -> (ChatStore, Data, Session) {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-restore-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0x5C, count: 32))
        let store = ChatStore()
        let session = try Session()
        if session.listPublic() == nil { #expect(session.generateListKey()) }
        store.session = session
        let own = try session.identityPublic()
        store.myIdentityPublicCached = own
        store.listOffers.restartRelays = { _ in }
        #expect(store.publishOwnDeviceList() == .published)
        for id: UInt8 in [2, 3] {
            #expect(store.publishOwnDeviceList(adding: (id, "D\(id)", try Session().devicePublic())) == .published)
        }
        try session.setDevicePrivate(try Session().devicePrivate())
        #expect(!session.ownDeviceKeyListed())
        if let waitSince { Storage.setPrimaryRestoreWait(waitSince) }
        return (store, own, session)
    }

    private var expired: Date { Date().addingTimeInterval(-(RestorePublishRules.grace + 60)) }

    @Test("no device answered: the fallback list names only device 1, the others are removed and reported")
    func nobodyAnswered() throws {
        let (store, own, _) = try restoredMain(waitSince: expired)
        store.ensureOwnDeviceList()
        #expect(store.devices.lists[own]?.list.deviceIDs == [1])
        #expect(store.restoreReport == RestoreReport(kept: [], dropped: [2, 3]))
        #expect(Storage.restoreReport() == store.restoreReport, "the report is stored")
        #expect(Storage.primaryRestoreWaitSince() == nil && Storage.primaryRestoreProven().isEmpty)
        store.dismissRestoreReport()
        #expect(store.restoreReport == nil && Storage.restoreReport() == nil)
    }

    @Test("a device that answered during the wait stays, the silent one is dropped")
    func oneAnswered() throws {
        let (store, own, _) = try restoredMain(waitSince: expired)
        store.noteRestoreProof(2)
        #expect(Storage.primaryRestoreProven() == [2], "the proof is stored at once, so a restart inside the wait keeps it")
        store.noteRestoreProof(4)
        #expect(Storage.primaryRestoreProven() == [2], "an id the backup list does not name proves nothing")
        store.ensureOwnDeviceList()
        #expect(store.devices.lists[own]?.list.deviceIDs == [1, 2])
        #expect(store.restoreReport == RestoreReport(kept: [2], dropped: [3]))
    }

    @Test("nothing is published before the wait is over, and a proof outside a restore is not kept")
    func waiting() throws {
        let (store, own, _) = try restoredMain(waitSince: Date())
        store.ensureOwnDeviceList()
        #expect(store.devices.lists[own]?.list.deviceIDs == [1, 2, 3], "still the backup's list")
        #expect(store.restoreReport == nil)
        Storage.setPrimaryRestoreWait(nil)
        store.noteRestoreProof(2)
        #expect(Storage.primaryRestoreProven().isEmpty)
    }

    @Test("without a restore wait nothing is filtered (first publication, transfer)")
    func noRestore() throws {
        let (store, own, _) = try restoredMain(waitSince: nil)
        store.ensureOwnDeviceList()
        #expect(store.devices.lists[own]?.list.deviceIDs == [1, 2, 3])
        #expect(store.restoreReport == nil)
    }

    @Test("the devices of the backup are watched until they answer, and the watch ends with the wait")
    func watches() throws {
        let since = Date()
        let (store, _, _) = try restoredMain(waitSince: since)
        store.watchRestoreCandidates()
        #expect(store.linkWatch[2] == Storage.primaryRestoreWaitSince() && store.linkWatch[3] != nil)
        store.noteRestoreProof(3)
        store.linkWatch.removeAll()
        store.watchRestoreCandidates()
        #expect(store.linkWatch[2] != nil && store.linkWatch[3] == nil, "a proven device is not watched again after a restart")
        store.endRestoreWait()
        #expect(store.linkWatch.isEmpty && Storage.primaryRestoreWaitSince() == nil && Storage.primaryRestoreProven().isEmpty)
    }

    @Test("the list the core already holds with this device's key ends the wait without a filter or a report")
    func newerListTakenOver() throws {
        let (store, own, session) = try restoredMain(waitSince: expired)
        store.noteRestoreProof(2)
        try session.setDevicePrivate(try session.devicePrivate())
        // A list that names the current key (as a newer one from a sibling does after the key is written into it); it is
        // adopted outside the wait, as the take-over does, so the filter of the hand paths does not touch it.
        Storage.setPrimaryRestoreWait(nil)
        #expect(store.publishOwnDeviceList() == .published)
        Storage.setPrimaryRestoreWait(expired)
        #expect(session.ownDeviceKeyListed())
        store.ensureOwnDeviceList()
        #expect(store.devices.lists[own]?.list.deviceIDs == [1, 2, 3])
        #expect(store.restoreReport == nil)
        #expect(Storage.primaryRestoreWaitSince() == nil && Storage.primaryRestoreProven().isEmpty)
    }

    @Test("the proof is taken at both places a sibling envelope is verified")
    func wiring() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("pizzini")
        let chat = try String(contentsOf: root.appendingPathComponent("ChatStore.swift"), encoding: .utf8)
        let devices = try String(contentsOf: root.appendingPathComponent("Devices/ChatStore+Devices.swift"), encoding: .utf8)
        #expect(chat.contains("noteRestoreProof(received.device)") && devices.contains("noteRestoreProof(received.device)"))
        #expect(chat.contains("beginRestoreWait()"))
    }

    @Test("a removal by hand during the wait drops the unproven devices of the backup too, and linking is refused")
    func handPathsInTheWait() throws {
        let (store, own, _) = try restoredMain(waitSince: Date())
        #expect(store.prepareLinking(name: "New", devicePub: try Session().devicePublic(), historyDays: nil) == nil, "linking waits for the end of the wait")
        store.noteRestoreProof(2)
        #expect(store.removeLinkedDevice(2).listWasSent)
        #expect(store.devices.lists[own]?.list.deviceIDs == [1], "device 3 never proved itself, device 2 was removed by hand")
        #expect(store.restoreReport == RestoreReport(kept: [], dropped: [2, 3]))
        #expect(Storage.primaryRestoreWaitSince() == nil && Storage.primaryRestoreProven().isEmpty)
    }
}
