import Foundation
import PizziniDB

/// What a restored primary publishes after the wait for its devices (docs/PROTOCOL.md 11.9, "Restoring a backup").
///
/// A backup names the devices of its day. One that was removed after the backup was made is still in that copy, and a
/// list published from it with a higher counter would bring the removed device back to every contact. So the fallback
/// list carries device 1 and only those devices that proved they are alive since the restore began.
extension RestorePublishRules {
    /// The ids the fallback list keeps: device 1, plus every id of the backup list that is proven (an id the backup list
    /// does not name is never taken in).
    static func entriesToKeep(backupIDs: Set<UInt8>, proven: Set<UInt8>) -> Set<UInt8> {
        var keep: Set<UInt8> = [1]
        for id in backupIDs where id != 1 && proven.contains(id) { keep.insert(id) }
        return keep
    }
}

/// The bytes kept in the `meta` table: ids 2 to 5, at most four of them. Anything else reads as nothing.
nonisolated enum RestoreProofCodec {
    static let maxBytes = 4

    static func isLinkedID(_ id: UInt8) -> Bool { id >= 2 && id <= 5 }

    static func encodeProven(_ ids: Set<UInt8>) -> Data {
        Data(ids.filter(isLinkedID).sorted().prefix(maxBytes))
    }

    static func decodeProven(_ data: Data) -> Set<UInt8> {
        guard data.count <= maxBytes else { return [] }
        return Set(data.filter(isLinkedID))
    }
}

/// What the fallback did to the devices the backup named: shown on the linked devices screen until the user closes it.
struct RestoreReport: Equatable {
    /// Devices 2 to 5 that stay on the list.
    var kept: [UInt8]
    /// Devices 2 to 5 that were taken off.
    var dropped: [UInt8]

    /// One byte with the number of kept ids, then the kept ids, then the dropped ones (at most four bytes after the first).
    func encoded() -> Data {
        let k = Array(Set(kept).filter(RestoreProofCodec.isLinkedID).sorted().prefix(RestoreProofCodec.maxBytes))
        let d = Array(Set(dropped).subtracting(k).filter(RestoreProofCodec.isLinkedID).sorted().prefix(RestoreProofCodec.maxBytes - k.count))
        return Data([UInt8(k.count)] + k + d)
    }

    static func decode(_ data: Data) -> RestoreReport? {
        guard let first = data.first, data.count - 1 <= RestoreProofCodec.maxBytes else { return nil }
        let n = Int(first)
        let rest = Array(data.dropFirst())
        guard n <= rest.count, rest.allSatisfy(RestoreProofCodec.isLinkedID), Set(rest).count == rest.count else { return nil }
        let report = RestoreReport(kept: Array(rest.prefix(n)), dropped: Array(rest.dropFirst(n)))
        return report.kept.isEmpty && report.dropped.isEmpty ? nil : report
    }
}

extension SQLiteStorage {
    func saveMetaBlob(_ key: String, _ value: Data?) throws {
        if let value, !value.isEmpty {
            try db.prepare("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?);").bindAll(key, value).run()
        } else {
            try db.prepare("DELETE FROM meta WHERE key = ?;").bindAll(key).run()
        }
    }

    func loadMetaBlob(_ key: String) throws -> Data? {
        let s = try db.prepare("SELECT value FROM meta WHERE key = ?;")
        _ = try s.bind(key, at: 1)
        guard try s.step() else { return nil }
        return s.columnBlob(0)
    }
}

extension Storage {
    /// Devices of the backup list that sent a proven envelope since the restore began (survives a restart inside the wait).
    static func primaryRestoreProven() -> Set<UInt8> {
        guard let store = SQLiteStorage.shared, let blob = try? store.loadMetaBlob("primary_restore_proven") else { return [] }
        return RestoreProofCodec.decodeProven(blob)
    }

    static func setPrimaryRestoreProven(_ ids: Set<UInt8>) {
        guard let store = SQLiteStorage.shared else { return }
        do { try store.saveMetaBlob("primary_restore_proven", RestoreProofCodec.encodeProven(ids)) } catch { pzLog("[pizzini.storage] primary restore proven failed: \(error)") }
    }

    static func restoreReport() -> RestoreReport? {
        guard let store = SQLiteStorage.shared, let blob = try? store.loadMetaBlob("restore_report") else { return nil }
        return RestoreReport.decode(blob)
    }

    static func setRestoreReport(_ report: RestoreReport?) {
        guard let store = SQLiteStorage.shared else { return }
        do { try store.saveMetaBlob("restore_report", report?.encoded()) } catch { pzLog("[pizzini.storage] restore report failed: \(error)") }
    }
}

extension ChatStore {
    /// A backup was restored on the main device: wait for the newest own list, and watch every device the backup named
    /// like a device that was just linked (the list and the channel set-up repeat every minute), so a live one proves itself.
    @MainActor
    func beginRestoreWait() {
        Storage.setPrimaryRestoreWait(Date())
        Storage.setPrimaryRestoreProven([])
        watchRestoreCandidates()
    }

    /// Watch the devices 2 to 5 of the backup list that have not proven themselves yet (at a launch inside the wait too).
    @MainActor
    func watchRestoreCandidates() {
        guard myDeviceID == 1, let own = myIdentityPublicCached, let since = Storage.primaryRestoreWaitSince(),
              Date().timeIntervalSince(since) < RestorePublishRules.grace else { return }
        let proven = Storage.primaryRestoreProven()
        for id in devices.devices(of: own) where RestoreProofCodec.isLinkedID(id) && !proven.contains(id) {
            linkWatch[id] = since
        }
    }

    /// An envelope proven by a listed device of ours arrived. During the wait of a restored primary this device counts as alive.
    @MainActor
    func noteRestoreProof(_ device: UInt8) {
        guard myDeviceID == 1, RestoreProofCodec.isLinkedID(device), let own = myIdentityPublicCached,
              Storage.primaryRestoreWaitSince() != nil, devices.devices(of: own).contains(device) else { return }
        var proven = Storage.primaryRestoreProven()
        guard proven.insert(device).inserted else { return }
        Storage.setPrimaryRestoreProven(proven)
        diagLog("devices", "device \(device) answered while the restore waits")
    }

    /// The wait is over (the fallback published, or a newer own list was taken over): forget the proof and the watches, or the
    /// patience rule would remove a device that is merely switched off.
    @MainActor
    func endRestoreWait() {
        guard Storage.primaryRestoreWaitSince() != nil || !Storage.primaryRestoreProven().isEmpty else { return }
        Storage.setPrimaryRestoreWait(nil)
        Storage.setPrimaryRestoreProven([])
        linkWatch.removeAll()
        linkWatchRetried.removeAll()
    }

    /// What the fallback list drops and what it reports, from the list the backup held.
    @MainActor
    func restoreFallbackPlan(own: Data) -> (removing: Set<UInt8>, report: RestoreReport?) {
        let backupIDs = Set(devices.devices(of: own))
        let keep = RestorePublishRules.entriesToKeep(backupIDs: backupIDs, proven: Storage.primaryRestoreProven())
        let removing = backupIDs.subtracting(keep)
        let linked = backupIDs.filter(RestoreProofCodec.isLinkedID)
        guard !linked.isEmpty else { return (removing, nil) }
        return (removing, RestoreReport(kept: linked.intersection(keep).sorted(), dropped: removing.sorted()))
    }

    @MainActor
    func dismissRestoreReport() {
        Storage.setRestoreReport(nil)
        restoreReport = nil
    }
}
