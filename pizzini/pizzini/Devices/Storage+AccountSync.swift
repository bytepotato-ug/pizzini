import Foundation
import PizziniDB

/// The newest `accountSync` stamp seen or sent per object (last writer wins),
/// kept in the `meta` table: local bookkeeping that a backup or transfer does not carry.
extension SQLiteStorage {
    func loadSyncStamp(_ key: String) throws -> UInt64? {
        let s = try db.prepare("SELECT value FROM meta WHERE key = ?;")
        try s.bindAll("sync." + key)
        guard try s.step(), let blob = s.columnBlob(0), blob.count == 8 else { return nil }
        return blob.reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
    }

    func saveSyncStamp(_ key: String, _ stamp: UInt64) throws {
        var be = stamp.bigEndian
        let blob = withUnsafeBytes(of: &be) { Data($0) }
        try db.prepare("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?);").bindAll("sync." + key, blob).run()
    }
}

extension Storage {
    static func syncStamp(_ key: String) -> UInt64? {
        guard let store = SQLiteStorage.shared else { return nil }
        return (try? store.loadSyncStamp(key)) ?? nil
    }

    static func setSyncStamp(_ key: String, _ stamp: UInt64) {
        guard let store = SQLiteStorage.shared else { return }
        do { try store.saveSyncStamp(key, stamp) } catch { pzLog("[pizzini.storage] saveSyncStamp failed: \(error)") }
    }
}
