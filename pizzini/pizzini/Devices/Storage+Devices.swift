import Foundation

/// `Storage` facade for the linked-device tables. Same convention as the rest
/// of `Storage`: a missing store degrades to empty, a failed write is logged.
extension Storage {
    static func loadDeviceDirectory() -> DeviceDirectory {
        guard let store = SQLiteStorage.shared else { return DeviceDirectory() }
        do { return try store.loadDeviceDirectory() }
        catch {
            pzLog("[pizzini.storage] loadDeviceDirectory failed: \(error). Returning empty.")
            lastColdLoadError = "loadDeviceDirectory: \(error)"
            return DeviceDirectory()
        }
    }

    @discardableResult
    static func saveDeviceList(_ signed: SignedDeviceList, for identity: Data) -> Bool {
        guard let store = SQLiteStorage.shared else { return false }
        do { try store.saveDeviceList(signed, for: identity); return true }
        catch { pzLog("[pizzini.storage] saveDeviceList failed: \(error)"); return false }
    }

    static func deleteDeviceState(identity: Data) {
        guard let store = SQLiteStorage.shared else { return }
        do { try store.deleteDeviceState(identity: identity) }
        catch { pzLog("[pizzini.storage] deleteDeviceState failed: \(error)") }
    }

    @discardableResult
    static func saveOwnDevices(_ devices: [DeviceDirectory.OwnDevice]) -> Bool {
        guard let store = SQLiteStorage.shared else { return false }
        do { try store.saveOwnDevices(devices); return true }
        catch { pzLog("[pizzini.storage] saveOwnDevices failed: \(error)"); return false }
    }

    static func saveDeviceChannel(_ ch: DeviceDirectory.Channel, key: DeviceDirectory.Key) {
        guard let store = SQLiteStorage.shared else { return }
        do { try store.saveDeviceChannel(ch, key: key) }
        catch { pzLog("[pizzini.storage] saveDeviceChannel failed: \(error)") }
    }

    static func deleteDeviceChannel(key: DeviceDirectory.Key) {
        guard let store = SQLiteStorage.shared else { return }
        do { try store.deleteDeviceChannel(key: key); try store.clearBacklog(peer: key.identity, device: key.device) }
        catch { pzLog("[pizzini.storage] deleteDeviceChannel failed: \(error)") }
    }

    static func appendBacklog(peer: Data, device: UInt8, messageId: Data, inner: Data, ttl: UInt32) {
        guard let store = SQLiteStorage.shared else { return }
        do { try store.appendBacklog(peer: peer, device: device, messageId: messageId, inner: inner, ttl: ttl) }
        catch { pzLog("[pizzini.storage] appendBacklog failed: \(error)") }
    }

    static func backlog(peer: Data, device: UInt8) -> [SQLiteStorage.BacklogItem] {
        guard let store = SQLiteStorage.shared else { return [] }
        return (try? store.backlog(peer: peer, device: device)) ?? []
    }

    static func deleteBacklog(id: Int64) {
        guard let store = SQLiteStorage.shared else { return }
        try? store.deleteBacklog(id: id)
    }

    static func pruneBacklog() {
        guard let store = SQLiteStorage.shared else { return }
        try? store.pruneBacklog()
    }

    static func deleteBacklog(peer: Data, device: UInt8) {
        guard let store = SQLiteStorage.shared else { return }
        try? store.clearBacklog(peer: peer, device: device)
    }

    static func setLinkPending(_ date: Date?) {
        guard let store = SQLiteStorage.shared else { return }
        do { try store.saveLinkPending(date) } catch { pzLog("[pizzini.storage] saveLinkPending failed: \(error)") }
    }

    static func linkPendingSince() -> Date? {
        guard let store = SQLiteStorage.shared else { return nil }
        return try? store.loadLinkPending()
    }

    // MARK: Restore bookkeeping (docs/DEVICES-AND-BACKUP.md 3, "Restoring a backup on the main device")

    /// Set when this primary was restored from a backup: it does not republish its device list
    /// at once, but waits for a newer one from the devices linked after the backup was made.
    static func setPrimaryRestoreWait(_ date: Date?) {
        guard let store = SQLiteStorage.shared else { return }
        do { try store.saveMetaDate("primary_restore_wait_since", date) } catch { pzLog("[pizzini.storage] primary restore wait failed: \(error)") }
    }

    static func primaryRestoreWaitSince() -> Date? {
        guard let store = SQLiteStorage.shared else { return nil }
        return try? store.loadMetaDate("primary_restore_wait_since")
    }
}
