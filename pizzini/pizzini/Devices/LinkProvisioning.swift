import Foundation
import PizziniDB

/// What the primary device sends a new linked device (docs/PROTOCOL.md 21.5):
/// a snapshot of the kind `linkedDevice`, written with the same machinery as
/// the transfer snapshot, with these differences.
///
/// - `device_store` is NOT the primary's libsignal store. It is a new store for
///   the new device: the identity key pair, the assigned device id, and the
///   receive gates, but no session, no pre-key of the primary and no sender key.
///   Every device has its own sessions.
/// - `contacts` are copied with `session_established = 0`: the new device has no
///   session with anyone yet and builds one per contact device.
/// - `device_lists` holds the lists of all contacts plus OUR OWN new list, already
///   signed, naming the new device; the primary publishes exactly these bytes
///   once the new device confirmed.
/// - `linked_devices` names all our devices and marks the new one as local.
/// - Pending delivery state of the primary stays with it: `outbox`,
///   `held_messages`, `device_peers`.
/// - Message history is optional: none, or the text messages of the last days
///   (attachments never travel to a linked device).
nonisolated struct LinkProvisioning: Sendable {
    struct OwnDeviceRow: Sendable {
        let id: UInt8
        let name: String
        let addedAt: Date
    }

    let deviceStoreBlob: Data
    let ownIdentity: Data
    let newDeviceID: UInt8
    /// The public key the new device made for itself (from its QR code).
    let newDevicePub: Data
    let newList: SignedDeviceList
    let ownDevices: [OwnDeviceRow]
    /// Text history of the last N days to include; nil: none.
    let historyDays: Int?

    /// The SQL that selects the rows of `table` for this provisioning, or nil
    /// for the default `SELECT *`.
    func selectSQL(for table: String, now: Date) -> String? {
        let cutoff = Int64((now.timeIntervalSince1970 - Double(historyDays ?? 0) * 86_400) * 1000)
        let history = "attachment_id IS NULL AND timestamp >= \(cutoff)"
        switch table {
        case "outbox", "held_messages", "device_peers", "device_store", "linked_devices":
            return "SELECT * FROM \(table) WHERE 0;"
        case "device_lists":
            return "SELECT * FROM device_lists WHERE identity_pub != x'\(ownIdentity.map { String(format: "%02x", $0) }.joined())';"
        case "messages":
            return historyDays == nil ? "SELECT * FROM messages WHERE 0;" : "SELECT * FROM messages WHERE \(history);"
        case "message_reactions":
            return historyDays == nil
                ? "SELECT * FROM message_reactions WHERE 0;"
                : "SELECT * FROM message_reactions WHERE message_id IN (SELECT id FROM messages WHERE \(history));"
        default:
            return nil
        }
    }

    func extraOverrides(for table: String) -> [String: SnapshotRules.Override] {
        table == "contacts" ? ["session_established": .int(0)] : [:]
    }

    enum Cell: Sendable {
        case int(Int64), text(String), blob(Data)
    }

    /// Rows written in addition to the selected ones, in the column order of the table.
    func syntheticRows(for table: String, now: Date) -> [[Cell]] {
        switch table {
        case "device_store":
            return [[.int(1), .blob(deviceStoreBlob), .int(Int64(now.timeIntervalSince1970 * 1000))]]
        case "device_lists":
            return [[.blob(ownIdentity), .int(Int64(newList.list.counter)), .blob(newList.encode()), .int(Int64(now.timeIntervalSince1970 * 1000))]]
        case "linked_devices":
            return ownDevices.map {
                [.int(Int64($0.id)), .text($0.name), .int(Int64($0.addedAt.timeIntervalSince1970 * 1000)), .int($0.id == newDeviceID ? 1 : 0)]
            }
        default:
            return []
        }
    }
}
