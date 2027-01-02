import Foundation
import PizziniDB

/// Everything this install knows about linked devices, in memory, loaded from
/// and saved to the encrypted database (`Schema.v6LinkedDevices`).
///
/// An account that never linked a device has an empty directory: no own list,
/// no contact lists, local device 1. Every query then answers "one device,
/// device 1", which is what keeps single-device accounts byte-for-byte on the
/// old behavior.
struct DeviceDirectory {
    /// One of our own devices.
    struct OwnDevice: Equatable, Sendable {
        let id: UInt8
        var name: String
        let addedAt: Date
        let isLocal: Bool
    }

    /// Channel state toward one (identity, device), the per-device counterpart
    /// of the fields `Contact` holds for device 1.
    struct Channel: Equatable, Sendable {
        var sessionEstablished = false
        var outboundChain: HashChainToken.Chain?
        var lastChainServedAt: Date?
        var lastBundleServedAt: Date?
    }

    struct Key: Hashable, Sendable {
        let identity: Data
        let device: UInt8
    }

    /// Newest verified signed list per identity (contacts and ourselves).
    var lists: [Data: SignedDeviceList] = [:]
    var ownDevices: [OwnDevice] = []
    var channels: [Key: Channel] = [:]

    var localDevice: UInt8 { ownDevices.first(where: \.isLocal)?.id ?? 1 }

    func list(for identity: Data) -> DeviceList? { lists[identity]?.list }

    /// Devices a message to `identity` is addressed to (device 1 without a list).
    func devices(of identity: Data) -> [UInt8] {
        DeviceFanout.recipientDevices(contactList: lists[identity]?.list)
    }

    /// Our other devices.
    func siblings(ownIdentity: Data) -> [UInt8] {
        DeviceFanout.siblingDevices(ownList: lists[ownIdentity]?.list, ownDevice: localDevice)
    }

    /// True once any device other than 1 exists for us or for a contact, or
    /// this install is not device 1: the signal to speak relay protocol 4.
    func needsProtocolV4(ownIdentity: Data) -> Bool {
        if localDevice != 1 { return true }
        return lists.values.contains { $0.list.devices.contains { $0.id != 1 } }
    }
}

// MARK: - Persistence

extension SQLiteStorage {
    func loadDeviceDirectory() throws -> DeviceDirectory {
        var dir = DeviceDirectory()
        let lists = try db.prepare("SELECT identity_pub, signed_list FROM device_lists;")
        while try lists.step() {
            guard let id = lists.columnBlob(0), let wire = lists.columnBlob(1),
                  let signed = SignedDeviceList.decode(wire), signed.verify(identity: id) else {
                // A row that no longer decodes or verifies is ignored: the
                // identity falls back to a single device until a list arrives.
                continue
            }
            dir.lists[id] = signed
        }
        let own = try db.prepare("SELECT device_id, name, added_at, is_local FROM linked_devices ORDER BY device_id;")
        while try own.step() {
            dir.ownDevices.append(.init(
                id: UInt8(clamping: own.columnInt64(0)),
                name: own.columnText(1) ?? "",
                addedAt: own.columnInt64(2).dateFromEpochMs,
                isLocal: own.columnInt64(3) != 0,
            ))
        }
        let ch = try db.prepare("""
            SELECT peer_identity, device, session_established, outbound_token_chain,
                   last_chain_served_at, last_bundle_served_at FROM device_peers;
        """)
        while try ch.step() {
            guard let id = ch.columnBlob(0) else { continue }
            let key = DeviceDirectory.Key(identity: id, device: UInt8(clamping: ch.columnInt64(1)))
            dir.channels[key] = .init(
                sessionEstablished: ch.columnBool(2),
                outboundChain: ch.columnBlob(3).flatMap { HashChainToken.decodeChain($0) },
                lastChainServedAt: ch.columnOptionalInt64(4).map { $0.dateFromEpochMs },
                lastBundleServedAt: ch.columnOptionalInt64(5).map { $0.dateFromEpochMs },
            )
        }
        return dir
    }

    func saveDeviceList(_ signed: SignedDeviceList, for identity: Data, at date: Date = Date()) throws {
        try db.prepare("""
            INSERT INTO device_lists (identity_pub, counter, signed_list, received_at) VALUES (?, ?, ?, ?)
            ON CONFLICT(identity_pub) DO UPDATE SET
                counter = excluded.counter, signed_list = excluded.signed_list, received_at = excluded.received_at;
        """)
        .bind(identity, at: 1)
        .bind(Int64(signed.list.counter), at: 2)
        .bind(signed.encode(), at: 3)
        .bind(date.epochMillisecondsClamped(.towardZero), at: 4)
        .run()
    }

    func deleteDeviceState(identity: Data) throws {
        try db.prepare("DELETE FROM device_lists WHERE identity_pub = ?;").bindAll(identity).run()
        try db.prepare("DELETE FROM device_peers WHERE peer_identity = ?;").bindAll(identity).run()
        try db.prepare("DELETE FROM device_backlog WHERE peer_identity = ?;").bindAll(identity).run()
    }

    /// Replace our own device rows (names, added dates, which one is local).
    func saveOwnDevices(_ devices: [DeviceDirectory.OwnDevice]) throws {
        try db.transaction { tx in
            try tx.execute("DELETE FROM linked_devices;")
            for d in devices {
                try tx.prepare("INSERT INTO linked_devices (device_id, name, added_at, is_local) VALUES (?, ?, ?, ?);")
                    .bind(Int64(d.id), at: 1)
                    .bind(d.name, at: 2)
                    .bind(d.addedAt.epochMillisecondsClamped(.towardZero), at: 3)
                    .bind(Int64(d.isLocal ? 1 : 0), at: 4)
                    .run()
            }
        }
    }

    func saveDeviceChannel(_ ch: DeviceDirectory.Channel, key: DeviceDirectory.Key) throws {
        try db.prepare("""
            INSERT INTO device_peers (peer_identity, device, session_established, outbound_token_chain,
                                      last_chain_served_at, last_bundle_served_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(peer_identity, device) DO UPDATE SET
                session_established = excluded.session_established,
                outbound_token_chain = excluded.outbound_token_chain,
                last_chain_served_at = excluded.last_chain_served_at,
                last_bundle_served_at = excluded.last_bundle_served_at;
        """)
        .bind(key.identity, at: 1)
        .bind(Int64(key.device), at: 2)
        .bind(Int64(ch.sessionEstablished ? 1 : 0), at: 3)
        .bind(ch.outboundChain.map { HashChainToken.encodeChain($0) }, at: 4)
        .bind(ch.lastChainServedAt, at: 5)
        .bind(ch.lastBundleServedAt, at: 6)
        .run()
    }

    func deleteDeviceChannel(key: DeviceDirectory.Key) throws {
        try db.prepare("DELETE FROM device_peers WHERE peer_identity = ? AND device = ?;")
            .bind(key.identity, at: 1).bind(Int64(key.device), at: 2).run()
    }

    // MARK: Backlog

    struct BacklogItem: Equatable {
        let id: Int64
        let peer: Data
        let device: UInt8
        let messageId: Data
        let inner: Data
        let ttl: UInt32
        let createdAt: Date
    }

    func appendBacklog(peer: Data, device: UInt8, messageId: Data, inner: Data, ttl: UInt32, at date: Date = Date()) throws {
        try db.prepare("INSERT INTO device_backlog (peer_identity, device, message_id, inner, ttl, created_at) VALUES (?, ?, ?, ?, ?, ?);")
            .bind(peer, at: 1).bind(Int64(device), at: 2).bind(messageId, at: 3).bind(inner, at: 4)
            .bind(Int64(ttl), at: 5).bind(date.epochMillisecondsClamped(.towardZero), at: 6).run()
        // A device that never answers must not make us keep copies without end:
        // the newest `maximumBacklogPerDevice` stay.
        try db.prepare("""
            DELETE FROM device_backlog WHERE peer_identity = ? AND device = ? AND id NOT IN
                (SELECT id FROM device_backlog WHERE peer_identity = ? AND device = ? ORDER BY id DESC LIMIT ?);
        """)
        .bind(peer, at: 1).bind(Int64(device), at: 2).bind(peer, at: 3).bind(Int64(device), at: 4)
        .bind(Int64(Self.maximumBacklogPerDevice), at: 5).run()
    }

    static let maximumBacklogPerDevice = 100

    // MARK: Link pending (a device that was linked and has not yet heard from device 1)

    func saveLinkPending(_ date: Date?) throws {
        if let date {
            var ms = UInt64(date.timeIntervalSince1970 * 1000).bigEndian
            let blob = withUnsafeBytes(of: &ms) { Data($0) }
            try db.prepare("INSERT OR REPLACE INTO meta (key, value) VALUES ('link_pending_since', ?);").bindAll(blob).run()
        } else {
            try db.prepare("DELETE FROM meta WHERE key = 'link_pending_since';").run()
        }
    }

    func loadLinkPending() throws -> Date? {
        let s = try db.prepare("SELECT value FROM meta WHERE key = 'link_pending_since';")
        guard try s.step(), let blob = s.columnBlob(0), blob.count == 8 else { return nil }
        let ms = blob.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        return Date(timeIntervalSince1970: TimeInterval(ms) / 1000)
    }

    /// A date kept under a `meta` key (restore bookkeeping, see `RestorePublishRules`).
    func saveMetaDate(_ key: String, _ date: Date?) throws {
        if let date {
            var ms = UInt64(date.timeIntervalSince1970 * 1000).bigEndian
            let blob = withUnsafeBytes(of: &ms) { Data($0) }
            try db.prepare("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?);").bindAll(key, blob).run()
        } else {
            try db.prepare("DELETE FROM meta WHERE key = ?;").bindAll(key).run()
        }
    }

    func loadMetaDate(_ key: String) throws -> Date? {
        let s = try db.prepare("SELECT value FROM meta WHERE key = ?;")
        _ = try s.bind(key, at: 1)
        guard try s.step(), let blob = s.columnBlob(0), blob.count == 8 else { return nil }
        let ms = blob.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        return Date(timeIntervalSince1970: TimeInterval(ms) / 1000)
    }

    func backlog(peer: Data, device: UInt8) throws -> [BacklogItem] {
        let s = try db.prepare("SELECT id, peer_identity, device, message_id, inner, ttl, created_at FROM device_backlog WHERE peer_identity = ? AND device = ? ORDER BY id;")
        _ = try s.bind(peer, at: 1)
        _ = try s.bind(Int64(device), at: 2)
        var out: [BacklogItem] = []
        while try s.step() {
            out.append(.init(
                id: s.columnInt64(0), peer: s.columnBlob(1) ?? Data(), device: UInt8(clamping: s.columnInt64(2)),
                messageId: s.columnBlob(3) ?? Data(), inner: s.columnBlob(4) ?? Data(),
                ttl: UInt32(clamping: s.columnInt64(5)), createdAt: s.columnInt64(6).dateFromEpochMs,
            ))
        }
        return out
    }

    func deleteBacklog(id: Int64) throws {
        try db.prepare("DELETE FROM device_backlog WHERE id = ?;").bindAll(id).run()
    }

    /// Drop everything older than 7 days (the longest a relay would have held it).
    func pruneBacklog(now: Date = Date()) throws {
        let cutoff = Int64((now.timeIntervalSince1970 - 7 * 86_400) * 1000)
        try db.prepare("DELETE FROM device_backlog WHERE created_at < ?;").bindAll(cutoff).run()
    }

    /// Every device a removed device (or removed contact) leaves behind.
    func clearBacklog(peer: Data, device: UInt8) throws {
        try db.prepare("DELETE FROM device_backlog WHERE peer_identity = ? AND device = ?;")
            .bind(peer, at: 1).bind(Int64(device), at: 2).run()
    }
}
