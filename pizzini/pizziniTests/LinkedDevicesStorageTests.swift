import Foundation
import PizziniCryptoCore
import PizziniDB
import Testing
@testable import pizzini

/// Schema 6 (linked devices): forward-only migration from 5, persistence of the
/// directory and the outbox companions, and the snapshot of the new tables.
@MainActor
@Suite("Linked devices: storage and migration", .serialized)
struct LinkedDevicesStorageTests {
    private func tempPath() -> String {
        FileManager.default.temporaryDirectory.appendingPathComponent("pz-dev-\(UUID().uuidString).sqlite").path
    }

    @Test("a schema 5 database migrates to 6 without losing a row and the new columns read as NULL")
    func migrationFromV5() throws {
        let db = try Database(path: tempPath(), rawKey: Data(repeating: 0x33, count: 32))
        try Migrator.run(on: db, target: 5)
        // Rows a schema 5 install has: a contact, an outbox entry, a held message.
        let cid = UUID().asData
        try db.prepare("""
            INSERT INTO contacts (id, identity_pub, display_name, session_established, added_at, ttl_seconds)
            VALUES (?, ?, 'Bob', 1, 1000, 86400);
        """).bind(cid, at: 1).bind(Data(repeating: 9, count: 33), at: 2).run()
        let mid = Data(repeating: 4, count: 16)
        try db.prepare("""
            INSERT INTO outbox (message_id, recipient_peer_id, sealed_ciphertext, token, ttl, sent_at, retries)
            VALUES (?, ?, ?, ?, 86400, 2000, 0);
        """).bind(mid, at: 1).bind(Data(repeating: 9, count: 33), at: 2).bind(Data([1, 2, 3]), at: 3).bind(Data(), at: 4).run()
        #expect(try userVersion(db) == 5)

        try Migrator.run(on: db)
        #expect(try userVersion(db) == Schema.currentVersion)
        #expect(Schema.currentVersion == 6)

        // Nothing was lost, the new columns are NULL (= device 1, no companions).
        let s = try db.prepare("SELECT recipient_device, companions, sealed_ciphertext FROM outbox WHERE message_id = ?;")
        _ = try s.bind(mid, at: 1)
        #expect(try s.step())
        #expect(s.columnOptionalInt64(0) == nil)
        #expect(s.columnBlob(1) == nil)
        #expect(s.columnBlob(2) == Data([1, 2, 3]))
        let c = try db.prepare("SELECT display_name FROM contacts;")
        #expect(try c.step() && c.columnText(0) == "Bob")
        // The new tables exist and are empty.
        for table in ["device_lists", "linked_devices", "device_peers", "device_backlog"] {
            let n = try db.prepare("SELECT count(*) FROM \(table);")
            #expect(try n.step() && n.columnInt64(0) == 0, "\(table)")
        }
        // Running again is a no-op, and a database from a newer build is refused, not touched.
        try Migrator.run(on: db)
        #expect(throws: SchemaError.self) { try Migrator.run(on: db, target: 5) }
    }

    private func userVersion(_ db: Database) throws -> Int32 {
        let st = try db.prepare("PRAGMA user_version;")
        _ = try st.step()
        return Int32(st.columnInt64(0))
    }

    @Test("the directory round-trips: lists are verified on load, channels, own devices, backlog")
    func directoryRoundTrip() throws {
        SQLiteStorage._resetForTesting()
        let store = try SQLiteStorage._bootstrapForTesting(path: tempPath(), rawKey: Data(repeating: 0x44, count: 32))
        let a = try Session(), b = try Session()
        let aId = try a.identityPublic(), bId = try b.identityPublic()
        let list = try SignedDeviceList.sign(DeviceList(counter: 3, devices: [.init(id: 1, addedAt: 10), .init(id: 2, addedAt: 20)]), with: a)
        try store.saveDeviceList(list, for: aId)
        // A row that does not verify against its identity is ignored on load.
        try store.saveDeviceList(list, for: bId)

        let chain = HashChainToken.mintChain(length: 64)
        try store.saveDeviceChannel(.init(sessionEstablished: true, outboundChain: chain, lastChainServedAt: Date(timeIntervalSince1970: 100), lastBundleServedAt: nil),
                                    key: .init(identity: aId, device: 2))
        try store.saveOwnDevices([
            .init(id: 1, name: "This device", addedAt: Date(timeIntervalSince1970: 5), isLocal: false),
            .init(id: 2, name: "iPad", addedAt: Date(timeIntervalSince1970: 6), isLocal: true),
        ])
        try store.appendBacklog(peer: aId, device: 2, messageId: Data(repeating: 1, count: 16), inner: Data([1, 2]), ttl: 60)

        let dir = try store.loadDeviceDirectory()
        #expect(dir.lists[aId] == list)
        #expect(dir.lists[bId] == nil, "a list that does not verify for its identity is dropped")
        #expect(dir.localDevice == 2)
        #expect(dir.ownDevices.map(\.name) == ["This device", "iPad"])
        let ch = try #require(dir.channels[.init(identity: aId, device: 2)])
        #expect(ch.sessionEstablished && ch.outboundChain == chain && ch.lastBundleServedAt == nil)
        #expect(dir.devices(of: aId) == [1, 2])
        #expect(dir.devices(of: bId) == [1], "no list means device 1")
        #expect(try store.backlog(peer: aId, device: 2).count == 1)
        try store.pruneBacklog(now: Date().addingTimeInterval(8 * 86_400))
        #expect(try store.backlog(peer: aId, device: 2).isEmpty, "the backlog is pruned after seven days")
        #expect(dir.needsProtocolV4(ownIdentity: bId))
        #expect(!DeviceDirectory().needsProtocolV4(ownIdentity: bId))
    }

    @Test("outbox companions survive the database and malformed values decode to none")
    func outboxCompanions() throws {
        SQLiteStorage._resetForTesting()
        let store = try SQLiteStorage._bootstrapForTesting(path: tempPath(), rawKey: Data(repeating: 0x55, count: 32))
        let mid = Data(repeating: 6, count: 16)
        let comps = [
            OutboxCompanion(device: 2, sealedCiphertext: Data(repeating: 1, count: 300), token: Data(repeating: 2, count: 52)),
            OutboxCompanion(device: 4, sealedCiphertext: Data([9]), token: Data()),
        ]
        let entry = OutboxEntry(
            messageId: mid, recipientPeerId: Data(repeating: 3, count: 33), sealedCiphertext: Data([7]), token: Data(),
            ttl: 60, sentAt: Date(timeIntervalSince1970: 1_800_000_000), retries: 0, deliveredAt: nil, failedAt: nil, relayedAt: nil,
            recipientDevice: nil, companions: comps,
        )
        try store.upsertOutboxEntry(entry)
        let loaded = try #require(try store.loadOutbox().entries[mid])
        #expect(loaded.companions == comps)
        #expect(loaded.recipientDevice == nil)
        #expect(OutboxCompanion.decodeList(Data([2, 0])) == nil)
        #expect(OutboxCompanion.decodeList(Data([0])) == nil)
        #expect(OutboxCompanion.decodeList(OutboxCompanion.encodeList(comps)! + Data([0])) == nil, "trailing bytes")
        // An old JSON blob without the new keys still decodes.
        let legacy = Data(#"{"messageId":"AAAAAAAAAAAAAAAAAAAAAA==","recipientPeerId":"AA==","sealedCiphertext":"AA==","token":"AA==","ttl":60,"sentAt":0,"retries":0}"#.utf8)
        let decoded = try JSONDecoder().decode(OutboxEntry.self, from: legacy)
        #expect(decoded.companions == nil && decoded.recipientDevice == nil)
    }

    @Test("a transfer snapshot carries the device tables and drops only the relay-bound chain state")
    func snapshotCarriesDeviceTables() async throws {
        SQLiteStorage._resetForTesting()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("pz-devsnap-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let old = try SQLiteStorage._bootstrapForTesting(path: dir.appendingPathComponent("old.sqlite").path, rawKey: Data(repeating: 0x66, count: 32))
        let a = try Session()
        let aId = try a.identityPublic()
        try old.saveDeviceList(try SignedDeviceList.sign(DeviceList(counter: 2, devices: [.init(id: 1, addedAt: 1), .init(id: 2, addedAt: 2)]), with: a), for: aId)
        try old.saveOwnDevices([.init(id: 1, name: "Phone", addedAt: Date(timeIntervalSince1970: 1), isLocal: true)])
        try old.saveDeviceChannel(.init(sessionEstablished: true, outboundChain: HashChainToken.mintChain(length: 8), lastChainServedAt: Date(), lastBundleServedAt: Date()),
                                  key: .init(identity: aId, device: 2))
        let plan = try SnapshotExporter.plan(db: old.db, kind: .transfer, attachmentsRoot: nil)
        var chunks: [Data] = []
        _ = try await plan.produce { chunks.append($0) }
        let source = MemoryChunkSource(chunks)
        SQLiteStorage._resetForTesting()
        let new = try SQLiteStorage._bootstrapForTesting(path: dir.appendingPathComponent("new.sqlite").path, rawKey: Data(repeating: 0x77, count: 32))
        let summary = try SnapshotImporter.verify(source)
        try SnapshotImporter.apply(source, verified: summary, db: new.db, attachmentsRoot: dir.appendingPathComponent("att"), stagingParent: dir)
        let loaded = try new.loadDeviceDirectory()
        #expect(loaded.lists[aId]?.list.counter == 2)
        #expect(loaded.ownDevices.count == 1 && loaded.localDevice == 1)
        let ch = try #require(loaded.channels[.init(identity: aId, device: 2)])
        #expect(ch.sessionEstablished)
        #expect(ch.outboundChain == nil && ch.lastChainServedAt == nil && ch.lastBundleServedAt == nil)
    }
}

private extension UUID {
    var asData: Data { withUnsafeBytes(of: uuid) { Data($0) } }
}
