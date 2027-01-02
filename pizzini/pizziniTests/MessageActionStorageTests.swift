import Foundation
import PizziniDB
import Testing
@testable import pizzini

@MainActor
@Suite("Message actions: storage and migrations v1 to v4")
struct MessageActionStorageTests {
    private let key = Data(repeating: 0xAB, count: 32)
    private func tempPath() -> String {
        NSTemporaryDirectory() + "pizzini-actions-\(UUID()).sqlite"
    }
    private func bytes(_ u: UUID) -> Data { withUnsafeBytes(of: u.uuid) { Data($0) } }
    private func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

    @Test("schema version is 7 and migrations are contiguous")
    func versions() {
        #expect(Schema.currentVersion == 7)
        #expect(Schema.migrations.map(\.from) == [0, 1, 2, 3, 4, 5, 6])
        #expect(Schema.migrations.map(\.to) == [1, 2, 3, 4, 5, 6, 7])
    }

    @Test("a v3 database migrates to v4 and gets the session refresh log, keeping its rows")
    func migratesV3() throws {
        let path = tempPath()
        let contactId = UUID()
        do {
            let db = try Database(path: path, rawKey: key)
            try Migrator.run(on: db, target: 3)
            let missing = try db.prepare("SELECT COUNT(*) FROM sqlite_master WHERE name = 'session_refresh_log';")
            _ = try missing.step()
            #expect(missing.columnInt64(0) == 0)
            try db.execute("""
                INSERT INTO contacts (id, identity_pub, display_name, session_established, added_at, ttl_seconds)
                VALUES (x'\(hex(bytes(contactId)))', x'\(hex(Data(repeating: 9, count: 33)))', 'Bob', 1, 1700000000000, 3600);
            """)
        }
        let store = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key)
        defer { SQLiteStorage._resetForTesting() }
        #expect(try store.loadContacts().count == 1)
        let peer = Data(repeating: 9, count: 33)
        let now = Date()
        try store.recordSessionRefreshLog(peer: peer, kind: .initiated, at: now)
        #expect(try store.sessionRefreshLog(peer: peer, kind: .initiated, since: now.addingTimeInterval(-5)).count == 1)
        #expect(try store.sessionRefreshLog(peer: peer, kind: .rowShown, since: now.addingTimeInterval(-5)).isEmpty)
        // Old rows are pruned on the next write.
        try store.recordSessionRefreshLog(peer: peer, kind: .initiated, at: now.addingTimeInterval(-3 * 24 * 3600))
        try store.recordSessionRefreshLog(peer: peer, kind: .initiated, at: now.addingTimeInterval(1))
        #expect(try store.sessionRefreshLog(peer: peer, kind: .initiated, since: now.addingTimeInterval(-10 * 24 * 3600)).count == 2)
    }

    @Test("a v2 database migrates to v3 and gets the ledger tables, keeping its rows")
    func migratesV2() throws {
        let path = tempPath()
        let contactId = UUID()
        do {
            let db = try Database(path: path, rawKey: key)
            try Migrator.run(on: db, target: 2)
            try db.execute("""
                INSERT INTO contacts (id, identity_pub, display_name, session_established, added_at, ttl_seconds)
                VALUES (x'\(hex(bytes(contactId)))', x'\(hex(Data(repeating: 9, count: 33)))', 'Bob', 1, 1700000000000, 3600);
            """)
        }
        let store = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key)
        defer { SQLiteStorage._resetForTesting() }
        #expect(try store.loadContacts().count == 1)
        #expect(try store.loadActionLedger() == MessageActionLedger())
    }

    @Test("a database from a NEWER build is refused and left untouched")
    func newerDatabaseUntouched() throws {
        let path = tempPath()
        let contactId = UUID()
        let ident = Data(repeating: 0x42, count: 33)
        do {
            let db = try Database(path: path, rawKey: key)
            try Migrator.run(on: db)
            try db.execute("""
                INSERT INTO contacts (id, identity_pub, display_name, session_established, added_at, ttl_seconds)
                VALUES (x'\(hex(bytes(contactId)))', x'\(hex(ident))', 'Keep me', 1, 1700000000000, 3600);
            """)
            try db.execute("PRAGMA user_version = \(Schema.currentVersion + 7);")
        }
        let before = try Data(contentsOf: URL(fileURLWithPath: path))
        // The migration runner refuses (and says why)...
        let db = try Database(path: path, rawKey: key)
        do {
            try Migrator.run(on: db)
            Issue.record("expected onDiskAheadOfCode")
        } catch SchemaError.onDiskAheadOfCode(let onDisk, let code) {
            #expect(onDisk == Schema.currentVersion + 7 && code == Schema.currentVersion)
        }
        // The bootstrap step maps it to "data newer than app", not to a wipe.
        do {
            try SQLiteStorage.migrateOrRefuse(db)
            Issue.record("expected dataNewerThanApp")
        } catch SQLiteStorage.BootstrapError.dataNewerThanApp(let onDisk, let code) {
            #expect(onDisk == Schema.currentVersion + 7 && code == Schema.currentVersion)
        }
        // ...and nothing was deleted or changed: the file is still there,
        // still opens under the same key, and still holds the row.
        #expect(FileManager.default.fileExists(atPath: path))
        let reopened = try Database(path: path, rawKey: key)
        let rows = try reopened.prepare("SELECT display_name FROM contacts;")
        #expect(try rows.step())
        #expect(rows.columnText(0) == "Keep me")
        let v = try reopened.prepare("PRAGMA user_version;")
        #expect(try v.step())
        #expect(v.columnInt64(0) == Int64(Schema.currentVersion + 7))
        #expect(try Data(contentsOf: URL(fileURLWithPath: path)).count >= before.count / 2, "the file was not truncated")
    }

    @Test("a newer database puts the app on the update screen, not the wipe-and-restart path")
    func newerDataScreen() throws {
        SQLiteStorage._resetForTesting()
        defer { SQLiteStorage._resetForTesting() }
        Storage.record(bootstrapFailure: .dataNewerThanApp(onDisk: 9, code: 3))
        #expect(Storage.dataNewerThanApp)
        #expect(!Storage.unrecoverableKeyMaterialFailure, "it is not the key-material failure")
        let store = ChatStore()
        #expect(store.dataNewerThanApp && store.unrecoverableStorageState)
        #expect(store.initError == ChatStore.dataNewerThanAppText)
        #expect(ChatStore.dataNewerThanAppText.contains("older than your data"))
        // Key material failures still use their own flag.
        SQLiteStorage._resetForTesting()
        Storage.record(bootstrapFailure: .keyMaterialUnavailable(detail: "x"))
        #expect(Storage.unrecoverableKeyMaterialFailure && !Storage.dataNewerThanApp)
    }

    @Test("the schema compatibility decision")
    func compatibilityDecision() {
        #expect(SchemaCompatibility.decide(onDisk: 3, code: 3) == .open)
        #expect(SchemaCompatibility.decide(onDisk: 0, code: 3) == .migrate)
        #expect(SchemaCompatibility.decide(onDisk: 2, code: 3) == .migrate)
        #expect(SchemaCompatibility.decide(onDisk: 4, code: 3) == .refuseNewerData)
        #expect(SchemaCompatibility.decide(onDisk: Int32.max, code: 1) == .refuseNewerData)
    }

    @Test("the action ledger persists and loads back")
    func ledgerPersists() throws {
        let store = try SQLiteStorage._bootstrapForTesting(path: tempPath(), rawKey: key)
        defer { SQLiteStorage._resetForTesting() }
        var ledger = MessageActionLedger()
        let now = Date()
        let scope = Data(repeating: 1, count: 33), author = scope
        ledger.addTombstones(scope: scope, refs: [Data(repeating: 2, count: 16)], author: author, now: now, queueTTL: 3600)
        ledger.addPending(scope: scope, target: Data(repeating: 3, count: 16), author: author, kind: .edit, text: "later",
                          sentAt: now, now: now, queueTTL: 3600)
        try store.saveActionLedger(ledger)
        let back = try store.loadActionLedger()
        #expect(back.tombstones.count == 1 && back.pending.count == 1)
        #expect(back.pending.first?.text == "later" && back.pending.first?.kind == .edit)
        #expect(back.isTombstoned(scope: scope, ref: Data(repeating: 2, count: 16), author: author, now: now))
    }

    @Test("a tombstone row and its cleared reactions are written in one transaction")
    func tombstoneWithReactionsAtomic() throws {
        let store = try SQLiteStorage._bootstrapForTesting(path: tempPath(), rawKey: key)
        defer { SQLiteStorage._resetForTesting() }
        let contact = Contact(identityPub: Data(repeating: 0x0B, count: 33), displayName: "Al", sessionEstablished: true, addedAt: Date())
        try store.upsertContact(contact)
        var row = PersistedMessage(side: .peer, text: "hi", kind: .whisper, bytes: 2, messageId: Data(repeating: 2, count: 16))
        try store.appendContactMessage(contactId: contact.id, row)
        row.reactions = [MessageReaction(reactor: contact.identityPub, emoji: "👍", at: Date())]
        try store.updateMessageAndReactions(contactId: contact.id, groupId: nil, row)
        #expect(try store.loadContacts().first?.log.first?.reactions.count == 1)
        row.tombstone(at: Date())
        try store.updateMessageAndReactions(contactId: contact.id, groupId: nil, row)
        let after = try #require(try store.loadContacts().first?.log.first)
        #expect(after.deletedAt != nil && after.reactions.isEmpty)
        let orphan = try store.db.prepare("SELECT COUNT(*) FROM message_reactions;")
        #expect(try orphan.step() && orphan.columnInt64(0) == 0)
    }

    @Test("a database created by the v1 schema migrates forward without losing rows")
    func migratesV1() throws {
        let path = tempPath()
        let contactId = UUID()
        let msgId = UUID()
        do {
            let db = try Database(path: path, rawKey: key)
            try Migrator.run(on: db, target: 1)
            let ident = Data(repeating: 0x09, count: 33)
            try db.execute("""
                INSERT INTO contacts (id, identity_pub, display_name, session_established, added_at, ttl_seconds)
                VALUES (x'\(hex(bytes(contactId)))', x'\(hex(ident))', 'Bob', 1, 1700000000000, 3600);
            """)
            try db.execute("""
                INSERT INTO messages (id, contact_id, side, text, kind, bytes, timestamp, message_id)
                VALUES (x'\(hex(bytes(msgId)))', x'\(hex(bytes(contactId)))', 'peer', 'hello from v1', 'whisper', 5,
                        1700000001000, x'\(hex(Data(repeating: 1, count: 16)))');
            """)
            let v = try db.prepare("PRAGMA user_version;")
            #expect(try v.step())
            #expect(v.columnInt64(0) == 1)
        }
        // Reopening through the app's bootstrap runs the pending migration.
        let store = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key)
        defer { SQLiteStorage._resetForTesting() }
        let loaded = try store.loadContacts().first
        #expect(loaded?.log.count == 1)
        let row = try #require(loaded?.log.first)
        #expect(row.text == "hello from v1")
        #expect(row.messageId == Data(repeating: 1, count: 16))
        #expect(row.replyTo == nil && row.editedAt == nil && row.deletedAt == nil && row.refId == nil)
        #expect(row.reactions.isEmpty)
        // Migration is idempotent on a second open.
        let again = try Database(path: path, rawKey: key)
        try Migrator.run(on: again)
        let v = try again.prepare("PRAGMA user_version;")
        #expect(try v.step())
        #expect(v.columnInt64(0) == Int64(Schema.currentVersion))
    }

    @Test("new columns and reactions round-trip, edits and tombstones persist")
    func roundTrip() throws {
        let store = try SQLiteStorage._bootstrapForTesting(path: tempPath(), rawKey: key)
        defer { SQLiteStorage._resetForTesting() }
        var contact = Contact(identityPub: Data(repeating: 0x0A, count: 33), displayName: "Al",
                              sessionEstablished: true, addedAt: Date())
        try store.upsertContact(contact)
        var row = PersistedMessage(side: .peer, text: "hi", kind: .whisper, bytes: 2,
                                   messageId: Data(repeating: 2, count: 16),
                                   replyTo: Data(repeating: 3, count: 16), refId: Data(repeating: 4, count: 16))
        row.editedAt = Date(timeIntervalSince1970: 1_700_000_100)
        try store.appendContactMessage(contactId: contact.id, row)
        let reactor = Data(repeating: 0x0A, count: 33)
        try store.setReactions(messageRowId: row.id, [
            MessageReaction(reactor: reactor, emoji: "👍", at: Date(timeIntervalSince1970: 1_700_000_200)),
            MessageReaction(reactor: Data(), emoji: "❤️", at: Date(timeIntervalSince1970: 1_700_000_300)),
        ])
        var loaded = try #require(try store.loadContacts().first?.log.first)
        #expect(loaded.replyTo == Data(repeating: 3, count: 16))
        #expect(loaded.refId == Data(repeating: 4, count: 16))
        #expect(loaded.editedAt == Date(timeIntervalSince1970: 1_700_000_100))
        #expect(loaded.reactions.map(\.emoji) == ["👍", "❤️"])
        #expect(loaded.reactions.last?.isMine == true)

        loaded.tombstone(at: Date(timeIntervalSince1970: 1_700_000_400))
        try store.updateContactMessage(contactId: contact.id, loaded)
        try store.setReactions(messageRowId: loaded.id, [])
        let after = try #require(try store.loadContacts().first?.log.first)
        #expect(after.deletedAt == Date(timeIntervalSince1970: 1_700_000_400))
        #expect(after.text.isEmpty && after.reactions.isEmpty && after.replyTo == nil && after.editedAt == nil)

        // Local delete removes the row and its reactions.
        try store.setReactions(messageRowId: after.id, [MessageReaction(reactor: Data(), emoji: "👍", at: Date())])
        try store.deleteMessage(id: after.id)
        contact = try #require(try store.loadContacts().first)
        #expect(contact.log.isEmpty)
        let orphan = try store.db.prepare("SELECT COUNT(*) FROM message_reactions;")
        #expect(try orphan.step())
        #expect(orphan.columnInt64(0) == 0)
    }

    @Test("PersistedMessage JSON from before message actions still decodes")
    func legacyCodable() throws {
        let legacy = """
        {"id":"\(UUID().uuidString)","side":"peer","text":"old","kind":"whisper","bytes":3,"timestamp":700000000}
        """
        let m = try JSONDecoder().decode(PersistedMessage.self, from: Data(legacy.utf8))
        #expect(m.text == "old" && m.replyTo == nil && m.reactions.isEmpty && m.deletedAt == nil)
    }
}
