import Foundation
import PizziniDB
import Testing
@testable import pizzini

@MainActor
@Suite("Message actions: storage and migration v1 to v2")
struct MessageActionStorageTests {
    private let key = Data(repeating: 0xAB, count: 32)
    private func tempPath() -> String {
        NSTemporaryDirectory() + "pizzini-actions-\(UUID()).sqlite"
    }
    private func bytes(_ u: UUID) -> Data { withUnsafeBytes(of: u.uuid) { Data($0) } }
    private func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

    @Test("schema version is 2 and migrations are contiguous")
    func versions() {
        #expect(Schema.currentVersion == 2)
        #expect(Schema.migrations.map(\.from) == [0, 1])
        #expect(Schema.migrations.map(\.to) == [1, 2])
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
        #expect(v.columnInt64(0) == 2)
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
