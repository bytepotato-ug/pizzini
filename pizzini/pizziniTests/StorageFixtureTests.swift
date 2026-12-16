import Foundation
import PizziniDB
import Testing
@testable import pizzini

// Fixture producer and consumer for the Rust storage crate (`storage-core/`).
//
// `writeFixtures` creates one SQLCipher database per historic schema version
// (v1 to v6) with the real `Database` and `Migrator`, fills every table with
// deterministic rows, and writes a neutral JSON dump next to each file plus
// `cipher.json` (the SQLCipher settings of the Swift connection). The Rust side
// opens these files byte for byte and must produce the same dumps.
// `readsRustDatabase` goes the other way: it opens a database written by Rust
// and requires the same dump and working loaders. The format is documented in
// `storage-core/tests/fixtures/README.md`.

// MARK: - Layout

private enum FixtureLayout {
    /// Repo root, resolved from this file: <root>/pizzini/pizziniTests/<file>.
    static let root: URL = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()

    static let fixtures = root.appendingPathComponent("storage-core/tests/fixtures", isDirectory: true)
    static let ios = fixtures.appendingPathComponent("ios", isDirectory: true)
    static let rust = fixtures.appendingPathComponent("rust", isDirectory: true)

    static let rustDB = rust.appendingPathComponent("rust_v6.db")
    static let rustDump = rust.appendingPathComponent("rust_v6.dump.json")

    /// The test key: 0x00, 0x01, ..., 0x1f.
    static let key = Data((0..<32).map { UInt8($0) })
}

// MARK: - Deterministic value helpers

private func fx(_ seed: Int, _ n: Int) -> Data {
    Data((0..<n).map { UInt8(truncatingIfNeeded: seed &* 31 &+ $0) })
}

private func fxUUID(_ n: Int) -> UUID {
    UUID(uuidString: String(format: "00000000-0000-4000-8000-%012x", n))!
}

private func uuidData(_ u: UUID) -> Data {
    withUnsafeBytes(of: u.uuid) { Data($0) }
}

/// Fixed instant, `n` seconds after 2023-11-14T22:13:20Z.
private func T(_ n: Int) -> Date { Date(timeIntervalSince1970: 1_700_000_000 + Double(n)) }
private func ms(_ n: Int) -> Int64 { (1_700_000_000 + Int64(n)) * 1000 }

private func hexString(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

private func run(_ db: Database, _ sql: String, _ args: SQLBindable?...) throws {
    let s = try db.prepare(sql)
    for (i, a) in args.enumerated() { try s.bind(a, at: Int32(i + 1)) }
    try s.run()
}

// MARK: - Neutral dump

private enum FixtureDump {
    /// {"user_version": N, "tables": {name: {"columns": [...], "rows": [[...]]}}}
    /// null -> null, integer -> number, text -> {"t": s}, blob -> {"b": hex}.
    static func dump(_ db: Database) throws -> [String: Any] {
        var tables: [String: Any] = [:]
        let names = try db.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name;"
        )
        var tableNames: [String] = []
        while try names.step() { tableNames.append(names.columnText(0) ?? "") }

        for name in tableNames {
            let info = try db.prepare("SELECT name, pk FROM pragma_table_info('\(name)') ORDER BY cid;")
            var columns: [String] = []
            var pks: [(Int, String)] = []
            while try info.step() {
                let c = info.columnText(0) ?? ""
                columns.append(c)
                let pk = info.columnInt(1)
                if pk > 0 { pks.append((pk, c)) }
            }
            let quotedCols = columns.map { "\"\($0)\"" }.joined(separator: ", ")
            let order = pks.isEmpty
                ? "rowid"
                : pks.sorted { $0.0 < $1.0 }.map { "\"\($0.1)\"" }.joined(separator: ", ")
            let q = try db.prepare("SELECT \(quotedCols) FROM \"\(name)\" ORDER BY \(order);")
            var rows: [[Any]] = []
            while try q.step() {
                var row: [Any] = []
                for i in 0..<Int32(columns.count) {
                    switch q.columnKind(i) {
                    case .null: row.append(NSNull())
                    case .integer: row.append(NSNumber(value: q.columnInt64(i)))
                    case .real: row.append(NSNumber(value: q.columnDouble(i)))
                    case .text: row.append(["t": q.columnText(i) ?? ""])
                    case .blob: row.append(["b": hexString(q.columnBlob(i) ?? Data())])
                    }
                }
                rows.append(row)
            }
            tables[name] = ["columns": columns, "rows": rows] as [String: Any]
        }
        let uv = try db.prepare("PRAGMA user_version;")
        _ = try uv.step()
        return ["user_version": NSNumber(value: uv.columnInt64(0)), "tables": tables]
    }

    static func jsonData(_ obj: Any) throws -> Data {
        try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes])
    }

    /// Round trip through JSON so numbers and nesting have one canonical type.
    static func canonical(_ obj: Any) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: jsonData(obj)) as! [String: Any]
    }

    /// First difference between two canonical dumps, or nil when equal.
    static func firstDifference(_ a: [String: Any], _ b: [String: Any]) -> String? {
        if NSDictionary(dictionary: a).isEqual(to: b) { return nil }
        if let ua = a["user_version"] as? NSNumber, let ub = b["user_version"] as? NSNumber, ua != ub {
            return "user_version \(ua) vs \(ub)"
        }
        let ta = a["tables"] as? [String: Any] ?? [:]
        let tb = b["tables"] as? [String: Any] ?? [:]
        if Set(ta.keys) != Set(tb.keys) {
            return "table sets differ: \(Set(ta.keys).symmetricDifference(Set(tb.keys)).sorted())"
        }
        for name in ta.keys.sorted() {
            let x = ta[name] as? [String: Any] ?? [:]
            let y = tb[name] as? [String: Any] ?? [:]
            if !NSArray(array: x["columns"] as? [Any] ?? []).isEqual(to: y["columns"] as? [Any] ?? []) {
                return "\(name): columns differ \(x["columns"] ?? "") vs \(y["columns"] ?? "")"
            }
            let rx = x["rows"] as? [[Any]] ?? []
            let ry = y["rows"] as? [[Any]] ?? []
            if rx.count != ry.count { return "\(name): row count \(rx.count) vs \(ry.count)" }
            for i in 0..<rx.count where !NSArray(array: rx[i]).isEqual(to: ry[i]) {
                return "\(name): row \(i) differs: \(rx[i]) vs \(ry[i])"
            }
        }
        return "unknown difference"
    }

    static func rowCount(_ dump: [String: Any], _ table: String) -> Int {
        let t = (dump["tables"] as? [String: Any])?[table] as? [String: Any]
        return (t?["rows"] as? [Any])?.count ?? 0
    }

    static func rows(_ dump: [String: Any], _ table: String) -> [[Any]] {
        let t = (dump["tables"] as? [String: Any])?[table] as? [String: Any]
        return t?["rows"] as? [[Any]] ?? []
    }
}

// MARK: - SQLCipher settings of an open connection

private enum CipherInfo {
    private static let names = [
        "cipher_version", "cipher_provider", "cipher_provider_version",
        "cipher_page_size", "kdf_iter", "cipher_kdf_algorithm", "cipher_hmac_algorithm",
        "cipher_use_hmac", "cipher_plaintext_header_size", "cipher_hmac_pgno",
        "cipher_hmac_salt_mask", "cipher_memory_security", "cipher_compatibility",
        "cipher_default_kdf_iter", "cipher_default_page_size", "cipher_default_kdf_algorithm",
        "cipher_default_hmac_algorithm", "cipher_default_use_hmac",
        "cipher_default_plaintext_header_size", "cipher_default_hmac_pgno",
        "cipher_default_hmac_salt_mask",
        "page_size", "journal_mode", "synchronous", "foreign_keys", "secure_delete",
        "busy_timeout", "auto_vacuum", "encoding", "wal_autocheckpoint", "locking_mode",
        "user_version", "application_id",
    ]

    static func read(_ db: Database) throws -> [String: Any] {
        var out: [String: Any] = [:]
        for name in names { out[name] = pragma(db, name) }
        out["cipher_integrity_check"] = pragma(db, "cipher_integrity_check")
        let v = try db.prepare("SELECT sqlite_version();")
        _ = try v.step()
        out["sqlite_version"] = v.columnText(0) ?? ""
        return out
    }

    /// "" when the pragma returns no row (also what an unknown pragma does),
    /// the text of the first column for one row, an array for several.
    private static func pragma(_ db: Database, _ name: String) -> Any {
        do {
            let s = try db.prepare("PRAGMA \(name);")
            var rows: [String] = []
            while try s.step() {
                switch s.columnKind(0) {
                case .null: rows.append("NULL")
                case .integer: rows.append(String(s.columnInt64(0)))
                case .real: rows.append(String(s.columnDouble(0)))
                case .text: rows.append(s.columnText(0) ?? "")
                case .blob: rows.append(hexString(s.columnBlob(0) ?? Data()))
                }
            }
            if rows.isEmpty { return "" }
            return rows.count == 1 ? rows[0] : rows
        } catch {
            return "unavailable: \(error)"
        }
    }
}

// MARK: - Fixture builder

@MainActor
private enum FixtureBuilder {
    struct Built {
        let dump: [String: Any]
        let cipher: [String: Any]
    }

    /// Create `path` at schema `version`, fill it, close it single file.
    static func build(version: Int, at path: String, key: Data = FixtureLayout.key) throws -> Built {
        for suffix in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: path + suffix) }

        let built: Built
        if version == 6 {
            // The v6 fixture is a historic version: stop at 6 so later migrations do not change its dump.
            let store = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key, migrateTo: 6)
            try populateV6(store)
            built = try finish(store.db)
            SQLiteStorage._resetForTesting()
        } else {
            let db = try Database(path: path, rawKey: key)
            try Migrator.run(on: db, target: Int32(version))
            try populateRaw(db, version: version)
            built = try finish(db)
        }
        #expect(!FileManager.default.fileExists(atPath: path + "-wal"), "\(path)-wal left behind")
        #expect(!FileManager.default.fileExists(atPath: path + "-shm"), "\(path)-shm left behind")
        return built
    }

    private static func finish(_ db: Database) throws -> Built {
        let dump = try FixtureDump.canonical(FixtureDump.dump(db))
        let cipher = try CipherInfo.read(db)
        let cp = try db.prepare("PRAGMA wal_checkpoint(TRUNCATE);")
        while try cp.step() {}
        return Built(dump: dump, cipher: cipher)
    }

    // MARK: Raw population (v1 to v5)

    static func populateRaw(_ db: Database, version v: Int) throws {
        try db.transaction { tx in
            try rawBase(tx, version: v)
            if v >= 2 { try rawV2(tx) }
            if v >= 3 { try rawV3(tx) }
            if v >= 4 { try rawV4(tx) }
            if v >= 5 { try rawV5(tx) }
        }
    }

    private static let contactA = fxUUID(0xC1)
    private static let contactB = fxUUID(0xC2)
    private static let group1 = fx(0x40, 16)
    private static let group2 = fx(0x41, 16)
    private static let peer1 = fx(0x10, 33)
    private static let peer2 = fx(0x20, 33)
    private static let peer3 = fx(0x30, 33)

    private static func rawBase(_ db: Database, version v: Int) throws {
        try run(db, "INSERT INTO meta (key, value) VALUES (?, ?);", "fixture_name", Data("pizzini-ios-fixture".utf8))
        try run(db, "INSERT INTO meta (key, value) VALUES (?, ?);", "fixture_blob", fx(1, 4))

        let qr = v % 2 == 0
        try run(db, """
            INSERT INTO settings (id, relay_host, onboarding_completed, biometric_lock_enabled,
                auto_lock_timeout, quicklook_preview_enabled, panic_mode_enabled,
                qr_block_effective, qr_block_tested_os_version, contacts_before_groups,
                in_app_haptics_enabled, default_read_receipts_enabled, notifications_muted)
            VALUES (1, ?, 1, 1, 'fiveMinutes', 2, 0, ?, ?, 1, 1, 1, 0);
        """, "relay.example.invalid", qr ? Int64(1) : nil, qr ? "26.0.1" : nil)

        try run(db, "INSERT INTO device_store (id, blob, updated_at) VALUES (1, ?, ?);",
                Data([0x00, 0xff, 0x00, 0x01]) + fx(7, 60), ms(5))

        let contactSQL = """
            INSERT INTO contacts (id, identity_pub, display_name, session_established,
                last_message_at, last_seen_at, added_at, last_chain_served_at, ttl_seconds,
                read_receipts_mode, peer_verify_key, last_bundle_served_at, added_via,
                verified_at, muted_at, outbound_token_chain)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """
        try run(db, contactSQL, uuidData(contactA), peer1, "Alice \u{00DC}n\u{00EF}", Int64(1),
                ms(100), ms(101), ms(1), ms(50), Int64(604_800), "always_on", fx(0x11, 33), ms(51),
                "pasted_text", ms(52), ms(53), fx(1, 16) + fx(2, 32) + fx(3, 32) + Data([0, 0, 0, 64, 0, 0, 0, 3]))
        try run(db, contactSQL, uuidData(contactB), peer2, "Bob \u{1F642}", Int64(0),
                nil, nil, ms(2), nil, Int64(86_400), "follow_default", nil, nil, "qr_scan", nil, nil, nil)

        try run(db, "INSERT INTO blocked_identities (identity_pub, blocked_at) VALUES (?, ?);", fx(0x70, 33), ms(30))
        try run(db, "INSERT INTO blocked_identities (identity_pub, blocked_at) VALUES (?, ?);", fx(0x71, 33), ms(31))

        let groupSQL = """
            INSERT INTO groups (id, display_name, created_at, current_epoch, last_op_digest,
                last_seen_at, last_message_at, my_current_distribution_id, sent_since_rotation,
                last_rotated_at, my_skdm_recipients, pending_invitation)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """
        try run(db, groupSQL, group1, "Wochenend \u{1F3D4}", ms(10), Int64(7), fx(0x50, 32), ms(20), ms(21),
                uuidData(fxUUID(0xD1)), Int64(5), ms(11), fx(0x60, 33) + fx(0x61, 33), Int64(0))
        try run(db, groupSQL, group2, "Leer", ms(12), Int64(-1), Data(), nil, nil, nil, Int64(0), ms(12), Data(), Int64(1))

        let memberSQL = """
            INSERT INTO group_members (group_id, peer_id, display_name, role, joined_at_epoch,
                status, added_by, current_distribution_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        """
        try run(db, memberSQL, group1, peer1, "Alice", "admin", Int64(0), "active", nil, uuidData(fxUUID(0xD2)))
        try run(db, memberSQL, group1, peer2, "Bob", "member", Int64(2), "pendingSKDM", peer1, nil)
        try run(db, memberSQL, group1, peer3, "Carol", "member", Int64(3), "removed", peer1, uuidData(fxUUID(0xD3)))
        try run(db, memberSQL, group2, peer1, "Alice", "admin", Int64(0), "active", nil, nil)
        try run(db, memberSQL, group2, peer2, "Bob", "member", Int64(1), "active", peer1, nil)

        try rawGroupExtras(db)

        // Messages: 1:1 and group, with and without attachment metadata.
        try rawMessage(db, id: 0xA1, contact: contactA, group: nil, side: "me", text: "hello \u{00E4}\u{00F6}\u{00FC}",
                       kind: "whisper", bytes: 12, ts: 100, messageId: fx(0x80, 16), readAt: 105)
        try rawMessage(db, id: 0xA2, contact: contactA, group: nil, side: "peer", text: "", kind: "attachment",
                       bytes: 0, ts: 101, messageId: nil, readAt: nil,
                       attachment: (fx(0x81, 16), "photo.jpg", 123_456, "image/jpeg", "mediaStripAndWarn", "att/photo.jpg", true))
        try rawMessage(db, id: 0xA3, contact: contactA, group: nil, side: "me", text: "second", kind: "preKey",
                       bytes: 6, ts: 101, messageId: fx(0x82, 16), readAt: nil,
                       attachment: (fx(0x83, 16), "notes.txt", 0, "text/plain", "textFamily", nil, false))
        try rawMessage(db, id: 0xA4, contact: contactB, group: nil, side: "peer", text: "joined", kind: "system",
                       bytes: 0, ts: 102, messageId: nil, readAt: nil)
        try rawMessage(db, id: 0xB1, contact: nil, group: group1, side: "peer", text: "group hi", kind: "whisper",
                       bytes: 8, ts: 103, messageId: nil, readAt: nil, sender: peer2, groupMsg: fx(0x84, 16))
        try rawMessage(db, id: 0xB2, contact: nil, group: group1, side: "me", text: "group reply", kind: "whisper",
                       bytes: 11, ts: 104, messageId: fx(0x85, 16), readAt: 106, groupMsg: fx(0x86, 16))
        try rawMessage(db, id: 0xB3, contact: nil, group: group2, side: "peer", text: "empty group", kind: "system",
                       bytes: 0, ts: 104, messageId: nil, readAt: nil)

        let outSQL = """
            INSERT INTO outbox (message_id, recipient_peer_id, sealed_ciphertext, token, ttl, sent_at,
                retries, delivered_at, failed_at, relayed_at, attachment_id, chunk_index, chunk_count,
                group_message_id, read_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """
        try run(db, outSQL, fx(0x80, 16), peer1, fx(0x90, 100), fx(0x91, 52), Int64(86_400), ms(100), Int64(2),
                ms(102), ms(103), ms(101), fx(0x81, 16), Int64(1), Int64(4), fx(0x86, 16), ms(104))
        try run(db, outSQL, fx(0x82, 16), peer1, fx(0x92, 10), Data(), Int64(3600), ms(101), Int64(0),
                nil, nil, nil, nil, nil, nil, nil, nil)
        try run(db, outSQL, fx(0x85, 16), peer2, fx(0x93, 33), fx(0x94, 52), Int64(7200), ms(104), Int64(1),
                nil, nil, ms(105), nil, nil, nil, fx(0x86, 16), nil)
    }

    /// Pending ops and op digests: no mutator exists for these two tables.
    private static func rawGroupExtras(_ db: Database) throws {
        let opSQL = "INSERT INTO group_pending_ops (group_id, received_at, op_bytes) VALUES (?, ?, ?);"
        try run(db, opSQL, group1, ms(40), fx(0xA0, 70))
        try run(db, opSQL, group1, ms(41), fx(0xA1, 71))
        try run(db, opSQL, group2, ms(42), fx(0xA2, 72))
        let digestSQL = "INSERT INTO group_op_digests (group_id, epoch, digest) VALUES (?, ?, ?);"
        try run(db, digestSQL, group1, Int64(5), fx(0xB0, 32))
        try run(db, digestSQL, group1, Int64(6), fx(0xB1, 32))
        try run(db, digestSQL, group1, Int64(7), fx(0xB2, 32))
        try run(db, digestSQL, group2, Int64(-1), fx(0xB3, 32))
    }

    private typealias Att = (id: Data, name: String, size: Int64, mime: String, tier: String, path: String?, inbound: Bool)

    private static func rawMessage(
        _ db: Database, id: Int, contact: UUID?, group: Data?, side: String, text: String, kind: String,
        bytes: Int64, ts: Int, messageId: Data?, readAt: Int?, sender: Data? = nil, groupMsg: Data? = nil,
        attachment: Att? = nil
    ) throws {
        try run(db, """
            INSERT INTO messages (id, contact_id, group_id, side, text, kind, bytes, timestamp, message_id,
                read_at, sender_peer_id, group_message_id, attachment_id, attachment_filename,
                attachment_byte_size, attachment_mime, attachment_tier, attachment_sandbox_path,
                attachment_is_inbound)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """, uuidData(fxUUID(id)), contact.map { uuidData($0) }, group, side, text, kind, bytes, ms(ts), messageId,
                readAt.map { ms($0) }, sender, groupMsg, attachment?.id, attachment?.name, attachment?.size,
                attachment?.mime, attachment?.tier, attachment?.path, attachment?.inbound)
    }

    private static func rawV2(_ db: Database) throws {
        try run(db, "UPDATE messages SET reply_to = ?, edited_at = ?, ref_id = ? WHERE id = ?;",
                fx(0x80, 16), ms(110), fx(0xC0, 16), uuidData(fxUUID(0xA3)))
        try run(db, "UPDATE messages SET deleted_at = ?, text = '' WHERE id = ?;", ms(111), uuidData(fxUUID(0xA2)))
        try run(db, "UPDATE messages SET ref_id = ? WHERE id = ?;", fx(0xC1, 16), uuidData(fxUUID(0xB2)))
        let reactSQL = "INSERT INTO message_reactions (message_id, reactor, emoji, reacted_at) VALUES (?, ?, ?, ?);"
        try run(db, reactSQL, uuidData(fxUUID(0xA1)), Data(), "\u{1F44D}", ms(120))
        try run(db, reactSQL, uuidData(fxUUID(0xA1)), peer1, "\u{2764}\u{FE0F}", ms(121))
        try run(db, reactSQL, uuidData(fxUUID(0xB2)), peer2, "", ms(122))
    }

    private static func rawV3(_ db: Database) throws {
        let t = "INSERT INTO action_tombstones (scope, ref, author, expires_at) VALUES (?, ?, ?, ?);"
        try run(db, t, peer1, fx(0xD0, 16), peer1, ms(900))
        try run(db, t, group1, fx(0xD1, 16), peer2, ms(901))
        let p = """
            INSERT INTO action_pending (scope, target, author, kind, text, sent_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?);
        """
        try run(db, p, peer1, fx(0xD2, 16), peer1, Int64(1), "edited text \u{00DF}", ms(130), ms(902))
        try run(db, p, group1, fx(0xD3, 16), peer2, Int64(2), nil, ms(131), ms(903))
    }

    private static func rawV4(_ db: Database) throws {
        let s = "INSERT INTO session_refresh_log (peer, kind, attempted_at) VALUES (?, ?, ?);"
        try run(db, s, peer1, Int64(0), ms(140))
        try run(db, s, peer1, Int64(1), ms(141))
        try run(db, s, peer2, Int64(0), ms(142))
    }

    private static func rawV5(_ db: Database) throws {
        let h = "INSERT INTO held_messages (scope, kind, text, reply_to, created_at) VALUES (?, ?, ?, ?, ?);"
        try run(db, h, uuidData(contactA), Int64(0), "held one", nil, ms(150))
        try run(db, h, group1, Int64(1), "held two \u{1F600}", fx(0xE0, 16), ms(151))
    }

    // MARK: v6: real mutators plus raw SQL where none exists

    static func populateV6(_ store: SQLiteStorage) throws {
        try store.upsertSettings(AppState(
            relayHost: "relay.example.invalid",
            onboardingCompleted: true,
            biometricLockEnabled: true,
            autoLockTimeout: .fiveMinutes,
            attachmentPreviewMode: .inlineThumbnail,
            panicModeEnabled: false,
            qrBlockEffective: true,
            qrBlockTestedOSVersion: "26.0.1",
            contactsBeforeGroups: true,
            inAppHapticsEnabled: true,
            defaultReadReceiptsEnabled: true,
            notificationsMuted: false,
        ))
        try store.upsertBlockedIdentity(fx(0x70, 33), at: T(30))
        try store.upsertBlockedIdentity(fx(0x71, 33), at: T(31))
        try store.saveDeviceStore(Data([0x00, 0xff, 0x00, 0x01]) + fx(7, 60))
        try run(store.db, "UPDATE device_store SET updated_at = ? WHERE id = 1;", ms(5))

        // Contacts.
        try store.upsertContact(Contact(
            id: contactA, identityPub: peer1, displayName: "Alice \u{00DC}n\u{00EF}", sessionEstablished: true,
            lastMessageAt: T(100), lastSeenAt: T(101), addedAt: T(1), lastChainServedAt: T(50), ttlSeconds: 604_800,
            readReceiptsMode: .alwaysOn, peerVerifyKey: fx(0x11, 33), lastBundleServedAt: T(51),
            addedVia: .pastedText, verifiedAt: T(52), mutedAt: T(53),
            outboundTokenChain: HashChainToken.Chain(
                chainID: fx(1, 16), seed: fx(2, 32), length: 64, root: fx(3, 32), nextIndex: 3),
        ))
        try store.upsertContact(Contact(
            id: contactB, identityPub: peer2, displayName: "Bob \u{1F642}", sessionEstablished: false,
            addedAt: T(2), ttlSeconds: 86_400,
        ))

        // Groups, members, device chains through upsertGroup; the rest raw.
        try store.upsertGroup(ChatGroup(
            id: group1, displayName: "Wochenend \u{1F3D4}",
            members: [
                GroupMember(peerId: peer1, displayName: "Alice", role: .admin, joinedAtEpoch: 0, status: .active),
                GroupMember(peerId: peer2, displayName: "Bob", role: .member, joinedAtEpoch: 2,
                            status: .pendingSKDM, addedBy: peer1),
                GroupMember(peerId: peer3, displayName: "Carol", role: .member, joinedAtEpoch: 3,
                            status: .removed, addedBy: peer1),
            ],
            createdAt: T(10), currentEpoch: 7, lastOpDigest: fx(0x50, 32), pendingOps: [], log: [],
            lastSeenAt: T(20), lastMessageAt: T(21), myCurrentDistributionId: fxUUID(0xD1),
            memberDistributionIds: [peer1: fxUUID(0xD2), peer3: fxUUID(0xD3)],
            sentSinceRotation: 5, lastRotatedAt: T(11), mySkdmRecipients: [fx(0x60, 33), fx(0x61, 33)],
            recentOpDigests: [:], pendingInvitation: false,
            deviceDistributionIds: [peer1: [2: fxUUID(0xD4), 3: fxUUID(0xD5)], peer2: [5: fxUUID(0xD6)]],
        ))
        try store.upsertGroup(ChatGroup(
            id: group2, displayName: "Leer",
            members: [
                GroupMember(peerId: peer1, displayName: "Alice", role: .admin, joinedAtEpoch: 0, status: .active),
                GroupMember(peerId: peer2, displayName: "Bob", role: .member, joinedAtEpoch: 1,
                            status: .active, addedBy: peer1),
            ],
            createdAt: T(12), currentEpoch: UInt64.max, lastOpDigest: Data(), pendingOps: [], log: [],
            lastSeenAt: nil, lastMessageAt: nil, myCurrentDistributionId: nil, memberDistributionIds: [:],
            sentSinceRotation: 0, lastRotatedAt: T(12), mySkdmRecipients: [], recentOpDigests: [:],
            pendingInvitation: true,
        ))
        try rawGroupExtras(store.db)

        // Messages.
        func msg(_ id: Int, _ side: ChatBubbleSide, _ text: String, _ kind: ChatMessageKind, _ bytes: Int, _ ts: Int,
                 messageId: Data? = nil, readAt: Int? = nil, attachment: AttachmentInfo? = nil,
                 sender: Data? = nil, groupMsg: Data? = nil, replyTo: Data? = nil, refId: Data? = nil) -> PersistedMessage {
            PersistedMessage(
                id: fxUUID(id), side: side, text: text, kind: kind, bytes: bytes, timestamp: T(ts),
                messageId: messageId, readAt: readAt.map { T($0) }, attachment: attachment,
                senderPeerId: sender, groupMessageId: groupMsg, replyTo: replyTo, refId: refId,
            )
        }
        try store.appendContactMessage(contactId: contactA, msg(0xA1, .me, "hello \u{00E4}\u{00F6}\u{00FC}", .whisper, 12, 100,
                                                                messageId: fx(0x80, 16), readAt: 105))
        var a2 = msg(0xA2, .peer, "", .attachment, 0, 101, attachment: AttachmentInfo(
            attachmentId: fx(0x81, 16), filename: "photo.jpg", byteSize: 123_456, mime: "image/jpeg",
            tier: .mediaStripAndWarn, sandboxRelativePath: "att/photo.jpg", isInbound: true))
        a2.deletedAt = T(111)
        try store.appendContactMessage(contactId: contactA, a2)
        var a3 = msg(0xA3, .me, "second", .preKey, 6, 101, messageId: fx(0x82, 16),
                     attachment: AttachmentInfo(attachmentId: fx(0x83, 16), filename: "notes.txt", byteSize: 0,
                                                mime: "text/plain", tier: .textFamily, sandboxRelativePath: nil,
                                                isInbound: false),
                     replyTo: fx(0x80, 16), refId: fx(0xC0, 16))
        a3.editedAt = T(110)
        try store.appendContactMessage(contactId: contactA, a3)
        try store.appendContactMessage(contactId: contactB, msg(0xA4, .peer, "joined", .system, 0, 102))
        try store.appendGroupMessage(groupId: group1, msg(0xB1, .peer, "group hi", .whisper, 8, 103,
                                                          sender: peer2, groupMsg: fx(0x84, 16)))
        try store.appendGroupMessage(groupId: group1, msg(0xB2, .me, "group reply", .whisper, 11, 104,
                                                          messageId: fx(0x85, 16), readAt: 106,
                                                          groupMsg: fx(0x86, 16), refId: fx(0xC1, 16)))
        try store.appendGroupMessage(groupId: group2, msg(0xB3, .peer, "empty group", .system, 0, 104))

        try store.setReactions(messageRowId: fxUUID(0xA1), [
            MessageReaction(reactor: Data(), emoji: "\u{1F44D}", at: T(120)),
            MessageReaction(reactor: peer1, emoji: "\u{2764}\u{FE0F}", at: T(121)),
        ])
        try store.setReactions(messageRowId: fxUUID(0xB2), [MessageReaction(reactor: peer2, emoji: "", at: T(122))])

        try store.saveActionLedger(MessageActionLedger(
            tombstones: [
                .init(scope: peer1, ref: fx(0xD0, 16), author: peer1, expiresAt: T(900)),
                .init(scope: group1, ref: fx(0xD1, 16), author: peer2, expiresAt: T(901)),
            ],
            pending: [
                .init(scope: peer1, target: fx(0xD2, 16), author: peer1, kind: .edit,
                      text: "edited text \u{00DF}", sentAt: T(130), expiresAt: T(902)),
                .init(scope: group1, target: fx(0xD3, 16), author: peer2, kind: .delete,
                      text: nil, sentAt: T(131), expiresAt: T(903)),
            ],
        ))
        try store.recordSessionRefreshLog(peer: peer1, kind: .initiated, at: T(140))
        try store.recordSessionRefreshLog(peer: peer1, kind: .rowShown, at: T(141))
        try store.recordSessionRefreshLog(peer: peer2, kind: .initiated, at: T(142))
        try store.appendHeldMessage(scope: uuidData(contactA), isGroup: false, text: "held one", at: T(150))
        try store.appendHeldMessage(scope: group1, isGroup: true, text: "held two \u{1F600}",
                                    replyTo: fx(0xE0, 16), at: T(151))

        try store.upsertOutboxEntry(OutboxEntry(
            messageId: fx(0x80, 16), recipientPeerId: peer1, sealedCiphertext: fx(0x90, 100), token: fx(0x91, 52),
            ttl: 86_400, sentAt: T(100), retries: 2, deliveredAt: T(102), failedAt: T(103), relayedAt: T(101),
            attachmentId: fx(0x81, 16), chunkIndex: 1, chunkCount: 4, groupMessageId: fx(0x86, 16), readAt: T(104),
            recipientDevice: 2,
            companions: [
                OutboxCompanion(device: 3, sealedCiphertext: fx(0x95, 40), token: fx(0x96, 52)),
                OutboxCompanion(device: 4, sealedCiphertext: fx(0x97, 5), token: Data()),
            ],
        ))
        try store.upsertOutboxEntry(OutboxEntry(
            messageId: fx(0x82, 16), recipientPeerId: peer1, sealedCiphertext: fx(0x92, 10), token: Data(),
            ttl: 3600, sentAt: T(101), retries: 0, deliveredAt: nil, failedAt: nil, relayedAt: nil,
        ))
        try store.upsertOutboxEntry(OutboxEntry(
            messageId: fx(0x85, 16), recipientPeerId: peer2, sealedCiphertext: fx(0x93, 33), token: fx(0x94, 52),
            ttl: 7200, sentAt: T(104), retries: 1, deliveredAt: nil, failedAt: nil, relayedAt: T(105),
            groupMessageId: fx(0x86, 16),
        ))

        // No mutator: meta and the v6 device tables.
        let db = store.db
        try run(db, "INSERT INTO meta (key, value) VALUES (?, ?);", "fixture_name", Data("pizzini-ios-fixture".utf8))
        try run(db, "INSERT INTO meta (key, value) VALUES (?, ?);", "fixture_blob", fx(1, 4))
        let dl = "INSERT INTO device_lists (identity_pub, counter, signed_list, received_at) VALUES (?, ?, ?, ?);"
        try run(db, dl, peer1, Int64(3), fx(0xF0, 120), ms(160))
        try run(db, dl, fx(0x72, 33), Int64(1), fx(0xF1, 90), ms(161))
        let ld = "INSERT INTO linked_devices (device_id, name, added_at, is_local) VALUES (?, ?, ?, ?);"
        try run(db, ld, Int64(1), "iPhone \u{00E4}", ms(1), Int64(1))
        try run(db, ld, Int64(2), "iPad", ms(170), Int64(0))
        let dp = """
            INSERT INTO device_peers (peer_identity, device, session_established, outbound_token_chain,
                last_chain_served_at, last_bundle_served_at)
            VALUES (?, ?, ?, ?, ?, ?);
        """
        try run(db, dp, peer1, Int64(2), Int64(1), fx(1, 16) + fx(2, 32) + fx(3, 32) + Data([0, 0, 0, 64, 0, 0, 0, 9]),
                ms(180), ms(181))
        try run(db, dp, peer2, Int64(3), Int64(0), nil, nil, nil)
        let bl = "INSERT INTO device_backlog (peer_identity, device, message_id, inner, ttl, created_at) VALUES (?, ?, ?, ?, ?, ?);"
        try run(db, bl, peer1, Int64(2), fx(0x80, 16), fx(0xF2, 50), Int64(86_400), ms(190))
        try run(db, bl, peer2, Int64(3), fx(0x82, 16), fx(0xF3, 5), Int64(3600), ms(191))
    }
}

// MARK: - Output files

private enum FixtureOutput {
    static func write(_ obj: Any, _ url: URL) throws {
        var data = try FixtureDump.jsonData(obj)
        data.append(0x0a)
        try data.write(to: url, options: .atomic)
    }

    static func fileInfo(_ url: URL) throws -> [String: Any] {
        let size = (try FileManager.default.attributesOfItem(atPath: url.path)[.size] as? NSNumber)?.intValue ?? -1
        let h = try FileHandle(forReadingFrom: url)
        defer { try? h.close() }
        let head = try h.read(upToCount: 16) ?? Data()
        return ["size": size, "header16_hex": hexString(head)]
    }
}

// MARK: - Tests

@MainActor
@Suite("Storage fixtures for the Rust storage crate", .serialized)
struct StorageFixtureTests {
    /// With `PIZZINI_WRITE_FIXTURES=1` (xcodebuild: `TEST_RUNNER_PIZZINI_WRITE_FIXTURES=1`) the committed fixtures are
    /// rewritten. Without it the same databases are built in a temporary folder and their dumps must equal the committed
    /// ones: a change of the Swift schema or of `SQLiteStorage` that moves the data shows up here, and a normal test run
    /// leaves the working tree clean (the file salts of a rewritten database are random).
    private static var writeEnabled: Bool { ProcessInfo.processInfo.environment["PIZZINI_WRITE_FIXTURES"] == "1" }

    @Test("writeFixtures: v1 to v6 databases, dumps and cipher.json (rewrites them only with PIZZINI_WRITE_FIXTURES=1)")
    func writeFixtures() throws {
        let write = Self.writeEnabled
        let dir = write
            ? FixtureLayout.ios
            : URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("pizzini-fixtures-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { if !write { try? FileManager.default.removeItem(at: dir) } }
        try (hexString(FixtureLayout.key) + "\n").write(to: dir.appendingPathComponent("key.hex"), atomically: true, encoding: .utf8)
        if !write {
            let committed = try String(contentsOf: FixtureLayout.ios.appendingPathComponent("key.hex"), encoding: .utf8)
            #expect(committed == hexString(FixtureLayout.key) + "\n", "key.hex")
        }

        var cipher: [String: Any] = [:]
        var files: [String: Any] = [:]
        for v in 1...6 {
            let file = dir.appendingPathComponent("v\(v).db")
            let built = try FixtureBuilder.build(version: v, at: file.path)
            #expect(built.dump["user_version"] as? Int == v)
            if write {
                try FixtureOutput.write(built.dump, dir.appendingPathComponent("v\(v).dump.json"))
            } else {
                let url = FixtureLayout.ios.appendingPathComponent("v\(v).dump.json")
                let committed = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
                let now = try FixtureDump.canonical(built.dump)
                #expect(FixtureDump.firstDifference(committed, now) == nil, "v\(v): \(FixtureDump.firstDifference(committed, now) ?? "")")
            }
            if v == 6 { cipher = built.cipher }
            files["v\(v).db"] = try FixtureOutput.fileInfo(file)
            for suffix in ["-wal", "-shm"] {
                #expect(!FileManager.default.fileExists(atPath: file.path + suffix))
            }
        }
        cipher["fixtures"] = files
        cipher["key_hex"] = hexString(FixtureLayout.key)
        cipher["key_form"] = "raw 32 bytes, passed to sqlite3_key_v2 as x'<64 hex>' (no PBKDF2 on the key)"
        cipher["opening_pragmas_in_order"] = [
            "cipher_memory_security=ON", "foreign_keys=ON", "secure_delete=ON",
            "trusted_schema=OFF", "cell_size_check=ON", "journal_mode=WAL", "synchronous=FULL", "busy_timeout=5000",
        ]
        try FixtureOutput.write(cipher, dir.appendingPathComponent("cipher.json"))

        // Sanity: every file opens with the key and reports its version.
        for v in 1...6 {
            let db = try Database(path: dir.appendingPathComponent("v\(v).db").path, rawKey: FixtureLayout.key)
            let s = try db.prepare("PRAGMA user_version;")
            _ = try s.step()
            #expect(s.columnInt(0) == v)
        }
        // Reopening in WAL mode must not leave sidecar files either.
        for v in 1...6 {
            let p = dir.appendingPathComponent("v\(v).db").path
            #expect(!FileManager.default.fileExists(atPath: p + "-wal"))
            #expect(!FileManager.default.fileExists(atPath: p + "-shm"))
        }
    }

    @Test("a v1 database migrates to v6 in place, old rows unchanged")
    func migratesV1ToV6() throws {
        let tmp = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("pizzini-fixture-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let original = tmp.appendingPathComponent("v1.db")
        let v1 = try FixtureBuilder.build(version: 1, at: original.path)
        let copy = tmp.appendingPathComponent("v1-copy.db")
        try FileManager.default.copyItem(at: original, to: copy)

        let store = try SQLiteStorage._bootstrapForTesting(path: copy.path, rawKey: FixtureLayout.key, migrateTo: 6)
        let migrated = try FixtureDump.canonical(FixtureDump.dump(store.db))
        // Application loaders must work on the migrated file.
        #expect(try store.loadContacts().count == 2)
        #expect(try store.loadGroups().count == 2)
        #expect(try store.loadOutbox().entries.count == 3)
        SQLiteStorage._resetForTesting()

        #expect(migrated["user_version"] as? Int == 6)
        let oldTables = v1.dump["tables"] as! [String: Any]
        let newTables = migrated["tables"] as! [String: Any]
        for (name, anyOld) in oldTables {
            let old = anyOld as! [String: Any]
            let new = newTables[name] as? [String: Any]
            #expect(new != nil, "table \(name) missing after migration")
            guard let new else { continue }
            let oc = old["columns"] as! [String]
            let nc = new["columns"] as! [String]
            #expect(Array(nc.prefix(oc.count)) == oc, "\(name): old columns must stay a prefix")
            let orows = old["rows"] as! [[Any]]
            let nrows = new["rows"] as! [[Any]]
            #expect(orows.count == nrows.count, "\(name): row count changed")
            for (i, row) in orows.enumerated() where i < nrows.count {
                let head = Array(nrows[i].prefix(oc.count))
                #expect(NSArray(array: head).isEqual(to: row), "\(name) row \(i) changed by migration")
                for extra in nrows[i].dropFirst(oc.count) {
                    #expect(extra is NSNull, "\(name) row \(i): new column must be NULL")
                }
            }
        }
        let addedTables = Set(newTables.keys).subtracting(oldTables.keys)
        #expect(addedTables == [
            "message_reactions", "action_tombstones", "action_pending", "session_refresh_log", "held_messages",
            "device_lists", "linked_devices", "device_peers", "device_backlog", "group_device_chains",
        ])
        for t in addedTables {
            #expect(FixtureDump.rowCount(migrated, t) == 0, "\(t) must be empty after migration")
        }

        let target = FixtureLayout.ios.appendingPathComponent("v1_migrated_to_v6.dump.json")
        if Self.writeEnabled {
            try FileManager.default.createDirectory(at: FixtureLayout.ios, withIntermediateDirectories: true)
            try FixtureOutput.write(migrated, target)
        } else {
            let committed = try JSONSerialization.jsonObject(with: Data(contentsOf: target)) as! [String: Any]
            #expect(FixtureDump.firstDifference(committed, migrated) == nil, "\(FixtureDump.firstDifference(committed, migrated) ?? "")")
        }
    }

    @Test("the committed v6 database opens at the current schema: issued_chains is added empty, every other table unchanged")
    func v6DatabaseMigratesToCurrent() throws {
        let tmp = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("pizzini-fixture-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let copy = tmp.appendingPathComponent("v6-copy.db")
        try FileManager.default.copyItem(at: FixtureLayout.ios.appendingPathComponent("v6.db"), to: copy)

        let store = try SQLiteStorage._bootstrapForTesting(path: copy.path, rawKey: FixtureLayout.key)
        defer { SQLiteStorage._resetForTesting() }
        let now = try FixtureDump.canonical(FixtureDump.dump(store.db))
        #expect(now["user_version"] as? Int == Int(Schema.currentVersion))
        var tables = now["tables"] as! [String: Any]
        #expect(FixtureDump.rowCount(now, "issued_chains") == 0)
        #expect(tables.removeValue(forKey: "issued_chains") != nil)

        let url = FixtureLayout.ios.appendingPathComponent("v6.dump.json")
        let committed = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        let comparable: [String: Any] = ["user_version": committed["user_version"] as Any, "tables": tables]
        #expect(FixtureDump.firstDifference(committed, comparable) == nil, "\(FixtureDump.firstDifference(committed, comparable) ?? "")")
        #expect(try store.loadContacts().count == FixtureDump.rowCount(committed, "contacts"))
    }

    @Test(
        "reads a database written by Rust and requires the same dump",
        .enabled(if: FileManager.default.fileExists(atPath: FixtureLayout.rustDB.path)),
    )
    func readsRustDatabase() throws {
        let tmp = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("pizzini-rust-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        // Work on a copy so the checked in file is never touched.
        let copy = tmp.appendingPathComponent("rust_v6.db")
        try FileManager.default.copyItem(at: FixtureLayout.rustDB, to: copy)
        for suffix in ["-wal", "-shm"] {
            let side = URL(fileURLWithPath: FixtureLayout.rustDB.path + suffix)
            if FileManager.default.fileExists(atPath: side.path) {
                try FileManager.default.copyItem(at: side, to: URL(fileURLWithPath: copy.path + suffix))
            }
        }

        var key = FixtureLayout.key
        let keyFile = FixtureLayout.rust.appendingPathComponent("key.hex")
        if let text = try? String(contentsOf: keyFile, encoding: .utf8) {
            let hex = text.trimmingCharacters(in: .whitespacesAndNewlines)
            #expect(hex.count == 64, "key.hex must hold 64 hex characters")
            var bytes: [UInt8] = []
            var i = hex.startIndex
            while i < hex.endIndex {
                let j = hex.index(i, offsetBy: 2)
                bytes.append(UInt8(hex[i..<j], radix: 16) ?? 0)
                i = j
            }
            key = Data(bytes)
        }

        // The Rust fixture is a schema 6 file: compare it as such, a newer Swift schema is tested separately.
        let store = try SQLiteStorage._bootstrapForTesting(path: copy.path, rawKey: key, migrateTo: 6)
        defer { SQLiteStorage._resetForTesting() }

        // (i) The same neutral dump, exactly.
        let mine = try FixtureDump.canonical(FixtureDump.dump(store.db))
        let expectedData = try Data(contentsOf: FixtureLayout.rustDump)
        let expected = try JSONSerialization.jsonObject(with: expectedData) as! [String: Any]
        let diff = FixtureDump.firstDifference(mine, expected)
        #expect(diff == nil, "Swift dump of the Rust database differs: \(diff ?? "")")
        #expect(mine["user_version"] as? Int == 6)

        // (ii) The real loaders succeed and agree with the dump's row counts.
        let settingsRows = FixtureDump.rowCount(expected, "settings")
        let settings = try store.loadSettings()
        #expect((settings != nil) == (settingsRows > 0))

        let contacts = try store.loadContacts()
        #expect(contacts.count == FixtureDump.rowCount(expected, "contacts"))
        let groups = try store.loadGroups()
        #expect(groups.count == FixtureDump.rowCount(expected, "groups"))
        let logged = contacts.reduce(0) { $0 + $1.log.count } + groups.reduce(0) { $0 + $1.log.count }
        #expect(logged == FixtureDump.rowCount(expected, "messages"))
        let members = groups.reduce(0) { $0 + $1.members.count }
        #expect(members == FixtureDump.rowCount(expected, "group_members"))

        #expect(try store.loadOutbox().entries.count == FixtureDump.rowCount(expected, "outbox"))
        let deviceStore = try store.loadDeviceStore()
        #expect((deviceStore != nil) == (FixtureDump.rowCount(expected, "device_store") > 0))
        let ledger = try store.loadActionLedger()
        #expect(ledger.tombstones.count == FixtureDump.rowCount(expected, "action_tombstones"))
        #expect(ledger.pending.count == FixtureDump.rowCount(expected, "action_pending"))
        #expect(try store.loadBlockedIdentities().count == FixtureDump.rowCount(expected, "blocked_identities"))

        func blob(_ any: Any) -> Data {
            let hex = ((any as? [String: Any])?["b"] as? String) ?? ""
            var out = Data()
            var i = hex.startIndex
            while i < hex.endIndex {
                let j = hex.index(i, offsetBy: 2)
                out.append(UInt8(hex[i..<j], radix: 16) ?? 0)
                i = j
            }
            return out
        }
        // held_messages(id, scope, kind, text, reply_to, created_at)
        let heldRows = FixtureDump.rows(expected, "held_messages")
        var heldCount = 0
        for scope in Set(heldRows.map { blob($0[1]) }) { heldCount += try store.heldMessages(scope: scope).count }
        #expect(heldCount == heldRows.count)
        // session_refresh_log(peer, kind, attempted_at)
        let logRows = FixtureDump.rows(expected, "session_refresh_log")
        var pairs = Set<String>()
        var logCount = 0
        for r in logRows {
            let peer = blob(r[0])
            let kindRaw = (r[1] as? NSNumber)?.int64Value ?? -1
            guard let kind = SQLiteStorage.SessionRefreshLogKind(rawValue: kindRaw) else { continue }
            if pairs.insert("\(hexString(peer))/\(kindRaw)").inserted {
                logCount += try store.sessionRefreshLog(peer: peer, kind: kind, since: .distantPast).count
            }
        }
        #expect(logCount == logRows.count)
    }
}
