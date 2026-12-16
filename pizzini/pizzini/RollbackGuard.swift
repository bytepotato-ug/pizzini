import Foundation
import PizziniCryptoCore
import PizziniDB

// Detecting that the local state went back in time. The design, the decision table and the reasons are in
// `storage-core/src/rollback.rs` (the Rust core and the Android app use the same rules, on the same database rows);
// docs/PROTOCOL.md 21.6 and docs/MAC.md say what the Swift app does.
//
// In short: the `meta` row `rollback.gen` (ASCII decimal in the blob) is raised by TEMP triggers on every insert, update and delete
// of every table except the two with message rows, inside the transaction of the change. The same number is kept in a Keychain item that is device only, not
// synced and not in a backup, and is written AFTER each commit that changed something (`Database.onCommitted`). At open the
// database must not be older than the item. A database that is ahead of the item is a crash between the commit and the write: no alarm.
//
// What the app does on a regression (fail safe): the sessions are dropped like after a restored backup before anything connects
// (`ChatStore.recoverFromRollback`), a session refresh towards every contact is owed (the post import task "restore"), the
// restored primary waits for the newest own device list, and the user gets one calm notice. The owed work is recorded in the
// database (`rollback.task`, `rollback.notice`) until it has been done, so a launch that dies in between continues it.

/// What the counter outside the database holds. `invalid` is something that is there but cannot be read as a counter.
nonisolated enum RollbackCounterRead: Equatable {
    case missing
    case value(UInt64)
    case invalid
    /// The item could not be read (for example before the first unlock after a restart). Not the same as `missing`: it says
    /// nothing about the counter, so it must never be taken for a rollback.
    case unavailable(OSStatus)
}

nonisolated enum RollbackVerdict: Equatable {
    /// A new, wiped, or pre guard database: the counter now follows it.
    case initialized
    case inSync
    /// The database was ahead of the counter (a crash between the commit and the write). No alarm.
    case caughtUp
    /// The database is older than what this device committed, or the counter cannot be trusted.
    case regressed(database: UInt64?, seen: UInt64?)
    /// The counter could not be read, so there is nothing to compare with. Neither an alarm nor a new baseline.
    case unavailable(OSStatus)

    var isRegression: Bool {
        if case .regressed = self { return true }
        return false
    }
}

/// The number kept outside the database.
nonisolated protocol RollbackCounterStore: AnyObject {
    func load() -> RollbackCounterRead
    /// True when it is durable.
    func store(_ generation: UInt64) -> Bool
}

/// A Keychain item: `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, not synchronized (both asserted by `Keychain.write`), so it is
/// neither in an iCloud or an iTunes backup nor moved to another device. First unlock is enough: a wake from a background refresh
/// while the phone is locked has to be able to commit. 9 bytes: a version and the big endian generation.
nonisolated final class KeychainRollbackCounter: RollbackCounterStore {
    static let account = "rollback.generation"
    private static let version: UInt8 = 1

    func load() -> RollbackCounterRead {
        let d: Data
        switch Keychain.lookup(account: Self.account) {
        case .found(let data): d = data
        case .notFound: return .missing
        case .unavailable(let status): return .unavailable(status)
        }
        guard d.count == 9, d[d.startIndex] == Self.version else { return .invalid }
        var v: UInt64 = 0
        for b in d.dropFirst() { v = v << 8 | UInt64(b) }
        return .value(v)
    }

    func store(_ generation: UInt64) -> Bool {
        var d = Data([Self.version])
        for shift in stride(from: 56, through: 0, by: -8) { d.append(UInt8((generation >> UInt64(shift)) & 0xFF)) }
        return Keychain.write(d, account: Self.account)
    }

    static func erase() {
        _ = Keychain.delete(account: account)
    }
}

/// Writes the generation out after a commit and remembers whether that worked.
nonisolated final class RollbackTracker {
    let counter: RollbackCounterStore
    private(set) var lastWritten: UInt64?
    private(set) var failing = false

    init(counter: RollbackCounterStore) {
        self.counter = counter
    }

    func push(_ generation: UInt64) {
        if lastWritten == generation, !failing { return }
        if counter.store(generation) {
            lastWritten = generation
            failing = false
        } else {
            failing = true
        }
    }
}

nonisolated enum RollbackGuard {
    static let generationKey = "rollback.gen"
    static let taskKey = "rollback.task"
    static let noticeKey = "rollback.notice"

    /// The two tables with the message rows: the bulk of an import, no ratchet, token, device, block, group or ledger state. Every commit
    /// that matters here writes one of the other tables as well (the libsignal blob, a contact, the outbox, the ledger); a commit that
    /// changed only message bodies or reactions does not raise the generation by itself. Same list as `UNCOUNTED_TABLES` in Rust.
    static let uncountedTables: Set<String> = ["messages", "message_reactions"]

    /// The decision table of `rollback.rs::decide`.
    static func decide(database: UInt64?, outside: RollbackCounterRead, identity: Bool) -> RollbackVerdict {
        if case .unavailable(let status) = outside { return .unavailable(status) }
        switch (database, outside) {
        case (nil, .missing):
            return .initialized
        case (nil, _) where !identity:
            return .initialized
        case (nil, .value(let s)):
            return .regressed(database: nil, seen: s)
        case (nil, _):
            return .regressed(database: nil, seen: nil)
        case (let d?, .missing), (let d?, .invalid):
            return .regressed(database: d, seen: nil)
        case (let d?, .value(let s)):
            if d < s { return .regressed(database: d, seen: s) }
            return d == s ? .inSync : .caughtUp
        case (_, .unavailable(let status)):
            return .unavailable(status)
        }
    }

    static func readGeneration(_ db: Database) throws -> UInt64? {
        let s = try db.prepare("SELECT value FROM meta WHERE key = ?;")
        try s.bind(generationKey, at: 1)
        guard try s.step() else { return nil }
        guard let b = s.columnBlob(0), let text = String(data: b, encoding: .utf8) else { return nil }
        return UInt64(text)
    }

    static func hasIdentity(_ db: Database) throws -> Bool {
        let s = try db.prepare("SELECT 1 FROM device_store WHERE id = 1;")
        return try s.step()
    }

    static func metaExists(_ db: Database, _ key: String) throws -> Bool {
        let s = try db.prepare("SELECT 1 FROM meta WHERE key = ?;")
        try s.bind(key, at: 1)
        return try s.step()
    }

    static func putMeta(_ db: Database, _ key: String, _ value: String) throws {
        let s = try db.prepare("""
            INSERT INTO meta (key, value) VALUES (?, CAST(? AS BLOB))
            ON CONFLICT(key) DO UPDATE SET value = excluded.value;
        """)
        try s.bind(key, at: 1).bind(value, at: 2).run()
    }

    static func deleteMeta(_ db: Database, _ key: String) throws {
        try db.prepare("DELETE FROM meta WHERE key = ?;").bindAll(key).run()
    }

    /// Make sure the row exists (at least 1) and raise nothing else.
    static func ensureRow(_ db: Database, current: UInt64?) throws {
        if current == nil { try putMeta(db, generationKey, "1") }
    }

    /// Make the connection raise the generation on every write. TEMP triggers: they live on the connection only, so the schema in
    /// `sqlite_master` (and with it the Rust core's schema comparison and the fixtures) is untouched. Idempotent; run at every open,
    /// after the migrations and before the first write.
    static func installTriggers(_ db: Database) throws {
        let s = try db.prepare("SELECT name FROM main.sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name;")
        var tables: [String] = []
        while try s.step() { if let n = s.columnText(0) { tables.append(n) } }
        let raise = "UPDATE meta SET value = CAST(CAST(value AS INTEGER) + 1 AS BLOB) WHERE key = 'rollback.gen';"
        var sql = ""
        for t in tables where !uncountedTables.contains(t) {
            let q = t.replacingOccurrences(of: "\"", with: "\"\"")
            for (tag, event, ref) in [("i", "INSERT", "NEW"), ("u", "UPDATE", "NEW"), ("d", "DELETE", "OLD")] {
                let when = t == "meta" ? " WHEN \(ref).key NOT LIKE 'rollback.%'" : ""
                sql += "CREATE TEMP TRIGGER IF NOT EXISTS \"pz_rb_\(tag)_\(q)\" AFTER \(event) ON main.\"\(q)\"\(when) BEGIN \(raise) END;\n"
            }
        }
        try db.execute(sql)
    }

    /// `attach` found the counter unreadable and changed nothing.
    struct CounterUnavailable: Error, Equatable {
        let status: OSStatus
    }

    struct Attached {
        let verdict: RollbackVerdict
        let tracker: RollbackTracker
    }

    /// Compare, install, record what a regression owes, and start following commits. Never raises the generation of an
    /// ordinary open. Throws only on a database error.
    static func attach(to db: Database, counter: RollbackCounterStore, now: Date = Date()) throws -> Attached {
        let found = try readGeneration(db)
        let outside = counter.load()
        // An unreadable counter is not a regression, and it is not a missing counter either: do not alarm, and do not write a new
        // baseline over a counter that may be there. The caller keeps the guard off for this open.
        if case .unavailable(let status) = outside { throw CounterUnavailable(status: status) }
        let verdict = decide(database: found, outside: outside, identity: try hasIdentity(db))
        try ensureRow(db, current: found)
        try installTriggers(db)
        if case .regressed(let d, let s) = verdict {
            let notice = "\(Int64(now.timeIntervalSince1970 * 1000)),\(d.map { Int64($0) } ?? -1),\(s.map { Int64($0) } ?? -1)"
            // The new baseline lies above every generation this device ever wrote down, so no older copy (this one again, or another
            // one from between) can pass later as "in sync".
            let floor = max(d ?? 0, s ?? 0) + 1
            try db.transaction { tx in
                try putMeta(tx, noticeKey, notice)
                try putMeta(tx, taskKey, "restore")
                try putMeta(tx, generationKey, String(max(try readGeneration(tx) ?? 0, floor)))
            }
        }
        let tracker = RollbackTracker(counter: counter)
        // The baseline: the counter follows the database from here on.
        if let g = try readGeneration(db) { tracker.push(g) }
        db.observeCommits { db in
            if let g = try? readGeneration(db) { tracker.push(g) }
        }
        return Attached(verdict: verdict, tracker: tracker)
    }
}
