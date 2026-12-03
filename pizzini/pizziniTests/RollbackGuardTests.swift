import Foundation
import PizziniCryptoCore
import PizziniDB
import Testing
@testable import pizzini

/// Rollback detection of the local database (`RollbackGuard.swift`; the Rust core and the Android app follow the same rules,
/// `storage-core/src/rollback.rs`): the generation in the database, the counter outside it, the comparison at open, the
/// crash points around a commit, a real rollback (the database FILE copied back), a restore that is no rollback, and what the
/// store does when it was one (`ChatStore.recoverFromRollbackIfOwed`).
@MainActor
@Suite("Rollback detection", .serialized)
struct RollbackGuardTests {
    /// A counter that remembers in memory, can be told to fail, and counts its writes.
    final class MemoryCounter: RollbackCounterStore {
        var value: RollbackCounterRead = .missing
        var failing = false
        var writes = 0
        func load() -> RollbackCounterRead { value }
        func store(_ generation: UInt64) -> Bool {
            if failing { return false }
            value = .value(generation)
            writes += 1
            return true
        }
        var generation: UInt64? {
            if case .value(let g) = value { return g }
            return nil
        }
    }

    private let key = Data(repeating: 0x5A, count: 32)

    private func tempPath() -> String { NSTemporaryDirectory() + "pizzini-rollback-\(UUID()).sqlite" }

    private func openFresh(_ path: String, _ counter: RollbackCounterStore) throws -> SQLiteStorage {
        SQLiteStorage._resetForTesting()
        return try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key, rollbackCounter: counter)
    }

    private func generation(_ s: SQLiteStorage) throws -> UInt64? { try RollbackGuard.readGeneration(s.db) }

    /// Copy the database as one file, like a file level backup of the app container.
    private func image(of s: SQLiteStorage, to dest: String) throws {
        try s.db.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        try? FileManager.default.removeItem(atPath: dest)
        try FileManager.default.copyItem(atPath: s.databasePath, toPath: dest)
    }

    private func putBack(_ image: String, to path: String) throws {
        SQLiteStorage._resetForTesting()
        for ext in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: path + ext) }
        try FileManager.default.copyItem(atPath: image, toPath: path)
    }

    // MARK: - the decision

    @Test("the decision table is the one of the Rust core")
    func decisionTable() {
        typealias G = RollbackGuard
        #expect(G.decide(database: nil, outside: .missing, identity: false) == .initialized)
        #expect(G.decide(database: nil, outside: .missing, identity: true) == .initialized)
        #expect(G.decide(database: nil, outside: .value(9), identity: false) == .initialized)
        #expect(G.decide(database: nil, outside: .value(9), identity: true) == .regressed(database: nil, seen: 9))
        #expect(G.decide(database: nil, outside: .invalid, identity: true) == .regressed(database: nil, seen: nil))
        #expect(G.decide(database: 5, outside: .value(5), identity: true) == .inSync)
        #expect(G.decide(database: 6, outside: .value(5), identity: true) == .caughtUp)
        #expect(G.decide(database: 4, outside: .value(5), identity: true) == .regressed(database: 4, seen: 5))
        #expect(G.decide(database: 4, outside: .missing, identity: true) == .regressed(database: 4, seen: nil))
        #expect(G.decide(database: 4, outside: .invalid, identity: false) == .regressed(database: 4, seen: nil))
    }

    // MARK: - the generation follows commits

    @Test("every kind of write raises the generation and the counter follows after the commit, reads change nothing")
    func generationAndCounterFollow() throws {
        let counter = MemoryCounter()
        let s = try openFresh(tempPath(), counter)
        #expect(s.rollbackVerdict == .initialized)
        let g0 = try #require(try generation(s))
        #expect(counter.generation == g0)
        try s.saveDeviceStore(Data("one".utf8))
        let g1 = try #require(try generation(s))
        #expect(g1 > g0)
        #expect(counter.generation == g1)
        _ = try s.loadDeviceStore()
        _ = try s.loadBlockedIdentities()
        #expect(try generation(s) == g1)
        // An autocommit statement, a transaction, a delete.
        try s.upsertBlockedIdentity(Data(repeating: 7, count: 33))
        let g2 = try #require(try generation(s))
        #expect(g2 > g1 && counter.generation == g2)
        try s.transaction { _ in
            try s.saveDeviceStore(Data("two".utf8))
            try s.removeBlockedIdentity(Data(repeating: 7, count: 33))
        }
        let g3 = try #require(try generation(s))
        #expect(g3 > g2 && counter.generation == g3)
        // The counter is written once per commit, not once per statement of a transaction.
        let before = counter.writes
        try s.transaction { _ in
            try s.saveDeviceStore(Data("three".utf8))
            try s.upsertBlockedIdentity(Data(repeating: 8, count: 33))
        }
        #expect(counter.writes == before + 1)
    }

    @Test("a transaction that is rolled back raises nothing, inside an open transaction the counter does not move")
    func rolledBackRaisesNothing() throws {
        let counter = MemoryCounter()
        let s = try openFresh(tempPath(), counter)
        try s.saveDeviceStore(Data("a".utf8))
        let g = try generation(s)
        let outside = counter.generation
        struct Boom: Error {}
        #expect(throws: Boom.self) {
            try s.transaction { _ in
                try s.saveDeviceStore(Data("b".utf8))
                #expect(counter.generation == outside, "the counter is not written before the commit")
                throw Boom()
            }
        }
        #expect(try generation(s) == g)
        #expect(counter.generation == outside)
    }

    @Test("the guard's own meta rows do not raise the generation")
    func guardRowsDoNotCount() throws {
        let counter = MemoryCounter()
        let s = try openFresh(tempPath(), counter)
        try s.saveDeviceStore(Data("a".utf8))
        try RollbackGuard.putMeta(s.db, RollbackGuard.noticeKey, "x")
        let g = try generation(s)
        try RollbackGuard.deleteMeta(s.db, RollbackGuard.noticeKey)
        #expect(try generation(s) == g)
        // Another meta row does count.
        try RollbackGuard.putMeta(s.db, "some.other", "x")
        #expect(try generation(s)! > g!)
    }

    // MARK: - crash points

    @Test("a crash between the commit and the counter write is no alarm, the counter catches up")
    func crashAfterCommit() throws {
        let path = tempPath()
        let counter = MemoryCounter()
        var s = try openFresh(path, counter)
        try s.saveDeviceStore(Data("a".utf8))
        let synced = counter.generation
        counter.failing = true // the Keychain was busy, or the process died right after COMMIT
        try s.saveDeviceStore(Data("b".utf8))
        try s.upsertBlockedIdentity(Data(repeating: 1, count: 33))
        #expect(s.rollbackCounterFailing, "the app can see that the protection is off")
        #expect(counter.generation == synced)
        counter.failing = false
        s = try openFresh(path, counter)
        #expect(s.rollbackVerdict == .caughtUp)
        #expect(!s.rollbackTaskPending() && !s.rollbackNoticePending())
        #expect(counter.generation == (try generation(s)), "the counter caught up")
        #expect(try s.loadDeviceStore() == Data("b".utf8))
    }

    @Test("a crash before the commit leaves both sides as they were")
    func crashBeforeCommit() throws {
        let path = tempPath()
        let counter = MemoryCounter()
        var s = try openFresh(path, counter)
        try s.saveDeviceStore(Data("a".utf8))
        let g = try generation(s)
        // The process dies inside a transaction (the connection goes away without a COMMIT).
        try s.db.execute("BEGIN IMMEDIATE;")
        try s.db.execute("UPDATE device_store SET blob = x'bb';")
        #expect(counter.generation == g)
        s = try openFresh(path, counter)
        #expect(s.rollbackVerdict == .inSync)
        #expect(try generation(s) == g)
        #expect(try s.loadDeviceStore() == Data("a".utf8))
    }

    // MARK: - a real rollback

    @Test("the database file copied back is detected, what is owed is recorded, the next open is quiet")
    func realRollback() throws {
        let path = tempPath()
        let img = tempPath()
        let counter = MemoryCounter()
        var s = try openFresh(path, counter)
        try s.saveDeviceStore(Data("ratchet at the time of the copy".utf8))
        try image(of: s, to: img)
        // The device goes on and the ratchet moves.
        for i in 0..<5 { try s.saveDeviceStore(Data("ratchet \(i)".utf8)) }
        let newest = try #require(counter.generation)
        // The older file goes back; the Keychain item stays.
        try putBack(img, to: path)
        s = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key, rollbackCounter: counter)
        guard case .regressed(let database?, let seen?) = s.rollbackVerdict else {
            Issue.record("expected a regression, got \(s.rollbackVerdict)")
            return
        }
        #expect(database < seen)
        #expect(seen == newest)
        #expect(s.rollbackTaskPending() && s.rollbackNoticePending())
        // The database is the baseline now; the same file put back again is caught again.
        #expect(counter.generation == (try generation(s)))
        #expect(try generation(s)! > newest, "above everything this device ever wrote down: no older copy passes later")
        s = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key, rollbackCounter: counter)
        #expect(s.rollbackVerdict == .inSync)
        #expect(s.rollbackTaskPending(), "owed until it is done")
        s.rollbackTaskDone()
        s.rollbackNoticeSeen()
        #expect(!s.rollbackTaskPending() && !s.rollbackNoticePending())
        try putBack(img, to: path)
        s = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key, rollbackCounter: counter)
        #expect(s.rollbackVerdict.isRegression)
    }

    @Test("a vanished or unreadable counter fails safe, a wiped database starts clean")
    func counterGoneAndWipe() throws {
        let path = tempPath()
        let counter = MemoryCounter()
        var s = try openFresh(path, counter)
        try s.saveDeviceStore(Data("a".utf8))
        counter.value = .missing
        s = try openFresh(path, counter)
        #expect(s.rollbackVerdict.isRegression)
        counter.value = .invalid
        s = try openFresh(path, counter)
        #expect(s.rollbackVerdict.isRegression)
        // A duress wipe or a reset removes the database; the old counter may still be in the Keychain.
        for ext in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: path + ext) }
        counter.value = .value(999)
        s = try openFresh(path, counter)
        #expect(s.rollbackVerdict == .initialized)
        #expect(counter.generation == (try generation(s)))
    }

    @Test("a restore or a transfer, which writes through the same connection, is no rollback")
    func restoreIsNoRollback() throws {
        let path = tempPath()
        let counter = MemoryCounter()
        var s = try openFresh(path, counter)
        let before = try generation(s)!
        // What `SnapshotImporter.apply` does: one transaction that clears and fills tables, the identity included.
        try s.transaction { db in
            try db.execute("DELETE FROM contacts;")
            try s.saveDeviceStore(Data("restored identity".utf8))
            try s.upsertBlockedIdentity(Data(repeating: 3, count: 33))
        }
        let after = try generation(s)!
        #expect(after > before && counter.generation == after)
        s = try openFresh(path, counter)
        #expect(s.rollbackVerdict == .inSync)
        #expect(!s.rollbackTaskPending() && !s.rollbackNoticePending())
    }

    @Test("an install from before the guard takes over without an alarm")
    func preGuardInstall() throws {
        let path = tempPath()
        SQLiteStorage._resetForTesting()
        let s0 = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key) // no guard: no row, no triggers
        try s0.saveDeviceStore(Data("an identity from an older build".utf8))
        #expect(try generation(s0) == nil)
        let counter = MemoryCounter()
        let s = try openFresh(path, counter)
        #expect(s.rollbackVerdict == .initialized)
        #expect(counter.generation == (try generation(s)))
        #expect(try s.loadDeviceStore() == Data("an identity from an older build".utf8))
    }

    @Test("the schema in sqlite_master is untouched: the triggers are TEMP and live on the connection only")
    func schemaUntouched() throws {
        let path = tempPath()
        SQLiteStorage._resetForTesting()
        let plain = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key)
        func master(_ s: SQLiteStorage) throws -> [String] {
            let q = try s.db.prepare("SELECT type || ':' || name FROM main.sqlite_master ORDER BY type, name;")
            var out: [String] = []
            while try q.step() { out.append(q.columnText(0) ?? "") }
            return out
        }
        let before = try master(plain)
        let s = try openFresh(path, MemoryCounter())
        #expect(try master(s) == before)
        let q = try s.db.prepare("SELECT count(*) FROM sqlite_temp_master WHERE type = 'trigger';")
        #expect(try q.step())
        #expect(q.columnInt(0) >= 3 * 19, "three triggers for each table but the two with message rows")
    }

    @Test("the weekly rekey and VACUUM are no state change and the guard keeps working under the new key")
    func rekeyAndVacuum() throws {
        let path = tempPath()
        let counter = MemoryCounter()
        var s = try openFresh(path, counter)
        try s.saveDeviceStore(Data("a".utf8))
        let g = try generation(s)
        let newKey = Data(repeating: 0x77, count: 32)
        try s.db.rekey(newRawKey: newKey)
        try s.db.execute("VACUUM;")
        #expect(try generation(s) == g, "re-encrypting rewrites pages, it changes no row")
        try s.saveDeviceStore(Data("b".utf8))
        #expect(try generation(s)! > g!)
        #expect(counter.generation == (try generation(s)))
        SQLiteStorage._resetForTesting()
        s = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: newKey, rollbackCounter: counter)
        #expect(s.rollbackVerdict == .inSync)
    }

    // MARK: - what a commit costs

    @Test("cost of a commit with and without the guard (printed)")
    func commitCost() throws {
        func median(_ counter: RollbackCounterStore?) throws -> Double {
            SQLiteStorage._resetForTesting()
            let s = try SQLiteStorage._bootstrapForTesting(path: tempPath(), rawKey: key, rollbackCounter: counter)
            var times: [Double] = []
            for i in 0..<300 {
                let blob = Data(repeating: UInt8(i & 0xFF), count: 4096) + Data("\(i)".utf8)
                let t0 = DispatchTime.now().uptimeNanoseconds
                try s.saveDeviceStore(blob)
                times.append(Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000)
            }
            return times.sorted()[times.count / 2]
        }
        let plain = try median(nil)
        let memory = try median(MemoryCounter())
        var line = "commit of the ratchet snapshot, median of 300: no guard \(plain) ms, triggers and in memory counter \(memory) ms"
        if KeychainTestSupport.usable {
            defer { KeychainRollbackCounter.erase() }
            let real = try median(KeychainRollbackCounter())
            line += ", with the Keychain item \(real) ms"
        }
        print("ROLLBACK-PERF \(line)")
        #expect(memory < 50)
    }

    // MARK: - the Keychain item

    @Test("the Keychain counter round-trips and refuses what it did not write", .enabled(if: KeychainTestSupport.usable, KeychainTestSupport.skipReason))
    func keychainCounter() {
        KeychainRollbackCounter.erase()
        defer { KeychainRollbackCounter.erase() }
        let c = KeychainRollbackCounter()
        #expect(c.load() == .missing)
        #expect(c.store(41))
        #expect(c.load() == .value(41))
        #expect(c.store(2)) // the store lowers it after a detected rollback
        #expect(c.load() == .value(2))
        #expect(Keychain.write(Data([9, 9]), account: KeychainRollbackCounter.account))
        #expect(c.load() == .invalid)
    }

    // MARK: - the fail safe in the app

    private func world(counter: RollbackCounterStore, path: String) throws -> (store: ChatStore, bob: Session, alice: Session, aliceId: Data, bobId: Data) {
        SQLiteStorage._resetForTesting()
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key, rollbackCounter: counter)
        let store = ChatStore()
        let bob = try Session()
        let alice = try Session()
        let aliceId = try alice.identityPublic()
        let bobId = try bob.identityPublic()
        try bob.registerPeer(peerIdentity: aliceId)
        try alice.registerPeer(peerIdentity: bobId)
        try alice.initiateSession(peerIdentity: bobId, bundle: try bob.publishBundle(for: aliceId))
        let chat = Data([RelayClient.InnerEnvelopeKind.chat.rawValue]) + Data("hello".utf8)
        let first = try alice.encryptSealed(peer: bobId, messageId: Data(repeating: 1, count: 16), plaintext: chat)
        _ = try bob.decryptSealed(first)
        store.session = bob
        var contact = Contact(identityPub: aliceId, displayName: "Alice", sessionEstablished: true, addedAt: Date())
        contact.peerVerifyKey = Data(repeating: 4, count: 32)
        store.state.contacts.append(contact)
        Storage.upsertContact(contact)
        store.persistSession()
        return (store, bob, alice, aliceId, bobId)
    }

    @Test("after a rollback no session can encrypt, the refresh and the notice are recorded, and that is done only once")
    func recoveryDropsEverySession() throws {
        let path = tempPath()
        let img = tempPath()
        let counter = MemoryCounter()
        UserDefaults.standard.removeObject(forKey: ChatStore.postImportTaskDefaultsKey)
        defer { UserDefaults.standard.removeObject(forKey: ChatStore.postImportTaskDefaultsKey) }
        let w = try world(counter: counter, path: path)
        let chat = Data([RelayClient.InnerEnvelopeKind.chat.rawValue]) + Data("x".utf8)
        _ = try w.bob.encryptSealed(peer: w.aliceId, messageId: Data(repeating: 2, count: 16), plaintext: chat) // works now
        try image(of: SQLiteStorage.shared, to: img)
        // The device goes on: the ratchet advances and is saved.
        for i in 0..<4 {
            let m = try w.bob.encryptSealed(peer: w.aliceId, messageId: Data(repeating: UInt8(0x30 + i), count: 16), plaintext: chat)
            _ = try w.alice.decryptSealed(m)
            w.store.persistSession()
        }
        w.store.state.contacts[0].displayName = "changed later"
        Storage.upsertContact(w.store.state.contacts[0])
        // Somebody puts the older copy of the database back.
        try putBack(img, to: path)
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key, rollbackCounter: counter)
        #expect(SQLiteStorage.shared.rollbackVerdict.isRegression)
        #expect(Storage.rollbackRecoveryPending)
        // The app starts: `ChatStore.init` loads the old session and runs the recovery before anything connects.
        let store = ChatStore()
        #expect(store.initError == nil)
        #expect(!Storage.rollbackRecoveryPending, "done, and recorded as done only after the sessions were dropped and saved")
        #expect(store.rollbackNoticePending)
        #expect(UserDefaults.standard.string(forKey: ChatStore.postImportTaskDefaultsKey) == "restore")
        let contact = try #require(store.state.contacts.first)
        #expect(!contact.sessionEstablished)
        #expect(contact.outboundTokenChain == nil)
        let session = try #require(store.session)
        #expect(throws: (any Error).self) {
            _ = try session.encryptSealed(peer: w.aliceId, messageId: Data(repeating: 9, count: 16), plaintext: chat)
        }
        // What was persisted is the dropped state: a fresh load cannot encrypt either.
        let again = try Storage.loadOrCreateSession()
        #expect(throws: (any Error).self) {
            _ = try again.encryptSealed(peer: w.aliceId, messageId: Data(repeating: 9, count: 16), plaintext: chat)
        }
        // The notice is dismissed once.
        store.dismissRollbackNotice()
        #expect(!Storage.rollbackNoticePending)
    }
}
