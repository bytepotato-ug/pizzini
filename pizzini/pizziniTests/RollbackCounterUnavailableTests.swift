import Foundation
import PizziniCryptoCore
import PizziniDB
import Testing
@testable import pizzini

/// A rollback counter that cannot be read is not a missing counter: the guard neither raises an alarm (which would drop the
/// sessions) nor writes a new baseline over a counter that may be there.
@MainActor
@Suite("Rollback counter unreadable", .serialized)
struct RollbackCounterUnavailableTests {
    private final class Counter: RollbackCounterStore {
        var value: RollbackCounterRead
        var writes = 0
        init(_ value: RollbackCounterRead) { self.value = value }
        func load() -> RollbackCounterRead { value }
        func store(_ generation: UInt64) -> Bool { writes += 1; return true }
    }

    private let key = Data(repeating: 0x5A, count: 32)

    @Test func decideRaisesNoAlarmForAnUnreadableCounter() {
        typealias G = RollbackGuard
        for identity in [false, true] {
            for database in [nil, UInt64(5)] {
                let verdict = G.decide(database: database, outside: .unavailable(-25308), identity: identity)
                #expect(verdict == .unavailable(-25308))
                #expect(!verdict.isRegression)
            }
        }
        // The cases an unreadable counter must not be mistaken for.
        #expect(G.decide(database: 5, outside: .missing, identity: true).isRegression)
        #expect(G.decide(database: 5, outside: .invalid, identity: true).isRegression)
    }

    @Test func attachRefusesWithoutWritingAnything() throws {
        let path = NSTemporaryDirectory() + "pizzini-rollback-unavail-\(UUID()).sqlite"
        SQLiteStorage._resetForTesting()
        // Open normally with a readable counter to get a database with a generation, then look again with an unreadable one.
        let ok = Counter(.missing)
        let storage = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key, rollbackCounter: ok)
        let before = try RollbackGuard.readGeneration(storage.db)
        let unreadable = Counter(.unavailable(-25308))
        #expect(throws: RollbackGuard.CounterUnavailable(status: -25308)) {
            _ = try RollbackGuard.attach(to: storage.db, counter: unreadable)
        }
        #expect(unreadable.writes == 0, "no baseline written over a counter that may be there")
        #expect(try RollbackGuard.readGeneration(storage.db) == before)
        #expect(!(try RollbackGuard.metaExists(storage.db, RollbackGuard.taskKey)), "no restore task owed")
        #expect(!(try RollbackGuard.metaExists(storage.db, RollbackGuard.noticeKey)), "no notice")
        SQLiteStorage._resetForTesting()
        for ext in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: path + ext) }
    }

    /// The open is postponed, not run unguarded: an unreadable counter ends the bootstrap with `keychainUnavailable`
    /// before the store is published, writes nothing to the counter and leaves no restore task behind.
    @Test func openIsPostponedWhenTheCounterIsUnreadable() throws {
        let path = NSTemporaryDirectory() + "pizzini-rollback-unavail2-\(UUID()).sqlite"
        SQLiteStorage._resetForTesting()
        defer {
            SQLiteStorage._resetForTesting()
            for ext in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: path + ext) }
        }
        let counter = Counter(.unavailable(-25308))
        do {
            _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key, rollbackCounter: counter)
            Issue.record("expected keychainUnavailable")
        } catch SQLiteStorage.BootstrapError.keychainUnavailable(let status) {
            #expect(status == -25308)
        }
        #expect(SQLiteStorage.shared == nil, "no half-started store is published")
        #expect(counter.writes == 0)
    }
}
