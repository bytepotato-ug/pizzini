import Foundation
import PizziniDB
import Testing
@testable import pizzini

/// The register of issued delivery-token chains (schema 7): the state changes, the cap on superseded rows, the
/// retention times, and that the register stays out of backups and transfers.
@MainActor
@Suite("Issued chains register", .serialized)
struct IssuedChainsTests {
    private static let day: Int64 = 24 * 3600 * 1000
    private let alice = Data(repeating: 0xA1, count: 33)
    private let bob = Data(repeating: 0xB2, count: 33)

    private func makeStore() throws -> SQLiteStorage {
        SQLiteStorage._resetForTesting()
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("pz-issued-\(UUID().uuidString).sqlite").path
        return try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0x44, count: 32))
    }

    private func chain(_ n: UInt8, owner: Data, device: UInt8 = 1, at t: Int64) -> IssuedChain {
        IssuedChain(
            baseChainID: Data(repeating: n, count: 16), ownerIdentity: owner, ownerDevice: device,
            root: Data(repeating: n &+ 100, count: 32), length: 16384, stepVersion: 1, state: .active, issuedAt: t, changedAt: t,
        )
    }

    private func states(_ s: SQLiteStorage, owner: Data, device: UInt8 = 1) throws -> [UInt8: IssuedChainState] {
        Dictionary(uniqueKeysWithValues: try s.issuedChains(owner: owner, device: device).map { ($0.baseChainID[0], $0.state) })
    }

    @Test("the schema is 7, the table starts empty and a row survives a round trip")
    func roundTrip() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStore()
        #expect(Schema.currentVersion == 7)
        #expect(try s.loadIssuedChains().isEmpty)
        let c = chain(1, owner: alice, device: 3, at: 1_700_000_000_000)
        try s.recordIssuedChain(c)
        try s.recordIssuedChain(c)   // repeating a write changes nothing
        #expect(try s.loadIssuedChains() == [c])
        try s.deleteIssuedChain(baseChainID: c.baseChainID)
        #expect(try s.loadIssuedChains().isEmpty)
    }

    @Test("a new chain supersedes the previous active one of the same contact device only")
    func supersede() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStore()
        try s.recordIssuedChain(chain(1, owner: alice, at: 1000))
        try s.recordIssuedChain(chain(2, owner: alice, device: 2, at: 1000))
        try s.recordIssuedChain(chain(3, owner: bob, at: 1000))
        try s.recordIssuedChain(chain(4, owner: alice, at: 2000))
        let t = try s.supersedeIssuedChains(owner: alice, device: 1, keeping: Data(repeating: 4, count: 16), now: 2000)
        #expect(t.superseded.map { $0.baseChainID[0] } == [1])
        #expect(t.superseded.first?.state == .superseded)
        #expect(t.revoked.isEmpty)
        #expect(try states(s, owner: alice) == [1: .superseded, 4: .active])
        #expect(try states(s, owner: alice, device: 2) == [2: .active])
        #expect(try states(s, owner: bob) == [3: .active])
    }

    @Test("at most three superseded rows per contact device: the fourth supersession revokes the oldest")
    func supersededCap() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStore()
        var revokedAll: [UInt8] = []
        for n in 1...6 {
            let t = Int64(n) * 1000
            try s.recordIssuedChain(chain(UInt8(n), owner: alice, at: t))
            let tr = try s.supersedeIssuedChains(owner: alice, device: 1, keeping: Data(repeating: UInt8(n), count: 16), now: t)
            revokedAll += tr.revoked.map { $0.baseChainID[0] }
            let live = try s.issuedChains(owner: alice, device: 1)
            #expect(live.filter { $0.state == .superseded }.count <= 3)
            #expect(live.filter { $0.state == .active }.map { $0.baseChainID[0] } == [UInt8(n)])
        }
        // 6 chains: 1 active, 3 superseded (3, 4, 5), the two oldest (1, 2) were revoked in that order.
        #expect(revokedAll == [1, 2])
        #expect(try states(s, owner: alice) == [1: .revoked, 2: .revoked, 3: .superseded, 4: .superseded, 5: .superseded, 6: .active])
    }

    @Test("two devices of one contact are counted apart")
    func capPerDevice() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStore()
        for n in 1...5 {
            for device in [UInt8(1), 2] {
                let id = UInt8(n) + (device == 2 ? 50 : 0)
                try s.recordIssuedChain(chain(id, owner: alice, device: device, at: Int64(n) * 1000))
                try s.supersedeIssuedChains(owner: alice, device: device, keeping: Data(repeating: id, count: 16), now: Int64(n) * 1000)
            }
        }
        // Per device: 1 active and 3 superseded, 1 revoked.
        for device in [UInt8(1), 2] {
            let rows = try s.issuedChains(owner: alice, device: device)
            #expect(rows.filter { $0.state == .active }.count == 1)
            #expect(rows.filter { $0.state == .superseded }.count == 3)
            #expect(rows.filter { $0.state == .revoked }.count == 1)
        }
    }

    @Test("blocking or removing a contact revokes every row of every device, and not those of other contacts")
    func revokeContact() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStore()
        try s.recordIssuedChain(chain(1, owner: alice, at: 1000))
        try s.supersedeIssuedChains(owner: alice, device: 1, keeping: Data(repeating: 1, count: 16), now: 1000)
        try s.recordIssuedChain(chain(2, owner: alice, at: 2000))
        try s.supersedeIssuedChains(owner: alice, device: 1, keeping: Data(repeating: 2, count: 16), now: 2000)
        try s.recordIssuedChain(chain(3, owner: alice, device: 2, at: 2000))
        try s.recordIssuedChain(chain(4, owner: bob, at: 2000))

        let t = try s.revokeIssuedChains(owner: alice, now: 5000)
        #expect(Set(t.revoked.map { $0.baseChainID[0] }) == [1, 2, 3])
        #expect(t.superseded.isEmpty)
        #expect(try states(s, owner: alice) == [1: .revoked, 2: .revoked])
        #expect(try states(s, owner: alice, device: 2) == [3: .revoked])
        #expect(try states(s, owner: bob) == [4: .active])

        // Asking again changes nothing and does not restart the 90 day clock.
        let again = try s.revokeIssuedChains(owner: alice, now: 9000)
        #expect(again.revoked.isEmpty)
        #expect(try s.issuedChains(owner: alice, device: 1).allSatisfy { $0.changedAt == 5000 })
    }

    @Test("removing one device of our own revokes only that device")
    func revokeOneDevice() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStore()
        try s.recordIssuedChain(chain(1, owner: alice, device: 2, at: 1000))
        try s.recordIssuedChain(chain(2, owner: alice, device: 3, at: 1000))
        let t = try s.revokeIssuedChains(owner: alice, device: 2, now: 3000)
        #expect(t.revoked.map { $0.baseChainID[0] } == [1])
        #expect(try states(s, owner: alice, device: 3) == [2: .active])
    }

    @Test("superseded rows go after 7 days, revoked rows after 90, active rows never")
    func retention() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStore()
        let t0: Int64 = 1_700_000_000_000
        try s.recordIssuedChain(chain(1, owner: alice, at: t0))
        try s.supersedeIssuedChains(owner: alice, device: 1, keeping: Data(repeating: 2, count: 16), now: t0)
        try s.recordIssuedChain(chain(2, owner: alice, at: t0))
        try s.recordIssuedChain(chain(3, owner: bob, at: t0))
        try s.revokeIssuedChains(owner: bob, now: t0)

        #expect(try s.purgeIssuedChains(now: t0 + 7 * Self.day - 1) == 0)
        #expect(try s.purgeIssuedChains(now: t0 + 7 * Self.day) == 1)   // the superseded row
        #expect(try s.loadIssuedChains().map { $0.baseChainID[0] }.sorted() == [2, 3])
        #expect(try s.purgeIssuedChains(now: t0 + 90 * Self.day - 1) == 0)
        #expect(try s.purgeIssuedChains(now: t0 + 90 * Self.day) == 1)  // the revoked row
        #expect(try s.loadIssuedChains().map { $0.baseChainID[0] } == [2])
        #expect(try s.purgeIssuedChains(now: t0 + 10_000 * Self.day) == 0)
    }

    @Test("a failed send removes the row and leaves the previous active chain active")
    func failedSend() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStore()
        try s.recordIssuedChain(chain(1, owner: alice, at: 1000))
        try s.recordIssuedChain(chain(2, owner: alice, at: 2000))   // minted, written before any network access
        try s.deleteIssuedChain(baseChainID: Data(repeating: 2, count: 16))
        #expect(try states(s, owner: alice) == [1: .active])
    }

    @Test("a row written by a newer build with an unknown state is skipped, not fatal")
    func unknownState() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStore()
        try s.recordIssuedChain(chain(1, owner: alice, at: 1000))
        try s.db.prepare("UPDATE issued_chains SET state = 9;").run()
        #expect(try s.loadIssuedChains().isEmpty)
    }

    @Test("the millisecond helper clamps a date before 1970")
    func milliseconds() {
        #expect(IssuedChainRules.milliseconds(Date(timeIntervalSince1970: -5)) == 0)
        #expect(IssuedChainRules.milliseconds(Date(timeIntervalSince1970: 1.5)) == 1500)
    }

    @Test("every table is either part of a snapshot or on the list of local bookkeeping; the register is on that list")
    func everyTableIsEitherCopiedOrExcluded() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStore()
        let q = try s.db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\';")
        var all = Set<String>()
        while try q.step() { if let n = q.columnText(0) { all.insert(n) } }
        let copied = Set(SnapshotRules.tables.map(\.name))
        let excluded: Set<String> = ["meta", "session_refresh_log", "device_backlog", "issued_chains"]
        #expect(all.subtracting(copied) == excluded)
        #expect(copied.isSubset(of: all))
    }
}
