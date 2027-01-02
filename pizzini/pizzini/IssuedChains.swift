import Foundation
import PizziniDB

/// One delivery-token chain this device minted for a contact's device and handed out as a seed delivery. The register
/// exists so a chain can be registered at a relay again after the relay lost it, replaced by its successor, and
/// withdrawn when the contact is blocked or removed. The seed itself is never stored here.
nonisolated struct IssuedChain: Equatable, Sendable {
    /// The id the chain was minted with. The id a relay sees is derived from it per relay (`relayScopedChainID`).
    let baseChainID: Data
    /// Identity of the contact (or of one of our own other devices) the seed was given to.
    let ownerIdentity: Data
    let ownerDevice: UInt8
    let root: Data
    let length: UInt32
    /// Step function version of the chain (`HashChainToken.Chain.version`).
    let stepVersion: UInt8
    var state: IssuedChainState
    /// Milliseconds since the epoch.
    let issuedAt: Int64
    var changedAt: Int64
}

nonisolated enum IssuedChainState: Int64, Sendable {
    /// The chain the contact uses. Registered at every relay on every connection.
    case active = 0
    /// Replaced by a newer chain. Kept so the relay-side chain stays valid for a grace period (the successor's seed
    /// may still sit in an offline queue); withdrawn with `retire` on every connection until it is deleted.
    case superseded = 1
    /// The contact was blocked or removed. Withdrawn with `remove` on every connection until it is deleted.
    case revoked = 2
}

/// The retention rules of the register. All times are milliseconds.
nonisolated enum IssuedChainRules {
    /// Superseded rows kept per contact device. A contact can ask for a new chain every 30 minutes; without a cap it
    /// would keep hundreds of chains alive at the relays (each with its own wake-up budget). The oldest beyond the cap
    /// become revoked, which withdraws them at once.
    static let maxSupersededPerDevice = 3
    /// A superseded row is deleted this long after it was superseded (the relay's grace period for `retire`).
    static let supersededRetention: Int64 = 7 * 24 * 3600 * 1000
    /// A revoked row is deleted this long after it was revoked (the relay's idle lifetime of a chain).
    static let revokedRetention: Int64 = 90 * 24 * 3600 * 1000

    static func milliseconds(_ date: Date) -> Int64 {
        let ms = (date.timeIntervalSince1970 * 1000).rounded()
        guard ms.isFinite else { return 0 }
        return Int64(max(0, min(ms, Double(Int64.max / 2))))
    }
}

/// What a state change did to the register, so the caller can send the matching frames.
nonisolated struct IssuedChainTransition: Equatable, Sendable {
    /// Rows that became superseded: withdraw with DEREGISTER_CHAIN `retire`.
    var superseded: [IssuedChain] = []
    /// Rows that became revoked: withdraw with DEREGISTER_CHAIN `remove`.
    var revoked: [IssuedChain] = []
}

extension SQLiteStorage {
    private static let issuedChainColumns =
        "base_chain_id, owner_identity, owner_device, root, length, step_version, state, issued_at, changed_at"

    private static func issuedChain(from s: Statement) -> IssuedChain? {
        guard let id = s.columnBlob(0), let owner = s.columnBlob(1), let root = s.columnBlob(3),
              let state = IssuedChainState(rawValue: s.columnInt64(6)),
              let device = UInt8(exactly: s.columnInt64(2)),
              let length = UInt32(exactly: s.columnInt64(4)),
              let version = UInt8(exactly: s.columnInt64(5)) else { return nil }
        return IssuedChain(
            baseChainID: id, ownerIdentity: owner, ownerDevice: device, root: root, length: length,
            stepVersion: version, state: state, issuedAt: s.columnInt64(7), changedAt: s.columnInt64(8),
        )
    }

    private func readIssuedChains(_ s: Statement) throws -> [IssuedChain] {
        var out: [IssuedChain] = []
        while try s.step() { if let row = Self.issuedChain(from: s) { out.append(row) } }
        return out
    }

    /// Every row, oldest first. A row with an unknown state or out-of-range value (written by a newer build) is skipped.
    func loadIssuedChains() throws -> [IssuedChain] {
        try readIssuedChains(try db.prepare(
            "SELECT \(Self.issuedChainColumns) FROM issued_chains ORDER BY issued_at, base_chain_id;"
        ))
    }

    func issuedChains(owner: Data, device: UInt8) throws -> [IssuedChain] {
        try readIssuedChains(try db.prepare("""
            SELECT \(Self.issuedChainColumns) FROM issued_chains
            WHERE owner_identity = ? AND owner_device = ? ORDER BY issued_at, base_chain_id;
        """).bindAll(owner, Int64(device)))
    }

    /// Write the row of a chain that was just minted (state `active`), before anything touches the network. Replaces a
    /// row with the same id, so repeating it is harmless.
    func recordIssuedChain(_ chain: IssuedChain) throws {
        try db.prepare("""
            INSERT OR REPLACE INTO issued_chains (\(Self.issuedChainColumns)) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
        """).bindAll(
            chain.baseChainID, chain.ownerIdentity, Int64(chain.ownerDevice), chain.root, Int64(chain.length),
            Int64(chain.stepVersion), chain.state.rawValue, chain.issuedAt, chain.changedAt,
        ).run()
    }

    /// Forget one chain (the seed could not be sent, so nobody holds it).
    func deleteIssuedChain(baseChainID: Data) throws {
        try db.prepare("DELETE FROM issued_chains WHERE base_chain_id = ?;").bindAll(baseChainID).run()
    }

    /// The seed of `keeping` reached the contact's device: every other active row of that device becomes superseded,
    /// and when more than `maxSupersededPerDevice` superseded rows exist the oldest ones (by `changed_at`, then
    /// `issued_at`) become revoked. One transaction.
    @discardableResult
    func supersedeIssuedChains(owner: Data, device: UInt8, keeping: Data, now: Int64) throws -> IssuedChainTransition {
        try db.transaction { tx in
            var result = IssuedChainTransition()
            let active = try readIssuedChains(try tx.prepare("""
                SELECT \(Self.issuedChainColumns) FROM issued_chains
                WHERE owner_identity = ? AND owner_device = ? AND state = 0 AND base_chain_id <> ?
                ORDER BY issued_at, base_chain_id;
            """).bindAll(owner, Int64(device), keeping))
            for var row in active {
                try tx.prepare("UPDATE issued_chains SET state = 1, changed_at = ? WHERE base_chain_id = ?;")
                    .bindAll(now, row.baseChainID).run()
                row.state = .superseded
                row.changedAt = now
                result.superseded.append(row)
            }
            let all = try readIssuedChains(try tx.prepare("""
                SELECT \(Self.issuedChainColumns) FROM issued_chains
                WHERE owner_identity = ? AND owner_device = ? AND state = 1
                ORDER BY changed_at, issued_at, base_chain_id;
            """).bindAll(owner, Int64(device)))
            let overflow = all.count - IssuedChainRules.maxSupersededPerDevice
            if overflow > 0 {
                for var row in all.prefix(overflow) {
                    try tx.prepare("UPDATE issued_chains SET state = 2, changed_at = ? WHERE base_chain_id = ?;")
                        .bindAll(now, row.baseChainID).run()
                    row.state = .revoked
                    row.changedAt = now
                    result.revoked.append(row)
                    // A row that was superseded in this very call is reported once, as revoked.
                    result.superseded.removeAll { $0.baseChainID == row.baseChainID }
                }
            }
            return result
        }
    }

    /// The contact was blocked or removed: every row of that identity (all devices, all states) becomes revoked.
    /// Rows that were revoked before keep their time, so the 90 day clock does not restart. Returns the rows that
    /// changed. The register outlives the contact row, so this also works after the contact was deleted.
    @discardableResult
    func revokeIssuedChains(owner: Data, device: UInt8? = nil, now: Int64) throws -> IssuedChainTransition {
        try db.transaction { tx in
            var sql = """
                SELECT \(Self.issuedChainColumns) FROM issued_chains
                WHERE owner_identity = ? AND state <> 2
            """
            var args: [SQLBindable?] = [owner]
            if let device {
                sql += " AND owner_device = ?"
                args.append(Int64(device))
            }
            let s = try tx.prepare(sql + " ORDER BY issued_at, base_chain_id;")
            for (i, a) in args.enumerated() { try s.bind(a, at: Int32(i + 1)) }
            var result = IssuedChainTransition()
            for var row in try readIssuedChains(s) {
                try tx.prepare("UPDATE issued_chains SET state = 2, changed_at = ? WHERE base_chain_id = ?;")
                    .bindAll(now, row.baseChainID).run()
                row.state = .revoked
                row.changedAt = now
                result.revoked.append(row)
            }
            return result
        }
    }

    /// Delete superseded rows older than 7 days and revoked rows older than 90 days. Returns how many rows went.
    @discardableResult
    func purgeIssuedChains(now: Int64) throws -> Int {
        try db.transaction { tx in
            let before = try Self.issuedChainCount(tx)
            try tx.prepare("""
                DELETE FROM issued_chains
                WHERE (state = 1 AND changed_at <= ?) OR (state = 2 AND changed_at <= ?);
            """).bindAll(now - IssuedChainRules.supersededRetention, now - IssuedChainRules.revokedRetention).run()
            return before - (try Self.issuedChainCount(tx))
        }
    }

    private static func issuedChainCount(_ db: Database) throws -> Int {
        let s = try db.prepare("SELECT COUNT(*) FROM issued_chains;")
        guard try s.step() else { return 0 }
        return s.columnInt(0)
    }
}
