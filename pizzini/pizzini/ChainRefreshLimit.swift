import Foundation
import PizziniDB

/// How often a contact may make us mint and register a fresh delivery chain for it by asking over the sealed
/// `chainRefreshRequest` envelope. Every served request costs the owner one registered chain slot on each relay (the relays
/// hold a bounded number per owner), so an accepted contact must not be able to drive that on a short loop.
///
/// The rule (the Rust core applies the same one, `client-core/src/chain_refresh.rs`): serve when the last serve to this contact
/// is at least `minGap` seconds old AND fewer than `maxServes` serves fall into the last `window` seconds; otherwise drop the
/// request without an answer. Times come from the owner's own clock only. A recorded time that lies after "now" (the clock was
/// turned back) counts as "now", so changing the clock never allows more serves than before.
nonisolated enum ChainRefreshLimit {
    /// Smallest distance between two serves to the same contact: 6 hours.
    static let minGap: TimeInterval = 21_600
    /// Rolling window the count is taken over: 30 days.
    static let window: TimeInterval = 2_592_000
    /// Serves allowed inside `window`.
    static let maxServes = 8

    /// Whether a request that arrives at `now` is served, given the times of the earlier serves to this contact.
    static func allows(served: [Date], now: Date) -> Bool {
        let times = served.map { min($0, now) }
        guard let last = times.max() else { return true }
        guard now.timeIntervalSince(last) >= minGap else { return false }
        let recent = times.filter { now.timeIntervalSince($0) < window }
        return recent.count < maxServes
    }

    /// The history after a serve at `now`. Only the newest `maxServes` times are kept: an older one can never again be part of a
    /// count that is still below the cap.
    static func recording(_ now: Date, in served: [Date]) -> [Date] {
        let times = (served.map { min($0, now) } + [now]).sorted()
        return Array(times.suffix(maxServes))
    }
}

/// The serve times per contact live in one `meta` row each (key `chain_refresh.<identity hex>`, value the times as 8 byte big
/// endian milliseconds), the same rows the Rust core writes, so no schema change is needed. The row of a deleted contact is
/// removed with the contact.
extension SQLiteStorage {
    private static let chainRefreshPrefix = "chain_refresh."

    private static func chainRefreshKey(_ identity: Data) -> String {
        chainRefreshPrefix + identity.map { String(format: "%02x", $0) }.joined()
    }

    private static func encodeChainRefresh(_ times: [Date]) -> Data {
        var out = Data()
        for t in times {
            let ms = UInt64(max(0, (t.timeIntervalSince1970 * 1000).rounded()))
            withUnsafeBytes(of: ms.bigEndian) { out.append(contentsOf: $0) }
        }
        return out
    }

    private static func decodeChainRefresh(_ blob: Data) -> [Date] {
        let bytes = [UInt8](blob)
        return stride(from: 0, to: bytes.count - bytes.count % 8, by: 8).map { i in
            let ms = bytes[i..<i + 8].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
            return Date(timeIntervalSince1970: Double(ms) / 1000.0)
        }
    }

    func loadChainRefreshServes(identity: Data) throws -> [Date] {
        let s = try db.prepare("SELECT value FROM meta WHERE key = ?;")
        try s.bind(Self.chainRefreshKey(identity), at: 1)
        guard try s.step(), let blob = s.columnBlob(0) else { return [] }
        return Self.decodeChainRefresh(blob)
    }

    func saveChainRefreshServes(identity: Data, times: [Date]) throws {
        guard !times.isEmpty else { return }
        try db.prepare("""
            INSERT INTO meta (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value;
        """).bind(Self.chainRefreshKey(identity), at: 1).bind(Self.encodeChainRefresh(times), at: 2).run()
    }

    func deleteChainRefreshServes(identity: Data) throws {
        try db.prepare("DELETE FROM meta WHERE key = ?;").bindAll(Self.chainRefreshKey(identity)).run()
    }
}
