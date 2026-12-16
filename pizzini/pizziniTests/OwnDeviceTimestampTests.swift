import Foundation
import PizziniDB
import Testing
@testable import pizzini

/// A signed list of our own devices carries addedAt as an arbitrary u64 of
/// seconds; it must neither crash the app on conversion nor on the database bind.
@MainActor
@Suite("Own device list: addedAt is clamped and binds without trapping", .serialized)
struct OwnDeviceTimestampTests {
    @Test("addedAt of 2^63 milliseconds and beyond is clamped to now")
    func clampsToNow() {
        let before = Date()
        for seconds: UInt64 in [0, 1, 1_700_000_000, UInt64(Int64.max) / 1000, UInt64(Int64.max) / 1000 + 1, UInt64(Int64.max), UInt64.max] {
            let d = ChatStore.ownDeviceAddedAt(seconds)
            #expect(d <= Date())
            if seconds >= 4_000_000_000 { #expect(d >= before) }
        }
        #expect(ChatStore.ownDeviceAddedAt(1_700_000_000).timeIntervalSince1970 == 1_700_000_000)
    }

    @Test("saving own devices with extreme dates does not abort and saturates")
    func saveExtremeDates() throws {
        SQLiteStorage._resetForTesting()
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("pz-ts-\(UUID().uuidString).sqlite").path
        let store = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0x45, count: 32))
        try store.saveOwnDevices([
            .init(id: 1, name: "a", addedAt: Date(timeIntervalSince1970: TimeInterval(UInt64.max)), isLocal: true),
            .init(id: 2, name: "b", addedAt: Date(timeIntervalSince1970: .nan), isLocal: false),
            .init(id: 3, name: "c", addedAt: Date(timeIntervalSince1970: .infinity), isLocal: false),
        ])
        try store.recordSessionRefreshLog(peer: Data([1]), kind: .initiated, at: Date(timeIntervalSince1970: .infinity))
        let dir = try store.loadDeviceDirectory()
        #expect(dir.ownDevices.count == 3)
    }
}

@Suite("Date binding never traps")
struct DateBindAppTests {
    @Test("extreme and non-finite dates saturate and bind")
    func saturates() throws {
        #expect(Date(timeIntervalSince1970: .nan).epochMillisecondsClamped() == 0)
        #expect(Date(timeIntervalSince1970: .infinity).epochMillisecondsClamped() == Int64.max)
        #expect(Date(timeIntervalSince1970: -.infinity).epochMillisecondsClamped() == Int64.min)
        #expect(Date(timeIntervalSince1970: 1.8446744073709552e16).epochMillisecondsClamped() == Int64.max)
        #expect(Date(timeIntervalSince1970: 1_700_000_000.123).epochMillisecondsClamped() == 1_700_000_000_123)
        let path = NSTemporaryDirectory() + "pizzini-test-\(UUID()).db"
        defer { try? FileManager.default.removeItem(atPath: path) }
        let db = try Database(path: path, rawKey: Data(repeating: 0x21, count: 32))
        try db.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, ms INTEGER NOT NULL);")
        let dates = [Date(timeIntervalSince1970: .nan), Date(timeIntervalSince1970: .infinity),
                     Date(timeIntervalSince1970: -.infinity), Date(timeIntervalSince1970: 1.8446744073709552e19)]
        for (i, d) in dates.enumerated() {
            try db.prepare("INSERT INTO t (id, ms) VALUES (?, ?);").bind(Int64(i), at: 1).bind(d, at: 2).run()
        }
        let s = try db.prepare("SELECT ms FROM t ORDER BY id;")
        var got: [Int64] = []
        while try s.step() { got.append(s.columnInt64(0)) }
        #expect(got == [0, Int64.max, Int64.min, Int64.max])
    }
}
