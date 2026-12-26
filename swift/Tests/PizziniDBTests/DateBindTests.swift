// SPDX-License-Identifier: AGPL-3.0-or-later

import Foundation
import Testing
@testable import PizziniDB

@Suite("PizziniDB: Date binding never traps")
struct DateBindTests {
    @Test("extreme and non-finite dates saturate instead of aborting")
    func clamps() {
        let two63 = 9_223_372_036_854_775_808.0
        #expect(Date(timeIntervalSince1970: .nan).epochMillisecondsClamped() == 0)
        #expect(Date(timeIntervalSince1970: .infinity).epochMillisecondsClamped() == Int64.max)
        #expect(Date(timeIntervalSince1970: -.infinity).epochMillisecondsClamped() == Int64.min)
        #expect(Date(timeIntervalSince1970: two63 / 1000).epochMillisecondsClamped() == Int64.max)
        #expect(Date(timeIntervalSince1970: 1.8446744073709552e16).epochMillisecondsClamped() == Int64.max)
        #expect(Date(timeIntervalSince1970: -1.8446744073709552e16).epochMillisecondsClamped() == Int64.min)
        #expect(Date(timeIntervalSince1970: 1_700_000_000.123).epochMillisecondsClamped() == 1_700_000_000_123)
        // 1 + 2^-10 seconds is exact in a Date, which counts from 2001; 1.9 is not (it reads back as 1.899999976).
        #expect(Date(timeIntervalSince1970: 1.0009765625).epochMillisecondsClamped(.towardZero) == 1000)
        #expect(Date(timeIntervalSince1970: 1.0009765625).epochMillisecondsClamped() == 1001)
        #expect(Date(timeIntervalSince1970: 0.0006).epochMillisecondsClamped() == 1)
    }

    @Test("Date.bind stores the saturated value")
    func bindExtremes() throws {
        let path = NSTemporaryDirectory() + "pizzini-test-\(UUID()).db"
        defer { try? FileManager.default.removeItem(atPath: path) }
        let db = try Database(path: path, rawKey: Data(repeating: 0x21, count: 32))
        try db.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, ms INTEGER NOT NULL);")
        let dates: [Date] = [
            Date(timeIntervalSince1970: .nan), Date(timeIntervalSince1970: .infinity),
            Date(timeIntervalSince1970: -.infinity), Date(timeIntervalSince1970: 1.8446744073709552e19),
        ]
        for (i, d) in dates.enumerated() {
            try db.prepare("INSERT INTO t (id, ms) VALUES (?, ?);").bind(Int64(i), at: 1).bind(d, at: 2).run()
        }
        let s = try db.prepare("SELECT ms FROM t ORDER BY id;")
        var got: [Int64] = []
        while try s.step() { got.append(s.columnInt64(0)) }
        #expect(got == [0, Int64.max, Int64.min, Int64.max])
    }
}
