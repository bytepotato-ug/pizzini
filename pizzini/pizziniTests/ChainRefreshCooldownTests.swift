import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Audit M1: tests that pin the limit on the proactive chain-refresh
/// path (6 h apart, 8 per 30 days per contact) next to the
/// bundle-coupled 6 h cooldown, and the inner-kind raw value for the
/// sealed envelope. The end-to-end refresh round-trip lives in
/// the integration / sim flow; these unit tests pin the
/// invariants that would silently desync the two cooldown paths
/// or the wire enum if a future refactor touched them.
@Suite("Chain refresh cooldown (audit M1)")
struct ChainRefreshCooldownTests {

    /// The refresh cooldown is 6 hours, the same length as the bundle-coupled one, but the two paths keep separate stamps.
    @Test("chainRefreshCooldown is 6 hours and the request frame keeps its 30 minute lifetime")
    func refreshCooldownIs6Hours() {
        #expect(Contact.chainRefreshCooldown == 6 * 60 * 60)
        #expect(Contact.chainRefreshCooldown == ChainRefreshLimit.minGap)
        #expect(ChainRefreshLimit.window == 30 * 24 * 60 * 60)
        #expect(ChainRefreshLimit.maxServes == 8)
        #expect(Contact.chainRefreshRequestTTL == 30 * 60)
    }

    private let epoch = Date(timeIntervalSince1970: 1_800_000_000)

    /// Replays a series of request times against the rule like the owner does: a served request is recorded, a dropped one is not.
    private func replay(_ requests: [TimeInterval]) -> [Bool] {
        var served: [Date] = []
        return requests.map { t in
            let now = epoch.addingTimeInterval(t)
            guard ChainRefreshLimit.allows(served: served, now: now) else { return false }
            served = ChainRefreshLimit.recording(now, in: served)
            return true
        }
    }

    /// The table shared with the Rust core (the same vector is checked there).
    @Test("shared vector: 6 hours apart, 8 serves per 30 days")
    func sharedVector() {
        let requests: [TimeInterval] = [0, 10_000, 21_600, 30_000, 43_200, 50_000, 64_800, 86_400, 108_000, 129_600, 151_200, 172_800]
        #expect(replay(requests) == [true, false, true, false, true, false, true, true, true, true, true, false])
    }

    @Test("a request just short of 6 hours after the last serve is dropped, 6 hours exactly is served")
    func boundaryOfTheGap() {
        #expect(replay([0, 21_599]) == [true, false])
        #expect(replay([0, 21_600]) == [true, true])
    }

    @Test("the 30 day window rolls: a serve at 0 no longer counts at 2 592 001 s")
    func rollingWindow() {
        #expect(replay([0, 2_592_001]) == [true, true])
        // Eight serves spread over the first 2 days block a request on day 29, but not once the first has left the window.
        let eight: [TimeInterval] = [0, 21_600, 43_200, 64_800, 86_400, 108_000, 129_600, 151_200]
        #expect(replay(eight + [2_500_000]) == Array(repeating: true, count: 8) + [false])
        #expect(replay(eight + [2_592_001 + 21_600]) == Array(repeating: true, count: 9))
    }

    @Test("a clock turned back never allows more serves: future times count as now")
    func clockTurnedBack() {
        let now = epoch
        // Serves recorded "in the future" (the clock was later) hold the gap closed and still count.
        let future = [now.addingTimeInterval(86_400)]
        #expect(!ChainRefreshLimit.allows(served: future, now: now))
        let many = (0..<8).map { now.addingTimeInterval(TimeInterval(100_000 + $0)) }
        #expect(!ChainRefreshLimit.allows(served: many, now: now.addingTimeInterval(30_000)))
        // Recording clamps them, so the history cannot hold a time after the newest serve.
        let h = ChainRefreshLimit.recording(now, in: future)
        #expect(h.allSatisfy { $0 <= now })
    }

    @Test("only the newest 8 serves are kept")
    func historyIsBounded() {
        var h: [Date] = []
        for i in 0..<20 { h = ChainRefreshLimit.recording(epoch.addingTimeInterval(TimeInterval(i * 21_600)), in: h) }
        #expect(h.count == ChainRefreshLimit.maxServes)
        #expect(h.last == epoch.addingTimeInterval(TimeInterval(19 * 21_600)))
    }

    private func tempPath() -> String {
        FileManager.default.temporaryDirectory.appendingPathComponent("pz-cr-\(UUID().uuidString).sqlite").path
    }

    @MainActor
    @Test("the serve history survives a restart and goes with the contact", .serialized)
    func historySurvivesRestart() throws {
        let path = tempPath()
        let key = Data(repeating: 0x5A, count: 32)
        SQLiteStorage._resetForTesting()
        defer { SQLiteStorage._resetForTesting() }
        let store = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key)
        var contact = Contact(identityPub: Data(repeating: 7, count: 33), displayName: "Peer", sessionEstablished: true)
        let times = (0..<3).map { Date(timeIntervalSince1970: 1_800_000_000 + Double($0) * 21_600) }
        contact.chainRefreshServedAt = times
        try store.upsertContact(contact)

        // A new connection to the same file, as after a launch.
        SQLiteStorage._resetForTesting()
        let reopened = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: key)
        let loaded = try #require(try reopened.loadContacts().first)
        #expect(loaded.chainRefreshServedAt == times)
        #expect(!ChainRefreshLimit.allows(served: loaded.chainRefreshServedAt, now: times[2].addingTimeInterval(10_000)))

        // A contact without history writes no row, and deleting the contact removes the row.
        try reopened.deleteContact(id: contact.id)
        #expect(try reopened.loadChainRefreshServes(identity: contact.identityPub).isEmpty)
        try reopened.upsertContact(contact)
        #expect(try reopened.loadContacts().first?.chainRefreshServedAt == times, "re-adding restores nothing but what the contact holds")
    }

    @Test("the refresh path is judged by its own history and leaves the bundle-coupled stamp alone")
    func refreshPathUsesOwnHistory() throws {
        let src = try String(contentsOfFile: URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("pizzini/ChatStore.swift").path, encoding: .utf8)
        #expect(src.contains("refresh: true,"))
        #expect(src.contains("ChainRefreshLimit.allows(served: state.contacts[idx].chainRefreshServedAt"))
        #expect(src.contains("if state.contacts[idx].lastChainServedAt == nil { state.contacts[idx].lastChainServedAt = now }"))
        #expect(!src.contains("cooldown: Contact.chainRefreshCooldown"))
    }

    /// The chainRefreshRequest inner kind sits at slot 0x0C, the
    /// next slot after chainSeedDelivery (0x0B). Pin the raw value
    /// so a future enum-reorder doesn't silently change the wire
    /// byte. Sealed inner kinds are part of the wire surface —
    /// shifting them is a forward-incompat protocol break.
    @Test("chainRefreshRequest raw value pinned at 0x0C")
    func chainRefreshRequestRawValue() {
        #expect(RelayClient.InnerEnvelopeKind.chainRefreshRequest.rawValue == 0x0C)
        #expect(RelayClient.InnerEnvelopeKind.chainSeedDelivery.rawValue == 0x0B)
        // Pre-existing slot pins guard against an accidental
        // enum-reorder that would shift the refresh-request byte.
        #expect(RelayClient.InnerEnvelopeKind.chat.rawValue == 0x01)
        #expect(RelayClient.InnerEnvelopeKind.ack.rawValue == 0x02)
        #expect(RelayClient.InnerEnvelopeKind.readReceipt.rawValue == 0x04)
    }

    /// chainRefreshRequest must decode cleanly from its raw byte —
    /// a sealed envelope arriving with 0x0C must reach the
    /// `case .chainRefreshRequest` dispatch arm, not the "unknown
    /// envelope" fallback.
    @Test("chainRefreshRequest round-trips through the InnerEnvelopeKind initializer")
    func chainRefreshRequestRoundTrip() {
        let kind = RelayClient.InnerEnvelopeKind(rawValue: 0x0C)
        #expect(kind == .chainRefreshRequest)
    }
}
