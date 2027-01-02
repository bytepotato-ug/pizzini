import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Re-announcing the register of issued chains whenever a relay connects: which frames go out for which state, that the
/// cooldown postpones instead of skipping, that a lost connection drops the pass, and the cap of 64 frames per second.
@MainActor
@Suite("Chain re-announce", .serialized)
struct ChainReannounceTests {
    private func row(_ n: UInt8, _ state: IssuedChainState) -> IssuedChain {
        IssuedChain(
            baseChainID: Data(repeating: n, count: 16), ownerIdentity: Data(repeating: 0xA1, count: 33), ownerDevice: 1,
            root: Data(repeating: n, count: 32), length: 16_384, stepVersion: 1, state: state, issuedAt: Int64(n), changedAt: Int64(n),
        )
    }

    /// A clock and a pause that only record, so nothing really waits.
    @MainActor private final class Rig {
        var clock = Date(timeIntervalSince1970: 1_000_000)
        var pauses: [TimeInterval] = []
        var sent: [String] = []
        var connected = true
        var verdict: ChatStore.RelayAttestationVerdict = .notEvaluated
        let reannouncer = ChainReannouncer()
        init(rows: [IssuedChain]) {
            reannouncer.now = { [unowned self] in clock }
            reannouncer.pause = { [unowned self] seconds in
                pauses.append(seconds)
                clock = clock.addingTimeInterval(seconds)
            }
            reannouncer.rows = { rows }
        }
        @discardableResult
        func connect(_ relay: String = "r1") -> Task<Void, Never>? {
            reannouncer.connected(
                relay: relay, stillConnected: { [unowned self] in
                    ChainReannouncer.connectionStands(state: connected ? .connected : .idle, isListed: true, verdict: verdict)
                },
                send: { [unowned self] frame in
                    switch frame {
                    case let .register(r): sent.append("register \(r.baseChainID[0])")
                    case let .deregister(r, mode): sent.append("deregister \(mode == .remove ? "remove" : "retire") \(r.baseChainID[0])")
                    }
                },
            )
        }
    }

    @Test("a connecting relay gets every active chain registered, superseded ones retired, revoked ones removed")
    func announcesRegister() async {
        let rig = Rig(rows: [row(1, .active), row(2, .superseded), row(3, .revoked), row(4, .active)])
        await rig.connect()?.value
        #expect(rig.sent == ["register 1", "deregister retire 2", "deregister remove 3", "register 4"])
        #expect(rig.pauses.isEmpty)
    }

    @Test("a second connection inside the cooldown is postponed until the cooldown is over, not skipped")
    func postponed() async {
        let rig = Rig(rows: [row(1, .active)])
        await rig.connect()?.value
        rig.reannouncer.disconnected(relay: "r1")
        rig.sent = []
        rig.clock = rig.clock.addingTimeInterval(100)
        let task = rig.connect()
        #expect(rig.sent.isEmpty)
        await task?.value
        #expect(rig.pauses == [200])
        #expect(rig.sent == ["register 1"])
    }

    @Test("after the cooldown a new connection is served without waiting")
    func afterCooldown() async {
        let rig = Rig(rows: [row(1, .active)])
        await rig.connect()?.value
        rig.reannouncer.disconnected(relay: "r1")
        rig.sent = []
        rig.clock = rig.clock.addingTimeInterval(ChainReannouncer.cooldown + 1)
        await rig.connect()?.value
        #expect(rig.pauses.isEmpty)
        #expect(rig.sent == ["register 1"])
    }

    @Test("a connection that ends during the cooldown wait sends nothing")
    func droppedWhileWaiting() async {
        let rig = Rig(rows: [row(1, .active)])
        await rig.connect()?.value
        rig.reannouncer.disconnected(relay: "r1")
        rig.sent = []
        rig.clock = rig.clock.addingTimeInterval(100)
        rig.reannouncer.pause = { [unowned rig] seconds in
            rig.pauses.append(seconds)
            rig.connected = false
        }
        #expect(rig.connected)
        await rig.connect()?.value
        #expect(rig.pauses == [200])
        #expect(rig.sent.isEmpty)
    }

    @Test("one pass per connection and relay, and the cooldown is kept per relay")
    func oncePerConnection() async {
        let rig = Rig(rows: [row(1, .active)])
        await rig.connect()?.value
        #expect(rig.connect() == nil)
        #expect(rig.sent == ["register 1"])
        await rig.connect("r2")?.value
        #expect(rig.sent == ["register 1", "register 1"])
        #expect(rig.pauses.isEmpty)
    }

    @Test("at most 64 frames go out per second")
    func rateCap() async {
        let rows = (1 ... 150).map { row(UInt8($0), .active) }
        let rig = Rig(rows: rows)
        await rig.connect()?.value
        #expect(rig.sent.count == 150)
        #expect(rig.pauses == [1, 1])
    }

    @Test("a connection lost between two bursts stops the pass")
    func stopsWhenDropped() async {
        let rows = (1 ... 150).map { row(UInt8($0), .active) }
        let rig = Rig(rows: rows)
        rig.reannouncer.pause = { [unowned rig] seconds in
            rig.pauses.append(seconds)
            rig.connected = false
        }
        await rig.connect()?.value
        #expect(rig.sent.count == 64)
    }

    @Test("the connection test stops on a withdrawn build but not on a mismatch or a missing verdict")
    func connectionTestVerdict() {
        func stands(_ state: RelayClient.State, _ listed: Bool, _ verdict: ChatStore.RelayAttestationVerdict) -> Bool {
            ChainReannouncer.connectionStands(state: state, isListed: listed, verdict: verdict)
        }
        #expect(stands(.connected, true, .notEvaluated))
        #expect(stands(.connected, true, .verified))
        #expect(stands(.connected, true, .unverifiable))
        #expect(stands(.connected, true, .mismatch))
        #expect(!stands(.connected, true, .revoked))
        #expect(!stands(.connected, false, .verified))
        #expect(!stands(.connecting, true, .verified))
    }

    @Test("a withdrawn build that appears between two bursts stops the pass")
    func stopsOnRevokedBetweenBursts() async {
        let rows = (1 ... 150).map { row(UInt8($0), .active) }
        let rig = Rig(rows: rows)
        rig.reannouncer.pause = { [unowned rig] seconds in
            rig.pauses.append(seconds)
            rig.verdict = .revoked
        }
        await rig.connect()?.value
        #expect(rig.sent.count == 64)
    }

    @Test("the relay state handler starts the pass on connect and ends it on every other state")
    func wiredIntoStateHandler() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("pizzini/ChatStore.swift")
        let source = try String(contentsOf: url, encoding: .utf8)
        #expect(source.contains("if state == .connected {\n                self.reannounceChains(to: client, host: host)"))
        #expect(source.contains("self.chainReannouncer.disconnected(relay: host)"))
        #expect(source.contains("chainReannouncer.disconnectedAll()"))
    }
}
