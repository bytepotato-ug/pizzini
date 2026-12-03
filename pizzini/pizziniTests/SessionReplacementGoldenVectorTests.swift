import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Golden vectors for the session replacement guard (docs/PROTOCOL.md 11.8, "Session replacement"), recorded from the
/// live Swift code and replayed by `client-core/tests/replacement_vectors.rs` against the Rust core:
///
/// - `decision`: every combination of the six inputs of the rule, through the C ABI (`SessionReplacement.decide`), so the
///   Swift binding and the Rust function cannot drift apart;
/// - `notice`: `SessionReplacementPolicy.mayShowNotice`;
/// - `held`: scenarios on `HeldSessionReplacements` (what is kept, when the user is told, what is taken back).
///
/// Times are whole milliseconds. Re-record on purpose after a behavior change:
///
///     TEST_RUNNER_PIZZINI_RECORD_VECTORS=1 xcodebuild test ... \
///         -only-testing:pizziniTests/SessionReplacementGoldenVectorTests
@Suite("Session replacement guard: golden vectors for the shared Rust client core")
struct SessionReplacementGoldenVectorTests {
    private typealias Obj = [String: Any]

    private static func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
    private static func date(ms: Int) -> Date { Date(timeIntervalSince1970: TimeInterval(ms) / 1000) }
    private static let T0 = 1_800_000_000_000

    // MARK: decision

    private static func decisionVectors() -> [Obj] {
        var out: [Obj] = []
        for bits in 0..<64 {
            let f = (0..<6).map { (bits >> (5 - $0)) & 1 == 1 }
            let verdict = SessionReplacement.decide(
                isPrekey: f[0], hasSession: f[1], knownByPeer: f[2], baseKeyKnown: f[3], servedBundle: f[4], userAccepted: f[5],
            )
            out.append(["in": f, "out": Int(verdict!.rawValue)])
        }
        return out
    }

    // MARK: notice

    private static func noticeVectors() -> [Obj] {
        let interval = Int(SessionReplacementPolicy.noticeInterval * 1000)
        var out: [Obj] = []
        out.append(["last": NSNull(), "now": T0, "out": SessionReplacementPolicy.mayShowNotice(lastNotice: nil, now: date(ms: T0))])
        for delta in [0, 1, interval - 1, interval, interval + 1, 24 * 3_600_000] {
            let last = date(ms: T0)
            let now = date(ms: T0 + delta)
            out.append(["last": T0, "now": T0 + delta, "out": SessionReplacementPolicy.mayShowNotice(lastNotice: last, now: now)])
        }
        return out
    }

    // MARK: held

    private static func id(_ n: UInt8) -> Data { Data(repeating: n, count: 33) }
    private static func frame(_ n: UInt8, at ms: Int) -> HeldSessionReplacements.Frame {
        .init(sealed: Data(repeating: n, count: 4), isAckFrame: false, chainSeed: n % 2 == 0, heldSince: date(ms: ms), client: nil)
    }

    /// One step script. `hold` and `take` give the observable result; `devices` and `has` read state.
    private static func heldScenario(_ name: String, _ steps: [Obj]) -> Obj {
        var held = HeldSessionReplacements()
        var out: [Obj] = []
        for s in steps {
            var step = s
            let at = date(ms: s["at"] as! Int)
            switch s["op"] as! String {
            case "hold":
                let ident = id(UInt8(s["id"] as! Int))
                let f = frame(UInt8(s["frame"] as! Int), at: s["at"] as! Int)
                step["out"] = held.hold(identity: ident, device: UInt8(s["device"] as! Int), frame: f, now: at)
            case "devices":
                step["out"] = held.devices(now: at).map { [hex($0.identity), Int($0.device)] as [Any] }
            case "has":
                step["out"] = held.hasHeld(for: id(UInt8(s["id"] as! Int)))
            case "take":
                let frames = held.take(identity: id(UInt8(s["id"] as! Int)), device: UInt8(s["device"] as! Int), now: at)
                step["out"] = frames.map { hex($0.sealed) + ":" + ($0.chainSeed ? "1" : "0") }
            case "encode":
                step["out"] = hex(held.encode())
            case "reload":
                held = HeldSessionReplacements(decoding: held.encode())
                step["out"] = NSNull()
            case "forget":
                held.forget(identity: id(UInt8(s["id"] as! Int)))
                step["out"] = NSNull()
            default:
                fatalError("unknown op")
            }
            out.append(step)
        }
        return ["name": name, "steps": out]
    }

    private static func hold(_ id: Int, _ device: Int, _ frame: Int, _ at: Int) -> Obj {
        ["op": "hold", "id": id, "device": device, "frame": frame, "at": at]
    }

    private static func heldVectors() -> [Obj] {
        let H = Int(SessionReplacementPolicy.holdLifetime * 1000)
        let N = Int(SessionReplacementPolicy.noticeInterval * 1000)
        var overflow: [Obj] = []
        for k in 0..<12 { overflow.append(hold(1, 1, 10 + k, T0 + k)) }
        overflow.append(hold(1, 1, 21, T0 + 20))   // a copy of the newest: kept once
        overflow.append(["op": "take", "id": 1, "device": 1, "at": T0 + 30])
        overflow.append(["op": "take", "id": 1, "device": 1, "at": T0 + 31])
        var capacity: [Obj] = []
        for k in 0..<40 { capacity.append(hold(1 + k % 5, 1, 10 + k, T0 + k)) }
        capacity.append(["op": "devices", "at": T0 + 100])
        for d in 1...5 { capacity.append(["op": "take", "id": d, "device": 1, "at": T0 + 100]) }
        return [
            heldScenario("notice_once_per_interval", [
                hold(1, 1, 1, T0),
                hold(1, 1, 2, T0 + 5_000),
                hold(1, 1, 3, T0 + N - 1),
                hold(1, 1, 4, T0 + N),
                hold(1, 2, 5, T0 + N + 1),
                ["op": "devices", "at": T0 + N + 2],
                ["op": "has", "id": 1, "at": T0 + N + 2],
                ["op": "has", "id": 9, "at": T0 + N + 2],
            ]),
            heldScenario("per_device_capacity_and_dedup", overflow),
            heldScenario("total_capacity", capacity),
            heldScenario("frames_expire", [
                hold(1, 1, 1, T0),
                ["op": "devices", "at": T0 + H - 1],
                ["op": "devices", "at": T0 + H + 1],
                hold(1, 1, 2, T0 + H + 2),
            ]),
            heldScenario("persisted_form_round_trips", [
                hold(1, 1, 2, T0 + 1_500),
                hold(1, 2, 3, T0 + 2_001),
                hold(7, 1, 4, T0 + 2_002),
                ["op": "encode", "at": T0 + 3_000],
                ["op": "reload", "at": T0 + 3_000],
                ["op": "devices", "at": T0 + 3_001],
                ["op": "encode", "at": T0 + 3_001],
                ["op": "take", "id": 1, "device": 1, "at": T0 + 3_002],
                ["op": "encode", "at": T0 + 3_003],
                ["op": "reload", "at": T0 + H + 5_000],
                ["op": "devices", "at": T0 + H + 5_000],
            ]),
            heldScenario("take_clears_notice_and_forget_drops_contact", [
                hold(1, 1, 1, T0),
                hold(2, 1, 3, T0 + 1),
                ["op": "take", "id": 1, "device": 1, "at": T0 + 2],
                hold(1, 1, 5, T0 + 3),
                ["op": "forget", "id": 2, "at": T0 + 4],
                ["op": "devices", "at": T0 + 5],
                ["op": "take", "id": 2, "device": 1, "at": T0 + 6],
            ]),
        ]
    }

    // MARK: file

    private static func render() throws -> Data {
        let doc: Obj = [
            "format": 1,
            "generator": "pizzini/pizziniTests/SessionReplacementGoldenVectorTests.swift",
            "spec": "pizzini/pizzini/SessionReplacement.swift, swift/Sources/PizziniCryptoCore (SessionReplacement), crypto-core/src/store.rs session_replacement_decision",
            "decision": decisionVectors(),
            "notice": noticeVectors(),
            "held": heldVectors(),
        ]
        var data = try JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        data.append(0x0A)
        return data
    }

    private static var vectorFile: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("client-core/tests/vectors/client_replacement.json")
    }

    @Test("the committed vector file is what Swift produces today")
    func committedFileMatchesSwift() throws {
        let fresh = try Self.render()
        let record = ProcessInfo.processInfo.environment["PIZZINI_RECORD_VECTORS"] != nil
        if record || !FileManager.default.fileExists(atPath: Self.vectorFile.path) {
            try fresh.write(to: Self.vectorFile)
            #expect(record, "client_replacement.json did not exist and was written; review and commit it")
            return
        }
        let committed = try Data(contentsOf: Self.vectorFile)
        #expect(fresh == committed, "session replacement output changed: re-record with PIZZINI_RECORD_VECTORS=1 and review the diff")
    }

    @Test("recording twice gives the same bytes")
    func deterministic() throws {
        #expect(try Self.render() == Self.render())
    }

    @Test("the decision table says what the rule says")
    func decisionSpotChecks() {
        func v(_ p: Bool, _ h: Bool, _ k: Bool, _ b: Bool, _ s: Bool, _ a: Bool) -> SessionReplacement.Verdict? {
            SessionReplacement.decide(isPrekey: p, hasSession: h, knownByPeer: k, baseKeyKnown: b, servedBundle: s, userAccepted: a)
        }
        #expect(v(false, true, true, false, false, false) == .notReplacing)
        #expect(v(true, false, false, false, false, false) == .noSession)
        #expect(v(true, true, true, true, false, false) == .notReplacing)
        #expect(v(true, true, false, false, false, false) == .unacknowledged)
        #expect(v(true, true, true, false, true, true) == .servedBundle)
        #expect(v(true, true, true, false, false, true) == .userAccepted)
        #expect(v(true, true, true, false, false, false) == .hold)
    }
}
