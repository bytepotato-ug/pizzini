import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Golden vectors for stage 4 of the shared Rust client core (docs/ANDROID.md 3.x, linked devices): the receiver rules of a
/// device list, the fan-out plan, the list transitions, the timers of half linked devices and of a restored primary, the held
/// envelope buffer, the relay protocol marker (PROTOCOL 7.13.10) and the stamp rules of `accountSync`, recorded from the live
/// Swift code.
///
/// `client-core/tests/vectors/client_devices.json` is what Swift produces for the inputs below;
/// `client-core/tests/devices_vectors.rs` replays every vector against the Rust code. Swift is the specification: when the Rust
/// side disagrees, Rust is wrong unless the case is listed in the replay's `KNOWN_DIVERGENCES` with a reason.
///
/// A signed device list carries two randomized XEd25519 signatures, so its bytes are not reproducible from a seed. The vector
/// records signed lists Swift made (with real stores) and what Swift says about them and about damaged copies; the Rust side
/// must reach the same verdict on the same bytes.
///
/// Re-record on purpose:
///
///     TEST_RUNNER_PIZZINI_RECORD_VECTORS=1 xcodebuild test ... -only-testing:pizziniTests/DeviceGoldenVectorTests
@Suite("Linked devices: golden vectors for the shared Rust client core, stage 4")
struct DeviceGoldenVectorTests {
    private typealias Obj = [String: Any]

    private static func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
    private static func unhex(_ s: String) -> Data {
        var out = Data()
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            out.append(UInt8(s[i..<j], radix: 16)!)
            i = j
        }
        return out
    }
    private static func seq(_ from: Int, _ count: Int) -> Data { Data((0..<count).map { UInt8(truncatingIfNeeded: from + $0) }) }
    private static func vec(_ name: String, _ op: String, _ input: Obj, _ out: Any?) -> Obj {
        ["name": name, "op": op, "in": input, "out": out ?? NSNull()]
    }
    private static let t0: Int = 1_800_000_000
    private static func date(_ secs: Int) -> Date { Date(timeIntervalSince1970: TimeInterval(secs)) }

    // MARK: lists

    private static func listJSON(_ l: DeviceList) -> Obj {
        [
            "counter": Int(l.counter), "list_pub": hex(l.listPub),
            "entries": l.devices.map { ["id": Int($0.id), "added_at": Int($0.addedAt), "pub": hex($0.devicePub)] as Obj },
        ]
    }

    private static func list(counter: UInt32, listPub: Data, entries: [(UInt8, Data)]) -> DeviceList {
        DeviceList(counter: counter, listPub: listPub, devices: entries.map { .init(id: $0.0, addedAt: UInt64($0.0) * 10, devicePub: $0.1) })
    }

    private static func name(_ d: DeviceListPolicy.Decision) -> String {
        switch d {
        case .accept: "accept"
        case .ignoreStale: "ignoreStale"
        case .removedFromAccount: "removedFromAccount"
        case .primaryKeyNotListed: "primaryKeyNotListed"
        case .reject(let r): "reject:\(r.rawValue)"
        }
    }

    private static func coreName(_ a: DeviceListPolicy.CoreAnswer) -> String {
        switch a {
        case .applied: "applied"
        case .stale: "stale"
        case .listKeyMismatch: "listKeyMismatch"
        case .badSignature: "badSignature"
        case .counterTooFar: "counterTooFar"
        case .invalid: "invalid"
        }
    }

    private static func decide(_ v: inout [Obj]) {
        let own = Data([0x05]) + seq(1, 32), contact = Data([0x05]) + seq(40, 32)
        let k1 = Data([0x05]) + seq(70, 32), k2 = Data([0x05]) + seq(100, 32), k2new = Data([0x05]) + seq(130, 32)
        let lp = Data([0x05]) + seq(160, 32)
        let cores: [DeviceListPolicy.CoreAnswer] = [.applied, .stale, .listKeyMismatch, .badSignature, .counterTooFar, .invalid]
        struct Case { let name: String; let owner: Data; let sender: UInt8; let hasList: Bool; let current: [UInt8]; let ownDevice: UInt8; let ownKey: Data; let entries: [(UInt8, Data)] }
        let cases: [Case] = [
            Case(name: "contact_first_list", owner: contact, sender: 1, hasList: false, current: [1], ownDevice: 1, ownKey: k1, entries: [(1, k1), (2, k2)]),
            Case(name: "contact_update_from_listed_1", owner: contact, sender: 1, hasList: true, current: [1, 2], ownDevice: 1, ownKey: k1, entries: [(1, k1)]),
            Case(name: "contact_from_device_2", owner: contact, sender: 2, hasList: true, current: [1, 2], ownDevice: 1, ownKey: k1, entries: [(1, k1), (2, k2)]),
            Case(name: "contact_from_unlisted_device", owner: contact, sender: 3, hasList: true, current: [1, 2], ownDevice: 1, ownKey: k1, entries: [(1, k1)]),
            Case(name: "contact_without_list_device_2", owner: contact, sender: 2, hasList: false, current: [1], ownDevice: 1, ownKey: k1, entries: [(1, k1)]),
            Case(name: "own_primary_keeps_key", owner: own, sender: 1, hasList: true, current: [1, 2], ownDevice: 1, ownKey: k1, entries: [(1, k1), (2, k2)]),
            Case(name: "own_primary_new_key_not_listed", owner: own, sender: 2, hasList: true, current: [1, 2], ownDevice: 1, ownKey: k2new, entries: [(1, k1), (2, k2)]),
            Case(name: "own_primary_from_linked_device", owner: own, sender: 2, hasList: true, current: [1, 2], ownDevice: 1, ownKey: k1, entries: [(1, k1), (2, k2)]),
            Case(name: "own_linked_still_listed", owner: own, sender: 1, hasList: true, current: [1, 2], ownDevice: 2, ownKey: k2, entries: [(1, k1), (2, k2)]),
            Case(name: "own_linked_removed", owner: own, sender: 1, hasList: true, current: [1, 2], ownDevice: 2, ownKey: k2, entries: [(1, k1)]),
            Case(name: "own_linked_rekeyed", owner: own, sender: 1, hasList: true, current: [1, 2], ownDevice: 2, ownKey: k2, entries: [(1, k1), (2, k2new)]),
            Case(name: "own_linked_from_other_linked", owner: own, sender: 3, hasList: true, current: [1, 2, 3], ownDevice: 2, ownKey: k2, entries: [(1, k1), (2, k2)]),
        ]
        for c in cases {
            for core in cores {
                let incoming = SignedDeviceList(list: list(counter: 5, listPub: lp, entries: c.entries), identitySignature: Data(count: 64), listSignature: Data(count: 64))
                var calls = 0
                let d = DeviceListPolicy.decide(
                    incoming: incoming, owner: c.owner, senderDevice: c.sender, hasList: c.hasList, currentDevices: c.current,
                    ownIdentity: own, ownDevice: c.ownDevice, ownDeviceKey: c.ownKey, core: { _ in calls += 1; return core },
                )
                v.append(vec("decide_\(c.name)_\(coreName(core))", "list_decide", [
                    "list": listJSON(incoming.list), "owner": hex(c.owner), "own_identity": hex(own), "sender_device": Int(c.sender),
                    "has_list": c.hasList, "current_devices": c.current.map(Int.init), "own_device": Int(c.ownDevice), "own_device_key": hex(c.ownKey),
                    "core": coreName(core),
                ], ["decision": name(d), "core_called": calls > 0]))
            }
        }
    }

    // MARK: real signed lists

    private static func codec(_ v: inout [Obj]) throws {
        let main = try Session()
        let identity = try main.identityPublic()
        let other = try Session().devicePublic()
        let one = try SignedDeviceList.testList(counter: 1_800_000_001, for: main, ids: [1])
        let two = try SignedDeviceList.testList(counter: 1_800_000_002, for: main, ids: [1, 2], keys: [2: other])
        let five = try SignedDeviceList.testList(counter: 1_800_000_003, for: main, ids: [1, 2, 3, 4, 5])
        let wrongOwner = try Session().identityPublic()
        func damaged(_ wire: Data, _ label: String, _ mutate: (inout [UInt8]) -> Void) -> (String, Data) {
            var b = [UInt8](wire)
            mutate(&b)
            return (label, Data(b))
        }
        for (label, signed) in [("one_device", one), ("two_devices", two), ("five_devices", five)] {
            let wire = signed.encode()
            let body = DeviceList.bodyLength(entries: signed.list.devices.count)
            var cases: [(String, Data)] = [("plain", wire)]
            cases.append(damaged(wire, "version_flipped") { $0[0] = 3 })
            cases.append(damaged(wire, "counter_flipped") { $0[4] ^= 1 })
            cases.append(damaged(wire, "device_pub_flipped") { $0[body - 1] ^= 1 })
            cases.append(damaged(wire, "added_at_flipped") { $0[6 + 33 + 8] ^= 1 })
            cases.append(damaged(wire, "identity_sig_flipped") { $0[body + 3] ^= 1 })
            cases.append(damaged(wire, "list_sig_flipped") { $0[wire.count - 1] ^= 1 })
            cases.append(damaged(wire, "truncated") { $0.removeLast() })
            cases.append(damaged(wire, "trailing_byte") { $0.append(0) })
            cases.append(damaged(wire, "count_zero") { $0[5 + 33] = 0 })
            cases.append(damaged(wire, "device_id_zero") { $0[6 + 33] = 0 })
            cases.append(damaged(wire, "first_device_is_2") { $0[6 + 33] = 2 })
            for (cl, bytes) in cases {
                let decoded = SignedDeviceList.decode(bytes)
                v.append(vec("list_\(label)_\(cl)", "list_codec", ["wire": hex(bytes), "owner": hex(identity)], [
                    "decodes": decoded != nil,
                    "verifies": decoded?.verify(identity: identity) ?? false,
                    "verifies_for_other_owner": decoded?.verify(identity: wrongOwner) ?? false,
                    "list": decoded.map { listJSON($0.list) } ?? NSNull(),
                    "reencodes_identically": decoded.map { $0.encode() == bytes } ?? false,
                ] as Obj))
            }
        }
        // The counter rule: next counter and the skew limit are the crypto core's, recorded through the public constants.
        v.append(vec("list_constants", "list_constants", [:], [
            "max_devices": DeviceList.maxDevices, "identity_tag": hex(DeviceList.identityTag), "list_tag": hex(DeviceList.listTag),
        ] as Obj))
    }

    // MARK: fan-out and transitions

    private static func fanout(_ v: inout [Obj]) {
        let lp = Data([0x05]) + seq(160, 32)
        func key(_ n: Int) -> Data { Data([0x05]) + seq(n, 32) }
        let own = key(1), m1 = key(40), m2 = key(41), m3 = key(42)
        let lists: [(String, [UInt8]?)] = [("none", nil), ("one", [1]), ("two", [1, 2]), ("three", [1, 2, 3]), ("sparse", [1, 3, 5])]
        for (n, ids) in lists {
            let l = ids.map { list(counter: 9, listPub: lp, entries: $0.map { ($0, key(Int($0) * 7)) }) }
            v.append(vec("recipient_devices_\(n)", "recipient_devices", ["list": l.map(listJSON) ?? NSNull()], DeviceFanout.recipientDevices(contactList: l).map(Int.init)))
            for ownDevice in [UInt8(1), 2, 3] {
                v.append(vec("sibling_devices_\(n)_as_\(ownDevice)", "sibling_devices", ["list": l.map(listJSON) ?? NSNull(), "own_device": Int(ownDevice)],
                             DeviceFanout.siblingDevices(ownList: l, ownDevice: ownDevice).map(Int.init)))
            }
        }
        let ownList = list(counter: 9, listPub: lp, entries: [(1, key(7)), (2, key(14))])
        let l1 = list(counter: 3, listPub: lp, entries: [(1, key(1)), (2, key(2)), (4, key(4))])
        let targets = DeviceFanout.groupDistributionTargets(members: [own, m1, m2, m3], lists: [m1: l1, m3: l1], ownIdentity: own, ownList: ownList, ownDevice: 1)
        v.append(vec("group_distribution_targets", "group_distribution_targets", [
            "members": [own, m1, m2, m3].map(hex), "lists": [hex(m1): listJSON(l1), hex(m3): listJSON(l1)] as Obj,
            "own_identity": hex(own), "own_list": listJSON(ownList), "own_device": 1,
        ], targets.map { ["identity": hex($0.identity), "device": Int($0.device)] as Obj }))
    }

    private static func transitions(_ v: inout [Obj]) {
        let lp = Data([0x05]) + seq(160, 32)
        func key(_ n: Int) -> Data { Data([0x05]) + seq(n, 32) }
        func l(_ entries: [(UInt8, Int)]) -> DeviceList { list(counter: 1, listPub: lp, entries: entries.map { ($0.0, key($0.1)) }) }
        let cases: [(String, DeviceList?, DeviceList)] = [
            ("first_single", nil, l([(1, 1)])),
            ("first_two", nil, l([(1, 1), (2, 2)])),
            ("add_third", l([(1, 1), (2, 2)]), l([(1, 1), (2, 2), (3, 3)])),
            ("remove_second", l([(1, 1), (2, 2), (3, 3)]), l([(1, 1), (3, 3)])),
            ("remove_all", l([(1, 1), (2, 2)]), l([(1, 1)])),
            ("rekey_second", l([(1, 1), (2, 2)]), l([(1, 1), (2, 22)])),
            ("rekey_first_is_left_alone", l([(1, 1), (2, 2)]), l([(1, 11), (2, 2)])),
            ("rekey_and_add", l([(1, 1), (2, 2)]), l([(1, 1), (2, 22), (3, 3)])),
            ("same", l([(1, 1), (2, 2)]), l([(1, 1), (2, 2)])),
            ("replace_ids", l([(1, 1), (2, 2)]), l([(1, 1), (3, 3)])),
        ]
        for (n, before, after) in cases {
            let t = DeviceListTransition.compute(before: before?.devices, after: after)
            v.append(vec("transition_\(n)", "list_transition", ["before": before.map(listJSON) ?? NSNull(), "after": listJSON(after)],
                         ["removed": t.removed.map(Int.init), "added": t.added.map(Int.init), "rekeyed": t.rekeyed.map(Int.init)] as Obj))
        }
        let cur = l([(1, 1), (2, 2), (3, 3)])
        for (n, current, removing) in [("none_removing_none", nil as DeviceList?, Set<UInt8>()), ("two_removing_2", cur, Set<UInt8>([2])), ("two_removing_1_is_ignored", cur, Set<UInt8>([1])), ("two_removing_all", cur, Set<UInt8>([1, 2, 3])), ("two_removing_unknown", cur, Set<UInt8>([5]))] {
            let entries = DeviceListTransition.ownEntries(current: current?.devices, removing: removing, deviceKey: key(99), now: 777)
            v.append(vec("own_entries_\(n)", "own_list_entries", ["current": current.map(listJSON) ?? NSNull(), "removing": removing.sorted().map(Int.init), "device_key": hex(key(99)), "now": 777],
                         entries.map { ["id": Int($0.id), "added_at": Int($0.addedAt), "pub": hex($0.devicePub)] as Obj }))
        }
    }

    // MARK: timers and buffers

    private static func rules(_ v: inout [Obj]) {
        for since in [nil, 0, 100] as [Int?] {
            for elapsed in [0, 899, 900, 901, 86_400] {
                let now = t0 + elapsed
                let r = LinkPendingRules.shouldWipe(pendingSince: since.map { date(t0 + $0) }, now: date(now))
                v.append(vec("link_pending_\(since.map(String.init) ?? "nil")_\(elapsed)", "link_pending_wipe", ["since": since.map { t0 + $0 } ?? NSNull(), "now": now], r))
            }
        }
        for elapsed in [0, 1, 59, 60, 61, 1_199, 1_200, 5_000] {
            for heard in [nil, -60, 0, 5, 700] as [Int?] {
                for retried in [nil, 0, elapsed - 10, elapsed - 61] as [Int?] {
                    let a = LinkPendingRules.primaryAction(
                        publishedAt: date(t0), lastHeard: heard.map { date(t0 + $0) }, lastRetry: retried.map { date(t0 + $0) }, now: date(t0 + elapsed),
                    )
                    let name: String = switch a { case .wait: "wait"; case .retry: "retry"; case .removeUnanswered: "removeUnanswered" }
                    v.append(vec("primary_action_\(elapsed)_\(heard.map(String.init) ?? "nil")_\(retried.map(String.init) ?? "nil")", "primary_action", [
                        "published_at": t0, "last_heard": heard.map { t0 + $0 } ?? NSNull(), "last_retry": retried.map { t0 + $0 } ?? NSNull(), "now": t0 + elapsed,
                    ], name))
                }
            }
        }
        for waiting in [nil, 0] as [Int?] {
            for knew in [false, true] {
                for elapsed in [0, 299, 300, 301] {
                    let r = RestorePublishRules.publishNow(waitingSince: waiting.map { date(t0 + $0) }, backupKnewLinkedDevices: knew, now: date(t0 + elapsed))
                    v.append(vec("restore_publish_\(waiting.map(String.init) ?? "nil")_\(knew)_\(elapsed)", "restore_publish", ["waiting_since": waiting.map { t0 + $0 } ?? NSNull(), "knew_linked": knew, "now": t0 + elapsed], r))
                }
            }
        }
        for elapsed in [0, 7 * 86_400 - 1, 7 * 86_400, 8 * 86_400] {
            v.append(vec("channel_give_up_\(elapsed)", "channel_give_up", ["wanted_since": t0, "now": t0 + elapsed], DeviceChannelPolicy.shouldGiveUp(wantedSince: date(t0), now: date(t0 + elapsed))))
        }
        let own = Data([0x05]) + seq(1, 32), other = Data([0x05]) + seq(2, 32)
        for (sender, device, ownDevice, devices) in [(own, UInt8(2), UInt8(1), [UInt8(1), 2]), (own, 1, 1, [1, 2]), (own, 3, 1, [1, 2]), (other, 2, 1, [1, 2]), (own, 1, 2, [1, 2]), (own, 2, 2, [1, 2])] {
            let r = DeviceReceiveRules.isOwnSibling(sender: sender, senderDevice: device, ownIdentity: own, ownDevice: ownDevice, ownDevices: devices)
            v.append(vec("own_sibling_\(sender == own ? "own" : "other")_\(device)_as_\(ownDevice)_in_\(devices.count)", "own_sibling", [
                "sender": hex(sender), "sender_device": Int(device), "own_identity": hex(own), "own_device": Int(ownDevice), "own_devices": devices.map(Int.init),
            ], r))
        }
        let nowMs = Int64(t0) * 1000
        let offsets: [Int64] = [0, 86_400_000, 86_400_001, -8 * 86_400_000, -8 * 86_400_000 - 1, -1]
        for off in offsets {
            let at = UInt64(nowMs + off)
            v.append(vec("plausible_\(off)", "transcript_plausible", ["sent_at_millis": Int(at), "now": t0], DeviceReceiveRules.isPlausible(sentAtMillis: at, now: date(t0))))
        }
    }

    private static func gatedBuffer(_ v: inout [Obj]) {
        func frame(_ n: Int, sender: Int?, at: Int) -> GatedFrameBuffer.Frame {
            GatedFrameBuffer.Frame(sealed: Data([UInt8(n)]), isAckFrame: false, chainSeed: false, heldSince: date(t0 + at), client: nil, sender: sender.map { Data([UInt8($0)]) })
        }
        func run(_ name: String, _ steps: [(String, Int, Int?, Int)]) {
            var buf = GatedFrameBuffer()
            var ops: [Obj] = []
            var outs: [Any] = []
            for (kind, n, sender, at) in steps {
                if kind == "hold" {
                    buf.hold(frame(n, sender: sender, at: at), now: date(t0 + at))
                    ops.append(["op": "hold", "sealed": n, "sender": sender.map { $0 } ?? NSNull(), "now": at])
                    outs.append(buf.frames.map { Int($0.sealed[0]) })
                } else {
                    let taken = buf.takeAll(now: date(t0 + at))
                    ops.append(["op": "take", "now": at])
                    outs.append(taken.map { Int($0.sealed[0]) })
                }
            }
            v.append(vec("gated_\(name)", "gated_buffer", ["ops": ops], outs))
        }
        // One sender fills its four places, the oldest of that sender goes.
        run("per_sender_cap", (0..<7).map { ("hold", $0, 1, $0) } + [("take", 0, nil, 10)])
        // A duplicate is not held twice.
        run("duplicate", [("hold", 1, 1, 0), ("hold", 1, 1, 1), ("hold", 2, 2, 2), ("take", 0, nil, 3)])
        // Frames without a known sender only count against the total.
        run("anonymous", (0..<24).map { ("hold", $0, nil, $0) } + [("take", 0, nil, 30)])
        // Expiry: a frame older than an hour is not held and not returned.
        run("lifetime", [("hold", 1, 1, 0), ("hold", 2, 2, 3_000), ("hold", 3, 3, 3_700), ("take", 0, nil, 3_700), ("hold", 4, 4, 3_800), ("take", 0, nil, 3_800 + 3_600)])
        // The buffer is full: the oldest frame of the sender with the most frames goes (a unique heaviest sender).
        var steps: [(String, Int, Int?, Int)] = []
        var n = 0
        for (sender, count) in [(1, 4), (2, 3), (3, 3), (4, 3), (5, 3), (6, 3), (7, 1)] {
            for _ in 0..<count { steps.append(("hold", n, sender, n)); n += 1 }
        }
        steps.append(("hold", 100, 8, 40))
        steps.append(("hold", 101, 9, 41))
        steps.append(("take", 0, nil, 50))
        run("full_heaviest_sender_loses", steps)
    }

    private static func relayWire(_ v: inout [Obj]) {
        func k(_ x: RelayWireDecision.Knowledge) -> Obj {
            [
                "confirmed_v4": x.confirmedV4, "ever_confirmed_v4": x.everConfirmedV4, "provisional_v3": x.provisionalV3,
                "v3_only_since": x.v3OnlySince.map { Int($0.timeIntervalSince1970) } ?? NSNull(),
                "first_evidence_at": x.firstEvidenceAt.map { Int($0.timeIntervalSince1970) } ?? NSNull(),
            ]
        }
        let obsName: [(String, RelayWireDecision.Observation)] = [("v4StatusAnswered", .v4StatusAnswered), ("v4ClosedBeforeAnyFrame", .v4ClosedBeforeAnyFrame), ("v3StatusAnswered", .v3StatusAnswered)]
        func run(_ name: String, _ steps: [(Int, String?, Bool)]) {
            var knowledge = RelayWireDecision.Knowledge()
            var ops: [Obj] = []
            var outs: [Any] = []
            for (at, obs, needsV4) in steps {
                if let obs, let o = obsName.first(where: { $0.0 == obs })?.1 {
                    knowledge = RelayWireDecision.update(knowledge, after: o, now: date(t0 + at))
                    ops.append(["op": "update", "obs": obs, "now": at])
                    outs.append(k(knowledge))
                } else {
                    let m = RelayWireDecision.nextMode(needsV4: needsV4, knowledge: knowledge, now: date(t0 + at))
                    ops.append(["op": "next_mode", "needs_v4": needsV4, "now": at])
                    outs.append(m == .v4 ? 4 : 3)
                }
            }
            v.append(vec("relay_wire_\(name)", "relay_wire", ["ops": ops], outs))
        }
        run("fresh", [(0, nil, false), (0, nil, true)])
        run("one_failure_is_no_evidence", [(0, "v4ClosedBeforeAnyFrame", true), (1, nil, true), (2, "v3StatusAnswered", true), (3, nil, true)])
        run("two_failures_a_minute_apart", [
            (0, "v4ClosedBeforeAnyFrame", true), (1, "v3StatusAnswered", true), (10, "v4ClosedBeforeAnyFrame", true), (20, "v3StatusAnswered", true), (21, nil, true),
            (70, "v4ClosedBeforeAnyFrame", true), (80, nil, true), (81, "v3StatusAnswered", true), (82, nil, true), (82 + 899, nil, true), (82 + 900, nil, true), (82 + 901, nil, true),
        ])
        run("evidence_forgotten", [(0, "v4ClosedBeforeAnyFrame", true), (1, "v3StatusAnswered", true), (1_900, "v4ClosedBeforeAnyFrame", true), (1_901, "v3StatusAnswered", true), (1_902, nil, true)])
        run("confirmed_v4_is_sticky", [(0, "v4StatusAnswered", true), (1, "v4ClosedBeforeAnyFrame", true), (2, nil, true), (3, "v3StatusAnswered", true), (4, nil, true), (5, nil, false)])
        run("v3_answer_without_provisional", [(0, "v3StatusAnswered", true), (1, nil, true)])
    }

    // MARK: account sync rules

    private static func accountSync(_ v: inout [Obj]) {
        let nowMs = 1_800_000_000_000
        for (n, stamp) in [("past", nowMs - 5), ("now", nowMs), ("edge", nowMs + 300_000), ("over", nowMs + 300_001), ("far", nowMs + 3_600_000), ("zero", 0), ("max", Int(UInt64.max >> 1))] as [(String, Int)] {
            v.append(vec("stamp_clamp_\(n)", "stamp_clamp", ["stamp": stamp, "now": nowMs], Int(AccountSyncRules.clampedStamp(UInt64(stamp), nowMillis: UInt64(nowMs)))))
        }
        for (n, held, clamped) in [("none", nil, 100), ("older", 99, 100), ("equal", 100, 100), ("newer", 101, 100), ("zero_held", 0, 0)] as [(String, Int?, Int)] {
            v.append(vec("stamp_stale_\(n)", "stamp_stale", ["held": held ?? NSNull(), "clamped": clamped], AccountSyncRules.isStale(held: held.map { UInt64($0) }, clamped: UInt64(clamped))))
        }
        let own = Data([0x05]) + seq(1, 32), other = Data([0x05]) + seq(2, 32)
        for identity in [own, other] {
            for isContact in [false, true] {
                for already in [false, true] {
                    for count in [0, 99, 100, 500] {
                        let r = AccountSyncRules.blockChangeAllowed(identity: identity, ownIdentity: own, isContact: isContact, alreadyBlocked: already, blockedCount: count)
                        v.append(vec("block_allowed_\(identity == own ? "own" : "other")_\(isContact)_\(already)_\(count)", "block_allowed", [
                            "identity": hex(identity), "own_identity": hex(own), "is_contact": isContact, "already_blocked": already, "blocked_count": count,
                        ], r))
                    }
                }
            }
        }
        for ttl in [0, 1, 86_400, 7 * 86_400, 7 * 86_400 + 1] as [UInt32] {
            for isContact in [false, true] {
                v.append(vec("contact_change_\(ttl)_\(isContact)", "contact_change_valid", ["ttl": Int(ttl), "is_contact": isContact], AccountSyncRules.contactChangeValid(ttlSeconds: ttl, isContact: isContact)))
            }
        }
    }

    // MARK: group traffic of linked devices (PROTOCOL 13.9, 21.4)

    /// What an imported snapshot does to the own group chains and the device list work, by kind. The decision that a transfer
    /// keeps its chains and a restore and a provisioning do not is the one the Rust client core takes from Swift.
    private static func postImport(_ v: inout [Obj]) {
        for (name, kind) in [("transfer", SnapshotKind.transfer), ("backup", .backup), ("linked_device", .linkedDevice)] {
            let p = PostImportRules.plan(for: kind)
            v.append(vec("post_import_\(name)", "post_import", ["kind": Int(kind.rawValue)], [
                "wait_for_own_list": p.waitForOwnList, "link_pending": p.linkPending, "invalidate_group_chains": p.invalidateGroupChains, "ensure_own_list": p.ensureOwnList,
            ]))
        }
    }

    /// The inner plaintext a sibling gets as a `sentTranscript` for a group message or action (`transcriptInner`): which
    /// group kinds and which action tags have one, and what it is.
    private static func groupTranscripts(_ v: inout [Obj]) {
        let text = Data("hello group".utf8)
        let body = seq(7, 40)
        var cases: [(String, UInt8, Data)] = [
            ("chat_text", 0x06, text), ("chat_empty", 0x06, Data()), ("chat_binary", 0x06, Data([0xFF, 0x00, 0xC3])),
            ("file_chunk_kind", 0x0A, body), ("chat_kind_not_group", 0x01, text), ("bootstrap_kind", 0x09, body), ("skdm_kind", 0x07, body), ("group_op_kind", 0x08, body),
            ("action_empty", 0x11, Data()), ("action_one_byte", 0x11, Data([1])),
            ("action_tag_only_version_2", 0x11, Data([2, 1]) + body), ("action_tag_version_0", 0x11, Data([0, 1]) + body),
        ]
        for tag in 0...6 {
            cases.append(("action_\(tag)_with_body", 0x11, Data([1, UInt8(tag)]) + body))
            cases.append(("action_\(tag)_empty_body", 0x11, Data([1, UInt8(tag)])))
        }
        for (name, kindByte, plaintext) in cases {
            guard let kind = RelayClient.InnerEnvelopeKind(rawValue: kindByte) else { continue }
            let r = MessageActionCodec.transcriptInner(groupKind: kind, groupPlaintext: plaintext)
            v.append(vec("group_transcript_\(name)", "group_transcript_inner", ["kind": Int(kindByte), "plaintext": hex(plaintext)], r.map { hex($0) } as Any?))
        }
    }

    // MARK: the whole set

    private static func build() throws -> [Obj] {
        var v: [Obj] = []
        decide(&v)
        try codec(&v)
        fanout(&v)
        transitions(&v)
        rules(&v)
        gatedBuffer(&v)
        relayWire(&v)
        accountSync(&v)
        postImport(&v)
        groupTranscripts(&v)
        return v
    }

    private static func render(_ vectors: [Obj]) throws -> Data {
        let doc: Obj = [
            "format": 1,
            "generator": "pizzini/pizziniTests/DeviceGoldenVectorTests.swift",
            "spec": "pizzini/pizzini/Devices/DeviceList.swift, DeviceMessages.swift, ChatStore+DeviceKeys.swift, ChatStore+Devices.swift, AccountSync.swift, ChatStore+SiblingSync.swift",
            "vectors": vectors,
        ]
        var data = try JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        data.append(0x0A)
        return data
    }

    /// `<repo>/client-core/tests/vectors/client_devices.json`, found from this source file.
    private static var vectorFile: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("client-core/tests/vectors/client_devices.json")
    }

    // MARK: tests

    /// Everything except the signed lists is a pure function of the inputs. The lists carry randomized signatures, so the
    /// committed file is compared on the vectors that do not contain them, and the recorded lists are re-checked for what
    /// Swift says about them today.
    @Test("the committed vector file is what Swift produces today")
    func committedFileMatchesSwift() throws {
        let fresh = try Self.build()
        let record = ProcessInfo.processInfo.environment["PIZZINI_RECORD_VECTORS"] != nil
        if record || !FileManager.default.fileExists(atPath: Self.vectorFile.path) {
            try Self.render(fresh).write(to: Self.vectorFile)
            #expect(record, "client_devices.json did not exist and was written; review and commit it")
            return
        }
        let committed = try JSONSerialization.jsonObject(with: Data(contentsOf: Self.vectorFile)) as? Obj
        let committedVectors = (committed?["vectors"] as? [Obj]) ?? []
        func pure(_ list: [Obj]) -> Data {
            let keep = list.filter { ($0["op"] as? String) != "list_codec" }
            return (try? JSONSerialization.data(withJSONObject: keep, options: [.sortedKeys])) ?? Data()
        }
        #expect(pure(fresh) == pure(committedVectors), "device rules changed: re-record with PIZZINI_RECORD_VECTORS=1 and review the diff")
        // The recorded signed lists: what Swift says about those exact bytes today.
        for vv in committedVectors where (vv["op"] as? String) == "list_codec" {
            guard let input = vv["in"] as? Obj, let out = vv["out"] as? Obj, let wire = input["wire"] as? String, let owner = input["owner"] as? String else { continue }
            let decoded = SignedDeviceList.decode(Self.unhex(wire))
            #expect((out["decodes"] as? Bool) == (decoded != nil), "\(vv["name"] ?? "")")
            #expect((out["verifies"] as? Bool) == (decoded?.verify(identity: Self.unhex(owner)) ?? false), "\(vv["name"] ?? "")")
        }
    }
}
