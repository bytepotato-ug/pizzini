import Foundation
import PizziniCryptoCore
import Testing

@testable import pizzini

/// Golden vectors of the relay wire format, recorded from the Swift
/// implementation (`RelayWire`, `OnionHost`, `relayFanoutVerdict`,
/// `RelayClient.deliveryTokenNamespace`).
///
/// The Swift code is the specification of the shared Rust client core
/// (docs/ANDROID.md 3.1). `client-core/tests/vectors/relay_wire.json` is what
/// Swift produces for a fixed set of inputs; `client-core/tests/golden.rs`
/// decodes and re-encodes every vector byte for byte.
///
/// This test builds the vector set from the live Swift functions and compares it
/// with the committed file. If Swift changes behaviour, the test fails and the
/// file must be re-recorded on purpose:
///
///     TEST_RUNNER_PIZZINI_RECORD_VECTORS=1 xcodebuild test ... \
///         -only-testing:pizziniTests/RelayWireGoldenVectorTests
///
/// With `PIZZINI_RECORD_VECTORS` set the test writes the file instead of comparing.
@Suite("Relay wire: golden vectors for the shared Rust client core")
struct RelayWireGoldenVectorTests {
    // MARK: inputs

    private static func seq(_ from: Int, _ count: Int) -> Data { Data((0..<count).map { UInt8(truncatingIfNeeded: from + $0) }) }
    private static let peer = seq(0, 33)
    private static let me = seq(100, 33)
    private static let long64 = seq(7, 64)
    private static let sealedSmall = Data([0xAA, 0xBB, 0xCC])
    private static let sealedBig = seq(3, 1000)
    private static func repeated(_ byte: UInt8, _ count: Int) -> Data { Data(repeating: byte, count: count) }
    private static let hashcashIdA = Data([0x05]) + repeated(0x01, 32)
    private static let hashcashIdB = Data([0x05]) + repeated(0x02, 32)
    private static let hashcashCases: [(String, Data, Data, UInt64)] = [
        ("a", hashcashIdA, hashcashIdB, 490_000),
        ("b_hour_zero", hashcashIdA, hashcashIdB, 0),
        ("c_longest_ids_max_hour", repeated(0x05, 33), repeated(0x07, 64), UInt64.max),
        ("d_swapped", hashcashIdB, hashcashIdA, 490_000),
    ]
    private static let token52 = Data(repeating: 7, count: 52)
    private static let nonce16 = Data(repeating: 5, count: 16)
    private static let sig64 = Data(repeating: 6, count: 64)
    private static let vk33 = Data(repeating: 8, count: 33)
    private static let devPub33 = seq(40, 33)
    private static let list381 = seq(9, 381)

    // MARK: JSON helpers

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

    private typealias Obj = [String: Any]

    private static func vec(_ name: String, _ op: String, _ input: Obj, _ out: Any?) -> Obj {
        ["name": name, "op": op, "in": input, "out": out ?? NSNull()]
    }

    // MARK: the vector set

    private static func build() -> [Obj] {
        var v: [Obj] = []

        // Domain separation tags.
        for ver in [3, 4] {
            v.append(vec("hello_tag_v\(ver)", "hello_tag", ["version": ver], hex(RelayWire.helloTag(version: UInt8(ver)))))
        }

        // HELLO signing payload (the bytes both keys sign, without the tag prefix).
        v.append(vec("hello_signing_payload_v3", "hello_signing_payload",
            ["version": 3, "peer_id": hex(peer), "verify_key": hex(vk33), "timestamp": "1800000000", "nonce": hex(nonce16),
             "device_id": 1, "device_public": "", "list": ""],
            hex(RelayWire.helloSigningPayload(version: 3, peerID: peer, verifyKey: vk33, timestamp: 1_800_000_000, nonce: nonce16, deviceID: 1))))
        for (name, dev, list) in [("v4_no_list", UInt8(1), Data()), ("v4_device2_list", UInt8(2), list381), ("v4_device5_short_list", UInt8(5), seq(1, 10))] {
            v.append(vec("hello_signing_payload_\(name)", "hello_signing_payload",
                ["version": 4, "peer_id": hex(peer), "verify_key": hex(vk33), "timestamp": "1800000000", "nonce": hex(nonce16),
                 "device_id": Int(dev), "device_public": hex(devPub33), "list": hex(list)],
                hex(RelayWire.helloSigningPayload(version: 4, peerID: peer, verifyKey: vk33, timestamp: 1_800_000_000, nonce: nonce16,
                                                  deviceID: dev, devicePublic: devPub33, list: list))))
        }

        // HELLO.
        v.append(vec("hello_v3", "hello",
            ["version": 3, "peer_id": hex(peer), "verify_key": hex(vk33), "timestamp": "1800000000", "nonce": hex(nonce16),
             "device_id": 1, "signature": hex(sig64), "device_public": "", "list": "", "device_signature": ""],
            hex(RelayWire.hello(version: 3, peerID: peer, verifyKey: vk33, timestamp: 1_800_000_000, nonce: nonce16, deviceID: 1, signature: sig64))))
        for (name, dev, list) in [("device1_no_list", UInt8(1), Data()), ("device2_full_list", UInt8(2), list381), ("device5_short_list", UInt8(5), seq(1, 10))] {
            let devSig = Data(repeating: 9, count: 64)
            v.append(vec("hello_v4_\(name)", "hello",
                ["version": 4, "peer_id": hex(peer), "verify_key": hex(vk33), "timestamp": "18446744073709551615", "nonce": hex(nonce16),
                 "device_id": Int(dev), "signature": hex(sig64), "device_public": hex(devPub33), "list": hex(list), "device_signature": hex(devSig)],
                hex(RelayWire.hello(version: 4, peerID: peer, verifyKey: vk33, timestamp: UInt64.max, nonce: nonce16, deviceID: dev, signature: sig64,
                                    devicePublic: devPub33, list: list, deviceSignature: devSig))))
        }

        // SEND and ACK, both versions.
        let routedCases: [(String, Data, UInt8, UInt32, Data, Data)] = [
            ("basic", peer, 1, 60, token52, sealedSmall),
            ("device3", peer, 3, 3600, token52, sealedSmall),
            ("max_ttl", peer, 5, 604_800, token52, sealedBig),
            ("zero_ttl_empty_token_empty_sealed", peer, 2, 0, Data(), Data()),
            ("peer_id_64", long64, 4, UInt32.max, token52, sealedSmall),
        ]
        for type in [UInt8(2), UInt8(6)] {
            for ver in [3, 4] {
                for (n, to, dev, ttl, token, sealed) in routedCases {
                    v.append(vec("\(type == 2 ? "send" : "ack")_v\(ver)_\(n)", "routed",
                        ["frame_type": Int(type), "version": ver, "to": hex(to), "to_device": Int(dev), "ttl": Int(ttl), "token": hex(token), "sealed": hex(sealed)],
                        hex(RelayWire.routed(frameType: type, version: UInt8(ver), to: to, toDevice: dev, ttl: ttl, token: token, sealed: sealed))))
                }
            }
        }

        // BUNDLE_REQUEST.
        for (n, ver, td, fd, nonce) in [("v3", 3, UInt8(1), UInt8(1), UInt64(9)), ("v4_devices", 4, 2, 5, UInt64.max), ("v4_zero_nonce", 4, 1, 1, 0)] as [(String, Int, UInt8, UInt8, UInt64)] {
            v.append(vec("bundle_request_\(n)", "bundle_request",
                ["version": ver, "to": hex(peer), "to_device": Int(td), "from": hex(me), "from_device": Int(fd), "hashcash_nonce": String(nonce)],
                hex(RelayWire.bundleRequest(version: UInt8(ver), to: peer, toDevice: td, from: me, fromDevice: fd, hashcashNonce: nonce))))
        }

        // BUNDLE_RESPONSE (4) and CHAIN_SEED_DELIVERY (13).
        for type in [UInt8(4), UInt8(13)] {
            for ver in [3, 4] {
                for (n, td, fd, rest) in [("basic", UInt8(1), UInt8(1), sealedSmall), ("devices", 2, 3, sealedBig), ("empty_rest", 5, 4, Data())] as [(String, UInt8, UInt8, Data)] {
                    v.append(vec("\(type == 4 ? "bundle_response" : "chain_seed")_v\(ver)_\(n)", "from_addressed",
                        ["frame_type": Int(type), "version": ver, "to": hex(peer), "to_device": Int(td), "from": hex(me), "from_device": Int(fd), "rest": hex(rest)],
                        hex(RelayWire.fromAddressed(frameType: type, version: UInt8(ver), to: peer, toDevice: td, from: me, fromDevice: fd, rest: rest))))
                }
            }
        }

        // Frames identical in both versions.
        v.append(vec("register_push", "register_push", ["token": hex(seq(1, 32))], hex(RelayWire.registerPush(token: seq(1, 32)))))
        v.append(vec("deregister_push", "deregister_push", [:], hex(RelayWire.deregisterPush())))
        v.append(vec("status_request", "status_request", [:], hex(RelayWire.statusRequest())))
        v.append(vec("register_chain", "register_chain",
            ["chain_id": hex(seq(1, 16)), "root": hex(seq(50, 32)), "length": 16_384],
            hex(RelayWire.registerChain(chainID: seq(1, 16), root: seq(50, 32), length: 16_384))))
        v.append(vec("register_chain_max_length", "register_chain",
            ["chain_id": hex(seq(1, 16)), "root": hex(seq(50, 32)), "length": 1_048_576],
            hex(RelayWire.registerChain(chainID: seq(1, 16), root: seq(50, 32), length: 1_048_576))))
        v.append(vec("cover", "cover", ["body": hex(seq(0, RelayWire.coverPayloadLen))], hex(RelayWire.cover(body: seq(0, RelayWire.coverPayloadLen)))))
        for (n, p) in [("empty", Data()), ("one_byte", Data([8])), ("long", sealedBig)] {
            v.append(vec("framed_\(n)", "framed", ["payload": hex(p)], hex(RelayWire.framed(p))))
        }

        // Parsers: what a client does with the body (after the type byte) of a frame from the relay.
        let tokenBody = { (ver: UInt8, dev: UInt8) -> Data in
            RelayWire.routed(frameType: 2, version: ver, to: peer, toDevice: dev, ttl: 77, token: token52, sealed: sealedSmall).dropFirst()
        }
        for ver in [3, 4] {
            let good = Data(tokenBody(UInt8(ver), 3))
            let expectDevice = ver == 4 ? 3 : 1
            func parsedRouted(_ body: Data) -> Obj? {
                guard let p = RelayWire.parseRouted(version: UInt8(ver), body: body) else { return nil }
                return ["to_device": Int(p.toDevice), "ttl": Int(p.ttl), "token": hex(p.token), "sealed": hex(p.sealed)]
            }
            _ = expectDevice
            let cases: [(String, Data)] = [
                ("good", good),
                ("empty", Data()),
                ("truncated_header", good.prefix(10)),
                ("truncated_token", good.prefix(good.count - sealedSmall.count - 5)),
                ("no_sealed", good.prefix(good.count - sealedSmall.count)),
                ("other_version_layout", Data(tokenBody(ver == 4 ? 3 : 4, 3))),
                ("device_zero", { var d = good; if ver == 4 { d[2 + 33] = 0 }; return d }()),
                ("device_six", { var d = good; if ver == 4 { d[2 + 33] = 6 }; return d }()),
            ]
            for (n, body) in cases {
                v.append(vec("parse_routed_v\(ver)_\(n)", "parse_routed", ["version": ver, "body": hex(body)], parsedRouted(body)))
            }
        }
        for ver in [3, 4] {
            let full = Data(RelayWire.fromAddressed(frameType: 4, version: UInt8(ver), to: peer, toDevice: 2, from: me, fromDevice: 3, rest: sealedSmall).dropFirst())
            let other = Data(RelayWire.fromAddressed(frameType: 4, version: ver == 4 ? 3 : 4, to: peer, toDevice: 2, from: me, fromDevice: 3, rest: sealedSmall).dropFirst())
            func parsed(_ body: Data) -> Obj? {
                guard let p = RelayWire.parseFromAddressed(version: UInt8(ver), body: body) else { return nil }
                return ["from": hex(p.from), "from_device": Int(p.fromDevice), "rest": hex(p.rest)]
            }
            let cases: [(String, Data)] = [
                ("good", full), ("empty", Data()), ("only_to", full.prefix(35)), ("truncated_from", full.prefix(40)),
                ("no_rest", full.prefix(full.count - sealedSmall.count)), ("other_version_layout", other),
                ("from_device_zero", { var d = full; if ver == 4 { d[2 + 33 + 1 + 2 + 33] = 0 }; return d }()),
                ("from_device_six", { var d = full; if ver == 4 { d[2 + 33 + 1 + 2 + 33] = 6 }; return d }()),
            ]
            for (n, body) in cases {
                v.append(vec("parse_from_addressed_v\(ver)_\(n)", "parse_from_addressed", ["version": ver, "body": hex(body)], parsed(body)))
            }
        }
        for ver in [3, 4] {
            let full = Data(RelayWire.bundleRequest(version: UInt8(ver), to: peer, toDevice: 2, from: me, fromDevice: 3, hashcashNonce: 0x0102_0304_0506_0708).dropFirst())
            func parsed(_ body: Data) -> Obj? {
                guard let p = RelayWire.parseBundleRequest(version: UInt8(ver), body: body) else { return nil }
                return ["from": hex(p.from), "from_device": Int(p.fromDevice)]
            }
            let cases: [(String, Data)] = [
                ("good", full), ("empty", Data()), ("no_nonce", full.prefix(full.count - 8)), ("trailing_bytes", full + Data([1, 2, 3])),
                ("only_to", full.prefix(35)),
            ]
            for (n, body) in cases {
                v.append(vec("parse_bundle_request_v\(ver)_\(n)", "parse_bundle_request", ["version": ver, "body": hex(body)], parsed(body)))
            }
        }

        // STATUS_RESPONSE as the relay writes it (relay/src/main.rs `encode_response_for`).
        func statusBody(version: UInt8, dirty: UInt8, crate: Data, sha: Data, hashLen: Int = 32, hash: Data = seq(200, 32), trailing: Data = Data()) -> Data {
            var d = Data([version, dirty])
            d.append(contentsOf: [UInt8(crate.count >> 8), UInt8(crate.count & 0xFF)]); d.append(crate)
            d.append(contentsOf: [UInt8(sha.count >> 8), UInt8(sha.count & 0xFF)]); d.append(sha)
            d.append(UInt8(hashLen)); d.append(hash); d.append(trailing)
            return d
        }
        func parsedStatus(_ body: Data) -> Obj? {
            guard let p = RelayWire.parseStatusResponse(body: body) else { return nil }
            return ["protocol_version": Int(p.protocolVersion), "git_dirty": Int(p.gitDirty), "crate_version": hex(p.crateVersion),
                    "git_sha": hex(p.gitSha), "binary_sha256": hex(p.binarySha256)]
        }
        let sha40 = Data("0123456789abcdef0123456789abcdef01234567".utf8)
        let statusCases: [(String, Data)] = [
            ("v3", statusBody(version: 3, dirty: 0, crate: Data("1.0.0".utf8), sha: sha40)),
            ("v4_dirty", statusBody(version: 4, dirty: 1, crate: Data("1.2.3-rc1".utf8), sha: Data("unknown".utf8))),
            ("empty_strings", statusBody(version: 4, dirty: 2, crate: Data(), sha: Data())),
            ("invalid_utf8_crate", statusBody(version: 4, dirty: 0, crate: Data([0xFF, 0xFE]), sha: sha40)),
            ("trailing_bytes_ignored", statusBody(version: 4, dirty: 0, crate: Data("1".utf8), sha: sha40, trailing: Data([1, 2, 3]))),
            ("hash_len_31", statusBody(version: 4, dirty: 0, crate: Data("1".utf8), sha: sha40, hashLen: 31, hash: seq(1, 31))),
            ("hash_len_33", statusBody(version: 4, dirty: 0, crate: Data("1".utf8), sha: sha40, hashLen: 33, hash: seq(1, 33))),
            ("truncated_hash", Data(statusBody(version: 4, dirty: 0, crate: Data("1".utf8), sha: sha40).dropLast(1))),
            ("empty", Data()),
        ]
        for (n, body) in statusCases {
            v.append(vec("parse_status_response_\(n)", "parse_status_response", ["body": hex(body)], parsedStatus(body)))
        }

        // Fanout verdict.
        func outcome(_ s: String) -> RelayOutcome {
            if s == "ack" { return .ack }
            if s == "timeout" { return .timeout }
            if s == "not_attempted" { return .notAttempted }
            if s.hasPrefix("nack:") { return .nack(reason: String(s.dropFirst(5))) }
            return .networkError(String(s.dropFirst(8))) // "network:"
        }
        let verdictCases: [(String, [String])] = [
            ("empty", []), ("one_ack", ["ack"]), ("ack_among_failures", ["nack:x", "timeout", "ack"]),
            ("timeout_only", ["timeout"]), ("network_only", ["network:reset"]), ("not_attempted_only", ["not_attempted"]),
            ("nack_and_retryable", ["nack:token replay", "not_attempted"]), ("all_nack", ["nack:a", "nack:b", "nack:c"]),
            ("single_nack", ["nack:malformed"]),
        ]
        for (n, outs) in verdictCases {
            let verdict: Obj
            switch relayFanoutVerdict(outs.map(outcome)) {
            case .delivered: verdict = ["kind": "delivered"]
            case .pending(let after): verdict = ["kind": "pending", "retry_after": Int(after)]
            case .failed(let reason): verdict = ["kind": "failed", "reason": reason]
            }
            v.append(vec("fanout_verdict_\(n)", "fanout_verdict", ["outcomes": outs], verdict))
        }

        // Onion host rules and the relay scoped namespace.
        let onion = "pizzini2rblrswjmq7axintrq55lhnqwudf7vawckrt3toqps26vxxyd.onion"
        let onionCases: [(String, String)] = [
            ("valid", onion), ("upper", onion.uppercased()), ("mixed", String(onion.prefix(10)).uppercased() + String(onion.dropFirst(10))),
            ("clearnet", "example.com"), ("empty", ""), ("space_suffix", onion + " "), ("subdomain", "x." + onion), ("evil_suffix", "evil.com.onion"),
            ("short_label", String(repeating: "a", count: 55) + ".onion"), ("long_label", String(repeating: "a", count: 57) + ".onion"),
            ("digit_1", String(repeating: "1", count: 56) + ".onion"), ("v2_label", String(repeating: "a", count: 16) + ".onion"),
            ("ideographic_stop", String(repeating: "a", count: 56) + "\u{3002}onion"), ("kelvin_sign", String(repeating: "a", count: 55) + "\u{212A}.onion"),
            ("fullwidth", "\u{FF50}" + String(onion.dropFirst())), ("no_tld", String(repeating: "a", count: 56)), ("two_dots", String(repeating: "a", count: 56) + "..onion"),
        ]
        for (n, raw) in onionCases {
            v.append(vec("onion_\(n)", "onion_canonical", ["raw": raw], OnionHost.canonical(raw)))
        }
        for (n, host, port) in [("onion", onion, UInt16(7777)), ("onion_upper", onion.uppercased(), 7777), ("other_port", onion, 1), ("loopback", "127.0.0.1", 65_535), ("mixed_case_clearnet", "Example.COM", 80)] as [(String, String, UInt16)] {
            v.append(vec("namespace_\(n)", "delivery_token_namespace", ["host": host, "port": Int(port)],
                         hex(RelayClient.deliveryTokenNamespace(host: host, port: port))))
        }

        // Hashcash challenge v2 (PROTOCOL 8.1), taken from the real app function: the proof binds the requester.
        // A is the baseline, B the hour edge, C the longest ids with the largest hour, D swaps requester and target.
        for (n, to, from, hour) in hashcashCases {
            v.append(vec("hashcash_challenge_v2_\(n)", "hashcash_challenge_v2",
                         ["to_id": hex(to), "from_id": hex(from), "hour": String(hour)],
                         hex(ChatStore.hashcashChallenge(for: to, from: from, hour: hour))))
        }
        return v
    }

    private static func render() throws -> Data {
        let doc: Obj = [
            "format": 1,
            "generator": "pizzini/pizziniTests/RelayWireGoldenVectorTests.swift",
            "spec": "swift/Sources/PizziniCryptoCore/RelayWire.swift, RelayClient.swift, RelayRegistry.swift",
            "vectors": build(),
        ]
        var data = try JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        data.append(0x0A)
        return data
    }

    /// `<repo>/client-core/tests/vectors/relay_wire.json`, found from this source file.
    private static var vectorFile: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("client-core/tests/vectors/relay_wire.json")
    }

    // MARK: tests

    @Test("the committed vector file is what Swift produces today")
    func committedFileMatchesSwift() throws {
        let fresh = try Self.render()
        let record = ProcessInfo.processInfo.environment["PIZZINI_RECORD_VECTORS"] != nil
        if record || !FileManager.default.fileExists(atPath: Self.vectorFile.path) {
            try fresh.write(to: Self.vectorFile)
            // A first recording is not a pass: review the file, commit it, run again.
            #expect(record, "relay_wire.json did not exist and was written; review and commit it")
            return
        }
        let committed = try Data(contentsOf: Self.vectorFile)
        #expect(fresh == committed, "RelayWire output changed: re-record with PIZZINI_RECORD_VECTORS=1 and review the diff")
    }

    @Test("vector inputs are real: spot checks against hand written layouts")
    func spotChecks() {
        // The same bytes RelayWireV4Tests pins by hand, so a bug in the vector builder cannot hide here.
        let hello = RelayWire.registerPush(token: Data([1, 2, 3]))
        #expect(hello == Data([5, 0, 3, 1, 2, 3]))
        #expect(RelayWire.framed(Data([8])) == Data([0, 0, 0, 1, 8]))
        #expect(RelayWire.deregisterPush() == Data([11]))
        #expect(RelayWire.statusRequest() == Data([8]))
        #expect(Self.unhex("0aff") == Data([0x0A, 0xFF]))
        let build = Self.build()
        #expect(build.count > 100, "got \(build.count) vectors")
        #expect(Set(build.compactMap { $0["name"] as? String }).count == build.count, "vector names are unique")
    }

    @Test("hashcash challenge v2 matches fixed expected values and binds the requester")
    func hashcashChallengeV2() {
        // Expected values computed independently of this code (own BLAKE3 implementation, cross-checked with the
        // blake3 crate) and shared with the relay and the Rust core tests, so a drift in either side shows here.
        let expected = [
            "c5617a7bf5bee945686763fe3f8e4ef25fe1a1236ee02f61da9b361c2e32f9e5",
            "a4540c332a690f1891fd3b868dba18d87112e8d4d2de8c37a87271fd84225497",
            "bff789f08ce4e59b3928c74c73c5d317777ce2905e4acc5558a2c26bee4a701b",
            "3450f20f17f91b4bcb99f065a2c0db49ec60238d185cb5012d8921b086e76842",
        ]
        for ((name, to, from, hour), want) in zip(Self.hashcashCases, expected) {
            #expect(Self.hex(ChatStore.hashcashChallenge(for: to, from: from, hour: hour)) == want, "\(name)")
        }
        // The old challenge for case A (tag v1, no requester) must not be what the app computes any more.
        #expect(Self.hex(ChatStore.hashcashChallenge(for: Self.hashcashIdA, from: Self.hashcashIdB, hour: 490_000))
                != "61643ca7c0f8fa59a04b42d8a41108bdd407397daeadd98bd5a156571971ca26")
        // A proof found for one requester does not carry over to another one (nonces from the shared vectors).
        let own = ChatStore.hashcashChallenge(for: Self.hashcashIdA, from: Self.hashcashIdB, hour: 490_000)
        #expect(Hashcash.compute(challenge: own, bits: 8) == 81)
        #expect(Hashcash.compute(challenge: own, bits: 12) == 2270)
        let proof = { (challenge: Data, nonce: UInt64) in Self.leadingZeroBits(Blake3.hash(challenge + Self.bigEndian(nonce))) }
        #expect(proof(own, 2270) >= 12)
        let other = ChatStore.hashcashChallenge(for: Self.hashcashIdA, from: Data([0x05]) + Self.repeated(0x03, 32), hour: 490_000)
        #expect(proof(other, 2270) < 12, "the proof for requester B must not pass for requester 03")
    }

    private static func bigEndian(_ v: UInt64) -> Data {
        var be = v.bigEndian
        return withUnsafeBytes(of: &be) { Data($0) }
    }

    private static func leadingZeroBits(_ d: Data) -> Int {
        var n = 0
        for b in d {
            if b == 0 { n += 8; continue }
            n += b.leadingZeroBitCount
            break
        }
        return n
    }
}
