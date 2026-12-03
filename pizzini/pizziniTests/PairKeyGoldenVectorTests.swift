import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Golden vectors for the pair key (docs/PROTOCOL.md 11.10), recorded from the live Swift code through the C ABI and
/// replayed by `client-core/tests/pair_vectors.rs` against the Rust core, so both hosts agree byte for byte:
///
/// - `hmac`, `contribution`, `key`, `confirm`: the primitives and the derivation of `K_pair` (identities in either order);
/// - `init_tag`: the exact input layout of the initiation tag and the tag, over every field that changes it;
/// - `bundle_tag`: the tag of a bundle;
/// - `tail`: the tail records of a padded plaintext, encoded and decoded (unknown, repeated, truncated records included);
/// - `tag_required`: when a PreKey message must carry a valid tag;
/// - `policy`: `PairKeyPolicy` (when the banner offers a QR scan instead of "accept", when a refusal row may show).
///
/// Re-record on purpose after a behavior change, twice, and compare:
///
///     TEST_RUNNER_PIZZINI_RECORD_VECTORS=1 xcodebuild test ... \
///         -only-testing:pizziniTests/PairKeyGoldenVectorTests
@Suite("Pair key: golden vectors for the shared Rust client core")
struct PairKeyGoldenVectorTests {
    private typealias Obj = [String: Any]

    private static func hex(_ d: Data?) -> Any { d.map { $0.map { String(format: "%02x", $0) }.joined() } ?? NSNull() }
    private static func bytes(_ n: Int, _ seed: UInt8) -> Data { Data((0..<n).map { UInt8(truncatingIfNeeded: Int(seed) &* 31 &+ $0 &* 7 &+ 1) }) }
    private static func id(_ n: UInt8) -> Data { Data([0x05]) + Data(repeating: n, count: 32) }
    private static let T0 = 1_800_000_000_000
    private static func date(ms: Int) -> Date { Date(timeIntervalSince1970: TimeInterval(ms) / 1000) }

    // MARK: primitives

    private static func hmacVectors() -> [Obj] {
        let cases: [(Data, Data)] = [
            (Data("Jefe".utf8), Data("what do ya want for nothing?".utf8)),
            (Data(repeating: 0xaa, count: 131), Data("Test Using Larger Than Block-Size Key - Hash Key First".utf8)),
            (bytes(32, 1), Data()),
            (bytes(32, 2), bytes(200, 3)),
        ]
        return cases.map { ["key": hex($0.0), "msg": hex($0.1), "out": hex(PairKey.hmac(key: $0.0, message: $0.1))] }
    }

    private static func contributionVectors() -> [Obj] {
        [(1, 1), (1, 2), (2, 1), (3, 9)].map { r, p in
            let root = bytes(32, UInt8(r))
            return ["root": hex(root), "peer": hex(id(UInt8(p))), "out": hex(PairKey.contribution(root: root, peerID: id(UInt8(p))))]
        }
    }

    private static func keyVectors() -> [Obj] {
        var out: [Obj] = []
        for (a, b) in [(1, 2), (2, 1), (7, 7), (3, 200)] {
            let ca = bytes(32, UInt8(10 + a)), cb = bytes(32, UInt8(20 + b))
            out.append([
                "own": hex(id(UInt8(a))), "own_c": hex(ca), "peer": hex(id(UInt8(b))), "peer_c": hex(cb),
                "out": hex(PairKey.deriveKey(ownID: id(UInt8(a)), ownContribution: ca, peerID: id(UInt8(b)), peerContribution: cb)),
            ])
        }
        return out
    }

    private static func repairKeyVectors() -> [Obj] {
        let secret = bytes(32, 45)
        return [(1, 2), (2, 1), (4, 4)].map { a, b in
            ["a": hex(id(UInt8(a))), "b": hex(id(UInt8(b))), "secret": hex(secret),
             "out": hex(PairKey.repairKey(idA: id(UInt8(a)), idB: id(UInt8(b)), secret: secret))]
        }
    }

    private static func confirmVectors() -> [Obj] {
        let key = bytes(32, 40)
        return [(1, 2), (2, 1)].map { s, r in
            ["key": hex(key), "sender": hex(id(UInt8(s))), "recipient": hex(id(UInt8(r))),
             "out": hex(PairKey.confirm(key: key, senderID: id(UInt8(s)), recipientID: id(UInt8(r))))]
        }
    }

    // MARK: initiation tag

    private struct Facts {
        var sender = id(1), senderDevice: UInt8 = 1, recipient = id(2), recipientDevice: UInt8 = 1
        var preKey: UInt32? = 5, signed: UInt32 = 6, kyber: UInt32? = 7
        var ciphertext = bytes(40, 50), base = bytes(33, 60)
    }

    private static func tagVector(_ f: Facts, key: Data) -> Obj {
        let input = PairKey.initTagInput(
            senderID: f.sender, senderDevice: f.senderDevice, recipientID: f.recipient, recipientDevice: f.recipientDevice,
            preKeyID: f.preKey, signedPreKeyID: f.signed, kyberPreKeyID: f.kyber, kyberCiphertext: f.ciphertext, baseKey: f.base,
        )
        return [
            "sender": hex(f.sender), "sender_device": Int(f.senderDevice), "recipient": hex(f.recipient), "recipient_device": Int(f.recipientDevice),
            "pre_key": f.preKey.map { Int($0) } ?? -1, "signed": Int(f.signed), "kyber": f.kyber.map { Int($0) } ?? -1,
            "ciphertext": hex(f.ciphertext), "base": hex(f.base), "key": hex(key),
            "input": hex(input), "tag": hex(input.flatMap { PairKey.hmac(key: key, message: $0) }),
        ]
    }

    private static func initTagVectors() -> [Obj] {
        let key = bytes(32, 70)
        var variants: [Facts] = [Facts()]
        var f = Facts(); f.senderDevice = 2; variants.append(f)
        f = Facts(); f.recipientDevice = 3; variants.append(f)
        f = Facts(); f.preKey = nil; variants.append(f)
        f = Facts(); f.preKey = 0xFFFF_FFFF; variants.append(f)
        f = Facts(); f.signed = 7; variants.append(f)
        f = Facts(); f.kyber = nil; variants.append(f)
        f = Facts(); f.kyber = 8; variants.append(f)
        f = Facts(); f.ciphertext = bytes(40, 51); variants.append(f)
        f = Facts(); f.ciphertext = Data(); variants.append(f)
        f = Facts(); f.base = bytes(33, 61); variants.append(f)
        f = Facts(); f.sender = id(3); variants.append(f)
        f = Facts(); f.recipient = id(3); variants.append(f)
        return variants.map { tagVector($0, key: key) }
    }

    private static func bundleTagVectors() -> [Obj] {
        let key = bytes(32, 80)
        return [bytes(1867, 1), bytes(1867, 2), Data()].map { ["key": hex(key), "bundle": hex($0), "out": hex(PairKey.bundleTag(key: key, bundle: $0))] }
    }

    // MARK: tail records

    private static func record(_ type: UInt8, _ body: Data) -> Data {
        Data([type, UInt8(body.count >> 8), UInt8(body.count & 0xFF)]) + body
    }

    private static func tailVectors() -> [Obj] {
        let list = bytes(300, 90)
        let plain = Data([1]) + bytes(32, 91)
        let confirmed = Data([1]) + bytes(32, 92) + bytes(16, 93)
        let tag = bytes(32, 94), root = bytes(32, 95)
        var out: [Obj] = []
        // Encoded the way the store writes them, then decoded again.
        let repair = id(9) + bytes(32, 98)
        let encodes: [(Data?, Data?, Data?, Data?, Data?)] = [
            (list, plain, nil, nil, nil), (nil, confirmed, nil, nil, tag), (list, confirmed, root, nil, tag), (nil, nil, root, nil, nil), (nil, nil, nil, nil, tag), (nil, nil, nil, nil, nil),
            (nil, nil, nil, repair, nil), (list, confirmed, root, repair, tag),
        ]
        for (l, c, r, k, t) in encodes {
            let enc = PairKey.encodeTail(list: l, contribution: c, root: r, repair: k, tag: t)
            let padded = (enc ?? Data()) + Data(repeating: 0, count: 40)
            out.append(["op": "roundtrip", "list": hex(l), "contribution": hex(c), "root": hex(r), "repair": hex(k), "tag": hex(t),
                        "encoded": hex(enc), "decoded": hex(PairKey.decodeTail(padded))])
        }
        // Hand made tails: what a decoder must survive.
        let hostile: [(String, Data)] = [
            ("empty", Data()),
            ("only zeros", Data(repeating: 0, count: 64)),
            ("unknown type is skipped", record(9, Data("future".utf8)) + record(3, tag)),
            ("repeated type keeps the first", record(3, tag) + record(3, bytes(32, 96))),
            ("wrong contribution length is skipped", record(2, Data([1, 2, 3])) + record(3, tag)),
            ("wrong tag length is skipped", record(3, bytes(31, 97)) + record(4, Data([1]) + root)),
            ("truncated record ends the walk", record(3, tag).prefix(20) + Data()),
            ("wrong root version is skipped", record(4, Data([2]) + root)),
            ("repair record with a wrong version is skipped", record(5, Data([2]) + id(9) + bytes(32, 98))),
            ("list then contribution", record(1, list) + record(2, plain)),
            ("empty list is skipped", record(1, Data()) + record(3, tag)),
        ]
        for (name, tail) in hostile {
            out.append(["op": "decode", "name": name, "tail": hex(tail), "decoded": hex(PairKey.decodeTail(tail))])
        }
        return out
    }

    // MARK: decision and policy

    private static func tagRequiredVectors() -> [Obj] {
        var out: [Obj] = []
        for bits in 0..<8 {
            let f = (0..<3).map { (bits >> (2 - $0)) & 1 == 1 }
            out.append(["in": f, "out": PairKey.tagRequired(pairEnforced: f[0], isPrekey: f[1], installsSession: f[2])!])
        }
        return out
    }

    private static func policyVectors() -> [Obj] {
        let life = Int(PairKeyPolicy.refusalLifetime * 1000)
        var out: [Obj] = []
        for status in 0...2 {
            for held in [false, true] {
                for delta in [NSNull() as Any, 0, life - 1, life, life + 1] {
                    let last: Date? = (delta as? Int).map { date(ms: T0 - $0) }
                    out.append([
                        "status": status, "held": held, "refusal_age": delta, "now": T0,
                        "out": PairKeyPolicy.needsPairAgain(status: status, hasHeldSession: held, lastRefusal: last, now: date(ms: T0)),
                    ])
                }
            }
        }
        return out
    }

    private static func noticeVectors() -> [Obj] {
        let interval = Int(PairKeyPolicy.noticeInterval * 1000)
        var out: [Obj] = [["last": NSNull(), "now": T0, "out": PairKeyPolicy.mayShowRefusalNotice(lastNotice: nil, now: date(ms: T0))]]
        for delta in [0, 1, interval - 1, interval, interval + 1] {
            out.append(["last": T0, "now": T0 + delta,
                        "out": PairKeyPolicy.mayShowRefusalNotice(lastNotice: date(ms: T0), now: date(ms: T0 + delta))])
        }
        return out
    }

    // MARK: file

    private static func render() throws -> Data {
        let doc: Obj = [
            "format": 1,
            "generator": "pizzini/pizziniTests/PairKeyGoldenVectorTests.swift",
            "spec": "pizzini/pizzini/PairKey.swift, swift/Sources/PizziniCryptoCore (PairKey), crypto-core/src/pair.rs",
            "hmac": hmacVectors(),
            "contribution": contributionVectors(),
            "key": keyVectors(),
            "confirm": confirmVectors(),
            "repair_key": repairKeyVectors(),
            "init_tag": initTagVectors(),
            "bundle_tag": bundleTagVectors(),
            "tail": tailVectors(),
            "tag_required": tagRequiredVectors(),
            "policy": policyVectors(),
            "notice": noticeVectors(),
        ]
        var data = try JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        data.append(0x0A)
        return data
    }

    private static var vectorFile: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("client-core/tests/vectors/client_pair.json")
    }

    @Test("the committed vector file is what Swift produces today")
    func committedFileMatchesSwift() throws {
        let fresh = try Self.render()
        let record = ProcessInfo.processInfo.environment["PIZZINI_RECORD_VECTORS"] != nil
        if record || !FileManager.default.fileExists(atPath: Self.vectorFile.path) {
            try fresh.write(to: Self.vectorFile)
            #expect(record, "client_pair.json did not exist and was written; review and commit it")
            return
        }
        let committed = try Data(contentsOf: Self.vectorFile)
        #expect(fresh == committed, "pair key output changed: re-record with PIZZINI_RECORD_VECTORS=1 and review the diff")
    }

    @Test("recording twice gives the same bytes")
    func deterministic() throws {
        #expect(try Self.render() == Self.render())
    }

    @Test("the primitives match their published vectors and the key is the same from both sides")
    func spotChecks() throws {
        #expect(Self.hex(PairKey.hmac(key: Data("Jefe".utf8), message: Data("what do ya want for nothing?".utf8))) as? String
            == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        let (a, b) = (Self.id(1), Self.id(2))
        let (ca, cb) = (Self.bytes(32, 1), Self.bytes(32, 2))
        #expect(PairKey.deriveKey(ownID: a, ownContribution: ca, peerID: b, peerContribution: cb)
            == PairKey.deriveKey(ownID: b, ownContribution: cb, peerID: a, peerContribution: ca))
        #expect(PairKey.tagRequired(pairEnforced: true, isPrekey: true, installsSession: true) == true)
        #expect(PairKey.tagRequired(pairEnforced: false, isPrekey: true, installsSession: true) == false)
        #expect(PairKey.tagRequired(pairEnforced: true, isPrekey: true, installsSession: false) == false)
    }

    @Test("the banner offers the QR scan only for a contact that proved the key and has something refused")
    func policySpotChecks() {
        let now = Date()
        #expect(PairKeyPolicy.needsPairAgain(status: 2, hasHeldSession: true, lastRefusal: nil, now: now))
        #expect(!PairKeyPolicy.needsPairAgain(status: 1, hasHeldSession: true, lastRefusal: nil, now: now))
        #expect(PairKeyPolicy.needsPairAgain(status: 2, hasHeldSession: false, lastRefusal: now.addingTimeInterval(-60), now: now))
        #expect(!PairKeyPolicy.needsPairAgain(status: 2, hasHeldSession: false, lastRefusal: now.addingTimeInterval(-90_000), now: now))
        #expect(!PairKeyPolicy.needsPairAgain(status: 2, hasHeldSession: false, lastRefusal: nil, now: now))
    }
}
