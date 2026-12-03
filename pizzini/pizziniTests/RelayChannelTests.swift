import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The post-quantum channel inside the Tor stream to a relay and HELLO v5 (docs/PROTOCOL.md 7.14): the Swift client side, through
/// the C ABI of the Rust implementation, against the vectors of the Rust side, and the bytes Swift builds against the Rust codec.
///
/// Two files in `client-core/tests/vectors/`:
///
/// * `relay_channel_rust.json` is written by `client-core/tests/relay_channel_vectors.rs`: a fixed relay key and fixed randomness
///   on both sides. Replayed here: msg1 and the binding must be equal, every client record sealed here must equal Rust's, every
///   relay record must open to the plaintext.
/// * `relay_channel_swift.json` is written HERE and replayed by the Rust test: msg1, the binding, sealed records and the HELLO
///   v5 bytes. Nothing in it is random (the randomness is injected, the signatures are fixed bytes), so recording twice must give
///   the same file, which `compare_recordings` checks:
///
///       TEST_RUNNER_PIZZINI_RECORD_VECTORS=1 xcodebuild test ... -only-testing:pizziniTests/RelayChannelTests
///
///   Without the variable the test compares what Swift builds now with the committed file.
///
/// No byte of the channel, of a pinned key or of a relay reaches CryptoKit: the primitives are the Rust ones.
@Suite("Relay channel: post-quantum channel and HELLO v5", .serialized)
struct RelayChannelTests {
    private static func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
    private static func unhex(_ s: String) -> Data { RelayChannelKeys.dataFromHex(s) ?? Data() }
    private static func seq(_ from: Int, _ count: Int) -> Data { Data((0..<count).map { UInt8(truncatingIfNeeded: from + $0) }) }

    private static func vectorURL(_ name: String) -> URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("client-core/tests/vectors/\(name)")
    }

    private static func rustVectors() throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: Data(contentsOf: vectorURL("relay_channel_rust.json"))) as! [String: Any]
    }

    /// A session established with the fixed randomness and the msg2 the Rust relay side answered with.
    private static func establish(_ rust: [String: Any]) throws -> (RelayChannelSession, Data) {
        let hs = try #require(RelayChannelHandshake(pinnedKey: unhex(rust["pinned"] as! String), randomness: unhex(rust["client_random"] as! String)))
        let session = try #require(hs.finish(msg2: unhex(rust["msg2"] as! String)))
        return (session, hs.msg1)
    }

    @Test("sizes of the handshake and of a pinned key are the ones of the protocol document")
    func sizes() {
        #expect(RelayChannelHandshake.msg1Length == 2313)
        #expect(RelayChannelHandshake.msg2Length == 1152)
        #expect(RelayChannelHandshake.pinnedKeyLength == 1217)
    }

    @Test("the Rust vectors replay through the C ABI: msg1, binding, sealed and opened records")
    func rustVectorsReplay() throws {
        let rust = try Self.rustVectors()
        let (session, msg1) = try Self.establish(rust)
        #expect(Self.hex(msg1) == rust["msg1"] as? String, "msg1 differs from Rust's")
        #expect(Self.hex(session.binding) == rust["binding"] as? String, "channel binding differs from Rust's")
        var sealedCount = 0
        var openedCount = 0
        for r in rust["records"] as! [[String: Any]] {
            let plain = Self.unhex(r["plain"] as! String)
            let wire = Self.unhex(r["wire"] as! String)
            switch r["dir"] as! String {
            case "c2s":
                #expect(try #require(session.seal(plain)) == wire, "client record \(sealedCount)")
                sealedCount += 1
            default:
                #expect(try #require(session.open(wire)) == plain, "relay record \(openedCount)")
                openedCount += 1
            }
        }
        #expect(sealedCount >= 3 && openedCount >= 2)
    }

    @Test("the channel refuses what it must: bad keys, altered msg2, altered records, a second finish")
    func refusals() throws {
        // Wrong size, wrong version, and an ML-KEM key that does not pass FIPS 203 input validation.
        #expect(RelayChannelHandshake(pinnedKey: Data(count: 1217)) == nil)
        #expect(RelayChannelHandshake(pinnedKey: Data(count: 10)) == nil)
        #expect(RelayChannelHandshake(pinnedKey: Data([1]) + Data(repeating: 0xff, count: 1216)) == nil)
        let rust = try Self.rustVectors()
        let pinned = Self.unhex(rust["pinned"] as! String)
        let rnd = Self.unhex(rust["client_random"] as! String)
        let msg2 = Self.unhex(rust["msg2"] as! String)
        // Altered or short msg2: final.
        for pos in [0, 31, 32, 600, 1119, 1120, 1151] {
            let hs = try #require(RelayChannelHandshake(pinnedKey: pinned, randomness: rnd))
            var bad = msg2
            bad[pos] ^= 0x01
            #expect(hs.finish(msg2: bad) == nil, "flip at \(pos)")
        }
        let hs = try #require(RelayChannelHandshake(pinnedKey: pinned, randomness: rnd))
        #expect(hs.finish(msg2: msg2.prefix(1151)) == nil)
        // The handshake is consumed by `finish`.
        let hs2 = try #require(RelayChannelHandshake(pinnedKey: pinned, randomness: rnd))
        #expect(hs2.finish(msg2: msg2) != nil)
        #expect(hs2.finish(msg2: msg2) == nil)
        // An altered, a reordered and an oversized record.
        let (session, _) = try Self.establish(rust)
        let recs = (rust["records"] as! [[String: Any]]).filter { ($0["dir"] as! String) == "s2c" }.map { Self.unhex($0["wire"] as! String) }
        var tampered = recs[0]
        tampered[tampered.count - 1] ^= 1
        #expect(session.open(tampered) == nil)
        let (s2, _) = try Self.establish(rust)
        #expect(s2.open(recs[1]) == nil, "record 2 before record 1")
        let (s3, _) = try Self.establish(rust)
        #expect(s3.open(Data([0x40, 0x11])) == nil, "a length above 16,400")
    }

    @Test("a record in pieces: any chunking gives the same plaintext")
    func chunking() throws {
        let rust = try Self.rustVectors()
        let (session, _) = try Self.establish(rust)
        let recs = (rust["records"] as! [[String: Any]]).filter { ($0["dir"] as! String) == "s2c" }
        let wire = Self.unhex(recs[0]["wire"] as! String)
        var got = Data()
        for i in stride(from: 0, to: wire.count, by: 3) {
            got.append(try #require(session.open(wire.subdata(in: i..<min(i + 3, wire.count)))))
        }
        #expect(got == Self.unhex(recs[0]["plain"] as! String))
    }

    // MARK: what Swift records

    private static func render() throws -> [String: Any] {
        let rust = try rustVectors()
        let hs = try #require(RelayChannelHandshake(pinnedKey: unhex(rust["pinned"] as! String), randomness: unhex(rust["client_random"] as! String)))
        let msg1 = hs.msg1
        let session = try #require(hs.finish(msg2: unhex(rust["msg2"] as! String)))
        let plains: [Data] = [Data("swift frame".utf8), seq(7, 16_385), Data(), Data("tail".utf8)]
        let sealed: [[String: Any]] = try plains.map { p in
            ["plain": hex(p), "wire": hex(try #require(session.seal(p)))]
        }

        // HELLO v5: the bytes RelayWire builds, from fixed inputs and a certificate-shaped blob (the format is checked, not the keys).
        let peer = seq(0, 33), vk = Data(repeating: 8, count: 33), nonce = Data(repeating: 5, count: 16)
        let devPub = seq(40, 33), cert = seq(11, RelayWire.qCertificateLength)
        let sig = Data(repeating: 6, count: 64), devSig = Data(repeating: 9, count: 64), qSig = Data(repeating: 3, count: RelayWire.qSignatureLength)
        var hellos: [[String: Any]] = []
        for (name, device, list) in [("device1_no_list", UInt8(1), Data()), ("device2_full_list", UInt8(2), seq(9, 381))] {
            let fp = try #require(RelayWire.certificateFingerprint(cert))
            let payload = RelayWire.helloV5SigningPayload(
                peerID: peer, verifyKey: vk, timestamp: 1_800_000_000, nonce: nonce, deviceID: device,
                devicePublic: devPub, list: list, binding: session.binding, fingerprint: fp)
            let frame = RelayWire.hello(
                version: 5, peerID: peer, verifyKey: vk, timestamp: 1_800_000_000, nonce: nonce, deviceID: device, signature: sig,
                devicePublic: devPub, list: list, deviceSignature: devSig, qCertificate: cert, qSignature: qSig)
            hellos.append([
                "name": name,
                "in": ["peer_id": hex(peer), "verify_key": hex(vk), "timestamp": "1800000000", "nonce": hex(nonce), "device_id": Int(device),
                       "device_public": hex(devPub), "list": hex(list), "binding": hex(session.binding), "cert": hex(cert),
                       "signature": hex(sig), "device_signature": hex(devSig), "q_signature": hex(qSig)],
                "out": ["fingerprint": hex(fp), "tagged_message": hex(RelayWire.taggedMessage(tag: RelayWire.helloTagV5, payload: payload)),
                        "frame": hex(frame)],
            ])
        }
        return [
            "format": 1,
            "generator": "pizzini/pizziniTests/RelayChannelTests.swift",
            "note": "everything is deterministic: injected randomness, the msg2 of relay_channel_rust.json, fixed signature bytes",
            "msg1": hex(msg1),
            "binding": hex(session.binding),
            "sealed": sealed,
            "tag_v5": hex(RelayWire.helloTagV5),
            "hello_v5": hellos,
        ]
    }

    private static func encode(_ doc: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]) + Data("\n".utf8)
    }

    @Test("record (PIZZINI_RECORD_VECTORS=1) or compare the vectors Swift makes")
    func swiftVectorFile() throws {
        let url = Self.vectorURL("relay_channel_swift.json")
        let fresh = try Self.encode(try Self.render())
        if ProcessInfo.processInfo.environment["PIZZINI_RECORD_VECTORS"] != nil || !FileManager.default.fileExists(atPath: url.path) {
            // compare_recordings: nothing is random, so two recordings are byte for byte the same.
            let again = try Self.encode(try Self.render())
            #expect(fresh == again, "the Swift vectors are not deterministic")
            try fresh.write(to: url)
            return
        }
        #expect(fresh == (try Data(contentsOf: url)), "what Swift builds changed: re-record with PIZZINI_RECORD_VECTORS=1 and review the diff (the Rust test replays this file)")
    }

    @Test("the bundled relay keys are valid and every key blob is the size of the protocol")
    func bundledKeysAreValid() {
        for (host, keys) in RelayChannelKeys.bundledHex {
            #expect(OnionHost.canonical(host) == host, "\(host) is not a canonical onion")
            for k in keys {
                let blob = Self.unhex(k)
                #expect(blob.count == RelayChannelHandshake.pinnedKeyLength, "key of \(host) has the wrong size")
                #expect(RelayChannelHandshake(pinnedKey: blob) != nil, "key of \(host) does not validate")
            }
            #expect(RelayChannelKeys.keys(forHost: host).count == keys.count)
        }
        // No key is bundled for an unknown host.
        #expect(RelayChannelKeys.keys(forHost: "example.invalid").isEmpty)
    }
}
