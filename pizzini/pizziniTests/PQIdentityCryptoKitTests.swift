import CryptoKit
import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The post-quantum identity (docs/PROTOCOL.md 11.11): ML-DSA-65 of the Rust core (libcrux) against Apple CryptoKit `MLDSA65`
/// (iOS and macOS 26 and later), both directions, with and without a context string.
///
/// Known answers come from the golden files `client-core/tests/vectors/client_pq_cryptokit.json` (recorded here, hedged CryptoKit
/// signatures, random per recording) and `client_pq_rust.json` (recorded by `client-core/tests/pq_cryptokit_vectors.rs`, all zero
/// randomness). Record the first one with
///
///     TEST_RUNNER_PIZZINI_RECORD_VECTORS=1 xcodebuild test ... -only-testing:pizziniTests/PQIdentityCryptoKitTests
///
/// CryptoKit on iOS and macOS 26 traps on some malformed inputs instead of throwing: only values of the right length ever reach it.
@Suite("Post-quantum identity: ML-DSA-65, Rust core against CryptoKit", .serialized)
struct PQIdentityCryptoKitTests {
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

    private struct Case {
        let name: String
        let seed: Data
        let message: Data
        let context: Data
    }

    /// The same inputs as `cases()` in `client-core/tests/pq_cryptokit_vectors.rs`.
    private static let cases: [Case] = {
        let lens = [0, 1, 64, 300, 1000, 3309]
        let ctxs: [Data] = [Data(), Data("pizzini.pq.cert.v1".utf8), Data("pizzini.pq.bundle.v1".utf8), Data("pizzini.pq.init.v1".utf8),
                            Data(repeating: UInt8(ascii: "a"), count: 255), Data("x".utf8)]
        return (0..<6).map { i in
            Case(
                name: "case_\(i)",
                seed: Data((0..<32).map { UInt8(truncatingIfNeeded: i * 31 + $0 * 7) }),
                message: Data((0..<lens[i]).map { UInt8(truncatingIfNeeded: i * 13 + $0) }),
                context: ctxs[i]
            )
        }
    }()

    private static func vectorURL(_ name: String) -> URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("client-core/tests/vectors/\(name)")
    }

    @Test("the primitives of the core agree with the FIPS 204 sizes")
    func sizes() throws {
        let seed = Data(repeating: 7, count: 32)
        let pk = try #require(MLDSA65Core.publicKey(seed: seed))
        #expect(pk.count == 1952)
        let sig = try #require(MLDSA65Core.sign(seed: seed, message: Data("m".utf8), context: Data("c".utf8), randomness: Data(repeating: 0, count: 32)))
        #expect(sig.count == 3309)
        #expect(MLDSA65Core.verify(publicKey: pk, message: Data("m".utf8), context: Data("c".utf8), signature: sig))
        #expect(!MLDSA65Core.verify(publicKey: pk, message: Data("m".utf8), context: Data("d".utf8), signature: sig))
        #expect(!MLDSA65Core.verify(publicKey: pk, message: Data("n".utf8), context: Data("c".utf8), signature: sig))
        #expect(MLDSA65Core.sign(seed: seed, message: Data(), context: Data(repeating: 0, count: 256), randomness: Data(repeating: 0, count: 32)) == nil)
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test("CryptoKit derives the same public key from a seed, and the core verifies what CryptoKit signs (with and without context)")
    func cryptoKitSignsRustVerifies() throws {
        for c in Self.cases {
            let key = try MLDSA65.PrivateKey(seedRepresentation: c.seed, publicKey: nil)
            let pk = key.publicKey.rawRepresentation
            #expect(pk == MLDSA65Core.publicKey(seed: c.seed), "\(c.name): public key")
            let withContext = try key.signature(for: c.message, context: c.context)
            #expect(MLDSA65Core.verify(publicKey: pk, message: c.message, context: c.context, signature: withContext), "\(c.name): with context")
            #expect(!MLDSA65Core.verify(publicKey: pk, message: c.message + [0], context: c.context, signature: withContext))
            let plain = try key.signature(for: c.message)
            #expect(MLDSA65Core.verify(publicKey: pk, message: c.message, context: Data(), signature: plain), "\(c.name): without context")
            #expect(!c.context.isEmpty ? !MLDSA65Core.verify(publicKey: pk, message: c.message, context: c.context, signature: plain) : true,
                    "\(c.name): a signature made without context does not verify under one")
        }
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test("CryptoKit verifies what the core signs, deterministic and hedged, with and without context")
    func rustSignsCryptoKitVerifies() throws {
        for c in Self.cases {
            let pk = try MLDSA65.PublicKey(rawRepresentation: try #require(MLDSA65Core.publicKey(seed: c.seed)))
            for randomness in [Data(repeating: 0, count: 32), Data((0..<32).map { UInt8(truncatingIfNeeded: $0 &* 5 &+ 1) })] {
                let sig = try #require(MLDSA65Core.sign(seed: c.seed, message: c.message, context: c.context, randomness: randomness))
                #expect(pk.isValidSignature(sig, for: c.message, context: c.context), "\(c.name): with context")
                #expect(!pk.isValidSignature(sig, for: c.message + [0], context: c.context))
            }
            let empty = try #require(MLDSA65Core.sign(seed: c.seed, message: c.message, context: Data(), randomness: Data(repeating: 0, count: 32)))
            #expect(pk.isValidSignature(empty, for: c.message), "\(c.name): without context")
            if !c.context.isEmpty {
                #expect(!pk.isValidSignature(empty, for: c.message, context: c.context), "\(c.name): context is part of what is signed")
            }
        }
    }

    @available(iOS 26.0, macOS 26.0, *)
    private static func render() throws -> [[String: Any]] {
        var out: [[String: Any]] = []
        for c in cases {
            let key = try MLDSA65.PrivateKey(seedRepresentation: c.seed, publicKey: nil)
            let pk = hex(key.publicKey.rawRepresentation)
            out.append(["name": c.name, "seed": hex(c.seed), "public_key": pk, "message": hex(c.message), "context": hex(c.context),
                        "signature": hex(try key.signature(for: c.message, context: c.context))])
            out.append(["name": c.name + "_noctx", "seed": hex(c.seed), "public_key": pk, "message": hex(c.message), "context": "",
                        "signature": hex(try key.signature(for: c.message))])
        }
        return out
    }

    private static func write(_ vectors: [[String: Any]]) throws {
        let doc: [String: Any] = [
            "format": 1,
            "generator": "pizzini/pizziniTests/PQIdentityCryptoKitTests.swift",
            "note": "ML-DSA-65 signatures made by CryptoKit MLDSA65 (hedged, random per recording). seed, public_key, message and context are the stable part",
            "vectors": vectors,
        ]
        let data = try JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        try (data + Data("\n".utf8)).write(to: vectorURL("client_pq_cryptokit.json"))
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test("record (PIZZINI_RECORD_VECTORS=1) or compare the vectors CryptoKit made")
    func cryptoKitVectorFile() throws {
        let url = Self.vectorURL("client_pq_cryptokit.json")
        let fresh = try Self.render()
        if ProcessInfo.processInfo.environment["PIZZINI_RECORD_VECTORS"] != nil || !FileManager.default.fileExists(atPath: url.path) {
            // Recording twice: the stable parts must be identical, only the signatures differ.
            let again = try Self.render()
            for (a, b) in zip(fresh, again) {
                for k in ["name", "seed", "public_key", "message", "context"] { #expect((a[k] as? String) == (b[k] as? String), "\(k) is not random") }
                #expect((a["signature"] as? String) != (b["signature"] as? String), "CryptoKit signs hedged: two signatures over one message differ")
            }
            try Self.write(fresh)
            return
        }
        // Compare mode: what is committed still verifies in CryptoKit and in the core, and its stable parts are today's.
        let committed = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        let vectors = committed["vectors"] as! [[String: Any]]
        #expect(vectors.count == fresh.count)
        for (v, f) in zip(vectors, fresh) {
            for k in ["name", "seed", "public_key", "message", "context"] { #expect((v[k] as? String) == (f[k] as? String), "\(k) changed") }
            let pk = Self.unhex(v["public_key"] as! String)
            let msg = Self.unhex(v["message"] as! String)
            let ctx = Self.unhex(v["context"] as! String)
            let sig = Self.unhex(v["signature"] as! String)
            let key = try MLDSA65.PublicKey(rawRepresentation: pk)
            #expect(key.isValidSignature(sig, for: msg, context: ctx), "\(v["name"] ?? "?"): CryptoKit verifies its own recorded signature")
            #expect(MLDSA65Core.verify(publicKey: pk, message: msg, context: ctx, signature: sig), "\(v["name"] ?? "?"): the core verifies it")
        }
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test("CryptoKit verifies every signature the Rust test recorded")
    func rustVectorFile() throws {
        let url = Self.vectorURL("client_pq_rust.json")
        let committed = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        let vectors = committed["vectors"] as! [[String: Any]]
        #expect(vectors.count == Self.cases.count)
        for (v, c) in zip(vectors, Self.cases) {
            #expect((v["seed"] as? String) == Self.hex(c.seed))
            #expect((v["message"] as? String) == Self.hex(c.message))
            let pkBytes = Self.unhex(v["public_key"] as! String)
            let sig = Self.unhex(v["signature"] as! String)
            let ctx = Self.unhex(v["context"] as! String)
            #expect(pkBytes.count == 1952 && sig.count == 3309)
            let key = try MLDSA65.PublicKey(rawRepresentation: pkBytes)
            #expect(key.isValidSignature(sig, for: c.message, context: ctx), "\(c.name): CryptoKit verifies the Rust signature")
            #expect(MLDSA65Core.publicKey(seed: c.seed) == pkBytes)
        }
    }

    @Test("safety number v2 is symmetric, differs from v1 and binds both fingerprints")
    func safetyNumberV2() {
        let a = Data([5] + (0..<32).map { UInt8($0 + 1) }), b = Data([5] + (0..<32).map { UInt8($0 + 100) })
        let fa = Data(repeating: 1, count: 32), fb = Data(repeating: 2, count: 32)
        let n = SafetyNumber.deriveV2(localIdentity: a, localFingerprint: fa, peerIdentity: b, peerFingerprint: fb)
        #expect(n == SafetyNumber.deriveV2(localIdentity: b, localFingerprint: fb, peerIdentity: a, peerFingerprint: fa))
        #expect(n != SafetyNumber.derive(localIdentity: a, peerIdentity: b))
        #expect(n != SafetyNumber.deriveV2(localIdentity: a, localFingerprint: Data(repeating: 9, count: 32), peerIdentity: b, peerFingerprint: fb))
        #expect(n != SafetyNumber.deriveV2(localIdentity: a, localFingerprint: fb, peerIdentity: b, peerFingerprint: fa))
        #expect(n.split(separator: " ").count == 12)
    }
}
