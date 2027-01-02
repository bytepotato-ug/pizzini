import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Stage-0 coverage for the v2 hash-chained delivery-token primitive.
/// The relay-side validator + wire format land in later stages — this
/// file pins the cryptographic invariants the rest of the migration
/// will ride on.
@Suite("HashChainToken primitive")
struct HashChainTokenTests {
    // MARK: - Mint / shape

    @Test("minted chain has correct shapes")
    func mintShape() {
        let chain = HashChainToken.mintChain(length: 256)
        #expect(chain.chainID.count == HashChainToken.chainIDSize)
        #expect(chain.seed.count == HashChainToken.hashSize)
        #expect(chain.root.count == HashChainToken.hashSize)
        #expect(chain.length == 256)
        #expect(chain.nextIndex == 1)
        #expect(!chain.isExhausted)
        #expect(!chain.shouldRotate)
    }

    @Test("root equals BLAKE3 iterated `length` times over the seed")
    func rootMatchesIteratedHash() {
        let chain = HashChainToken.mintChain(length: 128)
        let recomputed = HashChainToken.applyHash(chain.seed, times: chain.length, version: chain.version)
        #expect(recomputed == chain.root)
    }

    @Test("two fresh chains are independent")
    func mintEntropy() {
        let a = HashChainToken.mintChain(length: 64)
        let b = HashChainToken.mintChain(length: 64)
        #expect(a.chainID != b.chainID)
        #expect(a.seed != b.seed)
        #expect(a.root != b.root)
    }

    // MARK: - Cold-path verify

    @Test("first token verifies against root")
    func firstTokenVerifies() {
        var chain = HashChainToken.mintChain(length: 64)
        let t = HashChainToken.nextToken(in: &chain)
        #expect(t != nil)
        if let t {
            #expect(HashChainToken.verify(t, againstRoot: chain.root, length: chain.length, version: chain.version))
        }
    }

    @Test("token index is monotonically incremented across reveals")
    func tokensAdvanceIndex() {
        var chain = HashChainToken.mintChain(length: 8)
        let tokens = (0..<8).compactMap { _ in HashChainToken.nextToken(in: &chain) }
        #expect(tokens.count == 8)
        #expect(tokens.map(\.index) == Array(1...8))
        for t in tokens {
            #expect(HashChainToken.verify(t, againstRoot: chain.root, length: chain.length, version: chain.version))
        }
    }

    @Test("each subsequent token hashes to the previous one")
    func chainAlgebra() {
        var chain = HashChainToken.mintChain(length: 16)
        var prior: Data?
        for _ in 0..<5 {
            guard let token = HashChainToken.nextToken(in: &chain) else {
                Issue.record("unexpected exhaustion")
                return
            }
            if let prior {
                let next = HashChainToken.applyHash(token.value, times: 1, version: chain.version)
                #expect(next == prior, "H(token[i+1]) must equal token[i]")
            }
            prior = token.value
        }
    }

    @Test("verify rejects an index outside [1, length]")
    func verifyRejectsBadIndex() {
        let chain = HashChainToken.mintChain(length: 32)
        let dummy = HashChainToken.Token(
            chainID: chain.chainID,
            index: 0,
            value: Data(repeating: 0xAB, count: HashChainToken.hashSize),
        )
        #expect(!HashChainToken.verify(dummy, againstRoot: chain.root, length: chain.length, version: chain.version))
        let oversize = HashChainToken.Token(
            chainID: chain.chainID,
            index: chain.length + 1,
            value: Data(repeating: 0xCD, count: HashChainToken.hashSize),
        )
        #expect(!HashChainToken.verify(oversize, againstRoot: chain.root, length: chain.length, version: chain.version))
    }

    @Test("verify rejects a tampered value")
    func verifyRejectsTamperedValue() {
        var chain = HashChainToken.mintChain(length: 32)
        guard let real = HashChainToken.nextToken(in: &chain) else {
            Issue.record("unexpected exhaustion")
            return
        }
        var bytes = real.value
        bytes[0] ^= 0x01
        let tampered = HashChainToken.Token(
            chainID: real.chainID,
            index: real.index,
            value: bytes,
        )
        #expect(!HashChainToken.verify(tampered, againstRoot: chain.root, length: chain.length, version: chain.version))
    }

    @Test("verify rejects wrong-length token value")
    func verifyRejectsShortValue() {
        let chain = HashChainToken.mintChain(length: 8)
        let bad = HashChainToken.Token(
            chainID: chain.chainID,
            index: 1,
            value: Data(repeating: 0x00, count: HashChainToken.hashSize - 1),
        )
        #expect(!HashChainToken.verify(bad, againstRoot: chain.root, length: chain.length, version: chain.version))
    }

    // MARK: - Exhaustion / rotation

    @Test("nextToken returns nil once the chain is fully spent")
    func chainExhausts() {
        var chain = HashChainToken.mintChain(length: 4)
        for _ in 0..<4 { _ = HashChainToken.nextToken(in: &chain) }
        #expect(chain.isExhausted)
        #expect(HashChainToken.nextToken(in: &chain) == nil)
    }

    @Test("shouldRotate flips at the 80% high-water mark")
    func rotationHysteresis() {
        var chain = HashChainToken.mintChain(length: 100)
        // length * 4 / 5 = 80. Until nextIndex > 80, no rotation.
        for _ in 0..<80 { _ = HashChainToken.nextToken(in: &chain) }
        #expect(!chain.shouldRotate)
        _ = HashChainToken.nextToken(in: &chain)
        #expect(chain.shouldRotate)
    }

    // MARK: - Replay-protected validator (relay-side simulation)

    @Test("validator accepts every token of an in-order presentation")
    func validatorAcceptsInOrder() {
        var chain = HashChainToken.mintChain(length: 12)
        var v = HashChainToken.Validator(
            chainID: chain.chainID,
            root: chain.root,
            length: chain.length,
            version: chain.version,
        )
        for _ in 0..<12 {
            guard let token = HashChainToken.nextToken(in: &chain) else {
                Issue.record("unexpected exhaustion mid-test")
                return
            }
            #expect(HashChainToken.validate(token, against: &v))
        }
        #expect(v.lastIndex == 12)
    }

    @Test("validator rejects a replayed token")
    func validatorRejectsReplay() {
        var chain = HashChainToken.mintChain(length: 8)
        var v = HashChainToken.Validator(
            chainID: chain.chainID,
            root: chain.root,
            length: chain.length,
            version: chain.version,
        )
        guard let t = HashChainToken.nextToken(in: &chain) else { return }
        #expect(HashChainToken.validate(t, against: &v))
        #expect(!HashChainToken.validate(t, against: &v))
        #expect(v.lastIndex == 1, "state must not advance on replay")
    }

    @Test("validator rejects out-of-order (lower-index) presentation")
    func validatorRejectsOutOfOrder() {
        var chain = HashChainToken.mintChain(length: 8)
        var v = HashChainToken.Validator(
            chainID: chain.chainID,
            root: chain.root,
            length: chain.length,
            version: chain.version,
        )
        let t1 = HashChainToken.nextToken(in: &chain)!
        let t2 = HashChainToken.nextToken(in: &chain)!
        #expect(HashChainToken.validate(t2, against: &v))
        #expect(!HashChainToken.validate(t1, against: &v))
    }

    @Test("validator tolerates a gap and still verifies via the chain")
    func validatorAcceptsGap() {
        // A real network can drop or re-order a SEND. The relay only
        // logs the highest valid index it has seen; a later token from
        // the same chain must still verify against `lastValue` via the
        // (index − lastIndex) hash iterations. This guards the path
        // where one of the chunks of a multi-chunk attachment lands
        // before an earlier chunk.
        var chain = HashChainToken.mintChain(length: 16)
        var v = HashChainToken.Validator(
            chainID: chain.chainID,
            root: chain.root,
            length: chain.length,
            version: chain.version,
        )
        _ = HashChainToken.nextToken(in: &chain)
        _ = HashChainToken.nextToken(in: &chain)
        let t3 = HashChainToken.nextToken(in: &chain)!
        _ = HashChainToken.nextToken(in: &chain)
        let t5 = HashChainToken.nextToken(in: &chain)!
        #expect(HashChainToken.validate(t3, against: &v))
        #expect(HashChainToken.validate(t5, against: &v))
        #expect(v.lastIndex == 5)
    }

    // MARK: - Wire format

    @Test("wire encode/decode round-trips a token")
    func wireRoundTrip() {
        var chain = HashChainToken.mintChain(length: 16)
        let original = HashChainToken.nextToken(in: &chain)!
        let wire = HashChainToken.encode(original)
        #expect(wire.count == HashChainToken.wireSize)
        guard let decoded = HashChainToken.decode(wire) else {
            Issue.record("decode returned nil for a freshly-encoded token")
            return
        }
        #expect(decoded == original)
    }

    @Test("wire size matches the v2 spec: 52 bytes")
    func wireSizeIs52() {
        #expect(HashChainToken.wireSize == 52)
    }

    @Test("decode rejects v1-shaped (84 B) tokens")
    func decodeRejectsV1Length() {
        // 84 = 16 nonce + 4 expiry + 64 sig — the relay's v1 token
        // shape. A v1 blob arriving at a v2 decoder must return nil
        // so the caller falls back to v1 parsing.
        let v1Shape = Data(repeating: 0xAA, count: 84)
        #expect(HashChainToken.decode(v1Shape) == nil)
    }

    @Test("decode rejects empty + arbitrary lengths")
    func decodeRejectsBadLengths() {
        #expect(HashChainToken.decode(Data()) == nil)
        #expect(HashChainToken.decode(Data(repeating: 0, count: 51)) == nil)
        #expect(HashChainToken.decode(Data(repeating: 0, count: 53)) == nil)
    }

    @Test("wire encoding preserves big-endian index")
    func wireIndexIsBigEndian() {
        // Index 0x01020304 should encode as bytes 01 02 03 04 at
        // offset chainIDSize. Tests the BE invariant the relay-side
        // Rust parser will rely on.
        let token = HashChainToken.Token(
            chainID: Data(repeating: 0x11, count: HashChainToken.chainIDSize),
            index: 0x01020304,
            value: Data(repeating: 0x22, count: HashChainToken.hashSize),
        )
        let wire = HashChainToken.encode(token)
        let idx = HashChainToken.chainIDSize
        #expect(wire[idx] == 0x01)
        #expect(wire[idx + 1] == 0x02)
        #expect(wire[idx + 2] == 0x03)
        #expect(wire[idx + 3] == 0x04)
    }

    // MARK: - Chain wire codec (persistence + seed delivery)

    @Test("chain binary codec round-trips a fresh chain")
    func chainCodecRoundTripFresh() {
        let original = HashChainToken.mintChain(length: 1024)
        let wire = HashChainToken.encodeChain(original)
        #expect(wire.count == HashChainToken.chainWireSizeV1)
        let back = HashChainToken.decodeChain(wire)
        #expect(back == original)
    }

    @Test("chain binary codec preserves advanced nextIndex")
    func chainCodecRoundTripAdvanced() {
        var chain = HashChainToken.mintChain(length: 64)
        for _ in 0..<7 { _ = HashChainToken.nextToken(in: &chain) }
        let wire = HashChainToken.encodeChain(chain)
        let back = HashChainToken.decodeChain(wire)
        #expect(back == chain)
        #expect(back?.nextIndex == 8)
    }

    @Test("decodeChain rejects truncated or oversize blobs")
    func chainCodecRejectsBadSize() {
        let chain = HashChainToken.mintChain(length: 8)
        let valid = HashChainToken.encodeChain(chain)
        #expect(HashChainToken.decodeChain(valid.dropLast(2)) == nil)
        #expect(HashChainToken.decodeChain(valid + Data([0xFF])) == nil)
        #expect(HashChainToken.decodeChain(Data()) == nil)
    }

    @Test("decodeSeedDelivery rejects a mid-chain (nextIndex > 1) payload")
    func seedDeliveryRejectsAdvancedChain() {
        var chain = HashChainToken.mintChain(length: 32)
        _ = HashChainToken.nextToken(in: &chain)
        let wire = HashChainToken.encodeSeedDelivery(chain)
        // The codec emits same wire, but the seed-delivery decoder
        // refuses anything other than a fresh `nextIndex == 1` chain.
        #expect(HashChainToken.decodeSeedDelivery(wire) == nil)
    }


    @Test("decodeSeedDelivery accepts a fresh chain")
    func seedDeliveryAcceptsFreshChain() {
        let chain = HashChainToken.mintChain(length: 32)
        let wire = HashChainToken.encodeSeedDelivery(chain)
        #expect(HashChainToken.decodeSeedDelivery(wire) == chain)
    }

    @Test("validator rejects a token from a different chain ID")
    func validatorRejectsWrongChain() {
        var chainA = HashChainToken.mintChain(length: 8)
        let chainB = HashChainToken.mintChain(length: 8)
        var v = HashChainToken.Validator(
            chainID: chainA.chainID,
            root: chainA.root,
            length: chainA.length,
            version: chainA.version,
        )
        let mixed = HashChainToken.Token(
            chainID: chainB.chainID,
            index: 1,
            value: HashChainToken.nextToken(in: &chainA)!.value,
        )
        #expect(!HashChainToken.validate(mixed, against: &v))
    }

    @Test("relay-scoped chain IDs keep sibling bearer tokens separate")
    func relayScopedChainIDsDoNotCross() {
        var chain = HashChainToken.mintChain(length: 8)
        let base = HashChainToken.nextToken(in: &chain)!
        let relayA = Data("relay-a.onion:7777".utf8)
        let relayB = Data("relay-b.onion:7777".utf8)
        let tokenA = HashChainToken.relayScopedToken(base, relayNamespace: relayA)
        let tokenB = HashChainToken.relayScopedToken(base, relayNamespace: relayB)

        #expect(tokenA.chainID != tokenB.chainID)
        #expect(tokenA.index == tokenB.index)
        #expect(tokenA.value == tokenB.value)

        var validatorA = HashChainToken.Validator(
            chainID: tokenA.chainID,
            root: chain.root,
            length: chain.length,
            version: chain.version,
        )
        var validatorB = HashChainToken.Validator(
            chainID: tokenB.chainID,
            root: chain.root,
            length: chain.length,
            version: chain.version,
        )
        #expect(HashChainToken.validate(tokenA, against: &validatorA))
        #expect(!HashChainToken.validate(tokenA, against: &validatorB))
        #expect(HashChainToken.validate(tokenB, against: &validatorB))
    }

    // MARK: - Chain step versions

    private static func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
    private static func unhex(_ h: String) -> Data {
        var out = Data()
        var idx = h.startIndex
        while idx < h.endIndex {
            let next = h.index(idx, offsetBy: 2)
            out.append(UInt8(h[idx ..< next], radix: 16)!)
            idx = next
        }
        return out
    }

    /// Fixed vectors shared with the Rust core and the relay:
    /// seed 02 x 32, chain id 01 x 16, length 4.
    private static let seed = Data(repeating: 0x02, count: 32)
    private static let chainID = Data(repeating: 0x01, count: 16)
    private static let vectors: [(version: UInt8, step: String, root: String, tokens: [String])] = [
        (
            0,
            "2ada83c1819a5372dae1238fc1ded123c8104fdaa15862aaee69428a1820fcda",
            "0466487c25991152c269ddf42e22607eacc2f13b79b546fac3b7e67b229a94f4",
            [
                "6ee97c59e9a9342b85bcde6de38e28afdd5f92ef11bba56754974801041edda8",
                "eef5f19936101f46ad1a9f4284c370b4e0989119354dc8349a11e4e8f05f9e73",
                "e4d60b4531b114100aab5f9907d1718c613e603482a15bee8ccda17e5c9bb3ea",
            ],
        ),
        (
            1,
            "111a05c8d222b6daaf0136b2824e7b4e63b82583bd1e588788e748b695333574",
            "4f306c76f6e1cd7c6643234b55932b1d1331ab9de6942d553ccfe5a34e06a753",
            [
                "b634d0f27be8d90a8648b7be0278cd66060ffef81919338d1ee708566939f893",
                "a893980a82ce1ae146efc63e3c985445e4d49262763f281b71f4e6c8c2fad24c",
                "50c6f77da96dd7975356c862356292db410d4122af0f806a7839822f9d020598",
            ],
        ),
    ]

    @Test("chain step and token vectors match the shared values for both versions")
    func stepVectors() {
        for v in Self.vectors {
            #expect(Self.hex(HashChainToken.applyHash(Data(repeating: 0, count: 32), times: 1, version: v.version)) == v.step)
            #expect(Self.hex(HashChainToken.applyHash(Self.seed, times: 4, version: v.version)) == v.root)
            var chain = HashChainToken.Chain(
                chainID: Self.chainID, seed: Self.seed, length: 4,
                root: Self.unhex(v.root), nextIndex: 1, version: v.version,
            )
            for expected in v.tokens {
                let token = HashChainToken.nextToken(in: &chain)!
                #expect(Self.hex(token.value) == expected)
            }
            #expect(HashChainToken.nextToken(in: &chain)!.value == Self.seed)
        }
    }

    @Test("a freshly minted chain uses the tagged step")
    func mintedChainIsVersionOne() {
        let chain = HashChainToken.mintChain(length: 8)
        #expect(chain.version == 1)
        #expect(!chain.isLegacy)
        #expect(HashChainToken.mintChainVersion == 1)
        let untagged = HashChainToken.applyHash(chain.seed, times: 8, version: 0)
        #expect(untagged != chain.root)
    }

    @Test("domain separation: a token of one version never validates against the root of the other")
    func versionsDoNotCross() {
        let rootV0 = Self.unhex(Self.vectors[0].root)
        let rootV1 = Self.unhex(Self.vectors[1].root)
        let tokenV0 = HashChainToken.Token(chainID: Self.chainID, index: 1, value: Self.unhex(Self.vectors[0].tokens[0]))
        let tokenV1 = HashChainToken.Token(chainID: Self.chainID, index: 1, value: Self.unhex(Self.vectors[1].tokens[0]))
        #expect(HashChainToken.verify(tokenV0, againstRoot: rootV0, length: 4, version: 0))
        #expect(HashChainToken.verify(tokenV1, againstRoot: rootV1, length: 4, version: 1))
        #expect(!HashChainToken.verify(tokenV0, againstRoot: rootV0, length: 4, version: 1))
        #expect(!HashChainToken.verify(tokenV1, againstRoot: rootV1, length: 4, version: 0))
        #expect(!HashChainToken.verify(tokenV0, againstRoot: rootV1, length: 4, version: 1))
        #expect(!HashChainToken.verify(tokenV1, againstRoot: rootV0, length: 4, version: 0))
        var validator = HashChainToken.Validator(chainID: Self.chainID, root: rootV0, length: 4, version: 1)
        #expect(!HashChainToken.validate(tokenV0, against: &validator))
    }

    @Test("chain codec: 88 bytes is version 0, 89 bytes needs end byte 1, round trip is byte exact")
    func chainCodecVersions() throws {
        let v0 = HashChainToken.Chain(
            chainID: Self.chainID, seed: Self.seed, length: 4,
            root: Self.unhex(Self.vectors[0].root), nextIndex: 1, version: 0,
        )
        let v1 = HashChainToken.Chain(
            chainID: Self.chainID, seed: Self.seed, length: 4,
            root: Self.unhex(Self.vectors[1].root), nextIndex: 1, version: 1,
        )
        let wire0 = HashChainToken.encodeChain(v0)
        let wire1 = HashChainToken.encodeChain(v1)
        #expect(wire0.count == 88)
        #expect(wire1.count == 89)
        #expect(wire1.last == 0x01)
        #expect(Self.hex(wire0) == "01010101010101010101010101010101" + String(repeating: "02", count: 32)
            + Self.vectors[0].root + "00000004" + "00000001")
        #expect(Self.hex(wire1) == "01010101010101010101010101010101" + String(repeating: "02", count: 32)
            + Self.vectors[1].root + "00000004" + "00000001" + "01")
        #expect(HashChainToken.decodeChain(wire0) == v0)
        #expect(HashChainToken.decodeChain(wire1) == v1)
        #expect(HashChainToken.encodeChain(try #require(HashChainToken.decodeChain(wire1))) == wire1)
        #expect(HashChainToken.decodeChain(wire0 + Data([0x01])) == v0.withVersion(1))
        #expect(HashChainToken.decodeChain(wire0 + Data([0x00])) == nil)
        #expect(HashChainToken.decodeChain(wire0 + Data([0x02])) == nil)
        #expect(HashChainToken.decodeChain(wire0 + Data([0x01, 0x01])) == nil)
    }

    @Test("a seed delivery whose root belongs to the other step version is rejected")
    func seedDeliveryChecksRootWithItsVersion() {
        let good = HashChainToken.mintChain(length: 16)
        #expect(HashChainToken.decodeSeedDelivery(HashChainToken.encodeSeedDelivery(good)) == good)
        // Same seed and length, but the version byte claims the other step.
        let wrong = HashChainToken.Chain(
            chainID: good.chainID, seed: good.seed, length: good.length,
            root: good.root, nextIndex: 1, version: 0,
        )
        #expect(HashChainToken.decodeSeedDelivery(HashChainToken.encodeSeedDelivery(wrong)) == nil)
        let legacy = HashChainToken.Chain(
            chainID: good.chainID, seed: good.seed, length: good.length,
            root: HashChainToken.applyHash(good.seed, times: good.length, version: 0), nextIndex: 1, version: 0,
        )
        #expect(HashChainToken.decodeSeedDelivery(HashChainToken.encodeSeedDelivery(legacy)) == legacy)
    }

    @Test("REGISTER_CHAIN carries the step version as one trailing byte for version 1 only")
    func registerChainVersionByte() {
        let root1 = Self.unhex(Self.vectors[1].root)
        let v1 = RelayWire.registerChain(chainID: Self.chainID, root: root1, length: 4, version: 1)
        #expect(v1.count == 54)
        #expect(Self.hex(v1) == "0c" + String(repeating: "01", count: 16) + Self.vectors[1].root + "00000004" + "01")
        let v0 = RelayWire.registerChain(chainID: Self.chainID, root: Self.unhex(Self.vectors[0].root), length: 4)
        #expect(v0.count == 53)
        #expect(Self.hex(v0) == "0c" + String(repeating: "01", count: 16) + Self.vectors[0].root + "00000004")
    }

    @Test("JSON written before the version field existed decodes as version 0")
    func legacyJSONDecodesAsVersionZero() throws {
        let old = """
        {"chainID":"\(Self.chainID.base64EncodedString())","seed":"\(Self.seed.base64EncodedString())",\
        "length":4,"root":"\(Self.unhex(Self.vectors[0].root).base64EncodedString())","nextIndex":2}
        """
        let chain = try JSONDecoder().decode(HashChainToken.Chain.self, from: Data(old.utf8))
        #expect(chain.version == 0)
        #expect(chain.isLegacy)
        #expect(chain.nextIndex == 2)
        let round = try JSONDecoder().decode(HashChainToken.Chain.self, from: JSONEncoder().encode(chain))
        #expect(round == chain)
        let v1 = HashChainToken.mintChain(length: 4)
        let back = try JSONDecoder().decode(HashChainToken.Chain.self, from: JSONEncoder().encode(v1))
        #expect(back == v1)
        #expect(back.version == 1)
    }
}

private extension HashChainToken.Chain {
    func withVersion(_ v: UInt8) -> HashChainToken.Chain {
        HashChainToken.Chain(chainID: chainID, seed: seed, length: length, root: root, nextIndex: nextIndex, version: v)
    }
}
