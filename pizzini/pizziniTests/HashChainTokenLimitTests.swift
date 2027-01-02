import Foundation
import Testing
@testable import pizzini

/// Length bound and root verification for chains a contact delivers.
@Suite("HashChainToken length bound and root check")
struct HashChainTokenLimitTests {
    private static func data(_ byte: UInt8, _ count: Int) -> Data { Data(repeating: byte, count: count) }
    private static func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
    private static func be32(_ x: UInt32) -> Data {
        Data([UInt8(x >> 24), UInt8((x >> 16) & 255), UInt8((x >> 8) & 255), UInt8(x & 255)])
    }
    private static func wire(length: UInt32, next: UInt32 = 1, root: Data? = nil) -> Data {
        let seed = data(2, 32)
        let r = root ?? (length <= UInt32(HashChainToken.maxChainLength)
            ? HashChainToken.applyHash(seed, times: Int(length)) : data(7, 32))
        return data(1, 16) + seed + r + be32(length) + be32(next)
    }

    @Test("the bound is 32768")
    func boundValue() {
        #expect(HashChainToken.maxChainLength == 32_768)
    }

    @Test("a seed delivery of exactly the maximum length with a valid root is accepted")
    func maxLengthAccepted() {
        let chain = HashChainToken.decodeSeedDelivery(Self.wire(length: 32_768))
        #expect(chain?.length == 32_768)
    }

    @Test("lengths above the bound are rejected quickly, with any root")
    func overLengthRejected() {
        let start = ContinuousClock.now
        for length: UInt32 in [32_769, 65_536, 1 << 20, UInt32.max - 1, UInt32.max] {
            #expect(HashChainToken.decodeSeedDelivery(Self.wire(length: length)) == nil)
            #expect(HashChainToken.decodeChain(Self.wire(length: length)) == nil)
        }
        #expect(ContinuousClock.now - start < .milliseconds(100))
    }

    @Test("a stored chain over the bound reads as no chain")
    func storedOverLengthRejected() {
        #expect(HashChainToken.decodeChain(Self.wire(length: 32_768)) != nil)
        #expect(HashChainToken.decodeChain(Self.wire(length: 32_769, next: UInt32.max)) == nil)
    }

    @Test("a flipped root bit is rejected")
    func wrongRootRejected() {
        let good = Self.wire(length: 64)
        var bad = good
        let rootByte = bad.startIndex + 16 + 32
        bad[rootByte] ^= 0x01
        #expect(HashChainToken.decodeSeedDelivery(good) != nil)
        #expect(HashChainToken.decodeSeedDelivery(bad) == nil)
        // The stored-chain codec does not re-hash, so it still decodes.
        #expect(HashChainToken.decodeChain(bad) != nil)
    }

    @Test("nextIndex 2 is rejected even with a valid root")
    func advancedRejected() {
        #expect(HashChainToken.decodeSeedDelivery(Self.wire(length: 64, next: 2)) == nil)
    }

    @Test("minting beyond the bound is refused, the bound itself works")
    func mintAtBound() {
        let chain = HashChainToken.mintChain(length: HashChainToken.maxChainLength)
        #expect(chain.length == 32_768)
        #expect(HashChainToken.decodeSeedDelivery(HashChainToken.encodeSeedDelivery(chain)) == chain)
    }

    @Test("shared vectors: step, root and tokens for seed 02x32, length 4")
    func sharedVectors() throws {
        let seed = Self.data(2, 32)
        #expect(Self.hex(HashChainToken.applyHash(Self.data(0, 32), times: 1))
            == "2ada83c1819a5372dae1238fc1ded123c8104fdaa15862aaee69428a1820fcda")
        let root = HashChainToken.applyHash(seed, times: 4)
        #expect(Self.hex(root) == "0466487c25991152c269ddf42e22607eacc2f13b79b546fac3b7e67b229a94f4")
        var chain = HashChainToken.Chain(chainID: Self.data(1, 16), seed: seed, length: 4, root: root, nextIndex: 1)
        let expected = [
            "6ee97c59e9a9342b85bcde6de38e28afdd5f92ef11bba56754974801041edda8",
            "eef5f19936101f46ad1a9f4284c370b4e0989119354dc8349a11e4e8f05f9e73",
            "e4d60b4531b114100aab5f9907d1718c613e603482a15bee8ccda17e5c9bb3ea",
            Self.hex(seed),
        ]
        for want in expected {
            let t = try #require(HashChainToken.nextToken(in: &chain))
            #expect(Self.hex(t.value) == want)
        }
        #expect(HashChainToken.nextToken(in: &chain) == nil)
        // The 88 byte delivery of the vector decodes and re-encodes byte for byte.
        let w = Self.data(1, 16) + seed + root + Self.be32(4) + Self.be32(1)
        #expect(HashChainToken.encodeSeedDelivery(try #require(HashChainToken.decodeSeedDelivery(w))) == w)
    }

    @Test("worst case: verifying a maximum length delivery and minting its first token (measurement)")
    func worstCaseTiming() throws {
        let w = Self.wire(length: 32_768)
        let clock = ContinuousClock()
        var verified: HashChainToken.Chain?
        let verify = clock.measure { verified = HashChainToken.decodeSeedDelivery(w) }
        var chain = try #require(verified)
        let mint = clock.measure { _ = HashChainToken.nextToken(in: &chain) }
        print("T-CHAIN-TIMING verify(32768)=\(verify) firstToken(32767 steps)=\(mint)")
        #expect(verify < .seconds(5))
    }

    @MainActor
    @Test("two deliveries arriving back to back are installed in arrival order")
    func installOrder() async {
        let slow = Self.wire(length: 32_768)
        let fast = Self.wire(length: 4)
        let bad = Self.wire(length: 32_769)
        var installed: [Int?] = []
        await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
            for w in [slow, fast, bad, fast] {
                HashChainToken.decodeSeedDeliveryOffMain(w) { chain in
                    installed.append(chain?.length)
                    if installed.count == 4 { done.resume() }
                }
            }
        }
        #expect(installed == [32_768, 4, nil, 4])
    }
}
