import Foundation
import PizziniCryptoCore
import Testing

/// The two chain frames added to the relay protocol: DEREGISTER_CHAIN (client to relay, type 15) and CHAIN_NOTICE
/// (relay to client, type 16). The hex values are fixed on purpose: Rust, Swift and the relay must produce and read the
/// same bytes. They are independent of `relay_wire.json`, which stays as it was.
@Suite("Relay wire: chain frames 15 and 16")
struct RelayWireChainFrameTests {
    private static let chainID = Data((1...16).map { UInt8($0) })

    private func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
    private func bytes(_ h: String) -> Data {
        var out = Data()
        var i = h.startIndex
        while i < h.endIndex {
            let j = h.index(i, offsetBy: 2)
            out.append(UInt8(h[i..<j], radix: 16)!)
            i = j
        }
        return out
    }

    @Test("DEREGISTER_CHAIN is the type byte, the 16 byte chain id and the mode: 18 bytes")
    func deregisterEncoding() {
        let remove = RelayWire.deregisterChain(chainID: Self.chainID, mode: .remove)
        #expect(hex(remove) == "0f0102030405060708090a0b0c0d0e0f1000")
        #expect(remove.count == 18)
        let retire = RelayWire.deregisterChain(chainID: Self.chainID, mode: .retire)
        #expect(hex(retire) == "0f0102030405060708090a0b0c0d0e0f1001")
        #expect(RelayWire.frameDeregisterChain == 15)
    }

    @Test("REGISTER_CHAIN of a version 1 chain keeps its fixed 54 byte form")
    func registerVersion1() {
        let root = Data(repeating: 0x07, count: 32)
        let v1 = RelayWire.registerChain(chainID: Data(repeating: 1, count: 16), root: root, length: 4, version: 1)
        #expect(hex(v1) == "0c" + String(repeating: "01", count: 16) + String(repeating: "07", count: 32) + "00000004" + "01")
        #expect(v1.count == 54)
        let v0 = RelayWire.registerChain(chainID: Data(repeating: 1, count: 16), root: root, length: 4)
        #expect(v0.count == 53)
    }

    @Test("CHAIN_NOTICE body is reason then chain id and nothing else")
    func noticeParsing() throws {
        let frame = bytes("10010102030405060708090a0b0c0d0e0f10")
        #expect(hex(frame) == "10010102030405060708090a0b0c0d0e0f10")
        #expect(frame.count == 18)
        #expect(RelayWire.frameChainNotice == 16)
        let parsed = try #require(RelayWire.parseChainNotice(body: frame.dropFirst()))
        #expect(parsed.reason == 1)
        #expect(parsed.chainID == Self.chainID)
        for reason in [17, 18, 19] as [UInt8] {
            let p = try #require(RelayWire.parseChainNotice(body: Data([reason]) + Self.chainID))
            #expect(p.reason == reason)
        }
        #expect(RelayWire.ChainNoticeReason.registerConflict == 17)
        #expect(RelayWire.ChainNoticeReason.registerBadLength == 18)
        #expect(RelayWire.ChainNoticeReason.registerBadVersion == 19)
    }

    @Test("a CHAIN_NOTICE body of any other length is not a notice")
    func noticeLengths() {
        let body = Data([17]) + Self.chainID
        #expect(RelayWire.parseChainNotice(body: Data()) == nil)
        #expect(RelayWire.parseChainNotice(body: body.dropLast()) == nil)
        #expect(RelayWire.parseChainNotice(body: body + Data([0])) == nil)
        #expect(RelayWire.parseChainNotice(body: Data(repeating: 0, count: 33)) == nil)
    }

    /// Only the notice callback is implemented: every other requirement comes from the protocol extension, which is what
    /// keeps older delegates (and the test collectors) compiling.
    private final class NoticeCollector: RelayClientDelegate, @unchecked Sendable {
        private let lock = NSLock()
        private var notices: [(UInt8, Data)] = []
        var received: [(UInt8, Data)] { lock.withLock { notices } }
        func relayClient(_ client: RelayClient, didChange state: RelayClient.State) {}
        func relayClient(_ client: RelayClient, didReceiveSealedSend sealedCiphertext: Data) {}
        func relayClient(_ client: RelayClient, didReceiveAck sealedCiphertext: Data) {}
        func relayClient(_ client: RelayClient, didReceiveBundleRequestFrom fromPeer: Data) {}
        func relayClient(_ client: RelayClient, didReceiveBundleFrom fromPeer: Data, bundle: Data) {}
        func relayClient(_ client: RelayClient, didReceiveChainNotice reason: UInt8, chainID: Data) {
            lock.withLock { notices.append((reason, chainID)) }
        }
    }

    @Test("the client reader hands a well formed CHAIN_NOTICE to the delegate and ignores a malformed one")
    @MainActor
    func readerDispatch() async throws {
        let client = RelayClient(myIdentity: Data(repeating: 2, count: 33), myDeliveryTokenVerifyKey: Data(repeating: 3, count: 32), signer: { _ in nil })
        let collector = NoticeCollector()
        client.delegate = collector
        client.receiveFrameForTesting(Data([RelayWire.frameChainNotice, 17]) + Self.chainID.dropLast())   // 16 body bytes
        client.receiveFrameForTesting(Data([RelayWire.frameChainNotice, 17]) + Self.chainID + Data([0]))   // 18 body bytes
        client.receiveFrameForTesting(Data([RelayWire.frameChainNotice, 18]) + Self.chainID)
        for _ in 0..<100 where collector.received.isEmpty { try await Task.sleep(nanoseconds: 20_000_000) }
        try await Task.sleep(nanoseconds: 100_000_000)
        let got = collector.received
        #expect(got.count == 1)
        #expect(got.first?.0 == 18)
        #expect(got.first?.1 == Self.chainID)
    }

    @Test("sending the new frames without a connection is a no-op")
    func sendWithoutConnection() {
        let client = RelayClient(myIdentity: Data(repeating: 2, count: 33), myDeliveryTokenVerifyKey: Data(repeating: 3, count: 32), signer: { _ in nil })
        client.sendDeregisterChain(chainID: Self.chainID, mode: .retire)
        client.sendRegisterChain(chainID: Self.chainID, root: Data(repeating: 1, count: 32), length: 4, version: 1)
    }
}
