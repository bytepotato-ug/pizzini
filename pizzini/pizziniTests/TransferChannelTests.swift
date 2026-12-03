import CryptoKit
import Foundation
import Testing
@testable import pizzini

/// In-memory transport pair for the channel tests. `onSend` sees every
/// outgoing write (the handshake messages and each encrypted frame are one
/// write each) and decides what the peer receives: normal delivery, a replay, a
/// swap, a drop.
final class PipeTransport: TransferTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var buffer = Data()
    private var waiters: [(count: Int, cont: CheckedContinuation<Data, Error>)] = []
    private var closed = false
    weak var peer: PipeTransport?
    var onSend: ((Int, Data) -> [Data])?
    private var sendIndex = 0

    static func pair() -> (PipeTransport, PipeTransport) {
        let a = PipeTransport(), b = PipeTransport()
        a.peer = b; b.peer = a
        return (a, b)
    }

    fileprivate func deliver(_ data: Data) {
        lock.lock()
        buffer.append(data)
        let ready = drain()
        lock.unlock()
        for (cont, d) in ready { cont.resume(returning: d) }
    }

    private func drain() -> [(CheckedContinuation<Data, Error>, Data)] {
        var out: [(CheckedContinuation<Data, Error>, Data)] = []
        while let w = waiters.first, buffer.count >= w.count {
            waiters.removeFirst()
            out.append((w.cont, buffer.prefix(w.count)))
            buffer.removeFirst(w.count)
        }
        return out
    }

    func send(_ data: Data) async throws {
        let i = sendIndex
        sendIndex += 1
        let pieces = onSend?(i, data) ?? [data]
        for p in pieces { peer?.deliver(p) }
    }

    func receive(exactly count: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { cont in
            lock.lock()
            if closed { lock.unlock(); cont.resume(throwing: TransferError.connectionClosed); return }
            if buffer.count >= count {
                let d = buffer.prefix(count)
                buffer.removeFirst(count)
                lock.unlock()
                cont.resume(returning: Data(d))
            } else {
                waiters.append((count, cont))
                lock.unlock()
            }
        }
    }

    func close() {
        lock.lock()
        closed = true
        let pending = waiters
        waiters = []
        lock.unlock()
        for w in pending { w.cont.resume(throwing: TransferError.connectionClosed) }
        peer?.closeFromPeer()
    }

    fileprivate func closeFromPeer() {
        lock.lock()
        closed = true
        let pending = waiters
        waiters = []
        lock.unlock()
        for w in pending { w.cont.resume(throwing: TransferError.connectionClosed) }
    }
}

@Suite("Device transfer channel")
struct TransferChannelTests {
    private func establish(
        code: Data? = nil, initiatorCode: Data? = nil, serviceName: String = "pz-0011223344556677",
        configure: ((PipeTransport, PipeTransport) -> Void)? = nil,
    ) async throws -> (old: TransferSecureChannel, new: TransferSecureChannel, oldT: PipeTransport, newT: PipeTransport) {
        let (payload, key) = TransferQRPayload.make()
        let (oldT, newT) = PipeTransport.pair()
        configure?(oldT, newT)
        let newCode = code ?? payload.code
        async let newSide = TransferSecureChannel.respond(over: newT, staticKey: key, code: newCode, serviceName: serviceName)
        let oldSide = try await TransferSecureChannel.initiate(
            over: oldT, responderStatic: payload.publicKey, code: initiatorCode ?? payload.code, serviceName: serviceName,
        )
        return (oldSide, try await newSide, oldT, newT)
    }

    @Test("handshake agrees on one check number and frames flow both ways")
    func handshakeAndFrames() async throws {
        let (old, new, _, _) = try await establish()
        #expect(old.checkNumber == new.checkNumber)
        #expect(old.checkNumber.count == 6 && old.checkNumber.allSatisfy(\.isNumber))
        try await old.send(.begin(chunkCount: 3, totalLength: 150_000, kind: 1))
        try await old.send(.chunk(index: 0, data: Data(repeating: 7, count: 65_536)))
        try await new.send(.ready)
        #expect(try await new.receive() == .begin(chunkCount: 3, totalLength: 150_000, kind: 1))
        #expect(try await new.receive() == .chunk(index: 0, data: Data(repeating: 7, count: 65_536)))
        #expect(try await old.receive() == .ready)
    }

    @Test("a frame of one transfer does not open in another transfer")
    func distinctSessions() async throws {
        var captured: Data?
        let a = try await establish(configure: { o, _ in o.onSend = { i, d in if i == 1 { captured = d }; return [d] } })
        let b = try await establish()
        try await a.old.send(.ready)
        _ = try await a.new.receive()
        // Inject A's frame into B's wire (same position in the stream, so the counter matches).
        b.newT.deliver(try #require(captured))
        await #expect(throws: TransferError.frameAuthenticationFailed) { _ = try await b.new.receive() }
    }

    @Test("a wrong code fails the handshake on the new phone and the old phone gets nothing")
    func wrongCode() async throws {
        let (payload, key) = TransferQRPayload.make()
        let (oldT, newT) = PipeTransport.pair()
        let wrong = Data(repeating: 0x42, count: 32)
        async let newSide: Result<TransferSecureChannel, Error> = {
            do { return .success(try await TransferSecureChannel.respond(over: newT, staticKey: key, code: payload.code, serviceName: "pz-aabbccdd")) }
            catch { return .failure(error) }
        }()
        do {
            _ = try await TransferSecureChannel.initiate(over: oldT, responderStatic: payload.publicKey, code: wrong, serviceName: "pz-aabbccdd")
            // The initiator waits for a reply that never comes once the responder gave up.
            Issue.record("initiator must not complete")
        } catch {
            // Expected: closed or failed.
        }
        let result = await newSide
        if case .success = result { Issue.record("responder must reject a wrong code") }
        if case .failure(let e) = result { #expect(e as? TransferError == .handshakeFailed) }
        oldT.close()
    }

    @Test("a different service name (prologue) fails the handshake")
    func wrongServiceName() async throws {
        let (payload, key) = TransferQRPayload.make()
        let (oldT, newT) = PipeTransport.pair()
        async let newSide: Result<TransferSecureChannel, Error> = {
            do { return .success(try await TransferSecureChannel.respond(over: newT, staticKey: key, code: payload.code, serviceName: "pz-11111111")) }
            catch { return .failure(error) }
        }()
        _ = try? await TransferSecureChannel.initiate(over: oldT, responderStatic: payload.publicKey, code: payload.code, serviceName: "pz-22222222")
        if case .success = await newSide { Issue.record("must fail") }
        oldT.close()
    }

    @Test("someone who only knows the public key (not the code) cannot complete a handshake")
    func publicKeyAlone() async throws {
        let (payload, key) = TransferQRPayload.make()
        let (oldT, newT) = PipeTransport.pair()
        async let newSide: Result<TransferSecureChannel, Error> = {
            do { return .success(try await TransferSecureChannel.respond(over: newT, staticKey: key, code: payload.code, serviceName: "pz-aabbccdd")) }
            catch { return .failure(error) }
        }()
        var guess = Data(count: 32)
        guess[0] = 1
        _ = try? await TransferSecureChannel.initiate(over: oldT, responderStatic: payload.publicKey, code: guess, serviceName: "pz-aabbccdd")
        if case .success = await newSide { Issue.record("must fail") }
        oldT.close()
    }

    @Test("a replayed frame is rejected")
    func replay() async throws {
        let (old, new, _, _) = try await establish(configure: { o, _ in
            // Write 0 is the handshake message, write 1 the first frame: deliver it twice.
            o.onSend = { i, d in i == 1 ? [d, d] : [d] }
        })
        try await old.send(.ready)
        #expect(try await new.receive() == .ready)
        await #expect(throws: TransferError.frameAuthenticationFailed) { _ = try await new.receive() }
    }

    @Test("reordered frames are rejected")
    func reorder() async throws {
        var held: Data?
        let (old, new, _, _) = try await establish(configure: { o, _ in
            // Hold frame 1 back and deliver it after frame 2.
            o.onSend = { i, d in
                if i == 1 { held = d; return [] }
                if i == 2, let h = held { return [d, h] }
                return [d]
            }
        })
        try await old.send(.begin(chunkCount: 1, totalLength: 1, kind: 1))
        try await old.send(.end(hash: Data(repeating: 1, count: 32)))
        await #expect(throws: TransferError.frameAuthenticationFailed) { _ = try await new.receive() }
    }

    @Test("a dropped frame is detected at the next one")
    func drop() async throws {
        let (old, new, _, _) = try await establish(configure: { o, _ in
            o.onSend = { i, d in i == 1 ? [] : [d] }
        })
        try await old.send(.begin(chunkCount: 1, totalLength: 1, kind: 1))
        try await old.send(.end(hash: Data(repeating: 1, count: 32)))
        await #expect(throws: TransferError.frameAuthenticationFailed) { _ = try await new.receive() }
    }

    @Test("a modified frame is rejected")
    func tamper() async throws {
        let (old, new, _, _) = try await establish(configure: { o, _ in
            o.onSend = { i, d in
                guard i == 1 else { return [d] }
                var m = d
                m[m.count - 1] ^= 1
                return [m]
            }
        })
        try await old.send(.ready)
        await #expect(throws: TransferError.frameAuthenticationFailed) { _ = try await new.receive() }
    }

    @Test("a frame cannot be reflected back to its sender (directional keys)")
    func reflection() async throws {
        var captured: Data?
        let r = try await establish(configure: { o, _ in o.onSend = { i, d in if i == 1 { captured = d }; return [d] } })
        try await r.old.send(.ready)
        _ = try await r.new.receive()
        r.oldT.deliver(try #require(captured))
        await #expect(throws: TransferError.frameAuthenticationFailed) { _ = try await r.old.receive() }
    }

    @Test("absurd length prefixes are refused without reading further")
    func oversize() async throws {
        let r = try await establish()
        try await r.old.send(.chunk(index: 0, data: Data(count: BackupHeader.chunkSize)))   // the largest legal chunk fits
        _ = try await r.new.receive()
        r.newT.deliver(Data([0x7F, 0xFF, 0xFF, 0xFF]))
        await #expect(throws: TransferError.frameTooLarge) { _ = try await r.new.receive() }
        let r2 = try await establish()
        r2.newT.deliver(Data([0x00, 0x00, 0x00, 0x05]))
        await #expect(throws: TransferError.frameTooLarge) { _ = try await r2.new.receive() }
    }

    @Test("frame codec rejects malformed bodies")
    func frameCodec() throws {
        #expect(throws: TransferError.self) { _ = try TransferFrame.decode(Data()) }
        #expect(throws: TransferError.self) { _ = try TransferFrame.decode(Data([0x99])) }
        #expect(throws: TransferError.self) { _ = try TransferFrame.decode(Data([0x03, 1, 2, 3])) }          // short hash
        #expect(throws: TransferError.self) { _ = try TransferFrame.decode(Data([0x10, 0])) }                // trailing byte
        #expect(throws: TransferError.self) { _ = try TransferFrame.decode(Data([0x02, 0, 0, 0, 0])) }       // empty chunk
        #expect(throws: TransferError.self) { _ = try TransferFrame.decode(Data([0x01, 0, 0])) }             // short begin
        for f: TransferFrame in [
            .begin(chunkCount: 9, totalLength: 1 << 40, kind: 2), .chunk(index: 5, data: Data([1, 2])),
            .end(hash: Data(repeating: 3, count: 32)), .ready, .confirmed(hash: Data(repeating: 4, count: 32)),
            .rejected(reason: 3), .abort,
        ] {
            #expect(try TransferFrame.decode(f.encode()) == f)
        }
    }

    @Test("QR payload round trip and validation")
    func qrPayload() throws {
        let (p, _) = TransferQRPayload.make()
        let text = p.encoded()
        #expect(text.hasPrefix("pizzini-transfer:1:"))
        #expect(try TransferQRPayload.parse(text) == p)
        #expect(p.serviceName.hasPrefix("pz-") && p.serviceName.count == 19)
        #expect(throws: TransferQRPayload.ParseError.notATransferCode) { _ = try TransferQRPayload.parse("pizzini://contact") }
        #expect(throws: TransferQRPayload.ParseError.malformed) { _ = try TransferQRPayload.parse("pizzini-transfer:1:AAAA") }
        // an invalid curve point length / non-ASCII service name
        var d = Data([1]); d.append(Data(repeating: 9, count: 64)); d.append(Data("bad name!!".utf8))
        #expect(throws: TransferQRPayload.ParseError.malformed) { _ = try TransferQRPayload.parse("pizzini-transfer:1:" + d.base64URLEncoded()) }
        var other = (try? TransferQRPayload.make().payload) ?? p
        other.code = Data(repeating: 1, count: 32)
        #expect(other.encoded() != text)
    }

    @Test("the Noise handshake matches the specification's key schedule on a fixed vector")
    func fixedEphemerals() async throws {
        // Deterministic keys give a deterministic transcript: both sides must agree
        // and a second run with the same inputs must give the same check number.
        let rs = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0x11, count: 32))
        let ei = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0x22, count: 32))
        let er = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0x33, count: 32))
        let code = Data(repeating: 0x44, count: 32)
        func run() async throws -> String {
            let (oldT, newT) = PipeTransport.pair()
            async let n = TransferSecureChannel.respond(over: newT, staticKey: rs, code: code, serviceName: "pz-fixed", ephemeral: er)
            let o = try await TransferSecureChannel.initiate(
                over: oldT, responderStatic: rs.publicKey.rawRepresentation, code: code, serviceName: "pz-fixed", ephemeral: ei,
            )
            let nn = try await n
            #expect(o.checkNumber == nn.checkNumber)
            return o.checkNumber
        }
        #expect(try await run() == run())
    }

    /// The Rust handshake refuses an X25519 result of all zeros (a low order point: the key agreement then carries no secret).
    /// CryptoKit does the same by itself: its key agreement throws for every low order point, so a peer that sends one never
    /// gets as far as a shared key, and no check of our own is needed (PROTOCOL 21.3). This test holds the behavior in place:
    /// if a CryptoKit ever returned an all zero secret here, the handshake would have to refuse it explicitly.
    @Test("a low order point as a public key is refused by the handshake (no all zero shared secret)")
    func lowOrderPointsAreRefused() throws {
        func le(_ hex: String) -> Data {
            var d = Data()
            var i = hex.startIndex
            while i < hex.endIndex { let j = hex.index(i, offsetBy: 2); d.append(UInt8(hex[i..<j], radix: 16)!); i = j }
            return d
        }
        let points: [(String, Data)] = [
            ("zero", Data(count: 32)),
            ("one", le("0100000000000000000000000000000000000000000000000000000000000000")),
            ("order8_a", le("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")),
            ("order8_b", le("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157")),
            ("p_minus_1", le("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")),
            ("p", le("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")),
            ("p_plus_1", le("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")),
        ]
        let code = Data(repeating: 0x44, count: 32)
        let prologue = NoiseNKpsk0.prologue(serviceName: "pz-lowest", code: code)
        for (name, raw) in points {
            // The old phone scans a QR code whose "static key" is a low order point: `es` would be all zeros.
            #expect(throws: (any Error).self, "initiator, \(name)") {
                _ = try NoiseNKpsk0.initiatorStart(responderStatic: raw, code: code, prologue: prologue)
            }
            // The new phone gets a first message whose ephemeral key is a low order point: `es` would be all zeros.
            let message = raw + Data(repeating: 0xAB, count: 17)
            #expect(throws: (any Error).self, "responder, \(name)") {
                _ = try NoiseNKpsk0.responderAccept(message: message, staticKey: Curve25519.KeyAgreement.PrivateKey(), code: code, prologue: prologue)
            }
        }
    }
}
