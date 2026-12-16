import CryptoKit
import Foundation

/// The channel of a phone-to-phone transfer (docs/DEVICES-AND-BACKUP.md section 2,
/// docs/PROTOCOL.md 21.3). Transport independent: it needs only something that
/// moves bytes (`TransferTransport`), so the same code runs over a Network.framework
/// connection in the app and over an in-memory pipe in the tests.
///
/// Handshake: `Noise_NKpsk0_25519_ChaChaPoly_SHA256` (noiseprotocol.org, revision
/// 34), implemented here on CryptoKit primitives.
///
///   <- s                                  (the new phone's static key, from the QR)
///   -> psk, e, es   [payload]             (old phone)
///   <- e, ee        [payload]             (new phone)
///
/// - The new phone is the responder: its X25519 key pair is fresh for this
///   transfer and only its public half is in the QR.
/// - The 32-byte random `code` from the QR is the pre-shared key (`psk0`), so a
///   party that never saw the QR cannot complete the handshake even if it knows
///   the public key (it is on the screen). The prologue binds the protocol
///   version, the Bonjour service name and the code's SHA-256 into the transcript.
/// - After the handshake each direction has its own ChaCha20-Poly1305 key and a
///   64-bit counter nonce. Every frame is authenticated, a replayed, dropped,
///   duplicated or reordered frame fails authentication because the receiver's
///   counter no longer matches.
/// - A six digit check number derived from the final handshake hash (`sas`) is
///   shown on both phones; the user confirms they match before any data moves.
///   That closes the one gap of a QR that was photographed: whoever connects
///   first would otherwise be treated as the old phone.
///
/// Frame on the wire: `u32 length || ChaCha20-Poly1305(type || body)`; `length`
/// counts the ciphertext including the 16-byte tag. Maximum 128 KiB.
nonisolated protocol TransferTransport: AnyObject {
    func send(_ data: Data) async throws
    /// Exactly `count` bytes, or throws when the connection ends first.
    func receive(exactly count: Int) async throws -> Data
    func close()
    /// Wait until the connection is usable (a network connection must be ready and local). Nothing to do for a transport that is.
    func prepare(timeout: TimeInterval) async throws
    /// Where the peer comes from, spelled like `TransferSource.label`; nil when the platform cannot tell.
    var sourceLabel: String? { get }
}

extension TransferTransport {
    func prepare(timeout: TimeInterval) async throws {}
    var sourceLabel: String? { nil }
}

nonisolated enum TransferError: Error, Equatable {
    case handshakeFailed
    case frameAuthenticationFailed
    case frameTooLarge
    case unexpectedFrame(UInt8)
    case connectionClosed
    case malformedFrame
    case chunkOutOfOrder
    case countMismatch
    case hashMismatch
    case peerRejected(UInt8)
    case cancelled
    case timedOut
    case notOnLocalNetwork
    /// Old phone: the whole snapshot including END went out, but the new
    /// phone's answer never arrived intact. The new phone may have committed.
    case outcomeUnknown
    /// New phone: the snapshot is committed but CONFIRMED could not be sent.
    case confirmationNotSent
    /// Too many failed handshakes: someone may be interfering.
    case tooManyAttempts
    /// The new phone has too little free space for this snapshot.
    case notEnoughSpace
}

// MARK: - Noise

/// Noise HKDF (HMAC-SHA256 based, section 4.3 of the specification).
nonisolated private func noiseHKDF(chainingKey: Data, input: Data, outputs: Int) -> [Data] {
    let ck = SymmetricKey(data: chainingKey)
    let temp = Data(HMAC<SHA256>.authenticationCode(for: input, using: ck))
    let tk = SymmetricKey(data: temp)
    var out: [Data] = []
    var previous = Data()
    for i in 1...outputs {
        previous = Data(HMAC<SHA256>.authenticationCode(for: previous + Data([UInt8(i)]), using: tk))
        out.append(previous)
    }
    return out
}

nonisolated private func noiseNonce(_ n: UInt64) throws -> ChaChaPoly.Nonce {
    var bytes = Data(count: 4)
    withUnsafeBytes(of: n.littleEndian) { bytes.append(contentsOf: $0) }
    return try ChaChaPoly.Nonce(data: bytes)
}

/// One direction of the transport: a key and a strictly increasing counter.
nonisolated struct TransferCipherState {
    private let key: SymmetricKey
    private(set) var counter: UInt64 = 0

    init(key: Data) { self.key = SymmetricKey(data: key) }

    mutating func seal(_ plaintext: Data) throws -> Data {
        let box = try ChaChaPoly.seal(plaintext, using: key, nonce: noiseNonce(counter))
        counter += 1
        return box.ciphertext + box.tag
    }

    mutating func open(_ ciphertext: Data) throws -> Data {
        guard ciphertext.count >= 16 else { throw TransferError.frameAuthenticationFailed }
        do {
            let box = try ChaChaPoly.SealedBox(
                nonce: noiseNonce(counter),
                ciphertext: ciphertext.prefix(ciphertext.count - 16),
                tag: ciphertext.suffix(16),
            )
            let plain = try ChaChaPoly.open(box, using: key)
            counter += 1
            return plain
        } catch {
            throw TransferError.frameAuthenticationFailed
        }
    }
}

/// Noise SymmetricState + the NKpsk0 token sequence.
nonisolated struct NoiseNKpsk0 {
    static let protocolName = "Noise_NKpsk0_25519_ChaChaPoly_SHA256"
    static let protocolVersion: UInt8 = 1

    private var chainingKey: Data
    private var hash: Data
    private var cipherKey: SymmetricKey?
    private var cipherCounter: UInt64 = 0

    private init(prologue: Data, responderStatic: Data) {
        let name = Data(Self.protocolName.utf8)
        // len(name) > 32 bytes: h = SHA-256(name).
        hash = Data(SHA256.hash(data: name))
        chainingKey = hash
        mixHash(prologue)
        // Pre-message `<- s`: the responder's static public key.
        mixHash(responderStatic)
    }

    private mutating func mixHash(_ data: Data) {
        hash = Data(SHA256.hash(data: hash + data))
    }

    private mutating func mixKey(_ input: Data) {
        let out = noiseHKDF(chainingKey: chainingKey, input: input, outputs: 2)
        chainingKey = out[0]
        cipherKey = SymmetricKey(data: out[1])
        cipherCounter = 0
    }

    private mutating func mixKeyAndHash(_ input: Data) {
        let out = noiseHKDF(chainingKey: chainingKey, input: input, outputs: 3)
        chainingKey = out[0]
        mixHash(out[1])
        cipherKey = SymmetricKey(data: out[2])
        cipherCounter = 0
    }

    private mutating func encryptAndHash(_ plaintext: Data) throws -> Data {
        guard let key = cipherKey else { mixHash(plaintext); return plaintext }
        let box = try ChaChaPoly.seal(plaintext, using: key, nonce: noiseNonce(cipherCounter), authenticating: hash)
        cipherCounter += 1
        let out = box.ciphertext + box.tag
        mixHash(out)
        return out
    }

    private mutating func decryptAndHash(_ ciphertext: Data) throws -> Data {
        guard let key = cipherKey else { mixHash(ciphertext); return ciphertext }
        guard ciphertext.count >= 16 else { throw TransferError.handshakeFailed }
        let box = try ChaChaPoly.SealedBox(
            nonce: noiseNonce(cipherCounter),
            ciphertext: ciphertext.prefix(ciphertext.count - 16),
            tag: ciphertext.suffix(16),
        )
        let plain: Data
        do { plain = try ChaChaPoly.open(box, using: key, authenticating: hash) } catch { throw TransferError.handshakeFailed }
        cipherCounter += 1
        mixHash(ciphertext)
        return plain
    }

    private func split() -> (initiatorToResponder: TransferCipherState, responderToInitiator: TransferCipherState, handshakeHash: Data) {
        let out = noiseHKDF(chainingKey: chainingKey, input: Data(), outputs: 2)
        return (TransferCipherState(key: out[0]), TransferCipherState(key: out[1]), hash)
    }

    static func prologue(serviceName: String, code: Data) -> Data {
        var p = Data("pizzini.transfer.v1".utf8)
        p.append(0)
        p.append(Data(serviceName.utf8))
        p.append(0)
        p.append(Data(SHA256.hash(data: code)))
        return p
    }

    struct Outcome {
        let send: TransferCipherState
        let receive: TransferCipherState
        let handshakeHash: Data
    }

    // MARK: Initiator (old phone)

    struct InitiatorFirst {
        let message: Data
        fileprivate var state: NoiseNKpsk0
        fileprivate let ephemeral: Curve25519.KeyAgreement.PrivateKey
    }

    static func initiatorStart(
        responderStatic: Data, code: Data, prologue: Data,
        ephemeral: Curve25519.KeyAgreement.PrivateKey = .init(),
    ) throws -> InitiatorFirst {
        var s = NoiseNKpsk0(prologue: prologue, responderStatic: responderStatic)
        s.mixKeyAndHash(code)                                    // psk
        let e = ephemeral.publicKey.rawRepresentation
        s.mixHash(e); s.mixKey(e)                                // e (psk mode: also MixKey)
        let rs = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: responderStatic)
        let es = try ephemeral.sharedSecretFromKeyAgreement(with: rs)
        s.mixKey(es.withUnsafeBytes { Data($0) })                // es
        let payload = try s.encryptAndHash(Data([protocolVersion]))
        return InitiatorFirst(message: e + payload, state: s, ephemeral: ephemeral)
    }

    static func initiatorFinish(_ first: InitiatorFirst, reply: Data) throws -> Outcome {
        guard reply.count >= 32 + 16 else { throw TransferError.handshakeFailed }
        var s = first.state
        let re = reply.prefix(32)
        s.mixHash(Data(re)); s.mixKey(Data(re))                  // e
        let remote = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: re)
        let ee = try first.ephemeral.sharedSecretFromKeyAgreement(with: remote)
        s.mixKey(ee.withUnsafeBytes { Data($0) })                // ee
        let payload = try s.decryptAndHash(Data(reply.dropFirst(32)))
        guard payload == Data([protocolVersion]) else { throw TransferError.handshakeFailed }
        let (c1, c2, h) = s.split()
        return Outcome(send: c1, receive: c2, handshakeHash: h)
    }

    // MARK: Responder (new phone)

    static func responderAccept(
        message: Data, staticKey: Curve25519.KeyAgreement.PrivateKey, code: Data, prologue: Data,
        ephemeral: Curve25519.KeyAgreement.PrivateKey = .init(),
    ) throws -> (reply: Data, outcome: Outcome) {
        guard message.count >= 32 + 16 else { throw TransferError.handshakeFailed }
        var s = NoiseNKpsk0(prologue: prologue, responderStatic: staticKey.publicKey.rawRepresentation)
        s.mixKeyAndHash(code)                                    // psk
        let re = Data(message.prefix(32))
        s.mixHash(re); s.mixKey(re)                              // e
        let remote = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: re)
        let es = try staticKey.sharedSecretFromKeyAgreement(with: remote)
        s.mixKey(es.withUnsafeBytes { Data($0) })                // es
        let payload = try s.decryptAndHash(Data(message.dropFirst(32)))
        guard payload == Data([protocolVersion]) else { throw TransferError.handshakeFailed }
        let e = ephemeral.publicKey.rawRepresentation
        s.mixHash(e); s.mixKey(e)                                // e
        let ee = try ephemeral.sharedSecretFromKeyAgreement(with: remote)
        s.mixKey(ee.withUnsafeBytes { Data($0) })                // ee
        let out = try s.encryptAndHash(Data([protocolVersion]))
        let (c1, c2, h) = s.split()
        return (e + out, Outcome(send: c2, receive: c1, handshakeHash: h))
    }
}

// MARK: - Frames

nonisolated enum TransferFrame: Equatable {
    /// old -> new: snapshot stream announcement.
    case begin(chunkCount: UInt32, totalLength: UInt64, kind: UInt8)
    /// old -> new: one plaintext snapshot chunk.
    case chunk(index: UInt32, data: Data)
    /// old -> new: SHA-256 over the whole snapshot stream (the trailer's value).
    case end(hash: Data)
    /// new -> old: the user confirmed the check numbers match; send.
    case ready
    /// new -> old: the snapshot was verified AND committed; carries the hash back.
    case confirmed(hash: Data)
    /// new -> old: the snapshot could not be imported (the old phone keeps everything).
    case rejected(reason: UInt8)
    /// either direction: stop.
    case abort

    private static let maximumBody = 128 * 1024 - 64

    func encode() -> Data {
        var d = Data()
        switch self {
        case .begin(let count, let total, let kind):
            d.append(0x01); d.appendBE(count); d.appendBE(total); d.append(kind)
        case .chunk(let index, let data):
            d.append(0x02); d.appendBE(index); d.append(data)
        case .end(let hash):
            d.append(0x03); d.append(hash)
        case .ready: d.append(0x10)
        case .confirmed(let hash): d.append(0x11); d.append(hash)
        case .rejected(let reason): d.append(0x12); d.append(reason)
        case .abort: d.append(0x1F)
        }
        return d
    }

    static func decode(_ bytes: Data) throws -> TransferFrame {
        guard let type = bytes.first, bytes.count <= maximumBody + 16 else { throw TransferError.malformedFrame }
        var r = ByteReader(bytes.dropFirst())
        func finish(_ f: TransferFrame) throws -> TransferFrame {
            guard r.remaining == 0 else { throw TransferError.malformedFrame }
            return f
        }
        do {
            switch type {
            case 0x01:
                let c = try r.u32(); let t = try r.u64(); let k = try r.u8()
                return try finish(.begin(chunkCount: c, totalLength: t, kind: k))
            case 0x02:
                let i = try r.u32()
                let rest = try r.take(r.remaining)
                guard !rest.isEmpty, rest.count <= BackupHeader.chunkSize else { throw TransferError.malformedFrame }
                return .chunk(index: i, data: rest)
            case 0x03: return try finish(.end(hash: try r.take(32)))
            case 0x10: return try finish(.ready)
            case 0x11: return try finish(.confirmed(hash: try r.take(32)))
            case 0x12: return try finish(.rejected(reason: try r.u8()))
            case 0x1F: return try finish(.abort)
            default: throw TransferError.unexpectedFrame(type)
            }
        } catch let e as TransferError {
            throw e
        } catch {
            throw TransferError.malformedFrame
        }
    }
}

// MARK: - Secure channel

/// An established, authenticated channel: send and receive frames.
nonisolated final class TransferSecureChannel {
    private let transport: TransferTransport
    private var sendState: TransferCipherState
    private var receiveState: TransferCipherState
    /// Six decimal digits both phones show; derived from the handshake transcript.
    let checkNumber: String

    static let maximumCiphertext = 128 * 1024

    private init(transport: TransferTransport, outcome: NoiseNKpsk0.Outcome) {
        self.transport = transport
        self.sendState = outcome.send
        self.receiveState = outcome.receive
        let okm = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: outcome.handshakeHash),
            salt: Data(), info: Data("pizzini.transfer.check-number".utf8), outputByteCount: 4,
        )
        let n = okm.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).bigEndian } % 1_000_000
        self.checkNumber = String(format: "%06d", n)
    }

    /// Old phone: send the first handshake message, read the reply.
    static func initiate(
        over transport: TransferTransport, responderStatic: Data, code: Data, serviceName: String,
        ephemeral: Curve25519.KeyAgreement.PrivateKey = .init(),
    ) async throws -> TransferSecureChannel {
        let prologue = NoiseNKpsk0.prologue(serviceName: serviceName, code: code)
        let first = try NoiseNKpsk0.initiatorStart(
            responderStatic: responderStatic, code: code, prologue: prologue, ephemeral: ephemeral,
        )
        try await transport.send(Self.handshakeFrame(first.message))
        let reply = try await readHandshakeFrame(transport)
        do {
            let outcome = try NoiseNKpsk0.initiatorFinish(first, reply: reply)
            return TransferSecureChannel(transport: transport, outcome: outcome)
        } catch {
            throw TransferError.handshakeFailed
        }
    }

    /// New phone: read the first message, answer, and be ready.
    static func respond(
        over transport: TransferTransport, staticKey: Curve25519.KeyAgreement.PrivateKey, code: Data, serviceName: String,
        ephemeral: Curve25519.KeyAgreement.PrivateKey = .init(),
        firstByteTimeout: TimeInterval? = nil,
    ) async throws -> TransferSecureChannel {
        let prologue = NoiseNKpsk0.prologue(serviceName: serviceName, code: code)
        let message: Data
        let accepted: (reply: Data, outcome: NoiseNKpsk0.Outcome)
        do {
            message = try await readHandshakeFrame(transport, firstByteTimeout: firstByteTimeout)
            accepted = try NoiseNKpsk0.responderAccept(
                message: message, staticKey: staticKey, code: code, prologue: prologue, ephemeral: ephemeral,
            )
        } catch {
            // A failed handshake (wrong code, wrong service, garbage) ends the
            // connection at once; the other side learns nothing but "closed".
            transport.close()
            throw TransferError.handshakeFailed
        }
        try await transport.send(Self.handshakeFrame(accepted.reply))
        return TransferSecureChannel(transport: transport, outcome: accepted.outcome)
    }

    private static func handshakeFrame(_ body: Data) -> Data {
        var d = Data()
        d.appendBE(UInt16(body.count))
        d.append(body)
        return d
    }

    /// `firstByteTimeout` holds only the length prefix to a short deadline: the real initiator sends its first message right after
    /// connecting, so a peer that stays silent is only holding a handshake place. The rest runs under the caller's overall deadline.
    private static func readHandshakeFrame(_ transport: TransferTransport, firstByteTimeout: TimeInterval? = nil) async throws -> Data {
        let watchdog = firstByteTimeout.map { TransferDeadline.watchdog(after: $0, closing: transport) }
        defer { watchdog?.cancel() }
        let lenBytes = try await transport.receive(exactly: 2)
        watchdog?.cancel()
        let len = Int(lenBytes[lenBytes.startIndex]) << 8 | Int(lenBytes[lenBytes.startIndex + 1])
        guard len >= 48, len <= 256 else { throw TransferError.handshakeFailed }
        return try await transport.receive(exactly: len)
    }

    func send(_ frame: TransferFrame) async throws {
        let sealed = try sendState.seal(frame.encode())
        guard sealed.count <= Self.maximumCiphertext else { throw TransferError.frameTooLarge }
        var wire = Data()
        wire.appendBE(UInt32(sealed.count))
        wire.append(sealed)
        try await transport.send(wire)
    }

    func receive() async throws -> TransferFrame {
        let lenBytes = try await transport.receive(exactly: 4)
        let len = Int(lenBytes.reduce(0) { ($0 << 8) | UInt32($1) })
        guard len > 16, len <= Self.maximumCiphertext else { throw TransferError.frameTooLarge }
        let sealed = try await transport.receive(exactly: len)
        let plain = try receiveState.open(sealed)
        return try TransferFrame.decode(plain)
    }

    func close() { transport.close() }
}

// MARK: - QR payload

/// What the new phone shows as a QR code: `pizzini-transfer:1:<base64url>` where
/// the base64url part is `version(1) || x25519 public key(32) || code(32) ||
/// service name (UTF-8, 8..32 bytes)`. A phone that is about to be LINKED as one
/// more device of an account uses version 2, which adds the device's own public
/// key (33 bytes) before the service name: `2 || key(32) || code(32) ||
/// device_pub(33) || name`. The main device lists that key for the new device.
nonisolated struct TransferQRPayload: Equatable {
    static let prefix = "pizzini-transfer:1:"
    static let serviceType = "_pizzini-xfer._tcp"

    var publicKey: Data
    var code: Data
    var serviceName: String
    /// The new device's own key (linking only).
    var devicePublic: Data? = nil

    enum ParseError: Error, Equatable { case notATransferCode, malformed }

    func encoded() -> String {
        var d = Data([devicePublic == nil ? 1 : 2])
        d.append(publicKey)
        d.append(code)
        if let devicePublic { d.append(devicePublic) }
        d.append(Data(serviceName.utf8))
        return Self.prefix + d.base64URLEncoded()
    }

    static func parse(_ text: String) throws -> TransferQRPayload {
        guard text.hasPrefix(prefix) else { throw ParseError.notATransferCode }
        guard let raw = Data(base64URLEncoded: String(text.dropFirst(prefix.count))),
              raw.count >= 1 + 32 + 32 + 8, raw.count <= 1 + 32 + 32 + 33 + 32,
              raw[raw.startIndex] == 1 || raw[raw.startIndex] == 2
        else { throw ParseError.malformed }
        let withDevice = raw[raw.startIndex] == 2
        let key = raw.subdata(in: (raw.startIndex + 1)..<(raw.startIndex + 33))
        let code = raw.subdata(in: (raw.startIndex + 33)..<(raw.startIndex + 65))
        var nameStart = raw.startIndex + 65
        var devicePublic: Data?
        if withDevice {
            guard raw.count >= 1 + 32 + 32 + 33 + 8 else { throw ParseError.malformed }
            devicePublic = raw.subdata(in: nameStart..<(nameStart + 33))
            nameStart += 33
        } else if raw.count > 1 + 32 + 32 + 32 {
            throw ParseError.malformed
        }
        guard let name = String(data: raw.suffix(from: nameStart), encoding: .utf8),
              name.count >= 8, name.count <= 32,
              name.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") })
        else { throw ParseError.malformed }
        guard (try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: key)) != nil else { throw ParseError.malformed }
        return TransferQRPayload(publicKey: key, code: code, serviceName: name, devicePublic: devicePublic)
    }

    /// Fresh key pair, code and service name for one transfer.
    static func make() -> (payload: TransferQRPayload, privateKey: Curve25519.KeyAgreement.PrivateKey) {
        let key = Curve25519.KeyAgreement.PrivateKey()
        var code = [UInt8](repeating: 0, count: 32)
        precondition(SecRandomCopyBytes(kSecRandomDefault, code.count, &code) == errSecSuccess)
        var nameBytes = [UInt8](repeating: 0, count: 8)
        precondition(SecRandomCopyBytes(kSecRandomDefault, nameBytes.count, &nameBytes) == errSecSuccess)
        let name = "pz-" + nameBytes.map { String(format: "%02x", $0) }.joined()
        return (TransferQRPayload(publicKey: key.publicKey.rawRepresentation, code: Data(code), serviceName: name), key)
    }
}

nonisolated extension Data {
    func base64URLEncoded() -> String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    init?(base64URLEncoded s: String) {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b.append("=") }
        guard let d = Data(base64Encoded: b) else { return nil }
        self = d
    }
}
