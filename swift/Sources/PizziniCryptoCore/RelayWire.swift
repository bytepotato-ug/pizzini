import CryptoKit
import Foundation

/// Pure encoders and parsers of the relay frames that differ between protocol
/// version 3 and version 4 (docs/PROTOCOL.md 7.13). No I/O: `RelayClient` uses
/// them, and the tests pin every byte.
///
/// Every function returns or takes the frame PAYLOAD (frame type byte first,
/// without the u32 length prefix `RelayClient.writeFrame` adds).
public enum RelayWire {
    public static let frameHello: UInt8 = 1
    public static let frameSend: UInt8 = 2
    public static let frameBundleRequest: UInt8 = 3
    public static let frameBundleResponse: UInt8 = 4
    public static let frameRegisterPush: UInt8 = 5
    public static let frameAck: UInt8 = 6
    public static let frameStatusRequest: UInt8 = 8
    public static let frameStatusResponse: UInt8 = 9
    public static let frameCover: UInt8 = 10
    public static let frameDeregisterPush: UInt8 = 11
    public static let frameRegisterChain: UInt8 = 12
    public static let frameChainSeedDelivery: UInt8 = 13
    /// Client to relay: withdraw a registered chain (`deregisterChain`).
    public static let frameDeregisterChain: UInt8 = 15
    /// Relay to client only: a diagnostic about a registration or a token (`parseChainNotice`).
    public static let frameChainNotice: UInt8 = 16

    /// `mode` of DEREGISTER_CHAIN. Any other value is malformed and the relay drops the frame.
    public enum DeregisterChainMode: UInt8, Sendable {
        /// Delete the chain at once.
        case remove = 0
        /// Keep the chain valid for the relay's grace period (7 days), then drop it. The successor's seed may still sit
        /// in the sender's offline queue until then.
        case retire = 1
    }

    /// `reason` codes of CHAIN_NOTICE. 1 to 4 concern tokens, 17 to 19 a registration the relay did not accept. The
    /// host treats an unknown code as a diagnostic.
    public enum ChainNoticeReason {
        public static let unknownChain: UInt8 = 1
        public static let staleToken: UInt8 = 2
        public static let badValue: UInt8 = 3
        public static let throttled: UInt8 = 4
        /// Reserved, never sent.
        public static let registerCap: UInt8 = 16
        public static let registerConflict: UInt8 = 17
        public static let registerBadLength: UInt8 = 18
        public static let registerBadVersion: UInt8 = 19
    }

    /// Body length of a COVER frame (matches `COVER_PAYLOAD_LEN` in the relay).
    public static let coverPayloadLen = 256
    /// Width of the binary SHA-256 in STATUS_RESPONSE.
    public static let statusBinHashLen = 32

    /// HELLO signing tags. The tag and, for version 4, the trailing device byte
    /// are the whole of the domain separation (7.13.2).
    public static let helloTagV3 = Data("pizzini.hello.v3".utf8)
    public static let helloTagV4 = Data("pizzini.hello.v4".utf8)
    /// HELLO v5 (docs/PROTOCOL.md 7.14.5), valid only inside the post-quantum channel.
    public static let helloTagV5 = Data("pizzini.hello.v5".utf8)
    /// Lengths of the version 5 additions: `Q_id` certificate and its ML-DSA-65 signature.
    public static let qCertificateLength = 5371
    public static let qSignatureLength = 3309

    /// Devices per account; the relay refuses anything outside `1...5`.
    public static let deviceRange: ClosedRange<UInt8> = 1...5

    // MARK: HELLO

    /// The bytes both the identity key and (version 4) the device key sign for a
    /// HELLO (before the FFI prepends `u16_be(len(tag)) || tag`): `peer_id ||
    /// verify_key || u64 timestamp || nonce`, and for version 4 additionally
    /// `u8 device_id || device_pub || u16_be(len(list)) || list`.
    public static func helloSigningPayload(
        version: UInt8, peerID: Data, verifyKey: Data, timestamp: UInt64, nonce: Data, deviceID: UInt8,
        devicePublic: Data = Data(), list: Data = Data(),
    ) -> Data {
        var d = Data()
        d.append(peerID)
        d.append(verifyKey)
        d.append(contentsOf: be(timestamp))
        d.append(nonce)
        if version >= 4 {
            d.append(deviceID)
            d.append(devicePublic)
            appendBlob(&d, list)
        }
        return d
    }

    public static func helloTag(version: UInt8) -> Data {
        switch version {
        case 5: return helloTagV5
        case 4: return helloTagV4
        default: return helloTagV3
        }
    }

    /// What the three signatures of a HELLO v5 cover (before the FFI prepends the tag for the two classical ones): the version 4
    /// payload, then the 32 byte channel binding and the 32 byte fingerprint `F` of the certificate (7.14.5).
    public static func helloV5SigningPayload(
        peerID: Data, verifyKey: Data, timestamp: UInt64, nonce: Data, deviceID: UInt8,
        devicePublic: Data, list: Data, binding: Data, fingerprint: Data,
    ) -> Data {
        var d = helloSigningPayload(
            version: 5, peerID: peerID, verifyKey: verifyKey, timestamp: timestamp, nonce: nonce, deviceID: deviceID,
            devicePublic: devicePublic, list: list)
        d.append(binding)
        d.append(fingerprint)
        return d
    }

    /// `u16_be(len(tag)) || tag || payload`: the message the FFI signs for the identity and device keys, and the message `Q_id`
    /// signs verbatim.
    public static func taggedMessage(tag: Data, payload: Data) -> Data {
        var d = Data()
        d.append(contentsOf: [UInt8(tag.count >> 8), UInt8(tag.count & 0xff)])
        d.append(tag)
        d.append(payload)
        return d
    }

    /// `F = SHA-256("pizzini.pq-id-fp.v1" || certificate body)`, the fingerprint a certificate names. nil if `certificate` is not
    /// 5,371 bytes. (Computed with the same hash the Rust side uses; the certificate is NOT parsed or verified here.)
    public static func certificateFingerprint(_ certificate: Data) -> Data? {
        guard certificate.count == qCertificateLength else { return nil }
        let body = certificate.prefix(1 + 33 + 1952 + 8)
        return sha256(Data("pizzini.pq-id-fp.v1".utf8) + body)
    }

    /// HELLO payload. Version 3: `ver || peer || verify || ts || nonce || sig`.
    /// Version 4 (docs/PROTOCOL.md 7.13.2): `ver || peer || verify || ts || nonce || u8 device_id ||
    /// u16blob device_pub || u16blob list || u16blob identity_sig || u16blob device_sig`.
    public static func hello(
        version: UInt8, peerID: Data, verifyKey: Data, timestamp: UInt64, nonce: Data, deviceID: UInt8, signature: Data,
        devicePublic: Data = Data(), list: Data = Data(), deviceSignature: Data = Data(),
        qCertificate: Data = Data(), qSignature: Data = Data(),
    ) -> Data {
        var d = Data([frameHello, version])
        appendBlob(&d, peerID)
        appendBlob(&d, verifyKey)
        d.append(contentsOf: be(timestamp))
        appendBlob(&d, nonce)
        if version >= 4 {
            d.append(deviceID)
            appendBlob(&d, devicePublic)
            appendBlob(&d, list)
        }
        appendBlob(&d, signature)
        if version >= 4 { appendBlob(&d, deviceSignature) }
        // Version 5 (docs/PROTOCOL.md 7.14.5): the certificate of `Q_id` and its signature close the HELLO.
        if version == 5 {
            appendBlob(&d, qCertificate)
            appendBlob(&d, qSignature)
        }
        return d
    }

    private static func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    // MARK: Addressed frames (SEND, ACK, BUNDLE_*, CHAIN_SEED_DELIVERY)

    /// SEND or ACK. v3: `to || ttl || token || sealed`; v4 adds `to_device`
    /// directly after `to`.
    public static func routed(
        frameType: UInt8, version: UInt8, to: Data, toDevice: UInt8, ttl: UInt32, token: Data, sealed: Data,
    ) -> Data {
        var d = Data([frameType])
        appendBlob(&d, to)
        if version == 4 { d.append(toDevice) }
        d.append(contentsOf: be(ttl))
        appendBlob(&d, token)
        d.append(sealed)
        return d
    }

    public static func bundleRequest(
        version: UInt8, to: Data, toDevice: UInt8, from: Data, fromDevice: UInt8, hashcashNonce: UInt64,
    ) -> Data {
        var d = Data([frameBundleRequest])
        appendBlob(&d, to)
        if version == 4 { d.append(toDevice) }
        appendBlob(&d, from)
        if version == 4 { d.append(fromDevice) }
        d.append(contentsOf: be(hashcashNonce))
        return d
    }

    /// BUNDLE_RESPONSE and CHAIN_SEED_DELIVERY share one shape: `to`, device,
    /// `from`, device, then the rest of the frame.
    public static func fromAddressed(
        frameType: UInt8, version: UInt8, to: Data, toDevice: UInt8, from: Data, fromDevice: UInt8, rest: Data,
    ) -> Data {
        var d = Data([frameType])
        appendBlob(&d, to)
        if version == 4 { d.append(toDevice) }
        appendBlob(&d, from)
        if version == 4 { d.append(fromDevice) }
        d.append(rest)
        return d
    }

    // MARK: Frames that are identical in version 3 and 4

    /// `u32_be(len) || payload`: what goes on the socket (`RelayClient.writeFrame`).
    public static func framed(_ payload: Data) -> Data {
        var frame = Data(capacity: 4 + payload.count)
        frame.append(contentsOf: be(UInt32(payload.count)))
        frame.append(payload)
        return frame
    }

    /// REGISTER_PUSH: `u16blob token`.
    public static func registerPush(token: Data) -> Data {
        var d = Data([frameRegisterPush])
        appendBlob(&d, token)
        return d
    }

    /// DEREGISTER_PUSH: the type byte alone.
    public static func deregisterPush() -> Data { Data([frameDeregisterPush]) }

    /// STATUS_REQUEST: the type byte alone.
    public static func statusRequest() -> Data { Data([frameStatusRequest]) }

    /// REGISTER_CHAIN: `chain_id(16) || root(32) || u32_be length`, plus
    /// one trailing `step_version` byte (0x01) for chains of step
    /// version 1. Version 0 keeps the 52 byte body of the first
    /// protocol generation; the relay rejects a version byte of 0.
    public static func registerChain(chainID: Data, root: Data, length: UInt32, version: UInt8 = 0) -> Data {
        precondition(chainID.count == 16, "chainID must be 16 bytes")
        precondition(root.count == 32, "root must be 32 bytes")
        precondition(version <= 1, "unknown chain step version")
        var d = Data([frameRegisterChain])
        d.append(chainID)
        d.append(root)
        d.append(contentsOf: be(length))
        if version == 1 { d.append(1) }
        return d
    }

    /// DEREGISTER_CHAIN: `chain_id(16) || mode(u8)`, 18 bytes with the type byte. The relay answers nothing and
    /// ignores a chain id the sender does not own, so repeating it is harmless.
    public static func deregisterChain(chainID: Data, mode: DeregisterChainMode) -> Data {
        precondition(chainID.count == 16, "chainID must be 16 bytes")
        var d = Data([frameDeregisterChain])
        d.append(chainID)
        d.append(mode.rawValue)
        return d
    }

    /// COVER: the type byte and `body` (`coverPayloadLen` random bytes in production).
    public static func cover(body: Data) -> Data {
        var d = Data([frameCover])
        d.append(body)
        return d
    }

    // MARK: Parsing (frames the relay hands to a client)

    public struct ParsedStatus: Equatable {
        public let protocolVersion: UInt8
        public let gitDirty: UInt8
        public let crateVersion: Data
        public let gitSha: Data
        public let binarySha256: Data
        public init(protocolVersion: UInt8, gitDirty: UInt8, crateVersion: Data, gitSha: Data, binarySha256: Data) {
            self.protocolVersion = protocolVersion; self.gitDirty = gitDirty
            self.crateVersion = crateVersion; self.gitSha = gitSha; self.binarySha256 = binarySha256
        }
    }

    /// STATUS_RESPONSE body (after the type byte): `u8 protocol_version, u8 git_dirty,
    /// u16blob crate_version, u16blob git_sha, u8 hash_len (== 32), hash`. Strict about
    /// the hash length and truncation, ignores bytes after the hash.
    public static func parseStatusResponse(body: Data) -> ParsedStatus? {
        var r = Reader(body)
        guard let protocolVersion = r.u8(), let gitDirty = r.u8(),
              let crate = r.blob(), let sha = r.blob(),
              let hashLen = r.u8(), Int(hashLen) == statusBinHashLen,
              let hash = r.take(Int(hashLen)) else { return nil }
        return ParsedStatus(protocolVersion: protocolVersion, gitDirty: gitDirty, crateVersion: crate, gitSha: sha, binarySha256: hash)
    }

    public struct ParsedChainNotice: Equatable {
        public let reason: UInt8
        public let chainID: Data
        public init(reason: UInt8, chainID: Data) { self.reason = reason; self.chainID = chainID }
    }

    /// CHAIN_NOTICE body (after the type byte): `reason(u8) || chain_id(16)`, exactly 17 bytes. Any other length is
    /// not a notice and is ignored, like every frame type this client does not know.
    public static func parseChainNotice(body: Data) -> ParsedChainNotice? {
        guard body.count == 17 else { return nil }
        var r = Reader(body)
        guard let reason = r.u8(), let id = r.take(16) else { return nil }
        return ParsedChainNotice(reason: reason, chainID: id)
    }

    public struct ParsedRouted: Equatable {
        public let toDevice: UInt8
        public let ttl: UInt32
        public let token: Data
        public let sealed: Data
        public init(toDevice: UInt8, ttl: UInt32, token: Data, sealed: Data) {
            self.toDevice = toDevice; self.ttl = ttl; self.token = token; self.sealed = sealed
        }
    }

    public struct ParsedFrom: Equatable {
        public let from: Data
        public let fromDevice: UInt8
        public let rest: Data
        public init(from: Data, fromDevice: UInt8, rest: Data) {
            self.from = from; self.fromDevice = fromDevice; self.rest = rest
        }
    }

    /// Parse a SEND/ACK body (after the type byte) in the layout of `version`.
    public static func parseRouted(version: UInt8, body: Data) -> ParsedRouted? {
        var r = Reader(body)
        guard r.blob() != nil else { return nil }
        var device: UInt8 = 1
        if version == 4 { guard let d = r.u8(), deviceRange.contains(d) else { return nil }; device = d }
        guard let ttl = r.u32(), let token = r.blob() else { return nil }
        return ParsedRouted(toDevice: device, ttl: ttl, token: token, sealed: r.rest())
    }

    /// Parse BUNDLE_RESPONSE / CHAIN_SEED_DELIVERY (`rest` = bundle or sealed
    /// envelope) in the layout of `version`.
    public static func parseFromAddressed(version: UInt8, body: Data) -> ParsedFrom? {
        var r = Reader(body)
        guard r.blob() != nil else { return nil }
        if version == 4 { guard let d = r.u8(), deviceRange.contains(d) else { return nil } }
        guard let from = r.blob() else { return nil }
        var fromDevice: UInt8 = 1
        if version == 4 { guard let d = r.u8(), deviceRange.contains(d) else { return nil }; fromDevice = d }
        return ParsedFrom(from: from, fromDevice: fromDevice, rest: r.rest())
    }

    /// Parse a BUNDLE_REQUEST body: the requester and its device.
    public static func parseBundleRequest(version: UInt8, body: Data) -> (from: Data, fromDevice: UInt8)? {
        var r = Reader(body)
        guard r.blob() != nil else { return nil }
        if version == 4 { guard let d = r.u8(), deviceRange.contains(d) else { return nil } }
        guard let from = r.blob() else { return nil }
        var fromDevice: UInt8 = 1
        if version == 4 { guard let d = r.u8(), deviceRange.contains(d) else { return nil }; fromDevice = d }
        return (from, fromDevice)
    }

    /// Largest signed device list a v4 HELLO may carry: header 6, list key 33,
    /// five entries of 42, counter 4, two signatures of 64. Same bound as the
    /// relay (`device_auth_store::MAX_LIST_BYTES`) and PROTOCOL 7.13.2; the
    /// client used 400 before 2026-12-02, so a list between 382 and 400 bytes
    /// would have been sent and then refused by the relay.
    public static let maxDeviceListBytes = 6 + 33 + 5 * 42 + 4 + 2 * 64

    // MARK: Helpers

    private static func be<T: FixedWidthInteger>(_ v: T) -> [UInt8] {
        withUnsafeBytes(of: v.bigEndian) { Array($0) }
    }

    private static func appendBlob(_ d: inout Data, _ blob: Data) {
        d.append(contentsOf: be(UInt16(blob.count)))
        d.append(blob)
    }

    private struct Reader {
        var buf: [UInt8]
        var pos = 0
        init(_ d: Data) { buf = [UInt8](d) }
        mutating func u8() -> UInt8? {
            guard pos < buf.count else { return nil }
            defer { pos += 1 }
            return buf[pos]
        }
        mutating func u32() -> UInt32? {
            guard pos + 4 <= buf.count else { return nil }
            defer { pos += 4 }
            return buf[pos..<(pos + 4)].reduce(0) { ($0 << 8) | UInt32($1) }
        }
        mutating func blob() -> Data? {
            guard pos + 2 <= buf.count else { return nil }
            let n = (Int(buf[pos]) << 8) | Int(buf[pos + 1])
            guard pos + 2 + n <= buf.count else { return nil }
            defer { pos += 2 + n }
            return Data(buf[(pos + 2)..<(pos + 2 + n)])
        }
        mutating func take(_ n: Int) -> Data? {
            guard pos + n <= buf.count else { return nil }
            defer { pos += n }
            return Data(buf[pos..<(pos + n)])
        }
        mutating func rest() -> Data { Data(buf[pos...]) }
    }
}
