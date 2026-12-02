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
    public static let frameAck: UInt8 = 6
    public static let frameChainSeedDelivery: UInt8 = 13

    /// HELLO signing tags. The tag and, for version 4, the trailing device byte
    /// are the whole of the domain separation (7.13.2).
    public static let helloTagV3 = Data("pizzini.hello.v3".utf8)
    public static let helloTagV4 = Data("pizzini.hello.v4".utf8)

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
        if version == 4 {
            d.append(deviceID)
            d.append(devicePublic)
            appendBlob(&d, list)
        }
        return d
    }

    public static func helloTag(version: UInt8) -> Data { version == 4 ? helloTagV4 : helloTagV3 }

    /// HELLO payload. Version 3: `ver || peer || verify || ts || nonce || sig`.
    /// Version 4 (docs/PROTOCOL.md 7.13.2): `ver || peer || verify || ts || nonce || u8 device_id ||
    /// u16blob device_pub || u16blob list || u16blob identity_sig || u16blob device_sig`.
    public static func hello(
        version: UInt8, peerID: Data, verifyKey: Data, timestamp: UInt64, nonce: Data, deviceID: UInt8, signature: Data,
        devicePublic: Data = Data(), list: Data = Data(), deviceSignature: Data = Data(),
    ) -> Data {
        var d = Data([frameHello, version])
        appendBlob(&d, peerID)
        appendBlob(&d, verifyKey)
        d.append(contentsOf: be(timestamp))
        appendBlob(&d, nonce)
        if version == 4 {
            d.append(deviceID)
            appendBlob(&d, devicePublic)
            appendBlob(&d, list)
        }
        appendBlob(&d, signature)
        if version == 4 { appendBlob(&d, deviceSignature) }
        return d
    }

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

    // MARK: Parsing (frames the relay hands to a client)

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
        mutating func rest() -> Data { Data(buf[pos...]) }
    }
}
