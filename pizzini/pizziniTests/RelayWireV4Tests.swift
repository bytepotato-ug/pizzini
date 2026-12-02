import Foundation
import PizziniCryptoCore
import Testing

/// Byte-exact tests of the relay frames of protocol version 3 and 4
/// (docs/PROTOCOL.md 7.4, 7.5, 7.13). The version 3 bytes are the layouts the
/// live relays accept today and must not change.
@Suite("Relay wire: protocol 3 unchanged, protocol 4 addressed frames")
struct RelayWireV4Tests {
    private let peer = Data((0..<33).map { UInt8($0) })
    private let me = Data((100..<133).map { UInt8($0) })
    private let sealed = Data([0xAA, 0xBB, 0xCC])

    private func u16(_ n: Int) -> Data { Data([UInt8(n >> 8), UInt8(n & 0xFF)]) }
    private func u32(_ n: UInt32) -> Data { Data([UInt8(n >> 24), UInt8((n >> 16) & 0xFF), UInt8((n >> 8) & 0xFF), UInt8(n & 0xFF)]) }

    /// Frame builder for expected bytes, so no test line is one huge expression.
    private func bytes(_ parts: Data...) -> Data {
        var d = Data()
        for p in parts { d.append(p) }
        return d
    }

    @Test("SEND in version 3 is exactly the old layout")
    func sendV3() {
        let token = Data(repeating: 7, count: 52)
        let payload = RelayWire.routed(frameType: 2, version: 3, to: peer, toDevice: 1, ttl: 60, token: token, sealed: sealed)
        let expected = bytes(Data([2]), u16(33), peer, u32(60), u16(52), token, sealed)
        #expect(payload == expected)
        // The device argument has no effect in version 3.
        let other = RelayWire.routed(frameType: 2, version: 3, to: peer, toDevice: 4, ttl: 60, token: token, sealed: sealed)
        #expect(other == payload)
    }

    @Test("SEND in version 4 carries the destination device after to_id")
    func sendV4() {
        let token = Data(repeating: 7, count: 52)
        let payload = RelayWire.routed(frameType: 2, version: 4, to: peer, toDevice: 3, ttl: 60, token: token, sealed: sealed)
        let expected = bytes(Data([2]), u16(33), peer, Data([3]), u32(60), u16(52), token, sealed)
        #expect(payload == expected)
        let parsed = RelayWire.parseRouted(version: 4, body: payload.dropFirst())
        #expect(parsed == RelayWire.ParsedRouted(toDevice: 3, ttl: 60, token: token, sealed: sealed))
        // A version 3 body is malformed as version 4.
        let v3 = RelayWire.routed(frameType: 2, version: 3, to: peer, toDevice: 1, ttl: 60, token: token, sealed: sealed)
        #expect(RelayWire.parseRouted(version: 4, body: v3.dropFirst()) == nil)
        // Device out of range is refused.
        let zero = bytes(Data([2]), u16(33), peer, Data([0]), u32(60), u16(52), token, sealed)
        #expect(RelayWire.parseRouted(version: 4, body: zero.dropFirst()) == nil)
        let six = bytes(Data([2]), u16(33), peer, Data([6]), u32(60), u16(52), token, sealed)
        #expect(RelayWire.parseRouted(version: 4, body: six.dropFirst()) == nil)
    }

    @Test("BUNDLE_REQUEST in both versions")
    func bundleRequest() {
        let nonce = Data([0, 0, 0, 0, 0, 0, 0, 9])
        let v3 = RelayWire.bundleRequest(version: 3, to: peer, toDevice: 2, from: me, fromDevice: 2, hashcashNonce: 9)
        #expect(v3 == bytes(Data([3]), u16(33), peer, u16(33), me, nonce))
        let v4 = RelayWire.bundleRequest(version: 4, to: peer, toDevice: 2, from: me, fromDevice: 5, hashcashNonce: 9)
        #expect(v4 == bytes(Data([3]), u16(33), peer, Data([2]), u16(33), me, Data([5]), nonce))
        let parsed = RelayWire.parseBundleRequest(version: 4, body: v4.dropFirst())
        #expect(parsed?.from == me)
        #expect(parsed?.fromDevice == 5)
    }

    @Test("BUNDLE_RESPONSE and CHAIN_SEED_DELIVERY in both versions")
    func fromAddressed() {
        for type in [UInt8(4), UInt8(13)] {
            let v3 = RelayWire.fromAddressed(frameType: type, version: 3, to: peer, toDevice: 1, from: me, fromDevice: 1, rest: sealed)
            #expect(v3 == bytes(Data([type]), u16(33), peer, u16(33), me, sealed))
            let v4 = RelayWire.fromAddressed(frameType: type, version: 4, to: peer, toDevice: 2, from: me, fromDevice: 3, rest: sealed)
            #expect(v4 == bytes(Data([type]), u16(33), peer, Data([2]), u16(33), me, Data([3]), sealed))
            let parsed = RelayWire.parseFromAddressed(version: 4, body: v4.dropFirst())
            #expect(parsed == RelayWire.ParsedFrom(from: me, fromDevice: 3, rest: sealed))
        }
    }

    @Test("HELLO version 3 is the old layout, version 4 adds the device before the signature")
    func hello() {
        let nonce = Data(repeating: 5, count: 16), sig = Data(repeating: 6, count: 64), vk = Data(repeating: 8, count: 33)
        let ts: UInt64 = 1_800_000_000
        var tsBytes = Data()
        for i in 0..<8 { tsBytes.append(UInt8((ts >> UInt64(56 - 8 * i)) & 0xFF)) }
        let v3 = RelayWire.hello(version: 3, peerID: me, verifyKey: vk, timestamp: ts, nonce: nonce, deviceID: 1, signature: sig)
        #expect(v3 == bytes(Data([1, 3]), u16(33), me, u16(33), vk, tsBytes, u16(16), nonce, u16(64), sig))
        let devPub = Data(repeating: 9, count: 33), list = Data(repeating: 10, count: 100), dsig = Data(repeating: 11, count: 64)
        let v4 = RelayWire.hello(
            version: 4, peerID: me, verifyKey: vk, timestamp: ts, nonce: nonce, deviceID: 4, signature: sig,
            devicePublic: devPub, list: list, deviceSignature: dsig)
        #expect(v4 == bytes(
            Data([1, 4]), u16(33), me, u16(33), vk, tsBytes, u16(16), nonce, Data([4]),
            u16(33), devPub, u16(100), list, u16(64), sig, u16(64), dsig))
    }

    @Test("HELLO signing payloads and tags separate the versions and the devices")
    func helloSigning() throws {
        let s = try Session()
        let id = try s.identityPublic()
        let vk = try s.deliveryTokenVerifyKey()
        let nonce = Data(repeating: 5, count: 16)
        let ts: UInt64 = 1_800_000_000
        let p3 = RelayWire.helloSigningPayload(version: 3, peerID: id, verifyKey: vk, timestamp: ts, nonce: nonce, deviceID: 1)
        let p4d2 = RelayWire.helloSigningPayload(version: 4, peerID: id, verifyKey: vk, timestamp: ts, nonce: nonce, deviceID: 2)
        let p4d3 = RelayWire.helloSigningPayload(version: 4, peerID: id, verifyKey: vk, timestamp: ts, nonce: nonce, deviceID: 3)
        #expect(p4d2 == p3 + Data([2]) + u16(0), "no device key and no list: the device byte and an empty list")
        #expect(p4d2 != p4d3)
        // Device key and list are inside the signed bytes: neither can be swapped or stripped.
        let dev = try s.devicePublic()
        let withKey = RelayWire.helloSigningPayload(version: 4, peerID: id, verifyKey: vk, timestamp: ts, nonce: nonce, deviceID: 2, devicePublic: dev, list: Data([1, 2, 3]))
        #expect(withKey == p3 + Data([2]) + dev + u16(3) + Data([1, 2, 3]))
        let dsig = try s.deviceSign(withKey, contextTag: RelayWire.helloTag(version: 4))
        func devOK(_ payload: Data) -> Bool {
            (try? Session.verifyIdentitySignature(identityPub: dev, message: payload, signature: dsig, contextTag: RelayWire.helloTag(version: 4))) ?? false
        }
        #expect(devOK(withKey))
        #expect(!devOK(RelayWire.helloSigningPayload(version: 4, peerID: id, verifyKey: vk, timestamp: ts, nonce: nonce, deviceID: 2, devicePublic: dev, list: Data())), "the list is covered")
        let sig = try s.identitySign(p4d2, contextTag: RelayWire.helloTag(version: 4))
        func ok(_ payload: Data, _ tag: Data) -> Bool {
            (try? Session.verifyIdentitySignature(identityPub: id, message: payload, signature: sig, contextTag: tag)) ?? false
        }
        #expect(ok(p4d2, RelayWire.helloTag(version: 4)))
        #expect(!ok(p4d3, RelayWire.helloTag(version: 4)), "a captured HELLO cannot be relabelled with another device")
        #expect(!ok(p3, RelayWire.helloTag(version: 3)), "a v4 signature is not a v3 signature")
        #expect(!ok(p4d2, RelayWire.helloTag(version: 3)))
    }

    @Test("a client can address a device only on a version 4 connection")
    func canAddress() {
        let c = RelayClient(myIdentity: me, myDeliveryTokenVerifyKey: Data(repeating: 1, count: 33), signer: { _ in nil })
        #expect(c.canAddress(device: 1))
        #expect(!c.canAddress(device: 2), "a connection that has not sent a version 4 HELLO is version 3")
        #expect(c.wireVersion == 3)
    }
}
