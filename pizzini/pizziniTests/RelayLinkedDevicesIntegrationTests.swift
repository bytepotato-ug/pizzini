import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The app's real `RelayClient` against a real `pizzini-relay` process on the
/// loopback interface, over plain TCP (no Tor): HELLO version 4 with device
/// ids, per-device delivery, the version 3 / version 4 rendering by the relay,
/// and the STATUS answer the version detection relies on.
///
/// Needs a relay: start one and pass its port in the environment,
///
///     PIZZINI_RELAY_BIND=127.0.0.1:17777 PIZZINI_RELAY_HEALTH_BIND=off \
///     PIZZINI_RELAY_STATE_DIR=$(mktemp -d) target/debug/pizzini-relay &
///     TEST_RUNNER_PIZZINI_TEST_RELAY_PORT=17777 xcodebuild test ...
///
/// Without the variable the suite is skipped. The connection seam
/// (`connectLoopbackForTesting`) exists in Debug builds only and refuses every
/// host except 127.0.0.1.
private let relayTestPort: UInt16? = ProcessInfo.processInfo.environment["PIZZINI_TEST_RELAY_PORT"].flatMap { UInt16($0) }

@MainActor
@Suite("Linked devices against a local relay", .serialized, .enabled(if: relayTestPort != nil))
struct RelayLinkedDevicesIntegrationTests {
    static var port: UInt16? { relayTestPort }

    final class Collector: RelayClientDelegate, @unchecked Sendable {
        let lock = NSLock()
        var sealed: [Data] = []
        var bundles: [(from: Data, device: UInt8, bundle: Data)] = []
        var seeds: [(device: UInt8, sealed: Data)] = []
        var statuses: [RelayStatus] = []
        var states: [RelayClient.State] = []
        func relayClient(_ client: RelayClient, didChange state: RelayClient.State) { lock.withLock { states.append(state) } }
        func relayClient(_ client: RelayClient, didReceiveSealedSend sealedCiphertext: Data) { lock.withLock { sealed.append(sealedCiphertext) } }
        func relayClient(_ client: RelayClient, didReceiveAck sealedCiphertext: Data) {}
        func relayClient(_ client: RelayClient, didReceiveBundleRequestFrom fromPeer: Data) {}
        func relayClient(_ client: RelayClient, didReceiveBundleFrom fromPeer: Data, bundle: Data) {}
        func relayClient(_ client: RelayClient, didReceiveBundleFrom fromPeer: Data, fromDevice: UInt8, bundle: Data) {
            lock.withLock { bundles.append((fromPeer, fromDevice, bundle)) }
        }
        func relayClient(_ client: RelayClient, didReceiveChainSeedFrom fromPeer: Data, fromDevice: UInt8, sealedCiphertext: Data) {
            lock.withLock { seeds.append((fromDevice, sealedCiphertext)) }
        }
        func relayClient(_ client: RelayClient, didReceiveStatus status: RelayStatus) { lock.withLock { statuses.append(status) } }
    }

    /// One connected device: its libsignal store (for the HELLO signature), client and collector.
    struct Endpoint {
        let session: Session
        let client: RelayClient
        let collector = Collector()
        var identity: Data { (try? session.identityPublic()) ?? Data() }
    }

    /// `list` is the signed device list a version 4 HELLO presents (the relay admits a device only
    /// with its key named in a list it pinned: docs/PROTOCOL.md 7.13.2a).
    func endpoint(session: Session, device: UInt8, version: UInt8, list: Data = Data()) throws -> Endpoint {
        let id = try session.identityPublic()
        let vk = try session.deliveryTokenVerifyKey()
        let client = RelayClient(
            myIdentity: id, myDeliveryTokenVerifyKey: vk, deviceID: device,
            taggedSigner: { payload, tag in try? session.identitySign(payload, contextTag: tag) },
        )
        client.deviceAuth = {
            guard let pub = try? session.devicePublic() else { return nil }
            return RelayClient.DeviceHelloAuth(devicePublic: pub, list: list, sign: { p, t in try? session.deviceSign(p, contextTag: t) })
        }
        client.helloVersion = version
        let e = Endpoint(session: session, client: client)
        client.delegate = e.collector
        client.connectLoopbackForTesting(port: Self.port!)
        return e
    }

    func eventually(_ what: String, timeout: TimeInterval = 10, _ cond: () -> Bool) async throws {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if cond() { return }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        Issue.record("timed out waiting for \(what)")
    }

    /// Register a chain for `receiver` and return what a sender needs to build tokens.
    func register(_ receiver: Endpoint) -> HashChainToken.Chain {
        let chain = HashChainToken.mintChain(length: 64)
        receiver.client.sendRegisterChain(chainID: chain.chainID, root: chain.root, length: UInt32(chain.length))
        return chain
    }

    func token(from chain: inout HashChainToken.Chain) -> Data {
        HashChainToken.encode(HashChainToken.nextToken(in: &chain)!)
    }

    @Test("a v4 device is delivered to by device id, a v3 client is device 1, STATUS tells the version")
    func perDeviceDelivery() async throws {
        let a1s = try Session()
        let a2s = try Session(identitySeed: try a1s.identityKeypairBytes())
        let bs = try Session()
        // The primary signs the list that names both devices with their own keys; both present it.
        let list = try a1s.signDeviceList(counter: 1000, entries: [
            .init(id: 1, addedAt: 1, devicePublic: try a1s.devicePublic()),
            .init(id: 2, addedAt: 1, devicePublic: try a2s.devicePublic()),
        ])
        let a1 = try endpoint(session: a1s, device: 1, version: 4, list: list)
        let a2 = try endpoint(session: a2s, device: 2, version: 4, list: list)
        let b3 = try endpoint(session: bs, device: 1, version: 3)   // an app that predates linked devices
        let all = [a1, a2, b3]
        try await eventually("three connections") { all.allSatisfy { $0.client.state == .connected } }
        for e in all { e.client.requestStatus() }
        try await eventually("three connections and their STATUS answers") {
            all.allSatisfy { e in
                let answered = e.collector.lock.withLock { !e.collector.statuses.isEmpty }
                return e.client.state == .connected && answered
            }
        }
        // The relay echoes the protocol version of the connection (7.13.1).
        #expect(a1.collector.statuses.first?.protocolVersion == 4)
        #expect(a2.collector.statuses.first?.protocolVersion == 4)
        #expect(b3.collector.statuses.first?.protocolVersion == 3)
        #expect(a1.client.wireVersion == 4 && b3.client.wireVersion == 3)
        #expect(a2.client.canAddress(device: 1) && !b3.client.canAddress(device: 2))

        // Each receiving device registers its own chain; chains are per device.
        var chainA1 = register(a1)
        var chainA2 = register(a2)
        var chainB = register(b3)
        try await Task.sleep(nanoseconds: 300_000_000)

        let marker1 = Data("to A device 1".utf8), marker2 = Data("to A device 2".utf8), markerB = Data("to B (v3)".utf8)
        // B (version 3, device 1) sends to device 2 of A: a version 3 frame cannot address it.
        b3.client.sendSealed(toPeer: a1.identity, toDevice: 2, sealedCiphertext: Data("refused locally".utf8), ttlSeconds: 60, token: token(from: &chainA2))
        // A1 sends to device 2 of its own account and to B (device 1).
        a1.client.sendSealed(toPeer: a2.identity, toDevice: 2, sealedCiphertext: marker2, ttlSeconds: 60, token: token(from: &chainA2))
        a1.client.sendSealed(toPeer: b3.identity, toDevice: 1, sealedCiphertext: markerB, ttlSeconds: 60, token: token(from: &chainB))
        // B (v3) sends to A: device 1 by definition.
        b3.client.sendSealed(toPeer: a1.identity, sealedCiphertext: marker1, ttlSeconds: 60, token: token(from: &chainA1))
        try await eventually("delivery") {
            a2.collector.lock.withLock { a2.collector.sealed.contains(marker2) }
                && b3.collector.lock.withLock { b3.collector.sealed.contains(markerB) }
                && a1.collector.lock.withLock { a1.collector.sealed.contains(marker1) }
        }
        // Per-device routing: nothing for device 2 reached device 1 and the other way round.
        #expect(a1.collector.sealed == [marker1])
        #expect(a2.collector.sealed == [marker2])
        #expect(b3.collector.sealed == [markerB])

        // A token of one device's chain does not authorize a frame for another device (7.13.4).
        a1.client.sendSealed(toPeer: a2.identity, toDevice: 2, sealedCiphertext: Data("wrong chain".utf8), ttlSeconds: 60, token: token(from: &chainA1))
        // Bundle response and chain seed carry the sender device.
        let bundle = try a1s.publishBundle()
        a1.client.sendBundle(toPeer: a2.identity, toDevice: 2, bundle: bundle)
        a1.client.sendChainSeedFrame(toPeer: a2.identity, toDevice: 2, sealedCiphertext: Data("seed".utf8))
        try await eventually("bundle and seed at device 2") {
            a2.collector.lock.withLock { !a2.collector.bundles.isEmpty && !a2.collector.seeds.isEmpty }
        }
        #expect(a2.collector.bundles.first?.device == 1, "from_device is the sending device")
        #expect(a2.collector.bundles.first?.bundle == bundle)
        #expect(a2.collector.seeds.first?.device == 1)
        #expect(!a2.collector.sealed.contains(Data("wrong chain".utf8)), "a chain registered by another device authorizes nothing")
        #expect(a1.collector.bundles.isEmpty && a1.collector.seeds.isEmpty)
        for e in [a1, a2, b3] { e.client.disconnect() }
    }

    @Test("a linked device cannot speak version 3: the HELLO is refused locally")
    func linkedDeviceNeedsV4() async throws {
        let s = try Session()
        let e = try endpoint(session: s, device: 2, version: 3)
        try await eventually("local refusal") {
            if case .failed = e.client.state { return true }
            return false
        }
    }

    @Test("a copy of the identity key with a device key the relay never pinned is refused, with version 4 and with version 3")
    func copyOfTheIdentityKeyIsRefused() async throws {
        let primary = try Session()
        let list = try primary.signDeviceList(counter: 1000, entries: [.init(id: 1, addedAt: 1, devicePublic: try primary.devicePublic())])
        let honest = try endpoint(session: primary, device: 1, version: 4, list: list)
        try await eventually("the primary is connected") { honest.client.state == .connected }
        honest.client.requestStatus()
        try await eventually("the primary's STATUS answer") { honest.collector.lock.withLock { !honest.collector.statuses.isEmpty } }

        // A removed device: the same identity key, its own device key, no list.
        let thief = try Session(identitySeed: try primary.identityKeypairBytes())
        let withV4 = try endpoint(session: thief, device: 1, version: 4)
        // And a version 3 HELLO, which has no device key at all.
        let withV3 = try endpoint(session: thief, device: 1, version: 3)
        try await Task.sleep(nanoseconds: 1_500_000_000)
        for e in [withV4, withV3] {
            e.client.requestStatus()
        }
        try await Task.sleep(nanoseconds: 1_500_000_000)
        #expect(withV4.collector.lock.withLock { withV4.collector.statuses.isEmpty })
        #expect(withV3.collector.lock.withLock { withV3.collector.statuses.isEmpty })
        // The honest primary was not disturbed.
        honest.client.requestStatus()
        try await eventually("the primary still answers") { honest.collector.lock.withLock { honest.collector.statuses.count >= 2 } }
        for e in [honest, withV4, withV3] { e.client.disconnect() }
    }
}
