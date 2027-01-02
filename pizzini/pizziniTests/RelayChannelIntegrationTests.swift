import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The app's real `RelayClient` against a real `pizzini-relay` process that offers the post-quantum channel (docs/PROTOCOL.md
/// 7.14), over loopback TCP without Tor: the handshake through the Rust C ABI, HELLO v5 with the account's real `Q_id`, an old
/// plain client next to it, the downgrade refusals.
///
/// Needs a relay with a channel key; the key is made by the binary itself:
///
///     D=$(mktemp -d)
///     target/debug/pizzini-relay channel-keygen "$D/keys" | tee "$D/keygen.txt"
///     PIZZINI_RELAY_BIND=127.0.0.1:17788 PIZZINI_RELAY_HEALTH_BIND=off PIZZINI_RELAY_STATE_DIR="$D/state" \
///       PIZZINI_RELAY_CHANNEL_KEYS="$D/keys" target/debug/pizzini-relay &
///     TEST_RUNNER_PIZZINI_TEST_RELAY_CHANNEL_PORT=17788 \
///       TEST_RUNNER_PIZZINI_TEST_RELAY_CHANNEL_KEY=$(grep 'pinned key' "$D/keygen.txt" | awk '{print $3}') xcodebuild test ...
///
/// Without the variables the suite is skipped. The connection seam (`connectLoopbackForTesting`) exists in Debug builds only and
/// refuses every host except 127.0.0.1.
private let channelPort: UInt16? = ProcessInfo.processInfo.environment["PIZZINI_TEST_RELAY_CHANNEL_PORT"].flatMap { UInt16($0) }
private let channelKeyHex: String? = ProcessInfo.processInfo.environment["PIZZINI_TEST_RELAY_CHANNEL_KEY"]

@MainActor
@Suite("Post-quantum channel against a local relay", .serialized, .enabled(if: channelPort != nil && channelKeyHex != nil))
struct RelayChannelIntegrationTests {
    final class Collector: RelayClientDelegate, @unchecked Sendable {
        let lock = NSLock()
        var seeds: [Data] = []
        var statuses: [RelayStatus] = []
        var states: [RelayClient.State] = []
        func relayClient(_ client: RelayClient, didChange state: RelayClient.State) { lock.withLock { states.append(state) } }
        func relayClient(_ client: RelayClient, didReceiveSealedSend sealedCiphertext: Data) {}
        func relayClient(_ client: RelayClient, didReceiveAck sealedCiphertext: Data) {}
        func relayClient(_ client: RelayClient, didReceiveBundleRequestFrom fromPeer: Data) {}
        func relayClient(_ client: RelayClient, didReceiveBundleFrom fromPeer: Data, bundle: Data) {}
        func relayClient(_ client: RelayClient, didReceiveChainSeedFrom fromPeer: Data, fromDevice: UInt8, sealedCiphertext: Data) {
            lock.withLock { seeds.append(sealedCiphertext) }
        }
        func relayClient(_ client: RelayClient, didReceiveStatus status: RelayStatus) { lock.withLock { statuses.append(status) } }
    }

    struct Endpoint {
        let session: Session
        let client: RelayClient
        let collector = Collector()
        var identity: Data { (try? session.identityPublic()) ?? Data() }
    }

    static var pinned: Data { RelayChannelKeys.dataFromHex(channelKeyHex ?? "") ?? Data() }

    /// `pq: false` is an account that offers no post-quantum identity (a build without one, or a store that lacks `Q_id`).
    func endpoint(session: Session, version: UInt8, keys: [Data], pq: Bool = true) throws -> Endpoint {
        let id = try session.identityPublic()
        let vk = try session.deliveryTokenVerifyKey()
        let client = RelayClient(
            myIdentity: id, myDeliveryTokenVerifyKey: vk, deviceID: 1,
            taggedSigner: { payload, tag in try? session.identitySign(payload, contextTag: tag) },
        )
        client.deviceAuth = {
            guard let pub = try? session.devicePublic() else { return nil }
            return RelayClient.DeviceHelloAuth(devicePublic: pub, list: Data(), sign: { p, t in try? session.deviceSign(p, contextTag: t) })
        }
        if pq {
            client.pqAuth = {
                guard let cert = session.pqCertificate() else { return nil }
                return RelayClient.PQHelloAuth(certificate: cert, sign: { session.pqSignRelayHello($0) })
            }
        }
        client.helloVersion = version
        let e = Endpoint(session: session, client: client)
        client.delegate = e.collector
        client.connectLoopbackForTesting(port: channelPort!, channelKeys: keys)
        return e
    }

    func eventually(_ what: String, timeout: TimeInterval = 15, _ cond: () -> Bool) async throws -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if cond() { return true }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        return false
    }

    /// True when the relay answers a STATUS request: the HELLO was admitted.
    func admitted(_ e: Endpoint, timeout: TimeInterval = 15) async throws -> Bool {
        _ = try await eventually("connected", timeout: timeout) { e.client.state == .connected }
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            e.client.requestStatus()
            if try await eventually("status", timeout: 1) { e.collector.lock.withLock { !e.collector.statuses.isEmpty } } { return true }
        }
        return false
    }

    @Test("a v5 client gets into a channel relay through the C ABI with its real Q_id, next to an old plain client")
    func channelAndPlainTalk() async throws {
        let a = try endpoint(session: try Session(), version: 5, keys: [Self.pinned])
        let bs = try Session()
        let b = try endpoint(session: bs, version: 3, keys: [])   // an app that predates the channel and linked devices
        #expect(try await admitted(a))
        #expect(try await admitted(b))
        #expect(a.client.usesChannel)
        #expect(!b.client.usesChannel)
        // The relay renders frames in the layout of the receiving connection: A is version 5 (addressed like 4), B version 3.
        #expect(a.collector.statuses.first?.protocolVersion == 4)
        #expect(b.collector.statuses.first?.protocolVersion == 3)
        // A frame crosses from the channel client to the plain one and back.
        a.client.sendChainSeedFrame(toPeer: b.identity, toDevice: 1, sealedCiphertext: Data("seed from a".utf8))
        #expect(try await eventually("B receives") { b.collector.lock.withLock { b.collector.seeds.contains(Data("seed from a".utf8)) } })
        b.client.sendChainSeedFrame(toPeer: a.identity, toDevice: 1, sealedCiphertext: Data("seed from b".utf8))
        #expect(try await eventually("A receives") { a.collector.lock.withLock { a.collector.seeds.contains(Data("seed from b".utf8)) } })
        a.client.disconnect()
        b.client.disconnect()
    }

    @Test("a wrong pinned key never connects, and nothing is written in the clear")
    func wrongKeyFailsClosed() async throws {
        var wrong = Self.pinned
        // A different, valid key blob: flip a byte of the X25519 half (the ML-KEM half stays valid).
        wrong[5] ^= 0x01
        let a = try endpoint(session: try Session(), version: 5, keys: [wrong])
        let failed = try await eventually("fails", timeout: 20) {
            if case .failed = a.client.state { return true }
            return false
        }
        #expect(failed)
        #expect(!a.client.usesChannel)
        a.client.disconnect()
    }

    @Test("a v5 HELLO pins the identity: the same account cannot come back with v4 or without the channel")
    func downgradeIsRefused() async throws {
        let s = try Session()
        let a = try endpoint(session: s, version: 5, keys: [Self.pinned])
        #expect(try await admitted(a))
        a.client.disconnect()
        // Same account, plain version 3: the relay closes after the HELLO, no STATUS answer ever comes.
        let again = try endpoint(session: s, version: 3, keys: [])
        #expect(!(try await admitted(again, timeout: 4)))
        // The relay said why before it closed: reason 2 (a plain HELLO for a pinned account), 7 days, and the state is a failure
        // with its own text, not a silent idle that would reconnect in a loop.
        #expect(try await eventually("refusal notice") { again.client.pqRefusal != nil })
        #expect(again.client.pqRefusal?.reason == 2)
        #expect(again.client.pqRefusal?.days == 7)
        let refusedState = try await eventually("failed with the refusal text") { again.client.state == .failed(RelayClient.refusedStateText(reason: 2)) }
        #expect(refusedState, "state is \(again.client.state)")
        again.client.disconnect()
        // Same account, channel but version 4 (no Q_id offered): refused as well.
        let v4 = try endpoint(session: s, version: 4, keys: [Self.pinned], pq: false)
        #expect(!(try await admitted(v4, timeout: 4)))
        v4.client.disconnect()
        // The honest v5 client still gets in.
        let ok = try endpoint(session: s, version: 5, keys: [Self.pinned])
        #expect(try await admitted(ok))
        ok.client.disconnect()
    }
}
