import CryptoKit
import Foundation
import Network
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The Network.framework half of the device transfer, against real sockets.
/// The loopback test always runs. The Bonjour test needs working mDNS and, on a
/// device, the local network permission, so it runs only when
/// `PIZZINI_NETWORK_TESTS` is set (`TEST_RUNNER_PIZZINI_NETWORK_TESTS=1`).
@MainActor
@Suite("Device transfer over real sockets", .serialized)
struct TransferNetworkTests {
    private final class Collector: @unchecked Sendable {
        private let lock = NSLock()
        private var connection: NWConnection?
        private var waiter: CheckedContinuation<NWConnection, Never>?
        func offer(_ c: NWConnection) {
            lock.lock()
            if let w = waiter { waiter = nil; lock.unlock(); w.resume(returning: c) } else { connection = c; lock.unlock() }
        }
        func next() async -> NWConnection {
            await withCheckedContinuation { cont in
                lock.lock()
                if let c = connection { connection = nil; lock.unlock(); cont.resume(returning: c) } else { waiter = cont; lock.unlock() }
            }
        }
    }

    /// Full conversation: handshake, check number, snapshot, import, confirmation.
    private func converse(old: NWTransferTransport, new: NWTransferTransport, payload: TransferQRPayload,
                          key: Curve25519.KeyAgreement.PrivateKey, fixture f: SnapshotTests.Fixture) async throws {
        async let newChannel = TransferSecureChannel.respond(over: new, staticKey: key, code: payload.code, serviceName: payload.serviceName)
        let oldChannel = try await TransferSecureChannel.initiate(over: old, responderStatic: payload.publicKey, code: payload.code, serviceName: payload.serviceName)
        let nc = try await newChannel
        #expect(oldChannel.checkNumber == nc.checkNumber)

        let plan = try SnapshotExporter.plan(db: f.old.db, kind: .transfer, attachmentsRoot: f.oldRoot)
        let spool = try EncryptedChunkSpool()
        async let sent: Void = TransferSession.send(plan: plan, over: oldChannel, userConfirmed: { }, progress: { _ in })
        try await TransferSession.receive(over: nc, spool: spool, progress: { _ in }, importing: { }, apply: { source, summary in
            try SnapshotImporter.apply(source, verified: summary, db: f.new.db, attachmentsRoot: f.newRoot,
                                       stagingParent: f.newRoot.deletingLastPathComponent())
        })
        try await sent
        #expect(try f.new.loadDeviceStore() == (try Session.exportBlob(try #require(try f.old.loadDeviceStore()))), "the device store leaves without its device key")
        #expect(try f.new.loadContacts().count == 1)
        #expect(try SealedFile.read(url: f.newRoot.appendingPathComponent("incoming/abc123/photo.jpg"), root: f.newRoot, key: SealingTestSupport.key) == f.attachmentBytes)
    }

    @Test("snapshot transfer over a real TCP connection on the loopback interface")
    func loopback() async throws {
        let f = try SnapshotTests().makeFixture()
        let (payload, key) = TransferQRPayload.make()
        let collector = Collector()
        let listener = try TransferNetwork.Listener(serviceName: nil, loopbackOnly: true) { @Sendable c in collector.offer(c) }
        let ready: UInt16 = try await withCheckedThrowingContinuation { cont in
            let once = TransferNetwork.OnceBox(cont)
            listener.start { state in
                if case .ready = state, let p = listener.port { once.resume(returning: p.rawValue) }
                if case .failed(let e) = state { once.resume(throwing: e) }
            }
        }
        defer { listener.stop() }
        let client = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: ready)!, using: TransferNetwork.parameters(loopbackOnly: true))
        let oldT = NWTransferTransport(connection: client)
        async let oldReady: Void = oldT.start(timeout: 10)
        let accepted = await collector.next()
        let newT = NWTransferTransport(connection: accepted)
        try await newT.start(timeout: 10)
        try await oldReady
        try await converse(old: oldT, new: newT, payload: payload, key: key, fixture: f)
        oldT.close(); newT.close()
    }

    @Test("locality check accepts local addresses only")
    func locality() {
        func host(_ s: String) -> NWEndpoint { .hostPort(host: NWEndpoint.Host(s), port: 1) }
        for ok in ["127.0.0.1", "10.1.2.3", "192.168.1.9", "172.16.0.1", "172.31.255.255", "169.254.1.1", "::1", "fe80::1", "fd00::1"] {
            #expect(TransferNetwork.isLocal(host(ok)), "\(ok)")
        }
        for bad in ["8.8.8.8", "172.32.0.1", "172.15.0.1", "1.1.1.1", "2001:4860:4860::8888", "100.64.0.1"] {
            #expect(!TransferNetwork.isLocal(host(bad)), "\(bad)")
        }
        #expect(!TransferNetwork.isLocal(nil))
    }

    @Test("Bonjour: the old phone finds the new phone's service by name and transfers",
          .enabled(if: ProcessInfo.processInfo.environment["PIZZINI_NETWORK_TESTS"] != nil))
    func bonjour() async throws {
        let f = try SnapshotTests().makeFixture()
        let (payload, key) = TransferQRPayload.make()
        let collector = Collector()
        let listener = try TransferNetwork.Listener(serviceName: payload.serviceName) { collector.offer($0) }
        listener.start { _ in }
        defer { listener.stop() }
        async let oldT = TransferNetwork.connect(serviceName: payload.serviceName, timeout: 30)
        let accepted = await collector.next()
        let newT = NWTransferTransport(connection: accepted)
        try await newT.start(timeout: 20)
        let old = try await oldT
        try await converse(old: old, new: newT, payload: payload, key: key, fixture: f)
        old.close(); newT.close()
    }
}
