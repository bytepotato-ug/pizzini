import Foundation
import Network
import PizziniCryptoCore
import Testing
@testable import pizzini

/// A loopback TCP listener that records what a client wrote and when the client closed the connection, in order.
private final class RecordingRelay: @unchecked Sendable {
    private let lock = NSLock()
    private var events: [String] = []
    private var received = Data()
    private let listener: NWListener
    private let queue = DispatchQueue(label: "test.recording-relay")

    var port: UInt16 { listener.port?.rawValue ?? 0 }
    var log: [String] { lock.withLock { events } }
    var bytes: Data { lock.withLock { received } }

    init() throws {
        let params = NWParameters.tcp
        params.requiredInterfaceType = .loopback
        listener = try NWListener(using: params, on: .any)
        listener.newConnectionHandler = { [weak self] conn in
            guard let self else { return }
            conn.start(queue: self.queue)
            self.read(conn)
        }
        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
        listener.start(queue: queue)
        _ = ready.wait(timeout: .now() + 5)
    }

    private func read(_ conn: NWConnection) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.lock.withLock {
                    self.received.append(data)
                    let deregister = RelayWire.framed(RelayWire.deregisterPush())
                    if self.received.range(of: deregister) != nil, !self.events.contains("deregister") { self.events.append("deregister") }
                }
            }
            if isComplete || error != nil {
                self.lock.withLock { self.events.append("closed") }
                return
            }
            self.read(conn)
        }
    }

    func stop() { listener.cancel() }
}

@MainActor
@Suite("Emergency wipe deregisters the push token", .serialized)
struct DuressWipeDeregisterTests {
    /// Polls until `condition` holds. The main actor can be held by other suites for a minute or more when the
    /// whole suite runs (the passcode tests derive keys in a debug build), so the budget counts only the time this
    /// loop was actually scheduled: a stall of the main actor is not time the relay was given.
    private func waitScheduled(budget total: TimeInterval, _ condition: () -> Bool) async throws {
        var budget = total
        var last = Date()
        while !condition(), budget > 0 {
            try await Task.sleep(nanoseconds: 20_000_000)
            let now = Date()
            budget -= min(now.timeIntervalSince(last), 0.5)
            last = now
        }
    }

    private func connectedClient(to relay: RecordingRelay) async throws -> RelayClient {
        let client = RelayClient(
            myIdentity: Data(repeating: 7, count: 33),
            myDeliveryTokenVerifyKey: Data(repeating: 8, count: 32),
            signer: { _ in Data(repeating: 1, count: 64) },
        )
        client.connectLoopbackForTesting(port: relay.port)
        try await waitScheduled(budget: 10) { client.state == .connected }
        try #require(client.state == .connected)
        return client
    }

    @Test("DEREGISTER_PUSH reaches the relay before the connection is cut")
    func frameArrivesBeforeDisconnect() async throws {
        let relay = try RecordingRelay()
        defer { relay.stop() }
        let client = try await connectedClient(to: relay)
        client.registerPush(token: Data(repeating: 9, count: 32))

        let sent = await client.deregisterPushAndWait(timeout: 30.0)
        client.disconnect()
        #expect(sent)

        try await waitScheduled(budget: 5) { relay.log.contains("closed") }
        let log = relay.log
        #expect(log.firstIndex(of: "deregister") != nil)
        #expect(log.firstIndex(of: "deregister").map { d in log.firstIndex(of: "closed").map { d < $0 } ?? true } == true)
    }

    @Test("the wait lasts until the connection reports the frame as sent")
    func waitsForSendCompletion() async throws {
        let relay = try RecordingRelay()
        defer { relay.stop() }
        let client = try await connectedClient(to: relay)
        client.sendCompletionHoldForTesting = 0.4

        let start = Date()
        let sent = await client.deregisterPushAndWait(timeout: 15.0)
        let elapsed = Date().timeIntervalSince(start)
        client.disconnect()
        #expect(sent)
        #expect(elapsed >= 0.35)
    }

    @Test("a send that never completes ends the wait at the deadline with false")
    func deadlineEndsTheWait() async throws {
        let relay = try RecordingRelay()
        defer { relay.stop() }
        let client = try await connectedClient(to: relay)
        client.sendCompletionHoldForTesting = 30

        let start = Date()
        let sent = await client.deregisterPushAndWait(timeout: 0.3)
        let elapsed = Date().timeIntervalSince(start)
        client.disconnect()
        #expect(!sent)
        // No upper bound, a loaded runner can resume the test late; `false` already shows that the deadline ended the
        // wait, because completion after the 30 s hold would have reported true.
        #expect(elapsed >= 0.25)
    }

    @Test("duressWipeAsync releases every relay of the store before the wipe runs")
    func storeWiringReachesAllRelays() async throws {
        let first = try RecordingRelay()
        let second = try RecordingRelay()
        defer { first.stop(); second.stop() }
        let clientA = try await connectedClient(to: first)
        let clientB = try await connectedClient(to: second)
        let store = ChatStore()
        store.relays = [clientA, clientB]

        var connectedAtWipe: [Bool] = []
        await store.duressWipeAsync(timeout: 30.0, wipe: {
            connectedAtWipe = [clientA.state == .connected, clientB.state == .connected]
        })
        // The real wipe disconnects; the connections must still stand when it starts.
        #expect(connectedAtWipe == [true, true])
        clientA.disconnect()
        clientB.disconnect()

        for relay in [first, second] {
            try await waitScheduled(budget: 5) { relay.log.contains("closed") }
            let log = relay.log
            #expect(log.first == "deregister")
            #expect(log.contains("closed"))
        }
    }

    @Test("without a connection nothing is sent and the wait ends at once")
    func offlineReturnsImmediately() async {
        let client = RelayClient(
            myIdentity: Data(repeating: 7, count: 33),
            myDeliveryTokenVerifyKey: Data(repeating: 8, count: 32),
            signer: { _ in Data(repeating: 1, count: 64) },
        )
        let start = Date()
        // A long timeout makes the contract visible without a tight wall clock bound: an implementation that waited
        // for its deadline would take the whole 180 s, while a main actor held by other suites only delays the
        // resume by a fraction of that.
        let sent = await client.deregisterPushAndWait(timeout: 180.0)
        #expect(!sent)
        #expect(Date().timeIntervalSince(start) < 150)
    }

    @Test("a relay that never answers delays the wipe by about one second, and the wipe still runs after the deregister step")
    func silentRelayDoesNotBlockTheWipe() async {
        let store = ChatStore()
        var order: [String] = []
        let start = Date()
        await store.duressWipeAsync(
            timeout: 1.0,
            deregister: [
                { order.append("deregister-started"); try? await Task.sleep(nanoseconds: 3_600_000_000_000); return true },
                { order.append("deregister-fast"); return true },
            ],
            wipe: { order.append("wipe") },
        )
        let elapsed = Date().timeIntervalSince(start)
        #expect(elapsed >= 0.9 && elapsed < 20)
        #expect(order.last == "wipe")
        #expect(Set(order.dropLast()) == ["deregister-started", "deregister-fast"])
    }

    @Test("with answering relays the wipe follows without waiting for the deadline")
    func answeringRelaysAreNotWaitedOutNeedlessly() async {
        let store = ChatStore()
        var order: [String] = []
        let start = Date()
        await store.duressWipeAsync(
            timeout: 5.0,
            deregister: [{ order.append("deregister"); return true }],
            wipe: { order.append("wipe") },
        )
        #expect(Date().timeIntervalSince(start) < 4.0)
        #expect(order == ["deregister", "wipe"])
    }

    @Test("the unlock screen and the in-doubt erase use the asynchronous wipe")
    func callersUseAsyncWipe() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("pizzini")
        let lock = try String(contentsOf: root.appendingPathComponent("LockOverlayView.swift"), encoding: .utf8)
        let content = try String(contentsOf: root.appendingPathComponent("ContentView.swift"), encoding: .utf8)
        #expect(lock.contains("await store.duressWipeAsync()"))
        #expect(!lock.contains("store.duressWipe()"))
        #expect(content.contains("await store.duressWipeAsync()"))
    }
}
