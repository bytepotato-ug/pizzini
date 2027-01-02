import Foundation
import Network
import PizziniCryptoCore
import Testing
@testable import pizzini

/// A loopback relay that counts STATUS requests and answers them only when the test says so.
private final class HeldStatusRelay: @unchecked Sendable {
    private let lock = NSLock()
    private var buffer = Data()
    private var requests = 0
    private var connection: NWConnection?
    private let listener: NWListener
    private let queue = DispatchQueue(label: "test.held-status-relay")

    var port: UInt16 { listener.port?.rawValue ?? 0 }
    var statusRequests: Int { lock.withLock { requests } }

    init() throws {
        let params = NWParameters.tcp
        params.requiredInterfaceType = .loopback
        listener = try NWListener(using: params, on: .any)
        listener.newConnectionHandler = { [weak self] conn in
            guard let self else { return }
            self.lock.withLock { self.connection = conn }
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
            if let data { self.count(data) }
            if !isComplete, error == nil { self.read(conn) }
        }
    }

    private func count(_ data: Data) {
        lock.withLock {
            buffer.append(data)
            while buffer.count >= 4 {
                let length = buffer.prefix(4).reduce(0) { $0 << 8 | Int($1) }
                guard buffer.count >= 4 + length else { return }
                if buffer.dropFirst(4).prefix(length) == RelayWire.statusRequest() { requests += 1 }
                buffer = Data(buffer.dropFirst(4 + length))
            }
        }
    }

    /// One STATUS_RESPONSE (type 9). The client counts the answer by its type.
    func answer() {
        lock.withLock { connection }?.send(content: RelayWire.framed(Data([9])), completion: .contentProcessed { _ in })
    }

    func stop() { listener.cancel() }
}

@MainActor
@Suite("Relays are dialled again only after they handled what was sent", .serialized)
struct RelayRedialWaitTests {
    /// Counts only the time this loop was scheduled: other suites can hold the main actor for long.
    private func wait(_ condition: () -> Bool) async throws {
        var budget: TimeInterval = 10
        var last = Date()
        while !condition(), budget > 0 {
            try await Task.sleep(nanoseconds: 20_000_000)
            let now = Date()
            budget -= min(now.timeIntervalSince(last), 0.5)
            last = now
        }
        try #require(condition())
    }

    /// Time for an answer to arrive and be acted on, before checking that nothing happened.
    private func settle() async throws { try await Task.sleep(nanoseconds: 400_000_000) }

    private final class Counter { var restarts = 0 }

    private func connectedStore(_ relay: HeldStatusRelay, store existing: ChatStore? = nil) async throws -> (ChatStore, RelayClient, Counter) {
        let store = existing ?? ChatStore()
        let client = RelayClient(
            myIdentity: Data(repeating: 7, count: 33),
            myDeliveryTokenVerifyKey: Data(repeating: 8, count: 32),
            signer: { _ in Data(repeating: 1, count: 64) },
        )
        client.connectLoopbackForTesting(port: relay.port)
        try await wait { client.state == .connected }
        let counter = Counter()
        store.relays = [client]
        store.listOffers.restartRelays = { _ in counter.restarts += 1 }
        // Far beyond the run time: only the tests of the limit lower it.
        store.listOffers.redialLimit = 600
        return (store, client, counter)
    }

    /// A main device with a stored database and one linked device.
    private func mainDevice() throws -> ChatStore {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-redial-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0x5C, count: 32))
        let main = ChatStore()
        let session = try Session()
        if session.listPublic() == nil { #expect(session.generateListKey()) }
        main.session = session
        main.myIdentityPublicCached = try session.identityPublic()
        #expect(main.publishOwnDeviceList() == .published)
        #expect(main.publishOwnDeviceList(adding: (2, "D2", try Session().devicePublic())) == .published)
        return main
    }

    @Test("a removal dials again only after the relay answered")
    func removalWaitsForTheRelay() async throws {
        let main = try mainDevice()

        let relay = try HeldStatusRelay()
        defer { relay.stop() }
        let (store, client, counter) = try await connectedStore(relay, store: main)
        defer { client.disconnect() }

        #expect(store.removeLinkedDevice(2) == .published)
        #expect(counter.restarts == 0, "the old connection still carries the notice")
        try await wait { relay.statusRequests == 1 }
        try await settle()
        #expect(counter.restarts == 0)
        relay.answer()
        try await wait { counter.restarts == 1 }
    }

    @Test("the change to protocol version 4 waits for the relay as well")
    func protocolChange() async throws {
        let main = try mainDevice()
        let relay = try HeldStatusRelay()
        defer { relay.stop() }
        let (store, client, counter) = try await connectedStore(relay, store: main)
        defer { client.disconnect() }
        store.relayDescriptors = [RelayDescriptor(label: "Relay Test", host: "127.0.0.1", port: relay.port)]
        store.reconnectIfProtocolChanged()
        try await wait { relay.statusRequests == 1 }
        try await settle()
        #expect(counter.restarts == 0)
        relay.answer()
        try await wait { counter.restarts == 1 }
    }

    @Test("a relay that does not answer holds the redial only up to the limit")
    func silentRelay() async throws {
        let relay = try HeldStatusRelay()
        defer { relay.stop() }
        let (store, client, counter) = try await connectedStore(relay)
        defer { client.disconnect() }
        store.listOffers.redialLimit = 0.3
        store.redialRelaysAfterHandled()
        #expect(counter.restarts == 0)
        try await wait { counter.restarts == 1 }
    }

    @Test("without a connected relay it dials at once")
    func offline() {
        let store = ChatStore()
        var restarts = 0
        store.listOffers.restartRelays = { _ in restarts += 1 }
        store.redialRelaysAfterHandled()
        #expect(restarts == 1)
    }

    @Test("the answer to an earlier STATUS request does not count")
    func earlierRequest() async throws {
        let relay = try HeldStatusRelay()
        defer { relay.stop() }
        let (store, client, counter) = try await connectedStore(relay)
        defer { client.disconnect() }
        client.requestStatus()
        store.redialRelaysAfterHandled()
        try await wait { relay.statusRequests == 2 }
        relay.answer()
        try await settle()
        #expect(counter.restarts == 0)
        relay.answer()
        try await wait { counter.restarts == 1 }
    }

    @Test("two removals shortly after each other dial once, after the second was handled")
    func twoRemovals() async throws {
        let relay = try HeldStatusRelay()
        defer { relay.stop() }
        let (store, client, counter) = try await connectedStore(relay)
        defer { client.disconnect() }
        store.redialRelaysAfterHandled()
        store.redialRelaysAfterHandled()
        try await wait { relay.statusRequests == 2 }
        relay.answer()
        try await settle()
        #expect(counter.restarts == 0)
        relay.answer()
        try await wait { counter.restarts == 1 }
        try await settle()
        #expect(counter.restarts == 1)
    }

    @Test("taking the relays down during the wait ends it without dialling")
    func takenDown() async throws {
        let relay = try HeldStatusRelay()
        defer { relay.stop() }
        let (store, _, counter) = try await connectedStore(relay)
        store.redialRelaysAfterHandled()
        store.teardownRelay()
        try await settle()
        #expect(counter.restarts == 0)
        #expect(!store.listOffers.redialOwed)
    }

    @Test("in the background nothing dials; the return to the foreground catches up")
    func background() async throws {
        let relay = try HeldStatusRelay()
        defer { relay.stop() }
        let (store, client, counter) = try await connectedStore(relay)
        defer { client.disconnect() }
        store.redialRelaysAfterHandled()
        store.disconnectForBackground()
        try await wait { relay.statusRequests == 1 }
        relay.answer()
        try await wait { store.listOffers.redialWait == nil }
        #expect(counter.restarts == 0)
        #expect(store.listOffers.redialOwed)

        // The socket survived the short absence.
        store.relayState = .connected
        store.reconnectAfterBackground()
        try await wait { relay.statusRequests == 2 }
        relay.answer()
        try await wait { counter.restarts == 1 }
        store.teardownRelay()
    }
}
