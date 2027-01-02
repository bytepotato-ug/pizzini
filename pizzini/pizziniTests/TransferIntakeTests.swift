import CryptoKit
import Foundation
import Network
import Testing
@testable import pizzini

/// A connection that gives the new phone nothing to read: it waits until data is fed or it is closed.
private final class ScriptedTransport: TransferTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var buffer = Data()
    private var waiters: [(count: Int, cont: CheckedContinuation<Data, Error>)] = []
    private var closed = false
    private let label: String?
    var sourceLabel: String? { label }

    /// `closedAtOnce`: the peer hung up before sending anything.
    init(source: String?, closedAtOnce: Bool = false) { label = source; closed = closedAtOnce }

    var isClosed: Bool { lock.lock(); defer { lock.unlock() }; return closed }

    func feed(_ data: Data) {
        lock.lock()
        buffer.append(data)
        var ready: [(CheckedContinuation<Data, Error>, Data)] = []
        while let w = waiters.first, buffer.count >= w.count {
            waiters.removeFirst()
            ready.append((w.cont, buffer.prefix(w.count)))
            buffer.removeFirst(w.count)
        }
        lock.unlock()
        for (c, d) in ready { c.resume(returning: d) }
    }

    func send(_ data: Data) async throws {}

    func receive(exactly count: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { cont in
            lock.lock()
            if buffer.count >= count {
                let d = buffer.prefix(count)
                buffer.removeFirst(count)
                lock.unlock()
                cont.resume(returning: Data(d))
            } else if closed {
                lock.unlock()
                cont.resume(throwing: TransferError.connectionClosed)
            } else {
                waiters.append((count, cont))
                lock.unlock()
            }
        }
    }

    func close() {
        lock.lock()
        closed = true
        let w = waiters; waiters = []
        lock.unlock()
        for x in w { x.cont.resume(throwing: TransferError.connectionClosed) }
    }
}

/// Gives a transport (here one end of a pipe) the address of a source.
private final class SourcedTransport: TransferTransport, @unchecked Sendable {
    let inner: TransferTransport
    let label: String?
    init(_ inner: TransferTransport, source: String?) { self.inner = inner; label = source }
    var sourceLabel: String? { label }
    func send(_ data: Data) async throws { try await inner.send(data) }
    func receive(exactly count: Int) async throws -> Data { try await inner.receive(exactly: count) }
    func close() { inner.close() }
}

private final class FakeListener: TransferNetwork.Listening, @unchecked Sendable {
    private let lock = NSLock()
    private var stops = 0
    func start(onState: @escaping (NWListener.State) -> Void) {}
    func stop() { lock.lock(); stops += 1; lock.unlock() }
    var isStopped: Bool { lock.lock(); defer { lock.unlock() }; return stops > 0 }
}

/// The new phone's intake: QR lifetime, handshake places, first-byte deadline, failures per source, and the listener's end.
@MainActor
@Suite("Device transfer intake on the new phone", .serialized)
struct TransferIntakeTests {
    private final class Rig {
        var clock = Date(timeIntervalSince1970: 1_000_000)
        var listeners: [(service: String, listener: FakeListener)] = []
        var held = 0
        var released = 0

        func environment(
            qrLifetime: TimeInterval = 300, handshake: TimeInterval = 10, firstByte: TimeInterval = 3, lateWindow: TimeInterval = 600,
        ) -> TransferReceiveFlow.Environment {
            var e = TransferReceiveFlow.Environment()
            e.now = { [rig = self] in rig.clock }
            e.qrLifetime = qrLifetime
            e.handshakeTimeout = handshake
            e.firstByteTimeout = firstByte
            e.lateWindow = lateWindow
            e.makeListener = { [rig = self] name, _ in
                let l = FakeListener()
                rig.listeners.append((name, l))
                return l
            }
            e.holdRelays = { [rig = self] in rig.held += 1 }
            e.releaseRelays = { [rig = self] in rig.released += 1 }
            return e
        }
    }

    private func eventually(_ seconds: TimeInterval = 60, _ condition: () -> Bool) async -> Bool {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end {
            if condition() { return true }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        return condition()
    }

    private func payload(of flow: TransferReceiveFlow) throws -> TransferQRPayload {
        try TransferQRPayload.parse(try #require(flow.qrText))
    }

    // MARK: source labels

    @Test("source labels: IPv4 whole, IPv6 the first 64 bits, mapped IPv4 as IPv4")
    func sourceLabels() {
        #expect(TransferSource.label(raw: "10.0.0.7") == "10.0.0.7")
        #expect(TransferSource.label(raw: "192.168.178.22") == "192.168.178.22")
        #expect(TransferSource.label(raw: "fe80::1234:5678:9abc:def0") == "fe80:0:0:0")
        #expect(TransferSource.label(raw: "fe80::1%en0") == "fe80:0:0:0")
        #expect(TransferSource.label(raw: "[2001:db8:1:2:aaaa:bbbb:cccc:dddd]") == "2001:db8:1:2")
        #expect(TransferSource.label(raw: "::ffff:10.0.0.7") == "10.0.0.7")
        #expect(TransferSource.label(raw: "fd00:0:0:5::9") == "fd00:0:0:5")
        #expect(TransferSource.label(raw: "not an address") == nil)
        #expect(TransferSource.label(raw: "") == nil)
        #expect(TransferSource.label(raw: "2001:db8:1:2::1") == TransferSource.label(raw: "2001:db8:1:2:ffff:ffff:ffff:ffff"))
        #expect(TransferSource.label(raw: "2001:db8:1:2::1") != TransferSource.label(raw: "2001:db8:1:3::1"))
    }

    @Test("source label of an endpoint: the address of a host and port, nothing for a service name")
    func endpointLabels() {
        #expect(TransferSource.label(endpoint: .hostPort(host: NWEndpoint.Host("10.0.0.7"), port: 5)) == "10.0.0.7")
        #expect(TransferSource.label(endpoint: .hostPort(host: NWEndpoint.Host("fe80::1"), port: 5)) == "fe80:0:0:0")
        #expect(TransferSource.label(endpoint: .service(name: "x", type: "_t._tcp", domain: "local", interface: nil)) == nil)
        #expect(TransferSource.label(endpoint: nil) == nil)
    }

    // MARK: counter

    @Test("the total limit is 30 and one source is shut out after 3 failures")
    func counter() {
        #expect(FailedAttemptCounter.defaultLimit == 30)
        var c = FailedAttemptCounter()
        for _ in 0..<2 { let stop = c.recordFailure(source: "10.0.0.7"); #expect(!stop) }
        #expect(!c.isBlocked(source: "10.0.0.7"))
        let third = c.recordFailure(source: "10.0.0.7")
        #expect(!third)
        #expect(c.isBlocked(source: "10.0.0.7"))
        #expect(!c.isBlocked(source: "10.0.0.8"))
        #expect(!c.isBlocked(source: nil))
        // Without an address only the total counts.
        var d = FailedAttemptCounter()
        for _ in 0..<29 { let stop = d.recordFailure(); #expect(!stop) }
        let last = d.recordFailure()
        #expect(last)
        #expect(!d.isBlocked(source: nil))
    }

    // MARK: QR lifetime

    @Test("the QR code is renewed after 300 s, not before: new key, code and service, old listener stopped")
    func qrRenewal() throws {
        let rig = Rig()
        let flow = TransferReceiveFlow(environment: rig.environment())
        flow.start()
        defer { flow.cancel() }
        #expect(flow.phase == .waiting)
        let first = try payload(of: flow)
        let firstText = flow.qrText

        rig.clock = rig.clock.addingTimeInterval(299)
        flow.renewQRIfDue()
        #expect(flow.qrText == firstText)
        #expect(rig.listeners.count == 1)

        rig.clock = rig.clock.addingTimeInterval(1)
        flow.renewQRIfDue()
        let second = try payload(of: flow)
        #expect(flow.qrText != firstText)
        #expect(second.serviceName != first.serviceName)
        #expect(second.code != first.code)
        #expect(second.publicKey != first.publicKey)
        #expect(rig.listeners.count == 2)
        #expect(rig.listeners[0].listener.isStopped)
        #expect(!rig.listeners[1].listener.isStopped)
        #expect(rig.listeners[1].service == second.serviceName)
        #expect(flow.phase == .waiting)

        // The new code is worth 300 s again.
        rig.clock = rig.clock.addingTimeInterval(299)
        flow.renewQRIfDue()
        #expect(rig.listeners.count == 2)
    }

    @Test("a handshake that is under way holds the renewal back until it ends")
    func renewalWaitsForHandshake() async throws {
        let rig = Rig()
        let flow = TransferReceiveFlow(environment: rig.environment(firstByte: 0.3))
        flow.start()
        defer { flow.cancel() }
        let silent = ScriptedTransport(source: "10.0.0.7")
        flow.admit(silent)
        rig.clock = rig.clock.addingTimeInterval(301)
        flow.renewQRIfDue()
        #expect(rig.listeners.count == 1, "no renewal while a handshake runs")
        #expect(await eventually { silent.isClosed && flow.handshakesRunning == 0 })
        #expect(rig.listeners.count == 2, "renewed when the handshake ended")
        #expect(rig.listeners[0].listener.isStopped)
    }

    @Test("a committed phone keeps its material: no renewal in the late window")
    func noRenewalAfterCommit() throws {
        let rig = Rig()
        let flow = TransferReceiveFlow(environment: rig.environment())
        flow.start()
        defer { flow.stop() }
        let before = flow.qrText
        flow.enterCommittedUnconfirmed()
        rig.clock = rig.clock.addingTimeInterval(3_000)
        flow.renewQRIfDue()
        #expect(flow.phase == .committedUnconfirmed)
        #expect(flow.qrText == nil)
        #expect(before != nil)
        // One listener for the first QR code (stopped), one for the late window on the same service.
        #expect(rig.listeners.count == 2)
        #expect(rig.listeners[0].service == rig.listeners[1].service)
    }

    // MARK: places, first byte, sources

    @Test("a connection that sends nothing is closed after the first-byte deadline and counted against its source")
    func silentConnection() async throws {
        let rig = Rig()
        let flow = TransferReceiveFlow(environment: rig.environment(handshake: 120, firstByte: 0.25))
        flow.start()
        defer { flow.cancel() }
        let started = Date()
        let silent = ScriptedTransport(source: "10.0.0.7")
        flow.admit(silent)
        #expect(!silent.isClosed)
        #expect(await eventually { silent.isClosed })
        let waited = Date().timeIntervalSince(started)
        #expect(waited >= 0.2 && waited < 100, "closed by the first-byte deadline, long before the whole-handshake one")
        #expect(await eventually { flow.handshakesRunning == 0 })
        #expect(flow.attempts.failures == 1)
        #expect(flow.phase == .waiting)
    }

    @Test("the whole handshake deadline also ends a connection that stalls after its first bytes")
    func stalledHandshake() async throws {
        let rig = Rig()
        let flow = TransferReceiveFlow(environment: rig.environment(handshake: 0.4, firstByte: 100))
        flow.start()
        defer { flow.cancel() }
        let slow = ScriptedTransport(source: "10.0.0.7")
        flow.admit(slow)
        // The length prefix arrives, the message never does.
        slow.feed(Data([0x00, 0x30]))
        let started = Date()
        #expect(await eventually(60) { slow.isClosed })
        #expect(Date().timeIntervalSince(started) >= 0.3)
        #expect(await eventually { flow.handshakesRunning == 0 })
        #expect(flow.attempts.failures == 1)
    }

    @Test("three failures from one source shut it out; another source is still served")
    func sourceLock() async throws {
        let rig = Rig()
        let flow = TransferReceiveFlow(environment: rig.environment())
        flow.start()
        defer { flow.cancel() }
        for _ in 0..<3 {
            let junk = ScriptedTransport(source: "10.0.0.7", closedAtOnce: true)
            flow.admit(junk)
            #expect(await eventually { flow.handshakesRunning == 0 })
        }
        #expect(flow.attempts.failures == 3)
        let blocked = ScriptedTransport(source: "10.0.0.7")
        flow.admit(blocked)
        #expect(blocked.isClosed, "closed at once, without a handshake")
        #expect(flow.handshakesRunning == 0)
        let other = ScriptedTransport(source: "10.0.0.8")
        flow.admit(other)
        #expect(!other.isClosed)
        #expect(flow.handshakesRunning == 1)
        // A source without an address is never locked out by a name it does not have.
        let nameless = ScriptedTransport(source: nil)
        flow.admit(nameless)
        #expect(!nameless.isClosed)
        #expect(flow.phase == .waiting)
    }

    @Test("a fourth simultaneous connection is turned away, the first three keep their places")
    func threePlaces() {
        let rig = Rig()
        let flow = TransferReceiveFlow(environment: rig.environment())
        flow.start()
        defer { flow.cancel() }
        let held = (1...3).map { ScriptedTransport(source: "10.0.0.\($0)") }
        for t in held { flow.admit(t) }
        let fourth = ScriptedTransport(source: "10.0.0.4")
        flow.admit(fourth)
        #expect(fourth.isClosed)
        #expect(held.allSatisfy { !$0.isClosed })
        #expect(flow.handshakesRunning == 3)
    }

    @Test("30 failures from different sources end the transfer, and the listener is gone")
    func totalLimit() async throws {
        let rig = Rig()
        let flow = TransferReceiveFlow(environment: rig.environment())
        flow.start()
        defer { flow.cancel() }
        for i in 0..<30 {
            guard flow.phase == .waiting else { break }
            flow.admit(ScriptedTransport(source: "10.1.0.\(i)", closedAtOnce: true))
            #expect(await eventually { flow.handshakesRunning == 0 })
        }
        #expect(flow.phase == .failed(.tooManyAttempts))
        #expect(flow.qrText == nil)
        #expect(rig.listeners.allSatisfy { $0.listener.isStopped })
        #expect(rig.released == 1)
    }

    @Test("the first handshake to succeed wins; the other open ones are closed and do not count")
    func firstWins() async throws {
        let rig = Rig()
        let flow = TransferReceiveFlow(environment: rig.environment())
        flow.start()
        defer { flow.cancel() }
        let p = try payload(of: flow)
        let silentA = ScriptedTransport(source: "10.0.0.1")
        let silentC = ScriptedTransport(source: "10.0.0.3")
        let (oldEnd, newEnd) = PipeTransport.pair()
        flow.admit(silentA)
        flow.admit(SourcedTransport(newEnd, source: "10.0.0.2"))
        flow.admit(silentC)
        #expect(flow.handshakesRunning == 3)
        let old = try await TransferSecureChannel.initiate(over: oldEnd, responderStatic: p.publicKey, code: p.code, serviceName: p.serviceName)
        #expect(await eventually { if case .checking = flow.phase { true } else { false } })
        #expect(await eventually { silentA.isClosed && silentC.isClosed })
        #expect(flow.handshakesRunning == 0)
        #expect(flow.attempts.failures == 0, "connections closed because another one won are not an attack")
        #expect(rig.listeners[0].listener.isStopped, "nobody else may connect any more")
        // The check numbers agree on both phones.
        if case .checking(let number) = flow.phase { #expect(number == old.checkNumber) }
        // A later connection is closed unanswered.
        let late = ScriptedTransport(source: "10.0.0.9")
        flow.admit(late)
        #expect(late.isClosed)
    }

    // MARK: the listener's end

    @Test("the listener is torn down on cancel, on renewal, on failure and when the late window runs out")
    func listenerTeardown() async throws {
        // Cancel.
        do {
            let rig = Rig()
            let flow = TransferReceiveFlow(environment: rig.environment())
            flow.start()
            let silent = ScriptedTransport(source: "10.0.0.7")
            flow.admit(silent)
            flow.cancel()
            #expect(rig.listeners.allSatisfy { $0.listener.isStopped })
            #expect(silent.isClosed, "a handshake that is still running is hung up")
            #expect(flow.phase == .idle)
            #expect(rig.held == 1 && rig.released == 1)
        }
        // Late window: the second listener lives for the window only.
        do {
            let rig = Rig()
            let flow = TransferReceiveFlow(environment: rig.environment(lateWindow: 0.2))
            flow.start()
            flow.enterCommittedUnconfirmed()
            #expect(rig.listeners.count == 2)
            #expect(rig.listeners[0].listener.isStopped)
            #expect(!rig.listeners[1].listener.isStopped)
            #expect(await eventually { rig.listeners[1].listener.isStopped })
            #expect(flow.phase == .committedUnconfirmed, "the screen keeps telling the user, only the window closed")
        }
    }

    @Test("starting twice does not open a second listener")
    func startTwice() {
        let rig = Rig()
        let flow = TransferReceiveFlow(environment: rig.environment())
        flow.start()
        flow.start()   // ignored: already waiting
        defer { flow.cancel() }
        #expect(rig.listeners.count == 1)
        #expect(rig.held == 1)
    }
}
