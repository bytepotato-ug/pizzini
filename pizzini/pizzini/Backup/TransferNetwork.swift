import Foundation
import Network

/// Network.framework glue of the device transfer: a Bonjour service on the new
/// phone, a browser on the old phone, both restricted to the local network
/// (peer-to-peer Wi-Fi allowed, cellular prohibited). The listener only exists
/// while the transfer screen is open (`stop()` is called when it closes).
nonisolated enum TransferNetwork {
    /// - Parameter loopbackOnly: tests only; pins the connection to the loopback interface.
    static func parameters(loopbackOnly: Bool = false) -> NWParameters {
        let p = NWParameters.tcp
        if loopbackOnly {
            p.requiredInterfaceType = .loopback
        } else {
            p.includePeerToPeer = true
            p.prohibitedInterfaceTypes = [.cellular]
            // `acceptLocalOnly` is deliberately NOT set: measured on the simulator it
            // drops loopback connections silently, and it cannot be verified on a
            // real peer-to-peer link from here. The guarantee comes from the Bonjour
            // service (visible only on the local link), the cellular prohibition and
            // `isLocal`, which rejects any peer whose address is not local.
        }
        return p
    }

    /// True for loopback, link-local and private addresses: the only peers a
    /// transfer accepts. A Bonjour service is local by construction; this is the
    /// belt to that braces, and it keeps an internet path out of the picture.
    static func isLocal(_ endpoint: NWEndpoint?) -> Bool {
        guard case .hostPort(let host, _)? = endpoint else { return false }
        switch host {
        case .ipv4(let a):
            let b = Array(a.rawValue)
            guard b.count == 4 else { return false }
            return b[0] == 10 || b[0] == 127 || (b[0] == 169 && b[1] == 254)
                || (b[0] == 172 && (16...31).contains(b[1])) || (b[0] == 192 && b[1] == 168)
        case .ipv6(let a):
            let b = Array(a.rawValue)
            guard b.count == 16 else { return false }
            let loopback = b.dropLast().allSatisfy { $0 == 0 } && b[15] == 1
            return loopback || (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) || (b[0] & 0xFE) == 0xFC
        case .name(let n, _):
            return n == "localhost" || n.hasSuffix(".local")
        @unknown default:
            return false
        }
    }

    /// Whether a connection that just became ready may carry a transfer.
    ///
    /// - Never over cellular, and never over a path that includes a tunnel
    ///   (`.other`: a VPN's utun interface). The private address ranges `isLocal`
    ///   accepts are also what a VPN hands out, so the address alone proves
    ///   nothing; the interface does.
    /// - The path must run over Wi-Fi (including peer-to-peer) or wired Ethernet
    ///   (loopback in tests).
    /// - A resolved peer address must be local. A Bonjour endpoint whose address
    ///   is not resolved yet is accepted on the interface rule alone; the
    ///   Noise handshake with the code from the QR is what authenticates the peer.
    static func acceptsPath(
        remote: NWEndpoint?, connectionEndpoint: NWEndpoint?,
        usesCellular: Bool, usesOther: Bool, usesLocalLink: Bool,
    ) -> Bool {
        if usesCellular || usesOther || !usesLocalLink { return false }
        if let remote { return isLocal(remote) }
        if case .service? = connectionEndpoint { return true }
        return false
    }

    // MARK: Listener (new phone)

    /// What the flow needs from a listener, so that a test can stand in for the network.
    nonisolated protocol Listening: AnyObject {
        func start(onState: @escaping (NWListener.State) -> Void)
        /// Idempotent. After it returns no new connection is handed out.
        func stop()
    }

    /// Advertises `serviceName` and hands every incoming connection to
    /// `onConnection`. Not started until `start()`; `stop()` is idempotent.
    final class Listener: Listening {
        private let listener: NWListener
        private let queue = DispatchQueue(label: "app.pizzini.transfer.listener")

        /// - Parameter port: nil in the app (the system picks one and Bonjour
        ///   announces it); tests pass a fixed port on the loopback interface.
        init(serviceName: String?, port: NWEndpoint.Port? = nil, loopbackOnly: Bool = false, onConnection: @escaping @Sendable (NWConnection) -> Void) throws {
            let params = TransferNetwork.parameters(loopbackOnly: loopbackOnly)
            listener = try port.map { try NWListener(using: params, on: $0) } ?? NWListener(using: params)
            if let serviceName {
                listener.service = NWListener.Service(name: serviceName, type: TransferQRPayload.serviceType)
            }
            listener.newConnectionHandler = onConnection
        }

        var port: NWEndpoint.Port? { listener.port }

        func start(onState: @escaping (NWListener.State) -> Void) {
            listener.stateUpdateHandler = onState
            listener.start(queue: queue)
        }

        func stop() {
            listener.newConnectionHandler = nil
            listener.stateUpdateHandler = nil
            listener.cancel()
        }
    }

    // MARK: Browser (old phone)

    /// Find the service named in the QR and open a connection to it. `tried` remembers which advertised names earlier attempts
    /// of the same transfer already used, so that a retry moves on to another candidate (see `pickCandidate`).
    static func connect(
        serviceName: String, timeout: TimeInterval = 45, tried: UsedCandidates = UsedCandidates(),
    ) async throws -> NWTransferTransport {
        let queue = DispatchQueue(label: "app.pizzini.transfer.browser")
        let browser = NWBrowser(for: .bonjour(type: TransferQRPayload.serviceType, domain: nil), using: parameters())
        let endpoint: NWEndpoint = try await withCheckedThrowingContinuation { cont in
            let box = OnceBox(cont)
            let seen = BrowseState()
            func evaluate() {
                guard let pick = pickCandidate(
                    names: Array(seen.endpoints.keys), serviceName: serviceName, tried: tried.names, exactGraceOver: seen.graceOver,
                ), let endpoint = seen.endpoints[pick] else { return }
                tried.insert(pick)
                box.resume(returning: endpoint)
            }
            browser.browseResultsChangedHandler = { results, _ in
                var found: [String: NWEndpoint] = [:]
                for r in results {
                    if case .service(let name, _, _, _) = r.endpoint { found[name] = r.endpoint }
                }
                seen.endpoints = found
                evaluate()
            }
            browser.stateUpdateHandler = { state in
                if case .failed = state { box.resume(throwing: TransferError.connectionClosed) }
                if case .waiting = state { /* keep waiting: the permission prompt may be open */ }
            }
            // Only after the exact name had a head start does a renamed duplicate ("<name> (2)") qualify.
            queue.asyncAfter(deadline: .now() + exactNameHeadStart) { seen.graceOver = true; evaluate() }
            queue.asyncAfter(deadline: .now() + timeout) { box.resume(throwing: TransferError.timedOut) }
            browser.start(queue: queue)
        }
        browser.cancel()
        let connection = NWConnection(to: endpoint, using: parameters())
        let transport = NWTransferTransport(connection: connection)
        try await transport.start(timeout: timeout)
        return transport
    }

    /// How long the service with exactly the name from the QR code has to show up before a renamed duplicate is considered.
    static let exactNameHeadStart: TimeInterval = 2

    /// Which of the advertised service names to connect to next. The system renames a second service of the same name to
    /// "<name> (2)", so the QR code's name can match several results (a stranger registering it, or a stale record).
    /// - The exact name comes first, as long as no attempt used it yet.
    /// - A renamed duplicate only once the exact name had its head start (`graceOver`) or was already tried.
    /// - A name that earlier attempts used comes last: only when nothing untried is left and the head start is over, so a
    ///   hiccup with a single service can still be retried.
    static func pickCandidate(names: [String], serviceName: String, tried: Set<String>, exactGraceOver: Bool) -> String? {
        let exactPresent = names.contains(serviceName)
        let variants = names.filter { isRenamedDuplicate($0, of: serviceName) }.sorted()
        if exactPresent, !tried.contains(serviceName) { return serviceName }
        if exactGraceOver || tried.contains(serviceName), let fresh = variants.first(where: { !tried.contains($0) }) { return fresh }
        guard exactGraceOver else { return nil }
        return exactPresent ? serviceName : variants.first
    }

    /// "<name> (n)" with a decimal n, the form the system gives a service whose name is taken.
    static func isRenamedDuplicate(_ candidate: String, of serviceName: String) -> Bool {
        let prefix = serviceName + " ("
        guard candidate.hasPrefix(prefix), candidate.hasSuffix(")") else { return false }
        let digits = candidate.dropFirst(prefix.count).dropLast()
        return !digits.isEmpty && digits.allSatisfy { $0.isASCII && $0.isNumber }
    }

    /// Service names that attempts of one transfer already connected to.
    final class UsedCandidates: @unchecked Sendable {
        private let lock = NSLock()
        private var used: Set<String> = []
        var names: Set<String> { lock.lock(); defer { lock.unlock() }; return used }
        func insert(_ name: String) { lock.lock(); used.insert(name); lock.unlock() }
    }

    /// Browser state; only touched on the browser's serial queue.
    private final class BrowseState: @unchecked Sendable {
        var endpoints: [String: NWEndpoint] = [:]
        var graceOver = false
    }

    /// Resume a checked continuation exactly once.
    final class OnceBox<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var cont: CheckedContinuation<T, Error>?
        init(_ cont: CheckedContinuation<T, Error>) { self.cont = cont }
        func resume(returning value: T) { take()?.resume(returning: value) }
        func resume(throwing error: Error) { take()?.resume(throwing: error) }
        private func take() -> CheckedContinuation<T, Error>? {
            lock.lock(); defer { lock.unlock() }
            let c = cont; cont = nil; return c
        }
    }
}

/// `TransferTransport` over an `NWConnection`.
nonisolated final class NWTransferTransport: TransferTransport, @unchecked Sendable {
    let connection: NWConnection
    private let queue = DispatchQueue(label: "app.pizzini.transfer.connection")

    init(connection: NWConnection) { self.connection = connection }

    func prepare(timeout: TimeInterval) async throws { try await start(timeout: timeout) }

    /// The remote address as the connection reports it: the endpoint of an accepted connection, else the path once ready.
    var sourceLabel: String? {
        TransferSource.label(endpoint: connection.endpoint) ?? TransferSource.label(endpoint: connection.currentPath?.remoteEndpoint)
    }

    /// Wait until the connection is ready and on the local network.
    func start(timeout: TimeInterval = 45) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let box = TransferNetwork.OnceBox(cont)
            connection.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready:
                    let path = self?.connection.currentPath
                    let ok = TransferNetwork.acceptsPath(
                        remote: path?.remoteEndpoint,
                        connectionEndpoint: self?.connection.endpoint,
                        usesCellular: path?.usesInterfaceType(.cellular) ?? true,
                        usesOther: path?.usesInterfaceType(.other) ?? true,
                        usesLocalLink: (path?.usesInterfaceType(.wifi) ?? false)
                            || (path?.usesInterfaceType(.wiredEthernet) ?? false)
                            || (path?.usesInterfaceType(.loopback) ?? false),
                    )
                    if ok { box.resume(returning: ()) } else { box.resume(throwing: TransferError.notOnLocalNetwork) }
                case .failed, .cancelled:
                    box.resume(throwing: TransferError.connectionClosed)
                default: break
                }
            }
            queue.asyncAfter(deadline: .now() + timeout) { box.resume(throwing: TransferError.timedOut) }
            connection.start(queue: queue)
        }
    }

    func send(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if let error { cont.resume(throwing: error) } else { cont.resume() }
            })
        }
    }

    func receive(exactly count: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data, Error>) in
            connection.receive(minimumIncompleteLength: count, maximumLength: count) { data, _, _, error in
                if let error { cont.resume(throwing: error); return }
                guard let data, data.count == count else { cont.resume(throwing: TransferError.connectionClosed); return }
                cont.resume(returning: data)
            }
        }
    }

    func close() {
        connection.stateUpdateHandler = nil
        connection.cancel()
    }
}
