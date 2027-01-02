#if !PIZZINI_C_TOR

// Embedded Tor, implemented by Arti (the Rust Tor client) inside
// `crypto-core` (feature `arti`). Same public surface as the C tor
// controller it replaces, so `RelayClient`, `ChatStore`, onboarding and
// the connection pill keep working unchanged. The C tor implementation is
// still in the tree (`TorControllerCTor.swift`) and is selected with the
// Swift condition `PIZZINI_C_TOR` for one release.
//
// Architecture:
//
//   TorController.shared                     (this file, MainActor)
//       │  pizzini_tor_start / _status / _retire_circuits / _stop
//       ▼
//   crypto-core, Rust                        (own tokio runtime, thread)
//       │  Arti TorClient
//       └─ SOCKS5 server on a Unix domain socket in the app container
//
//   RelayClient ── NWConnection(.unix(path:)) ── SOCKS5 CONNECT <onion>
//
// There is no listening TCP port. The SOCKS server refuses everything that
// is not a v3 onion address, and the Tor client has no other way out, so
// when Arti cannot bootstrap nothing is dialed (fail closed, no clearnet
// fallback).
//
// What "ready" means: `bootstrap()` returns once Arti reports it can carry
// traffic. Unlike C tor there is no separate descriptor prefetch step: the
// first SOCKS CONNECT to an onion fetches its descriptor and builds the
// introduction and rendezvous circuits itself, and its reply simply
// arrives later. `prepareHiddenService(_:)` therefore only checks the
// state and is kept for the call sites.
//
// Threading: all calls into Rust go through one serial queue, in order, so
// a `stop()` followed by `bootstrap()` can never start the next client
// while the previous one still holds the state directory lock. The
// published properties are updated on the MainActor.

import Foundation
import Network
import os
import PizziniCryptoCoreFFI

private let torLog = Logger(subsystem: "app.pizzini.tor", category: "lifecycle")

/// One snapshot from `pizzini_tor_status`.
struct ArtiStatus: Equatable, Sendable {
    var percent: Int
    var ready: Bool
    var blocked: Bool
    var label: String
}

/// Serialised access to the Rust Tor client. Synchronous, blocking
/// functions on a private queue, wrapped in async calls.
enum ArtiBridge {
    private static let queue = DispatchQueue(label: "app.pizzini.tor.arti-ffi", qos: .userInitiated)

    private static func run<T: Sendable>(_ body: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { cont in
            queue.async { cont.resume(returning: body()) }
        }
    }

    /// `PIZZINI_OK` (0) on success, otherwise the FFI error code.
    static func start(state: String, cache: String, socket: String) async -> Int32 {
        await run {
            let s = Array(state.utf8), c = Array(cache.utf8), p = Array(socket.utf8)
            return s.withUnsafeBufferPointer { sp in
                c.withUnsafeBufferPointer { cp in
                    p.withUnsafeBufferPointer { pp in
                        pizzini_tor_start(sp.baseAddress, UInt(sp.count), cp.baseAddress, UInt(cp.count), pp.baseAddress, UInt(pp.count))
                    }
                }
            }
        }
    }

    static func status() async -> ArtiStatus? {
        await run { readStatus() }
    }

    static func readStatus() -> ArtiStatus? {
        var percent: UInt8 = 0
        var ready = false
        var blocked = false
        var label = [UInt8](repeating: 0, count: 32)
        var labelLen: UInt = 0
        let rc = label.withUnsafeMutableBufferPointer { buf in
            pizzini_tor_status(&percent, &ready, &blocked, buf.baseAddress, UInt(buf.count), &labelLen)
        }
        guard rc == 0 else { return nil }
        let text = String(decoding: label.prefix(Int(min(labelLen, 32))), as: UTF8.self)
        return ArtiStatus(percent: Int(percent), ready: ready, blocked: blocked, label: text)
    }

    static func retireCircuits() async -> Int32 {
        await run { pizzini_tor_retire_circuits() }
    }

    /// Queues a stop behind whatever is already queued and returns at once.
    static func stopDetached() {
        queue.async { _ = pizzini_tor_stop() }
    }

    static func stop() async {
        _ = await run { pizzini_tor_stop() }
    }

    /// Stops the client and returns only when it is stopped (the stop runs
    /// behind everything already queued, on the same queue). The duress
    /// wipe needs this: the state directory may only be deleted after the
    /// client released it, and a detached stop returns before that.
    static func stopAndWait() {
        queue.sync { _ = pizzini_tor_stop() }
    }
}

@MainActor
public final class TorController: ObservableObject {
    /// Process-wide singleton: one Tor client per process.
    public static let shared = TorController()

    /// 0 to 100, from Arti's bootstrap status. Observable from SwiftUI;
    /// `ChatStore.relayState` drives "Connecting to Tor… N%" from it.
    @Published public private(set) var bootstrapProgress: Int = 0

    /// True once Arti reported it can carry traffic. Stays true until
    /// `stop()`; `RelayClient` gates dialing on it.
    @Published public private(set) var isReady: Bool = false

    /// User-facing label of the current bootstrap phase (same strings the
    /// C tor controller produced, see `userFacingPhase(forTag:)`). Sticky:
    /// phases without copy keep the previous label.
    @Published public private(set) var bootstrapPhaseLabel: String = ""

    /// Always false with Arti: the client runs in-process and can be
    /// stopped and started again, so there is no "restart the app" state.
    /// Kept so the UI contract does not change.
    @Published public private(set) var requiresAppRestart: Bool = false

    /// The Arti build has no TCP SOCKS listener.
    public var tcpSocksPort: UInt16? { nil }

    // ─── Internal state ───────────────────────────────────────────────

    /// If bootstrap progress has not advanced for this long, the network
    /// is considered broken and bootstrap fails (same value as C tor).
    nonisolated private static let bootstrapStallTimeout: TimeInterval = 60
    nonisolated private static let pollInterval: UInt64 = 100_000_000

    private var pendingBootstrap: Task<TorSocksEndpoint, Error>?
    private var endpoint: TorSocksEndpoint?
    private var onionsToPrime: [String] = []

    nonisolated(unsafe) private static var pathMonitor: NWPathMonitor?
    nonisolated private static let pathMonitorQueue = DispatchQueue(label: "app.pizzini.tor.path")
    private var lastPathFingerprint: String?

    private init() {}

    // ─── Public surface ───────────────────────────────────────────────

    /// Starts Arti (if needed), waits until it can carry traffic and
    /// returns the SOCKS endpoint to dial. Idempotent; concurrent callers
    /// share one bootstrap.
    public func bootstrap() async throws -> TorSocksEndpoint {
        // A test run never starts Tor; see `TestRunGuard`.
        if TestRunGuard.blocksNetwork { throw TorControllerError.blockedInTestRun }
        if isReady, let endpoint {
            return endpoint
        }
        if let pending = pendingBootstrap {
            return try await pending.value
        }
        let task = Task<TorSocksEndpoint, Error> { [weak self] in
            guard let self else { throw TorControllerError.cancelled }
            return try await self.runBootstrap()
        }
        pendingBootstrap = task
        do {
            let ep = try await task.value
            pendingBootstrap = nil
            return ep
        } catch {
            pendingBootstrap = nil
            // Tear down so the next attempt starts a clean client instead
            // of finding a half-started one holding the state lock.
            stopInternal()
            throw error
        }
    }

    /// Onion hosts the host expects to dial soon. Arti fetches the
    /// descriptor as part of the first CONNECT, so there is nothing to
    /// prefetch; the validated list is only remembered.
    public func primeOnions(_ hosts: [String]) {
        onionsToPrime = hosts.compactMap { host -> String? in
            guard Self.isCanonicalOnionHost(host) else { return nil }
            return Self.stripOnionSuffix(host).lowercased()
        }
    }

    /// Called on the foreground path before the host redials. iOS may
    /// delete files in the temporary directory while the app is
    /// suspended; if the SOCKS socket file is gone, new connections could
    /// never succeed, so the client is stopped here and the next
    /// `bootstrap()` starts a fresh one (about a second on a warm cache).
    public func probeAndRecover() async {
        guard isReady, let endpoint else { return }
        if case .unix(let path) = endpoint, !FileManager.default.fileExists(atPath: path) {
            torLog.notice("probe: SOCKS socket file is gone, restarting Arti")
            stopInternal()
            return
        }
        if let st = await ArtiBridge.status(), !st.ready {
            // Arti lost its readiness (directory expired, network gone) and
            // is recovering on its own; callers keep their own redial
            // backoff. Nothing to force from here.
            torLog.notice("probe: Arti not ready (percent=\(st.percent) label=\(st.label, privacy: .public))")
        }
    }

    /// Stops Arti and removes the socket. Idempotent. The next
    /// `bootstrap()` starts again from the on-disk state.
    public func stop() {
        pendingBootstrap?.cancel()
        pendingBootstrap = nil
        stopInternal()
    }

    /// Duress wipe: stops Arti, waits until it released its directories and
    /// deletes them (`arti/state`, `arti/cache`, the socket directory and
    /// the leftovers of a C tor build). Synchronous. True when everything
    /// is confirmed gone. The next `bootstrap()` starts from nothing, like
    /// on a fresh install.
    public func eraseOnDiskStateForWipe() -> Bool {
        pendingBootstrap?.cancel()
        pendingBootstrap = nil
        isReady = false
        bootstrapProgress = 0
        endpoint = nil
        ArtiBridge.stopAndWait()
        return Self.removeOnDiskStateOfThisContainer()
    }

    /// Kept for the call sites. Arti needs no separate descriptor
    /// prefetch (see the file header); this only enforces the order
    /// `bootstrap()` then dial.
    public func prepareHiddenService(_ onionHost: String) async throws {
        guard isReady else { throw TorControllerError.notBootstrapped }
        guard Self.isCanonicalOnionHost(onionHost) else {
            throw TorControllerError.hsDescriptorUnavailable(onion: onionHost, reason: "not a v3 onion address")
        }
    }

    // ─── Internals ────────────────────────────────────────────────────

    private func stopInternal() {
        isReady = false
        bootstrapProgress = 0
        endpoint = nil
        ArtiBridge.stopDetached()
    }

    private func resolvePaths() throws -> (state: String, cache: String, socket: String) {
        let fm = FileManager.default
        let appSupport = try fm.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        var root = appSupport.appendingPathComponent("arti", isDirectory: true)
        let state = root.appendingPathComponent("state", isDirectory: true)
        let cache = root.appendingPathComponent("cache", isDirectory: true)
        for dir in [root, state, cache] {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        // Guard selection in `state` is a small fingerprint: keep it out of
        // iCloud and Finder backups (same rule as the C tor directory).
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? root.setResourceValues(values)

        guard let socket = ArtiSocketPath.choose(temporaryDirectory: NSTemporaryDirectory()) else {
            throw TorControllerError.artiStartFailed(code: -1)
        }
        return (state.path, cache.path, socket)
    }

    private func runBootstrap() async throws -> TorSocksEndpoint {
        let started = Date()
        torLog.info("bootstrap: begin (arti)")
        Self.ensurePathMonitorStarted()

        let paths = try resolvePaths()
        let rc = await ArtiBridge.start(state: paths.state, cache: paths.cache, socket: paths.socket)
        guard rc == 0 else {
            torLog.error("bootstrap: pizzini_tor_start failed rc=\(rc)")
            throw TorControllerError.artiStartFailed(code: rc)
        }
        torLog.info("bootstrap: client started after \(Self.fmtElapsed(from: started))")

        var lastProgress = -1
        var lastChange = Date()
        while true {
            if Task.isCancelled { throw TorControllerError.cancelled }
            guard let st = await ArtiBridge.status() else {
                throw TorControllerError.artiStartFailed(code: -5)
            }
            publish(st)
            if st.ready {
                let ep = TorSocksEndpoint.unix(path: paths.socket)
                endpoint = ep
                isReady = true
                torLog.info("bootstrap: ready after \(Self.fmtElapsed(from: started))")
                return ep
            }
            if st.label == "failed" {
                torLog.error("bootstrap: Arti reported a fatal bootstrap error")
                throw TorControllerError.artiBootstrapFailed
            }
            let now = Date()
            if st.percent != lastProgress {
                lastProgress = st.percent
                lastChange = now
            }
            if now.timeIntervalSince(lastChange) > Self.bootstrapStallTimeout {
                torLog.error("bootstrap: stalled at \(st.percent)% for \(Int(Self.bootstrapStallTimeout)) s")
                throw TorControllerError.bootstrapTimedOut(after: now.timeIntervalSince(started))
            }
            if now.timeIntervalSince(started) > Self.bootstrapHardDeadline {
                torLog.error("bootstrap: hard deadline reached at \(st.percent)%")
                throw TorControllerError.bootstrapTimedOut(after: now.timeIntervalSince(started))
            }
            try? await Task.sleep(nanoseconds: Self.pollInterval)
        }
    }

    private func publish(_ st: ArtiStatus) {
        if bootstrapProgress != st.percent {
            bootstrapProgress = st.percent
        }
        if let label = Self.userFacingPhase(forTag: st.label), label != bootstrapPhaseLabel {
            bootstrapPhaseLabel = label
            NotificationCenter.default.post(
                name: .pizziniTorBootstrapPhaseChanged,
                object: self,
                userInfo: ["label": label]
            )
        }
    }

    // ─── Network path changes ─────────────────────────────────────────

    nonisolated static func ensurePathMonitorStarted() {
        if pathMonitor != nil { return }
        let monitor = NWPathMonitor()
        pathMonitor = monitor
        monitor.pathUpdateHandler = { path in
            let fp = computePathFingerprint(path)
            Task { @MainActor in
                TorController.shared.handlePathChange(fingerprint: fp)
            }
        }
        monitor.start(queue: pathMonitorQueue)
    }

    /// First sample only seeds the fingerprint. A later change retires the
    /// circuits new streams would share (a fresh isolation group in Arti)
    /// and then tells the host to drop and redial, in that order, so the
    /// redial cannot ride a circuit built on the old path.
    func handlePathChange(fingerprint fp: String) {
        let previous = lastPathFingerprint
        lastPathFingerprint = fp
        guard Self.shouldRotateCircuits(previous: previous, current: fp) else { return }
        #if DEBUG
        torLog.notice("path: changed \(previous ?? "<nil>", privacy: .public) → \(fp, privacy: .public), retiring circuits")
        #else
        torLog.notice("path: changed, retiring circuits")
        #endif
        Task { @MainActor in
            _ = await ArtiBridge.retireCircuits()
            NotificationCenter.default.post(name: .pizziniTorNetworkPathChanged, object: self)
        }
    }
}

#endif // !PIZZINI_C_TOR
