// Pieces of the Tor surface that are the same whichever transport is
// built (embedded Arti by default, C tor with the Swift condition
// `PIZZINI_C_TOR`): notification names, the error type, the pure
// helpers the tests pin, and the deadline constants. Moved out of the
// C tor controller unchanged; see TorControllerArti.swift and
// TorControllerCTor.swift for the two `TorController` classes.

import Foundation
import Network
import os

public extension Notification.Name {
    /// Posted on the MainActor when the system's network path
    /// changes in a way that may have invalidated tor's circuits
    /// (interface flip, captive portal rotation, airplane-mode
    /// toggle, constrained-mode change). The host listens to drop
    /// + redial its RelayClients without tearing tor itself down.
    /// `object` is the `TorController.shared` singleton; userInfo
    /// is currently empty (reserved for a future change-cause
    /// tag).
    static let pizziniTorNetworkPathChanged = Notification.Name("app.pizzini.tor.network-path-changed")

    /// Posted on the MainActor when the embedded tor daemon has
    /// exited and the only recovery path is an app restart.
    /// TORThread's `tor_run_main()` is single-shot per process; once
    /// the NSThread reports `isFinished == true`, there is no
    /// in-process way to relaunch the daemon (the singleton guard
    /// in TORThread.m would `abort()` on a second alloc). The host
    /// listens to surface a non-dismissable "Restart Pizzini" CTA;
    /// tapping the CTA calls `exit(0)` and iOS auto-relaunches the
    /// app as if the user had force-quit and reopened it. Fires
    /// once per process; subsequent triggers are no-ops.
    static let pizziniTorRequiresAppRestart = Notification.Name("app.pizzini.tor.requires-app-restart")

    /// Posted on the MainActor when `TorController.bootstrapPhaseLabel`
    /// changes — i.e. tor emitted a new `TAG=` we have user-facing
    /// copy for. The host mirrors the label onto its own
    /// `@Observable` surface so SwiftUI status indicators redraw.
    /// `object` is the singleton; `userInfo["label"]` is the new
    /// `String`.
    static let pizziniTorBootstrapPhaseChanged = Notification.Name("app.pizzini.tor.bootstrap-phase-changed")
}

/// Errors surfaced from `TorController.bootstrap()`.
public enum TorControllerError: Error, LocalizedError, Sendable {
    /// Tor's bootstrap stalled past the deadline. The most common cause
    /// is the device having no working network at all; a slow first
    /// circuit (15-25s on cellular) is still inside the deadline.
    case bootstrapTimedOut(after: TimeInterval)
    /// The cookie file tor writes to the data directory at startup was
    /// missing when we tried to authenticate against the control port.
    /// Indicates a tor startup failure (disk full, permissions, etc.).
    case missingCookie
    /// The control-port socket couldn't be reached. Either tor never
    /// started or the control socket file was evicted before we could
    /// connect.
    case controllerConnectFailed(underlying: Error)
    /// Tor's control-port authentication rejected our cookie. Should
    /// not happen in practice; indicates a corrupt cookie file.
    case authenticationFailed
    /// Caller cancelled the bootstrap via task cancellation.
    case cancelled
    /// `prepareHiddenService(_:)` could not get tor to cache an HS
    /// descriptor for the target onion. `reason` is the HS_DESC FAILED
    /// `REASON=` field (e.g. `NOT_FOUND`, `QUERY_NO_HSDIR`) or
    /// `hsDescTimedOut`. Distinguished from `bootstrapTimedOut` because
    /// the daemon itself is up — the HS endpoint is what's unreachable.
    case hsDescriptorUnavailable(onion: String, reason: String)
    /// Caller invoked `prepareHiddenService(_:)` before `bootstrap()`
    /// returned. Programmer error in the relay-client flow.
    case notBootstrapped
    /// Embedded Arti: `pizzini_tor_start` failed. `code` is the FFI
    /// error code (`PIZZINI_ERR_*`, for example -1 for a bad or
    /// too-long socket path, -5 when the library was built without the
    /// `arti` feature).
    case artiStartFailed(code: Int32)
    /// Embedded Arti: bootstrap reported a fatal error (not just a slow
    /// network). Nothing is dialed; the app stays disconnected.
    case artiBootstrapFailed
    /// A Debug test run refused to start Tor (see `TestRunGuard`).
    case blockedInTestRun
}

/// What `TorController.purgeStaleControlFiles(in:)` removed before
/// starting a fresh TORThread. `anyRemoved` is set when at least
/// one leftover control file from a previous app process was found
/// and unlinked.
///
/// Public so the iOS app test target can assert against the
/// cleanup outcome — see `StaleControlFilesPurgeTests` in
/// `pizziniTests`. The fields are stable contract.
public struct StaleControlFilesPurge: Equatable, Sendable {
    public let cookieRemoved: Bool
    public let portRemoved: Bool
    public var anyRemoved: Bool { cookieRemoved || portRemoved }

    public init(cookieRemoved: Bool, portRemoved: Bool) {
        self.cookieRemoved = cookieRemoved
        self.portRemoved = portRemoved
    }
}

extension TorController {
    /// Hard ceiling on total bootstrap time. Even if tor is reporting
    /// steady progress, we give up after this long — protects against
    /// a hostile network that slow-drips progress events without ever
    /// completing. 4 minutes is enough for a worst-case cellular cold
    /// start with consensus fetch, well short of "user thinks the app
    /// is broken" patience.
    // `public` so pizziniTests/DialBudgetTests can pin the
    // dial-budget invariant against the additive per-phase sum.
    nonisolated public static let bootstrapHardDeadline: TimeInterval = 4 * 60

    /// Hard deadline for a single HSFETCH. **The first HSFETCH after
    /// a fresh bootstrap is the load-bearing one** — tor's HSDir
    /// circuit pool is empty, so the descriptor lookup pays for the
    /// 3-hop circuit build (~5 s) plus the HSDir round-trip
    /// (variable, 5-25 s depending on which HSDir tor picks first).
    /// Empirically on an iOS device cold launch we've seen the
    /// full path complete in ~28-30 s; the previous 25 s budget
    /// fired *just* before tor would have emitted HS_DESC RECEIVED,
    /// stranded the observer, and the descriptor landed in cache
    /// silently — letting the next attempt (auto-reconnect 5 s
    /// later) succeed in <1 s. 90 s gives a 3× margin over the
    /// observed worst case so the first attempt actually catches
    /// the event instead of timing out 5 s short. UI stays at
    /// `.connecting` during the wait, no `.failed` flash.
    // `public` so pizziniTests/DialBudgetTests can pin the
    // dial-budget invariant against the additive per-phase sum.
    nonisolated public static let hsFetchDeadline: TimeInterval = 90

    /// A canonical Tor v3 onion host: a `.onion` suffix preceded by
    /// exactly 56 base32 characters `[a-z2-7]`. Mirrors the label rule
    /// `OnionHost.canonical` enforces (kept local to avoid a
    /// PizziniCryptoCore→PizziniTor dependency inversion). Case-folds
    /// first, so `evil.com`, `…onion` look-alikes, and short/long labels
    /// are all rejected.
    public nonisolated static func isCanonicalOnionHost(_ host: String) -> Bool {
        let lower = host.lowercased()
        guard lower.hasSuffix(".onion") else { return false }
        let label = lower.dropLast(6)
        guard label.count == 56 else { return false }
        return label.allSatisfy { ("a"..."z").contains($0) || ("2"..."7").contains($0) }
    }

    /// Single-fire atomic claim, used by `probeBootstrapPhase` and
    /// `sendNewnymSignalAndWait` to keep the control-port completion
    /// callback + the deadline/grace task from both resuming the same
    /// continuation. The first `claim()` returns true; everyone else
    /// returns false.
    ///
    /// `public` so pizziniTests/SingleFireTests can pin the
    /// "exactly one winner" semantic that backs F-tor-02's
    /// ack-or-grace race.
    public final class SingleFire: @unchecked Sendable {
        private let lock = OSAllocatedUnfairLock<Bool>(initialState: false)
        public init() {}
        public func claim() -> Bool {
            lock.withLock { fired in
                if fired { return false }
                fired = true
                return true
            }
        }
    }

    /// Map a tor bootstrap `TAG=` value to a short user-facing
    /// phrase, or `nil` for tags we don't surface. Keeping the
    /// vocabulary small and stable matters more than translating
    /// every internal step — the user sees "Building circuit" for
    /// ~3 s and "Connecting to relay" for the rest; flipping every
    /// 200 ms through tor's full internal taxonomy reads as
    /// "stuck on something I don't understand".
    ///
    /// Public so the iOS app test target can pin the contract —
    /// see `BootstrapPhaseLabelTests` in `pizziniTests`. The mapping
    /// is intentionally lossy; future tor versions may add new
    /// TAGs and we just return nil (keeping the previous label
    /// rather than flickering).
    public nonisolated static func userFacingPhase(forTag tag: String) -> String? {
        switch tag {
        case "starting":
            return "Starting"
        case "conn_pt", "conn_done_pt", "conn_proxy", "conn_done_proxy",
             "conn", "conn_done":
            return "Finding a route"
        case "handshake", "handshake_done", "onehop_create":
            return "Building circuit"
        case "requesting_status", "loading_status",
             "loading_keys",
             "requesting_descriptors", "loading_descriptors",
             "enough_dirinfo":
            return "Loading directory"
        case "ap_conn", "ap_conn_done", "ap_handshake",
             "ap_handshake_done", "circuit_create":
            return "Connecting to relay"
        case "done":
            return "Connected"
        default:
            return nil
        }
    }

    /// Stable string fingerprint of an NWPath. Covers everything
    /// the user instructions called out: `status`, `isConstrained`,
    /// and the set of interface types the path uses. A change in
    /// any of those rotates the fingerprint so the MainActor
    /// handler fires NEWNYM + redial.
    nonisolated static func computePathFingerprint(_ path: NWPath) -> String {
        let types = path.availableInterfaces
            .map { "\($0.type)" }
            .sorted()
            .joined(separator: ",")
        return "\(path.status):\(path.isConstrained):\(types)"
    }

    /// Pure decision: should a fingerprint transition fire a
    /// circuit-rotation? First sample (previous == nil) always
    /// returns false — there's no prior state to invalidate.
    /// Same-fingerprint repeats return false. Anything else
    /// returns true. Public so the iOS app test target can pin
    /// the contract — see `NetworkPathRotationTests` in
    /// `pizziniTests`.
    public nonisolated static func shouldRotateCircuits(
        previous: String?,
        current: String
    ) -> Bool {
        guard let previous else { return false }
        return previous != current
    }

    /// Format an elapsed duration since `start` as `"%.2f s"`. Used
    /// throughout the bootstrap path's `torLog` lines so a future
    /// reader can spot which phase ate the budget on a slow cold
    /// start without needing to subtract timestamps by hand.
    nonisolated static func fmtElapsed(from start: Date) -> String {
        let s = Date().timeIntervalSince(start)
        return String(format: "%.2fs", s)
    }

    /// Remove tor's `control_auth_cookie` and `controlport` files
    /// from `dataDir` if they exist. Called by `runBootstrap` BEFORE
    /// starting a fresh `TORThread`.
    ///
    /// **Why this exists.** On real devices the data directory
    /// (`Library/Application Support/tor/`) persists across app
    /// launches, but `ControlPort auto` makes tor pick a random
    /// control-port
    /// number every startup. A leftover `controlport` file from
    /// the previous session points at a port no one is listening
    /// on; `waitForControlPortFile` finds it instantly; the
    /// controller is built with the dead port; the subsequent
    /// connect spends its full deadline dialing nothing while the
    /// live tor sits on a different port we never learn about.
    /// Deleting both files first forces tor to rewrite them with
    /// the live port + a fresh cookie.
    ///
    /// This is the load-bearing fix for the "first launch shows
    /// 'connecting to Tor… 0%' for 60 seconds then flashes the
    /// reconnect pill" symptom.
    ///
    /// Public (not private) so the cleanup contract — exactly
    /// which filenames, exactly which directory, only these two —
    /// is pinned by `StaleControlFilesPurgeTests` in the iOS app
    /// test target. The `fileManager` parameter is for tests to
    /// stay scoped to a tmp dir; production callers take the
    /// default.
    public nonisolated static func purgeStaleControlFiles(
        in dataDir: URL,
        fileManager: FileManager = .default
    ) -> StaleControlFilesPurge {
        let cookieURL = dataDir.appendingPathComponent("control_auth_cookie")
        let portURL = dataDir.appendingPathComponent("controlport")
        let cookieExists = fileManager.fileExists(atPath: cookieURL.path)
        let portExists = fileManager.fileExists(atPath: portURL.path)
        if cookieExists {
            try? fileManager.removeItem(at: cookieURL)
        }
        if portExists {
            try? fileManager.removeItem(at: portURL)
        }
        return StaleControlFilesPurge(
            cookieRemoved: cookieExists,
            portRemoved: portExists,
        )
    }

    /// Every place either transport keeps state on disk: the C tor data
    /// directory (guard selection, cached consensus, control cookie), its
    /// legacy location under Caches, the Arti state and cache directories,
    /// and the directory of Arti's SOCKS socket. Both transports are listed
    /// whichever one is built, so a build switch cannot strand old state.
    nonisolated public static func onDiskStateLocations(applicationSupport: URL, caches: URL, temporaryDirectory: String) -> [URL] {
        var urls = [
            applicationSupport.appendingPathComponent("tor", isDirectory: true),
            applicationSupport.appendingPathComponent("arti", isDirectory: true),
            caches.appendingPathComponent("tor", isDirectory: true),
        ]
        if let socket = ArtiSocketPath.choose(temporaryDirectory: temporaryDirectory) {
            urls.append(URL(fileURLWithPath: socket).deletingLastPathComponent())
        }
        return urls
    }

    /// Removes `onDiskStateLocations` recursively. A missing location is
    /// not an error. True only when every location is confirmed gone.
    nonisolated public static func removeOnDiskState(applicationSupport: URL, caches: URL, temporaryDirectory: String) -> Bool {
        let fm = FileManager.default
        var clean = true
        for url in onDiskStateLocations(applicationSupport: applicationSupport, caches: caches, temporaryDirectory: temporaryDirectory) {
            do {
                try fm.removeItem(at: url)
            } catch let error as NSError where error.domain == NSCocoaErrorDomain && error.code == NSFileNoSuchFileError {
                // Already gone.
            } catch {
                clean = false
            }
            if fm.fileExists(atPath: url.path) { clean = false }
        }
        return clean
    }

    /// `removeOnDiskState` for this process's container. Only the stop of
    /// the running client differs between the transports, see the
    /// `eraseOnDiskStateForWipe()` of each.
    nonisolated static func removeOnDiskStateOfThisContainer() -> Bool {
        let fm = FileManager.default
        guard let appSupport = try? fm.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: false),
              let caches = try? fm.url(for: .cachesDirectory, in: .userDomainMask, appropriateFor: nil, create: false)
        else { return false }
        return removeOnDiskState(applicationSupport: appSupport, caches: caches, temporaryDirectory: NSTemporaryDirectory())
    }

    /// Drop a trailing `.onion` suffix if present (case-insensitive)
    /// so the bare 56-char base32 label can be compared against the
    /// `HSAddress` field tor reports in `HS_DESC` events.
    nonisolated static func stripOnionSuffix(_ host: String) -> String {
        let lower = host.lowercased()
        if lower.hasSuffix(".onion") {
            return String(lower.dropLast(6))
        }
        return lower
    }
}
