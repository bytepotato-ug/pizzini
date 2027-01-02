import Foundation
import os.log
import PizziniCryptoCore
import PizziniTor
import SwiftUI
#if os(iOS)
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif
#endif
import UniformTypeIdentifiers
import UserNotifications

/// Coordinator: owns the libsignal `Session`, the `RelayClient`, the
/// `AppState` (relay host + contacts), and the rules for who's allowed to
/// talk to us.
///
/// Trust model: messages are only accepted from peers whose QR has been
/// scanned (i.e. identity_pub is in `state.contacts`). Inbound frames from
/// unknown identities are dropped before reaching libsignal. The Rust
/// store mirrors the peers list via `registerPeer` / `forgetPeer` so the
/// trusted set survives `serialize`/`init(serialized:)`.
@MainActor
@Observable
final class ChatStore: NSObject {
    /// SwiftUI's `@State private var store = ChatStore()` autoclosure can
    /// fire multiple times before the framework settles which instance to
    /// retain. With a singleton, every fire returns the same coordinator —
    /// `init` runs exactly once, so we open exactly one relay connection.
    static let shared = ChatStore()

    private static let relayPort: UInt16 = 7777

    // Public, observable.
    var relayState: RelayClient.State = .idle
    /// Per-relay connection state, keyed by `RelayDescriptor.host`.
    /// `RelayClient` itself is a plain final class (it lives in
    /// PizziniCryptoCore which doesn't depend on SwiftUI/Observation),
    /// so its `state` var doesn't trigger SwiftUI redraws. This dict
    /// IS observed (member of @Observable ChatStore), so Settings →
    /// Relays gets the per-row colored badge to update live as each
    /// client crosses through `.connectingToTor → .connecting →
    /// .connected`. Mirrored from the delegate's `didChange`.
    var perRelayState: [String: RelayClient.State] = [:]
    /// Relays that refused this account because they remember a different post-quantum identity for it (PROTOCOL 7.14.5a),
    /// by host. Shown calmly in Settings, Relays; their retries wait an hour.
    var pqRefusals: [String: PQRefusal] = [:]
    /// Most-recent self-attestation snapshot from the relay
    /// (binary SHA-256, git commit, dirty bit, crate version).
    /// Refreshed on every successful (re)connect; rendered in
    /// Settings → Relay info so users can compare the running
    /// binary against the operator-published transparency-log
    /// entry. `nil` until the first STATUS_RESPONSE lands.
    var relayStatus: RelayStatus?

    /// Verdict of comparing the running relay's reported
    /// `binarySha256` against the verified transparency log. Computed
    /// in `relayClient(_:didReceiveStatus:)` on every reconnect — NOT
    /// merely on demand in the Settings view — so send selection can
    /// enforce the outbound rule for withdrawn builds.
    nonisolated enum RelayAttestationVerdict: Sendable, Equatable {
        /// No STATUS_RESPONSE yet, or no operator verify key is
        /// configured in this build — verification has not run.
        case notEvaluated
        /// The reported binary SHA appears in a verified, signed
        /// transparency-log entry. This is the relay's own report of
        /// its program, signed for by the operator, not an independent
        /// check.
        case verified
        /// A non-empty verified log was available and the reported
        /// binary SHA does NOT appear in it. Either a tampered
        /// binary, a deploy the operator has not yet signed into the
        /// log, or a relay newer than this app's log. Warning only.
        case mismatch
        /// The transparency log could not be verified at all — empty
        /// cache, blocked/failed fetch, no signed entries. The client
        /// cannot tell whether this relay runs a signed build. This is NOT
        /// equivalent to `verified` — an adversary who simply blocks
        /// the log fetch must not silently downgrade the client to
        /// "looks fine."
        case unverifiable
        /// The reported binary SHA was withdrawn by the operator with a
        /// signed `revoke` line. The program is known to be unwanted
        /// whatever else the log says about it, so outbound traffic is
        /// blocked for every relay that reports it.
        case revoked
    }

    /// Latest per-reconnect attestation verdict. Drives the Settings
    /// badge. `.notEvaluated` until the first STATUS_RESPONSE is
    /// compared against the log.
    private(set) var relayAttestationVerdict: RelayAttestationVerdict = .notEvaluated
    /// Per-relay trust labels used by outbound fanout. The
    /// user-facing panel still shows the last status snapshot, but
    /// one verified sibling must not re-admit a built-in relay that
    /// reported a withdrawn binary.
    private var relayAttestationVerdictsByHost: [String: RelayAttestationVerdict] = [:]
    /// Last self-report per host. Needed because the transparency log
    /// can refresh after STATUS_RESPONSE; outbound policy must then
    /// re-evaluate every ready relay, not just the last one rendered
    /// in Settings.
    private var relayStatusesByHost: [String: RelayStatus] = [:]

    /// Re-pair UX: set true after the user explicitly resets their
    /// identity via Settings → Reset everything. Drives a one-shot
    /// alert in `ContactsListView` that tells them anyone who had
    /// them in their contacts must delete + re-scan their new QR.
    ///
    /// **NOT** set after `duressWipe()` — the duress path's design
    /// (Q2b in the README session log) explicitly requires the
    /// post-wipe state to be indistinguishable from a normal
    /// freshly-installed app, so a coercer watching the screen sees
    /// no telltale "identity was reset" affordance. Persisted via
    /// `UserDefaults` (a single boolean, set on reset, cleared on
    /// the user's "Got it" tap) so a crash between reset and
    /// dismiss doesn't lose the prompt.
    var identityResetBannerPending: Bool = false {
        didSet {
            UserDefaults.standard.set(
                identityResetBannerPending,
                forKey: Self.identityResetBannerPendingDefaultsKey,
            )
        }
    }
    private static let identityResetBannerPendingDefaultsKey = "pizzini.identityResetBannerPending"

    /// User dismissed the identity-reset banner. Idempotent; safe to
    /// call from any caller (a duplicate tap on "Got it" is a no-op).
    func dismissIdentityResetBanner() {
        identityResetBannerPending = false
    }
    /// The saved data was found older than this device's own last commit (RollbackGuard.swift): the sessions were renewed and the
    /// user is told once. Persisted in the database (`rollback.notice`), cleared by `dismissRollbackNotice`.
    var rollbackNoticePending: Bool = false
    /// What the fallback list of a restored primary did to the devices its backup named (shown until closed).
    var restoreReport: RestoreReport?

    /// The evaluated transparency log, loaded from the on-disk cache on
    /// launch and refreshed in the background on every successful relay
    /// (re)connect. `TransparencyLog.verdict` reads it to drive the
    /// Settings → Relay attestation badge. Nil if the operator hasn't
    /// configured a log URL, or if the cache is empty pre-first-fetch or
    /// no longer valid.
    var transparencyLog: TransparencyLog.Snapshot?
    /// Wall-clock of the last successful transparency-log fetch.
    /// Surfaced in Settings → Relay attestation so the user can
    /// tell stale cache from fresh. `nil` if no fetch has ever
    /// succeeded.
    var transparencyLogLastFetched: Date?
    /// Last error from the transparency-log fetcher, if any.
    /// `nil` when the most recent fetch (or the lack of one,
    /// when no URL is configured) is in the expected state.
    var transparencyLogError: TransparencyLog.FetchError?
    /// Persisted app state. Module-internal access (the default) so
    /// extensions in `ChatStoreGroups.swift` can mutate group rows
    /// directly; the iOS app target is a single module so the UI
    /// surfaces also see the setter — they drive mutation through
    /// ChatStore methods by convention rather than language guard.
    var state: AppState
    /// Internal-not-`private(set)` so the group fan-out extension in
    /// `ChatStoreGroups.swift` can stamp per-leg outbox entries
    /// directly. Mutation is still by-convention through ChatStore
    /// methods (extensions count as part of the type for our purposes
    /// — there's no out-of-module consumer).
    var outbox: OutboxStore
    private(set) var initError: String?
    #if DEBUG
    /// The screenshot copy of the Mac app is unprovisioned and has no storage; its content is made up anyway (`StoreShots`).
    func clearInitErrorForShots() { initError = nil }
    #endif

    /// True when `Storage.bootstrap()` failed because no derivable key
    /// can decrypt the on-disk database, OR a cold-load query against
    /// an opened store threw. In either case the app must NOT present
    /// a running chat surface against `AppState()` defaults — the
    /// in-memory security posture would be weaker than what is
    /// persisted on disk, and an empty chat list would be
    /// indistinguishable from a fresh install while the user's real
    /// (encrypted, intact) state sits on disk. `ContentView` keys its
    /// recoverable-error banner off `initError`; this flag additionally
    /// gates `ChatStore.init` from installing observers / connecting
    /// the relay against the half-initialised defaults. A database
    /// that is merely newer than this build sets `dataNewerThanApp`
    /// instead and is never wiped.
    private(set) var unrecoverableStorageState: Bool = false
    static var dataNewerThanAppText: String {
        String(localized: "This version of Pizzini is older than your data. Install the current version from the App Store or TestFlight.", comment: "Message on the startup failure screen when the saved data was written by a newer version of Pizzini than the one installed. Nothing has been deleted")
    }
    /// True when the saved data was written by a newer Pizzini than this
    /// one. Nothing was touched; the UI asks the user to install the
    /// current version (see `Storage.dataNewerThanApp`).
    private(set) var dataNewerThanApp: Bool = false

    /// True when the most recent `duressWipe()` could NOT confirm
    /// every key-material delete (e.g. a Keychain delete returned a
    /// non-success `OSStatus` because the device was in a
    /// locked-after-first-unlock state). The duress flow's contract
    /// is cryptographic erasure; it must not silently report a
    /// completed wipe while a usable decryption path may survive.
    /// `ContentView` can surface this so the user knows to retry the
    /// wipe rather than trusting it landed.
    ///
    /// PZ-M13: persisted (not just in-memory) so an incomplete wipe is
    /// retried on the next unlocked foreground even across a force-quit.
    /// Stored only as a PRESENT key when `true`; clearing sets it ABSENT
    /// (not `false`) so a *completed* wipe leaves no fresh-install
    /// telltale in the defaults plist — matching the byte-for-byte
    /// fresh-install invariant (PZ-H6).
    private(set) var duressWipeIncomplete: Bool = false {
        didSet {
            if duressWipeIncomplete {
                UserDefaults.standard.set(true, forKey: Self.duressWipeIncompleteDefaultsKey)
            } else {
                UserDefaults.standard.removeObject(forKey: Self.duressWipeIncompleteDefaultsKey)
            }
        }
    }
    private static let duressWipeIncompleteDefaultsKey = "pizzini.duressWipeIncomplete"

    /// In-memory ring buffer of recent group-flow events. NOT
    /// persisted — this is a runtime diagnostic, not an audit log.
    /// `DiagnosticsView` (Settings → Diagnostics) renders the
    /// buffer so users can see why a group invitation didn't show
    /// up without having to wire up Console.app. Capped at
    /// `diagBufferCap` entries; oldest evictions are silent.
    private(set) var diagEvents: [DiagEvent] = []
    private let diagBufferCap = 200

    /// One entry in the diagnostic ring buffer. The `category`
    /// string is a one-word tag (`group`, `relay`, `pair`) so the
    /// view can colour-code; `message` is human-readable text;
    /// `timestamp` drives the most-recent-first sort.
    struct DiagEvent: Identifiable, Sendable {
        let id = UUID()
        let timestamp: Date
        let category: String
        let message: String
    }

    /// Append a diagnostic event to the in-memory ring buffer AND
    /// emit the same text via os_log at .debug level (only enabled
    /// on a debug build / when the user has attached Console.app
    /// to a non-release build, mirroring DeviceIntegrity's logging
    /// policy at ). Trims the buffer to `diagBufferCap`
    /// from the front. Always called from `@MainActor`-bound code
    /// so the array mutation is race-free.
    ///
    /// NSLog had been the historical choice, but NSLog lines from
    /// release builds remain in `sysdiagnose` archives a coercer
    /// can exfiltrate over Lightning. os_log .debug is dropped at
    /// the kernel level on release devices.
    func diagLog(_ category: String, _ message: String) {
        os_log(.debug, "[pizzini.%{public}@] %{public}@", category, message)
        // QA-debug persistent log (DEBUG only — release builds compile
        // the recording path out so a deployed app never carries the
        // forensic-attack surface). See `QALog.swift` for the file
        // layout and the rotation policy.
        QALog.record(category: category, message: message)
        diagEvents.append(DiagEvent(
            timestamp: Date(),
            category: category,
            message: message,
        ))
        if diagEvents.count > diagBufferCap {
            diagEvents.removeFirst(diagEvents.count - diagBufferCap)
        }
    }
    /// True iff the most recent attempt to persist the libsignal session
    /// blob to Keychain failed. F-602 fix-review: the audit's deeper
    /// recommendation was to "block further encrypts behind a 'Keychain
    /// unavailable; tap to retry' UI guard rather than letting in-memory
    /// drift further". A flag drives a banner in ContentView that warns
    /// the user — chronic write failure means a force-quit will roll
    /// the on-disk session back to the last successful persist, and the
    /// next outbound encrypt will reuse a counter the peer has already
    /// consumed. Cleared the next time persistSession succeeds.
    private(set) var keychainWriteFailing: Bool = false

    /// A write to the database failed and none has succeeded since. Drives a banner.
    var storageWriteFailing: Bool { StorageHealth.shared.failing }
    var myCard: ContactCard? {
        guard let myId = myIdentityPublicCached else { return nil }
        // Privacy-narrowing: refuse to encode a BYO custom relay
        // into outbound QRs. A BYO host is the user's own choice for
        // *their* routing and is allowed to be anything (dev
        // 127.0.0.1, community-run onions). Encoding it into a card
        // a stranger then scans pins them to the same relay — for a
        // user on a community relay pairing with a stranger, that
        // narrows the stranger's anonymity set to "uses the same
        // relay as this user." Always emit the bundled-fleet
        // sentinel (empty host) instead; the peer's app will use its
        // own fleet picker (`RelayRegistry.trusted`). The
        // *informational* host comment at addContact (line 818) is
        // load-bearing for this — peers ignore the host anyway, but
        // we now strip it at emit time so a future regression can't
        // silently widen the leak.
        return ContactCard(
            peerId: myId, host: "", port: Self.relayPort,
            listFingerprint: session?.listFingerprint(identity: nil)?.fingerprint,
            pqFingerprint: session?.ownPQFingerprint
        )
    }

    // Internal — module-level access so extensions
    // (`ChatStoreGroups.swift`) can drive sealed-sender sends and
    // sign group ops without re-piping every call through a
    // proliferation of public methods. Still hidden from any
    // out-of-module consumer.
    var session: Session? {
        didSet {
            loadHeldSessionReplacements()
            // The device's post-quantum key lives in the Secure Enclave where there is one; it is not in the store, so it is
            // registered again with every session we load (docs/PROTOCOL.md 11.12).
            if let session { PQDeviceKeyProvider.register(on: session) }
        }
    }
    /// **D3 (app-side fanout).** One `RelayClient` per trusted onion
    /// in the bundled fleet (`RelayRegistry.trusted`), connected in
    /// parallel. Outbound SENDs / ACKs / BUNDLEs fan out across every
    /// element in `readyRelays`. Inbound dedup is handled at the
    /// libsignal layer via `SealedSenderResult.isDuplicate`, so the
    /// receiver naturally drops the copy-of-N copies that arrive on
    /// the alternate routes.
    ///
    /// When `state.relayHost` is a non-empty BYO override (D5
    /// fallback), this array holds exactly one client pointing at the
    /// override host. When empty, it holds one client per bundled
    /// descriptor.
    var relays: [RelayClient] = []
    /// Parallel array — `relayDescriptors[i]` is the descriptor that
    /// `relays[i]` was built from. Lets the `didChange` delegate
    /// look up which descriptor a client belongs to without storing
    /// the descriptor on the RelayClient itself (which lives in a
    /// SwiftUI-free crypto-core module).
    var relayDescriptors: [RelayDescriptor] = []
    /// Subset of `relays` currently in `.connected` and allowed for
    /// outbound traffic. Relays whose program the operator revoked, and
    /// built-in relays that have not answered yet, are skipped; mismatch,
    /// custom relays and temporary unverifiable states stay warn-only.
    var readyRelays: [RelayClient] {
        relays.enumerated().compactMap { index, relay in
            guard relay.state == .connected,
                  index < relayDescriptors.count
            else { return nil }
            let descriptor = relayDescriptors[index]
            let verdict = relayAttestationVerdictsByHost[descriptor.host] ?? .notEvaluated
            guard Self.shouldUseRelayForOutbound(
                isBundledRelay: isBundledRelay(descriptor),
                verdict: verdict,
            ) else { return nil }
            return relay
        }
    }
    /// Primary push-token holder. APNs registrations target ONE relay
    /// at a time — registering on N relays would mean N "New message"
    /// pushes per send while the recipient is offline (each relay
    /// independently fires the wake-up). Re-armed in
    /// `electPushPrimary` whenever the current primary drops below
    /// `.connected`.
    private weak var pushPrimary: RelayClient?
    var myIdentityPublicCached: Data?
    /// Latest APNs token. Stashed so a relay-host change (which builds
    /// a fresh `RelayClient`) re-publishes the token automatically.
    private var pushTokenCached: Data?
    /// Periodic retry/TTL-expiry walk. Re-armed in `connectRelay` so
    /// each fresh socket gets one timer; cancelled on disconnect.
    private var retryTimer: Timer?
    /// Auto-reconnect task scheduled when the aggregate relay state
    /// transitions to `.failed`. Covers the steady-state cases where
    /// the network glitched (carrier handoff, captive portal,
    /// tor circuit died) — the user shouldn't have to manually
    /// reconnect for any of those. Cold-launch first-attempt success
    /// is delivered upstream by `TorController.prepareHiddenService`,
    /// not by this mechanism. Cancelled on teardown and on any
    /// non-failed state transition.
    private var autoReconnectTask: Task<Void, Never>?
    /// Current backoff for `autoReconnectTask`. Starts at the
    /// floor, doubles on each consecutive failure, capped at the
    /// ceiling. Reset to the floor on `.connected`. The exponential
    /// backoff is the contract that lets us auto-retry aggressively
    /// without pounding the network if the user's offline for an
    /// extended period.
    private var autoReconnectBackoff: TimeInterval = autoReconnectBackoffFloor
    /// 5 s production floor. A real failure (broken network, tor down,
    /// relay down) shouldn't get hammered at sub-second cadence —
    /// the auto-reconnect is a self-healing convenience, not a
    /// busy-wait. Cold-launch first-attempt success is delivered by
    /// `TorController.prepareHiddenService(_:)`, not by aggressive
    /// retrying: by the time the first SOCKS5 CONNECT goes out, tor
    /// already has the HS descriptor cached.
    nonisolated static let autoReconnectBackoffFloor: TimeInterval = 5
    nonisolated static let autoReconnectBackoffCeiling: TimeInterval = 60

    /// Hard cap on consecutive auto-reconnect attempts before we stop
    /// retrying silently and surface the Reconnect button via the
    /// `manualReconnectRequired` flag. Five attempts at 5-10-20-40-60 s
    /// spread is about 2 minutes of background spinning, which is
    /// enough rope for any transient outage to recover but short
    /// enough that a user who comes back to the app after a real
    /// outage sees an actionable affordance instead of a spinner
    /// that's been spinning since they last looked.
    nonisolated static let autoReconnectMaxConsecutiveFailures: Int = 5

    /// Pure decision for the auto-reconnect state machine. Given the
    /// pre-failure streak and current backoff, returns what action
    /// the host should take: schedule another retry (with the
    /// `delaySeconds` to wait and the `nextBackoff` to remember for
    /// the FOLLOWING failure), or stop silently retrying and require
    /// a user tap. Public so `AutoReconnectDecisionTests` in the iOS
    /// app test target pins the contract — every backoff doubles,
    /// every doubling is capped at the ceiling, and the streak cap
    /// switches modes exactly once.
    public enum AutoReconnectAction: Equatable, Sendable {
        case scheduleRetry(delaySeconds: TimeInterval, nextBackoff: TimeInterval)
        case requireManual
    }
    public struct AutoReconnectDecision: Equatable, Sendable {
        public let action: AutoReconnectAction
        public let newStreak: Int
    }
    public nonisolated static func computeAutoReconnectDecision(
        previousStreak: Int,
        currentBackoff: TimeInterval,
    ) -> AutoReconnectDecision {
        let newStreak = previousStreak + 1
        if newStreak >= autoReconnectMaxConsecutiveFailures {
            return AutoReconnectDecision(action: .requireManual, newStreak: newStreak)
        }
        let nextBackoff = min(currentBackoff * 2, autoReconnectBackoffCeiling)
        return AutoReconnectDecision(
            action: .scheduleRetry(delaySeconds: currentBackoff, nextBackoff: nextBackoff),
            newStreak: newStreak,
        )
    }
    /// Consecutive auto-reconnect failures since the last successful
    /// HELLO. Reset to 0 on `.connected` (which only fires after the
    /// HELLO is ack'd — i.e. a relay actually accepted us), NOT on
    /// every intermediate state transition. A flaky relay that
    /// bounces us back to `.failed` shouldn't drain the budget.
    private var autoReconnectFailureStreak: Int = 0

    /// Per-relay exponential-backoff floor and ceiling. Drives the
    /// silent background retry of a single `.failed` relay while the
    /// aggregate fleet stays `.connected` (D3 fanout means N-1 of N
    /// healthy is still a usable send/receive path — the user must
    /// not see a banner blip for one degraded route, but the dead
    /// route must rejoin on its own so the fleet doesn't quietly
    /// erode to a single point of failure). Values are deliberately
    /// tighter than the aggregate-`failed` backoff: a single-relay
    /// blip on a healthy network usually clears in seconds (one Tor
    /// circuit reselect), so the floor is 2 s.
    nonisolated static let perRelayBackoffFloor: TimeInterval = 2
    nonisolated static let perRelayBackoffCeiling: TimeInterval = 60

    /// Pure decision for the per-relay retry. Given the current
    /// backoff for one relay, returns the delay to wait before the
    /// next attempt and the backoff to remember for the FOLLOWING
    /// failure. Doubles on each call, capped at the ceiling. There
    /// is no streak cap — the per-relay retry is silent and the
    /// fleet keeps serving traffic via the other N-1 routes for as
    /// long as it takes the dead relay to recover.
    public struct PerRelayRetryDecision: Equatable, Sendable {
        public let delaySeconds: TimeInterval
        public let nextBackoff: TimeInterval
    }
    public nonisolated static func computePerRelayRetryDecision(
        currentBackoff: TimeInterval,
    ) -> PerRelayRetryDecision {
        let delay = max(perRelayBackoffFloor, min(currentBackoff, perRelayBackoffCeiling))
        let next = min(delay * 2, perRelayBackoffCeiling)
        return PerRelayRetryDecision(delaySeconds: delay, nextBackoff: next)
    }

    /// Per-relay backoff state, keyed by `RelayDescriptor.host`.
    /// Cleared when the relay (re)connects; cleared in bulk by
    /// `teardownRelay` so a fresh fleet always starts at the floor.
    private var perRelayBackoff: [String: TimeInterval] = [:]
    /// Per-relay retry tasks. One pending Task per host while that
    /// host is in `.failed`; cancelled on connect / teardown / new
    /// scheduling. Keyed by host the same way as `perRelayBackoff`.
    private var perRelayRetryTasks: [String: Task<Void, Never>] = [:]
    /// Bumped whenever the identity this store acts for is replaced or
    /// erased (duress wipe, identity reset, imported snapshot). Delayed
    /// work that belongs to one identity captures the value and gives up
    /// when it changed. See `ChatStoreIdentityGeneration.swift`.
    @ObservationIgnored var identityGeneration: UInt64 = 0
    /// Delayed identity-bound tasks that are still pending, so a wipe can
    /// cancel them instead of waiting for their sleep to end.
    @ObservationIgnored var identityBoundTasks: [UUID: Task<Void, Never>] = [:]
    /// True once `autoReconnectFailureStreak` has hit the cap and we
    /// stopped scheduling new auto-reconnect tasks. The UI surfaces
    /// a tappable "Reconnect" button (forceReconnectRelays clears
    /// the flag + restarts the auto-loop). Reset to false on the
    /// next `.connected` so the next outage starts a fresh budget.
    var manualReconnectRequired: Bool = false
    /// Phase 2 attachment reassembly state. Lives in-process: a force-
    /// quit while a partial inbound is in flight loses the in-RAM
    /// indices but the per-chunk files stay on disk under
    /// `attachments/incoming/{aid}/`. The next push-driven launch
    /// re-emits ACKs for any chunks that arrive again, and the 24h
    /// disk TTL eventually GCs orphaned partials.
    private let reassembler = AttachmentReassembler(namespace: Data("1:1".utf8))
    /// Group-attachment reassembly state. A separate instance from the
    /// 1:1 `reassembler` so a paired peer who simultaneously ships a
    /// 1:1 file and a group file with colliding `attachmentId` (16
    /// random bytes — collision probability ~2^-128, but the audit-
    /// era code partitions trust surfaces explicitly) cannot confuse
    /// the dispatcher about which log row a completion belongs to.
    /// Internal-not-private so `ChatStoreGroups.swift` can feed
    /// chunks; on completion the host drains the corresponding entry
    /// from `groupAttachmentRouting` to look up the destination
    /// group.
    let groupReassembler = AttachmentReassembler(namespace: Data("group".utf8))
    /// Reassembly of the files and voice notes another device of OUR account sent
    /// (docs/PROTOCOL.md 11.9), kept apart from the two above for the same reason.
    let siblingReassembler = AttachmentReassembler(namespace: Data("sibling".utf8))
    /// Which chat surface the user is currently looking at, if any.
    /// Used by the receive path to suppress the in-app haptic when a
    /// message arrives in the chat the user is already in (the
    /// haptic only fires for messages landing in a *different* chat
    /// while the app is foregrounded, matching the
    /// privacy-first messengers' "no in-app banner, optional sound"
    /// posture). Updated by `ChatView.onAppear/onDisappear` and
    /// `GroupChatView.onAppear/onDisappear`.
    enum ActiveSurface: Equatable, Sendable {
        case none
        case oneOnOne(peerIdentity: Data)
        case group(groupId: Data)
    }
    var activeSurface: ActiveSurface = .none
    /// Most-recent identityPub the user attempted to add via QR/paste
    /// but was rejected because the peer is on the block list. The
    /// scan/paste UI reads this on change to surface "this contact is
    /// blocked — unblock first" rather than silently no-op'ing the
    /// add. Cleared by the UI on dismissal.
    var lastBlockedAddAttempt: Data?
    /// First-chunk capture of `(peer + attachmentId) → groupId` so a
    /// later completion knows which `ChatGroup.log` to append to.
    /// Set on every accepted group-file-chunk; verified for stability
    /// on every subsequent chunk (a sender flipping the groupId mid-
    /// transfer is hostile and the chunk is dropped). Drained on
    /// completion or stale-cleanup. Internal-not-private so the group
    /// receive handler can mutate it.
    var groupAttachmentRouting: [Data: Data] = [:]
    /// Set while held frames are replayed: those the core refused again.
    @ObservationIgnored var refusedReplacementFrames: Set<Data>?
    /// Held messages already sent whose row could not be deleted.
    @ObservationIgnored private var releasedHeldRows: Set<Int64> = []
    /// Attachment ids already reported as not saved, oldest first.
    @ObservationIgnored private var reportedStorageFailures: [Data] = []

    /// Session refreshes we started and whose BUNDLE_RESPONSE is still
    /// awaited, keyed by the contact's identity. The bundle handler consults
    /// this to run `initiateSession` even though a session already exists
    /// (see `ChatStore+SessionRefresh.swift`). In memory only: a refresh that
    /// does not finish within `SessionRefreshPolicy.bundleWaitLimit` is
    /// dropped, the attempt stays counted in the persisted log.
    var pendingSessionRefresh: [Data: PendingSessionRefresh] = [:]

    // MARK: Linked devices (see `Devices/ChatStore+Devices.swift`)
    /// Device lists, own devices and the per-device channels. Empty on an
    /// account without linked devices.
    var devices = DeviceDirectory()
    /// Device of the sender of the envelope being dispatched right now (1
    /// outside a dispatch). Handlers that answer (ACKs) or that touch
    /// per-device libsignal state (group sender keys) read it; the dispatch
    /// is synchronous on the main actor, so it cannot interleave.
    var inboundDevice: UInt8 = 1
    /// When a device-addressed BUNDLE_REQUEST was last started per (identity,
    /// device); the 10 minute limit lives in `ensureDeviceChannel`.
    var deviceBundleRequestedAt: [DeviceDirectory.Key: Date] = [:]
    /// Last chain recovery request per contact device other than 1, started by a relay notice (one hour apart).
    var deviceChainRecoveryRequestedAt: [DeviceDirectory.Key: Date] = [:]
    /// Replays the register of issued chains to each relay that connects (see `ChainReannouncer`).
    let chainReannouncer = ChainReannouncer()
    /// Since when we have wanted a channel to (identity, device) without getting one.
    var deviceChannelWantedSince: [DeviceDirectory.Key: Date] = [:]
    /// When an envelope proven by that sibling device's key last arrived.
    var siblingLastHeard: [UInt8: Date] = [:]
    /// Devices linked a moment ago that have not answered yet (main device), and
    /// when we last repeated our list to each.
    var linkWatch: [UInt8: Date] = [:]
    var linkWatchRetried: [UInt8: Date] = [:]
    /// Envelopes refused by the device gate that wait for a device list.
    var gatedFrames = GatedFrameBuffer()
    /// PreKey envelopes the session replacement guard refused, per contact device (PROTOCOL 11.8). In memory only.
    var heldSessionReplacements = HeldSessionReplacements()
    /// When a bundle of a contact was last refused for want of the pair key (PROTOCOL 11.10). In memory only.
    var pairBundleRefusals: [Data: Date] = [:]
    /// When each contact last paired with us in person: for ten minutes a late untagged PreKey message of it (sent before the
    /// scan) is dropped quietly instead of raising the banner again. In memory only.
    var repairedAt: [Data: Date] = [:]
    /// Counter of our own list as last sent to each contact (this launch only).
    var ownListSentTo: [Data: UInt32] = [:]
    /// Offering our list again after a removal, and a list the database has not stored yet (`OwnListRemoval.swift`).
    let listOffers = OwnListOffers()
    var deviceMaintenanceTask: Task<Void, Never>?
    /// Group operations this device asked device 1 to sign and has not seen arrive yet
    /// (PROTOCOL 13.9). Memory only; a request ends when its effect is in the group, or
    /// after 7 days.
    var pendingGroupRequests: [PendingGroupRequest] = []
    /// The ids of requests device 1 already served (256 kept, memory only), so a copy
    /// from the backlog is done once.
    var servedGroupRequestIds: [Data] = []
    /// What this install has learned about each relay's protocol version.
    var relayWire: [String: RelayWireDecision.Knowledge] = [:]

    /// Why this phone must not talk to the relays right now (docs/PROTOCOL.md
    /// 21.4). While any hold is set `connectRelay()` does nothing, so no code
    /// path (foreground, background refresh, reconnect after a network change,
    /// a setting change) can bring the identity back online by accident.
    /// - `transferOut`: the old phone is taking part in a device transfer. It
    ///   is offline from before the snapshot is read until the transfer ended.
    /// - `transferIn`: the new phone is importing; the fresh install's own
    ///   throw-away identity must not stay connected, and the imported one must
    ///   not connect before the old phone was told to erase itself.
    /// - `inDoubt`: the old phone sent the whole snapshot but never learned
    ///   whether the new phone committed it. Persisted, so a relaunch does not
    ///   put two phones with one identity online.
    enum RelayHold: String, Sendable {
        case transferOut, transferIn, inDoubt
    }

    private(set) var relayHolds: Set<RelayHold> = []

    /// The session object parked while `transferOut` holds. Nothing can encrypt
    /// (and so advance a ratchet) while `session` is nil.
    private var parkedSession: Session?

    /// `UserDefaults` key of the persisted `inDoubt` hold. Not secret; dropped
    /// with the standard defaults by the wipe.
    static let transferInDoubtDefaultsKey = "pizzini.transferInDoubt"

    var transferInDoubt: Bool { relayHolds.contains(.inDoubt) }

    /// True when the `inDoubt` hold was restored from the defaults at launch,
    /// that is when no transfer screen of this run is showing it. `ContentView`
    /// then shows the standalone "is the identity on the other phone?" screen.
    private(set) var transferInDoubtFromLaunch = false

    override init() {
        self.state = Storage.loadAppState()
        self.outbox = Storage.loadOutbox()
        self.actionLedger = Storage.loadActionLedger()
        self.devices = Storage.loadDeviceDirectory()
        // Start from the log built into the app, or from a newer
        // cached one that extends it, so the Settings panel and the
        // relay verdicts have an answer from the first moment without
        // any network request.
        self.transparencyLog = TransparencyLog.loadEffective()
        // Re-pair UX: restore the post-reset banner flag from
        // UserDefaults so a crash between reset and the user's
        // "Got it" tap doesn't lose the prompt. Default false
        // (no banner pending) is the right value for a fresh
        // install and also for any unset key.
        self.identityResetBannerPending = UserDefaults.standard.bool(
            forKey: Self.identityResetBannerPendingDefaultsKey,
        )
        // PZ-M13: restore the incomplete-duress-wipe flag so a wipe that
        // couldn't confirm key erasure (e.g. Keychain locked mid-wipe) is
        // retried on the next unlocked foreground, even after a force-quit.
        // Assigned pre-`super.init()`, so the `didSet` does not fire here.
        self.duressWipeIncomplete = UserDefaults.standard.bool(
            forKey: Self.duressWipeIncompleteDefaultsKey,
        )
        self.rollbackNoticePending = Storage.rollbackNoticePending
        self.restoreReport = Storage.restoreReport()
        super.init()
        if UserDefaults.standard.string(forKey: Self.transferInDoubtDefaultsKey) != nil {
            relayHolds.insert(.inDoubt)
            transferInDoubtFromLaunch = true
        }
        // Unrecoverable storage state — refuse to come up against
        // half-initialised defaults. Two causes, both meaning the
        // in-memory graph is NOT a faithful picture of what is on
        // disk:
        //   1. `Storage.bootstrap()` failed because no derivable key
        //      opens the on-disk DB (SE key handle gone, tampered
        //      material) — `SQLiteStorage.shared` is nil, every
        //      Storage accessor degrades to `AppState()` defaults.
        //   2. A cold-load query against an opened store threw (torn
        //      WAL, `SQLITE_CORRUPT`) — `loadAppState`/`loadOutbox`
        //      returned defaults but the real data is intact on disk.
        // In either case constructing a live ChatStore — connecting
        // the relay under a defaults posture, installing scene
        // observers, registering a push token — would present a
        // running surface weaker than what is persisted. Set
        // `initError` (so ContentView's existing recoverable-error
        // banner shows, which already suppresses onboarding) and the
        // `unrecoverableStorageState` flag, then stop: no relay, no
        // observers, no badge write. A database written by a newer
        // build takes the first branch below and is never wiped.
        if refuseStartupIfStorageUnusable() { return }
        finishStartup()
    }

    /// True while the store could not be opened yet because the Keychain was not readable (a launch before the first unlock
    /// after a restart). The chat store is built but lazy: no relay, no observers, no badge, no push token. It comes up in
    /// `resumeAfterStorageReady()`.
    private(set) var awaitingStorage: Bool = false

    /// The outcomes that must not run a live store, shared by `init` and `resumeAfterStorageReady()`. Returns true when the
    /// start has to stop here.
    private func refuseStartupIfStorageUnusable() -> Bool {
        if Storage.dataNewerThanApp {
            self.unrecoverableStorageState = true
            self.dataNewerThanApp = true
            self.initError = Self.dataNewerThanAppText
            return true
        }
        if Storage.unrecoverableKeyMaterialFailure {
            self.unrecoverableStorageState = true
            self.initError = String(localized: "Pizzini can't unlock its database on this device.", comment: "Error message on the startup failure screen when the encrypted local database cannot be opened on this device")
            return true
        }
        switch Storage.startupState {
        case .awaitingKeychain:
            // Nothing to show: the start is only waiting for the device to let the app read its protected data.
            awaitingStorage = true
            return true
        case .failed(.keychainUnreadable(let status)):
            awaitingStorage = true
            self.initError = String(localized: "Pizzini can't read its protected storage on this device (error \(String(status))). Restart your device.", comment: "Error message on the startup failure screen when the Keychain stays unreadable. The placeholder is a numeric system error code. Nothing has been deleted")
            return true
        default:
            break
        }
        if let coldLoadError = Storage.lastColdLoadError {
            self.unrecoverableStorageState = true
            self.initError = String(localized: "Pizzini couldn't read its saved data: \(coldLoadError)", comment: "Error message on the startup failure screen. The placeholder is a technical error description")
            return true
        }
        return false
    }

    /// A launch that had to wait for the Keychain calls this on every trigger (`Storage.startupTrigger`). Once the store
    /// opens, the in-memory graph is read from it and the rest of the start runs; if the wait ended for good, the error
    /// screen is set. Nothing happens for a store that is not waiting.
    @MainActor
    func resumeAfterStorageReady(bootstrap: @MainActor () -> Storage.StartupState = { Storage.bootstrapIfNeeded() }) {
        guard awaitingStorage else { return }
        _ = bootstrap()
        awaitingStorage = false
        initError = nil
        Storage.clearColdLoadError()
        if case .awaitingKeychain = Storage.startupState {
            awaitingStorage = true
            return
        }
        // The graph was read from a store that was not open: read it again, as `adoptImportedSnapshot` does.
        state = Storage.loadAppState()
        outbox = Storage.loadOutbox()
        actionLedger = Storage.loadActionLedger()
        devices = Storage.loadDeviceDirectory()
        rollbackNoticePending = Storage.rollbackNoticePending
        // The lock was decided closed while nothing could be read; the Face ID setting and the code rows are readable now.
        LockManager.shared.reevaluateAfterStorageReady()
        if refuseStartupIfStorageUnusable() { return }
        finishStartup()
        #if os(iOS)
        // Deferred from the launch, which did not touch a store that was not open.
        SecureScreenshotSelfTest.runIfNeeded(store: self)
        #endif
    }

    /// Everything `init` does once the store is open and usable (moved here unchanged, so a start that had to wait can run
    /// it later).
    private func finishStartup() {
        adoptMigratedDuressFlag()
        // Migration: pre-fleet installs persisted dev hosts like
        // `127.0.0.1`. Per the relay architecture doc (D1), every
        // production relay is Tor-only, so a legitimate BYO value
        // is a strictly-validated v3 onion. Anything else (LAN IPs,
        // hostnames, localhost, mixed-case ASCII, Unicode look-alike
        // glyphs, `evil.com.onion`-style trailing-suffix poisoning,
        // i2p .b32.i2p addresses, …) is migrated to fleet mode so
        // we never silently downgrade the user to a non-Tor path.
        //
        // The previous suffix-only check (`.hasSuffix(".onion")`)
        // was bypassable. We now run `OnionHost.canonical` which
        // applies the full validator set; if the persisted value
        // does not canonicalise to itself (or fails outright) we
        // reset to fleet.
        //
        // Must run AFTER super.init() — `self.state =` on an
        // NSObject subclass is illegal until then.
        let trimmed = self.state.relayHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty, OnionHost.canonical(trimmed) != trimmed {
            // Diagnostic ONLY: the rejected literal value is NOT
            // logged. A pre-pasted LAN host could carry private
            // identifiers (internal hostnames, user-specific paths
            // a sysdiagnose collector would surface); the byte
            // count is enough for "did the migration fire" without
            // leaking the input.
            pzLog("[pizzini] migrating legacy relayHost (len=\(trimmed.count)) → fleet mode")
            self.state.relayHost = ""
            Storage.upsertSettings(self.state)
        } else if !trimmed.isEmpty, trimmed != self.state.relayHost {
            // Canonicalisation succeeded but the stored value had
            // trailing whitespace or capitalisation; rewrite the
            // canonical form so every later compare/key hits the
            // same string.
            self.state.relayHost = trimmed
            Storage.upsertSettings(self.state)
        }
        do {
            let s = try Storage.loadOrCreateSession()
            self.session = s
            self.myIdentityPublicCached = try s.identityPublic()
            // The local data may be older than this device's own last commit: drop every session before anything can use it.
            if !recoverFromRollbackIfOwed() {
                self.initError = String(localized: "Pizzini could not renew the secure sessions after the restore. Restart the app and try again.", comment: "Error shown after restoring a backup when the old secure sessions could not be removed")
                return
            }
            applyDeviceGates()
            ensureOwnDeviceList()
            startDeviceMaintenance()
            connectRelay()
        } catch {
            self.initError = String(describing: error)
        }
        // QA-DIAG (2026-05-14): drain the launch-time storage diagnostics
        // (StorageMigration branch + device_store load verdict) into the
        // in-app Diagnostics view, so the cross-launch persistence
        // question is answerable from a screenshot — no Console.app
        // capture needed. Remove once the persistence bug is closed.
        for line in Storage.qaDiag {
            diagLog("qa-diag", line)
        }
        Storage.qaDiag.removeAll()
        refreshAppBadge()
        // Wifi↔cellular handoffs, captive-portal flips, and
        // constrained-mode changes invalidate tor's circuits. The
        // observer in TorController issues SIGNAL NEWNYM on its own;
        // we just need to drop + redial our RelayClient sockets so
        // the next outgoing frame uses a fresh circuit.
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleTorNetworkPathChanged),
            name: .pizziniTorNetworkPathChanged,
            object: nil,
        )
        // Mirror TorController.requiresAppRestart onto our @Observable
        // state so ContentView's banner can re-render. tor_run_main()
        // is single-shot per process; once tor exits in-process, the
        // only safe path is a user-driven app restart.
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleTorRequiresAppRestart),
            name: .pizziniTorRequiresAppRestart,
            object: nil,
        )
        // Mirror TorController.bootstrapPhaseLabel for the
        // connection-status indicator in ContactsListView.
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleTorBootstrapPhaseChanged(_:)),
            name: .pizziniTorBootstrapPhaseChanged,
            object: nil,
        )
    }

    @objc
    private func handleTorNetworkPathChanged() {
        // Notification arrives from TorController on MainActor.
        guard !relays.isEmpty else { return }
        pzLog("[pizzini] network path changed — redialing relays")
        teardownRelay(keepRetryTimer: true)
        connectRelay()
    }

    /// Sticky flag mirroring `TorController.requiresAppRestart`. Set
    /// to true once the embedded tor's NSThread reports finished —
    /// after that, no amount of reconnect is going to recover, the
    /// user has to restart. ContentView surfaces a non-dismissable
    /// banner whose "Restart Pizzini" button calls `exit(0)` (iOS
    /// auto-relaunches because the trigger was a direct user tap).
    var torRequiresAppRestart: Bool = false

    /// Mirror of `TorController.bootstrapPhaseLabel` — short
    /// user-facing string for the current bootstrap phase ("Loading
    /// directory", "Building circuit", "Connecting to relay", …).
    /// Empty until the first STATUS_CLIENT event arrives.
    /// ContactsListView renders it next to the connection spinner
    /// so the user can see the app is making progress.
    var torBootstrapPhase: String = ""

    /// Live mirror of `TorController.shared.bootstrapProgress`.
    /// Updated by the captive-portal stall watcher (which already
    /// polls progress every second) so the pill state machine can
    /// read it without a separate polling Task. Range 0-100;
    /// 100 means Tor is bootstrapped and the SOCKS port is ready.
    /// Drives the `.bootstrappingTor` branch of `pillState`.
    var torBootstrapProgress: Int = 0

    /// Latest captive-portal probe verdict. `nil` until a stalled
    /// bootstrap triggers the probe (Tor progress <50% for >30 s).
    /// Set to `.none` if the probe came back clean (Tor is just slow
    /// on this network — no banner), `.portal` to drive the "this
    /// WiFi needs a sign-in page" banner, `.networkDown` to drive
    /// the "no internet connection" banner. Reset to `nil` on every
    /// reconnect / teardown so a fresh attempt isn't gated by a
    /// stale verdict from the previous network.
    var captivePortalVerdict: CaptivePortalVerdict?

    /// Threshold for the captive-portal stall heuristic. Below this
    /// percent, Tor's bootstrap is doing essentially nothing — either
    /// the network is blocking the directory fetch (portal) or
    /// there's no connectivity at all. Above this, Tor has already
    /// completed the consensus + descriptor fetch and the slow path
    /// is somewhere we can't help with from clearnet.
    nonisolated static let captivePortalStallProgress: Int = 50
    /// How long Tor's bootstrap must stay below
    /// `captivePortalStallProgress` before the clearnet probe fires.
    /// 30 s is long enough that a normal slow cellular start finishes
    /// without ever triggering it, short enough that a user on a
    /// captive-portal WiFi sees the actionable banner quickly.
    nonisolated static let captivePortalStallSeconds: TimeInterval = 30

    /// First moment we saw Tor bootstrap progress below the stall
    /// threshold. Cleared whenever progress crosses ≥ threshold (so
    /// a normal climb past 50% never accumulates stall time) and on
    /// every relay teardown / fresh connect.
    private var captivePortalLowSince: Date?
    /// Background polling task that watches Tor bootstrap progress
    /// and fires the captive-portal probe on stall. Cancelled in
    /// `teardownRelay` and re-armed in `connectRelay`.
    private var captivePortalStallTask: Task<Void, Never>?
    /// True once the current connect cycle has fired its one probe.
    /// Sticky for the cycle so a long stall doesn't repeatedly hit
    /// `captive.apple.com` — one probe per connect attempt is
    /// enough to drive the banner, and the user's next action will
    /// reset us via teardown/reconnect.
    private var captivePortalProbeFired: Bool = false

    @objc
    private func handleTorRequiresAppRestart() {
        pzLog("[pizzini] tor daemon exited — surfacing restart CTA")
        torRequiresAppRestart = true
        // Cancel any pending auto-reconnect — it will just spin
        // forever against a dead daemon. The user has to act.
        autoReconnectTask?.cancel()
        autoReconnectTask = nil
    }

    @objc
    private func handleTorBootstrapPhaseChanged(_ notification: Notification) {
        guard let label = notification.userInfo?["label"] as? String else { return }
        torBootstrapPhase = label
    }

    /// Start watching Tor bootstrap progress for the captive-portal
    /// stall heuristic. Called from `connectRelay`; tears down its
    /// own previous task on each (re)start so a rapid reconnect
    /// cycle doesn't accumulate watchers.
    ///
    /// The watcher polls `TorController.shared.bootstrapProgress`
    /// every second. The math is intentionally simple — a Combine
    /// pipeline would let us subscribe to @Published changes but
    /// the polling cost is one Int read per second and the polling
    /// loop is easier to reason about when the relevant property
    /// already lives on an actor we have to hop to anyway.
    private func startCaptivePortalStallWatcher() {
        captivePortalStallTask?.cancel()
        captivePortalLowSince = nil
        captivePortalProbeFired = false
        captivePortalVerdict = nil
        captivePortalStallTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard let self else { return }
                if Task.isCancelled { return }
                let pct = TorController.shared.bootstrapProgress
                // Mirror the live progress onto the observable
                // `torBootstrapProgress` so the multi-state pill in
                // ContactsListView redraws as bootstrap climbs. The
                // watcher is the only periodic Tor-progress reader
                // in ChatStore — running a second polling Task just
                // for the pill would be wasteful when this one is
                // already on a 1 s tick.
                self.torBootstrapProgress = pct
                // Already fired this cycle — keep the task alive in
                // case the watcher is cancelled but skip the work.
                if self.captivePortalProbeFired { continue }
                if pct >= Self.captivePortalStallProgress {
                    // Progress climbed past the threshold — clear
                    // any accumulated stall window. A subsequent
                    // regression below the threshold restarts the
                    // clock cleanly.
                    self.captivePortalLowSince = nil
                    continue
                }
                let now = Date()
                guard let since = self.captivePortalLowSince else {
                    self.captivePortalLowSince = now
                    continue
                }
                if now.timeIntervalSince(since) >= Self.captivePortalStallSeconds {
                    self.captivePortalProbeFired = true
                    pzLog("[pizzini] tor bootstrap stalled at <\(Self.captivePortalStallProgress)% for >\(Int(Self.captivePortalStallSeconds)) s — probing captive.apple.com")
                    Task { @MainActor [weak self] in
                        let verdict = await CaptivePortalProbe.run()
                        guard let self else { return }
                        self.captivePortalVerdict = verdict
                        pzLog("[pizzini] captive portal verdict: \(verdict)")
                    }
                }
            }
        }
    }

    /// Cancel the captive-portal watcher and clear its state. Called
    /// from `teardownRelay`; the next `connectRelay` starts a fresh
    /// watcher. The verdict itself is cleared too so the UI doesn't
    /// keep showing "captive portal" after the user has switched
    /// networks and reconnected.
    private func stopCaptivePortalStallWatcher() {
        captivePortalStallTask?.cancel()
        captivePortalStallTask = nil
        captivePortalLowSince = nil
        captivePortalProbeFired = false
        captivePortalVerdict = nil
    }

    /// Refresh the transparency log from the
    /// operator's configured public URL, if the schedule allows it
    /// (`TransparencyLog.fetchIfDue`: at most one request a day, an hour
    /// after a failure, and the explicit button with a short floor).
    /// Safe to call on every reconnect: a call that is not due does
    /// nothing. Network failures and rollback rejections surface via
    /// `transparencyLogError` so the UI can render an explicit
    /// state.
    ///
    /// Runs as a detached task because the call site is the
    /// MainActor-isolated `relayClient(_:didChange:)` handler;
    /// we don't want the HTTP round-trip blocking the UI.
    func refreshTransparencyLog(reason: TransparencyLog.FetchReason = .scheduled) {
        guard TransparencyLogConfig.logURL != nil else {
            // No URL configured — leave the cached log + error
            // state alone; the UI's "not configured" branch
            // covers this case explicitly.
            return
        }
        // A wipe during the fetch cancels it (it would write the cache file the wipe just removed).
        let generation = identityGeneration
        launchIdentityBound {
            do {
                let outcome = await TransparencyLog.fetchIfDue(reason: reason)
                guard self.identityGeneration == generation else { return }
                let fresh: TransparencyLog.Snapshot
                switch outcome {
                case .notDue:
                    return
                case .updated(let snapshot):
                    fresh = snapshot
                case .failed(let error):
                    throw error
                }
                self.transparencyLog = fresh
                self.transparencyLogLastFetched = Date()
                self.transparencyLogError = nil
                pzLog(
                    "[pizzini.translog] refreshed: \(fresh.headSeq) lines, \(fresh.activeHashes.count) active, \(fresh.revoked.count) revoked",
                )
                // The log just changed — re-evaluate the attestation
                // verdict against the cached relay status. The
                // STATUS_RESPONSE and the log fetch race on reconnect;
                // whichever lands second must recompute so the stored
                // enforceable signal reflects both inputs.
                self.recomputeRelayAttestationVerdictsAfterLogChange()
            } catch let err as TransparencyLog.FetchError {
                guard self.identityGeneration == generation else { return }
                self.transparencyLogError = err
                pzLog("[pizzini.translog] fetch failed: \(err)")
                // A failed fetch means we still cannot verify — if a
                // status is cached, downgrade the verdict accordingly
                // rather than leaving a stale `.verified` standing on
                // a log we can no longer confirm.
                self.recomputeRelayAttestationVerdictsAfterLogChange()
            } catch {
                guard self.identityGeneration == generation else { return }
                self.transparencyLogError = .http(error.localizedDescription)
                pzLog("[pizzini.translog] fetch failed (unexpected): \(error)")
                self.recomputeRelayAttestationVerdictsAfterLogChange()
            }
        }
    }

    /// Outbox entry for `messageId`, if any. Used by the chat row to
    /// pick its status icon.
    func outboxEntry(forMessageId id: Data) -> OutboxEntry? {
        outbox.entries[id]
    }

    /// User-initiated retry of a stuck pending entry. The auto-retry
    /// walk already re-broadcasts on a `max(30, retries*60)` baseline;
    /// this entry-point exists so a user staring at a row that's been
    /// pending past `OutboxEntry.userRetryThreshold` can kick the
    /// re-broadcast without waiting for the next walker tick. Hits the
    /// same `broadcastToRelays` path as a fresh send and re-mints the
    /// v2 delivery token (the previous one is single-use and the
    /// chain has very likely advanced behind it).
    ///
    /// Plain-message path. Attachments use
    /// `userRetryAttachment(attachmentId:)` which re-emits only the
    /// chunks that never reached a relay (S2).
    @MainActor
    func userRetry(messageId: Data) {
        guard let entry = outbox.entries[messageId] else { return }
        // Already relayed / delivered / failed — nothing to retry.
        // The UI's `rowStatus` mapping won't expose a Retry button for
        // these states, but the entry-point stays defensive against a
        // race where the user tapped just as an ACK landed.
        guard entry.deliveredAt == nil,
              entry.failedAt == nil,
              entry.relayedAt == nil
        else { return }
        guard let idx = contactIndex(forIdentity: entry.recipientPeerId) else { return }
        guard relayState == .connected else { return }
        guard let v2 = mintV2DeliveryToken(forContactAt: idx) else {
            pzLog("[pizzini] user retry: chain missing / exhausted for \(short(entry.recipientPeerId))")
            return
        }
        let wire = HashChainToken.encode(v2)
        let count = sendSealedToRelays(
            toPeer: entry.recipientPeerId,
            sealedCiphertext: entry.sealedCiphertext,
            ttlSeconds: UInt32(entry.ttl),
            baseToken: wire,
        )
        retryCompanions(of: entry)
        var e = entry
        // Same gate as the original send path: only flip to `.relayed`
        // when bytes actually left ≥1 socket. A user-initiated retry while
        // every relay happens to be mid-rotation should NOT advance the
        // row to ✓ (F-505: the token is scrubbed once relayed).
        e.recordRetry(reachedRelay: count > 0, now: Date())
        outbox.entries[messageId] = e
        Storage.upsertOutboxEntry(e)
    }

    /// User-initiated re-send of a TTL-expired message. A queued
    /// message that aged out behind an offline peer must NOT
    /// disappear silently — the row sits at `.expired` until the
    /// user taps Try Again. This entry-point:
    ///
    ///   1. Resolves the original chat-row text via the log lookup.
    ///   2. Drops the failed outbox entry + tombstones it from
    ///      persistent storage.
    ///   3. Calls `send(_:to:)` which mints a fresh sentAt + token
    ///      and re-encrypts under the current ratchet step.
    ///
    /// Plain text messages only — chunked attachments aren't
    /// covered (an attachment that ages out is a rare case and the
    /// user can re-attach the file from disk).
    @MainActor
    func userTryAgainExpired(messageId: Data) {
        guard let entry = outbox.entries[messageId] else { return }
        guard entry.failedAt != nil || entry.hasExpired(now: Date()) else { return }
        // Never re-send a message a relay already accepted: it sits in
        // that relay's offline queue under its own (slightly later) TTL,
        // so a re-send would duplicate it at the recipient and burn a
        // fresh chain token — the same `relayedAt == nil` discipline
        // `shouldRetry` and `userRetryAttachment` enforce. A
        // relayed-then-expired row resolves to ✗ on the next retry-walk
        // tick; recovery for a genuinely lost message is a fresh compose.
        guard entry.relayedAt == nil else { return }
        guard let idx = contactIndex(forIdentity: entry.recipientPeerId) else { return }
        // Recover original text from the log row. Only plain text rows
        // carry the cleartext on disk; attachment rows have `text`
        // populated with the caption only, not the file bytes.
        guard let logRow = state.contacts[idx].log.last(where: {
            $0.side == .me && $0.messageId == messageId
        }) else { return }
        guard logRow.kind != .attachment, !logRow.text.isEmpty else { return }
        let text = logRow.text
        // Drop the failed entry so the user doesn't see two indicators
        // for the same logical message. The log row stays — sending
        // re-pushes a fresh row under a fresh TTL clock.
        outbox.entries.removeValue(forKey: messageId)
        Storage.deleteOutboxEntry(messageId: messageId)
        send(text, to: state.contacts[idx])
    }

    /// User-initiated per-chunk retry for a stuck attachment. Each
    /// chunk of a chunked attachment is already its own
    /// `OutboxEntry` — the auto-retry walker covers them
    /// individually via `shouldRetry`. This entry-point exists for
    /// the user-initiated kick that bypasses the
    /// `max(30, retries*60)` baseline.
    ///
    /// Crucially: re-emits ONLY chunks where `relayedAt` is still
    /// nil — chunks that already left the socket sit in the relay's
    /// offline queue under the existing ratchet step and re-sending
    /// them would duplicate frames at the receiver + burn extra
    /// chain tokens (audit S2: per-chunk granularity, not
    /// per-message restart).
    @MainActor
    func userRetryAttachment(attachmentId: Data) {
        guard relayState == .connected else { return }
        let stuck = outbox.entries.values.filter {
            $0.attachmentId == attachmentId
                && $0.deliveredAt == nil
                && $0.failedAt == nil
                && $0.relayedAt == nil
        }
        for entry in stuck {
            userRetry(messageId: entry.messageId)
        }
    }

    /// Forwards the APNs device token to the relay so it can wake us
    /// when a SEND lands while we're disconnected. Called by
    /// `AppDelegate` once iOS has issued a token. With multi-relay
    /// fanout (D3), the token registers on exactly ONE relay — see
    /// `pushPrimary` for the elect / re-elect rules.
    func publishPushToken(_ token: Data) {
        pushTokenCached = token
        pushPrimary?.registerPush(token: token)
    }

    // MARK: - Relay

    /// Build a target list for the current connect cycle.
    ///
    /// **Fleet mode (D5 default):** when `state.relayHost` is empty,
    /// connect to every entry in `RelayRegistry.trusted`.
    /// **BYO mode (D5 fallback):** when `state.relayHost` is set,
    /// connect to just that one host. Used by dev/test (127.0.0.1)
    /// and by communities running their own relay. BYO disables the
    /// fleet — D3 fanout only spans the bundled list, not the
    /// user-typed override.
    private func relayTargets() -> [RelayDescriptor] {
        let trimmed = state.relayHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return RelayRegistry.trusted
        }
        // D1 Tor-only: a BYO override that doesn't canonicalise to a
        // valid v3 onion gets rejected; the fleet stays the fallback.
        // The init-time migration above usually wipes such a value
        // first, but we double-guard here in case `setRelayHost` is
        // ever bypassed (e.g. a future direct mutation of `state`).
        guard let canonical = OnionHost.canonical(trimmed) else {
            pzLog("[pizzini] BYO relayHost (len=\(trimmed.count)) failed onion validation; using fleet")
            return RelayRegistry.trusted
        }
        return [RelayDescriptor(label: String(localized: "Custom relay", comment: "Name of a user-entered relay server shown in Settings and Diagnostics"), host: canonical, port: Self.relayPort)]
    }

    func connectRelay() {
        guard relayHolds.isEmpty else {
            pzLog("[pizzini] relay connect skipped: hold \(relayHolds.map(\.rawValue).sorted())")
            return
        }
        guard let session else { return }
        // Wipe the previous fleet completely before standing up new
        // clients. The clear-delegate-before-disconnect dance from
        // the single-relay era is preserved (see comment in
        // `teardownRelay`); without it, a dying client's `.idle`
        // callback can clobber the fresh fleet's aggregated state
        // moments after we've replaced it.
        teardownRelay(keepRetryTimer: true)
        guard
            let myId = myIdentityPublicCached ?? (try? session.identityPublic()),
            let verifyKey = try? session.deliveryTokenVerifyKey()
        else {
            return
        }
        let targets = relayTargets()
        // Speculative HSFETCH: tell TorController about every onion
        // we're about to dial so it can fetch HS descriptors in
        // parallel with bootstrap. Each RelayClient still calls
        // `prepareHiddenService` on its own; those calls short-
        // circuit through TorController.preparedOnions once these
        // speculative fetches complete.
        TorController.shared.primeOnions(targets.map { $0.host })
        // Strong capture for HELLO signing — RelayClient lifetime is
        // bounded by the fleet we're building; `teardownRelay` clears
        // the array on identity reset, and the captured closure is
        // then harmless.
        let signingSession = session
        for descriptor in targets {
            let client = RelayClient(
                myIdentity: myId,
                myDeliveryTokenVerifyKey: verifyKey,
                deviceID: devices.localDevice,
                taggedSigner: { payload, tag in
                    // HELLO signatures are domain-separated by the HELLO tag of
                    // the version in use (version 3 or 4). The FFI prepends
                    // `u16(tag_len) || tag` before signing.
                    try? signingSession.identitySign(payload, contextTag: tag)
                },
            )
            // Version 4 HELLO: the device key, the newest list and the device signature
            // (docs/PROTOCOL.md 7.13.2). Read at each HELLO, because the list changes.
            client.deviceAuth = {
                guard let devicePub = try? signingSession.devicePublic() else { return nil }
                return RelayClient.DeviceHelloAuth(
                    devicePublic: devicePub,
                    list: signingSession.peerListWire(identity: myId) ?? Data(),
                    sign: { payload, tag in try? signingSession.deviceSign(payload, contextTag: tag) }
                )
            }
            // Version 5 HELLO (docs/PROTOCOL.md 7.14.5), inside the post-quantum channel only: the certificate of `Q_id` and
            // its signature. Used for a relay that has pinned channel keys (`RelayChannelKeys`) and an account that has a
            // `Q_id`; otherwise `RelayClient` sends version 4.
            client.pqAuth = {
                guard let cert = signingSession.pqCertificate() else { return nil }
                return RelayClient.PQHelloAuth(certificate: cert, sign: { signingSession.pqSignRelayHello($0) })
            }
            client.helloVersion = helloVersion(forHost: descriptor.host)
            client.delegate = self
            relays.append(client)
            relayDescriptors.append(descriptor)
            perRelayState[descriptor.host] = .idle
            pzLog("[pizzini] connecting to \(descriptor.label) @ \(descriptor.host):\(descriptor.port)")
            client.connect(to: descriptor.host, port: descriptor.port)
        }
        // Push primary is re-elected lazily as relays cross into
        // `.connected`; the first one to land wins. See
        // `electPushPrimary` / the `didChange` delegate path.
        pushPrimary = nil
        scheduleRetryTimer()
        // Re-arm the captive-portal stall watcher for this connect
        // cycle. The watcher clears any stale verdict from the
        // previous network so a portal banner left behind by an old
        // WiFi can't outlive the reconnect.
        startCaptivePortalStallWatcher()
    }

    /// Elect the push-token primary. Called whenever a relay
    /// transitions in or out of `.connected`. Picks the first ready
    /// relay (deterministic per session, since `relays` retains the
    /// `relayTargets()` order) and registers our cached APNs token
    /// against it.
    ///
    /// Every connected relay independently evaluates `maybe_send_push`
    /// on every inbound SEND for us, so the invariant is hard: at most
    /// ONE relay may ever hold our push token, or the recipient gets a
    /// duplicate APNs wake-up — and a duplicate NSE badge bump — per
    /// stale-token relay per message. The hazard case: a relay that
    /// was primary loses its connection (the DEREGISTER_PUSH cannot be
    /// sent), then later reconnects while a *different* relay is now
    /// primary. The old "DEREGISTER only the immediately-previous
    /// primary, only when the primary changes" rule never cleaned that
    /// relay up — its reconnect does not change `pushPrimary` — so its
    /// stale token lingered until the relay-side 30-day TTL purge: N
    /// duplicate pushes per message for up to a month.
    ///
    /// So this runs unconditionally on every call, *before* the
    /// early-return, and DEREGISTERs every relay that is not the
    /// elected primary — connected or not. `deregisterPush` clears the
    /// per-client cached intent (`pushToken`) even while offline, so a
    /// reconnecting ex-primary does not re-register itself, and sends
    /// the wire DEREGISTER to any relay that is connected. It is
    /// idempotent and a no-op on a relay that holds nothing.
    private func electPushPrimary() {
        let firstReady = readyRelays.first
        // Enforce "at most one relay holds our token" on every call.
        // A non-primary relay reconnecting does not change
        // `pushPrimary`, so this must run before the early-return
        // below or a reconnected ex-primary is never cleaned up.
        for relay in relays where relay !== firstReady {
            relay.deregisterPush()
        }
        guard firstReady !== pushPrimary else { return }
        pushPrimary = firstReady
        if let token = pushTokenCached, let primary = firstReady {
            primary.registerPush(token: token)
        }
    }

    /// Aggregate the per-relay states into the single value the UI
    /// reads via `relayState`. Rules, in priority order:
    ///   1. **Any** ready → `.connected`.
    ///   2. **Any** in `.connectingToTor` → take the max progress
    ///      across the fleet. (In practice every client shares the
    ///      same `TorController` singleton, so progress is uniform;
    ///      `max` is the safe choice if that ever changes.)
    ///   3. **Any** `.connecting` → `.connecting`.
    ///   4. **All** failed → `.failed(merged-message)`.
    ///   5. Otherwise → `.idle`.
    ///
    /// "Any ready wins" is the contract D3 hangs on — the user only
    /// cares that we can send + receive, not how many redundant routes
    /// are alive. The actual aggregation lives in
    /// `Self.aggregateRelayState(states:)` so tests can pin the
    /// "N-1 of N healthy stays .connected" invariant without spinning
    /// up a ChatStore + RelayClient fleet.
    private func aggregateRelayState() -> RelayClient.State {
        Self.aggregateRelayState(states: relays.map { $0.state })
    }

    /// Pure aggregation: same rules as `aggregateRelayState()` but
    /// operates on a plain `[RelayClient.State]` snapshot so it can
    /// be exercised in unit tests. `public nonisolated` so the iOS
    /// app's test target can pin the N-1-of-N invariant — this is
    /// the only load-bearing behaviour of multi-relay fanout from
    /// the user's perspective.
    public nonisolated static func aggregateRelayState(
        states: [RelayClient.State],
    ) -> RelayClient.State {
        guard !states.isEmpty else { return .idle }
        if states.contains(where: { $0 == .connected }) {
            return .connected
        }
        let torProgresses: [Int] = states.compactMap { s in
            if case let .connectingToTor(p) = s { return p }
            return nil
        }
        if let p = torProgresses.max() {
            return .connectingToTor(progress: p)
        }
        if states.contains(where: { $0 == .connecting }) {
            return .connecting
        }
        let failures: [String] = states.compactMap { s in
            if case let .failed(msg) = s { return msg }
            return nil
        }
        if failures.count == states.count, let first = failures.first {
            // De-dup identical messages (e.g. "Tor bootstrap failed:
            // …" reported by N clients sharing one TorController),
            // preserving the FLEET order so the rendered string is
            // stable across re-renders. Using `Set` would shuffle
            // the dedup output every time the view recomputed,
            // producing visible flicker in DiagnosticsView /
            // Settings → Relays.
            var seen = Set<String>()
            var unique: [String] = []
            for msg in failures where seen.insert(msg).inserted {
                unique.append(msg)
            }
            // Bound the joined string so a runaway NWError
            // description (NWConnection occasionally yields
            // multi-hundred-byte messages embedding onion
            // hostnames and POSIX strerror strings) cannot
            // unboundedly inflate the user-visible diagnostic.
            // 240 chars is enough for two full RFC 1928 §6
            // names plus a separator without overrunning the
            // single-line Settings row. Anything longer is
            // truncated with an ellipsis; the full per-relay
            // error remains visible on each relay's expand row.
            let joined = unique.count == 1
                ? first
                : unique.joined(separator: " / ")
            let bounded = Self.boundedFailureString(joined)
            return .failed(bounded)
        }
        return .idle
    }

    /// Schedule the next silent retry of a single failed relay.
    /// Called from the per-relay state-change handler when a relay
    /// hits `.failed` and the aggregate fleet is still serving
    /// traffic. The task re-dials the same descriptor after the
    /// computed backoff; on success the relay's `.connected` event
    /// clears the per-relay backoff and the dead route is silently
    /// back in the fanout set. Aggregate-`.failed` retries are
    /// handled separately by `handleAggregateRelayStateTransition`
    /// and use the louder, user-visible reconnect-or-give-up loop.
    private func scheduleSilentPerRelayRetry(host: String, refused: Bool = false) {
        // Cancel any in-flight retry task for this host — a new
        // `.failed` event supersedes the previous one's pending tick.
        perRelayRetryTasks[host]?.cancel()
        let current = perRelayBackoff[host] ?? Self.perRelayBackoffFloor
        var decision = Self.computePerRelayRetryDecision(currentBackoff: current)
        // A relay that refused this account's post-quantum identity only changes its mind with time (the pin lapses in at most
        // seven days), so hammering it every minute helps nobody: wait an hour and start the backoff over afterwards.
        if refused {
            decision = PerRelayRetryDecision(delaySeconds: Self.pqRefusalRetryDelay, nextBackoff: Self.perRelayBackoffFloor)
        }
        perRelayBackoff[host] = decision.nextBackoff
        pzLog("[pizzini] silent per-relay retry for \(host.prefix(8))… in \(Int(decision.delaySeconds)) s (next backoff \(Int(decision.nextBackoff)) s)")
        perRelayRetryTasks[host] = Task { @MainActor [weak self] in
            let nanos = UInt64(decision.delaySeconds * 1_000_000_000)
            try? await Task.sleep(nanoseconds: nanos)
            guard let self else { return }
            if Task.isCancelled { return }
            // Recheck — the relay or the whole fleet may have been
            // torn down or already reconnected between schedule and
            // fire. Look up the live RelayClient + descriptor by
            // host so a fleet rebuild between schedule and fire
            // doesn't hit a stale pointer.
            guard let idx = self.relayDescriptors.firstIndex(where: { $0.host == host }),
                  idx < self.relays.count
            else { return }
            let client = self.relays[idx]
            // If this client is already connected (or actively
            // re-dialing), don't punch it back into a fresh dial
            // and reset its in-progress connect.
            if case .connected = client.state { return }
            if case .connecting = client.state { return }
            if case .connectingToTor = client.state { return }
            let descriptor = self.relayDescriptors[idx]
            pzLog("[pizzini] silent retry firing for \(host.prefix(8))…")
            client.connect(to: descriptor.host, port: descriptor.port)
        }
    }

    /// Cancel and clear a single host's pending retry. Called when
    /// the host crosses back into `.connected` (the dead route is
    /// alive again — drop the backoff state so the NEXT outage starts
    /// fresh from the floor) and from `teardownRelay`.
    private func clearPerRelayRetry(host: String) {
        perRelayRetryTasks[host]?.cancel()
        perRelayRetryTasks.removeValue(forKey: host)
        perRelayBackoff.removeValue(forKey: host)
    }

    /// Hard cap on the user-visible aggregated failure string. See
    /// `aggregateRelayState`. Public-on-the-class for tests.
    nonisolated static let maxAggregatedFailureLength: Int = 240
    nonisolated static func boundedFailureString(_ s: String) -> String {
        if s.count <= maxAggregatedFailureLength { return s }
        let head = s.prefix(maxAggregatedFailureLength - 1)
        return "\(head)…"
    }

    /// Coarse health snapshot of a single relay, as seen by the
    /// pill state machine. Strips the failure-string detail so the
    /// pill function stays pure-data and Equatable for tests.
    public nonisolated enum RelayHealth: Equatable, Sendable {
        case bootstrapping(progress: Int)
        case connecting
        case connected
        case failed
        case idle

        /// Project a full `RelayClient.State` down to the coarse
        /// pill input. The failure-message string is dropped — the
        /// pill renders one fleet-level label, not per-relay error
        /// detail.
        public init(_ state: RelayClient.State) {
            switch state {
            case .connectingToTor(let p): self = .bootstrapping(progress: p)
            case .connecting:             self = .connecting
            case .connected:              self = .connected
            case .failed:                 self = .failed
            case .idle:                   self = .idle
            }
        }
    }

    /// Multi-state connection pill. Driven by a pure derivation
    /// function so every branch can be unit-pinned without spinning
    /// up a ChatStore + a Tor instance. The pill is the user's only
    /// continuous signal of whether Pizzini can send and receive,
    /// and the load-bearing copy bug (`version = "0.0.0"`) escaped
    /// for months because nothing pinned the rendered string. Each
    /// case maps 1:1 to a tint colour and a piece of copy; the
    /// derivation is pure on top of two inputs (Tor bootstrap
    /// percent + the coarse relay-health array).
    public enum PillState: Equatable, Sendable {
        /// Tor's bootstrap is still in flight. `progress` is the
        /// latest BOOTSTRAP STATUS_CLIENT integer, 0–100.
        case bootstrappingTor(progress: Int)
        /// Tor is up. SOCKS dials to the .onion fleet are in flight
        /// and zero relays have reached `.connected` yet.
        case connectingRelays(connected: Int, total: Int)
        /// Every relay in the fleet is `.connected`. Auto-hides
        /// after a 2-second grace so the pill confirms "we made it"
        /// before disappearing.
        case connected
        /// At least one relay is `.connected` and at least one is
        /// NOT — the fleet has degraded redundancy but the user
        /// has working send/receive. Surface so the user knows
        /// retries are happening; the silent per-relay retry will
        /// flip back to `.connected` on its own once the dead route
        /// recovers.
        case partial(connected: Int, total: Int)
        /// Every relay failed. The user can tap to re-dial; auto-
        /// reconnect is also in flight in the background, but the
        /// pill becomes a tap target so the user isn't stuck
        /// waiting if they want to retry now.
        case failed
        /// Pre-connection: fleet built, no relay has started
        /// dialing yet. Brief — the next state transition is
        /// usually `.bootstrappingTor` within a frame or two.
        case idle

        /// Visual tint bucket. The capsule background renders one
        /// of three colours so the user can read the pill at a
        /// glance even without parsing the label. Grey = working
        /// on it (pre-network); amber = working on it (network
        /// reachable, dialing); green = healthy; red = the user
        /// needs to act.
        public enum Tint: Equatable, Sendable {
            case grey
            case amber
            case green
            case red
        }

        public var tint: Tint {
            switch self {
            case .bootstrappingTor, .idle:        return .grey
            case .connectingRelays, .partial:     return .amber
            case .connected:                      return .green
            case .failed:                         return .red
            }
        }

        /// User-facing label for this state. Strings are pinned in
        /// `PillStateLabelTests`; a copy edit must update the test
        /// at the same time.
        public var label: String {
            switch self {
            case .bootstrappingTor(let p):
                return p > 0
                    ? String(localized: "Connecting to Tor \(p)%", comment: "Connection status pill at the top of the chat list. The placeholder is the bootstrap progress percentage")
                    : String(localized: "Connecting to Tor", comment: "Connection status pill at the top of the chat list while Tor is starting")
            case .connectingRelays(_, let total):
                // Mid-dial: `connected` is always 0 here (the
                // derivation guarantees it — once any relay is
                // `.connected`, the state is `.connected` or
                // `.partial`, never `.connectingRelays`). Parens
                // disambiguate the count from a generic mid-loading
                // "0 of N" string.
                return String(localized: "Connecting to relays (0/\(total))", comment: "Connection status pill at the top of the chat list. The placeholder is the number of relay servers being contacted")
            case .connected:
                return String(localized: "Connected", comment: "Connection status pill at the top of the chat list when all relays are reachable")
            case .partial(let connected, let total):
                return String(localized: "\(connected)/\(total) relays online", comment: "Connection status pill at the top of the chat list. First placeholder is the number of reachable relays, second the total number of relays")
            case .failed:
                return String(localized: "Couldn't connect — tap to retry", comment: "Connection status pill at the top of the chat list after the connection failed. Tapping it retries")
            case .idle:
                return String(localized: "Starting", comment: "Connection status pill at the top of the chat list before any connection attempt has begun")
            }
        }

        /// True when tapping the pill should kick a manual
        /// reconnect. Only `.failed` is tap-actionable — the other
        /// states are self-resolving and a tap would just thrash
        /// the in-flight dial.
        public var isTappable: Bool {
            if case .failed = self { return true }
            return false
        }
    }

    /// Pure derivation of the pill state from the two raw inputs:
    /// Tor's bootstrap percent and the coarse per-relay health
    /// array. The relay-state aggregation is part of this function
    /// so the pill never disagrees with the underlying fleet (a
    /// subtle bug class: aggregator says `.connected` but pill
    /// says `.partial` because they were computed from different
    /// snapshots).
    ///
    /// Order of evaluation:
    ///   1. If bootstrap < 100 AND no relay has yet reached
    ///      `.connected`, we're in the bootstrap phase.
    ///      `.bootstrappingTor`.
    ///   2. Otherwise, count connected vs total:
    ///      • 0 / N with N > 0 and any non-failed → connectingRelays
    ///      • all N failed → failed
    ///      • all N connected → connected
    ///      • 1..<N connected → partial
    ///   3. Empty fleet → idle (the brief teardown→connectRelay
    ///      window has zero relays).
    public nonisolated static func pillState(
        bootstrap: Int,
        relays: [RelayHealth],
    ) -> PillState {
        let total = relays.count
        let connected = relays.filter { $0 == .connected }.count
        let failed = relays.filter { $0 == .failed }.count
        // Bootstrap phase: tor isn't ready yet AND nothing is up.
        // Once at least one relay reaches `.connected`, we leave
        // the bootstrap branch even if the percent is still <100
        // (which can happen briefly on a warm reconnect).
        if bootstrap < 100, connected == 0 {
            // Only show the bootstrap pill while at least one
            // relay is actively in the bootstrap phase (or we
            // haven't started dialing yet). If the fleet is
            // entirely `.failed` we want the failed pill, not
            // a stuck-at-N% bootstrap label.
            if total == 0 || failed < total {
                return .bootstrappingTor(progress: bootstrap)
            }
        }
        if total == 0 {
            return .idle
        }
        if failed == total {
            return .failed
        }
        if connected == 0 {
            // Tor is up (or close to it) but no SOCKS handshake
            // has completed yet.
            return .connectingRelays(connected: 0, total: total)
        }
        if connected == total {
            return .connected
        }
        return .partial(connected: connected, total: total)
    }

    /// **D3 broadcaster.** Invoke `body` on every currently-ready
    /// relay. Returns the count for callers that want to know whether
    /// at least one delivery path succeeded.
    ///
    /// The "currently-ready" set is sampled once and held for the
    /// duration of the call — a relay that drops mid-loop is treated
    /// as still-ready (NWConnection's send completion will surface
    /// the error and the retry walk picks it up later); a relay that
    /// arrives mid-loop misses this round (it'll catch the next
    /// outbox tick). Both behaviours match the single-relay semantics
    /// the call-sites were originally written against.
    @discardableResult
    func broadcastToRelays(_ body: (RelayClient) -> Void) -> Int {
        let ready = readyRelays
        for r in ready { body(r) }
        return ready.count
    }

    /// Like `broadcastToRelays`, but only through relays whose connection can
    /// address `device` (a version 3 connection reaches device 1 only), and the
    /// count is of those relays. A frame for a device no ready relay can reach
    /// is not sent, and the caller sees 0.
    @discardableResult
    func broadcastToRelays(supporting device: UInt8, _ body: (RelayClient) -> Void) -> Int {
        let ready = readyRelays.filter { $0.canAddress(device: device) }
        for r in ready { body(r) }
        return ready.count
    }

    /// Conservative trust policy (the table lives in
    /// `TransparencyLog.outboundAllowed`):
    /// - a program the operator revoked => do not send through it, on
    ///   any relay;
    /// - no answer yet on a built-in relay => do not send through it;
    /// - mismatch (a program this app does not know) or unverifiable
    ///   => warn but continue, so a newer relay or a temporary log lookup
    ///   failure does not brick connectivity;
    /// - custom relays => warn but continue, because they are not
    ///   required to appear in the bundled operator's log.
    nonisolated static func shouldUseRelayForOutbound(
        isBundledRelay: Bool,
        verdict: RelayAttestationVerdict
    ) -> Bool {
        TransparencyLog.outboundAllowed(verdict: verdict, isBundled: isBundledRelay)
    }

    /// The attestation verdict last recorded for `host` (`.notEvaluated` before its first status response).
    func attestationVerdict(forHost host: String) -> RelayAttestationVerdict {
        relayAttestationVerdictsByHost[host] ?? .notEvaluated
    }

    private func isBundledRelay(_ descriptor: RelayDescriptor) -> Bool {
        let inFleetMode = state.relayHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        guard inFleetMode else { return false }
        return RelayRegistry.trusted.contains {
            $0.host == descriptor.host && $0.port == descriptor.port
        }
    }

    private func recomputeRelayAttestationVerdictsAfterLogChange() {
        for (host, status) in relayStatusesByHost {
            relayAttestationVerdictsByHost[host] = computeAttestationVerdict(for: status)
        }
        if let status = relayStatus {
            relayAttestationVerdict = computeAttestationVerdict(for: status)
            pzLog("[pizzini] relay attestation verdict (post-log-refresh): \(relayAttestationVerdict)")
        }
    }

    /// v2 SEND/ACK fanout uses one persisted base token cursor but a
    /// different chain selector per relay. Relay A sees only its
    /// scoped chain ID, so replaying the bearer presentation to relay
    /// B does not find B's registered chain state.
    private func relayScopedV2TokenWire(_ baseTokenWire: Data, for relay: RelayClient) -> Data {
        guard let token = HashChainToken.decode(baseTokenWire) else {
            return baseTokenWire
        }
        return HashChainToken.encode(HashChainToken.relayScopedToken(
            token,
            relayNamespace: relay.deliveryTokenNamespace,
        ))
    }

    @discardableResult
    func sendSealedToRelays(
        toPeer peer: Data,
        toDevice device: UInt8 = 1,
        sealedCiphertext: Data,
        ttlSeconds: UInt32,
        baseToken: Data
    ) -> Int {
        broadcastToRelays(supporting: device) {
            $0.sendSealed(
                toPeer: peer,
                toDevice: device,
                sealedCiphertext: sealedCiphertext,
                ttlSeconds: ttlSeconds,
                token: relayScopedV2TokenWire(baseToken, for: $0),
            )
        }
    }

    @discardableResult
    func sendAckToRelays(
        toPeer peer: Data,
        toDevice device: UInt8 = 1,
        sealedCiphertext: Data,
        ttlSeconds: UInt32,
        baseToken: Data
    ) -> Int {
        broadcastToRelays(supporting: device) {
            $0.sendAck(
                toPeer: peer,
                toDevice: device,
                sealedCiphertext: sealedCiphertext,
                ttlSeconds: ttlSeconds,
                token: relayScopedV2TokenWire(baseToken, for: $0),
            )
        }
    }

    private func scheduleRetryTimer() {
        retryTimer?.invalidate()
        // 30s matches the OutboxEntry.shouldRetry minimum baseline so
        // every wake-up is actionable on at least the freshest entry.
        let timer = Timer(timeInterval: 30, repeats: true) { [weak self] _ in
            guard let self else { return }
            DispatchQueue.main.async {
                self.runRetryWalk()
            }
        }
        timer.tolerance = 5
        RunLoop.main.add(timer, forMode: .common)
        retryTimer = timer
    }

    /// Drive the auto-reconnect state machine from each per-relay
    /// `.didChange` event. The contract:
    ///
    ///   * On the FIRST transition into `.failed` (i.e. the previous
    ///     aggregate was not failed), arm `autoReconnectTask` with
    ///     the current `autoReconnectBackoff`, then double the
    ///     backoff for the next attempt (capped at the ceiling).
    ///   * On transition into `.connected`, reset the backoff to
    ///     the floor and cancel any pending task.
    ///   * Other transitions are no-ops — a flap within `.connecting`
    ///     states is normal during a Tor bootstrap and shouldn't
    ///     accumulate backoff.
    ///
    /// The handler runs on MainActor (called from the `relayClient`
    /// delegate hop), so direct property mutation is sound.
    private func handleAggregateRelayStateTransition(
        from prev: RelayClient.State,
        to next: RelayClient.State,
    ) {
        switch next {
        case .connected:
            // A `.connected` aggregate means at least one relay
            // ack'd our HELLO. This is the only place where the
            // backoff + streak should reset — a flaky relay
            // bouncing us through `.failed → .connecting → .failed`
            // without ever reaching `.connected` should keep
            // draining the streak so the user eventually sees the
            // Reconnect button.
            autoReconnectTask?.cancel()
            autoReconnectTask = nil
            autoReconnectBackoff = Self.autoReconnectBackoffFloor
            autoReconnectFailureStreak = 0
            manualReconnectRequired = false
        case .failed:
            // Already failed previously? Don't double-arm — there's
            // already a task in flight. (The existing task will
            // re-fire connectRelay on its own deadline.)
            if case .failed = prev { return }
            let decision = Self.computeAutoReconnectDecision(
                previousStreak: autoReconnectFailureStreak,
                currentBackoff: autoReconnectBackoff,
            )
            autoReconnectFailureStreak = decision.newStreak
            switch decision.action {
            case .requireManual:
                pzLog("[pizzini] aggregate state .failed; auto-reconnect cap reached (\(self.autoReconnectFailureStreak)/\(Self.autoReconnectMaxConsecutiveFailures)) — surfacing Reconnect button")
                manualReconnectRequired = true
                autoReconnectTask?.cancel()
                autoReconnectTask = nil
            case let .scheduleRetry(delay, nextBackoff):
                pzLog("[pizzini] aggregate state .failed; auto-reconnecting in \(Int(delay)) s (attempt \(self.autoReconnectFailureStreak)/\(Self.autoReconnectMaxConsecutiveFailures))")
                autoReconnectBackoff = nextBackoff
                autoReconnectTask?.cancel()
                autoReconnectTask = Task { @MainActor [weak self] in
                    let nanos = UInt64(delay * 1_000_000_000)
                    try? await Task.sleep(nanoseconds: nanos)
                    guard let self else { return }
                    if Task.isCancelled { return }
                    // Re-check state — the user might have manually
                    // reconnected, or the prior attempt might have
                    // self-recovered between schedule and fire.
                    if case .failed = self.relayState {
                        pzLog("[pizzini] auto-reconnect firing")
                        self.connectRelay()
                    }
                }
            }
        case .idle, .connecting, .connectingToTor:
            // No-op. A transient drop through `.connecting` between
            // two `.connected` states is normal during Tor circuit
            // rebuilds; the backoff stays where it is so the NEXT
            // genuine failure doesn't restart from 5 s.
            break
        }
    }

    /// Force-rebuild every RelayClient. Bound to the Settings →
    /// Relays → "Reconnect now" button AND the contacts-toolbar
    /// "tap to reconnect" pill. Useful when a Tor circuit gets
    /// stuck on a slow guard and the user wants to retry without
    /// re-launching. Tor itself stays bootstrapped if it was
    /// already (the second `connect()` reuses the cached SOCKS
    /// port), so the second cycle is sub-5 s on healthy networks.
    ///
    /// Acts on every state EXCEPT `.connected` (where there's
    /// nothing to retry). A user tapping "Reconnect now" while
    /// the state is `.connecting` / `.connectingToTor` / `.idle`
    /// means an in-flight bootstrap is taking too long — the
    /// user explicitly asked for a fresh attempt; dropping it
    /// and redialing is exactly what they want. Prior version
    /// silently no-op'd on those states, surfacing as "I tap the
    /// button and nothing happens" (real-device report
    /// 2026-05-14: connecting hung ~2 min, tapping Reconnect did
    /// nothing).
    func forceReconnectRelays() {
        switch relayState {
        case .connected:
            pzLog("[pizzini] reconnect requested but already connected; ignoring")
        case .failed, .connecting, .connectingToTor, .idle:
            pzLog("[pizzini] manual reconnect requested (was \(relayState))")
            // Reset auto-reconnect backoff AND the consecutive-
            // failure streak: the user's explicit intervention is a
            // fresh slate. Without resetting the streak, hitting
            // Reconnect when `manualReconnectRequired == true`
            // would just spin once and re-surface the button.
            autoReconnectBackoff = Self.autoReconnectBackoffFloor
            autoReconnectFailureStreak = 0
            manualReconnectRequired = false
            connectRelay()
        }
    }

    /// Apply a BYO relay-host override (D5 fallback). Pass an empty
    /// string to clear the override and fall back to the bundled
    /// fleet. Non-empty values must canonicalise to a valid v3
    /// onion (`OnionHost.canonical`); anything else is rejected so
    /// the user can never accidentally downgrade the app to a
    /// clear-text TCP dial. Returns `true` on success, `false` on
    /// validation failure (the existing setting is left untouched).
    @discardableResult
    func setRelayHost(_ host: String) -> Bool {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            guard !state.relayHost.isEmpty else { return true }
            state.relayHost = ""
            Storage.upsertSettings(state)
            connectRelay()
            return true
        }
        guard let canonical = OnionHost.canonical(trimmed) else {
            return false
        }
        guard canonical != state.relayHost else { return true }
        state.relayHost = canonical
        Storage.upsertSettings(state)
        connectRelay()
        return true
    }

    /// Cleanly tear down the relay socket as the app moves to
    /// background. iOS suspends networking shortly after background;
    /// keeping a half-dead NWConnection across suspension produces
    /// stale `.failed` callbacks that surface only on the *next*
    /// foreground (red → green → red flapping). Closing here avoids
    /// the race entirely.
    ///
    /// Tor is held open for `torBackgroundGrace` seconds after the
    /// relay socket closes. That window covers the existing
    /// `retryTimer` outbox-drain ticks that may want to reopen the
    /// relay one last time before iOS suspends us. If iOS suspends
    /// us before the grace expires, the scheduled stop never fires
    /// — that's fine, the singleton's pendingBootstrap is cleared
    /// on the next foreground bootstrap() call.
    func disconnectForBackground() {
        guard !relays.isEmpty else { return }
        pzLog("[pizzini] backgrounding — relay teardown scheduled in \(Int(Self.backgroundRelayGrace)) s, tor stop in \(Int(Self.torBackgroundGrace)) s")
        scheduleRelayTeardown()
        scheduleTorBackgroundStop()
    }

    /// Background grace before the RELAY SOCKET is torn down.
    /// Shorter than `torBackgroundGrace` because we want to give
    /// iOS room to soft-background us briefly (app-switcher peek,
    /// Control Centre pull-down, glancing at a push notification)
    /// without firing a teardown → reconnect cycle the user sees
    /// as a "Connecting…" flash on the global status bar. 10 s is
    /// well inside iOS's "definitely not suspended yet" envelope
    /// (~30 s on healthy devices); if the user comes back within
    /// the window AND the socket is still `.connected`, we skip
    /// the reconnect entirely and the foreground transition is
    /// visually instant.
    private static let backgroundRelayGrace: TimeInterval = 10

    /// Background grace before Tor itself is stopped. 30 s lines up
    /// with iOS's standard "soft background" allowance and the
    /// 30-second retry-walk cadence in `scheduleRetryTimer`.
    private static let torBackgroundGrace: TimeInterval = 30

    /// Pending background-stop. Re-entering foreground cancels it so
    /// we don't tear down Tor right after the user comes back. The
    /// concrete value is a `DispatchWorkItem` we can cancel by
    /// reference — `asyncAfter` alone has no cancellation handle.
    private var torStopWorkItem: DispatchWorkItem?

    /// Pending relay-socket teardown. Same cancellation pattern as
    /// `torStopWorkItem`. Distinct from it because the relay-socket
    /// grace is shorter (10 s) than the tor grace (30 s) — we want
    /// to tolerate a quick app-switcher peek without a reconnect
    /// flash, but a longer background should still let the socket
    /// die cleanly before iOS suspends us.
    private var relayTeardownWorkItem: DispatchWorkItem?

    private func scheduleTorBackgroundStop() {
        torStopWorkItem?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard self != nil else { return }
            pzLog("[pizzini] tor stop (background grace expired)")
            TorController.shared.stop()
        }
        torStopWorkItem = work
        DispatchQueue.main.asyncAfter(deadline: .now() + Self.torBackgroundGrace, execute: work)
    }

    private func cancelTorBackgroundStop() {
        torStopWorkItem?.cancel()
        torStopWorkItem = nil
    }

    private func scheduleRelayTeardown() {
        relayTeardownWorkItem?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            guard !self.relays.isEmpty else { return }
            pzLog("[pizzini] relay teardown (background grace expired)")
            self.teardownRelay()
            self.relayTeardownWorkItem = nil
        }
        relayTeardownWorkItem = work
        DispatchQueue.main.asyncAfter(deadline: .now() + Self.backgroundRelayGrace, execute: work)
    }

    private func cancelRelayTeardown() {
        relayTeardownWorkItem?.cancel()
        relayTeardownWorkItem = nil
    }

    /// F-704: shared disconnect path used by `disconnectForBackground`
    /// AND `resetIdentity`. The earlier asymmetry — where `resetIdentity`
    /// only called `relay?.disconnect()` and relied on the next
    /// `connectRelay()` to clear delegate / timer / `self.relay` — was
    /// not exploitable but was a refactor trip-wire: any future `await`
    /// inserted between disconnect and reconnect could let a queued
    /// retry tick fire on the OLD client with the new outbox state. Make
    /// the cleanup symmetric and explicit.
    func teardownRelay(keepRetryTimer: Bool = false) {
        for r in relays {
            r.delegate = nil
            r.disconnect()
        }
        relays.removeAll()
        relayDescriptors.removeAll()
        perRelayState.removeAll()
        pqRefusals.removeAll()
        // The clients above no longer report their state, so end their connections here.
        chainReannouncer.disconnectedAll()
        pushPrimary = nil
        relayState = .idle
        if !keepRetryTimer {
            retryTimer?.invalidate()
            retryTimer = nil
        }
        // Cancel any pending auto-reconnect task — `connectRelay()`
        // (the only caller besides the cleanup paths) will fire its
        // own fresh attempt synchronously, and on `resetIdentity`
        // we don't want a stale auto-reconnect resurrecting the
        // fleet after the wipe.
        autoReconnectTask?.cancel()
        autoReconnectTask = nil
        // Cancel every pending per-relay silent retry; the fresh
        // fleet about to be built (or the identity wipe) makes
        // their captured host references stale.
        for task in perRelayRetryTasks.values {
            task.cancel()
        }
        perRelayRetryTasks.removeAll()
        perRelayBackoff.removeAll()
        // Tear down the captive-portal watcher and clear any stale
        // verdict — a banner from the previous network must not
        // outlive the reconnect.
        stopCaptivePortalStallWatcher()
        // Drop per-host attestation state. These dicts are keyed by
        // host, so without this a previously-`.verified` built-in relay
        // would be re-admitted for outbound the instant it reconnects —
        // before the fresh STATUS_REQUEST issued on `.connected` has a
        // chance to re-evaluate it. A reconnecting host must re-attest
        // from `.notEvaluated`, which `shouldUseRelayForOutbound` treats
        // as fail-closed for built-in relays. (The live-socket-survives
        // foreground path does not call teardownRelay, so a connection
        // that never dropped keeps its verdict.)
        relayAttestationVerdictsByHost.removeAll()
        relayStatusesByHost.removeAll()
    }

    /// Foreground-entry handler. Three cases:
    ///
    /// 1. **Inside the relay grace window AND socket still
    ///    `.connected`.** The teardown timer hadn't fired yet, the
    ///    socket survived the brief background (iOS hasn't suspended
    ///    us in this window), and there's nothing to do — cancel the
    ///    teardown, leave the live socket in place. User gets
    ///    visually instant foreground entry, no `Connecting…` flash.
    ///
    /// 2. **Inside the window BUT socket isn't `.connected`.** The
    ///    socket dropped during background (rare — usually means a
    ///    cover-frame send failed mid-suspend, surfacing as `.failed`
    ///    later). Cancel the teardown, then do a full reconnect.
    ///
    /// 3. **Grace window expired (teardown already ran, relays
    ///    empty), or we never backgrounded with a socket alive.**
    ///    Standard reconnect path.
    func reconnectAfterBackground() {
        // A store that is still waiting for the Keychain has nothing to reconnect and no state to count a badge from.
        guard !awaitingStorage else { return }
        // Reconcile the app-icon badge with the authoritative
        // `state.totalUnread` on every foreground. While we were
        // backgrounded the NSE may have inflated the badge (every
        // push it processes is a +1), but the main app's stored
        // state is the truth — re-asserting it here means a fresh
        // glance at the home screen + the in-app contact rows show
        // the same number.
        refreshAppBadge()
        // Always cancel the tor-stop — Tor is a fleet-wide singleton
        // we want to keep alive across any foreground transition.
        cancelTorBackgroundStop()

        // Case 1: grace window still active + healthy socket.
        if let pendingTeardown = relayTeardownWorkItem,
           !pendingTeardown.isCancelled,
           !relays.isEmpty,
           case .connected = relayState
        {
            cancelRelayTeardown()
            pzLog("[pizzini] foreground within grace window — relay socket kept alive")
            return
        }

        // Case 2 + 3: teardown if anything's still hanging around,
        // then full reconnect. `teardownRelay` is safe to call with
        // an empty relays array; `connectRelay` is idempotent
        // against in-flight state.
        cancelRelayTeardown()
        if !relays.isEmpty {
            teardownRelay()
        }
        // Probe the embedded tor for hung-libevent / stale-circuit
        // state BEFORE redialing. If iOS suspended us for more than
        // a few minutes, tor's runloop is alive but its socket
        // handles return stale errors; probeAndRecover surfaces
        // that by `GETINFO status/bootstrap-phase` with a 2 s
        // deadline and forces SIGNAL RELOAD if the daemon is slow
        // or degraded. Async-fire-and-redial: the connectRelay
        // call inside the Task fires AFTER probeAndRecover settles,
        // so the redial picks up freshly-rotated guards.
        pzLog("[pizzini] relay reconnect on foreground")
        Task { @MainActor [weak self] in
            await TorController.shared.probeAndRecover()
            self?.connectRelay()
        }
    }

    // MARK: - Contacts

    func contact(forIdentity peerId: Data) -> Contact? {
        state.contacts.first { $0.identityPub == peerId }
    }

    func contactIndex(forIdentity peerId: Data) -> Int? {
        state.contacts.firstIndex { $0.identityPub == peerId }
    }

    /// Result of running a freshly-pasted clipboard string through
    /// `evaluatePastedContact(_:)`. Distinct cases so the calling
    /// view can show a precise alert for every failure path instead
    /// of the historic silent return.
    enum ContactCardPasteOutcome: Equatable {
        /// Syntactically + semantically OK. Caller should drive the
        /// name-prompt flow, then `addContact(card:displayName:source:)`.
        case ready(ContactCard)
        /// Clipboard was empty or whitespace-only.
        case empty
        /// `ContactCard.validate(_:)` threw — `reason` is the user-
        /// facing one-line explanation.
        case malformed(reason: String)
        /// The peerId matches the user's own identity. Pairing with
        /// yourself doesn't make sense; tell the user clearly.
        case selfPaste
        /// peerId is in the block list. UI surfaces a "unblock first"
        /// hint instead of silently swallowing the add.
        case blocked
        /// peerId already exists in `state.contacts`. We don't append
        /// a second row, but we DO retry the bundle exchange in case
        /// the first-contact handshake stalled. `name` is the existing
        /// row's display name so the alert can say "Already paired
        /// with Alice."
        case alreadyPaired(name: String)
    }

    /// Single chokepoint that converts a raw clipboard string into one
    /// of the outcomes above. Runs `ContactCard.validate` for syntax,
    /// then layers on the four semantic checks (self / blocked /
    /// duplicate / OK).
    ///
    /// Why this lives on the store rather than on `ContactCard`:
    /// the syntactic check is pure (no state) and stays on
    /// `ContactCard`; the semantic checks need `state.contacts`,
    /// `blockedIdentities`, and `myIdentityPublicCached`, all of
    /// which are store-local. Mixing the two would force every UI
    /// surface that wants the strict parse (tests, future tooling)
    /// to spin up a full ChatStore.
    func evaluatePastedContact(_ raw: String) -> ContactCardPasteOutcome {
        // Early-exit for the common "menu hit with empty clipboard"
        // case so we don't burn an audit-log line on it.
        if raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            pzLog("[pizzini.paste] clipboard empty")
            return .empty
        }
        let card: ContactCard
        do {
            card = try ContactCard.validate(raw)
        } catch {
            // `validate` uses typed throws, so `error` is statically
            // `ContactCardDecodeError`. A future widening of that
            // signature would force this site to compile-fail on
            // `error.reason`, which is the signal we want anyway.
            pzLog("[pizzini.paste] malformed: \(error.reason)")
            return .malformed(reason: error.reason)
        }
        // Self-paste — the peerId matches our own identity.
        if let myId = myIdentityPublicCached, myId == card.peerId {
            pzLog("[pizzini.paste] rejected: self-paste")
            return .selfPaste
        }
        // Block list.
        if isIdentityBlocked(card.peerId) {
            pzLog("[pizzini.paste] rejected: identity is in block list")
            return .blocked
        }
        // Duplicate. Mirror the QR-scan idempotency: re-request the
        // bundle so a stalled first-contact handshake gets retried,
        // but don't append a second row. Only fire the bundle retry
        // when the relay fleet is currently up — otherwise it's
        // queued silently and would just look like a no-op.
        if let existing = state.contacts.first(where: { $0.identityPub == card.peerId }) {
            if relayState == .connected {
                requestBundleWithHashcash(fromPeer: card.peerId)
            }
            pzLog("[pizzini.paste] already paired with \(self.short(card.peerId))")
            return .alreadyPaired(name: existing.displayName)
        }
        pzLog("[pizzini.paste] ready: peer=\(self.short(card.peerId))")
        return .ready(card)
    }

    /// Commit a freshly-scanned (or pasted) contact. Idempotent on
    /// `card.peerId`: re-adding the same QR is a no-op apart from a bundle
    /// retry. Eagerly requests the peer's bundle if the relay is up.
    ///
    /// `displayName` is what the host (UI) collected from the user at
    /// pairing time. Empty/whitespace falls back to the fingerprint
    /// default so the row is still distinguishable.
    ///
    /// `source` records how the identity bytes reached the device.
    /// Mandatory at the call site — UI shows different verification
    /// affordances for `.qrScan` vs `.pastedText`. The value is fixed
    /// on first insert and *not* updated on re-add: re-scanning a
    /// previously-pasted contact would otherwise quietly upgrade
    /// trust without the safety-number step (see upsertContact in
    /// SQLiteStorage).
    ///
    /// Note: `card.host` is *informational* — it's the address the peer
    /// uses to reach the relay. We never adopt it as our own relay host;
    /// scanning a sim's `127.0.0.1` QR from a real iPhone would otherwise
    /// silently break our connection.
    func addContact(card: ContactCard, displayName: String?, source: ContactSource) {
        guard let session else { return }
        // Block list is a strict gate: the user has previously said
        // "never again" about this identityPub. Refuse the add. The
        // caller (QRScannerView / paste) is responsible for surfacing
        // the rejection — `addContact` is fire-and-forget today, so
        // we publish via `lastBlockedAddAttempt` for the UI to read.
        if isIdentityBlocked(card.peerId) {
            lastBlockedAddAttempt = card.peerId
            return
        }
        if let existingIdx = state.contacts.firstIndex(where: { $0.identityPub == card.peerId }) {
            // Only a scan in person may replace what is pinned for a known contact (docs/PROTOCOL.md 4.1 and 11.11): pasted text
            // can come from anyone, so it never touches the pins. Replacing the post-quantum pin changes the safety number, and
            // a number the user compared before no longer stands for what is pinned now.
            if source == .qrScan {
                let numberBefore = safetyNumberWithVersion(for: state.contacts[existingIdx])?.number
                // A card scanned again for a known contact can still add the list-key fingerprint.
                if let fp = card.listFingerprint { session.pinListFingerprint(identity: card.peerId, fingerprint: fp) }
                // ... and the post-quantum fingerprint: a scan in person replaces what was pinned.
                pinPQFingerprint(from: card)
                dropVerificationIfSafetyNumberChanged(forContactAt: existingIdx, numberBefore: numberBefore)
                persistSession()
            }
            requestBundleWithHashcash(fromPeer: card.peerId)
            return
        }
        let trimmed = (displayName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let name = trimmed.isEmpty ? Contact.defaultName(for: card.peerId) : trimmed
        let contact = Contact(identityPub: card.peerId, displayName: name, addedVia: source)
        state.contacts.append(contact)
        try? session.registerPeer(peerIdentity: card.peerId)
        // The card carried the fingerprint of the contact's device-list key: pin it now, so the
        // first list that reaches us must be under that key (no trust-on-first-use window).
        if let fp = card.listFingerprint { session.pinListFingerprint(identity: card.peerId, fingerprint: fp) }
        // The card carried the post-quantum fingerprint of the contact: pinned before the bundle request goes out, so the answer
        // is checked against it (docs/PROTOCOL.md 11.11).
        pinPQFingerprint(from: card)
        Storage.upsertContact(contact)
        persistSession()
        refreshAppBadge()
        if relayState == .connected {
            requestBundleWithHashcash(fromPeer: card.peerId)
        }
        // Our other devices get the same contact.
        syncContactAdded(at: state.contacts.count - 1)
    }

    /// Mark a contact as out-of-band verified — the user has compared
    /// the symmetric safety number with the peer over a channel an
    /// attacker on the original sharing path cannot impersonate (in
    /// person, voice call). Idempotent; calling on an already-verified
    /// contact updates the timestamp.
    func markVerified(contactId: UUID, at when: Date = Date()) {
        guard let idx = state.contacts.firstIndex(where: { $0.id == contactId }) else { return }
        state.contacts[idx].verifiedAt = when
        Storage.upsertContact(state.contacts[idx])
        syncContactChanged(at: idx)
    }

    /// Reverse the verification, e.g. the user pressed "doesn't match"
    /// on the SAS screen, or chose to revoke trust after the fact.
    /// Leaves `addedVia` alone — provenance is permanent.
    func clearVerification(contactId: UUID) {
        guard let idx = state.contacts.firstIndex(where: { $0.id == contactId }) else { return }
        state.contacts[idx].verifiedAt = nil
        Storage.upsertContact(state.contacts[idx])
        syncContactChanged(at: idx)
    }

    /// Symmetric 60-digit safety number for the (local, peer) identity
    /// pair, grouped for display. Returns nil only if our local
    /// identity hasn't loaded yet (relay-host swap mid-launch, init
    /// failure) — in normal operation this resolves the moment the
    /// chat screen is reachable.
    ///
    /// Pure derivation: stable across calls, independent of which side
    /// computes it. Both peers see the same string if no MITM is in
    /// their session.
    /// Fingerprint of the key that signs `contact`'s device lists, as four groups of eight
    /// hex digits; `fromList` is false when it is only the one pinned from the contact's card.
    func listKeyFingerprint(of contact: Contact) -> (text: String, fromList: Bool)? {
        guard let found = session?.listFingerprint(identity: contact.identityPub) else { return nil }
        let hex = found.fingerprint.map { String(format: "%02X", $0) }.joined()
        let groups = stride(from: 0, to: hex.count, by: 8).map { i -> String in
            let a = hex.index(hex.startIndex, offsetBy: i)
            return String(hex[a..<hex.index(a, offsetBy: 8)])
        }
        return (groups.joined(separator: " "), found.fromList)
    }

    func safetyNumber(for contact: Contact) -> String? {
        safetyNumberWithVersion(for: contact)?.number
    }

    /// Compute the BLAKE3 hashcash on a background queue (~1s on a
    /// modern phone) and ship the BUNDLE_REQUEST. Async — bundle exchange
    /// is rare so the latency is acceptable; the alternative would be a
    /// pre-warmed nonce cache, which would freeze on first launch instead.
    ///
    /// F-303 fix: re-derive the hour bucket INSIDE the dispatch closure
    /// right before computing the proof, in case iOS suspended the queue
    /// (e.g. user backgrounded the app mid-PoW) and the originally
    /// captured hour is stale by the time we resume. Capture `relay`
    /// weakly via `self.relay` so an instance swap (relay-host change /
    /// reconnect) doesn't ship the proof to a torn-down client.
    func requestBundleWithHashcash(fromPeer peer: Data, device: UInt8 = 1) {
        guard !relays.isEmpty else { return }
        // The proof is bound to the requester: it must be the identity the
        // relay connections send as `from` (`RelayClient.requestBundle`), or the
        // relay rejects every request. Read on the main actor, before the hop.
        guard let myId = myIdentityPublicCached ?? (try? session?.identityPublic()) else { return }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            // Re-derive hour bucket here. If suspended for ≥1h between
            // request scheduling and PoW completion, the bucket would
            // otherwise be stale and the relay would reject.
            let challenge = Self.hashcashChallenge(
                for: peer,
                from: myId,
                hour: Self.currentHourBucket(),
            )
            let nonce = Hashcash.compute(challenge: challenge)
            DispatchQueue.main.async {
                // D3 fanout: dispatch the BUNDLE_REQUEST to every
                // currently-ready relay. The peer-owner is connected
                // to some subset of the fleet; broadcasting maximises
                // the chance one of them carries the request through.
                // The peer's response is idempotent — if multiple
                // relays forward the request, the peer's
                // `lastBundleServedAt` cooldown collapses the
                // responses to one.
                guard let self else { return }
                self.broadcastToRelays(supporting: device) { $0.requestBundle(fromPeer: peer, toDevice: device, hashcashNonce: nonce) }
            }
        }
    }

    /// Pure deterministic helper — `nonisolated` so the F-303 dispatch
    /// closure (which runs on `DispatchQueue.global`) can call it
    /// without a MainActor hop. Strict concurrency would otherwise
    /// reject the call site.
    nonisolated private static func currentHourBucket() -> UInt64 {
        UInt64(Date().timeIntervalSince1970) / 3600
    }

    /// Domain-separation tag baked into the hashcash challenge digest.
    /// MUST match the v2 tag in `relay/src/main.rs` byte
    /// for byte. F-301. `nonisolated` so the F-303 background dispatch
    /// can read it without a MainActor hop — it's an immutable Sendable
    /// constant.
    nonisolated private static let hashcashChallengeTag = Data("pizzini.hashcash.bundle.v2".utf8)

    /// F-402: BUNDLE_RESPONSE wire size for the decoy path. A decoy has exactly the length a real answer to that
    /// requester would have, which the core knows (`Session.bundleLength(for:)`: 1867 bytes for a requester without
    /// our list, 1933 with the proof of the device key). The fallback is the plain bundle, measured on the wire
    /// (`DecoyLengthTests`). Until 2026-12-03 this was a fixed 1860, seven bytes short of a real answer, which let a
    /// relay tell a decoy from an answer by size.
    nonisolated static let decoyBundleFallbackSize = 1867

    nonisolated static func decoyBundleLength(session: Session?, requester: Data) -> Int {
        (try? session?.bundleLength(for: requester)) ?? decoyBundleFallbackSize
    }

    /// Random bytes of exactly the length a real answer to `requester` would have.
    nonisolated static func makeDecoyBundle(session: Session?, requester: Data) -> Data {
        var decoy = Data(count: decoyBundleLength(session: session, requester: requester))
        _ = decoy.withUnsafeMutableBytes { buf in
            SecRandomCopyBytes(kSecRandomDefault, buf.count, buf.baseAddress!)
        }
        return decoy
    }

    /// Per-unknown-peer cooldown on the decoy emission. Mirrors the
    /// `Contact.chainServeCooldown` on the recognised-peer branch so the
    /// timing asymmetry between known and unknown is preserved only
    /// for the FIRST request in a cooldown window. Subsequent
    /// requests in the same cooldown silently drop on BOTH branches
    /// (the recognised-peer branch already early-returns at line
    /// `lastBundleServedAt < cooldown` — we add the symmetric
    /// short-circuit on the decoy branch here).
    private static let decoyPerPeerCooldown: TimeInterval = 6 * 60 * 60

    /// Aggregate cap on ALL decoy emissions per minute, across all
    /// unknown-peer ids. Defends against the attacker who rotates
    /// `from_id` every request to defeat the per-peer cooldown
    ///: even if every iteration uses a fresh peer-id,
    /// no more than `decoyAggregateBudgetPerMinute` decoys ever
    /// leave the device per minute.
    private static let decoyAggregateBudgetPerMinute: Int = 1

    /// In-memory state for the decoy cooldown. Process-lifetime
    /// (resets across cold launches). The TTL of an entry is
    /// `decoyPerPeerCooldown`; pruned lazily on access.
    private var decoyLastEmitByPeer: [Data: Date] = [:]
    /// Timestamps of recent decoy emissions for the aggregate-budget
    /// check. Pruned to entries newer than 60s on access.
    private var decoyAggregateRecent: [Date] = []
    /// Pacing budget for the real BUNDLE_RESPONSE + chainSeedDelivery
    /// path on a modern phone — ML-KEM-1024 keygen + one sealed-sender
    /// envelope encrypt runs ~1s in steady state. Decoy waits within
    /// this window before emitting so the relay can't time-distinguish
    /// "Y is in Alice's contacts" from "Y is not". 50ms jitter prevents
    /// a learned-fixed-1s signature.
    private static let decoyEmitDelay: ClosedRange<Duration> = .milliseconds(900) ... .milliseconds(1100)

    @MainActor
    private func emitBundleResponseDecoy(toFakePeer fromPeer: Data, via client: RelayClient) {
        // Cooldown — TWO gates, both required to ship a decoy:
        //
        // (a) Per-unknown-peer cooldown. Prevents a single attacker
        //     identity from sustaining a stream of ~88 KB outbound
        //     decoys against the victim by re-shipping BUNDLE_REQUEST
        //     under the same `from_id`.
        // (b) Aggregate budget across ALL unknown peers. Defends
        //     against the rotating-`from_id` attacker who otherwise
        //     defeats (a) by minting a fresh peer-id per iteration.
        //
        // The COMBINATION is what bounds the leak: an attacker who
        // rotates ids is rate-limited by (b); an attacker who reuses
        // an id is rate-limited by (a). Either way, sustained
        // outbound is bounded to ~88 KB per (decoyAggregateBudget /
        // minute) ≈ 88 KB/min worst case rather than 88 KB/iteration.
        let now = Date()
        if let last = decoyLastEmitByPeer[fromPeer],
           now.timeIntervalSince(last) < ChatStore.decoyPerPeerCooldown {
            pzLog("[pizzini] BUNDLE_REQUEST decoy from \(short(fromPeer)) suppressed by per-peer cooldown")
            return
        }
        // Prune aggregate window to entries in the last 60s.
        decoyAggregateRecent.removeAll { now.timeIntervalSince($0) >= 60 }
        if decoyAggregateRecent.count >= ChatStore.decoyAggregateBudgetPerMinute {
            pzLog("[pizzini] BUNDLE_REQUEST decoy from \(short(fromPeer)) suppressed by aggregate budget")
            return
        }
        decoyLastEmitByPeer[fromPeer] = now
        decoyAggregateRecent.append(now)
        // Capture the client and target before we go async — the iOS
        // app may reset identity / swap the relay before our delay
        // fires; if so, drop silently rather than ship to a stale
        // client.
        let target = fromPeer
        // Random sleep within the budget so the decoy doesn't have
        // a fixed-latency fingerprint. Even if iOS suspends mid-
        // sleep, we still want to ship on resume to keep the
        // wire-shape consistent: the leak is the asymmetry, not
        // the precise timing. The decoy answers a request made to the
        // identity of the moment: it is dropped when that identity was
        // replaced or erased during the sleep.
        let seconds = Double.random(in: 0.9 ... 1.1)
        runIdentityBound(afterSeconds: seconds) { [weak client] store in
            guard let client else { return }
            // After the await we may also have lost the connection.
            // emitDecoyOnSocket guards on that.
            store.emitDecoyOnSocket(toPeer: target, via: client)
            _ = ChatStore.decoyEmitDelay  // silence unused range
        }
    }

    @MainActor
    private func emitDecoyOnSocket(toPeer: Data, via client: RelayClient) {
        // Random bytes shaped to match a real BUNDLE_RESPONSE payload.
        // The recipient (the malicious relay or its colluding client)
        // can't decrypt — bundle decoder rejects on the version byte
        // mismatch — but the relay's outbound observation is identical
        // to the real-contact path.
        client.sendBundle(toPeer: toPeer, bundle: ChatStore.makeDecoyBundle(session: session, requester: toPeer))
        // Real pair-time path after the bundle is a single sealed
        // SEND carrying a chainSeedDelivery (88-byte plaintext body
        // wrapped in sealed-sender envelope). A future refinement can
        // emit a matching-size decoy SEND; for the current internal
        // build a bundle-shaped decoy alone is the v2 equivalent of
        // the legacy paired decoy.
    }

    /// Hashcash challenge layout, mirroring `relay::build_hashcash_challenge_v2`:
    /// `BLAKE3(tag || u16_be(len(to)) || to || u16_be(len(from)) || from || hour_bucket_be_u64)`.
    /// The requester (`from`) is part of the challenge, so a proof computed for
    /// one identity is worthless to any other and every throwaway identity has
    /// to do its own work. CryptoKit doesn't expose BLAKE3, so the iOS side
    /// reaches into the `pizzini_blake3_hash` FFI rather than maintaining a
    /// parallel pure-Swift hasher.
    ///
    /// Internal (not private) so the golden-vector test calls the real function.
    /// `nonisolated` so the F-303 dispatch closure (background queue, not
    /// MainActor) can call it directly: pure function of its arguments.
    nonisolated static func hashcashChallenge(for peer: Data, from requester: Data, hour: UInt64) -> Data {
        var input = Data()
        input.append(hashcashChallengeTag)
        var peerLenBE = UInt16(peer.count).bigEndian
        withUnsafeBytes(of: &peerLenBE) { input.append(contentsOf: $0) }
        input.append(peer)
        var fromLenBE = UInt16(requester.count).bigEndian
        withUnsafeBytes(of: &fromLenBE) { input.append(contentsOf: $0) }
        input.append(requester)
        var hourBE = hour.bigEndian
        withUnsafeBytes(of: &hourBE) { input.append(contentsOf: $0) }
        return blake3(input)
    }

    /// Pure FFI wrapper — `nonisolated` for the same reason as
    /// `hashcashChallenge`: called from `hashcashChallenge` which is
    /// itself reachable from the F-303 background dispatch closure.
    nonisolated private static func blake3(_ input: Data) -> Data {
        Blake3.hash(input)
    }

    /// True once the message is taken over: sent, or stored to be sent.
    /// `queueIfNoChain` false leaves a message that has to wait with the
    /// caller instead of queueing it in memory.
    @discardableResult
    func send(_ text: String, to contact: Contact, queueIfNoChain: Bool = true) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        // After a restore the old session was dropped on purpose (see
        // `invalidateRestoredSessions`): hold the message until a fresh one exists.
        if !trimmed.isEmpty, session != nil,
           let idx = contactIndex(forIdentity: contact.identityPub),
           contactNeedsNewSession(state.contacts[idx]) {
            return queueUntilNewSession(text: trimmed, forContactAt: idx)
        }
        guard !trimmed.isEmpty,
              let session,
              !readyRelays.isEmpty,
              let idx = contactIndex(forIdentity: contact.identityPub)
        else { return false }
        guard contact.sessionEstablished else {
            appendSystem(
                String(localized: "Session not established yet — waiting for the other side to scan you.", comment: "System line shown inside a one-to-one chat conversation when sending is not possible yet because the contact has not completed pairing"),
                to: idx,
            )
            return false
        }
        // v2 hash-chained tokens: derive one from the outbound chain,
        // ship the sealed envelope with the 52-byte token blob. If
        // the chain is missing (e.g. session established but the
        // peer's `chainSeedDelivery` hasn't landed yet), queue the
        // text and refresh the bundle — the peer's response carries
        // a fresh chain, drainPendingV2Sends re-submits the message
        // once it installs.
        if let v2Token = mintV2DeliveryToken(forContactAt: idx) {
            return sendV2(
                trimmed: trimmed,
                forContactAt: idx,
                contact: contact,
                session: session,
                v2Token: v2Token,
            )
        } else if queueIfNoChain {
            return refreshChainAndQueue(text: trimmed, forContactAt: idx)
        } else {
            requestBundleWithHashcash(fromPeer: contact.identityPub)
            return false
        }
    }

    /// Encrypt + ship one text SEND using a pre-minted v2 token.
    /// Mirrors the legacy spend-then-send shape but the chain
    /// advance is already persisted by `mintV2DeliveryToken` before
    /// we get here.
    @MainActor
    private func sendV2(
        trimmed: String,
        forContactAt idx: Int,
        contact: Contact,
        session: Session,
        v2Token: HashChainToken.Token
    ) -> Bool {
        let messageId = Self.makeMessageId()
        var inner = Data([RelayClient.InnerEnvelopeKind.chat.rawValue])
        inner.append(Data(trimmed.utf8))
        let sealed: Data
        do {
            sealed = try session.encryptSealed(
                peer: contact.identityPub,
                messageId: messageId,
                plaintext: inner,
            )
        } catch {
            // `mintV2DeliveryToken` already advanced + persisted the
            // chain cursor before this call. The encrypt failed, so
            // no frame carrying `v2Token.index` will reach the relay
            // layer — roll the cursor back so a transient failure
            // doesn't permanently burn a chain index and pull
            // rotation / exhaustion forward.
            rollbackV2DeliveryToken(forContactAt: idx, mintedIndex: v2Token.index)
            appendSystem(String(localized: "Encrypt failed: \(String(describing: error))", comment: "System line shown inside a one-to-one chat conversation when encrypting an outgoing message failed. The placeholder is a technical error description"), to: idx)
            return false
        }
        let ttl = state.contacts[idx].ttlSeconds
        let now = Date()
        let wireToken = HashChainToken.encode(v2Token)
        // The same message for the contact's other devices (none for a
        // single-device contact).
        let companions = sealCompanions(forContactAt: idx, messageId: messageId, inner: inner, ttl: ttl)
        var entry = OutboxEntry(
            messageId: messageId,
            recipientPeerId: contact.identityPub,
            sealedCiphertext: sealed,
            token: wireToken,
            ttl: TimeInterval(ttl),
            sentAt: now,
            retries: 0,
            deliveredAt: nil,
            failedAt: nil,
            relayedAt: nil,
            companions: companions.isEmpty ? nil : companions,
        )
        outbox.entries[messageId] = entry
        Storage.upsertOutboxEntry(entry)
        // Fail-closed: `encryptSealed` advanced the ratchet. If that
        // advance is not durably committed, the sealed bytes must NOT
        // reach the wire — a later cold launch would rehydrate from a
        // stale snapshot behind the wire state. Abort the broadcast
        // and mark the row failed (a terminal state — `shouldRetry`
        // returns false for it): the ciphertext was produced from
        // ratchet state that will not survive a relaunch, so it can
        // never be safely re-broadcast. Recovery is a fresh user-
        // initiated send, which re-encrypts from scratch once the
        // session persists cleanly again.
        guard persistSession() else {
            entry.failedAt = now
            outbox.entries[messageId] = entry
            Storage.upsertOutboxEntry(entry)
            appendSystem(
                String(localized: "Couldn't save secure state — message not sent. Send it again.", comment: "System line shown inside a one-to-one chat conversation when the encrypted session state could not be saved and the message was not sent"),
                to: idx,
            )
            diagLog(
                "send",
                "v2 SEND → \(short(contact.identityPub)) ABORTED — session persist failed; "
                + "msgid=\(hex(messageId)) queued failed (no ciphertext on wire)"
            )
            return false
        }
        let readyCount = readyRelays.count
        // The base token stored in the outbox is scoped to each relay
        // inside `sendSealedToRelays`. Sibling relays therefore see
        // different chain IDs for the same chain cursor/value.
        sendSealedToRelays(
            toPeer: contact.identityPub,
            sealedCiphertext: sealed,
            ttlSeconds: ttl,
            baseToken: wireToken,
        )
        sendCompanions(toPeer: contact.identityPub, companions: companions, ttl: ttl)
        // Our other devices show the conversation too.
        sendTranscripts(recipient: contact.identityPub, messageId: messageId, sentAt: now, inner: inner)
        diagLog(
            "send",
            "v2 SEND → \(short(contact.identityPub)) "
            + "msgid=\(hex(messageId)) sealed=\(sealed.count)B ttl=\(ttl)s "
            + "fanout=\(readyCount)"
        )
        // `relayedAt` must mean "handed to at least one connected
        // relay," not merely "a send was attempted" — `broadcastToRelays`
        // is fire-and-forget and returns the count it actually reached.
        // With zero ready relays the SEND went nowhere: leaving
        // `relayedAt` nil keeps the UI honest (no false ✓ for bytes that
        // never left the device) and the entry on the "never relayed"
        // retry path. The token blob is scrubbed (F-505) only in the
        // same branch — an un-relayed entry keeps its un-relayed shape.
        if readyCount > 0 {
            entry.relayedAt = now
            // F-505 parity with v1: scrub the token blob once relayed.
            entry.token = Data()
            entry.companions = entry.companions?.map { var c = $0; c.token = Data(); return c }
        }
        outbox.entries[messageId] = entry
        Storage.upsertOutboxEntry(entry)
        let logEntry = PersistedMessage(
            side: .me,
            text: trimmed,
            kind: state.contacts[idx].sessionEstablished ? .whisper : .preKey,
            bytes: sealed.count,
            messageId: messageId,
        )
        state.contacts[idx].log.append(logEntry)
        state.contacts[idx].lastMessageAt = logEntry.timestamp
        persistContactSliceAndAppended(logEntry, at: idx)
        // Audit M1: if the chain just crossed the rotation threshold,
        // ask the peer (chain owner) to mint a fresh one over the
        // sealed `chainRefreshRequest` channel. Debounced per-contact
        // so a burst of sends at the threshold doesn't fan into a
        // burst of requests; the recipient's `ChainRefreshLimit` is the
        // hard rate limit on the receive side.
        maybeRequestProactiveChainRotation(forContactAt: idx)
        return true
    }

    /// Send a file attachment to `contact`. Phase 2 wire path: chunked
    /// sealed envelopes (`.fileChunk` inner kind) keyed by a shared
    /// `attachmentId`. Each chunk consumes one v2 hash-chain token
    /// (52-byte presentation); a 10 MB file is ~160 chunks. Default
    /// chain length 16384 covers thousands of attachments before
    /// `Chain.shouldRotate` flips and the peer re-mints.
    ///
    /// Strip + chunk + encrypt happens off the main thread so the UI
    /// stays responsive even on a multi-MB attachment with AVAsset
    /// passes that take a couple of seconds. The post-prepared chunks
    /// are submitted from the main actor as a sequence of
    /// `relay.sendSealed` calls — one OutboxEntry per chunk, all
    /// sharing the attachmentId for UI rollup via
    /// `OutboxStore.attachmentStatus(forId:)`.
    @discardableResult
    func sendFile(_ url: URL, to contact: Contact, caption: String?, prefetched: Data? = nil, mimeOverride: String? = nil) -> Bool {
        // Existence guards — the actual session/relay handles are
        // re-fetched on the MainActor hop in `shipPreparedAttachment`,
        // so we only need to know they exist before kicking off the
        // off-main read + strip pass.
        guard session != nil,
              !relays.isEmpty,
              let idx = contactIndex(forIdentity: contact.identityPub)
        else { return false }
        guard contact.sessionEstablished else {
            appendSystem(
                contactNeedsNewSession(contact)
                    ? String(localized: "Setting up a new secure session with this contact. This happens on its own and can take a few hours.", comment: "System line shown inside a one-to-one chat after a restore, when sending is not possible yet because a new secure session with the contact is still being set up automatically")
                    : String(localized: "Session not established yet — waiting for the other side to scan you.", comment: "System line shown inside a one-to-one chat conversation when sending is not possible yet because the contact has not completed pairing"),
                to: idx,
            )
            return false
        }

        // Sanitize the filename right at the boundary; we re-sanitize
        // on receive too (defence in depth) but the sender side gets a
        // clean rendering immediately and the wire bytes can never
        // carry an RTL-override / path-separator name.
        let rawFilename = url.lastPathComponent
        let safeName = FilenameSanitizer.sanitize(rawFilename)
        if AttachmentTierClassifier.isBlockedAtSend(filename: safeName) {
            appendSystem(
                String(localized: "Can't send \(safeName): files of this type can run when tapped on iOS. Pizzini blocks them at send.", comment: "System line shown inside a one-to-one chat conversation when an attachment of a blocked type was refused. The placeholder is the file name"),
                to: idx,
            )
            return false
        }

        // Preserve the recipient and contact identity OUT of the
        // background closure — we'll re-resolve on the main hop after.
        let peerId = contact.identityPub
        let mime = mimeOverride ?? mimeTypeForFilename(safeName)
        let tier = AttachmentTierClassifier.tier(forFilename: safeName)
        let ttlForChunks = state.contacts[idx].ttlSeconds
        let captionText = caption?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            // Off-main: read + (optionally) strip metadata. Tier-3
            // strip on a 4K video can take seconds — keeping the UI
            // responsive while it runs is non-negotiable.
            let raw: Data
            do {
                raw = try prefetched ?? Data(contentsOf: url, options: [.mappedIfSafe])
            } catch {
                Task { @MainActor [weak self] in
                    self?.appendSystem(String(localized: "Couldn't read \(safeName). Try sending it again.", comment: "System line shown inside a one-to-one chat conversation when an attachment file could not be read. The placeholder is the file name"), to: idx)
                }
                return
            }
            let bytes: Data
            do {
                bytes = try MetadataStripper.stripped(
                    raw, filename: safeName, mimeType: mime
                )
            } catch MetadataStripper.StripError.unsupportedMedia {
                Task { @MainActor [weak self] in
                    self?.appendSystem(String(localized: "Pizzini can't remove hidden info from this kind of file, so it was not sent. Send a JPEG, PNG, MP4 or M4A instead.", comment: "System line shown inside a one-to-one chat conversation when a photo, video or audio file is refused because its hidden information (location, time, device) cannot be removed"), to: idx)
                }
                return
            } catch {
                Task { @MainActor [weak self] in
                    self?.appendSystem(String(localized: "Couldn't process \(safeName) before sending. Try a different file.", comment: "System line shown inside a one-to-one chat conversation when removing metadata from an attachment failed. The placeholder is the file name"), to: idx)
                }
                return
            }
            // Generate the attachmentId on the background hop — it's
            // just 16 random bytes, no actor state needed.
            var aidBytes = [UInt8](repeating: 0, count: 16)
            _ = aidBytes.withUnsafeMutableBufferPointer { ptr in
                SecRandomCopyBytes(kSecRandomDefault, ptr.count, ptr.baseAddress!)
            }
            let attachmentId = Data(aidBytes)
            // Slice into chunks. Last chunk may be shorter than the
            // target plaintext size; everything's u64 so a 4 GB-class
            // attachment still indexes cleanly.
            let chunkSize = FileChunkEnvelope.maxChunkPlaintextBytes
            let totalSize = bytes.count
            let chunkCount = max(1, (totalSize + chunkSize - 1) / chunkSize)
            if UInt32(chunkCount) > FileChunkEnvelope.maxChunkCount {
                Task { @MainActor [weak self] in
                    self?.appendSystem(
                        String(localized: "\(safeName) is too large (\(totalSize) bytes; max \(FileChunkEnvelope.maxChunkPlaintextBytes * Int(FileChunkEnvelope.maxChunkCount))).", comment: "System line shown inside a one-to-one chat conversation when an attachment exceeds the size limit. Placeholders: file name, file size in bytes, maximum size in bytes"),
                        to: idx,
                    )
                }
                return
            }
            var working: [Data] = []
            working.reserveCapacity(chunkCount)
            for i in 0..<chunkCount {
                let start = i * chunkSize
                let end = min(start + chunkSize, totalSize)
                working.append(bytes.subdata(in: start..<end))
            }
            // Stage a copy of the post-strip bytes under the outbound
            // sandbox so the sender's row can present Save-to-Files /
            // Preview after send. Subject to the 7d sandbox TTL like
            // inbound attachments — chat row stays past that, just
            // without the bytes. Failure to write is non-fatal: the
            // chunked send still proceeds, the row just won't have a
            // viewable URL on the sender side. The copy is sealed like
            // received files; there is no plaintext fallback.
            let outboundRelPath = AttachmentSandbox.storeOutboundCopy(
                attachmentId: attachmentId, safeName: safeName, bytes: bytes,
            )
            // Swift 6 strict-concurrency: a `Task { @MainActor in ... }`
            // closure runs on a different executor and can't capture a
            // `var`. Bind the prepared chunks to an immutable `let`
            // first so the capture is a deep-copy of a Sendable [Data].
            let preparedChunks = working
            Task { @MainActor [weak self] in
                self?.shipPreparedAttachment(
                    contactId: peerId,
                    attachmentId: attachmentId,
                    sanitizedFilename: safeName,
                    mime: mime,
                    tier: tier,
                    chunks: preparedChunks,
                    totalSize: UInt64(totalSize),
                    ttl: ttlForChunks,
                    captionText: captionText,
                    sandboxRelPath: outboundRelPath,
                )
            }
        }
        return true
    }

    /// Main-actor continuation of `sendFile`: encrypts + dispatches each
    /// chunk + records the chat row. Split out so the background read /
    /// strip / chunk pass is a single self-contained closure.
    @MainActor
    private func shipPreparedAttachment(
        contactId: Data,
        attachmentId: Data,
        sanitizedFilename: String,
        mime: String,
        tier: AttachmentTier,
        chunks: [Data],
        totalSize: UInt64,
        ttl: UInt32,
        captionText: String,
        sandboxRelPath: String?,
    ) {
        guard let session,
              !readyRelays.isEmpty,
              let idx = contactIndex(forIdentity: contactId)
        else { return }
        // Token availability check — refuse the whole attachment up
        // front rather than ship N chunks then bail mid-send. A 10 MB
        // file = ~160 chunks; if the stash has 50 we should request a
        // refill and abort, not trickle 50 partial chunks the receiver
        // can't reassemble.
        // v2 cutover: under the flag, a file send needs a chain with
        // at least `chunks.count` remaining tokens. Missing or
        // under-supplied chain → request a fresh bundle (the peer
        // answers with a new chain seed) and bail. The user
        // re-attaches the file once the new chain lands.
        let remaining = state.contacts[idx].outboundTokenChain.map {
            $0.length - ($0.nextIndex - 1)
        } ?? 0
        if remaining < chunks.count {
            let msg = remaining == 0
                ? String(localized: "Refreshing connection — re-attach this file once it's back online.", comment: "System line shown inside a one-to-one chat conversation when an attachment cannot be sent right now because the delivery keys are being refreshed")
                : String(localized: "Chain almost spent — \(remaining) tokens left, need \(chunks.count). Refreshing.", comment: "System line shown inside a one-to-one chat conversation when the supply of delivery tokens is too low for an attachment. Placeholders: tokens left, tokens needed")
            appendSystem(msg, to: idx)
            requestBundleWithHashcash(fromPeer: state.contacts[idx].identityPub)
            return
        }

        let chunkCountU32 = UInt32(chunks.count)
        let now = Date()
        // Encrypt + ship each chunk. We persist + send in one pass —
        // crash mid-loop leaves outbox entries the retry walk re-sends
        // on next launch (each chunk is its own OutboxEntry, so partial
        // progress is a first-class state).
        for i in 0..<chunks.count {
            let envelope = FileChunkEnvelope(
                attachmentId: attachmentId,
                totalSize: totalSize,
                chunkIndex: UInt32(i),
                chunkCount: chunkCountU32,
                mime: mime,
                filename: sanitizedFilename,
                chunkBytes: chunks[i],
            )
            var inner = Data([RelayClient.InnerEnvelopeKind.fileChunk.rawValue])
            inner.append(envelope.encode())

            let messageId = Self.makeMessageId()
            do {
                let sealed = try session.encryptSealed(
                    peer: contactId,
                    messageId: messageId,
                    plaintext: inner,
                )
                // Mint a v2 token after successful encrypt so an
                // encrypt failure doesn't burn one. The chain
                // remaining-tokens guard above ensures this can only
                // fail under contention with another sender path; if
                // so, we abort the rest of the attachment and ask
                // the peer for a fresh chain.
                guard let v2 = mintV2DeliveryToken(forContactAt: idx) else {
                    appendSystem(
                        String(localized: "Chain exhausted mid-attachment after \(i)/\(chunks.count) chunks. Re-send to refresh.", comment: "System line shown inside a one-to-one chat conversation when delivery tokens ran out while sending an attachment. Placeholders: chunks sent, total chunks"),
                        to: idx,
                    )
                    requestBundleWithHashcash(fromPeer: contactId)
                    return
                }
                let token = HashChainToken.encode(v2)
                var entry = OutboxEntry(
                    messageId: messageId,
                    recipientPeerId: contactId,
                    sealedCiphertext: sealed,
                    token: token,
                    ttl: TimeInterval(ttl),
                    sentAt: now,
                    retries: 0,
                    deliveredAt: nil,
                    failedAt: nil,
                    relayedAt: nil,
                    attachmentId: attachmentId,
                    chunkIndex: UInt32(i),
                    chunkCount: chunkCountU32,
                )
                outbox.entries[messageId] = entry
                Storage.upsertOutboxEntry(entry)
                // Fail-closed: encryptSealed advanced the ratchet. If
                // the advance is not durably committed, this chunk's
                // ciphertext must not reach the wire. Mark the chunk's
                // outbox row failed (terminal) and abort the rest of
                // the attachment — ciphertext produced from ratchet
                // state that will not survive a relaunch can never be
                // safely re-broadcast, so recovery is a fresh user-
                // initiated re-send of the attachment, which
                // re-encrypts every chunk afresh.
                guard persistSession() else {
                    entry.failedAt = now
                    outbox.entries[messageId] = entry
                    Storage.upsertOutboxEntry(entry)
                    appendSystem(
                        String(localized: "Couldn't save secure state at chunk \(i)/\(chunks.count) — attachment not sent. Send it again.", comment: "System line shown inside a one-to-one chat conversation when the encrypted session state could not be saved during an attachment upload. Placeholders: chunk number, total chunks"),
                        to: idx,
                    )
                    return
                }
                let count = sendSealedToRelays(
                    toPeer: contactId,
                    sealedCiphertext: sealed,
                    ttlSeconds: ttl,
                    baseToken: token,
                )
                // The contact's other devices and ours get the chunk too (a device whose
                // channel is not ready gets it from the small chunk backlog, if it fits).
                sendChunkCompanions(forContactAt: idx, inner: inner)
                sendTranscripts(recipient: contactId, messageId: messageId, sentAt: now, inner: inner, backlog: false)
                // Only mark the chunk relayed if a relay actually took it.
                // `readyRelays` can empty between the entry guard and here
                // (a relay drops mid-attachment); stamping relayedAt
                // unconditionally would leave the chunk a false ✓ the
                // retry walk never re-sends (shouldRetry bails on
                // relayedAt != nil) and the receiver with a permanently
                // incomplete set. Mirrors the 1:1 text path's count gate.
                if count > 0 {
                    entry.relayedAt = now
                    entry.token = Data() // F-505: scrub once relayed
                }
                outbox.entries[messageId] = entry
                Storage.upsertOutboxEntry(entry)
            } catch {
                appendSystem(String(localized: "Encrypt failed at chunk \(i)/\(chunks.count): \(String(describing: error))", comment: "System line shown inside a one-to-one chat conversation when encrypting an attachment chunk failed. Placeholders: chunk number, total chunks, technical error description"), to: idx)
                return
            }
        }

        // Record one chat row (not N — the user sees one attachment).
        let info = AttachmentInfo(
            attachmentId: attachmentId,
            filename: sanitizedFilename,
            byteSize: totalSize,
            mime: mime,
            tier: tier,
            sandboxRelativePath: sandboxRelPath,
            isInbound: false,
        )
        let row = PersistedMessage(
            side: .me,
            text: captionText,
            kind: .attachment,
            bytes: Int(totalSize),
            attachment: info,
        )
        state.contacts[idx].log.append(row)
        state.contacts[idx].lastMessageAt = row.timestamp
        persistContactSliceAndAppended(row, at: idx)
        // Audit M1: attachments burn chain tokens fast (one per
        // chunk; a 10 MB file is ~160 chunks). Same proactive trigger
        // as the text-send path, same per-contact debounce.
        maybeRequestProactiveChainRotation(forContactAt: idx)
    }

    /// Map a sanitized filename to the best-guess MIME / UTI string.
    /// Recipient treats this as informational only; classification is
    /// re-derived from the filename extension on receive. Stays on
    /// the MainActor (no `nonisolated`) because the only call site
    /// is from `sendFile` *before* the off-main hop, and
    /// `FilenameSanitizer` is MainActor-isolated under the iOS
    /// app's default isolation rules. Internal-not-private so the
    /// group attachment sender in `ChatStoreGroups.swift` reuses
    /// the same UTType lookup rather than forking a parallel copy.
    func mimeTypeForFilename(_ name: String) -> String {
        guard let ext = FilenameSanitizer.trailingExtension(of: name)?.lowercased(),
              let type = UTType(filenameExtension: ext)
        else { return "application/octet-stream" }
        return type.preferredMIMEType ?? type.identifier
    }

    /// Pending v2 sends queued behind a chain refresh. Keyed by
    /// contact UUID. Each entry is the raw plaintext we'll re-submit
    /// to `send(_:to:)` once `handleChainSeedDelivery` installs the
    /// chain. Cap per contact + total prevents a stuck-refresh from
    /// growing unbounded if the peer never responds.
    @MainActor
    private var pendingV2Sends: [UUID: [String]] = [:]
    /// Outbox ids of not-yet-acknowledged message actions, keyed by
    /// `ChatStore.actionKey`. A newer edit, delete or reaction for the
    /// same target withdraws the older one so a delayed retry can never
    /// arrive after, and undo, its successor.
    @MainActor
    var pendingActionEntries: [String: Data] = [:]
    /// Tombstones of messages deleted for everyone and edits/deletes that
    /// arrived before their target (see `MessageActionLedger`). Persisted
    /// in the encrypted database, bounded, expires after at most 7 days.
    @MainActor
    var actionLedger = MessageActionLedger()
    /// Row id of a message I deleted for everyone, mapped to the outbox id
    /// (1:1) or group message id (group) of that delete, so the row can say
    /// "Deleting…" until the delete is acknowledged. In memory only: after a
    /// restart the row simply reads as deleted.
    @MainActor
    var deleteTracking: [UUID: Data] = [:]
    /// Group message id of the most recent group send, set by the fan-out.
    @MainActor
    var lastGroupSendId: Data?
    private static let maxPendingV2SendsPerContact = 16

    /// Audit M1: sender-side debounce for proactive chain rotation.
    /// Last time we asked a given peer to mint a fresh chain. Reset
    /// across process restarts — a duplicate request after a relaunch
    /// is harmless because the recipient's `ChainRefreshLimit`
    /// collapses it.
    @MainActor
    private var chainRotationLastRequestedAt: [UUID: Date] = [:]

    /// Sender-side cooldown between proactive chain-rotation requests
    /// for the same contact. 1 h is much shorter than the natural
    /// rotation cadence (~13 000 tokens / direction = months at
    /// typical volume) so a legit rotation never hits this cap, and
    /// comfortably longer than any reconnect storm.
    private static let chainRotationRequestCooldown: TimeInterval = 60 * 60

    /// Cooldown for replacing a chain that still uses the untagged
    /// step. Such a chain is fully usable, so the request is not
    /// urgent; a peer that answers with another legacy chain is asked
    /// once a day, not once an hour.
    private static let legacyChainRotationCooldown: TimeInterval = 24 * 60 * 60

    /// Audit M1: fire a sealed `chainRefreshRequest` envelope iff the
    /// contact's outbound chain has crossed the rotation threshold
    /// AND we haven't requested a rotation for them in the last hour.
    /// Replaces the prior log-only handling at the two `shouldRotate`
    /// observation sites; closes the audit M1 follow-up properly
    /// without the cooldown-deadlock the reverted commit 62dcc54
    /// introduced — that one fired BUNDLE_REQUEST and tripped the
    /// recipient's 6 h `chainServeCooldown`. The chain-refresh path
    /// uses its own limit on the recipient side (`ChainRefreshLimit`).
    @MainActor
    private func maybeRequestProactiveChainRotation(forContactAt idx: Int) {
        guard let chain = state.contacts[idx].outboundTokenChain,
              chain.shouldRotate || chain.isLegacy else { return }
        let contact = state.contacts[idx]
        let now = Date()
        // The 80 percent case keeps its one hour; a chain that is only
        // legacy waits a day between requests.
        let cooldown = chain.shouldRotate ? Self.chainRotationRequestCooldown : Self.legacyChainRotationCooldown
        if let last = chainRotationLastRequestedAt[contact.id],
           now.timeIntervalSince(last) < cooldown {
            return
        }
        guard let session,
              let client = readyRelays.first else { return }
        let sent = sendChainRefreshRequest(toPeer: contact.identityPub, via: client, session: session)
        guard sent else { return }
        chainRotationLastRequestedAt[contact.id] = now
        pzLog(
            "[pizzini] v2 chain at rotation threshold (\(chain.nextIndex - 1)/\(chain.length)) — "
            + "sent chainRefreshRequest to \(self.short(contact.identityPub))"
        )
    }

    /// v2 cutover recovery: trigger a peer-bundle refresh (which the
    /// recipient answers with a sealed `chainSeedDelivery`), and
    /// queue the user's text so we re-issue the send once the chain
    /// lands. No parallel v1 fallback — this is the only path back
    /// to working sends when a chain is missing.
    @MainActor
    /// Hold a one-to-one message until a new session and a chain exist. The text
    /// is kept in the encrypted database (`held_messages`), so it survives a
    /// relaunch; `flushHeldMessages` sends it.
    private func queueUntilNewSession(text: String, forContactAt idx: Int) -> Bool {
        let contact = state.contacts[idx]
        let scope = contact.id.heldScope
        let held = (try? SQLiteStorage.shared?.heldMessages(scope: scope)) ?? []
        guard held.count < Self.maxHeldMessagesPerScope else {
            appendSystem(
                String(localized: "Too many messages queued while reconnecting. Try again later.", comment: "System line shown inside a one-to-one chat conversation when too many outgoing messages are waiting for a connection refresh"),
                to: idx,
            )
            return false
        }
        do { try SQLiteStorage.shared?.appendHeldMessage(scope: scope, isGroup: false, text: text) } catch {
            appendSystem(
                String(localized: "Couldn't encrypt this message. Try sending it again.", comment: "System line shown inside a group conversation when encrypting a group message failed"),
                to: idx,
            )
            return false
        }
        if held.isEmpty {
            appendSystem(
                String(localized: "Waiting for a new secure session with this contact. Your message will be sent as soon as it is ready.", comment: "System line shown inside a one-to-one chat after a restore, when a message is held back until a new secure session with the contact exists"),
                to: idx,
            )
        }
        if relayHolds.isEmpty, !readyRelays.isEmpty {
            startSessionRefresh(forContactAt: idx, reshipChain: true)
        }
        return true
    }

    static let maxHeldMessagesPerScope = 50

    /// Persisted held messages of a contact or group (tests and UI).
    func heldMessageTexts(scope: Data) -> [String] {
        ((try? SQLiteStorage.shared?.heldMessages(scope: scope)) ?? []).map(\.text)
    }

    /// Send what was held back, once it can go out under a NEW session or chain:
    /// - one-to-one: the contact has a session again (not "needs new session"),
    ///   an outbound chain and a ready relay;
    /// - group: our own sender-key chain was renewed (`renewGroupChainAfterRestore`)
    ///   and a ready relay exists.
    /// Called on every relay connect, after a bundle and after a chain seed arrived.
    @MainActor
    func flushHeldMessages() {
        guard relayHolds.isEmpty, session != nil, !readyRelays.isEmpty, let store = SQLiteStorage.shared else { return }
        releaseHeldMessages(from: store)
    }

    /// Send what was held. A row is deleted only once its message is taken
    /// over; one that could not be sent stays for the next time.
    func releaseHeldMessages(from store: SQLiteStorage) {
        for idx in state.contacts.indices {
            let contact = state.contacts[idx]
            guard !contactNeedsNewSession(contact), contact.outboundTokenChain != nil else { continue }
            let rows = (try? store.heldMessages(scope: contact.id.heldScope)) ?? []
            for row in rows where !row.isGroup && !releasedHeldRows.contains(row.id) {
                if send(row.text, to: contact, queueIfNoChain: false) {
                    deleteReleasedHeldRow(row.id, from: store)
                }
            }
        }
        for gIdx in state.groups.indices {
            let group = state.groups[gIdx]
            let rows = (try? store.heldMessages(scope: group.id)) ?? []
            guard !rows.isEmpty else { continue }
            if group.myCurrentDistributionId == nil { renewGroupChainAfterRestore(groupId: group.id) }
            guard state.groups.first(where: { $0.id == group.id })?.myCurrentDistributionId != nil else { continue }
            for row in rows where row.isGroup && !releasedHeldRows.contains(row.id) {
                if sendGroupMessage(groupId: group.id, text: row.text, replyTo: row.replyTo) {
                    deleteReleasedHeldRow(row.id, from: store)
                }
            }
        }
    }

    /// A row that cannot be deleted is remembered, so it is not sent twice.
    private func deleteReleasedHeldRow(_ id: Int64, from store: SQLiteStorage) {
        do {
            try store.deleteHeldMessage(id: id)
        } catch {
            releasedHeldRows.insert(id)
            diagLog("send", "a released held message could not be deleted: \(error)")
        }
    }

    private func refreshChainAndQueue(text: String, forContactAt idx: Int) -> Bool {
        let contact = state.contacts[idx]
        let queue = pendingV2Sends[contact.id] ?? []
        if queue.count >= Self.maxPendingV2SendsPerContact {
            diagLog(
                "send",
                "refresh-queue FULL for \(short(contact.identityPub)) — dropping send "
                + "(queue=\(queue.count)/\(Self.maxPendingV2SendsPerContact))"
            )
            appendSystem(
                String(localized: "Too many messages queued while reconnecting. Try again later.", comment: "System line shown inside a one-to-one chat conversation when too many outgoing messages are waiting for a connection refresh"),
                to: idx,
            )
            return false
        }
        pendingV2Sends[contact.id, default: []].append(text)
        diagLog(
            "send",
            "send for \(short(contact.identityPub)) queued behind chain refresh "
            + "(queue depth now \(queue.count + 1)); firing BUNDLE_REQUEST"
        )
        appendSystem(String(localized: "Refreshing connection — your message will go out shortly.", comment: "System line shown inside a one-to-one chat conversation while delivery keys are being refreshed before a queued message is sent"), to: idx)
        requestBundleWithHashcash(fromPeer: contact.identityPub)
        return true
    }

    /// Drain queued sends after a chain arrives. Called from
    /// `handleChainSeedDelivery`. Re-submits each pending message via
    /// `send(_:to:)`, which now finds a chain installed and takes
    /// the v2 path.
    @MainActor
    func drainPendingV2Sends(forContactAt idx: Int) {
        let contact = state.contacts[idx]
        guard let pending = pendingV2Sends.removeValue(forKey: contact.id), !pending.isEmpty
        else { return }
        for text in pending {
            send(text, to: contact)
        }
    }

    /// v2 token mint: pop the next token off the contact's outbound
    /// hash chain, advance the cursor, persist. Returns nil when no
    /// chain is installed or the chain is exhausted — caller calls
    /// `refreshChainAndQueue` to recover. Encoding to wire bytes is
    /// the caller's job (`HashChainToken.encode`).
    ///
    /// Internal-not-private so the group fan-out path in
    /// `ChatStoreGroups.swift` can mint one v2 token per recipient
    /// without duplicating the persist logic.
    @MainActor
    func v2TokenWire(forContactAt idx: Int) -> Data? {
        mintV2DeliveryToken(forContactAt: idx).map { HashChainToken.encode($0) }
    }

    @MainActor
    func mintV2DeliveryToken(forContactAt idx: Int) -> HashChainToken.Token? {
        let peer = state.contacts[idx].identityPub
        guard var chain = state.contacts[idx].outboundTokenChain else {
            diagLog("send", "NO CHAIN for \(short(peer)) — mintV2DeliveryToken returns nil; refreshChainAndQueue will fire")
            return nil
        }
        guard let token = HashChainToken.nextToken(in: &chain) else {
            diagLog("send", "CHAIN EXHAUSTED for \(short(peer)) (length=\(chain.length), nextIndex=\(chain.nextIndex)) — refreshChainAndQueue will fire")
            return nil
        }
        let remaining = chain.length - (chain.nextIndex - 1)
        state.contacts[idx].outboundTokenChain = chain
        Storage.upsertContact(state.contacts[idx])
        diagLog(
            "send",
            "minted v2 token idx=\(token.index) for \(short(peer)) "
            + "(chain remaining \(remaining)/\(chain.length))"
        )
        return token
    }

    /// Roll the contact's outbound-chain cursor back by one and
    /// re-persist. Called on the encrypt-failure path AFTER a
    /// `mintV2DeliveryToken` advanced the cursor but the frame that
    /// would have carried that index was never handed to the relay
    /// layer. Without this, every transient `encryptSealed` failure
    /// permanently shortens the chain by one and brings `shouldRotate`
    /// / exhaustion forward. Invariant: a chain index is consumed iff
    /// a frame carrying it actually reached the wire path.
    ///
    /// Only rolls back if the chain still looks exactly like the one
    /// the token was minted from (`nextIndex == mintedIndex + 1`, i.e.
    /// no other mint advanced the cursor in between) — a defensive
    /// no-op otherwise.
    @MainActor
    func rollbackV2DeliveryToken(forContactAt idx: Int, mintedIndex: Int) {
        guard idx >= 0, idx < state.contacts.count,
              var chain = state.contacts[idx].outboundTokenChain,
              chain.nextIndex == mintedIndex + 1 else {
            return
        }
        chain.nextIndex = mintedIndex
        state.contacts[idx].outboundTokenChain = chain
        Storage.upsertContact(state.contacts[idx])
        diagLog(
            "send",
            "rolled back v2 token idx=\(mintedIndex) for "
            + "\(short(state.contacts[idx].identityPub)) — encrypt failed, index not consumed"
        )
    }

    /// Audit M1: recipient side. Sender's outbound chain to us hit
    /// the 80 % `shouldRotate` threshold and they've asked us to
    /// mint + ship a fresh one. Like the
    /// `BUNDLE_REQUEST → publishBundle + serveChain` path but without
    /// the ML-KEM-1024 prekey burn: this path mints a chain only. It
    /// is served at most once per 6 h and 8 times per 30 days per
    /// contact (`ChainRefreshLimit`), because each serve registers a
    /// chain on every relay.
    @MainActor
    private func handleChainRefreshRequest(
        fromPeer peer: Data,
        contactIdx idx: Int,
        via client: RelayClient,
        session: Session
    ) {
        diagLog(
            "chain",
            "chainRefreshRequest from \(short(peer)) — "
            + "serveChain(refresh)"
        )
        serveChain(
            forPeer: peer,
            via: client,
            session: session,
            refresh: true,
        )
        _ = idx
    }

    /// Handle a sealed `chainSeedDelivery` payload. The peer (who minted
    /// the chain and registered the root with the relay) has shipped us
    /// the seed for our outbound v2 token chain to them. Install or
    /// replace `Contact.outboundTokenChain`; the next SEND will derive
    /// tokens from this chain instead of popping from the v1 stash.
    @MainActor
    func handleChainSeedDelivery(payload: Data, contactIdx idx: Int, device: UInt8 = 1) {
        let peer = state.contacts[idx].identityPub
        // The seed of a device other than 1 belongs to that device's channel.
        if device != 1 {
            installDeviceChain(payload: payload, peer: peer, device: device)
            return
        }
        // Verifying the chain root costs up to `maxChainLength` hashes, so it runs off the main
        // actor; the install below then happens in arrival order.
        HashChainToken.decodeSeedDeliveryOffMain(payload) { [weak self] chain in
            self?.installChainSeedDelivery(chain, payloadSize: payload.count, peer: peer)
        }
    }

    @MainActor
    private func installChainSeedDelivery(_ chain: HashChainToken.Chain?, payloadSize: Int, peer: Data) {
        // The contact may have been deleted while the root was being checked.
        guard let idx = contactIndex(forIdentity: peer) else { return }
        guard let chain else {
            diagLog("chain", "chainSeedDelivery MALFORMED payload from \(short(peer)) (payload=\(payloadSize)B)")
            return
        }
        // Replacing an existing chain is legitimate (rotation); the old
        // chain's unused indices are simply discarded — the relay's
        // `(recipient, chainID)` state for the old chain ages out via
        // the relay's GC. Logging makes the rotation auditable in
        // sysdiagnose without revealing chain bytes.
        let priorChainID = state.contacts[idx].outboundTokenChain?.chainID
        state.contacts[idx].outboundTokenChain = chain
        Storage.upsertContact(state.contacts[idx])
        let pendingCount = pendingV2Sends[state.contacts[idx].id]?.count ?? 0
        diagLog(
            "chain",
            "chainSeedDelivery INSTALLED for \(short(peer)) "
            + "chainID=\(hex(chain.chainID)) length=\(chain.length) "
            + "rotation=\(priorChainID != nil) drain=\(pendingCount)"
        )
        // Drain any sends that were waiting on this chain. Each one
        // re-enters `send(_:to:)`, which now finds the chain and
        // takes the v2 path.
        drainPendingV2Sends(forContactAt: idx)
        flushHeldMessages()
        // Housekeeping (group operations, keys, bootstraps) that waited for the chain.
        flushDeviceBacklog(identity: peer, device: 1)
        // With the chain we can finally tell the contact about our devices
        // (a no-op when the account has no linked device).
        sendCurrentDeviceList(toContactAt: idx)
    }

    /// Mint a fresh outbound chain for the named peer and ship the seed
    /// via the sealed Double Ratchet. Called when (a) we're answering a
    /// peer's bootstrap (post-bundle) — the v2 replacement for
    /// `issueTokens` — and (b) the peer's outbound chain is approaching
    /// exhaustion (`shouldRotate`) so we mint a successor before the
    /// current one dries up. No-op if we have no session yet.
    ///
    /// Order is load-bearing: REGISTER_CHAIN must reach EVERY relay
    /// before the peer presents a token, otherwise the relay returns
    /// "unknown chain". Broadcasting both on the same relay set in
    /// this order means the registration is queued before the
    /// recipient's first v2 SEND can possibly land back.
    @MainActor
    /// Returns true iff the seed was successfully encrypted and shipped.
    /// Caller uses the boolean to drive `lastChainServedAt` so a
    /// failed serve does not engage the chain-serve cooldown — without
    /// that, the very first attempt (typically before a libsignal
    /// session to the peer exists) would burn the cooldown window and
    /// every later retry would silently rate-limit.
    /// Audit M1: sender side. Encrypt + ship a sealed
    /// `chainRefreshRequest` envelope to the peer who owns (minted)
    /// our outbound chain. Burns ONE token from the chain we're
    /// asking to rotate — we have ~20 % of the chain left at the
    /// `shouldRotate` threshold, so plenty of headroom for the
    /// request itself plus normal sends while waiting for the
    /// reply.
    ///
    /// Returns true if the request was encrypted and queued for
    /// broadcast. False if there's no chain to derive a token from
    /// (already exhausted — fall back to the heavier reactive path
    /// in `refreshChainAndQueue`) or if encryption failed (no
    /// session yet, etc.).
    @discardableResult
    private func sendChainRefreshRequest(toPeer peer: Data, via client: RelayClient, session: Session) -> Bool {
        guard let idx = contactIndex(forIdentity: peer) else { return false }
        guard let v2Token = mintV2DeliveryToken(forContactAt: idx) else {
            // No chain → no token. The reactive
            // `refreshChainAndQueue` path covers exhaustion; we
            // don't double-fire here.
            return false
        }
        let messageId = Self.makeMessageId()
        let inner = Data([RelayClient.InnerEnvelopeKind.chainRefreshRequest.rawValue])
        let sealed: Data
        do {
            sealed = try session.encryptSealed(
                peer: peer,
                messageId: messageId,
                plaintext: inner,
            )
        } catch {
            pzLog("[pizzini] chainRefreshRequest encrypt failed: \(error)")
            return false
        }
        // Fail-closed: the ratchet advanced in `encryptSealed`; if the
        // advance is not durably committed, the sealed bytes must not
        // reach the wire. Return false (no broadcast) — the caller
        // treats that the same as an encrypt failure and the reactive
        // refresh path retries later.
        guard persistSession() else {
            pzLog("[pizzini] chainRefreshRequest ABORTED — session persist failed; no ciphertext on wire")
            return false
        }
        let wireToken = HashChainToken.encode(v2Token)
        sendSealedToRelays(
            toPeer: peer,
            sealedCiphertext: sealed,
            ttlSeconds: UInt32(Contact.chainRefreshRequestTTL),
            baseToken: wireToken,
        )
        _ = client
        return true
    }

    /// Mint a chain for `peer` (device 1) and hand it over. The register row, the registration at the relays and the
    /// release of the previous chain are `ChainIssuance`'s order; this supplies the seed delivery itself.
    @discardableResult
    private func sendChainSeedDelivery(toPeer peer: Data, via client: RelayClient, session: Session) -> Bool {
        let chain = HashChainToken.mintChain()
        _ = client
        return ChainIssuance.issue(
            chain: chain, owner: peer, device: 1, storage: SQLiteStorage.shared, relays: chainIssuanceRelays(),
        ) {
            // The seed goes out as the dedicated `FRAME_TYPE_CHAIN_SEED_DELIVERY`
            // wire frame, NOT a sealed SEND. The first chain seed in a
            // pair predates any chain on the wire, so there's no v2
            // delivery token to derive; a SEND with empty token is
            // correctly rejected by the relay's `check_delivery_token`.
            // The chain-seed frame skips the token gate and is rate-
            // limited per-(sender, recipient) at the relay instead.
            // The inner sealed envelope still carries the
            // `chainSeedDelivery` inner kind; the recipient verifies
            // this and the contact-gate before installing the chain.
            var inner = Data([RelayClient.InnerEnvelopeKind.chainSeedDelivery.rawValue])
            inner.append(HashChainToken.encodeSeedDelivery(chain))
            do {
                let sealed = try session.encryptSealed(
                    peer: peer,
                    messageId: Self.makeMessageId(),
                    plaintext: inner,
                )
                // Fail-closed: the ratchet advanced in `encryptSealed`. If
                // the advance is not durably committed, the sealed frame
                // must not reach the wire: the caller treats it like an
                // encrypt failure, the chain is withdrawn again and the
                // retry path re-serves once Keychain writes recover.
                guard persistSession() else {
                    diagLog(
                        "chain",
                        "chainSeedDelivery → \(short(peer)) ABORTED — session persist failed; "
                        + "no ciphertext on wire"
                    )
                    return false
                }
                let fanout = broadcastToRelays {
                    $0.sendChainSeedFrame(toPeer: peer, sealedCiphertext: sealed)
                }
                // With no connected relay the seed went nowhere, so the previous chain must stay in force.
                guard fanout > 0 else {
                    diagLog("chain", "chainSeedDelivery → \(short(peer)) not sent: no connected relay")
                    return false
                }
                diagLog(
                    "chain",
                    "shipped chainSeedDelivery → \(short(peer)) "
                    + "chainID=\(hex(chain.chainID)) length=\(chain.length) "
                    + "sealed=\(sealed.count)B fanout=\(fanout)"
                )
                return true
            } catch {
                // Almost always "no session yet" — happens when peer asked
                // for our bundle before we'd processed theirs. Don't burn
                // the cooldown; the retry in `maybeServePendingChain` will
                // fire as soon as session establishes.
                pzLog("[pizzini] chainSeedDelivery encrypt failed: \(error) — will retry when session lands")
                return false
            }
        }
    }

    /// Mint a fresh outbound chain for `peer` and ship the seed over
    /// the sealed Double Ratchet. Called right after we serve their
    /// bundle (the bundle-coupled path passes `cooldown:
    /// Contact.chainServeCooldown` = 6 h, judged by `lastChainServedAt`;
    /// `cooldown: 0` re-ships regardless)
    /// and from the audit-M1 proactive-refresh path (`refresh: true`),
    /// which is judged by its own history `chainRefreshServedAt` and
    /// `ChainRefreshLimit` (6 h apart, 8 per 30 days). The refresh path
    /// never moves `lastChainServedAt` once it is set, so a peer's
    /// refresh requests cannot postpone the bundle-coupled re-issue.
    func serveChain(
        forPeer peer: Data,
        via relay: RelayClient,
        session: Session,
        cooldown: TimeInterval = Contact.chainServeCooldown,
        refresh: Bool = false,
    ) {
        guard let idx = contactIndex(forIdentity: peer) else { return }
        if refresh {
            if !ChainRefreshLimit.allows(served: state.contacts[idx].chainRefreshServedAt, now: Date()) {
                pzLog("[pizzini] chain refresh not served for \(self.short(peer)) (rate limit)")
                return
            }
        } else if let last = state.contacts[idx].lastChainServedAt,
                  Date().timeIntervalSince(last) < cooldown {
            pzLog(
                "[pizzini] chain serve rate-limited for \(self.short(peer)) "
                + "(cooldown=\(Int(cooldown))s)"
            )
            return
        }
        // sealed_sender encryptSealed needs a libsignal session with the
        // peer — i.e. we must have processed their bundle. The typical
        // asymmetric pairing has peer's BUNDLE_REQUEST arriving BEFORE
        // we've fetched their bundle, so the first call here finds
        // sessionEstablished=false and must defer. The bundle-response
        // handler (and any other path that flips sessionEstablished)
        // calls `maybeServePendingChain` to drain.
        guard state.contacts[idx].sessionEstablished else {
            pzLog("[pizzini] chain serve deferred for \(self.short(peer)) — no session yet")
            return
        }
        let ok = sendChainSeedDelivery(toPeer: peer, via: relay, session: session)
        guard ok else {
            diagLog("chain", "serveChain failed (sendChainSeedDelivery returned false) for \(short(peer))")
            return
        }
        diagLog(
            "chain",
            "serveChain shipped for \(short(peer)) (refresh=\(refresh))"
        )
        // Only stamp on success so a failed serve doesn't engage the
        // cooldown — otherwise the very first deferred attempt would
        // win the cooldown window even though no chain was shipped.
        let now = Date()
        if refresh {
            state.contacts[idx].chainRefreshServedAt = ChainRefreshLimit.recording(now, in: state.contacts[idx].chainRefreshServedAt)
            // "A chain was served" must hold after a first serve through this path as well; later ones leave the stamp alone.
            if state.contacts[idx].lastChainServedAt == nil { state.contacts[idx].lastChainServedAt = now }
        } else {
            state.contacts[idx].lastChainServedAt = now
        }
        Storage.upsertContact(state.contacts[idx])
    }

    /// Mint a fresh delivery-token chain for `peer`, register it with the
    /// connected relays and ship the seed over the current session, ignoring
    /// the serve cooldown. Used after a restore or a device transfer, when the
    /// peer's copy of our chain state is gone or stale, and after a session
    /// refresh (`ChatStore+SessionRefresh.swift`).
    @MainActor
    func reshipDeliveryChain(toPeer peer: Data, via relay: RelayClient) {
        guard let session else { return }
        serveChain(forPeer: peer, via: relay, session: session, cooldown: 0)
    }

    /// Drain the "owe peer a chain seed but couldn't ship yet" state.
    /// Called from every path that flips `sessionEstablished` to true.
    /// The signal that peer is owed a chain is "we served them a
    /// bundle but never successfully shipped a chain after it" —
    /// `lastBundleServedAt != nil && lastChainServedAt == nil`.
    @MainActor
    func maybeServePendingChain(forContactAt idx: Int) {
        guard let session else { return }
        guard idx >= 0, idx < state.contacts.count else { return }
        let contact = state.contacts[idx]
        guard contact.sessionEstablished else { return }
        guard contact.lastBundleServedAt != nil, contact.lastChainServedAt == nil else { return }
        // Pick any connected relay for the `via` parameter; serveChain's
        // sealed envelope fans out via `broadcastToRelays` so the
        // specific client passed in is informational only.
        guard let anyRelay = readyRelays.first else { return }
        pzLog("[pizzini] retrying deferred chain serve for \(self.short(contact.identityPub))")
        serveChain(forPeer: contact.identityPub, via: anyRelay, session: session)
    }

    /// Default per-message TTL until Phase 4's per-message picker lands.
    /// Matches the brief's "1 day (recommended)" default.
    private static let defaultTTLSeconds: UInt32 = 24 * 60 * 60

    /// 16 random bytes — Phase 4 plumbs this into the outbox so the
    /// sender can match acks against in-flight entries.
    static func makeMessageId() -> Data {
        var bytes = [UInt8](repeating: 0, count: 16)
        let rc = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        precondition(rc == errSecSuccess, "SecRandom must succeed")
        return Data(bytes)
    }

    func deleteChat(_ contact: Contact) {
        guard let idx = contactIndex(forIdentity: contact.identityPub) else { return }
        let clearedAt = Date()
        guard Storage.deleteAllContactMessages(contactId: state.contacts[idx].id) else {
            appendSystem(Self.notDeletedText(), to: idx)
            return
        }
        state.contacts[idx].log.removeAll()
        state.contacts[idx].lastMessageAt = nil
        state.contacts[idx].lastSeenAt = clearedAt
        Storage.upsertContact(state.contacts[idx])
        refreshAppBadge()
        sendAccountSync(.chatCleared(scope: contact.identityPub), at: clearedAt)
    }

    func deleteContact(_ contact: Contact, syncToSiblings: Bool = true) {
        guard let idx = contactIndex(forIdentity: contact.identityPub) else { return }
        guard Storage.deleteContact(id: state.contacts[idx].id) else {
            appendSystem(Self.notDeletedText(), to: idx)
            return
        }
        if syncToSiblings { sendAccountSync(.contactRemoved(identity: contact.identityPub)) }
        state.contacts.remove(at: idx)
        forgetActionLedger(scope: contact.identityPub)
        // The contact must not keep tokens we handed out: withdraw every chain issued to any of its devices.
        revokeIssuedChains(of: contact.identityPub)
        try? session?.forgetPeer(peerIdentity: contact.identityPub)
        // A contact added again later is a new relationship: its pair key starts from nothing (PROTOCOL 11.10).
        try? session?.pairReset(peer: contact.identityPub)
        try? session?.pqReset(peer: contact.identityPub)
        pairBundleRefusals[contact.identityPub] = nil
        heldSessionReplacements.forget(identity: contact.identityPub)
        keepHeldSessionReplacements()
        // All devices of the contact: lists, channels, backlog.
        devices.lists[contact.identityPub] = nil
        for key in devices.channels.keys where key.identity == contact.identityPub { devices.channels[key] = nil }
        Storage.deleteDeviceState(identity: contact.identityPub)
        persistSession()
        refreshAppBadge()
    }

    func deleteAllChats() {
        let now = Date()
        for i in state.contacts.indices {
            guard Storage.deleteAllContactMessages(contactId: state.contacts[i].id) else {
                appendSystem(Self.notDeletedText(), to: i)
                continue
            }
            state.contacts[i].log.removeAll()
            state.contacts[i].lastMessageAt = nil
            state.contacts[i].lastSeenAt = now
            Storage.upsertContact(state.contacts[i])
            sendAccountSync(.chatCleared(scope: state.contacts[i].identityPub), at: now)
        }
        refreshAppBadge()
    }

    /// Called when the user enters a chat — clears its unread count
    /// and, if read receipts are enabled for this contact, emits a
    /// single sealed `read` envelope covering the highest message_id
    /// seen so the peer can show "Read" in their UI.
    func markRead(contactID: UUID) {
        guard let idx = state.contacts.firstIndex(where: { $0.id == contactID }) else { return }
        state.contacts[idx].lastSeenAt = Date()
        Storage.upsertContact(state.contacts[idx])
        refreshAppBadge()
        emitReadReceiptIfEnabled(forContactAt: idx)
        sendReadSync(
            scope: state.contacts[idx].identityPub,
            upTo: state.contacts[idx].log.last(where: { $0.side == .peer })?.messageId,
        )
    }

    func setContactTTL(_ contact: Contact, seconds: UInt32) {
        guard let idx = contactIndex(forIdentity: contact.identityPub) else { return }
        state.contacts[idx].ttlSeconds = seconds
        Storage.upsertContact(state.contacts[idx])
        syncContactChanged(at: idx)
    }

    /// Set the per-chat read-receipts override. Three modes:
    ///   - `.followDefault` — inherits `state.defaultReadReceiptsEnabled`.
    ///   - `.alwaysOn`      — opt in for this contact regardless.
    ///   - `.alwaysOff`     — opt out for this contact regardless.
    func setReadReceiptsMode(_ contact: Contact, mode: ReadReceiptsMode) {
        guard let idx = contactIndex(forIdentity: contact.identityPub) else { return }
        state.contacts[idx].readReceiptsMode = mode
        Storage.upsertContact(state.contacts[idx])
        syncContactChanged(at: idx)
    }

    /// App-wide default for read receipts. Flips immediately apply to
    /// every contact whose `readReceiptsMode == .followDefault`; the
    /// `.alwaysOn` / `.alwaysOff` per-chat overrides are unaffected.
    func setDefaultReadReceipts(_ enabled: Bool) {
        guard state.defaultReadReceiptsEnabled != enabled else { return }
        state.defaultReadReceiptsEnabled = enabled
        Storage.upsertSettings(state)
        syncDefaultReadReceipts()
    }

    /// Toggle per-contact mute. When muted, inbound messages from this
    /// peer don't fire haptics or bump the NSE badge floor; delivery
    /// and persistence are unchanged.
    func setContactMuted(_ contact: Contact, muted: Bool) {
        guard let idx = contactIndex(forIdentity: contact.identityPub) else { return }
        state.contacts[idx].mutedAt = muted ? Date() : nil
        Storage.upsertContact(state.contacts[idx])
        refreshAppBadge()
        syncContactChanged(at: idx)
    }

    /// App-wide notifications mute. Suppresses the NSE badge bump and
    /// in-app haptic without affecting message delivery.
    func setNotificationsMuted(_ muted: Bool) {
        guard state.notificationsMuted != muted else { return }
        state.notificationsMuted = muted
        Storage.upsertSettings(state)
        refreshAppBadge()
    }

    /// Block a peer by identityPub. Stronger than `deleteContact`:
    /// survives re-pair, dropped at every receive-side gate.
    /// Idempotent.
    func blockIdentity(_ identityPub: Data, syncToSiblings: Bool = true) {
        if syncToSiblings { sendAccountSync(.blockChanged(identity: identityPub, blocked: true)) }
        if !state.blockedIdentities.contains(identityPub) {
            state.blockedIdentities.append(identityPub)
        }
        Storage.blockIdentity(identityPub)
        // Hard-tear the in-memory contact row if present so the chat
        // stops surfacing in the list immediately. Tokens we hold for
        // sending TO them stay. Tokens they hold for sending to US are
        // withdrawn at the relays now (DEREGISTER_CHAIN), including after
        // an unblock: they have to ask for a fresh chain then. The relay
        // does not know about blocks, so without this their old chains
        // would keep delivering and waking this device until they run out.
        revokeIssuedChains(of: identityPub)
        if let idx = contactIndex(forIdentity: identityPub) {
            let contactId = state.contacts[idx].id
            state.contacts.remove(at: idx)
            forgetActionLedger(scope: identityPub)
            Storage.deleteContact(id: contactId)
        }
    }

    /// Lift a block. The peer remains unknown until they re-pair —
    /// blocking removes the contact row, so an unblock is "stop
    /// dropping at the gate" not "restore the relationship".
    func unblockIdentity(_ identityPub: Data, syncToSiblings: Bool = true) {
        // Stored first: a block that cannot be lifted on disk stays in force.
        guard Storage.unblockIdentity(identityPub) else { return }
        if syncToSiblings { sendAccountSync(.blockChanged(identity: identityPub, blocked: false)) }
        state.blockedIdentities.removeAll { $0 == identityPub }
    }

    /// True iff this peer's identityPub is on the block list. Hot
    /// path — every inbound BUNDLE_RESPONSE / chainSeedDelivery /
    /// SEND passes through this gate.
    func isIdentityBlocked(_ identityPub: Data) -> Bool {
        state.blockedIdentities.contains(identityPub)
    }

    @MainActor
    private func emitReadReceiptIfEnabled(forContactAt idx: Int) {
        let contact = state.contacts[idx]
        guard let last = contact.log.last(where: { $0.side == .peer && $0.messageId != nil }),
              let highest = last.messageId
        else { return }
        emitReadReceipt(forContactAt: idx, highestMessageId: highest)
    }

    /// Encrypt + ship one 0x04 readReceipt to the contact at `idx`
    /// covering `highestMessageId`. Internal-not-private so the group
    /// read path in `ChatStoreGroups.swift` can drive per-sender
    /// receipts without re-implementing the seal-and-send shell.
    /// Honours the same `readReceiptsEnabled` toggle: if the local
    /// user hasn't opted in to telling THIS contact when they read,
    /// the helper returns silently (the F-405 symmetric-drop guard
    /// on the receive side is the matching half).
    @MainActor
    func emitReadReceipt(forContactAt idx: Int, highestMessageId: Data) {
        let contact = state.contacts[idx]
        let effective = contact.effectiveReadReceiptsEnabled(
            globalDefault: state.defaultReadReceiptsEnabled
        )
        guard effective,
              let session,
              !readyRelays.isEmpty
        else { return }
        // Read receipts are NOT in the outbox retry walk — if we
        // pop a token + encrypt + hand to a disconnected
        // NWConnection, the bytes are silently dropped and the
        // sender's eye glyph never fires. Skip the emit when we
        // know the relay won't accept it; the next mark-read on
        // re-connect / chat re-open will retry with a fresh
        // receipt covering the same (or newer) highest messageId.
        guard relayState == .connected else {
            pzLog("[pizzini] deferring read receipt — relay not connected (state=\(relayState))")
            return
        }
        guard let v2 = mintV2DeliveryToken(forContactAt: idx) else {
            pzLog("[pizzini] cannot emit read receipt: chain missing or exhausted")
            return
        }
        let token = HashChainToken.encode(v2)
        var inner = Data([RelayClient.InnerEnvelopeKind.readReceipt.rawValue])
        inner.append(highestMessageId)
        do {
            let sealed = try session.encryptSealed(
                peer: contact.identityPub,
                messageId: Self.makeMessageId(),
                plaintext: inner,
            )
            // Fail-closed: the ratchet advanced in `encryptSealed`. If
            // the advance is not durably committed, do NOT put the
            // receipt on the wire — a cold launch would rehydrate
            // behind the wire state. Read receipts are not in the
            // retry walk, so the recovery is the next mark-read after
            // Keychain writes recover (it ships a fresh receipt
            // covering the same-or-newer highestMessageId).
            guard persistSession() else {
                pzLog("[pizzini] read-receipt ABORTED — session persist failed; no ciphertext on wire")
                // No frame reached the wire — return the token index the
                // mint advanced + persisted eagerly, so the chain isn't
                // shortened for nothing (invariant: an index is consumed
                // iff a frame carrying it actually went out).
                rollbackV2DeliveryToken(forContactAt: idx, mintedIndex: v2.index)
                return
            }
            let count = sendSealedToRelays(
                toPeer: contact.identityPub,
                sealedCiphertext: sealed,
                ttlSeconds: contact.ttlSeconds,
                baseToken: token,
            )
            sendBestEffortCompanions(forContactAt: idx, inner: inner, ttl: contact.ttlSeconds)
            // No relay was ready ⇒ the frame went nowhere. Read receipts
            // aren't in the retry walk, so nothing re-sends to consume the
            // index — return it, matching the persist-fail/throw branches.
            if count == 0 {
                rollbackV2DeliveryToken(forContactAt: idx, mintedIndex: v2.index)
            }
        } catch {
            pzLog("[pizzini] read-receipt encrypt failed: \(error)")
            rollbackV2DeliveryToken(forContactAt: idx, mintedIndex: v2.index)
        }
    }

    func rename(_ contact: Contact, to newName: String) {
        let trimmed = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let idx = contactIndex(forIdentity: contact.identityPub)
        else { return }
        state.contacts[idx].displayName = trimmed
        Storage.upsertContact(state.contacts[idx])
        syncContactChanged(at: idx)
    }

    // MARK: - Onboarding + security settings

    func completeOnboarding(enableBiometric: Bool) {
        state.onboardingCompleted = true
        state.biometricLockEnabled = enableBiometric
        Storage.upsertSettings(state)
    }

    func setBiometricLockEnabled(_ enabled: Bool) {
        guard state.biometricLockEnabled != enabled else { return }
        state.biometricLockEnabled = enabled
        Storage.upsertSettings(state)
        // If the user just disabled the lock, lift any active gate so
        // we don't strand them on an overlay they can no longer dismiss.
        if !enabled {
            LockManager.shared.unlockBecauseDisabled()
        }
    }

    func setAutoLockTimeout(_ value: AutoLockTimeout) {
        guard state.autoLockTimeout != value else { return }
        state.autoLockTimeout = value
        Storage.upsertSettings(state)
    }

    /// Switch the attachment-preview tier. Default `.off` — strict
    /// mode, no bytes parsed. `.quickLook` adds Apple's sandboxed
    /// QuickLook XPC; `.inlineThumbnail` parses incoming bytes
    /// in-process behind the `AttachmentThumbnail` guard set.
    func setAttachmentPreviewMode(_ mode: AttachmentPreviewMode) {
        guard state.attachmentPreviewMode != mode else { return }
        state.attachmentPreviewMode = mode
        Storage.upsertSettings(state)
    }

    /// Toggle the per-chat triple-tap panic gesture. Default OFF.
    /// When ON, three fast taps on the chat-content area inside an
    /// open chat instantly delete that chat (the per-contact log;
    /// the contact + the encryption session stay).
    func setPanicModeEnabled(_ enabled: Bool) {
        guard state.panicModeEnabled != enabled else { return }
        state.panicModeEnabled = enabled
        Storage.upsertSettings(state)
    }

    /// Toggle the contacts-list ordering: contacts above groups vs.
    /// groups above contacts. Default true (contacts above) because
    /// 1:1 chats are the more frequently-opened surface and a long
    /// groups section pushed them off the first viewport.
    func setContactsBeforeGroups(_ enabled: Bool) {
        guard state.contactsBeforeGroups != enabled else { return }
        state.contactsBeforeGroups = enabled
        Storage.upsertSettings(state)
    }

    /// Override the app's light/dark appearance. `.system` follows the
    /// OS toggle; `.light` / `.dark` pin the appearance regardless.
    /// Persisted under `AppState.appearanceMode` and applied by
    /// `ContentView` via `.preferredColorScheme(_:)`.
    func setAppearanceMode(_ mode: AppearanceMode) {
        guard state.appearanceMode != mode else { return }
        state.appearanceMode = mode
        Storage.upsertSettings(state)
    }

    /// Toggle the in-app haptic for messages landing in a chat OTHER
    /// than the active one. Default OFF — silent reliance on the
    /// badge + chat list updates is the privacy-first default; the
    /// haptic is opt-in for users who want a felt cue without the
    /// content leak of a banner.
    func setInAppHapticsEnabled(_ enabled: Bool) {
        guard state.inAppHapticsEnabled != enabled else { return }
        state.inAppHapticsEnabled = enabled
        Storage.upsertSettings(state)
    }

    /// True when the app-wide screenshot mask should be applied — i.e.
    /// the runtime self-test for the underlying `isSecureTextEntry`
    /// technique passed on this iOS version. The mask is unconditional
    /// when the technique works; there is no user-facing toggle. Read
    /// by `WindowSecureMask` before reparenting a scene's window.
    ///
    /// When the self-test fails (Apple has narrowed the technique on
    /// this iOS) `WindowSecureMask` skips the reparent rather than
    /// falsely advertise protection. The degraded state is surfaced
    /// to the user via the "Screenshot protection — degraded" Settings
    /// notice and documented in the FAQ.
    var shouldMaskAppContents: Bool {
        state.qrBlockEffective != false
    }

    /// Persist the runtime-self-test result for the QR-block trick.
    /// Called by `SecureScreenshotSelfTest.runIfNeeded` once on first
    /// launch and again after every iOS major-version change.
    func setQRBlockEffective(_ effective: Bool, osVersion: String) {
        state.qrBlockEffective = effective
        state.qrBlockTestedOSVersion = osVersion
        Storage.upsertSettings(state)
    }

    func resetIdentity() {
        invalidateIdentityBoundWork()
        // F-704: full teardown — null self.relay, invalidate retry
        // timer, clear delegate. Mirrors disconnectForBackground so
        // any queued retry tick that fires before connectRelay runs
        // again can't observe a half-reset state.
        teardownRelay()
        // Preserve non-identity configuration across the wipe. The relay
        // host is a network endpoint (typically a LAN IP for a physical
        // iPhone, loopback for the sim); resetting it to the
        // 127.0.0.1 default would leave a real device unable to find
        // the relay until the user re-edited it. Same reasoning for
        // the UX prefs (auto-lock, biometric, onboarding-seen):
        // they're not identity-derived.
        let preservedHost = state.relayHost
        let preservedAutoLock = state.autoLockTimeout
        let preservedBiometric = state.biometricLockEnabled
        let preservedOnboarding = state.onboardingCompleted
        let preservedPreviewMode = state.attachmentPreviewMode
        let preservedPanicMode = state.panicModeEnabled
        let preservedContactsBeforeGroups = state.contactsBeforeGroups
        let preservedInAppHaptics = state.inAppHapticsEnabled
        // Privacy-oriented preference: surviving the identity wipe so
        // a user who set "default read receipts off" doesn't have
        // them silently turn back on after a duress-style reset.
        let preservedDefaultReadReceipts = state.defaultReadReceiptsEnabled
        let preservedNotificationsMuted = state.notificationsMuted
        // The block list is by identityPub, not contact id. Its
        // purpose is to outlive the contact row, so a peer the user
        // blocked then "removed" can't simply re-pair around the
        // block. Preserve across identity reset.
        let preservedBlocked = state.blockedIdentities
        // Appearance is a pure UX choice with no identity correlation,
        // so the explicit-reset path preserves it. The duress path
        // (Storage.eraseAndReinitialize, clearPasscodes branch) does
        // NOT preserve it — a freshly-installed app is light/system
        // by default, and a dark-mode-pinned post-wipe surface would
        // signal "this device has been used before" to a coercer.
        let preservedAppearance = state.appearanceMode
        // The passcode rows stay through this reset, so the fact that a
        // duress passcode is among them stays too.
        let preservedDuressConfigured = state.duressPasscodeConfigured
        let resetState = AppState(
            relayHost: preservedHost,
            onboardingCompleted: preservedOnboarding,
            biometricLockEnabled: preservedBiometric,
            autoLockTimeout: preservedAutoLock,
            attachmentPreviewMode: preservedPreviewMode,
            panicModeEnabled: preservedPanicMode,
            contactsBeforeGroups: preservedContactsBeforeGroups,
            inAppHapticsEnabled: preservedInAppHaptics,
            defaultReadReceiptsEnabled: preservedDefaultReadReceipts,
            notificationsMuted: preservedNotificationsMuted,
            blockedIdentities: preservedBlocked,
            appearanceMode: preservedAppearance,
            duressPasscodeConfigured: preservedDuressConfigured,
        )
        // F-703: write the post-reset AppState to Keychain BEFORE wiping
        // the device-store / outbox / legacy slots. The previous order
        // (wipe, then re-create-and-persist) had a process-kill window
        // between the two where on next launch `loadAppState()` returned
        // `AppState()` defaults — silently dropping the user's biometric
        // lock posture among the preserved fields. Now the new value is
        // durable across the wipe call's sequence of Keychain ops.
        Storage.upsertSettings(resetState)
        Storage.resetEverything(preserveAppState: true)
        state = resetState
        outbox = .empty
        devices = DeviceDirectory()
        deviceBundleRequestedAt.removeAll()
        deviceChainRecoveryRequestedAt.removeAll()
        // Re-pair UX: explicit reset → surface the one-shot
        // banner that tells the user their identity changed and
        // anyone who had them as a contact must delete + re-scan
        // their new QR. NOT fired on `duressWipe()` (see that
        // method's design — coercer-watching invariant).
        identityResetBannerPending = true
        do {
            let s = try Storage.loadOrCreateSession()
            session = s
            myIdentityPublicCached = try s.identityPublic()
            connectRelay()
            initError = nil
        } catch {
            initError = String(describing: error)
        }
        refreshAppBadge()
    }

    // MARK: - Relay holds (device transfer)

    /// Which phone of a transfer is in doubt, persisted next to the hold.
    enum TransferDoubtRole: String, Sendable {
        /// Old phone: everything was sent, the new phone's answer never arrived.
        case oldPhone = "old"
        /// New phone: the snapshot was committed, the old phone was not told.
        case newPhone = "new"
    }

    /// The persisted role of an `inDoubt` hold, if any.
    var transferDoubtRole: TransferDoubtRole? {
        UserDefaults.standard.string(forKey: Self.transferInDoubtDefaultsKey).flatMap(TransferDoubtRole.init(rawValue:))
    }

    /// Take this phone off the relays and keep it off until `releaseRelays`.
    /// For `transferOut` the session is parked too, so nothing can encrypt (and
    /// advance a ratchet) while the snapshot is read and sent.
    @MainActor
    func holdRelays(_ hold: RelayHold) {
        relayHolds.insert(hold)
        teardownRelay()
        if hold == .transferOut, let s = session {
            parkedSession = s
            session = nil
        }
    }

    /// Persist that this phone cannot know whether the other one holds the
    /// identity now. Survives a relaunch; the relays stay off until the user decides.
    @MainActor
    func markTransferInDoubt(_ role: TransferDoubtRole) {
        UserDefaults.standard.set(role.rawValue, forKey: Self.transferInDoubtDefaultsKey)
        relayHolds.insert(.inDoubt)
    }

    /// Take back `markTransferInDoubt` of the new phone: the import rolled back, so nothing was committed and no doubt
    /// remains. Only the marker and its hold go; the transfer hold of the flow stays until the flow itself ends.
    @MainActor
    func clearTransferInDoubtMarker() {
        UserDefaults.standard.removeObject(forKey: Self.transferInDoubtDefaultsKey)
        relayHolds.remove(.inDoubt)
        transferInDoubtFromLaunch = false
    }

    /// Lift one hold. When the last one goes the relays connect again
    /// (`reconnect: false` for a phone that is about to be wiped).
    @MainActor
    func releaseRelays(_ hold: RelayHold, reconnect: Bool = true) {
        relayHolds.remove(hold)
        if hold == .inDoubt {
            TransferResumeStore.erase()
            UserDefaults.standard.removeObject(forKey: Self.transferInDoubtDefaultsKey)
            transferInDoubtFromLaunch = false
        }
        if hold == .transferOut, session == nil, let parked = parkedSession {
            session = parked
            parkedSession = nil
        }
        if reconnect, relayHolds.isEmpty { connectRelay() }
    }

    /// The old phone learned the transfer did NOT happen: undo the freeze.
    @MainActor
    func resumeAfterFailedTransfer() {
        releaseRelays(.inDoubt, reconnect: false)
        releaseRelays(.transferOut)
    }

    // MARK: - Adopting an imported snapshot

    /// `UserDefaults` key naming what still has to happen towards the contacts
    /// after a snapshot was imported: "transfer" (ship fresh delivery-token
    /// chains) or "restore" (session refresh to every contact). Cleared once
    /// done. Not secret, and dropped by the duress wipe with the rest of the
    /// standard defaults.
    static let postImportTaskDefaultsKey = "pizzini.postImportTask"

    /// Spacing between the contacts of a post-import round, so a restore with
    /// many contacts does not start many hashcash computations and bundle
    /// requests at the same moment.
    nonisolated static let postImportPacing: TimeInterval = 2
    var postImportRunning = false

    /// Called after `SnapshotImporter.apply` committed a snapshot (a device
    /// transfer or a restored backup): reload everything from the database and
    /// remember the follow-up work for when a relay is ready
    /// (`performPostImportTasksIfNeeded`). Onboarding continues from the lock
    /// step because the import resets `onboardingCompleted` and the Face ID flag.
    ///
    /// The relays are NOT touched here for a transfer: `holdRelays(.transferIn)`
    /// stays in force until the old phone was told to erase itself
    /// (`releaseRelays`), so two phones never connect with one identity.
    ///
    /// For a restored backup every session is dropped (`invalidateRestoredSessions`)
    /// before anything connects: its ratchet state is older than the peers', and
    /// encrypting with it would reuse message keys the peers already saw.
    @MainActor
    func adoptImportedSnapshot(kind: SnapshotKind) {
        invalidateIdentityBoundWork()
        // A linked device keeps the key it made before the import (it is in the
        // QR code the main device scanned); every other import makes a new one.
        let carriedDeviceKey: Data? = kind == .linkedDevice ? (try? session?.devicePrivate()) : nil
        let plan = PostImportRules.plan(for: kind)
        teardownRelay()
        session = nil
        myIdentityPublicCached = nil
        pendingSessionRefresh.removeAll()
        pendingActionEntries.removeAll()
        pendingV2Sends.removeAll()
        Storage.clearColdLoadError()
        state = Storage.loadAppState()
        outbox = Storage.loadOutbox()
        actionLedger = Storage.loadActionLedger()
        devices = Storage.loadDeviceDirectory()
        deviceBundleRequestedAt.removeAll()
        deviceChainRecoveryRequestedAt.removeAll()
        initError = nil
        do {
            let s = try Storage.loadOrCreateSession()
            session = s
            myIdentityPublicCached = try s.identityPublic()
            if let carriedDeviceKey { try s.setDevicePrivate(carriedDeviceKey) }
            applyDeviceGates()
            persistSession()
            if plan.linkPending { beginLinkPending() }
            // A restored primary holds an old copy of its device list: it waits for the newest one
            // from the devices linked after the backup before it publishes (`RestorePublishRules`).
            if plan.waitForOwnList { beginRestoreWait() }
            if plan.ensureOwnList { ensureOwnDeviceList() }
        } catch {
            initError = String(describing: error)
            return
        }
        startDeviceMaintenance()
        if plan.invalidateGroupChains {
            // The group chains of the main device are not ours (a linked device) and a restored chain is older
            // than the members' copies: forget them, a new chain is made and distributed when this device first
            // sends. A transfer keeps its chains: the old phone is offline and is erased (`PostImportRules`).
            invalidateRestoredGroupChains()
            persistSession()
        }
        if kind == .backup, !recoverFromRollbackIfOwed() {
            // Fail closed: without a persisted drop the restored ratchet state
            // could be used after the next launch.
            initError = String(localized: "Pizzini could not renew the secure sessions after the restore. Restart the app and try again.", comment: "Error shown after restoring a backup when the old secure sessions could not be removed")
            return
        }
        // A backup records "restore" in `recoverFromRollbackIfOwed`.
        if kind != .backup {
            UserDefaults.standard.set(kind == .transfer ? "transfer" : "link", forKey: Self.postImportTaskDefaultsKey)
        }
        connectRelay()
        refreshAppBadge()
    }

    /// Drop every restored libsignal session, mark each contact as needing a new
    /// PreKey session and persist. That covers the sessions to our own sibling
    /// devices and every channel of the device directory: their ratchets are as
    /// old as the rest. A dropped session cannot encrypt, so no code
    /// path can send with a restored ratchet; `send` queues until a new session
    /// exists (`contactNeedsNewSession`).
    @MainActor
    @discardableResult
    func invalidateRestoredSessions() -> Bool {
        guard let session else { return false }
        for idx in state.contacts.indices {
            let peer = state.contacts[idx].identityPub
            do {
                try session.invalidateRestoredPeer(peer)
            } catch {
                return false
            }
            state.contacts[idx].sessionEstablished = false
            state.contacts[idx].outboundTokenChain = nil
            Storage.upsertContact(state.contacts[idx])
        }
        do {
            // Our own identity: the sessions to the sibling devices only.
            try session.invalidateRestoredPeer(try session.identityPublic())
        } catch {
            return false
        }
        for (key, _) in devices.channels {
            mutateDeviceChannel(key.identity, key.device) {
                $0.sessionEstablished = false
                $0.outboundChain = nil
                $0.lastChainServedAt = nil
                $0.lastBundleServedAt = nil
            }
        }
        invalidateRestoredGroupChains()
        return persistSession()
    }

    /// True for a contact whose pairing was complete (we hold the peer's verify
    /// key) but whose session is gone: after a restore, until the new session exists.
    func contactNeedsNewSession(_ contact: Contact) -> Bool {
        !contact.sessionEstablished && contact.peerVerifyKey != nil
    }

    /// The contact-facing half of an import, run once a relay is ready:
    /// - transfer: every contact gets a fresh delivery-token chain (registered
    ///   with the relays, seed shipped over the existing session), because the
    ///   chain cursors are not part of the snapshot;
    /// - restore: every contact gets a session refresh (the backup's sessions are
    ///   gone, see `invalidateRestoredSessions`), which also ships a fresh chain.
    /// Contacts are handled one after the other, `postImportPacing` apart. The
    /// task stays recorded until the last contact was handled, so a relaunch in
    /// between picks it up again.
    @MainActor
    func performPostImportTasksIfNeeded() {
        guard !postImportRunning,
              let task = UserDefaults.standard.string(forKey: Self.postImportTaskDefaultsKey),
              relayHolds.isEmpty, readyRelays.first != nil, session != nil else { return }
        postImportRunning = true
        let peers = state.contacts.map(\.identityPub)
        let generation = identityGeneration
        launchIdentityBound { [weak self] in
            for peer in peers {
                // A wipe, reset or import replaced the identity; invalidateIdentityBoundWork reset the running flag.
                guard let self, self.identityGeneration == generation, !Task.isCancelled else { return }
                guard self.relayHolds.isEmpty, let relay = self.readyRelays.first, self.session != nil else {
                    self.postImportRunning = false
                    return   // relays went away: the task stays recorded, the next connect resumes it
                }
                if let idx = self.contactIndex(forIdentity: peer), !self.isIdentityBlocked(peer) {
                    if task == "transfer" {
                        self.reshipDeliveryChain(toPeer: peer, via: relay)
                    } else if task == "link" {
                        self.establishSessionsAfterLinking(forContactAt: idx)
                    } else {
                        self.startSessionRefresh(forContactAt: idx, reshipChain: true)
                    }
                    try? await Task.sleep(nanoseconds: UInt64(Self.postImportPacing * 1_000_000_000))
                }
            }
            guard let self, self.identityGeneration == generation, !Task.isCancelled else { return }
            if task == "link" { self.establishSiblingSessionsAfterLinking() }
            UserDefaults.standard.removeObject(forKey: Self.postImportTaskDefaultsKey)
            self.postImportRunning = false
        }
    }

    // MARK: - Duress wipe

    /// Trigger the cryptographic-erasure path. Called when the user
    /// enters the duress passcode at the lock screen.
    ///
    /// Steps, in order:
    ///   1. Snapshot `state` and pass it to `Storage.eraseAndReinitialize`.
    ///      **On the duress path NOTHING from the snapshot is preserved**
    ///      (PZ-H6): `postWipeAppState` returns a pristine `AppState()`,
    ///      so `relayHost`, the screenshot self-test cache, Face ID,
    ///      auto-lock, panic mode, and `onboardingCompleted` all reset to
    ///      fresh-install defaults. The post-wipe surface is byte-for-byte
    ///      a clean install — routes through onboarding, no lock screen,
    ///      no configured relay — so a device imaged after the wipe is
    ///      indistinguishable from one where Pizzini was never set up.
    ///      (The snapshot is still passed because its presence drives the
    ///      explicit persist of the fresh `AppState()`; only the
    ///      non-duress "Reset everything" path reads its fields.
    ///      `Storage.postWipeAppState` is the single authoritative
    ///      definition; keep the README/FAQ copy in sync with it.)
    ///   2. Tear down the relay socket + retry timer so no in-
    ///      flight encrypt can reach the network with the soon-to-
    ///      be-orphaned session.
    ///   3. `Storage.eraseAndReinitialize` — erases the key material
    ///      FIRST (the single irreversible step), then the AppPasscode
    ///      slots, the attachment tree, the SQLCipher file, and the
    ///      `UserDefaults.standard` + App Group persistence surfaces;
    ///      re-opens a fresh empty DB.
    ///   4. Reset every in-memory ChatStore field to its cold-launch
    ///      defaults: load AppState + outbox from the fresh DB, mint
    ///      a brand-new libsignal identity.
    ///
    /// Returns synchronously. The caller (`LockOverlayView`) pads the
    /// passcode-submit → lock-drop latency to a fixed ceiling so the
    /// duress unlock is not wall-clock-distinguishable from a real
    /// one — the wipe below is fast but NOT constant-time, so the
    /// padding lives in the caller, not here.
    func duressWipe() {
        invalidateIdentityBoundWork()
        let snapshot = state
        teardownRelay()
        relayHolds.removeAll()
        transferInDoubtFromLaunch = false
        parkedSession = nil
        pendingV2Sends.removeAll()
        session = nil
        myIdentityPublicCached = nil
        // Reset the identity-reset banner flag BEFORE the wipe. The
        // setter's `didSet` writes the value to `UserDefaults.standard`;
        // doing it here means that write lands first and is then
        // dropped along with the rest of the standard persistent
        // domain by `eraseAndReinitialize` step 5. Net result: the
        // in-memory mirror is `false` AND the standard defaults plist
        // is absent — byte-identical to a never-launched fresh
        // install. (Setting it AFTER the wipe would re-create the
        // plist with a single key, a telltale a fresh install lacks.)
        identityResetBannerPending = false
        // Same reasoning for the OS-notification-retention advisory:
        // clear its in-memory dismissal so the post-wipe session
        // presents the banner exactly as a fresh install on this OS
        // would, rather than staying hidden because the pre-wipe user
        // had dismissed it (an in-session duress tell). The persisted
        // key is dropped with the standard domain by step 5 below.
        NotificationRetentionAdvisoryState.shared.resetForWipe()
        // Drop the APNs device token under the OLD identity. iOS mints
        // a fresh device token on the next registerForRemoteNotifications
        // call — so a relay-adjacent adversary who recorded the
        // pre-duress (peer-id, APNs token) tuple cannot correlate it
        // with a post-duress (fresh peer-id, fresh APNs token) tuple.
        // The next onboarding pass (which the duress wipe routes the
        // user through, by clearing `onboardingCompleted`) re-registers.
        Platform.unregisterForRemoteNotifications()
        // F-PUSH-03: purge the OS notification surface BEFORE the
        // multi-second storage erase, so even a mid-wipe process kill
        // leaves no banners. The delivered "New message" records carry
        // no content, but their presence, count, and timestamps in the
        // system notification store are a post-wipe telltale that the
        // fresh-install-indistinguishability contract can't tolerate —
        // and CVE-2026-28950 showed that store is exactly what a
        // forensic pass reads. (On unpatched iOS the OS-level removal
        // is best-effort by the bug's own nature; on patched builds it
        // deletes the records. Either way the visible Notification
        // Center is clean.) Fire-and-forget, adds microseconds; the
        // caller's fixed 3.0 s latency ceiling is untouched.
        NotificationHygiene.purgeAll()
        // The cached transparency log goes with the files (see `eraseAndReinitialize`); the in-memory copy falls back
        // to the log built into the app, which every fresh install has too.
        transparencyLog = TransparencyLog.bundledSnapshot
        transparencyLogLastFetched = nil
        transparencyLogError = nil
        let wipeComplete = Storage.eraseAndReinitialize(preserving: snapshot, clearPasscodes: true)
        // Cryptographic erasure must not be silently reported as done
        // when a key-material delete could not be confirmed.
        // `eraseAndReinitialize` already retried the erase a bounded
        // number of times (see its step 1); this records whether it
        // still came up short. Deliberately NOT surfaced as a visible
        // banner: the duress path routes the user straight into the
        // fresh-install onboarding surface, and a "wipe incomplete"
        // banner there would itself be a duress tell a coercer could
        // read. Kept as queryable state for diagnostics / a future
        // safe-context recovery prompt.
        duressWipeIncomplete = !wipeComplete
        BackupManager.shared.reload()
        pendingSessionRefresh.removeAll()
        state = Storage.loadAppState()
        outbox = Storage.loadOutbox()
        actionLedger = Storage.loadActionLedger()
        // The fresh database holds no device state; so must memory.
        devices = Storage.loadDeviceDirectory()
        deviceBundleRequestedAt.removeAll()
        deviceChainRecoveryRequestedAt.removeAll()
        inboundDevice = 1
        pendingActionEntries.removeAll()
        diagEvents.removeAll()
        keychainWriteFailing = false
        unrecoverableStorageState = false
        initError = nil
        do {
            let s = try Storage.loadOrCreateSession()
            session = s
            myIdentityPublicCached = try s.identityPublic()
            // Deliberately do NOT auto-reconnect to the relay here.
            // The post-wipe state has `onboardingCompleted == false`,
            // so the user is routed through onboarding on next
            // foreground; the relay registration happens there with
            // the fresh APNs token. Reconnecting here under the new
            // identity but the same APNs registration would let a
            // relay operator correlate (old peer-id, push-token) →
            // (new peer-id, same push-token) and infer duress.
        } catch {
            initError = String(describing: error)
        }
        // Deliberately do NOT call `refreshAppBadge()` here. That
        // method rewrites every App Group key — including a
        // `mainAppActiveEpoch` wall-clock timestamp — which would
        // immediately repopulate the App Group plist that step 5 of
        // `eraseAndReinitialize` just dropped, leaving a "something
        // happened on this device at time T" residue. The post-wipe
        // App Group plist must stay absent (matching a never-launched
        // fresh install) until the user re-onboards. We still clear
        // the visible app-icon badge directly — a stale pre-wipe
        // count on the home screen would itself be a telltale — but
        // via `setBadgeCount` only, touching no App Group key.
        UNUserNotificationCenter.current().setBadgeCount(0) { _ in }
    }

    // MARK: - PZ-M13 incomplete-wipe retry

    /// What `retryIncompleteDuressWipeIfNeeded` should do, as a pure
    /// function of the persisted flag and onboarding state. Extracted so
    /// the safety gate is unit-testable without the Keychain.
    enum DuressWipeRetryAction: Equatable {
        /// No incomplete wipe recorded — nothing to do.
        case noRetry
        /// An incomplete wipe AND the device is still in the immediate
        /// post-wipe state (onboarding not yet completed), so no new
        /// identity has been committed. Safe to finish erasing the stale
        /// key material.
        case retryErase
        /// An incomplete wipe BUT onboarding has since completed — a new
        /// identity is now committed (and shares the fixed Keychain
        /// accounts). Re-erasing would destroy that identity's keys, so
        /// only clear the flag; do NOT erase. The residual — a stale key
        /// not force-removed once a user fully re-onboards on a
        /// half-wiped device — is accepted as far less harmful than
        /// wiping live data.
        case clearWithoutErase
    }

    /// PZ-M13: decide whether (and how) to finish an interrupted duress
    /// wipe. Pure + `nonisolated` for direct unit testing.
    nonisolated static func duressWipeRetryAction(
        incomplete: Bool,
        onboardingCompleted: Bool,
    ) -> DuressWipeRetryAction {
        guard incomplete else { return .noRetry }
        return onboardingCompleted ? .clearWithoutErase : .retryErase
    }

    /// PZ-M13: on an unlocked foreground, finish a duress wipe whose
    /// key-material erase could not be confirmed earlier (e.g. the
    /// Keychain was locked-after-first-unlock mid-wipe), so the duress
    /// guarantee — the old key is gone — eventually holds.
    ///
    /// MUST be called only when the device is unlocked (the Keychain is
    /// then accessible); `ContentView` invokes it from the scene-activate
    /// hook, which by definition fires with the device unlocked. The
    /// `onboardingCompleted` gate (see `DuressWipeRetryAction`) is the
    /// data-loss guard: it never re-erases once a new identity is
    /// committed.
    func retryIncompleteDuressWipeIfNeeded() {
        switch Self.duressWipeRetryAction(
            incomplete: duressWipeIncomplete,
            onboardingCompleted: state.onboardingCompleted,
        ) {
        case .noRetry:
            return
        case .clearWithoutErase:
            // A new identity has been committed since the incomplete
            // wipe; re-erasing would destroy it. Clear the flag only.
            duressWipeIncomplete = false
        case .retryErase:
            // Still in the uncommitted post-wipe state — finish erasing
            // the stale key material. `eraseKeyMaterial` is idempotent;
            // retry a bounded number of times in case the first call
            // races a transient Keychain state. On confirmation, clear
            // the persisted flag; the now-orphaned (empty, uncommitted)
            // DB is reconciled to a clean fresh install by
            // `SQLiteStorage.bootstrap`'s orphan checks on next launch.
            //
            // F-PUSH-03: also re-purge Notification Center. APNs
            // unregistration is asynchronous, so a wake-up already in
            // flight when the interrupted wipe ran (or one delivered
            // before iOS processed the unregister) can have landed a
            // banner since — the same post-wipe telltale duressWipe()
            // itself purges. Idempotent, fire-and-forget.
            NotificationHygiene.purgeAll()
            var erased = DBKey.eraseKeyMaterial()
            var tries = 0
            while !erased && tries < 4 {
                tries += 1
                erased = DBKey.eraseKeyMaterial()
            }
            if erased {
                duressWipeIncomplete = false
            }
            // If still unconfirmed, leave the flag set so the next
            // unlocked foreground retries.
        }
    }

    // MARK: - Helpers

    /// **Wholesale fallback** used by paths that mutate multiple
    /// contacts / groups in one pass. The schema is normalised so
    /// this is still correct on-disk — just bigger than the
    /// per-row mutators below. Prefer `persistContactSlice` /
    /// `persistContactSliceAndAppended` at any site that only
    /// touched one contact + the libsignal session.
    private func persistAll() {
        Storage.persist(appState: state)
        persistSession()
        refreshAppBadge()
    }

    /// Per-row counterpart to `persistAll()` when the caller mutated
    /// exactly one contact's row. Writes that row + the libsignal
    /// session blob (any send/receive advanced the ratchet) + the
    /// app-icon badge. Avoids the O(contact-count × message-count)
    /// sweep that `persistAll` does.
    private func persistContactSlice(at idx: Int) {
        Storage.upsertContact(state.contacts[idx])
        persistSession()
        refreshAppBadge()
    }

    /// Per-row counterpart to `persistAll()` for the message-append
    /// hot path. Writes the new message row, the contact row (which
    /// the caller typically bumped — lastMessageAt, sessionEstablished,
    /// etc.), the libsignal blob, and the badge.
    ///
    /// True only when all of it is stored. A received message is acknowledged
    /// to its sender only then.
    @discardableResult
    func persistContactSliceAndAppended(_ msg: PersistedMessage, at idx: Int) -> Bool {
        let row = Storage.appendContactMessage(contactId: state.contacts[idx].id, msg)
        let contact = Storage.upsertContact(state.contacts[idx])
        let ratchet = persistSession()
        refreshAppBadge()
        guard row, contact, ratchet else { return false }
        retryFailedWritesIfNeeded()
        return true
    }

    /// Write again what a failed write left only in memory.
    func retryFailedWritesIfNeeded() {
        let health = StorageHealth.shared
        guard health.needsFullPersist, !awaitingStorage, initError == nil else { return }
        health.needsFullPersist = false
        var saved = Storage.persist(appState: state)
        saved = persistSession() && saved
        saved = Storage.batchUpsertOutboxEntries(Array(outbox.entries.values)) && saved
        saved = Storage.saveActionLedger(actionLedger) && saved
        for (key, channel) in devices.channels {
            saved = Storage.saveDeviceChannel(channel, key: key) && saved
        }
        if !saved { health.needsFullPersist = true }
    }

    /// The line shown when a deletion could not be stored. Nothing was removed.
    static func notDeletedText() -> String {
        String(localized: "Couldn't delete that. Storage is full or not working.", comment: "System line shown inside a chat when the user deleted a message or a chat but the app could not write the change to its database, so nothing was removed")
    }

    /// True the first time a file is reported as not saved, so that its other
    /// pieces add no further lines.
    func shouldReportStorageFailure(_ attachmentId: Data) -> Bool {
        guard !reportedStorageFailures.contains(attachmentId) else { return false }
        reportedStorageFailures.append(attachmentId)
        if reportedStorageFailures.count > 64 { reportedStorageFailures.removeFirst() }
        return true
    }

    static func fileNotSavedText(from name: String) -> String {
        String(localized: "Couldn't save a file from \(name). Ask them to send it again.", comment: "System line shown inside a chat when an incoming file could not be written to this device. The placeholder is the name of the person who sent it")
    }

    /// Keep the received files within `AttachmentBudget`.
    func enforceReceivedAttachmentBudget(
        perSender: UInt64 = AttachmentBudget.perSender, total: UInt64 = AttachmentBudget.total
    ) {
        guard let root = try? AttachmentSandbox.root() else { return }
        var items: [String: AttachmentBudget.Item] = [:]
        func add(_ row: PersistedMessage, from sender: Data) {
            guard let file = row.attachment, file.isInbound, let path = file.sandboxRelativePath,
                  FileManager.default.fileExists(atPath: root.appendingPathComponent(path).path)
            else { return }
            items[path] = .init(sender: sender, size: file.byteSize, date: row.timestamp, path: path)
        }
        for contact in state.contacts {
            for row in contact.log { add(row, from: contact.identityPub) }
        }
        for group in state.groups {
            for row in group.log { add(row, from: row.senderPeerId ?? group.id) }
        }
        for path in AttachmentBudget.evictions(Array(items.values), perSender: perSender, total: total) {
            AttachmentSandbox.eraseStoredFile(relativePath: path)
        }
    }

    /// Persist *only* the libsignal session blob — used after every
    /// `Session.encryptSealed` / `decryptSealed` whose call-site doesn't
    /// already trigger a `persistAll()` for unrelated reasons. The
    /// libsignal ratchet advances on every encrypt and on every decrypt;
    /// dropping that state on the floor (e.g. after `emitAck` followed
    /// by a force-quit) rolls the on-disk session back, so the NEXT
    /// outbound message reuses an already-consumed counter and the peer
    /// rejects with `DuplicatedMessage`. Cheap to call — the blob is
    /// kilobytes and Keychain writes are async.
    /// Flush the libsignal session state to Keychain. Internal so the
    /// group surface can flush after every group_encrypt /
    /// senderKeyDistributionCreate / group_decrypt — those advance
    /// libsignal's internal stores the same way 1:1 ratchet
    /// operations do.
    ///
    /// **Returns `true` only if the blob was durably committed.** The
    /// send pipeline is fail-closed on this: a call site that has just
    /// `encryptSealed`'d (advancing the ratchet) MUST check the return
    /// value and abort the wire send on `false` — emitting ciphertext
    /// from ratchet state that is not yet on disk means a later cold
    /// launch rehydrates from a stale snapshot behind the wire state.
    /// Non-send call sites (post-decrypt flushes, per-row persists)
    /// may ignore the result; the `keychainWriteFailing` banner still
    /// warns the user about chronic failure either way.
    @discardableResult
    func persistSession() -> Bool {
        persistSessionImpl()
    }

    @discardableResult
    private func persistSessionImpl() -> Bool {
        guard let session else { return false }
        do {
            try Storage.persist(session: session)
            // Clear the warning the moment a write succeeds. Chronic
            // failure stays surfaced; transient hiccups self-resolve
            // on the next persistSession call.
            if keychainWriteFailing {
                keychainWriteFailing = false
            }
            return true
        } catch {
            // F-602: surface to UI via the published flag. Storage layer
            // already NSLog'd the underlying errSec status — the banner
            // tells the user to investigate before they trust further
            // ✓✓ indicators (which would otherwise be lying about
            // delivery in the worst case). The `false` return is the
            // fail-closed signal: send call sites abort the wire send
            // so no ciphertext from un-committed ratchet state leaves
            // the device.
            keychainWriteFailing = true
            return false
        }
    }

    /// Total unread → app icon. Uses the modern API (the
    /// `UIApplication.shared.applicationIconBadgeNumber` setter is
    /// deprecated in iOS 17 and we target ≥ 17).
    ///
    /// Also publishes the count into the shared App Group container so
    /// the Notification Service Extension can pick up an authoritative
    /// baseline whenever a push arrives while the app is dead. The
    /// extension reads, increments, writes back; the main app then
    /// re-syncs from `state.totalUnread` on next launch.
    /// Fire the soft "new message somewhere else" haptic if the
    /// user opted in AND the incoming message landed in a chat the
    /// user is NOT currently looking at. Privacy-first messengers
    /// (Signal / WhatsApp / Threema / iMessage) skip in-app banners
    /// entirely because a "Alice: meet at 4pm" toast leaks content
    /// to anyone glancing at the screen — exactly the threat model
    /// Pizzini's screenshot-shield + no-thumbnails posture is built
    /// against. We match that posture: no banner, no sound, no
    /// preview, just a single soft haptic. Default off; toggle in
    /// Settings → "Haptic on new messages".
    func maybeFireBackgroundHaptic(forIncoming incoming: ActiveSurface) {
        guard state.inAppHapticsEnabled else { return }
        // Suppress when the user has paused notifications app-wide —
        // the haptic IS a notification, and silencing it here is the
        // counterpart to the NSE badge-suppress bit we publish via
        // SharedAppGroup.
        if state.notificationsMuted { return }
        // Per-contact / per-group mute: a haptic for a muted peer is
        // the attention-grab surface the user said they don't want.
        // Group surfaces don't have their own mute today (ChatGroup
        // doesn't carry mutedAt) — only the 1:1 branch checks.
        if case .oneOnOne(let peerIdentity) = incoming,
           let idx = contactIndex(forIdentity: peerIdentity),
           state.contacts[idx].mutedAt != nil {
            return
        }
        // Suppress when the message arrived in the chat the user is
        // already in — those rows render right under their thumb;
        // an extra haptic is redundant noise.
        if activeSurface == incoming { return }
        Platform.lightHaptic()
    }

    func refreshAppBadge() {
        // The in-memory graph of a store that has not been opened yet is empty, not zero: never write that as the count.
        guard !awaitingStorage else { return }
        let count = state.totalUnread
        UNUserNotificationCenter.current().setBadgeCount(count) { _ in }
        // The NSE caps its bumps at `nseBadgeFloor + nseBadgeCap` so a
        // flood of pushes while the app is dead can't inflate the
        // badge into an oracle. Updating the floor on every refresh
        // collapses the cap back to the truth value the moment the
        // main app touches state.
        if let defaults = SharedAppGroup.defaults {
            defaults.set(count, forKey: SharedAppGroup.unreadCountKey)
            defaults.set(count, forKey: SharedAppGroup.nseBadgeFloorKey)
            // The user can pause NSE bumps entirely with the
            // global-mute toggle (Settings → Notifications); writing
            // the bit on every refresh keeps the NSE's view in sync
            // even if the user toggled it while the app was active.
            defaults.set(
                state.notificationsMuted,
                forKey: SharedAppGroup.suppressBadgeKey,
            )
            // Activity heartbeat: tells the NSE "the main app is alive
            // and has just written the authoritative badge value." For
            // the next `mainAppActiveWindow` seconds the NSE will
            // suppress its own bump on incoming pushes, because the
            // relay is delivering the same payload to us and the
            // existing handlers will call `refreshAppBadge` again with
            // the correct count. Closes the foreground-race that
            // produced the "badge=5 when only 1 unread" bug.
            // Written rounded down to the start of a 30 s bucket: the plist
            // is readable after the first unlock and must not carry the
            // exact second of the last foreground.
            defaults.set(
                SharedAppGroup.activeEpochBucket(now: Date().timeIntervalSince1970),
                forKey: SharedAppGroup.mainAppActiveEpochKey,
            )
        }
    }

    func appendSystem(_ text: String, to idx: Int) {
        let row = PersistedMessage(side: .me, text: text, kind: .system, bytes: 0)
        state.contacts[idx].log.append(row)
        Storage.appendContactMessage(contactId: state.contacts[idx].id, row)
    }
}

extension ChatStore: RelayClientDelegate {
    nonisolated func relayClient(_ client: RelayClient, didChange state: RelayClient.State) {
        Task { @MainActor in
            // Drop callbacks from clients that are no longer in the
            // active fleet. `teardownRelay` clears the delegate
            // before disconnecting, but a `didChange` callback may
            // have ALREADY been enqueued on MainActor before that
            // delegate-nil ran; by the time the Task body executes,
            // `self.relays` no longer contains the sender. Acting
            // on the stale event would:
            //   * stamp the dead host's failure into `perRelayState`
            //     (UI flicker on the row we just rebuilt for that
            //     host),
            //   * recompute `aggregateRelayState` against a fleet
            //     that includes the now-detached client (it does
            //     not — the dead client isn't in `self.relays`
            //     anymore, so aggregateRelayState is fine in
            //     isolation), AND
            //   * call `electPushPrimary`, which would set
            //     `pushPrimary` to a freshly-built client that may
            //     still be `.connecting` (the old `firstReady`
            //     could now be one whose `.connected` event hadn't
            //     fired yet — but `readyRelays.first` skips it,
            //     so the primary candidate is consistent). The
            //     real risk is the late event masquerading as a
            //     real state change: `pushPrimary` could legitimately
            //     change on every late event, burning N
            //     `registerPush` round-trips.
            // Mirror the per-client state into the observable
            // `perRelayState` dict so Settings → Relays gets a live
            // redraw without the user having to expand/collapse the
            // row. `relays` and `relayDescriptors` are kept in
            // lockstep by `connectRelay` / `teardownRelay`, so
            // position-by-index lookup is sound.
            guard let idx = self.relays.firstIndex(where: { $0 === client }),
                  idx < self.relayDescriptors.count
            else {
                return
            }
            let host = self.relayDescriptors[idx].host
            self.perRelayState[host] = state
            let refused = self.notePQRefusal(client: client, host: host, state: state)
            let prevAggregate = self.relayState
            self.relayState = self.aggregateRelayState()
            // Silent per-relay retry. The contract: a single relay
            // failing while the fleet still has at least one healthy
            // route does NOT surface as a banner blip — the user
            // already has working send/receive via the other routes.
            // But the dead route is silently re-dialed on a tight
            // exponential backoff so the fleet recovers full
            // redundancy without manual intervention. The aggregate-
            // `.failed` retry below handles the case where every
            // route is down; this handles the case where one is.
            if state == .connected {
                self.reannounceChains(to: client, host: host)
            } else {
                self.chainReannouncer.disconnected(relay: host)
            }
            switch state {
            case .connected:
                self.clearPerRelayRetry(host: host)
            case .failed:
                // Only run the silent retry when the AGGREGATE is
                // still serving traffic (i.e. at least one other
                // relay is up). When the aggregate is itself
                // `.failed`, the louder reconnect loop in
                // `handleAggregateRelayStateTransition` rebuilds
                // the whole fleet — running both would double-dial
                // the dead route.
                if case .connected = self.relayState {
                    self.scheduleSilentPerRelayRetry(host: host, refused: refused)
                }
            case .idle, .connecting, .connectingToTor:
                break
            }
            // Parseable marker so `scripts/tor-foreground-stress.sh`
            // can tail QALog and count reconnect cycles without
            // having to scrape free-form prose. DEBUG-only via
            // pzLog; release builds compile this out.
            if prevAggregate != self.relayState {
                pzLog("[reconnect-cycle] state=\(self.relayState)")
            }
            self.electPushPrimary()
            // Self-healing reconnect: when the aggregate state
            // transitions to `.failed` we schedule an automatic
            // retry with exponential backoff. Without this the user
            // sees the "tap to reconnect" pill on EVERY cold launch
            // where the first Tor bootstrap times out — a real
            // problem on cellular / DPI networks where the first
            // circuit takes 60-120s but tor keeps the daemon
            // running in the background. The auto-retry reuses the
            // already-bootstrapping TORThread, so by the time the
            // backoff fires the daemon is usually ready and the
            // user never sees a red badge.
            //
            // On `.connected` we reset the backoff and cancel any
            // pending auto-reconnect.
            self.handleAggregateRelayStateTransition(
                from: prevAggregate,
                to: self.relayState,
            )
            // STATUS_REQUEST is per-relay — each one attests
            // separately. The cached `relayStatus` will be
            // overwritten by whichever response arrives last, but
            // since every relay should run a build the operator signed into the log
            // the value converges. A future UI surface that lists
            // per-relay attestation can use the per-client identity.
            // STATUS_REQUEST per relay — each one attests separately.
            // The response lands at `didReceiveStatus` and overwrites
            // the cached `relayStatus`. With a homogeneous fleet
            // (every relay runs a build the operator signed into the log) the value
            // converges; a future UI surface can key per-relay
            // identity to show divergence.
            if state == .connected {
                client.requestStatus()
            }
            // Fleet-level one-shots: bundle requests, the retry
            // walk, transparency-log refresh, deferred read
            // receipts. We only fire these on the transition from
            // "no relays ready" to "at least one ready" — each
            // additional relay joining after that shouldn't
            // re-trigger them (would re-walk the outbox N times,
            // re-fetch the transparency log over HTTPS N times).
            let isNewlyReady = (self.relayState == .connected && prevAggregate != .connected)
            guard isNewlyReady else { return }
            // Retry bundle requests for any contact that hasn't yet
            // completed the handshake — the typical reason is "the
            // other side hadn't scanned us when we last asked".
            //
            // Also re-request for paired contacts whose `peerVerifyKey`
            // is nil OR whose v2 chain hasn't been delivered. The
            // BUNDLE_RESPONSE handler installs the verify_key; the
            // serveChain handler installs the chain — together they
            // bring a half-paired contact back online.
            for c in self.state.contacts
                where !c.sessionEstablished
                    || c.peerVerifyKey == nil
                    || c.outboundTokenChain == nil
            {
                self.requestBundleWithHashcash(fromPeer: c.identityPub)
            }
            // After a device transfer or a restored backup: chains / session
            // refresh towards every contact (see `performPostImportTasksIfNeeded`).
            self.performPostImportTasksIfNeeded()
            self.flushHeldMessages()
            // F-502: also kick the outbox retry walk immediately on
            // reconnect rather than waiting up to 30s for the next
            // timer tick. `runRetryWalk` is idempotent — if no
            // entries are due, it's a no-op.
            self.runRetryWalk()
            // Refresh the transparency log
            // from the operator's pinned URL alongside the
            // relay-attestation refresh. The UI's match badge
            // depends on both — pulling them together keeps
            // the rendered state internally consistent.
            self.refreshTransparencyLog()
            // Drain any read receipts deferred while the relay
            // was offline. `emitReadReceipt` skips when
            // `relayState != .connected` so a missed receive
            // from a flapping socket doesn't burn a token into
            // a dead channel; re-firing mark-read here ships a
            // fresh receipt covering the current latest.
            switch self.activeSurface {
            case .oneOnOne(let peerIdentity):
                if let cIdx = self.contactIndex(forIdentity: peerIdentity) {
                    self.emitReadReceiptIfEnabled(forContactAt: cIdx)
                }
            case .group(let groupId):
                self.markGroupRead(groupID: groupId)
            case .none:
                break
            }
        }
    }

    nonisolated func relayClient(
        _ client: RelayClient,
        didReceiveSealedSend sealedCiphertext: Data
    ) {
        Task { @MainActor in
            self.handleSealedFrame(sealedCiphertext, isAckFrame: false, via: client)
        }
    }

    nonisolated func relayClient(_ client: RelayClient, didReceiveAck sealedCiphertext: Data) {
        Task { @MainActor in
            self.handleSealedFrame(sealedCiphertext, isAckFrame: true, via: client)
        }
    }

    /// `FRAME_TYPE_CHAIN_SEED_DELIVERY` receive hook. The wire frame
    /// carries a sealed envelope, just like a SEND, but is a separate
    /// pipe with its own relay-side rate limit and no delivery-token
    /// gate. Decryption happens here; the inner-kind restriction
    /// enforces that this pipe carries ONLY chain seeds (a paired
    /// peer must not be able to slip chat/ack/etc through the
    /// no-token wire path).
    nonisolated func relayClient(
        _ client: RelayClient,
        didReceiveChainSeedFrom fromPeer: Data,
        sealedCiphertext: Data
    ) {
        // `fromPeer` is the relay-spoof-checked wire-level sender; the
        // sealed cert is the authoritative identity for the receive
        // handler (matches the SEND path's contact-gate).
        _ = fromPeer
        Task { @MainActor in
            self.handleChainSeedFrame(sealedCiphertext, via: client)
        }
    }

    /// Decrypt + dispatch a sealed envelope that arrived via the
    /// dedicated chain-seed wire frame. Strict: any inner kind other
    /// than `chainSeedDelivery` is dropped as a protocol violation
    /// (the no-token pipe must not become an abuse vector for chat
    /// or other envelope kinds).
    @MainActor
    func handleChainSeedFrame(_ sealedCiphertext: Data, via client: RelayClient, heldSince: Date? = nil) {
        diagLog(
            "chain",
            "FRAME_TYPE_CHAIN_SEED_DELIVERY received sealed=\(sealedCiphertext.count)B"
        )
        guard let session = self.session else {
            diagLog("chain", "chain-seed-frame: dropping — no session")
            return
        }
        let received: Session.SealedReceived
        do {
            received = try session.decryptSealed(sealedCiphertext)
        } catch CryptoCoreError.deviceGate {
            holdGatedFrame(sealedCiphertext, isAckFrame: false, chainSeed: true, via: client, heldSince: heldSince, sender: session.peekSealedSender(sealedCiphertext))
            return
        } catch CryptoCoreError.sessionReplacement(let peer, let device) {
            holdSessionReplacement(sealedCiphertext, peer: peer, device: device, isAckFrame: false, chainSeed: true, via: client, heldSince: heldSince)
            return
        } catch CryptoCoreError.ratchetFailure(let peer, let device) {
            diagLog("chain", "chain-seed-frame decrypt FAILED: ratchet — session refresh candidate")
            if device != 1 || peer == self.myIdentityPublicCached {
                resetDeviceChannel(identity: peer, device: device)
            } else {
                handleRatchetFailure(peer: peer)
            }
            return
        } catch {
            diagLog("chain", "chain-seed-frame decrypt FAILED: \(error)")
            return
        }
        // libsignal's ratchet step happens during decrypt; persist
        // before any further work so a crash here doesn't desync.
        persistSession()
        handleRepairAdopted()
        // The envelope may have carried a newer device list of its sender.
        syncDeviceListFromCore(owner: received.peer)
        // A relay-queue redelivery of a chainSeedDelivery we've
        // already consumed surfaces here as `isDuplicate=true` with
        // an empty plaintext (the ratchet swallowed the duplicate
        // ciphertext and returned the metadata-only frame). The
        // prior code fell through to the inner-kind check and
        // logged a misleading "REJECTED non-chainSeedDelivery
        // inner kind (empty)" — the operator reading the QA log
        // would chase a non-existent protocol bug. Short-circuit
        // here with the correct diagnostic.
        if received.isDuplicate {
            diagLog(
                "chain",
                "chain-seed-frame ratchet-duplicate from \(short(received.peer)) — drop (chain already installed)",
            )
            return
        }
        if self.isIdentityBlocked(received.peer) {
            diagLog("chain", "chain-seed-frame from BLOCKED peer \(short(received.peer)) — drop")
            return
        }
        // A chain seed from another device of OUR OWN account (the sibling
        // channel): installed into the directory, never into a contact.
        if received.peer == self.myIdentityPublicCached {
            self.siblingLastHeard[received.device] = Date()
            self.noteRestoreProof(received.device)
            self.offerListToSiblingIfDue(received.device)
            if received.device == 1 { self.confirmLinkedIfPending() }
            if let kindByte = received.plaintext.first,
               kindByte == RelayClient.InnerEnvelopeKind.chainSeedDelivery.rawValue {
                installDeviceChain(payload: Data(received.plaintext.dropFirst()), peer: received.peer, device: received.device)
            }
            return
        }
        guard let idx = self.contactIndex(forIdentity: received.peer) else {
            diagLog(
                "chain",
                "chain-seed-frame from UNKNOWN peer \(short(received.peer)) — drop (not in contacts)"
            )
            return
        }
        // The no-token pipe carries exactly two inner kinds: chain seeds and
        // session refreshes (PROTOCOL.md 7.8, 11.8).
        if let kindByte = received.plaintext.first,
           kindByte == RelayClient.InnerEnvelopeKind.sessionRefresh.rawValue,
           received.device == 1,
           let idx = self.contactIndex(forIdentity: received.peer) {
            self.handleSessionRefreshEnvelope(
                payload: Data(received.plaintext.dropFirst()),
                wasPrekey: received.wasPrekey,
                contactIdx: idx,
            )
            _ = client
            return
        }
        guard let kindByte = received.plaintext.first,
              let kind = RelayClient.InnerEnvelopeKind(rawValue: kindByte),
              kind == .chainSeedDelivery else {
            let kindHex = received.plaintext.first.map { String(format: "0x%02x", $0) } ?? "(empty)"
            diagLog(
                "chain",
                "chain-seed-frame REJECTED non-chainSeedDelivery inner kind \(kindHex) "
                + "from \(short(received.peer))"
            )
            return
        }
        let payload = received.plaintext.dropFirst()
        self.handleChainSeedDelivery(payload: Data(payload), contactIdx: idx, device: received.device)
        _ = client
    }

    nonisolated func relayClient(_ client: RelayClient, didReceiveStatus status: RelayStatus) {
        // Cache the latest relay attestation so the
        // Settings panel can read it synchronously when the user
        // opens the relay-info row. Also a useful diagnostic line
        // in NSLog — the operator's published transparency-log
        // SHA must match `binarySha256` for the running relay
        // to be considered a build the operator signed into the log.
        Task { @MainActor in
            guard let relayIndex = self.relays.firstIndex(where: { $0 === client }),
                  relayIndex < self.relayDescriptors.count
            else { return }
            let descriptor = self.relayDescriptors[relayIndex]
            self.noteStatusProtocol(status, client: client, host: descriptor.host)
            self.relayStatus = status
            self.relayStatusesByHost[descriptor.host] = status
            pzLog(
                "[pizzini] relay attest: v\(status.crateVersion) commit=\(status.gitSha)"
                    + " dirty=\(status.gitDirty) sha256=\(self.hex(status.binarySha256))",
            )
            // Actually COMPUTE the transparency-log comparison here,
            // on every STATUS_RESPONSE — not lazily inside the
            // Settings view body. The result is stored in
            // `relayAttestationVerdict` as an enforceable signal so a
            // future enforcement gate has a verdict to read without
            // re-deriving it. This closes the "verification is real
            // but advisory-only / discoverable only via Settings"
            // gap: the verdict now exists at the connection layer.
            let verdict = self.computeAttestationVerdict(for: status)
            self.relayAttestationVerdict = verdict
            self.relayAttestationVerdictsByHost[descriptor.host] = verdict
            pzLog("[pizzini] relay attestation verdict: \(verdict)")

            switch verdict {
            case .mismatch:
                pzLog("[pizzini] relay attestation mismatch: the reported program is not in the signed log, warning only")
                // A built-in relay newer than the app's log is the case a
                // newer log fixes. The schedule keeps this to once an hour.
                if self.isBundledRelay(descriptor) {
                    self.refreshTransparencyLog(reason: .unknownProgram)
                }
            case .unverifiable:
                pzLog("[pizzini] relay attestation unverifiable — warning only until the log can be checked")
            case .revoked:
                pzLog("[pizzini] relay attestation revoked: the operator withdrew the program this relay runs, blocking outbound traffic on this relay")
            case .verified, .notEvaluated:
                break
            }
        }
    }

    /// Compare a relay's reported `binarySha256` against the verified
    /// transparency log and return an enforceable verdict. Fail-closed
    /// on the "could not verify" case: an empty or unfetchable log is
    /// `.unverifiable`, never silently treated as `.verified` — an
    /// adversary who merely blocks the log fetch must not be able to
    /// downgrade the client to "looks fine."
    @MainActor
    private func computeAttestationVerdict(for status: RelayStatus) -> RelayAttestationVerdict {
        // No operator verify key in this build → verification can't
        // run at all. `.notEvaluated` (the Settings view already
        // renders an explicit "not configured" state for this).
        guard TransparencyLogConfig.operatorVerifyKey != nil else {
            return .notEvaluated
        }
        // No valid log (empty cache, blocked fetch, or a log that failed
        // evaluation as a whole) means we have nothing to check against:
        // `.unverifiable`, never silently `.verified`; this is the
        // fail-open hole the audit flagged, so it is its own verdict.
        return TransparencyLog.verdict(
            reportedSha256Hex: hex(status.binarySha256),
            snapshot: transparencyLog,
        )
    }


    @MainActor
    func handleSealedFrame(_ sealedCiphertext: Data, isAckFrame: Bool, via client: RelayClient, heldSince: Date? = nil) {
        guard let session = self.session else { return }
        let received: Session.SealedReceived
        do {
            received = try session.decryptSealed(sealedCiphertext)
        } catch CryptoCoreError.deviceGate {
            // Known contact, but the device is not (yet) in its list or sent no valid
            // proof: nothing was decrypted. Keep the bytes for the list.
            holdGatedFrame(sealedCiphertext, isAckFrame: isAckFrame, chainSeed: false, via: client, heldSince: heldSince, sender: session.peekSealedSender(sealedCiphertext))
            return
        } catch CryptoCoreError.sessionReplacement(let peer, let device) {
            // A PreKey message that would replace the session the contact has acknowledged, outside every window that
            // allows it. Nothing was decrypted; the old session stays. Hold the bytes, tell the user.
            holdSessionReplacement(sealedCiphertext, peer: peer, device: device, isAckFrame: isAckFrame, chainSeed: false, via: client, heldSince: heldSince)
            return
        } catch CryptoCoreError.ratchetFailure(let peer, let device) {
            // The outer sealed-sender layer verified a known contact but the
            // inner ratchet could not be decrypted: a lost or restored
            // session. Start a session refresh (rate limited; never for a
            // blocked or unknown contact). No key material or content here.
            pzLog("[pizzini] sealed decrypt failed: ratchet (sealed=\(sealedCiphertext.count) bytes, isAckFrame=\(isAckFrame))")
            if device != 1 || peer == self.myIdentityPublicCached {
                resetDeviceChannel(identity: peer, device: device)
            } else {
                handleRatchetFailure(peer: peer)
            }
            return
        } catch {
            pzLog("[pizzini] sealed decrypt failed: \(error) (sealed=\(sealedCiphertext.count) bytes, isAckFrame=\(isAckFrame))")
            return
        }
        // Persist BEFORE dispatching to per-kind handlers. The libsignal
        // ratchet has already advanced (decrypt is destructive); if we
        // crash mid-handler the on-disk session must reflect that step
        // or the peer's NEXT inbound to us reuses a chain key we've
        // already consumed and the whole conversation desyncs.
        persistSession()
        // The envelope may have carried a newer device list of its sender.
        syncDeviceListFromCore(owner: received.peer)
        // Block-list gate: a sealed SEND from a blocked peer is
        // dropped after the ratchet step (so the libsignal session
        // for THIS peer stays consistent even though we no longer
        // surface their traffic). We do NOT emit an ACK — the
        // sender's outbox eventually marks the leg failed, which
        // is the intended "they no longer hear from me" signal.
        if self.isIdentityBlocked(received.peer) {
            return
        }
        // Another device of OUR OWN account: a sibling channel, never a contact.
        if received.peer == self.myIdentityPublicCached {
            if received.isDuplicate { return }
            if let kindByte = received.plaintext.first,
               let kind = RelayClient.InnerEnvelopeKind(rawValue: kindByte) {
                self.inboundDevice = received.device
                self.handleSiblingEnvelope(received, kind: kind, payload: Data(received.plaintext.dropFirst()))
                self.inboundDevice = 1
            }
            return
        }
        guard let idx = self.contactIndex(forIdentity: received.peer) else {
            self.diagLog("relay", "DROPPED sealed frame from UNKNOWN PEER \(self.short(received.peer))"
                + " — they are not in this device's contacts (you must QR-pair before they can"
                + " send anything to you)")
            return
        }
        // The contact just showed it understands device keys: give it our list (once per change).
        // After a removal it is offered again, at a bounded rate, to reach a contact that missed the notice.
        var listRepeated = false
        if let own = self.myIdentityPublicCached, let ownList = self.devices.lists[own], self.myDeviceID == 1 {
            listRepeated = self.listOffers.repeatDue(forContact: received.peer)
            if self.ownListSentTo[received.peer] != ownList.list.counter || listRepeated {
                self.sendCurrentDeviceList(toContactAt: idx)
            }
        }
        if listRepeated { self.session?.forgetPQListObjectSent(peer: received.peer) }
        // ... and, if it announced a post-quantum identity, our certificate (once), and tell the user once if the safety number
        // just became version 2 (docs/PROTOCOL.md 11.11, 14).
        self.offerPQIdentity(toContactAt: idx)
        // ... then the attestation of our device list (docs/PROTOCOL.md 11.12) if it announced it understands that, and an
        // attestation of its own that came before its certificate.
        self.offerPQDeviceList(toContactAt: idx)
        self.retryPendingPQList(from: received)
        self.noteSafetyNumberUpgrade(forContactAt: idx)
        if received.isDuplicate {
            // Relay-queue redelivery of a sealed frame we already
            // processed. NEVER re-emit an ACK here — every emitAck
            // call mints a v2 delivery token off our outbound chain,
            // and a long relay-queue backlog of distinct messageIds
            // can drain the entire 16,384-entry chain in minutes.
            // (QA log 2026-05-13: 12,492 first-time duplicates from
            // one peer over an hour, each minting a fresh token,
            // the prior per-(peer, messageId) suppressor caught only
            // *subsequent* redeliveries of the same messageId, not
            // the first.)
            //
            // Why always-suppress is safe: when the peer's outbox
            // retries because our original ACK didn't reach them,
            // they re-encrypt the plaintext with a FRESH ratchet
            // number. That arrives here as `isDuplicate=false` and
            // gets a normal ACK via the regular fresh-receive path.
            // `isDuplicate=true` only ever means "the relay's
            // at-least-once queue redelivered the same sealed bytes",
            // and our original ACK for those bytes is already queued
            // at every connected relay — the peer sees ✓✓ from
            // whichever relay's queue drains first.
            pzLog(
                "[pizzini] duplicate sealed frame from \(self.short(received.peer)) — drop (relay-queue redelivery)"
            )
            return
        }
        guard let kindByte = received.plaintext.first,
              let kind = RelayClient.InnerEnvelopeKind(rawValue: kindByte) else {
            // F-403: surface as a visible system row so a malicious paired
            // peer can't silently advance our chain key (the ratchet step
            // already happened above; we keep the persisted advance) — the
            // user sees something arrived from this contact and can act
            // (e.g. re-pair) even though we couldn't decode the envelope.
            let kindHex = received.plaintext.first.map { String(format: "0x%02x", $0) } ?? "(empty)"
            self.appendSystem(
                String(localized: "Received an unknown envelope (\(kindHex)) — possible client mismatch.", comment: "System line shown inside a one-to-one chat conversation when a message of an unknown type arrived. The placeholder is a hexadecimal type code"),
                to: idx,
            )
            return
        }
        let payload = received.plaintext.dropFirst()
        self.inboundDevice = received.device
        defer { self.inboundDevice = 1 }
        switch kind {
        case .deviceList:
            self.handleDeviceListEnvelope(payload: Data(payload), from: received)
        case .pqIdentity:
            self.handlePQIdentityEnvelope(payload: Data(payload), from: received)
        case .pqDeviceList:
            self.handlePQDeviceListEnvelope(payload: Data(payload), from: received)
        case .sentTranscript, .readSync, .accountSync:
            // Only our own other devices may send these (11.9): from a contact
            // they are dropped without a trace in the chat.
            self.diagLog("devices", "dropped \(kind) from a contact device")
        case .chat:
            self.handleChatPayload(payload, sealedSize: sealedCiphertext.count, contactIdx: idx, ackId: received.messageId, via: client)
        case .ack:
            self.handleAckPayload(payload, contactIdx: idx)
        case .readReceipt:
            self.handleReadReceiptPayload(payload, contactIdx: idx)
        case .fileChunk:
            self.handleFileChunkPayload(
                payload,
                contactIdx: idx,
                fromPeer: received.peer,
                ackId: received.messageId,
                via: client,
            )
        case .reply, .edit, .deleteForEveryone, .reaction:
            self.handleMessageAction(
                kind: kind,
                payload: Data(payload),
                contactIdx: idx,
                fromPeer: received.peer,
                ackId: received.messageId,
                sealedSize: sealedCiphertext.count,
                via: client,
            )
        case .groupAction:
            self.handleGroupAction(payload: Data(payload), fromPeer: received.peer, pairwiseMessageId: received.messageId)
        case .groupChat:
            self.handleGroupChat(
                payload: Data(payload),
                fromPeer: received.peer,
                pairwiseMessageId: received.messageId,
            )
        case .groupKeyDistribution:
            self.handleGroupKeyDistribution(payload: Data(payload), fromPeer: received.peer)
        case .groupOp:
            self.handleGroupOp(payload: Data(payload), fromPeer: received.peer)
        case .groupBootstrap:
            self.handleGroupBootstrap(payload: Data(payload), fromPeer: received.peer)
        case .groupFileChunk:
            self.handleGroupFileChunk(payload: Data(payload), fromPeer: received.peer)
        case .chainSeedDelivery:
            self.handleChainSeedDelivery(payload: Data(payload), contactIdx: idx, device: received.device)
        case .sessionRefresh:
            // Only the primary device renews the session this record describes.
            if ContactDispatchRules.route(kind: kind, senderDevice: received.device) == .sessionRefresh {
                self.handleSessionRefreshEnvelope(
                    payload: Data(payload),
                    wasPrekey: received.wasPrekey,
                    contactIdx: idx,
                )
            } else {
                self.diagLog("refresh", "sessionRefresh from device \(received.device) ignored")
            }
        case .chainRefreshRequest:
            // Audit M1. Sender's outbound chain to us hit the
            // rotation threshold; mint + ship a fresh chain via the
            // dedicated FRAME_TYPE_CHAIN_SEED_DELIVERY pipe. The
            // 30-min cooldown bounds buggy-client retry storms; the
            // bundle-coupled 6 h cap is NOT consulted on this path,
            // by design (different cost profile).
            if ContactDispatchRules.route(kind: kind, senderDevice: received.device) == .serveChain {
                self.handleChainRefreshRequest(
                    fromPeer: received.peer,
                    contactIdx: idx,
                    via: client,
                    session: session,
                )
            } else {
                // A device's chain is renewed by setting its channel up again, rate limited
                // like a bundle request.
                self.resetDeviceChannel(identity: received.peer, device: received.device)
            }
        }
        // Defensive: an ACK arriving on the SEND channel would have
        // landed in the chat path above unless its inner-kind byte is
        // 0x02. The wire-frame `isAckFrame` distinguishes the relay's
        // routing decision but the inner kind is authoritative.
        let _ = isAckFrame
    }

    @MainActor
    func handleChatPayload(_ payload: Data, sealedSize: Int, contactIdx idx: Int, ackId: Data, via client: RelayClient, replyTo: Data? = nil) {
        let text = String(data: payload, encoding: .utf8) ?? "<\(payload.count) non-utf8 bytes>"
        // Stamp `messageId` on the inbound row so a later
        // `emitReadReceiptIfEnabled` can find the highest-read-msg
        // to confirm. Without this the receipt path was a silent
        // no-op (the helper filters on `messageId != nil`).
        //
        // F-PAIR-03: the inbound `ackId`/`messageId` is a *sender-chosen,
        // non-unique* ACK correlator — it is NOT a receive-side dedupe
        // key. The only inbound replay guarantee is the Double Ratchet's
        // (`SealedSenderResult.isDuplicate`, checked before we get here).
        // A paired peer can legitimately reuse a messageId across two
        // ratchet-distinct messages and produce two rows; within the
        // threat model a paired peer can already inject arbitrary rows,
        // so this grants no new capability. Do not treat messageId as a
        // uniqueness guarantee on receive.
        // A retransmission of a message the sender already deleted for
        // everyone must not bring it back (docs/PROTOCOL.md 11.7). It is
        // still acknowledged so the sender's outbox settles.
        let peerIdentity = state.contacts[idx].identityPub
        if isTombstoned(scope: peerIdentity, refs: [ackId], author: peerIdentity) {
            pzLog("[pizzini] dropped a retransmission of a deleted message from \(short(peerIdentity))")
            emitAck(for: ackId, toPeer: peerIdentity, via: client)
            return
        }
        let entry = PersistedMessage(
            side: .peer,
            text: text,
            kind: .whisper,
            bytes: sealedSize,
            messageId: ackId,
            replyTo: replyTo,
        )
        self.state.contacts[idx].log.append(entry)
        self.state.contacts[idx].lastMessageAt = entry.timestamp
        self.state.contacts[idx].sessionEstablished = true
        // Drain a deferred chain serve if peer asked for our bundle
        // before our libsignal session to them existed.
        self.maybeServePendingChain(forContactAt: idx)
        // When the receive lands in the chat the user is provably
        // in (`activeSurface` matches), fire the read-receipt emit
        // synchronously instead of waiting for SwiftUI's
        // `.onChange(of: log.count)` roundtrip in `ChatView`. The
        // SwiftUI path is a fallback for the "chat re-opened later"
        // case; the synchronous path here is the deterministic one
        // and removes the race where a brief relay-state flap
        // around the same moment as a new message would silently
        // drop the receipt (read receipts aren't in the outbox
        // retry walk).
        if activeSurface == .oneOnOne(peerIdentity: state.contacts[idx].identityPub) {
            state.contacts[idx].lastSeenAt = Date()
            emitReadReceiptIfEnabled(forContactAt: idx)
            refreshAppBadge()
        }
        maybeFireBackgroundHaptic(
            forIncoming: .oneOnOne(peerIdentity: state.contacts[idx].identityPub),
        )
        let saved = self.persistContactSliceAndAppended(entry, at: idx)
        // An edit or delete that overtook this message is applied now.
        applyPendingActions(forNewRowId: entry.id, contactAt: idx)
        // Emit an ACK so the sender's outbox (Phase 4) can flip ✓→✓✓, but
        // not for a message that a restart would lose.
        if saved { self.emitAck(for: ackId, toPeer: state.contacts[idx].identityPub, via: client) }
    }

    @MainActor
    private func handleFileChunkPayload(
        _ payload: Data,
        contactIdx idx: Int,
        fromPeer peer: Data,
        ackId: Data,
        via client: RelayClient,
    ) {
        let envelope: FileChunkEnvelope
        do {
            envelope = try FileChunkEnvelope.decode(Data(payload))
        } catch {
            // Malformed chunk — paired peer, malicious or buggy.
            // Surface as a system row so the user knows something
            // tried but couldn't be parsed; the ratchet step has
            // already happened upstream so drop further work.
            appendSystem(
                String(localized: "Got a malformed file chunk from \(state.contacts[idx].displayName). Dropped.", comment: "System line shown inside a one-to-one chat conversation when a damaged piece of an incoming attachment was discarded. The placeholder is the contact name"),
                to: idx,
            )
            // Still ACK so the sender's outbox doesn't retry forever.
            emitAck(for: ackId, toPeer: peer, via: client)
            return
        }
        let outcome = reassembler.feed(envelope: envelope, fromPeer: peer)
        var saved: Bool?
        switch outcome {
        case .progress:
            // Mid-attachment — quiet. Sender will see ✓✓ for each
            // chunk landing as the ACKs flow back; we don't surface
            // intermediate progress to avoid log noise.
            break
        case .complete(let completion):
            let safeName = completion.sanitizedFilename
            let relPath = sandboxRelativePath(forURL: completion.url)
            let scope = state.contacts[idx].identityPub
            if isTombstoned(scope: scope, refs: [completion.attachmentId], author: scope) {
                // The sender deleted this attachment for everyone before
                // the last chunk arrived. Drop the file, keep the ACK.
                pzLog("[pizzini] dropped a retransmitted attachment that was deleted")
                if let relPath, !attachmentPathIsReferenced(relPath) {
                    AttachmentSandbox.eraseStoredFile(relativePath: relPath)
                }
                break
            }
            let info = AttachmentInfo(
                attachmentId: completion.attachmentId,
                filename: safeName,
                byteSize: completion.totalSize,
                mime: AttachmentMime.safe(completion.mime),
                tier: completion.tier,
                sandboxRelativePath: relPath,
                isInbound: true,
            )
            let row = PersistedMessage(
                side: .peer,
                text: "",   // captions are sender's chat-message; receiver sees attachment row only.
                kind: .attachment,
                bytes: Int(completion.totalSize),
                attachment: info,
            )
            state.contacts[idx].log.append(row)
            state.contacts[idx].lastMessageAt = row.timestamp
            state.contacts[idx].sessionEstablished = true
            maybeServePendingChain(forContactAt: idx)
            saved = persistContactSliceAndAppended(row, at: idx)
            applyPendingActions(forNewRowId: row.id, contactAt: idx)
            enforceReceivedAttachmentBudget()
            maybeFireBackgroundHaptic(
                forIncoming: .oneOnOne(peerIdentity: state.contacts[idx].identityPub),
            )
            pzLog(
                "[pizzini] received attachment \(safeName) (\(completion.totalSize) bytes, tier=\(completion.tier.rawValue))"
            )
        case .rejected(let reason):
            pzLog("[pizzini] reassembler rejected chunk: \(reason)")
            if reason == .storageFailed, shouldReportStorageFailure(envelope.attachmentId) {
                appendSystem(Self.fileNotSavedText(from: state.contacts[idx].displayName), to: idx)
            }
        }
        // Always ACK — the sender needs to flip ✓→✓✓ on every chunk
        // it submitted, regardless of reassembler outcome. Duplicates
        // are handled by libsignal's seal_receive (this handler isn't
        // even called for ratchet-level dups; the upstream
        // `received.isDuplicate` branch re-emits the ACK there).
        // Without a stored row or ratchet there is no ACK.
        if saved ?? persistSession() { emitAck(for: ackId, toPeer: peer, via: client) }
    }

    /// Convert a sandbox-rooted URL to its relative path under
    /// `attachments/`. Stored on `AttachmentInfo` so a future SQLCipher
    /// migration that relocates the sandbox doesn't strand existing
    /// rows. Returns nil for URLs outside the sandbox (treat as a
    /// programmer bug — log + nil rather than persist a brittle path).
    /// Internal-not-private so the group receive path in
    /// `ChatStoreGroups.swift` resolves completion URLs through the
    /// same logic as the 1:1 receive path.
    func sandboxRelativePath(forURL url: URL) -> String? {
        guard let root = try? AttachmentSandbox.root() else { return nil }
        let rootPath = root.path.hasSuffix("/") ? root.path : root.path + "/"
        let p = url.path
        guard p.hasPrefix(rootPath) else {
            pzLog("[pizzini] attachment URL not under sandbox: \(p)")
            return nil
        }
        return String(p.dropFirst(rootPath.count))
    }

    /// Resolve an `AttachmentInfo.sandboxRelativePath` back to an
    /// absolute URL. Used by the receive UI to present
    /// `UIDocumentInteractionController`.
    func attachmentURL(for info: AttachmentInfo) -> URL? {
        guard let rel = info.sandboxRelativePath,
              let root = try? AttachmentSandbox.root()
        else { return nil }
        return root.appending(path: rel, directoryHint: .notDirectory)
    }

    @MainActor
    private func handleReadReceiptPayload(_ payload: Data, contactIdx idx: Int) {
        guard payload.count == 16 else { return }
        // F-405: honour the effective read-receipts setting symmetrically.
        // If the user disabled emission of their own read receipts to
        // this contact (via per-chat override OR via the global default),
        // also drop incoming claims that we read — otherwise a paired
        // peer could spoof "Read" stamps onto our own messages
        // unilaterally regardless of our setting.
        let effective = state.contacts[idx].effectiveReadReceiptsEnabled(
            globalDefault: state.defaultReadReceiptsEnabled
        )
        guard effective else {
            return
        }
        let highest = Data(payload)
        let now = Date()
        // Resolve the cutoff via the shared helper which prefers the
        // log row's timestamp over the outbox entry's sentAt — the
        // log timestamp is created strictly after sentAt in
        // `send(_:to:)`, so using sentAt as the cutoff would
        // silently skip the row the receipt explicitly cites (the
        // "eye only lights on the previous message" regression).
        guard let cutoff = OutboxStore.readReceiptCutoff(
            highest: highest, log: state.contacts[idx].log, outbox: outbox,
        ) else { return }
        for i in state.contacts[idx].log.indices {
            let m = state.contacts[idx].log[i]
            guard m.side == .me, m.timestamp <= cutoff else { continue }
            if state.contacts[idx].log[i].readAt == nil {
                state.contacts[idx].log[i].readAt = now
                Storage.updateContactMessage(
                    contactId: state.contacts[idx].id,
                    state.contacts[idx].log[i],
                )
            }
        }
        // Phase 7 group-read aggregation. The same incoming receipt
        // ALSO covers every group fan-out leg we shipped to this peer
        // up to the cutoff. Stamp `readAt` on those outbox entries so
        // `OutboxStore.groupMessageReadByAll(forId:)` returns true
        // once every member has confirmed — `GroupChatBubble` then
        // flips ✓✓ → 👁 on the rolled-up row indicator. Honours the
        // same `readReceiptsEnabled`-off symmetric drop as the 1:1
        // path above (the early-return already guarded it).
        let peerId = state.contacts[idx].identityPub
        for (id, entry) in outbox.entries
            where entry.recipientPeerId == peerId
                && entry.groupMessageId != nil
                && entry.sentAt <= cutoff
                && entry.readAt == nil {
            var updated = entry
            updated.readAt = now
            outbox.entries[id] = updated
            Storage.upsertOutboxEntry(updated)
        }
    }

    @MainActor
    private func handleAckPayload(_ payload: Data, contactIdx idx: Int) {
        guard payload.count == 16 else {
            pzLog("[pizzini] malformed ACK from \(self.short(state.contacts[idx].identityPub))")
            return
        }
        let messageId = Data(payload)
        guard var entry = outbox.entries[messageId] else {
            pzLog("[pizzini] ACK for unknown messageId \(messageId.map { String(format: "%02x", $0) }.joined())")
            return
        }
        // F-PAIR-01: an ACK from contact X may only confirm delivery of an
        // outbox entry addressed TO X. Without this scope check a paired peer
        // who learned a messageId could forge a delivery confirmation (✓✓) on
        // a message you sent to a *different* contact. The read-receipt
        // handler already scopes this way; the ACK path was the outlier.
        guard Self.ackMayMarkEntry(
            entryRecipient: entry.recipientPeerId,
            ackSender: state.contacts[idx].identityPub
        ) else {
            pzLog("[pizzini] ACK recipient mismatch for messageId; ignoring")
            return
        }
        entry.deliveredAt = Date()
        outbox.entries[messageId] = entry
        Storage.upsertOutboxEntry(entry)
    }

    /// F-PAIR-01: an inbound ACK from `ackSender` may only mark an outbox
    /// entry whose recipient is `ackSender`. Pure predicate so the
    /// authorisation rule is unit-testable independent of `ChatStore` state.
    nonisolated static func ackMayMarkEntry(entryRecipient: Data, ackSender: Data) -> Bool {
        entryRecipient == ackSender
    }

    /// Periodic walk: re-send unacked entries that satisfy
    /// `OutboxEntry.shouldRetry`, mark expired entries failed, drop
    /// terminal entries older than 24h to keep the outbox bounded.
    /// Every mutation persists per-row to SQLCipher.
    @MainActor
    private func runRetryWalk() {
        guard let session, !relays.isEmpty else { return }
        let now = Date()

        // 1. TTL expiry → mark failed.
        for (id, entry) in outbox.entries where entry.hasExpired(now: now) {
            var e = entry
            e.failedAt = now
            outbox.entries[id] = e
            Storage.upsertOutboxEntry(e)
        }

        // 2. Retry walk — only if connected. NWConnection.send while
        // disconnected silently drops; we'd burn tokens.
        if relayState == .connected {
            for entry in outbox.retryableEntries(now: now) {
                guard let idx = contactIndex(forIdentity: entry.recipientPeerId) else {
                    continue
                }
                guard let v2 = mintV2DeliveryToken(forContactAt: idx) else {
                    pzLog("[pizzini] cannot retry \(short(entry.recipientPeerId)): chain missing or exhausted")
                    continue
                }
                let wire = HashChainToken.encode(v2)
                let relayedCount = sendSealedToRelays(
                    toPeer: entry.recipientPeerId,
                    sealedCiphertext: entry.sealedCiphertext,
                    ttlSeconds: UInt32(entry.ttl),
                    baseToken: wire,
                )
                // No relay ready ⇒ the frame went nowhere: return the
                // minted token index and don't count this as a retry. The
                // next walk re-sends with a fresh token once a relay is
                // up; the entry stays un-relayed (relayedAt nil).
                guard relayedCount > 0 else {
                    rollbackV2DeliveryToken(forContactAt: idx, mintedIndex: v2.index)
                    continue
                }
                retryCompanions(of: entry)
                var e = entry
                // `relayedAt` records the FIRST time bytes left our socket and
                // the entry is never re-sent after that (`shouldRetry`). The
                // walk used to leave it unset here, which re-sent a message a
                // relay already held, up to ten times (see `recordRetry`).
                e.recordRetry(reachedRelay: true, now: now)
                outbox.entries[entry.messageId] = e
                Storage.upsertOutboxEntry(e)
                _ = session  // silence unused-let in current scope
            }
        }

        // 3. Garbage-collect terminal entries past their post-mortem
        // window. 24h after delivered or failed is plenty for the UI
        // to read; the user can still see the message in the chat
        // log, just without a status icon.
        let postMortem: TimeInterval = 24 * 60 * 60
        for (id, entry) in outbox.entries {
            if let t = entry.deliveredAt ?? entry.failedAt,
               now.timeIntervalSince(t) > postMortem {
                outbox.entries.removeValue(forKey: id)
                Storage.deleteOutboxEntry(messageId: id)
            }
        }

        // 4. Reassembler stale cleanup. A malicious sender shipping
        // chunk_count=1024 then 1 chunk would otherwise pin a partial
        // dir until the user resets the app. The reassembler stamps
        // each pending entry with `expiresAt = now + partialTTL` (24h);
        // we reap here on the same 30s tick so the leak is bounded.
        let staleAttachments = reassembler.staleEntries(now: now)
        for stale in staleAttachments {
            pzLog(
                "[pizzini] discarding stale partial attachment from \(short(stale.peer)): \(stale.claimedFilename)"
            )
            reassembler.discard(peer: stale.peer, attachmentId: stale.attachmentId)
        }
        // Same walk for the group reassembler — a partial group
        // transfer is just as exploitable and shares the same disk-
        // pinning surface. We also drop the routing map entry so a
        // re-send under the same (peer, aid) is treated as a fresh
        // attachment rather than colliding with the GC'd chain.
        let staleGroupAttachments = groupReassembler.staleEntries(now: now)
        for stale in staleGroupAttachments {
            pzLog(
                "[pizzini] discarding stale partial group attachment from \(short(stale.peer)): \(stale.claimedFilename)"
            )
            groupReassembler.discard(peer: stale.peer, attachmentId: stale.attachmentId)
            groupAttachmentRouting.removeValue(forKey: stale.peer + stale.attachmentId)
        }

        // 5. Sandbox cleanup: drop assembled attachment files older
        // than the per-chat TTL (the chat row stays as a record but
        // the bytes are gone). 7d hard cap matches the relay's per-
        // message TTL ceiling; longer would let an attacker who
        // compromises the device read material that should have
        // already been cryptographically erased.
        let sandboxCutoff = now.addingTimeInterval(-7 * 24 * 60 * 60)
        _ = AttachmentSandbox.cleanup(olderThan: sandboxCutoff)
        enforceReceivedAttachmentBudget()

        // 6. Message-action bookkeeping: expired tombstones and waiting
        // actions go, and so do remembered outbox ids that are settled.
        pruneActionLedger(now: now)
        prunePendingActionEntries()
    }

    @MainActor
    func emitAck(for messageId: Data, toPeer: Data, via client: RelayClient) {
        guard let session = self.session,
              let idx = contactIndex(forIdentity: toPeer)
        else { return }
        // The ACK goes back to the device the message came from.
        let device = inboundDevice
        guard let v2 = mintToken(forPeer: toPeer, device: device) else {
            pzLog("[pizzini] cannot emit ACK to \(self.short(toPeer)): chain missing or exhausted")
            // Chain is dead and we can't ACK. The peer will retry
            // forever. Trigger a debounced bundle refresh so the
            // peer mints + ships a fresh chainSeedDelivery; once
            // that lands, future ACKs work again. Without this
            // recovery the captured 2026-05-13 log shows the loop
            // ran for thousands of frames with `refreshChainAndQueue
            // will fire` logged on every attempt but no BUNDLE_REQUEST
            // actually going out, because that text was just the
            // mint-failure log line and the only path that actually
            // refreshes was on the user-text send route — not the
            // ACK path.
            if device == 1 { recoverChainAfterExhaustion(forContactAt: idx) } else { ensureDeviceChannel(identity: toPeer, device: device) }
            return
        }
        let token = HashChainToken.encode(v2)
        var inner = Data([RelayClient.InnerEnvelopeKind.ack.rawValue])
        inner.append(messageId)
        do {
            let sealed = try session.encryptSealed(
                peer: toPeer,
                device: device,
                messageId: Self.makeMessageId(),
                plaintext: inner,
            )
            // Fail-closed: encryptSealed advanced the ratchet. If that
            // advance is not durably committed, the ACK must NOT reach
            // the wire — emitting it would mean a later cold launch
            // rehydrates a session behind the wire state, and the
            // NEXT outbound encrypt reuses an already-consumed
            // counter. Aborting just means no ✓✓ this round; the
            // peer's retry re-triggers an ACK once Keychain writes
            // recover, with the ratchet state consistent again.
            guard persistSession() else {
                pzLog("[pizzini] ACK to \(self.short(toPeer)) ABORTED — session persist failed; no ciphertext on wire")
                // No frame on the wire ⇒ return the minted token index.
                rollbackToken(forPeer: toPeer, device: device, mintedIndex: v2.index)
                return
            }
            // D3 fanout: the sender of the SEND we're acking may be
            // connected to any subset of the fleet. Fan the ACK out
            // so they get ✓✓ via whichever relay's queue holds their
            // session.
            let count = sendAckToRelays(
                toPeer: toPeer,
                toDevice: device,
                sealedCiphertext: sealed,
                ttlSeconds: Self.defaultTTLSeconds,
                baseToken: token,
            )
            // No relay ready ⇒ no ACK on the wire. ACKs aren't in the
            // retry walk, so return the minted index (matches the abort
            // branches above and the retry walk's count==0 rollback).
            if count == 0 {
                rollbackToken(forPeer: toPeer, device: device, mintedIndex: v2.index)
            }
        } catch {
            pzLog("[pizzini] failed to emit ACK to \(self.short(toPeer)): \(error)")
            rollbackToken(forPeer: toPeer, device: device, mintedIndex: v2.index)
        }
    }

    /// Recover after `emitAck` finds the outbound chain to this
    /// contact missing or exhausted. Fires a `BUNDLE_REQUEST` —
    /// the peer responds with a fresh `chainSeedDelivery` which
    /// `handleChainSeedDelivery` installs as our new outbound
    /// chain. Debounced via the existing `chainRotationLastRequestedAt`
    /// per-contact cooldown (1 h) so a duplicate flood can't
    /// hammer the network. Idempotent: if a refresh request is
    /// already in flight from the proactive 80%-threshold path,
    /// the cooldown short-circuits us.
    ///
    /// `request` replaces the BUNDLE_REQUEST in tests; the result says whether one was started.
    @MainActor
    @discardableResult
    func recoverChainAfterExhaustion(forContactAt idx: Int, request: ((Data) -> Void)? = nil) -> Bool {
        let contact = state.contacts[idx]
        let now = Date()
        if let last = chainRotationLastRequestedAt[contact.id],
           now.timeIntervalSince(last) < Self.chainRotationRequestCooldown {
            return false
        }
        chainRotationLastRequestedAt[contact.id] = now
        diagLog(
            "chain",
            "ACK chain missing/exhausted for \(short(contact.identityPub)) — firing BUNDLE_REQUEST recovery",
        )
        if let request { request(contact.identityPub) } else { requestBundleWithHashcash(fromPeer: contact.identityPub) }
        return true
    }

    nonisolated func relayClient(_ client: RelayClient, didReceiveChainNotice reason: UInt8, chainID: Data) {
        Task { @MainActor in
            // A client that is no longer part of the fleet has nothing to say about our chains.
            guard self.relays.contains(where: { $0 === client }) else { return }
            self.handleChainNotice(reason: reason, scopedChainID: chainID, namespace: client.deliveryTokenNamespace)
        }
    }

    nonisolated func relayClient(_ client: RelayClient, didReceiveBundleRequestFrom fromPeer: Data) {
        Task { @MainActor in
            // Block-list gate: a BUNDLE_REQUEST from a blocked peer
            // is dropped without a decoy emission. The decoy is the
            // anti-probe defense for *unknown* requesters; for a
            // blocked one, the user has explicitly opted out of
            // ever pairing with them again, and silence is the
            // intended posture.
            if self.isIdentityBlocked(fromPeer) {
                return
            }
            guard let idx = self.contactIndex(forIdentity: fromPeer),
                  let session = self.session
            else {
                // F-402: a malicious relay can fabricate BUNDLE_REQUEST
                // frames with arbitrary `from_id` to probe our contact
                // set — silence-vs-(BUNDLE_RESPONSE+chainSeedDelivery)
                // on the wire is the oracle. Mask by emitting a same-shape,
                // same-timing decoy when the requester isn't in our
                // contacts, so the relay sees identical outbound
                // bandwidth + latency for known-vs-unknown.
                pzLog("[pizzini] BUNDLE_REQUEST from unknown peer \(self.short(fromPeer)) — emitting decoy")
                self.emitBundleResponseDecoy(toFakePeer: fromPeer, via: client)
                return
            }
            // F-404: cooldown publishBundle the same way we cooldown
            // issueTokens. A paired peer can otherwise loop BUNDLE_REQUEST
            // (the per-recipient hashcash bound is per-hour and they have
            // our peer_id, so they can grind one proof per hour) and
            // burn one one-time prekey + one ML-KEM-1024 keygen per
            // request — a CPU/battery DoS amplified by the existing
            // F-402 ability for a malicious relay to inject requests.
            // A pairing code of ours is showing and a contact scanned it: no cooldown (PROTOCOL 11.10, "Re-pairing").
            if !session.hasLiveRepairOffer,
               let last = self.state.contacts[idx].lastBundleServedAt,
               Date().timeIntervalSince(last) < Contact.chainServeCooldown
            {
                pzLog(
                    "[pizzini] BUNDLE_REQUEST from \(self.short(fromPeer)) rate-limited; last served \(last)"
                )
                // A kill between the bundle and the chain leaves a contact that holds our bundle stamp but never got a
                // chain, and it asks again because it cannot send. The chain is owed, not a new bundle: serve it (once,
                // the chain stamp then stops it). Same rule as the Rust core (`handle_bundle_request`).
                self.maybeServePendingChain(forContactAt: idx)
                return
            }
            do {
                let bundle = try session.publishBundle(for: fromPeer)
                // D3 fanout: requester may be connected to a different
                // subset of the fleet than we are. Fan the response
                // out so the bundle reaches them via at least one
                // shared relay.
                self.broadcastToRelays { $0.sendBundle(toPeer: fromPeer, bundle: bundle) }
                self.state.contacts[idx].lastBundleServedAt = Date()
                // Right after the bundle, mint and ship a fresh v2
                // hash chain. The peer derives every future delivery
                // token from this one seed; the chain root is
                // registered with our connected relays as part of
                // `serveChain` so v2 SENDs from the peer validate.
                self.serveChain(forPeer: fromPeer, via: client, session: session)
                self.persistContactSlice(at: idx)
                // The peer just proved they have us in their contacts (we
                // only get here if our own contact-gate let them through).
                // If we haven't yet got a session ourselves — typical when
                // we were the second of the two to add the other — ask
                // for their bundle now too. Closes the asymmetric pairing.
                if !self.state.contacts[idx].sessionEstablished {
                    self.requestBundleWithHashcash(fromPeer: fromPeer)
                }
            } catch {
                pzLog("[pizzini] publishBundle failed: \(error)")
            }
        }
    }

    nonisolated func relayClient(
        _ client: RelayClient,
        didReceiveBundleFrom fromPeer: Data,
        bundle: Data
    ) {
        Task { @MainActor in
            // Block-list gate: BUNDLE_RESPONSE from a blocked peer is
            // dropped before initiateSession does any work. The
            // libsignal session state for this peer is untouched.
            if self.isIdentityBlocked(fromPeer) {
                return
            }
            guard let session = self.session,
                  let idx = self.contactIndex(forIdentity: fromPeer)
            else {
                pzLog("[pizzini] dropped BUNDLE_RESPONSE from unknown peer \(self.short(fromPeer))")
                return
            }
            do {
                // Kept for sealed-sender certificates; it decides nothing here.
                let verifyKey = try Session.extractBundleVerifyKey(bundle)

                // Idempotency gate against relay-queue redelivery.
                // `BUNDLE_RESPONSE` is at-least-once: a single peer-
                // side reply surfaces N times (once per ready relay
                // whose queue still holds our session). libsignal's
                // `initiateSession` consumes the bundle's one-time-
                // prekey on the FIRST call, and a working session must
                // not be replaced by a bundle nobody asked for, so with
                // a session in place the bundle is skipped
                // (`SessionBundleGate`).
                // A session refresh we started overrides the gate: the
                // existing session is the broken one, so the bundle must be
                // processed although a session is in place.
                // The wire format has no request id, so a relay could replay an
                // old authentic bundle inside our pending window. A bundle we
                // already used for this peer is never used again.
                if self.pendingSessionRefresh[fromPeer] != nil,
                   BundleReplayGuard.shared.wasUsed(bundle, peer: fromPeer) {
                    pzLog("[pizzini] BUNDLE_RESPONSE for a pending refresh ignored: bundle already used")
                    return
                }
                var refresh = self.consumePendingSessionRefresh(forPeer: fromPeer)
                if refresh == nil, let late = self.unfinishedSessionRefresh(forContactAt: idx) {
                    // A refresh that met the contact's bundle cooldown is finished
                    // by this later bundle; the replay guard applies as above.
                    if BundleReplayGuard.shared.wasUsed(bundle, peer: fromPeer) {
                        pzLog("[pizzini] BUNDLE_RESPONSE for an unfinished refresh ignored: bundle already used")
                        return
                    }
                    refresh = late
                }
                if !SessionBundleGate.mayInitiate(
                    isRefresh: refresh != nil,
                    sessionEstablished: self.state.contacts[idx].sessionEstablished,
                ) {
                    pzLog(
                        "[pizzini] BUNDLE_RESPONSE from \(self.short(fromPeer))"
                        + " — session already established,"
                        + " skipping initiateSession"
                        + " (queue-redelivery idempotency)"
                    )
                    // Still drain any deferred chain serve — the peer
                    // may have just asked for our bundle in parallel
                    // and `maybeServePendingChain` is the gate on that
                    // queue. Skipping it here would strand a chain.
                    self.maybeServePendingChain(forContactAt: idx)
                    return
                }

                try session.initiateSession(peerIdentity: fromPeer, bundle: bundle)
                BundleReplayGuard.shared.markUsed(bundle, peer: fromPeer)
                self.state.contacts[idx].peerVerifyKey = verifyKey
                self.state.contacts[idx].sessionEstablished = true
                self.persistContactSlice(at: idx)
                self.flushHeldMessages()
                if let refresh {
                    // Our side of the new session exists; tell the peer, so it
                    // replaces its session too.
                    self.sendSessionRefresh(toPeer: fromPeer, reshipChain: refresh.reshipChain)
                }
                // Now that we have an outbound session, drain any
                // chain serve that was deferred because the peer
                // asked for our bundle before we had their bundle.
                self.maybeServePendingChain(forContactAt: idx)
            } catch CryptoCoreError.pairAuth {
                // The contact holds the pair key and this bundle carries no valid tag (PROTOCOL 11.10): nothing changed.
                self.notePairBundleRefusal(from: fromPeer)
            } catch CryptoCoreError.pqAuth {
                // The contact's post-quantum identity is pinned and this bundle does not prove it (PROTOCOL 11.11): nothing changed.
                self.notePQRefusal(from: fromPeer)
            } catch {
                // Include the peer's short id so a future QA capture
                // pinpoints which contact's session init failed.
                // Previous error line was "initiateSession failed:
                // internalError" with no peer context — useless for
                // multi-contact diagnosis.
                pzLog("[pizzini] initiateSession failed for \(self.short(fromPeer)): \(error)")
            }
        }
    }

    /// 4-byte hex fingerprint shorthand for log lines and system rows.
    /// Internal-not-private so the group surface in
    /// `ChatStoreGroups.swift` can render the same shorthand without
    /// duplicating the formatter. `nonisolated` so detached tasks
    /// can format peer ids without hopping back through MainActor.
    nonisolated func short(_ data: Data) -> String {
        let head = data.prefix(4).map { String(format: "%02x", $0) }.joined()
        return head + "…"
    }

    /// Full lowercase hex. Used by the relay-info logging /
    /// Settings row to render binary SHA-256s the operator can
    /// match against a transparency-log entry.
    nonisolated func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}

extension UUID {
    /// The 16 bytes of the id, used as the `scope` of a held message.
    nonisolated var heldScope: Data { withUnsafeBytes(of: uuid) { Data($0) } }
}
