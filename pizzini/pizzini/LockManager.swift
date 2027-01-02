import Foundation
import LocalAuthentication
import SwiftUI
#if os(macOS)
import AppKit
#endif

/// App-level biometric lock. One layer in Pizzini's protection model
/// (the others — at-rest DB encryption, duress passphrase, Lockdown
/// Mode, App Attest — are tracked in the README's Status checklist).
///
/// ## Why this is wired to `UIScene.*Notification` instead of SwiftUI's
/// `@Environment(\.scenePhase)` — read this before changing it.
///
/// SwiftUI updates `scenePhase` to `.active` *before* it runs the
/// `.onChange(of: scenePhase)` callback. If we keyed the privacy
/// shield to `scenePhase != .active`, the body would re-render with
/// the shield gone in the same frame the scene became active, and
/// the lock overlay would appear only on the *next* frame after
/// our callback set `isLocked = true`. The user sees one frame of
/// chat content. Bug.
///
/// The fix: don't ever let the privacy shield be tied to scenePhase.
/// `isShielded` is set explicitly on `UIScene.willDeactivateNotification`
/// and cleared explicitly on `UIScene.didActivateNotification`. The
/// lock decision happens on `UIScene.willEnterForegroundNotification`,
/// which fires *before* the scene becomes active — so by the time the
/// scene is `.foregroundActive`, both `isLocked` and `isShielded` are
/// already at their correct values and one render shows the right thing.
///
/// ## Behaviour
///
/// - When `state.biometricLockEnabled == false`, lock state is
///   permanently `.unlocked` and the foreground hooks short-circuit.
/// - When enabled, the app starts every cold launch in `.locked`.
///   Backgrounding records the time; `willEnterForeground` re-locks
///   if `(now - backgrounded) >= state.autoLockTimeout.seconds`.
/// - `LockOverlayView` calls `attemptUnlock()` on appear, which runs
///   `LAPolicy.deviceOwnerAuthentication` (biometrics with passcode
///   fallback — same as Signal).
///
/// Why a singleton: same reason as ChatStore — SwiftUI's @State
/// initialisers can fire more than once before the framework settles
/// which instance to keep, and we don't want concurrent `LAContext`
/// evaluations stepping on each other.
@MainActor
@Observable
final class LockManager {
    static let shared = LockManager()

    /// True when the lock overlay should be shown. Read by `ContentView`.
    private(set) var isLocked: Bool = false {
        didSet {
            // Any new lock cancels an accepted-but-not-yet-completed
            // unlock, so the wait after a real code cannot reopen a
            // screen that was locked again in the meantime.
            if isLocked { unlockInFlight = false }
        }
    }
    /// True when the in-body `PrivacyShieldView` overlay should mount.
    /// Covers the gap between `didActivate` (when `PrivacyShieldWindow`
    /// hides) and the lock overlay's first paint — a brief window
    /// where chat content would otherwise render in-tree.
    ///
    /// **NOTE on multitasking snapshot defense.** The MULTITASKING
    /// SNAPSHOT defense is `PrivacyShieldWindow`, NOT this flag.
    /// SwiftUI re-renders are async (next runloop tick), so flipping
    /// `isShielded` inside `willDeactivate` cannot guarantee an
    /// overlay frame paints before iOS captures the snapshot. The
    /// `PrivacyShieldWindow` is a separate UIWindow shown
    /// synchronously inside the willDeactivate handler — that's what
    /// the snapshot sees. The in-body `isShielded` overlay is a
    /// belt-and-suspenders cover for the activate→render gap.
    private(set) var isShielded: Bool = false
    /// True while a `LAContext.evaluatePolicy` call is in flight, so the
    /// UI can disable the "Unlock" button.
    private(set) var authInFlight: Bool = false
    /// Last user-visible auth error, surfaced on the lock overlay so the
    /// user knows whether to retry, use the passcode, or check Settings.
    private(set) var lastError: String?

    /// True when the user has summoned the passcode entry sheet from
    /// the lock overlay (via long-press, or directly when Face ID is
    /// disabled). Drives the LockOverlayView's `.sheet` presentation
    /// of `PasscodeEntryView`. Cleared when the sheet is dismissed
    /// or when a passcode entry succeeds.
    var isPasscodeSheetPresented: Bool = false

    /// True between a duress passcode being recognised and the wipe +
    /// re-bootstrap completing. While set, `submitPasscode` rejects
    /// re-entries with `.wrong` so a panicked second tap can't race
    /// the in-flight wipe and submit against the freshly-emptied
    /// Keychain (which would otherwise expose the fresh-install
    /// gate-less UI). Set by the lock-overlay coordinator; cleared
    /// by `unlockAfterDuress`.
    private(set) var wipeInFlight: Bool = false

    /// True between the real passcode being accepted and the lock being
    /// dropped by `completeUnlock`. The lock overlay holds the lock for
    /// the same time as after a duress entry, so the two cannot be told
    /// apart by how long the screen takes to open. Further entries are
    /// bounced as `.wrong` meanwhile.
    private(set) var unlockInFlight: Bool = false

    /// Duration of the passcode check of the latest submission, in
    /// seconds. The overlay scales the wait with it.
    private(set) var lastCheckDuration: TimeInterval = 0

    /// CLOCK_UPTIME_RAW seconds since boot at the moment the scene
    /// went to background. Monotonic — a user who manually winds the
    /// device clock backward in Settings.app cannot extend the unlock
    /// window. Wall-clock `Date()` would be coercer-tamperable.
    private var backgroundedAtUptime: TimeInterval?

    static func uptimeSeconds() -> TimeInterval {
        // CLOCK_UPTIME_RAW counts seconds since boot, excludes sleep,
        // and is not affected by wall-clock adjustments.
        #if os(macOS)
        // A Mac sleeps with the lid shut for hours while the app stays
        // running; a clock that stops during sleep would measure that as
        // zero and never lock. CLOCK_MONOTONIC_RAW keeps counting through
        // sleep and is, like the uptime clock, immune to wall-clock edits.
        TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1_000_000_000.0
        #else
        TimeInterval(clock_gettime_nsec_np(CLOCK_UPTIME_RAW)) / 1_000_000_000.0
        #endif
    }

    /// What the lock decision reads, so the decision can be driven without
    /// the Keychain and the chat store in tests.
    struct Environment {
        var biometricLockEnabled: @MainActor () -> Bool
        var passcodeGate: @MainActor () -> AppPasscode.PasscodeGate
        /// True while the store could not be opened because the Keychain was
        /// not readable: the Face ID setting lives in the store, so nothing
        /// is known about it yet.
        var storageWaiting: @MainActor () -> Bool
        var lockoutRead: @MainActor () -> PasscodeLockoutStore.Read
        /// Persists the counter. `false` means it could not be written.
        var lockoutWrite: @MainActor (LockoutState) -> Bool = { PasscodeLockoutStore.save($0) }
        var lockoutClock: @MainActor () -> LockoutClockReading = { LockoutClock.reading() }
        var checkPasscode: @MainActor (String) -> AppPasscode.Match = { AppPasscode.check($0) }

        static let live = Environment(
            biometricLockEnabled: { ChatStore.shared.state.biometricLockEnabled },
            passcodeGate: { AppPasscode.passcodeGate() },
            storageWaiting: {
                switch Storage.startupState {
                case .awaitingKeychain, .failed(.keychainUnreadable): true
                default: false
                }
            },
            lockoutRead: { PasscodeLockoutStore.load() },
        )
    }

    @ObservationIgnored private let environment: Environment
    /// True while the lock decision was made on an answer that was not
    /// definite (store or code rows unreadable), so it was made closed and
    /// has to be made again once they can be read.
    @ObservationIgnored private var coldDecisionPending = false

    private convenience init() {
        self.init(environment: .live)
    }

    init(environment: Environment) {
        self.environment = environment
        // Cold launch: lock if EITHER Face ID is enabled OR an app
        // passcode has been set. Face ID's role is unchanged from
        // the pre-duress design — `biometricLockEnabled` drives the
        // existing Face ID prompt. The passcode path is independent:
        // even with Face ID off, setting a passcode (real or duress)
        // gates the app behind the passcode entry sheet on cold
        // launch. An answer that cannot be read counts as "locked"
        // (fail closed) and is asked again by
        // `reevaluateAfterStorageReady()`.
        coldDecisionPending = Self.isFailClosed(environment)
        isLocked = isLockGateActive
    }

    private static func isFailClosed(_ environment: Environment) -> Bool {
        environment.storageWaiting() || environment.passcodeGate() == .unknown
    }

    /// True iff the lock UI should require ANY form of unlock — i.e.
    /// Face ID is on, OR the user has set an app passcode (a duress
    /// passcode alone never locks), OR the answer cannot be read yet (the gate then counts as
    /// active). Used by ContentView + SecuritySettingsView so the
    /// lock-related UI mirrors the same gate `isLocked` reacts to.
    var isLockGateActive: Bool {
        environment.storageWaiting()
            || environment.biometricLockEnabled()
            || environment.passcodeGate() != .none
    }

    /// Ask the cold-launch question again once the store is open and the
    /// code rows can be read. The first answer was "locked" because nothing
    /// could be read; now the real answer applies: locked if Face ID is on
    /// or a code is set, unlocked if neither. A launch that had a definite
    /// answer from the start is not touched.
    func reevaluateAfterStorageReady() {
        guard coldDecisionPending, !environment.storageWaiting() else { return }
        let gate = environment.passcodeGate()
        guard gate != .unknown else {
            isLocked = true
            return
        }
        coldDecisionPending = false
        if environment.biometricLockEnabled() || gate == .set {
            isLocked = true
        } else {
            isLocked = false
            lastError = nil
        }
    }

    // MARK: - Scene lifecycle hooks
    //
    // Wired up by ContentView via four `.onReceive(NotificationCenter…)`
    // modifiers. Order on a real foreground transition is:
    //
    //   willDeactivateNotification  (scene about to leave .active)
    //   didEnterBackgroundNotification
    //   …time passes…
    //   willEnterForegroundNotification  (scene about to become .active)
    //   didActivateNotification
    //
    // `isShielded` goes up at willDeactivate, the lock decision lands
    // at willEnterForeground, and the shield comes down at didActivate
    // — by which point `isLocked` is already correct, so the render
    // that lifts the shield shows the lock overlay (if locked) or the
    // chat (if unlocked) with no in-between frame.

    func handleWillDeactivate() {
        // Engage shield BEFORE the scene snapshot iOS captures for the
        // multitasking thumbnail, system alerts, control-centre pulls.
        isShielded = true
    }

    func handleDidEnterBackground() {
        backgroundedAtUptime = Self.uptimeSeconds()
    }

    func handleWillEnterForeground() {
        // Decide the lock state before the scene becomes active. The
        // shield stays up until handleDidActivate clears it, so any
        // re-render in this window is still safe.
        if coldDecisionPending { reevaluateAfterStorageReady() }
        if Self.isFailClosed(environment) {
            // Something the decision depends on cannot be read: stay (or
            // become) locked, and decide again at the next opportunity.
            coldDecisionPending = true
            isLocked = true
            dismissPresentedModals()
            backgroundedAtUptime = nil
            return
        }
        guard isLockGateActive else {
            backgroundedAtUptime = nil
            return
        }
        // **Fail closed.** If `backgroundedAtUptime` is nil — which can
        // happen on a scene reattach without an intervening
        // didEnterBackground (Stage Manager bring-back, watchdog
        // termination + scene-restoration path, etc.) — default to
        // locking. A security tool must not silently skip the lock
        // because the bookkeeping flag wasn't set. The user pays one
        // unnecessary biometric prompt in that edge case; the
        // alternative is exposing chat content to whoever picked up
        // the device.
        guard let backgroundedAtUptime else {
            isLocked = true
            dismissPresentedModals()
            return
        }
        let elapsed = Self.uptimeSeconds() - backgroundedAtUptime
        let timeout = ChatStore.shared.state.autoLockTimeout.seconds
        if elapsed >= timeout {
            isLocked = true
            dismissPresentedModals()
        }
        self.backgroundedAtUptime = nil
    }

    /// **Route-guard for sheets and full-screen covers.** The in-body
    /// `LockOverlayView` lives inside ContentView's ZStack, but
    /// SwiftUI sheets/covers present at the *window* level — above
    /// the ZStack root. So a `MyQRSheet` or attachment-picker that
    /// was on screen when the user backgrounded the phone stays
    /// visible *above* the lock overlay on return. Without this
    /// dismissal the lock screen is decorative for those surfaces.
    ///
    /// Reaches into UIKit because there is no SwiftUI primitive for
    /// "dismiss whatever modal happens to be presented." Calling
    /// `dismiss(animated:)` on the root view controller cascades
    /// through every layer of presentation in one shot. Animated
    /// false so the user never sees the dismissal half-frame —
    /// the lock overlay should be in place before any glimpse of
    /// the freed view tree.
    private func dismissPresentedModals() {
        #if os(macOS)
        // SwiftUI sheets, alerts and confirmation dialogs are sheet windows
        // attached to their parent window; ending them at the AppKit level
        // closes whatever is open in one go, as `dismiss(animated:)` does
        // on iOS.
        for window in NSApp.windows {
            if let sheet = window.attachedSheet { window.endSheet(sheet) }
        }
        #else
        let scenes = UIApplication.shared.connectedScenes
        for scene in scenes {
            guard let windowScene = scene as? UIWindowScene else { continue }
            for window in windowScene.windows {
                guard let root = window.rootViewController else { continue }
                root.dismiss(animated: false)
            }
        }
        #endif
    }

    func handleDidActivate() {
        // Lock decision is in place. Safe to lift the shield now —
        // whatever's underneath (chat or lock overlay) is correct.
        isShielded = false
    }

    // MARK: - Auth

    enum AuthError: Error {
        case unavailable(String)
        case cancelled
        case failed(String)
    }

    /// Run the biometric prompt. `reason` is the line iOS shows in the
    /// Face ID / passcode sheet. Throws `.cancelled` for user/system
    /// cancels (caller usually ignores those silently), `.unavailable`
    /// when biometrics + passcode aren't usable at all, and `.failed`
    /// for everything else (with the iOS-localised reason inside).
    /// `lastError` is updated on `.failed` so the lock overlay can
    /// surface it without the caller threading an extra value.
    func authenticate(reason: String) async throws {
        guard !authInFlight else { throw AuthError.cancelled }
        let context = LAContext()
        context.localizedFallbackTitle = String(localized: "Use Passcode", comment: "Label of the fallback button in the system Face ID prompt that switches to the device passcode")
        var policyError: NSError?
        // `.deviceOwnerAuthentication` = biometrics with passcode
        // fallback. If biometrics are unenrolled / disabled / locked
        // out (5 failed attempts), iOS falls through to the device
        // passcode rather than refusing. That's what we want — Pizzini
        // shouldn't be unrecoverable on a lockout.
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &policyError) else {
            let msg = policyError?.localizedDescription
                ?? String(localized: "Biometric authentication unavailable on this device.", comment: "Error shown on the lock screen when neither Face ID nor a device passcode can be used")
            lastError = msg
            throw AuthError.unavailable(msg)
        }
        authInFlight = true
        lastError = nil
        defer { authInFlight = false }
        do {
            try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch let nsError as NSError {
            if nsError.code == LAError.userCancel.rawValue
                || nsError.code == LAError.appCancel.rawValue
                || nsError.code == LAError.systemCancel.rawValue {
                throw AuthError.cancelled
            }
            lastError = nsError.localizedDescription
            throw AuthError.failed(nsError.localizedDescription)
        }
    }

    /// Attempt to lift the lock screen. Cancels are silent; other
    /// failures stay surfaced in `lastError` for `LockOverlayView`.
    func attemptUnlock() {
        Task { @MainActor in
            do {
                try await authenticate(reason: String(localized: "Unlock Pizzini", comment: "Reason line in the system Face ID prompt on the lock screen"))
                isLocked = false
            } catch {
                // `lastError` already populated on non-cancel failures.
            }
        }
    }

    /// Explicit lock (called when user toggles biometric lock on, or
    /// could be wired to a future "Lock now" button).
    func lockNow() {
        guard isLockGateActive else { return }
        isLocked = true
    }

    /// Called by ChatStore when the user disables biometric lock — drop
    /// any active gate so they aren't stranded on an overlay they can
    /// no longer authenticate against. Also applies when the user
    /// removes their passcode and has no other gate left.
    func unlockBecauseDisabled() {
        isLocked = false
        lastError = nil
    }

    /// Drop the lock after a real passcode entry, once the caller has
    /// waited out the latency ceiling. Does nothing unless
    /// `submitPasscode` accepted a real passcode.
    func completeUnlock() {
        guard unlockInFlight else { return }
        unlockInFlight = false
        isLocked = false
        isPasscodeSheetPresented = false
        lastError = nil
    }

    /// Mark a duress wipe as in flight. The lock overlay's duress
    /// handler MUST call this BEFORE invoking
    /// `ChatStore.shared.duressWipe()` so any racing passcode entry
    /// (e.g. a panicked double-tap) gets `.wrong` instead of
    /// re-triggering on the freshly-emptied state.
    func beginDuressWipe() {
        wipeInFlight = true
    }

    /// Drop the lock after a duress wipe. The caller (the lock
    /// overlay's duress handler) MUST have already invoked
    /// `ChatStore.shared.duressWipe()` so the UI underneath
    /// observes the post-wipe state on the next frame.
    func unlockAfterDuress() {
        isLocked = false
        isPasscodeSheetPresented = false
        lastError = nil
        wipeInFlight = false
    }

    // MARK: - Passcode entry

    /// Result of submitting a passcode at the lock overlay.
    enum PasscodeOutcome: Sendable, Equatable {
        /// The real unlock passcode — drop the lock and continue.
        case unlocked
        /// The duress passcode — caller MUST trigger the wipe
        /// (`ChatStore.shared.duressWipe()`) BEFORE dropping the
        /// lock so the UI underneath observes the wiped state.
        case duress
        /// Neither matched — UI shows "Incorrect passcode" and the
        /// user can retry.
        case wrong
        /// PZ-C7: too many recent failures. The lockout policy blocks
        /// this attempt until `retryAt`; the entry could not have
        /// unlocked even if it was right (the check still ran, so a
        /// duress entry in the wait is handled as `.duress`). UI surfaces
        /// the time to try again.
        case lockedOut(retryAt: Date)
        /// The lockout counter could not be read or written, so no attempt
        /// was verified. The UI asks the user to try again.
        case unavailable
    }

    /// Submit a passcode string. Returns synchronously — Argon2id
    /// verification is ~250 ms on iPhone 12, well under the user's
    /// perceptible-latency budget for a one-time entry.
    ///
    /// On `.unlocked`, the lock stays up until the caller invokes
    /// `completeUnlock()` after the latency ceiling. On `.duress`, the caller is responsible for
    /// invoking `ChatStore.shared.duressWipe()` and only then
    /// clearing the lock — the order matters because the lock
    /// drop reveals whatever UI is mounted underneath, and we
    /// want that UI to render against the post-wipe state. On
    /// `.wrong`, the lock stays up; the caller surfaces an error
    /// to the user.
    func submitPasscode(_ entry: String) -> PasscodeOutcome {
        // If a duress wipe is already in flight (set by the lock
        // overlay before it calls duressWipe), every subsequent
        // submission is bounced as `.wrong` until the wipe completes
        // and `unlockAfterDuress` clears the flag. Defends against
        // the rapid-double-tap race where the second tap could land
        // after the first has cleared the Keychain.
        if wipeInFlight || unlockInFlight {
            return .wrong
        }
        // The attempt is counted BEFORE the slow check, so a process that is
        // killed during the Argon2id run cannot have its guess go uncounted.
        let gate = beginAttempt()
        let proceed: LockoutState
        var retryAt: Date?
        switch gate {
        case .unavailable:
            lastError = Self.tryAgainText
            return .unavailable
        case .counted(let state):
            proceed = state
        case .blocked(let until, let state):
            proceed = state
            retryAt = until
        }
        // AppPasscode.check is constant-time across .real/.duress/.neither
        // (always two Argon2id derivations + masked selection). It runs
        // while blocked too, with the same cost: the duress passcode is
        // never slowed down, and nothing about the wait tells an attacker
        // whether the entry was right.
        let checkStart = Self.uptimeSeconds()
        let match = environment.checkPasscode(entry)
        lastCheckDuration = Self.uptimeSeconds() - checkStart
        if let retryAt {
            if match == .duress { return .duress }
            lastError = Self.lockedOutText(retryAt)
            return .lockedOut(retryAt: retryAt)
        }
        // CRITICAL anti-leak: write the post-verify state in EVERY branch
        // with the same call shape (same Keychain row, same payload shape),
        // so the cost is independent of which match was hit. The second
        // write goes after the first in all three branches.
        let nextState = PasscodeLockoutPolicy.nextState(after: match, counted: proceed)
        _ = writeWithRetry(nextState)
        switch match {
        case .real:
            // The lock stays up until the caller has waited out the
            // ceiling and calls `completeUnlock`.
            unlockInFlight = true
            lastError = nil
            return .unlocked
        case .duress:
            return .duress
        case .neither:
            return .wrong
        }
    }

    /// Result of the check at the settings screens (turning the code off,
    /// changing it, and similar): the same counter as the lock screen, so
    /// the two share one budget.
    enum SettingsVerification: Sendable, Equatable {
        case ok
        case wrong
        case blocked(retryAt: Date)
        case unavailable
    }

    /// Check the current app passcode for a sensitive change in the
    /// settings. Counts like the lock screen does (counter written before
    /// the check, reset on success) and honours the same wait. The duress
    /// passcode counts as wrong here and triggers nothing.
    func verifyForSettings(_ entry: String) -> SettingsVerification {
        let gate = beginAttempt()
        let counted: LockoutState
        switch gate {
        case .unavailable:
            lastError = Self.tryAgainText
            return .unavailable
        case .blocked(let until, _):
            lastError = Self.lockedOutText(until)
            return .blocked(retryAt: until)
        case .counted(let state):
            counted = state
        }
        let match = environment.checkPasscode(entry)
        _ = writeWithRetry(PasscodeLockoutPolicy.nextState(
            after: match == .real ? .real : .neither,
            counted: counted
        ))
        return match == .real ? .ok : .wrong
    }

    /// What `beginAttempt` found.
    private enum AttemptGate {
        /// The counter could not be read or written: nothing is verified.
        case unavailable
        /// The attempt was counted; this is the state that was written.
        case counted(LockoutState)
        /// Waiting. Carries the state the wait is measured from.
        case blocked(retryAt: Date, state: LockoutState)
    }

    /// Steps shared by the lock screen and the settings check: read the
    /// counter, decide, and (when allowed) write the incremented counter.
    private func beginAttempt() -> AttemptGate {
        let now = environment.lockoutClock()
        var prior: LockoutState
        switch environment.lockoutRead() {
        case .state(let loaded):
            prior = loaded
        case .unavailable:
            return .unavailable
        case .corrupt:
            // A counter that does not decode is not zero attempts: treat it
            // as past the long-pause threshold, stamped now, and store that
            // so the wait can end.
            prior = LockoutState(
                attempts: PasscodeLockoutPolicy.production.longPauseAfter + 1,
                lastFailedAt: now.wall,
                lastFailedMono: now.mono,
                bootId: now.bootId
            )
            guard writeWithRetry(prior) else { return .unavailable }
        }
        let policy = PasscodeLockoutPolicy.production
        switch policy.decision(state: prior, now: now) {
        case .blocked(let retryAt, let restamp):
            if restamp {
                prior = PasscodeLockoutPolicy.restamped(prior, now: now)
                guard writeWithRetry(prior) else { return .unavailable }
            }
            return .blocked(retryAt: retryAt, state: prior)
        case .allow:
            let counted = PasscodeLockoutPolicy.counted(prior, now: now)
            // An attempt that cannot be counted is not verified.
            guard writeWithRetry(counted) else { return .unavailable }
            return .counted(counted)
        }
    }

    private func writeWithRetry(_ state: LockoutState) -> Bool {
        environment.lockoutWrite(state) || environment.lockoutWrite(state)
    }

    private static var tryAgainText: String {
        String(localized: "Try again in a moment.", comment: "Error on the passcode entry screen when the app cannot read its stored lock state yet, for example right after a restart of the device")
    }

    private static func lockedOutText(_ retryAt: Date) -> String {
        String(localized: "Too many failed attempts. Try again at \(Self.formatRetry(retryAt)).", comment: "Error on the passcode entry screen after too many wrong attempts. The placeholder is a time of day such as 3:45 PM")
    }

    /// Format `retryAt` for display in `lastError`. Uses a localized
    /// short time style — "9:14 AM" / "21:14" — which is enough
    /// resolution for backoffs measured in seconds-to-a-minute.
    private static func formatRetry(_ retryAt: Date) -> String {
        let fmt = DateFormatter()
        fmt.timeStyle = .short
        fmt.dateStyle = .none
        return fmt.string(from: retryAt)
    }
}
