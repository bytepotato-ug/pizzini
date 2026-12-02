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
    private(set) var isLocked: Bool = false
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

    /// CLOCK_UPTIME_RAW seconds since boot at the moment the scene
    /// went to background. Monotonic — a user who manually winds the
    /// device clock backward in Settings.app cannot extend the unlock
    /// window. Wall-clock `Date()` would be coercer-tamperable.
    private var backgroundedAtUptime: TimeInterval?

    private static func uptimeSeconds() -> TimeInterval {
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

    private init() {
        // Cold launch: lock if EITHER Face ID is enabled OR an app
        // passcode has been set. Face ID's role is unchanged from
        // the pre-duress design — `biometricLockEnabled` drives the
        // existing Face ID prompt. The passcode path is independent:
        // even with Face ID off, setting a passcode (real or duress)
        // gates the app behind the passcode entry sheet on cold
        // launch.
        if ChatStore.shared.state.biometricLockEnabled
            || AppPasscode.isPasscodeSet
            || AppPasscode.isDuressPasscodeSet
        {
            isLocked = true
        }
    }

    /// True iff the lock UI should require ANY form of unlock — i.e.
    /// Face ID is on, OR the user has set an app passcode (real or
    /// duress). Used by ContentView + SecuritySettingsView so the
    /// lock-related UI mirrors the same gate `isLocked` reacts to.
    var isLockGateActive: Bool {
        ChatStore.shared.state.biometricLockEnabled
            || AppPasscode.isPasscodeSet
            || AppPasscode.isDuressPasscodeSet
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
        /// PZ-C7: too many recent failures — the lockout policy has
        /// blocked this attempt until `retryAt`. UI surfaces a
        /// countdown; the verify did NOT run (so an attacker can't
        /// even burn Argon2id cycles during the backoff).
        case lockedOut(retryAt: Date)
        /// PZ-C7: hard ceiling reached — the device is permanently
        /// locked out for this passcode pair. Recovery is a full
        /// reinstall by the legitimate user. We deliberately do NOT
        /// silently wipe here, which would let a brute-force attacker
        /// destroy the user's data by guessing wrong.
        case permanentlyLocked
    }

    /// Submit a passcode string. Returns synchronously — Argon2id
    /// verification is ~250 ms on iPhone 12, well under the user's
    /// perceptible-latency budget for a one-time entry.
    ///
    /// On `.unlocked`, this method drops the lock + clears the
    /// sheet flag. On `.duress`, the caller is responsible for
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
        if wipeInFlight {
            return .wrong
        }
        // PZ-C7: consult the persistent lockout BEFORE running the slow
        // Argon2id verify. A blocked attempt returns immediately so an
        // attacker can't burn CPU during the backoff window either.
        let now = Date()
        let priorState = PasscodeLockoutStore.load()
        let policy = PasscodeLockoutPolicy.production
        switch policy.decision(
            attempts: priorState.attempts,
            lastFailedAt: priorState.lastFailedAt,
            now: now
        ) {
        case .permanentlyLocked:
            lastError = String(localized: "Passcode permanently locked after too many failed attempts. Reinstall the app to recover.", comment: "Error on the passcode entry screen after too many wrong attempts")
            return .permanentlyLocked
        case .blocked(let retryAt):
            lastError = String(localized: "Too many failed attempts. Try again at \(Self.formatRetry(retryAt)).", comment: "Error on the passcode entry screen after too many wrong attempts. The placeholder is a time of day such as 3:45 PM")
            return .lockedOut(retryAt: retryAt)
        case .allow:
            break
        }
        // AppPasscode.check is constant-time across .real/.duress/.neither
        // (always two Argon2id derivations + masked selection).
        let match = AppPasscode.check(entry)
        // CRITICAL anti-leak: write the new lockout state in EVERY
        // branch with the same call shape — same Keychain row, same
        // fixed-size JSON payload — so the post-verify wall-clock cost
        // is independent of which match was hit. Combined with
        // AppPasscode.check's own constant-time guarantee, this stops
        // an attacker from inferring real vs duress vs neither by
        // timing the persisted side effect.
        let nextState = PasscodeLockoutPolicy.nextState(
            after: match,
            prior: priorState,
            now: now
        )
        _ = PasscodeLockoutStore.save(nextState)
        switch match {
        case .real:
            isLocked = false
            isPasscodeSheetPresented = false
            lastError = nil
            return .unlocked
        case .duress:
            return .duress
        case .neither:
            return .wrong
        }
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
