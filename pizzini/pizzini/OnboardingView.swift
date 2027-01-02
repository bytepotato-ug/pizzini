import SwiftUI
import PizziniCryptoCore
import PizziniTor

/// First-launch flow. The user steps through: welcome → network
/// bootstrap → icon legend → notifications opt-in → **mandatory
/// lock-posture step**.
///
/// The network step is what U2 added: tor bootstrap runs concurrently
/// with the rest of onboarding (kicked off when `ChatStore.shared`
/// initialises in ContentView), and this dedicated screen explains
/// what the user is waiting for. After 90 seconds without Tor, "Continue anyway"
/// offers a way on (`OnboardingTorGate`). The "Get started" button only enables
/// once `TorController.bootstrapProgress` hits 100. Before that, the
/// user reads the explainer instead of staring at a generic
/// "Connecting…" pill.
///
/// The lock-posture step is the security gate that defends against
/// "user installs Pizzini, pairs with contacts, never sets a lock,
/// loses unlocked phone." `onComplete` is only reachable after Face
/// ID has been enabled OR an app passcode has been set — there is no
/// "skip" path. The user can still disable both later in Settings,
/// but the first-launch flow forces a deliberate decision.
///
/// `onComplete` is called with the chosen biometric setting; the host
/// then writes it to AppState and dismisses the cover.
struct OnboardingView: View {
    let onComplete: (_ enableBiometric: Bool) -> Void

    @State private var step: Step = .welcome
    @State private var unlock = Unlock.shared
    @State private var authError: String?
    @State private var authInFlight = false
    @State private var notificationsInFlight = false
    @State private var passcodeSheetPresented = false
    /// Live mirror of `TorController.bootstrapProgress`. Initialised
    /// to 0 and seeded via the `.onReceive($bootstrapProgress)` hop
    /// below — Combine delivers the current value on subscription, so
    /// the bar shows the real progress on the very first render. We
    /// don't read `TorController.shared.bootstrapProgress` directly at
    /// init time because the controller is `@MainActor`-isolated and
    /// `@State` defaults aren't.
    @State private var torProgress: Int = 0
    /// Seconds the network step has been on screen. Drives the
    /// "Continue anyway" escape (`OnboardingTorGate`).
    @State private var networkWaited: TimeInterval = 0
    /// "Transfer from my old phone" / "Restore from backup", offered on the
    /// welcome step. Either one brings the user's data over; onboarding then
    /// continues at the notifications step (lock choice follows), because the
    /// identity, contacts and sessions are already in place.
    @State private var restoreSheet: RestoreSheet?

    private enum RestoreSheet: String, Identifiable {
        case transfer, backup, link
        var id: String { rawValue }
    }

    private enum Step { case welcome, trial, network, icons, notifications, biometric }

    var body: some View {
        NavigationStack {
            StepPage {
                switch step {
                case .welcome:        welcomeStep
                case .trial:          UnlockOffer(onSkip: { step = .network })
                case .network:        networkStep
                case .icons:          iconsStep
                case .notifications:  notificationsStep
                case .biometric:      biometricStep
                }
            }
            .id(step)
            .padding(.horizontal, PizziniStyle.page)
            #if os(iOS)
            .sensoryFeedback(.selection, trigger: step)
            #endif
        }
        .interactiveDismissDisabled(true)
        // Subscribe to the controller's `@Published` projected
        // publisher so the network step animates with bootstrap
        // progress live, and the "Get started" gate flips the moment
        // tor reports 100. SwiftUI cancels the subscription when this
        // view disappears (the cover dismiss path).
        .onReceive(TorController.shared.$bootstrapProgress) { progress in
            torProgress = progress
        }
        // Trial started or bought on the offer step: straight on.
        .onChange(of: unlock.allowsFullUse) { _, allowed in
            if allowed, step == .trial { step = .network }
        }
        .fullScreenCover(item: $restoreSheet) { sheet in
            Group {
                switch sheet {
                case .transfer:
                    TransferFromOldPhoneView(
                        onFinished: { restoreSheet = nil; step = .notifications },
                        onCancel: { restoreSheet = nil },
                    )
                case .link:
                    TransferFromOldPhoneView(
                        kind: .linkedDevice,
                        onFinished: { restoreSheet = nil; step = .notifications },
                        onCancel: { restoreSheet = nil },
                    )
                case .backup:
                    RestoreFromBackupView(
                        onFinished: { restoreSheet = nil; step = .notifications },
                        onCancel: { restoreSheet = nil },
                    )
                }
            }
            .screenCaptureShielded()
        }
    }

    /// The offer comes right after the welcome, unless this Apple Account
    /// already has a running trial or the purchase.
    private var afterWelcome: Step {
        unlock.hasLoaded && unlock.allowsFullUse ? .network : .trial
    }

    private var iconsStep: some View {
        VStack(spacing: 24) {
            Image(systemName: "checkmark.seal.fill")
                .font(.system(size: 64))
                .foregroundStyle(.tint)
            Text("What the ticks mean")
                .font(PizziniStyle.heading)
                .accessibilityAddTraits(.isHeader)
                .multilineTextAlignment(.center)
            VStack(alignment: .leading, spacing: 18) {
                legendRow(.pending,   "Waiting — your phone or the relay was offline.")
                legendRow(.sent,      "Sent to the relay.")
                legendRow(.delivered, "Your contact's phone got it.")
                legendRow(.read,      "They read it. Only shows when your contact has read receipts on for you.")
                legendRow(.failed,    "Expired before reaching them. Try again.")
            }
            .padding(.top, 8)
            Button {
                step = .notifications
            } label: {
                Text("Continue")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .prominentLabelText()
            }
            .buttonStyle(.borderedProminent)
            .padding(.bottom, PizziniStyle.small)
        }
    }

    /// Permission step #1 of 2 — notifications. Shown after the icons
    /// legend so the user understands what's being unlocked before
    /// the iOS prompt fires. Two buttons (Enable / Skip) so the
    /// system alert only appears in response to a deliberate tap;
    /// the old design fired the alert automatically at first launch.
    private var notificationsStep: some View {
        VStack(spacing: PizziniStyle.section) {
            Image(systemName: "bell.badge.fill")
                .font(.system(size: 64))
                .foregroundStyle(.tint)
            Text("Get notified of new messages")
                .font(PizziniStyle.heading)
                .accessibilityAddTraits(.isHeader)
                .multilineTextAlignment(.center)
            Text("When a contact messages you while Pizzini is closed, your phone wakes you up. The notification doesn't leak any content — it only says \"New message\". Names, previews, and the message itself stay sealed until you open Pizzini.")
                .font(.body)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            // One button, "Continue", that always leads to the system prompt
            // (App Review 5.1.1(iv)): no "Skip" or "Not now" before the prompt.
            // The person declines in the system prompt itself, and the rest of
            // the app works without notifications.
            Button {
                enableNotifications()
            } label: {
                Text("Continue")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .prominentLabelText()
            }
            .buttonStyle(.borderedProminent)
            .disabled(notificationsInFlight)
            .padding(.bottom, PizziniStyle.small)
        }
    }

    private func enableNotifications() {
        notificationsInFlight = true
        Task { @MainActor in
            defer { notificationsInFlight = false }
            // The result (granted or denied) doesn't change the
            // onboarding flow — we always advance after the user
            // has answered the iOS prompt. If they deny, the rest
            // of the app works fine; they just won't get push
            // wake-ups until they enable it in iOS Settings.
            _ = await AppDelegate.shared?.requestAuthorizationAndRegister()
            step = .biometric
        }
    }

    /// One row in the legend. Icon rendered via the shared
    /// `ChatStatusGlyph` view so what the user learns here matches
    /// pixel-for-pixel what they'll see in the chat row later.
    /// 36 × 24 frame so every icon column lines up regardless of
    /// glyph width.
    private func legendRow(_ kind: ChatStatusGlyph.Kind, _ label: LocalizedStringKey) -> some View {
        HStack(alignment: .center, spacing: 16) {
            ChatStatusGlyph(kind: kind)
                .font(.title3)
                .frame(minWidth: 36, minHeight: 24)
            Text(label)
                .font(.subheadline)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        // Merge the glyph's own accessibility label and the descriptive
        // text into a single VoiceOver element so the row reads once
        // ("<status>, <explanation>") instead of announcing the glyph
        // label and the legend text as two separate stops.
        .accessibilityElement(children: .combine)
    }

    /// Logo, title and the four promises of the first onboarding screen.
    private var welcomeHeader: some View {
        VStack(spacing: PizziniStyle.section) {
            // Real app logo. Beats an SF Symbol lock here — the
            // welcome screen is the user's first paint of the
            // brand, and recognising the icon they just tapped on
            // the home screen reduces "did I open the right app?"
            // friction.
            Image("AppLogo")
                .resizable()
                .interpolation(.high)
                .aspectRatio(contentMode: .fit)
                .frame(width: 88, height: 88)
                .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
                .shadow(color: .black.opacity(0.15), radius: 8, x: 0, y: 4)
                .accessibilityLabel("Pizzini logo")
            Text("Welcome to Pizzini")
                .font(PizziniStyle.heading)
                .accessibilityAddTraits(.isHeader)
                .multilineTextAlignment(.center)
            VStack(alignment: .leading, spacing: 12) {
                bullet("End-to-end encrypted by libsignal, Signal's protocol, with post-quantum keys (ML-KEM-1024, SPQR). On top, Pizzini protects your identity with post-quantum signatures (ML-DSA-65).")
                bullet("No phone numbers. Pair with QR codes in person.")
                bullet("No telemetry, no analytics, no ads, no crash reporting.")
                bullet("Designed for high-risk use. Lockdown Mode-friendly.")
            }
            .font(.body)
            .padding(.top, 8)
        }
    }

    private var welcomeStep: some View {
        VStack(spacing: PizziniStyle.section) {
            welcomeHeader
            #if os(macOS)
            macWelcomeButtons
            #else
            Button {
                step = afterWelcome
            } label: {
                Text("Continue")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .prominentLabelText()
            }
            .buttonStyle(.borderedProminent)
            VStack(spacing: 4) {
                Button {
                    restoreSheet = .transfer
                } label: {
                    Text(verbatim: String(localized: "Transfer from my old phone", comment: "Button on the first onboarding screen that moves Pizzini over from an old phone"))
                        .frame(maxWidth: .infinity)
                        .frame(minHeight: PizziniStyle.target)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Button {
                    restoreSheet = .link
                } label: {
                    Text(verbatim: String(localized: "Link to my iPhone", comment: "Button on the first onboarding screen that links this device to the user's existing Pizzini account as an additional device"))
                        .frame(maxWidth: .infinity)
                        .frame(minHeight: PizziniStyle.target)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Button {
                    restoreSheet = .backup
                } label: {
                    Text(verbatim: String(localized: "Restore from backup", comment: "Button on the first onboarding screen that restores an encrypted backup file"))
                        .frame(maxWidth: .infinity)
                        .frame(minHeight: PizziniStyle.target)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .modifier(WelcomeActionStyle())
            .padding(.bottom, PizziniStyle.small)
            #endif
        }
    }

    #if os(macOS)
    /// On a Mac the main path is linking to the user's iPhone: this Mac
    /// shows a code, the iPhone scans it (docs/MAC.md). Starting a separate
    /// account here still works but is the quiet option.
    private var macWelcomeButtons: some View {
        VStack(spacing: 10) {
            Button {
                restoreSheet = .link
            } label: {
                Text(verbatim: String(localized: "Link to my iPhone", comment: "Button on the first onboarding screen that links this device to the user's existing Pizzini account as an additional device"))
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .prominentLabelText()
            }
            .buttonStyle(.borderedProminent)
            Text(verbatim: String(localized: "Open Pizzini on your iPhone, go to Settings, Linked devices, and scan the code this Mac shows.", comment: "Explanation under the Link to my iPhone button on the Mac onboarding screen"))
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            DisclosureGroup {
                VStack(spacing: 4) {
                    Button {
                        step = afterWelcome
                    } label: {
                        Text(verbatim: String(localized: "Use this Mac on its own", comment: "Button on the Mac onboarding screen that starts a separate Pizzini account on this Mac, without an iPhone"))
                            .frame(maxWidth: .infinity)
                            .frame(minHeight: PizziniStyle.target)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Button {
                        restoreSheet = .transfer
                    } label: {
                        Text(verbatim: String(localized: "Transfer from my old phone", comment: "Button on the first onboarding screen that moves Pizzini over from an old phone"))
                            .frame(maxWidth: .infinity)
                            .frame(minHeight: PizziniStyle.target)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Button {
                        restoreSheet = .backup
                    } label: {
                        Text(verbatim: String(localized: "Restore from backup", comment: "Button on the first onboarding screen that restores an encrypted backup file"))
                            .frame(maxWidth: .infinity)
                            .frame(minHeight: PizziniStyle.target)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .buttonStyle(.bordered)
                .padding(.top, 6)
            } label: {
                Text(verbatim: String(localized: "Other ways to start", comment: "Label of the collapsed list of secondary options on the Mac onboarding screen"))
            }
        }
        .padding(.bottom, 24)
    }
    #endif

    /// U2 step. Tor bootstrap runs concurrently with the rest of
    /// onboarding (it kicks off the moment `ChatStore.shared`
    /// initialises in `ContentView` — well before this step
    /// renders), so by the time the user arrives here, progress is
    /// usually already in flight or done. The bar mirrors
    /// `TorController.bootstrapProgress` (0–100) and the
    /// "Get started" button only becomes tappable once it reaches
    /// 100; otherwise the user is reading the explainer instead of
    /// staring at a blank "Connecting…" pill.
    ///
    /// The jurisdiction list in the explainer is generated from the
    /// bundled `RelayRegistry.trusted` — never hard-coded — so adding
    /// or removing a relay updates onboarding copy in the same
    /// release. See `onboardingExplainerText(jurisdictions:)`.
    private var networkStep: some View {
        let isReady = OnboardingTorGate.isReady(progress: torProgress)
        let canContinueAnyway = OnboardingTorGate.continueAnywayAvailable(waited: networkWaited, progress: torProgress)
        return VStack(spacing: PizziniStyle.section) {
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 64))
                .foregroundStyle(.tint)
            Text("Setting up the network")
                .font(PizziniStyle.heading)
                .accessibilityAddTraits(.isHeader)
                .multilineTextAlignment(.center)
            Text(onboardingExplainerText(jurisdictions: currentTrustedJurisdictions()))
                .font(.body)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            // Progress bar wired to TorController. The numeric percent
            // is shown below the bar so a stalled bootstrap is visible
            // (the bar alone is easy to dismiss as a UI animation).
            VStack(spacing: 8) {
                ProgressView(value: Double(torProgress), total: 100)
                    .progressViewStyle(.linear)
                    .tint(.green)
                Text(isReady ? "Ready." : "Connecting. \(torProgress)%")
                    .font(.footnote.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            .padding(.top, 8)
            if canContinueAnyway {
                Text("This is taking longer than usual. Pizzini keeps connecting in the background.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            Button {
                step = .icons
            } label: {
                Text("Get started")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .prominentLabelText()
            }
            .buttonStyle(.borderedProminent)
            .disabled(!isReady)
            .padding(.bottom, canContinueAnyway ? 0 : PizziniStyle.small)
            if canContinueAnyway {
                // The way out on a network that blocks Tor (App Review 2.1:
                // no waiting screen without an exit). Same path as "Get
                // started"; the app keeps connecting in the background and
                // the chat list shows the connection status.
                Button {
                    step = .icons
                } label: {
                    Text("Continue anyway")
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding()
                }
                .buttonStyle(.bordered)
                .padding(.bottom, PizziniStyle.small)
            }
        }
        .task {
            // Count the time on this step. Stops once the escape is open
            // or the step is left (the task is cancelled with the view).
            let start = Date()
            while !Task.isCancelled {
                networkWaited = Date().timeIntervalSince(start)
                if networkWaited >= OnboardingTorGate.continueAnywayDelay { break }
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    private var biometricStep: some View {
        VStack(spacing: PizziniStyle.section) {
            Image(systemName: Biometry.symbol)
                .font(.system(size: 72))
                .foregroundStyle(.tint)
            Text("Lock Pizzini")
                .font(PizziniStyle.heading)
                .accessibilityAddTraits(.isHeader)
                .multilineTextAlignment(.center)
            Text(Biometry.named(String(localized: "Anyone with your unlocked phone can read every message in Pizzini unless you add a second lock. Choose Face ID (recommended — fast, biometric-gated) or set an app passcode you'll type to unlock.")))
                .font(.body)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            if let authError {
                Text(authError)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
            }
            VStack(spacing: 12) {
                Button {
                    enableBiometric()
                } label: {
                    Label(Biometry.named(String(localized: "Enable Face ID")), systemImage: Biometry.symbol)
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding()
                        .prominentLabelText()
                }
                .buttonStyle(.borderedProminent)
                .disabled(authInFlight)
                Button {
                    passcodeSheetPresented = true
                } label: {
                    Label("Use app passcode instead", systemImage: "lock.fill")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                }
                .buttonStyle(.bordered)
                .disabled(authInFlight)
            }
            .padding(.bottom, PizziniStyle.small)
        }
        .sheet(isPresented: $passcodeSheetPresented) {
            PasscodeSetupView(
                mode: .real,
                onSaved: {
                    passcodeSheetPresented = false
                    // Passcode is set; biometric stays OFF (the user
                    // explicitly chose passcode-only). LockManager's
                    // `isLockGateActive` now returns true via the
                    // `isPasscodeSet` path so the user is gated on
                    // every cold launch.
                    onComplete(false)
                },
                onCancel: {
                    passcodeSheetPresented = false
                },
            )
        }
    }

    private func enableBiometric() {
        authError = nil
        authInFlight = true
        Task { @MainActor in
            defer { authInFlight = false }
            // Use the same LockManager auth path so we exercise the exact
            // code that will run in production. If the round-trip succeeds,
            // we know the user can actually unlock the app — no risk of
            // shipping them out of onboarding into a locked-out state.
            do {
                try await LockManager.shared.authenticate(reason: Biometry.named(String(localized: "Confirm Face ID for Pizzini", comment: "Reason line in the system Face ID prompt during onboarding")))
                onComplete(true)
            } catch LockManager.AuthError.cancelled {
                // User dismissed the system prompt — stay on this step
                // so they can re-tap "Enable Face ID" or "Skip".
            } catch LockManager.AuthError.unavailable(let msg) {
                authError = msg
            } catch LockManager.AuthError.failed(let msg) {
                authError = msg
            } catch {
                authError = String(describing: error)
            }
        }
    }

    private func bullet(_ text: LocalizedStringKey) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "checkmark.circle.fill")
                .foregroundStyle(.primary)
                .font(.body)
                .accessibilityHidden(true)
            Text(text)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// When the network step of onboarding lets the person on. "Get started"
/// needs Tor at 100 percent; if that does not happen within
/// `continueAnywayDelay` (a network that blocks Tor, a reviewer behind
/// one), "Continue anyway" appears. Pure functions so a test pins the rule.
enum OnboardingTorGate {
    static let continueAnywayDelay: TimeInterval = 90

    static func isReady(progress: Int) -> Bool { progress >= 100 }

    static func continueAnywayAvailable(waited: TimeInterval, progress: Int) -> Bool {
        !isReady(progress: progress) && waited >= continueAnywayDelay
    }
}

/// Returns the jurisdictions for the production relays bundled in
/// `RelayRegistry.trusted`, in the order they appear in the registry.
///
/// Labels in the registry are shaped as `"Relay <country>"` (e.g.
/// `"Relay Germany"`); this helper strips the `"Relay "` prefix so
/// onboarding copy reads as a country list rather than a list of
/// relay-product names. If a future label drops the prefix the full
/// label is used unchanged, so the function is forgiving — but the
/// expected shape is documented in `RelayRegistry.swift`.
func currentTrustedJurisdictions() -> [String] {
    // Several relays may share a country ("Relay Germany 1", "... 2"):
    // name each country once, in registry order.
    var seen = Set<String>()
    var result: [String] = []
    for descriptor in RelayRegistry.trusted {
        let name = relayLabelParts(descriptor.label).map { localizedJurisdictionName($0.country) } ?? descriptor.displayLabel
        if seen.insert(name).inserted { result.append(name) }
    }
    return result
}

/// Generate the onboarding explainer copy from the live list of
/// jurisdictions. Pure function (no globals, no side-effects) so it
/// can be unit-tested in isolation — `OnboardingExplainerTests` pins
/// the contract.
///
/// Shape per arity:
///   - 0 jurisdictions: a degenerate fallback that omits the country
///     list. Pizzini's fleet always ships with ≥1, so this path is
///     defence against a future refactor accidentally returning an
///     empty list — not a real user-visible state.
///   - 1: `"Setting up a private network connection through Germany. About 30 seconds."`
///   - 2: `"Setting up a private network connection through Germany and Norway. About 30 seconds."`
///   - 3+: Oxford-comma list `"Germany, Norway, and USA"`. The
///     formatter handles the comma + "and" placement so additional
///     jurisdictions slot in without a copy edit.
///
/// "About 30 seconds" is intentionally hedged — bootstrap on a warm
/// cache lands in <5 s, a cold cellular start can take 60 s. 30 is a
/// useful order-of-magnitude anchor that won't make the average user
/// feel betrayed in either direction.
func onboardingExplainerText(jurisdictions: [String]) -> String {
    if jurisdictions.isEmpty {
        return String(localized: "Setting up a private network connection. About 30 seconds.", comment: "Explanation on the onboarding network setup screen, used when no country is known")
    }
    let formatter = ListFormatter()
    // English keeps the pinned Oxford-comma form; other languages use
    // their own list conventions.
    let language = Bundle.main.preferredLocalizations.first ?? "en"
    formatter.locale = language == "en" ? Locale(identifier: "en_US_POSIX") : Locale(identifier: language)
    let list = formatter.string(from: jurisdictions) ?? jurisdictions.joined(separator: ", ")
    return String(localized: "Setting up a private network connection through \(list). About 30 seconds.", comment: "Explanation on the onboarding network setup screen. The placeholder is a list of countries such as Germany, Norway, and USA")
}

private struct WelcomeActionStyle: ViewModifier {
    func body(content: Content) -> some View {
        if #available(iOS 26, macOS 26, *) {
            content.buttonStyle(.glass)
        } else {
            content.buttonStyle(.bordered)
        }
    }
}
