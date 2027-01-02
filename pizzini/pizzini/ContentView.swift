//
//  ContentView.swift
//  pizzini
//
//  Created by username on 08.05.26.
//

import SwiftUI
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif
import PizziniCryptoCore

/// SwiftUI bridge for the model-layer `AppearanceMode`. Kept on this
/// side of the import boundary so `Models.swift` stays Foundation-only
/// (it has no SwiftUI dependency today and we'd rather not introduce
/// one for a single mapping).
extension AppearanceMode {
    var preferredColorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}

struct ContentView: View {
    /// Tabs in the floating bottom bar. `TabKind` rather than `Tab` to
    /// avoid colliding with SwiftUI's `Tab` view in iOS 26's typed
    /// `TabView` initialiser. Stable raw cases keep a future
    /// `@SceneStorage` tab-restoration value sound across app updates.
    /// Order matches on-screen left-to-right.
    enum TabKind: Hashable {
        case chats
        case profile
        case settings
    }

    @State private var store = ChatStore.shared
    @State private var lockManager = LockManager.shared
    @State private var captureMonitor = ScreenCaptureMonitor.shared
    @State private var integrity = DeviceIntegrityMonitor.shared
    @State private var retentionAdvisory = NotificationRetentionAdvisoryState.shared
    @State private var unlock = Unlock.shared
    @State private var selectedTab: TabKind = .chats
    @State private var doubtChecking = false
    /// Backup reminder (Settings, Backup and transfer). Hidden for the rest of
    /// this launch after "Later"; it comes back when the app starts again.
    private let backupManager = BackupManager.shared
    @State private var backupReminderHidden = false
    @State private var showScanner = false
    /// What the in-flight "Add contact" alert is keyed on: the
    /// validated card AND the source path it arrived on (QR scan vs
    /// clipboard paste). Source matters because `ChatStore.addContact`
    /// records it on the contact row, and the chat surface shows a
    /// stronger "needs SAS verification" affordance for `.pastedText`
    /// (the user couldn't physically see the QR, so the safety-number
    /// check is more load-bearing). Previously the source was
    /// hardcoded to `.qrScan` regardless of how the card arrived —
    /// a paste from a hostile clipboard would have presented as
    /// trusted-on-first-sight. Fixed.
    @State private var pendingCard: PendingContact?
    @State private var pendingName: String = ""

    private struct PendingContact: Equatable {
        let card: ContactCard
        let source: ContactSource
    }
    /// FAQ deep-link target for the integrity banner's (i) button. Nil
    /// means no sheet; setting it presents the FAQ at that section.
    @State private var integrityFAQ: FAQSection?

    var body: some View {
        // The body deliberately does NOT depend on `Environment(\.scenePhase)`
        // — see LockManager's header doc for why. Privacy shielding and
        // the lock overlay are driven exclusively by `lockManager.isShielded`
        // / `lockManager.isLocked`, which are mutated by the four
        // `.onReceive` hooks below at exactly the right lifecycle points.
        // Animations are intentionally absent: a fade would let chat
        // content peek through during the transition.
        ZStack {
            Group {
                if store.dataNewerThanApp {
                    dataNewerThanAppState
                } else if let err = store.initError {
                    errorState(err)
                } else if store.awaitingStorage {
                    // The store is waiting for the device to let the app read its protected data: neither the
                    // chat surface nor onboarding may show over an empty graph.
                    ProgressView()
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    #if os(macOS)
                    macSurface
                    #else
                    tabSurface
                    #endif
                }
            }

            // Lock overlay covers the chat UI when the app is locked. By
            // the time `isLocked` flips to true on a foreground transition,
            // `isShielded` is also still true (cleared only after this),
            // so any frame in between renders the shield, not the chat.
            // A transfer that ended without an answer, found again after a relaunch:
            // this phone is offline until the user says where the identity is.
            if store.transferInDoubt, store.transferInDoubtFromLaunch, let role = store.transferDoubtRole {
                TransferInDoubtView(
                    role: role == .oldPhone ? .oldPhone : .newPhone,
                    checking: doubtChecking,
                    onCheckAgain: (role == .oldPhone && TransferResumeStore.load() != nil) ? {
                        guard let m = TransferResumeStore.load() else { return }
                        doubtChecking = true
                        Task {
                            let ok = await TransferSendFlow.askNewPhone(payload: m.payload, hash: m.snapshotHash)
                            doubtChecking = false
                            if ok { store.duressWipe(); BackupManager.shared.reload() }
                        }
                    } : nil,
                    onErase: {
                        Task {
                            await store.duressWipeAsync()
                            BackupManager.shared.reload()
                        }
                    },
                    onResolved: {
                        if role == .oldPhone { store.resumeAfterFailedTransfer() } else { store.releaseRelays(.inDoubt) }
                    },
                )
                .background(Color(.systemBackground))
            }

            if lockManager.isLocked {
                LockOverlayView(lockManager: lockManager, store: store)
            }

            // Privacy shield. Set on `willDeactivate` so it's already in
            // place by the time iOS captures the multitasking snapshot;
            // cleared on `didActivate` after the lock decision has run.
            if lockManager.isShielded {
                PrivacyShieldView()
            }
        }
        // Override the system light/dark setting when the user pinned
        // an explicit appearance in Settings → Appearance. `.system`
        // resolves to `nil`, which lets SwiftUI follow `UITraitCollection`
        // exactly as before.
        .preferredColorScheme(store.state.appearanceMode.preferredColorScheme)
        // App-wide screenshot mask is applied at the window-CALayer
        // level by `WindowSecureMask` — installed once from
        // `AppDelegate.application(_:didFinishLaunchingWithOptions:)`
        // and propagating to every surface presented in the same
        // window (the contacts UI, sheets, full-screen covers, the
        // lock overlay). The view hierarchy is left untouched, which
        // is why Form / `.insetGrouped` List backgrounds extend
        // through the safe areas correctly. Sheets and covers do NOT
        // need a per-presentation modifier — they share the window.
        .onReceive(NotificationCenter.default.publisher(for: AppLifecycle.willDeactivate)) { _ in
            lockManager.handleWillDeactivate()
        }
        .onReceive(NotificationCenter.default.publisher(for: AppLifecycle.didEnterBackground)) { _ in
            lockManager.handleDidEnterBackground()
            #if os(iOS)
            // Close the relay socket cleanly. Apple's networking layer
            // doesn't keep TCP alive across iOS suspension; if we
            // leave the connection open, the queued `.failed` callback
            // surfaces only on the *next* foreground and produces a
            // red→green→red flap. Closing here, reconnecting on
            // foreground, eliminates the race.
            store.disconnectForBackground()
            // Secondary wake-up: ask iOS to fire BGAppRefreshTask
            // some time in the next hour-or-so. APNs is the primary
            // path; this catches the cases where push is throttled,
            // silenced (low-power mode), or never delivered (force-
            // quit). The submit is unconditional — iOS rate-limits
            // for us, and a second submit while one is in flight is
            // gated inside `BackgroundRefresh.submit` via the
            // scheduler's own dedup.
            BackgroundRefresh.submit()
            #endif
            // macOS: nothing to tear down. The Mac has no suspension to
            // outlive and no BGTaskScheduler; the relay connection stays
            // up while the app runs, and the NSE plus APNs cover the time
            // it does not (docs/MAC.md).
        }
        .onReceive(NotificationCenter.default.publisher(for: AppLifecycle.willEnterForeground)) { _ in
            lockManager.handleWillEnterForeground()
            #if os(iOS)
            store.reconnectAfterBackground()
            #else
            // The relay socket was never closed; only the badge needs
            // reconciling (`reconnectAfterBackground` would tear a healthy
            // connection down).
            store.refreshAppBadge()
            #endif
        }
        .onReceive(NotificationCenter.default.publisher(for: AppLifecycle.didActivate)) { _ in
            lockManager.handleDidActivate()
            // Write again what a failed write left only in memory.
            store.retryFailedWritesIfNeeded()
            // PZ-M13: the device is necessarily unlocked when a scene
            // activates (cold launch or resume), so the Keychain is
            // accessible — finish any duress wipe whose key erase could
            // not be confirmed earlier. No-op unless the flag is set.
            store.retryIncompleteDuressWipeIfNeeded()
            // F-PUSH-03: the generic "New message" banners are spent
            // the moment the user is in the app — clear them here so
            // the OS notification store never accumulates an arrival-
            // time history between app opens. Deliberately on
            // didActivate (user is actually looking at the app), NOT
            // in reconnectAfterBackground: that method also runs
            // headlessly from BGAppRefreshTask, where the user hasn't
            // seen the banners yet and they must stay up.
            NotificationHygiene.clearDelivered()
            // The trial may have ended or a purchase been refunded meanwhile.
            Task { await Unlock.shared.refresh() }
        }
        .task { await Unlock.shared.start() }
        .sheet(isPresented: $unlock.isPresented) { UnlockSheet() }
        .modifier(OnboardingPresenter(
            isPresented: Binding(
                get: { !store.state.onboardingCompleted && store.initError == nil && !store.awaitingStorage && !store.transferInDoubtFromLaunch },
                set: { _ in }
            ),
            onFinish: { enableBiometric in
                store.completeOnboarding(enableBiometric: enableBiometric)
            }
        ))
        #if os(iOS)
        .sheet(isPresented: $showScanner) {
            QRScannerView(
                onScanned: { value in
                    showScanner = false
                    // QR path: run through the same evaluator paste
                    // uses, so self / blocked / duplicate are caught
                    // consistently. Malformed-QR feedback isn't
                    // surfaced here — the scanner shows its own
                    // "couldn't read" UI before this even fires.
                    // A pairing code (PROTOCOL 11.10, "Re-pairing") of a contact we already have.
                    if RepairCode.parse(value) != nil {
                        store.pairAgain(withCode: value)
                        return
                    }
                    if case .ready(let card) = store.evaluatePastedContact(value) {
                        promptForName(card: card, source: .qrScan)
                    }
                },
                onCancel: { showScanner = false }
            )
        }
        #endif
        .alert(
            "Add contact",
            isPresented: Binding(
                get: { pendingCard != nil },
                set: { isPresented in
                    if !isPresented { resetPending() }
                }
            ),
            presenting: pendingCard
        ) { pending in
            TextField("name (e.g. Alice)", text: $pendingName)
                .hardenedTextInput(autocap: .words)
            Button("Cancel", role: .cancel) { resetPending() }
            Button("Add") {
                store.addContact(
                    card: pending.card,
                    displayName: pendingName,
                    source: pending.source,
                )
                resetPending()
            }
        } message: { pending in
            // Verification copy depends on how the card arrived:
            //   • `.qrScan`     — the user physically saw the QR; the
            //                     SAS check is a confirmation step.
            //   • `.pastedText` — the user can't vouch for the
            //                     clipboard content; the SAS check
            //                     is load-bearing (could be a card
            //                     from a man-in-the-middle).
            switch pending.source {
            case .qrScan:
                Text("Fingerprint \(pending.card.fingerprintShort)\nVerify it matches the QR you scanned in person.")
            case .pastedText:
                Text("Fingerprint \(pending.card.fingerprintShort)\nPasted cards aren't physically verified — confirm this fingerprint with your contact over a trusted channel before sending anything sensitive.")
            case .unknown:
                // Migrated rows from earlier schemas; in practice the
                // alert never opens for them because they're already
                // saved contacts, but the switch must cover the case.
                Text("Fingerprint \(pending.card.fingerprintShort)")
            }
        }
        .sheet(item: $integrityFAQ) { anchor in
            FAQView(initialSection: anchor) { integrityFAQ = nil }
        }
    }

    /// iOS 26 floating-pill `TabView`. Each tab is its own
    /// `NavigationStack` so pushed surfaces (ChatView, SettingsView's
    /// sub-pages) live inside the tab, and tapping the same tab again
    /// pops to root — the iOS convention. The global banners
    /// (keychain failure, integrity, screenshot degraded) live on the
    /// TabView container via `.safeAreaInset(.top)` so they show
    /// regardless of which tab is active. The floating pill at the
    /// bottom doesn't clip them.
    #if os(iOS)
    private var tabSurface: some View {
        TabView(selection: $selectedTab) {
            Tab("Chats", systemImage: "bubble.left.and.bubble.right.fill", value: TabKind.chats) {
                NavigationStack {
                    ContactsListView(
                        store: store,
                        showScanner: $showScanner,
                        onPasteContact: { card in
                            promptForName(card: card, source: .pastedText)
                        },
                        onRevealMyQR: { selectedTab = .profile }
                    )
                }
            }
            Tab("Profile", systemImage: "person.crop.circle", value: TabKind.profile) {
                NavigationStack {
                    ProfileView(card: store.myCard)
                }
            }
            Tab("Settings", systemImage: "gearshape", value: TabKind.settings) {
                NavigationStack {
                    SettingsView(store: store)
                }
                .screenCaptureShielded()
            }
        }
        // F-602 + integrity + screenshot-degraded banners. Hoisted to
        // the TabView so they're visible in every tab — previously they
        // sat above ContactsListView only, which meant a user reading
        // Settings or their QR wouldn't see a fresh "Storage
        // unavailable" warning.
        //
        // The relay connection state used to sit here too as a full-
        // width "Connecting…" strip. It overlapped pushed-view nav
        // bars (back arrow + Save buttons in Settings sub-pages
        // disappeared behind it) and felt loud for what's usually a
        // 2–5s transient state on cold launch. The compact equivalent
        // is now a single toolbar item inside ContactsListView's nav
        // bar — invisible at `.connected`, a small spinner during
        // connect, a tappable red badge on `.failed`. The other tabs
        // get no indicator; Settings → Trusted relays is the canonical
        // detail surface.
        .safeAreaInset(edge: .top, spacing: 0) {
            bannerStack
        }
    }
    #endif

    #if os(macOS)
    /// The Mac main window: contacts and groups in the sidebar, the chat in
    /// the detail column (docs/MAC.md, "Layout"). The sidebar is the same
    /// `ContactsListView` the iPhone shows; because it sits directly in a
    /// `NavigationSplitView` column (no `NavigationStack` around it), its
    /// `NavigationLink`s open the chat in the detail column. Settings live in
    /// their own window (the `Settings` scene), "My code" in a sheet.
    @State private var showMyCode = false
    @Environment(\.openSettings) private var openSettings

    private var macSurface: some View {
        NavigationSplitView {
            ContactsListView(
                store: store,
                showScanner: $showScanner,
                onPasteContact: { card in
                    promptForName(card: card, source: .pastedText)
                },
                onRevealMyQR: { showMyCode = true }
            )
            .navigationSplitViewColumnWidth(min: 270, ideal: 320, max: 460)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                HStack(spacing: 8) {
                    Button {
                        showMyCode = true
                    } label: {
                        Label(String(localized: "My code", comment: "Button at the bottom of the Mac sidebar that shows the user's own QR code and contact link"), systemImage: "qrcode")
                    }
                    Spacer(minLength: 0)
                    Button {
                        openSettings()
                    } label: {
                        Label(String(localized: "Settings", comment: "Button at the bottom of the Mac sidebar that opens the settings window"), systemImage: "gearshape")
                    }
                    .labelStyle(.iconOnly)
                    .help(String(localized: "Settings", comment: "Button at the bottom of the Mac sidebar that opens the settings window"))
                }
                .buttonStyle(.borderless)
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(.bar)
            }
        } detail: {
            MacDetailPlaceholder()
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            bannerStack
        }
        .sheet(isPresented: $showMyCode) {
            NavigationStack {
                ProfileView(card: store.myCard)
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) {
                            Button(String(localized: "Done", comment: "Button that closes a sheet on the Mac")) { showMyCode = false }
                        }
                    }
            }
            .frame(minWidth: 480, minHeight: 640)
            .screenCaptureShielded()
        }
    }
    #endif

    /// The global banners, shared by the iOS tab surface and the Mac split view.
    private var bannerStack: some View {
            VStack(spacing: 0) {
                // Tor restart CTA outranks every other banner — the
                // user can't send a single message until they tap it.
                if store.torRequiresAppRestart {
                    torRestartBanner
                }
                if store.keychainWriteFailing {
                    keychainFailureBanner
                }
                if store.storageWriteFailing {
                    storageFailureBanner
                }
                UnlockBanner()
                if integrity.isCompromised {
                    integrityBanner
                }
                if !store.shouldMaskAppContents {
                    screenshotDegradedBanner
                }
                if retentionAdvisory.shouldShow {
                    osNotificationAdvisoryBanner
                }
                if backupManager.reminderDue(), !backupReminderHidden {
                    backupReminderBanner
                }
                // Captive-portal probe verdict. Fires only after a
                // genuine stall (Tor bootstrap <50% for >30 s) — the
                // banner replaces the otherwise-opaque "Connecting…"
                // pill with an actionable instruction, so it stays
                // below the other persistent warnings but above the
                // tabbed content.
                if let verdict = store.captivePortalVerdict,
                   let copy = captivePortalCopy(for: verdict) {
                    captivePortalBanner(copy: copy)
                }
            }
    }

    private func promptForName(card: ContactCard, source: ContactSource) {
        pendingName = ""
        pendingCard = PendingContact(card: card, source: source)
    }

    private func resetPending() {
        pendingCard = nil
        pendingName = ""
    }

    /// The saved data belongs to a newer Pizzini than the installed one
    /// (a downgrade). Nothing is deleted; the only way forward is the
    /// current version.
    private var dataNewerThanAppState: some View {
        VStack(spacing: 12) {
            Image(systemName: "arrow.down.app")
                .font(.largeTitle)
                .foregroundStyle(.orange)
            Text(verbatim: String(localized: "Update Pizzini", comment: "Headline of the screen shown when the saved data was written by a newer version of Pizzini than the one installed"))
                .font(.headline)
            Text(ChatStore.dataNewerThanAppText)
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal)
            Text(verbatim: String(localized: "Your messages and keys have not been touched.", comment: "Reassurance on the screen shown when the saved data was written by a newer version of Pizzini than the one installed"))
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityElement(children: .combine)
    }

    private func errorState(_ msg: String) -> some View {
        VStack(spacing: 12) {
            Image(systemName: "exclamationmark.triangle")
                .font(.largeTitle)
                .foregroundStyle(.red)
            Text("Pizzini couldn't start")
                .font(.headline)
            Text(msg)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    /// Persistent banner shown when `DeviceIntegrityMonitor` flagged
    /// the device as compromised (jailbroken, suspicious dylib loaded,
    /// or — in release builds — a debugger attached). Plain-language
    /// copy names the consequence ("our protections are weakened")
    /// rather than the technical signal; (i) deep-links into the FAQ
    /// for the user who wants to know what was actually detected.
    private var integrityBanner: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.shield.fill")
                .foregroundStyle(.white)
                .imageScale(.large)
            VStack(alignment: .leading, spacing: 2) {
                Text(integrityHeadline)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
                Text("Pizzini's screen-capture defences are best-effort on a compromised device. The encryption itself is unaffected.")
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.95))
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            Button {
                integrityFAQ = .deviceIntegrity
            } label: {
                Image(systemName: "info.circle.fill")
                    .foregroundStyle(.white)
                    .imageScale(.large)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("More info on this warning")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange)
    }

    /// First-line headline for the integrity banner — names the most
    /// load-bearing detected condition. Order: jailbreak > dylib >
    /// debugger (debugger only surfaces in release per the monitor).
    ///
    /// The checks behind these flags are best-effort and easily evaded
    /// (see `DeviceIntegrity.swift`'s header), so the headline reports
    /// *indicators*, not a device verdict — it must never claim more
    /// certainty than the detection can support. There is deliberately
    /// no "device looks clean" counterpart: the absence of this banner
    /// is not an affirmation, because a competent adversary produces no
    /// indicators at all.
    private var integrityHeadline: String {
        if integrity.isJailbroken {
            return String(localized: "Possible jailbreak indicators detected", comment: "Headline of the red warning banner when jailbreak indicators were found")
        }
        if integrity.hasSuspiciousDylib {
            return String(localized: "A debugging or hook framework may be loaded", comment: "Headline of the red warning banner when a hooking framework was found")
        }
        if integrity.isDebuggerAttached {
            return String(localized: "A debugger appears to be attached to Pizzini", comment: "Headline of the red warning banner when a debugger is attached")
        }
        return String(localized: "Device integrity warning", comment: "Generic headline of the red device integrity warning banner")
    }

    /// Persistent banner shown when the screenshot-mask self-test
    /// failed on this iOS major version. `WindowSecureMask` silently
    /// no-ops in that state; without this banner the user could
    /// reasonably believe protection is in place when it isn't.
    /// Deep-links into the `screenCapture` FAQ section.
    private var screenshotDegradedBanner: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "camera.viewfinder")
                .foregroundStyle(.white)
                .imageScale(.large)
            VStack(alignment: .leading, spacing: 2) {
                Text("Screenshot protection degraded")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
                Text("This iOS version no longer hides Pizzini's content in screenshots or mirroring. Encryption is unaffected; treat the screen itself as visible.")
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.95))
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            Button {
                integrityFAQ = .screenCapture
            } label: {
                Image(systemName: "info.circle.fill")
                    .foregroundStyle(.white)
                    .imageScale(.large)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("More info on screenshot protection")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange)
    }

    /// Advisory shown while the device runs an iOS build that predates
    /// Apple's CVE-2026-28950 fix (notifications "marked for deletion"
    /// retained on-device — the store forensic tools read). Pizzini's
    /// own hygiene can't delete what the OS already failed to delete,
    /// so the fix is the user's iOS update; dismissible per OS build
    /// because the user may not be able to update immediately. (i)
    /// deep-links the notifications FAQ, which explains the residue in
    /// plain language.
    private var backupReminderBanner: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "externaldrive.badge.exclamationmark")
                .foregroundStyle(.white)
                .imageScale(.large)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: String(localized: "Time for a backup", comment: "Headline of the banner that reminds the user to make an encrypted backup"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
                Text(verbatim: String(localized: "Your newest backup is older than the interval you chose. Messages after it would be lost in a restore.", comment: "Text of the backup reminder banner"))
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.95))
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            Button {
                selectedTab = .settings
            } label: {
                Text(verbatim: String(localized: "Open Settings", comment: "Button on the backup reminder banner that opens Settings"))
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white)
            }
            .buttonStyle(.plain)
            Button {
                backupReminderHidden = true
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .foregroundStyle(.white)
                    .imageScale(.large)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(Text(verbatim: String(localized: "Remind me later", comment: "VoiceOver label of the button that hides the backup reminder banner until the next launch")))
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Color.blue)
    }

    private var osNotificationAdvisoryBanner: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "bell.badge.slash.fill")
                .foregroundStyle(.white)
                .imageScale(.large)
            VStack(alignment: .leading, spacing: 2) {
                Text("iOS update recommended")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
                Text("This iOS version can keep notifications on the device after they're deleted. Pizzini's carry no message content, but their timestamps may linger until you update iOS.")
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.95))
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            Button {
                integrityFAQ = .pushNotifications
            } label: {
                Image(systemName: "info.circle.fill")
                    .foregroundStyle(.white)
                    .imageScale(.large)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("More info on this warning")
            Button {
                retentionAdvisory.dismiss()
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .foregroundStyle(.white)
                    .imageScale(.large)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Dismiss this warning")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange)
    }

    /// Non-dismissable banner shown when the embedded tor daemon
    /// has exited mid-process. tor_run_main() is single-shot, so
    /// there's no in-process recovery; the only path to a working
    /// connection is a fresh process. The Restart button calls
    /// `exit(0)` — iOS treats user-initiated termination as
    /// equivalent to a force-quit and immediately relaunches when
    /// the user taps the app icon next. The action is documented in
    /// the user's prompt as the intended recovery for this state.
    private var torRestartBanner: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "arrow.clockwise.circle.fill")
                .foregroundStyle(.white)
                .imageScale(.large)
            VStack(alignment: .leading, spacing: 2) {
                Text("Pizzini needs to restart")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
                Text("Pizzini's network layer stopped. Restart the app to reconnect.")
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.95))
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            Button {
                exit(0)
            } label: {
                Text("Restart")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.red)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(
                        Capsule().fill(Color.white)
                    )
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Restart Pizzini")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.red)
    }

    /// Banner copy for each non-`.none` captive-portal verdict.
    /// Returns `nil` for `.none` so the banner stays hidden when the
    /// network is fine but Tor is just slow (the bootstrap progress
    /// in the pill is the right surface for "Tor is working on it").
    private func captivePortalCopy(for verdict: CaptivePortalVerdict) -> String? {
        switch verdict {
        case .portal:
            return String(localized: "It looks like this WiFi requires a sign-in page — try opening Safari first.", comment: "Text of the red banner at the top of the app when the network seems to be a captive portal")
        case .networkDown:
            return String(localized: "No internet connection.", comment: "Text of the red banner at the top of the app when the device is offline")
        case .none:
            return nil
        }
    }

    /// Captive-portal / network-down banner. Two states from the
    /// same banner shell — the verdict-driven copy differs but the
    /// surface (red, top-of-stack, dismissable-via-reconnect) is the
    /// same. The user's only action is to switch networks or open
    /// Safari to clear the portal; the banner self-clears on the
    /// next successful reconnect.
    private func captivePortalBanner(copy: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "wifi.exclamationmark")
                .foregroundStyle(.white)
                .imageScale(.large)
            VStack(alignment: .leading, spacing: 2) {
                Text("Can't reach the network")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
                Text(copy)
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.95))
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.red)
    }

    /// Shown while the database takes no writes (a full disk, a damaged file).
    private var storageFailureBanner: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "externaldrive.badge.exclamationmark")
                .foregroundStyle(.white)
                .imageScale(.large)
            VStack(alignment: .leading, spacing: 2) {
                Text("Messages aren't being saved")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
                    .fixedSize(horizontal: false, vertical: true)
                Text("Pizzini can't write to its storage. Free up some space. Messages received now may be lost if the app closes.")
                    .font(.caption)
                    .foregroundStyle(.white)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(red: 0.70, green: 0.05, blue: 0.05))
    }

    /// F-602: persistent banner shown above the nav bar when ChatStore
    /// detects chronic Keychain.write failure. The plain-language copy
    /// names the consequence (sent messages may not survive a relaunch)
    /// rather than the underlying errSec status, which the user can't
    /// act on. NSLog has the technical detail for support.
    private var keychainFailureBanner: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "lock.trianglebadge.exclamationmark")
                .foregroundStyle(.white)
                .imageScale(.large)
            VStack(alignment: .leading, spacing: 2) {
                Text("Storage unavailable")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
                Text(
                    "Pizzini can't write to the Keychain right now. Sent messages may not survive an app restart. Restart the device or check storage and try again."
                )
                .font(.caption)
                .foregroundStyle(.white.opacity(0.95))
                .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.red)
    }
}

/// Profil tab. Surfaces the user's pairing QR + identity details. The
/// QR encodes the long-term peer-id + relay endpoint — both technically
/// public, but a photograph is enough to deanonymize the user on the
/// relay. We render that risk explicitly: blur by default, plain-
/// language warning, tap-to-reveal, tap-again-to-hide, auto-rehide on
/// scene deactivate (F-802).
///
/// Renders as a tab root (no sheet chrome) — the enclosing
/// `NavigationStack` inside the Profil tab supplies the title and the
/// safe-area handling for the bottom tab pill.
struct ProfileView: View {
    let card: ContactCard?

    /// Hidden by default. The user has to make an explicit reveal
    /// gesture, after reading the warning above the surface. Re-tap
    /// rehides; backgrounding the app re-hides too — F-802 fix below.
    @State private var revealed = false
    @State private var showDetails = false
    @State private var copyConfirmation = false
    /// A card without the list-key fingerprint, for a contact whose app predates it: older apps
    /// refuse a card with the extra field.
    @State private var cardForOlderApps = false

    /// The card as shown, scanned and copied.
    private var shownCard: ContactCard? {
        guard var c = card else { return nil }
        if cardForOlderApps {
            c.listFingerprint = nil
            c.pqFingerprint = nil
        }
        return c
    }

    /// Seconds until the `Copy as text` button's pasteboard entry
    /// auto-expires. The card is written to the *system-wide*
    /// pasteboard, which any other app on the device can read for as
    /// long as it sits there — so the window is kept short. 60 s
    /// covers a quick paste-and-go (switch to the messenger, paste)
    /// while keeping the exposure window tight for the user who
    /// copies and walks away. `expirationDate` is best-effort (some
    /// iOS versions ignore it), so an app-side timer below clears the
    /// pasteboard at the same deadline as a hard backstop.
    static let pasteboardExpirySeconds: TimeInterval = 60

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                if revealed && shownCard != nil {
                    compactWarning
                        .transition(.opacity)
                }
                qrSurface
                if revealed {
                    usageHint
                    actions
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 12)
            .padding(.bottom, 32)
            // The code card is a compact element: on iPad and Mac it stays
            // a comfortable size instead of stretching over the window.
            .frame(maxWidth: 560)
            .frame(maxWidth: .infinity)
        }
        .navigationTitle("Your QR code")
        .navigationBarTitleDisplayMode(.inline)
        // Cover this surface during a screen recording or external
        // display: this is the highest-leak surface in the app
        // (a single capture deanonymises the user), so the shield
        // applies even if `revealed == false`.
        .screenCaptureShielded()
        // F-802: re-hide the QR whenever the scene deactivates
        // (background, Control Centre pull-down, incoming call,
        // app-switcher peek). The privacy shield masks the
        // multitasking SNAPSHOT but the tab itself remains mounted
        // across foreground transitions, so without this a bystander
        // grabbing the unlocked phone seconds after the user resumes
        // captures the deanonymising QR. Matches the verbal promise
        // the privacy-warning copy makes.
        .onReceive(
            NotificationCenter.default.publisher(
                for: AppLifecycle.willDeactivate,
            ),
        ) { _ in
            revealed = false
        }
    }

    /// Side length of the code itself. The hidden state reserves the same
    /// height, so revealing the code does not make the page jump.
    private static let codeSide: CGFloat = 280

    /// One line once the code is visible: the full warning was already
    /// read on the hidden card before the reveal.
    private var compactWarning: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: "exclamationmark.shield.fill")
                .foregroundStyle(.orange)
            Text("Show this only to the person you want to chat with.")
                .font(.subheadline.weight(.semibold))
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(Color.orange.opacity(0.12))
        )
    }

    @ViewBuilder
    private var qrSurface: some View {
        if let card = shownCard {
            Group {
                if revealed {
                    VStack(spacing: 14) {
                        Button {
                            withAnimation(.easeInOut(duration: 0.2)) { revealed = false }
                        } label: {
                            // The window-level `WindowSecureMask` masks
                            // every surface in the app's window, sheets,
                            // covers and this QR, from the screenshot,
                            // mirroring and AirPlay capture pipeline. No
                            // per-view shield is required here.
                            ContactQRImage(card: card, sideLength: Self.codeSide)
                        }
                        .buttonStyle(.plain)
                        Text("Tap the code to hide it again.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                } else {
                    hiddenPlaceholder
                }
            }
            .frame(maxWidth: .infinity, minHeight: Self.codeSide + 56)
            .padding(20)
            .background(
                RoundedRectangle(cornerRadius: 28, style: .continuous)
                    .fill(Color(uiColor: .secondarySystemBackground))
            )
        } else {
            ProgressView("preparing identity…")
                .frame(maxWidth: .infinity, minHeight: Self.codeSide + 96)
        }
    }

    /// The hidden card carries the whole warning, so it is read before
    /// the code is shown, and one clear call to action.
    private var hiddenPlaceholder: some View {
        VStack(spacing: 16) {
            ZStack {
                Circle()
                    .fill(Color.orange.opacity(0.15))
                    .frame(width: 64, height: 64)
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.system(size: 28, weight: .semibold))
                    .foregroundStyle(.orange)
            }
            .accessibilityHidden(true)
            VStack(spacing: 8) {
                Text("Code hidden for privacy")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .textCase(.uppercase)
                Text("Show this only to the person you want to chat with.")
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(.primary)
                Text("A photo of this code — even from a window, a security camera, or someone behind you — identifies you on Pizzini's network. Make sure no one else can see your screen before you reveal it.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .multilineTextAlignment(.center)
            .fixedSize(horizontal: false, vertical: true)
            Button {
                withAnimation(.easeInOut(duration: 0.2)) { revealed = true }
            } label: {
                Label("Tap to reveal", systemImage: "eye")
                    .font(.body.weight(.semibold))
                    .padding(.horizontal, 8)
                    .prominentLabelText()
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .controlSize(.large)
            .accessibilityHint(Text("QR code hidden. Tap to reveal."))
            .padding(.top, 4)
        }
        .frame(maxWidth: .infinity)
    }

    private var usageHint: some View {
        Text("They scan this with Pizzini, then show you theirs. Both scans unlock the chat.")
            .font(.callout)
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.center)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, 8)
    }

    @ViewBuilder
    private var actions: some View {
        // Copy is gated behind reveal: the user has already accepted
        // the warning by tapping reveal. Without this gating, a careful
        // user could be tripped up by accidentally tapping "Copy" and
        // pushing their identity to the system pasteboard before
        // realising it's the same risk surface.
        if let card = shownCard {
            VStack(spacing: 10) {
                Button {
                    // This writes the identity card to
                    // `UIPasteboard.general` — the SYSTEM-WIDE
                    // pasteboard. `localOnly: true` only suppresses
                    // Universal Clipboard sync to other devices on the
                    // same iCloud account; it does NOT scope the write
                    // to Pizzini. Any other app on this device can read
                    // the card (e.g. on `UIPasteboard.changedNotification`)
                    // until it is cleared. There is no app-private
                    // pasteboard that survives a hand-off to a
                    // third-party messenger, so this exposure is
                    // inherent to the text-copy affordance — the window
                    // is kept short and force-cleared instead.
                    //
                    // `expirationDate` asks iOS to drop the item after
                    // the window, but iOS honours it inconsistently
                    // across versions. The `asyncAfter` below clears
                    // the pasteboard ourselves at the same deadline so
                    // the card cannot outlive the stated window while
                    // Pizzini is alive, regardless of the OS.
                    //
                    // Routed through `setObjects(_:localOnly:expirationDate:)`
                    // — the modern UIPasteboard write API. The prior code
                    // used `setItems(_:options:)` with
                    // `UIPasteboard.typeAutomatic` as the key; that
                    // combination silently writes nothing on iOS Simulator
                    // under recent Xcodes (a real-device-vs-simulator
                    // divergence in how the type-autodetect path resolves
                    // a Swift `String` value). `setObjects` takes a
                    // `[String]` directly, conforms-as-NSItemProviderWriting
                    // under the hood, and gives us a deterministic
                    // `public.utf8-plain-text` write on both surfaces.
                    //
                    // CRITICAL: do NOT read the pasteboard on the copy
                    // path. `pb.string`, `pb.types`, `pb.items`, `pb.url`,
                    // and friends all trigger iOS's paste banner — and
                    // on a device with Universal Clipboard active and
                    // content on a paired Mac, that banner becomes a
                    // Handoff prompt "Paste from Mac Studio?" which is
                    // both confusing and the opposite of what the user
                    // asked for. The cheap predicate accessors
                    // (`hasStrings`, `hasURLs`, `numberOfItems`) don't
                    // trigger the banner, but for a copy action we
                    // don't need any of them — `setObjects` is the
                    // authoritative write API and its contract is
                    // "the data is on the pasteboard when this call
                    // returns." The `pzLog` line below confirms the
                    // button fired with the right payload size; the
                    // round-trip test (copy → paste in chats → see the
                    // "self-paste" alert) already verified end-to-end
                    // correctness, so we no longer need post-write
                    // verification on every tap.
                    let cardLen = card.encoded.count
                    PlatformPasteboard.writeLocalOnly(
                        card.encoded,
                        expiringAfter: Self.pasteboardExpirySeconds,
                        log: "[pizzini.paste] copy card: cleared expired pasteboard entry"
                    )
                    pzLog(
                        "[pizzini.paste] copy card: wrote cardLen=\(cardLen)"
                        + " (no pasteboard read — would trigger Handoff banner)"
                    )
                    copyConfirmation = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                        copyConfirmation = false
                    }
                } label: {
                    Label(copyConfirmation ? "Copied" : "Copy as text", systemImage: copyConfirmation ? "checkmark" : "doc.on.doc")
                        .font(.body.weight(.semibold))
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
                .buttonBorderShape(.capsule)
                Text("This copies your identity to the device clipboard. Until it clears (about a minute), any other app on this device can read it — not just the one you paste into. Use only with someone you'd hand the QR to, and paste it right away.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 8)
            }

            DisclosureGroup("Show technical details", isExpanded: $showDetails) {
                ContactCardDetails(card: card)
                    .padding(.top, 8)
                if card.listFingerprint != nil || card.pqFingerprint != nil || cardForOlderApps {
                    Toggle(isOn: $cardForOlderApps) {
                        Text("Card for older Pizzini apps", comment: "Switch in the QR code details. When on, the card leaves out the key that protects the device list, so that an older version of the app can read it")
                    }
                    .padding(.top, 8)
                    Text("Older versions of the app cannot read a card that carries the device list key or the post-quantum fingerprint. Turn this on only for a contact who sees an error when scanning. That contact then gets no protection for your device list and no check of your post-quantum identity from the card.", comment: "Explanation under the switch for a card for older apps in the QR code details. The post-quantum fingerprint names the account's post-quantum identity, which the scanning app checks from then on")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
            }
            .font(.callout)
            .foregroundStyle(.secondary)
            .padding(16)
            .background(
                RoundedRectangle(cornerRadius: 20, style: .continuous)
                    .fill(Color(uiColor: .secondarySystemBackground))
            )
        }
    }
}

/// Presents onboarding: full screen cover on iOS. On macOS it replaces the
/// window content instead of being a sheet: AppKit refuses to quit while a
/// sheet is attached ("App termination blocked by modal sheet", measured
/// 2026-12-02), so a first-run sheet would make Quit beep and do nothing.
/// Replacing the content also keeps the empty split view out of sight.
private struct OnboardingPresenter: ViewModifier {
    @Binding var isPresented: Bool
    let onFinish: (Bool) -> Void

    func body(content: Content) -> some View {
        #if os(macOS)
        if isPresented {
            OnboardingView(onComplete: onFinish)
                .frame(minWidth: 560, idealWidth: 620, maxWidth: .infinity,
                       minHeight: 700, idealHeight: 760, maxHeight: .infinity)
        } else {
            content
        }
        #else
        content.fullScreenCover(isPresented: $isPresented) {
            OnboardingView(onComplete: onFinish)
        }
        #endif
    }
}

#if os(macOS)
/// What the detail column shows while no chat is selected.
private struct MacDetailPlaceholder: View {
    var body: some View {
        VStack(spacing: 12) {
            Image("AppLogo")
                .resizable()
                .interpolation(.high)
                .aspectRatio(contentMode: .fit)
                .frame(width: 72, height: 72)
                .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
                .opacity(0.9)
                .accessibilityHidden(true)
            Text(String(localized: "Select a chat", comment: "Headline of the empty right-hand side of the Mac window while no chat is open"))
                .font(.title3.weight(.semibold))
            Text(String(localized: "Choose a contact or group in the sidebar, or add a new one.", comment: "Explanation under the headline of the empty right-hand side of the Mac window"))
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .padding(40)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(.systemBackground))
    }
}
#endif

#Preview {
    ContentView()
}
