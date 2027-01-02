import StoreKit
import SwiftUI

/// The offer itself: what the trial is, what it costs afterwards, one clear
/// button. Used as an onboarding step and as the sheet behind a blocked
/// action. Before the trial it states the three things Guideline 3.1.1 asks
/// for: how long it lasts, what is locked afterwards, what that costs.
struct UnlockOffer: View {
    @State private var unlock = Unlock.shared
    /// Onboarding only: go on without starting the trial.
    var onSkip: (() -> Void)?

    private var beforeTrial: Bool { unlock.offer.startTrial }

    var body: some View {
        VStack(spacing: PizziniStyle.section) {
            Image(systemName: beforeTrial ? "bubble.left.and.bubble.right.fill" : "lock.open.fill")
                .font(.system(size: 60))
                .foregroundStyle(.tint)
                .accessibilityHidden(true)
            Text(title)
                .font(PizziniStyle.heading)
                .accessibilityAddTraits(.isHeader)
                .multilineTextAlignment(.center)
            if let status {
                Text(status)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            VStack(alignment: .leading, spacing: PizziniStyle.inset) {
                if beforeTrial {
                    point("checkmark.circle.fill", String(localized: "Everything included for 3 days: messages, voice notes, files and groups.", comment: "Unlock screen, before the trial: what the trial contains"))
                    point("creditcard", costLine)
                    point("tray.and.arrow.down", String(localized: "If you don't buy, sending, new contacts and new groups are locked after 3 days. You can still receive and read messages, make backups and delete everything.", comment: "Unlock screen, before the trial: what is locked after the trial and what always works"))
                } else {
                    point("infinity", String(localized: "Pay once, use it for good. No subscription.", comment: "Unlock screen: advantage of the one-time purchase"))
                    point("eye.slash", String(localized: "No ads, no tracking, no selling of data. Your purchase pays for the app and the relays.", comment: "Unlock screen: why the app costs money"))
                    point("laptopcomputer.and.iphone", String(localized: "One purchase covers iPhone, iPad and Mac with the same Apple Account.", comment: "Unlock screen: the purchase is valid on all Apple devices of the user"))
                }
            }
            .padding(PizziniStyle.section)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.fill.quaternary, in: .rect(cornerRadius: PizziniStyle.bubble))
            buttons
        }
        .task { await unlock.loadProducts() }
        .alert(
            Text(verbatim: String(localized: "That didn't work", comment: "Title of the alert on the unlock screen after a failed purchase or restore")),
            isPresented: Binding(get: { unlock.problem != nil }, set: { if !$0 { unlock.problem = nil } }),
            presenting: unlock.problem
        ) { _ in
            Button("OK", role: .cancel) {}
        } message: { problem in
            Text(verbatim: Self.text(for: problem))
        }
    }

    @ViewBuilder
    private var buttons: some View {
        let offer = unlock.offer
        VStack(spacing: PizziniStyle.inset) {
            if unlock.isPending {
                Label(String(localized: "Your purchase is waiting for approval. Pizzini unlocks on its own as soon as it is approved.", comment: "Unlock screen: shown while a purchase waits for Ask to Buy approval"), systemImage: "hourglass")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if offer.startTrial {
                mainButton(String(localized: "Start 3-day free trial", comment: "Main button that starts the free trial")) { await unlock.startTrial() }
                Text(verbatim: String(localized: "Costs nothing and ends by itself.", comment: "Small line under the button that starts the free trial"))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if offer.buy {
                if offer.startTrial {
                    quietButton(buyLabel) { await unlock.purchase() }
                } else {
                    mainButton(buyLabel) { await unlock.purchase() }
                }
            }
            if offer.restore {
                quietButton(String(localized: "Restore purchase", comment: "Button that restores an earlier purchase")) { await unlock.restore() }
            }
            if let onSkip, offer.startTrial {
                Button(action: onSkip) {
                    Text(verbatim: String(localized: "Not now", comment: "Button that continues the onboarding without starting the free trial"))
                        .frame(maxWidth: .infinity, minHeight: PizziniStyle.target)
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
            }
        }
        .padding(.bottom, PizziniStyle.small)
    }

    private var title: String {
        switch unlock.entitlement {
        case .notStarted: String(localized: "Try Pizzini free for 3 days", comment: "Headline of the unlock screen before the trial")
        case .trial: String(localized: "Keep Pizzini", comment: "Headline of the unlock screen while the trial is running")
        case .trialExpired: String(localized: "Your free trial has ended", comment: "Headline of the unlock screen after the trial")
        case .purchased: String(localized: "Pizzini is unlocked", comment: "Headline of the unlock screen after the purchase")
        }
    }

    private var status: String? {
        switch unlock.entitlement {
        case .notStarted, .purchased: nil
        case .trial(let days): Self.daysLeft(days)
        case .trialExpired: String(localized: "Your messages are all still here and new ones keep arriving. To write again, unlock Pizzini once.", comment: "Unlock screen after the trial: reassurance and what the purchase does")
        }
    }

    private var costLine: String {
        if let price = unlock.price {
            return String(localized: "Then \(price) once, if you want to keep it. No subscription, no automatic payment.", comment: "Unlock screen, before the trial: cost afterwards. The placeholder is the price with currency")
        }
        return String(localized: "Then a single small purchase, if you want to keep it. No subscription, no automatic payment.", comment: "Unlock screen, before the trial: cost afterwards, while the price is not known yet")
    }

    private var buyLabel: String {
        if let price = unlock.price {
            return String(localized: "Unlock for \(price)", comment: "Button that buys the app once. The placeholder is the price with currency")
        }
        return String(localized: "Unlock once", comment: "Button that buys the app once, while the price is not known yet")
    }

    static func daysLeft(_ days: Int) -> String {
        String(localized: "\(days) days left in your free trial", comment: "How long the free trial still runs. Needs singular and plural forms")
    }

    static func text(for problem: Unlock.Problem) -> String {
        switch problem {
        case .storeUnavailable: String(localized: "The App Store can't be reached right now. Check your connection and try again.", comment: "Unlock screen error: the products could not be loaded")
        case .nothingToRestore: String(localized: "No earlier purchase was found for this Apple Account.", comment: "Unlock screen error: restore found nothing")
        case .failed: String(localized: "The App Store reported an error. You were not charged for anything you did not confirm. Please try again.", comment: "Unlock screen error: purchase or restore failed")
        }
    }

    private func point(_ symbol: String, _ text: String) -> some View {
        HStack(alignment: .top, spacing: PizziniStyle.inset) {
            Image(systemName: symbol)
                .foregroundStyle(.tint)
                .frame(width: 26)
                .accessibilityHidden(true)
            Text(verbatim: text)
                .fixedSize(horizontal: false, vertical: true)
        }
        .font(.subheadline)
    }

    private func mainButton(_ label: String, _ action: @escaping () async -> Void) -> some View {
        Button { Task { await action() } } label: {
            ZStack {
                Text(verbatim: label).opacity(unlock.isWorking ? 0 : 1)
                if unlock.isWorking { ProgressView() }
            }
            .font(.headline)
            .frame(maxWidth: .infinity)
            .padding()
            .prominentLabelText()
        }
        .buttonStyle(.borderedProminent)
        .disabled(unlock.isWorking)
    }

    private func quietButton(_ label: String, _ action: @escaping () async -> Void) -> some View {
        Button { Task { await action() } } label: {
            Text(verbatim: label).frame(maxWidth: .infinity, minHeight: PizziniStyle.target)
        }
        .buttonStyle(.borderless)
        .disabled(unlock.isWorking)
    }
}

/// The offer as a sheet. Closes itself on every successful step, watching
/// the state itself: during the trial "may use everything" does not change
/// when the purchase goes through.
struct UnlockSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var unlock = Unlock.shared

    var body: some View {
        NavigationStack {
            StepPage { UnlockOffer() }
                .padding(.horizontal, PizziniStyle.page)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Close") { dismiss() }
                    }
                }
        }
        #if os(macOS)
        .frame(minWidth: 480, minHeight: 600)
        #endif
        .onChange(of: unlock.entitlement) { old, new in
            switch new {
            case .purchased: dismiss()
            case .trial: if old == .notStarted { dismiss() }
            case .notStarted, .trialExpired: break
            }
        }
    }
}

/// One quiet line at the top of the app during the last day of the trial
/// and after it. Never red, never blocking.
struct UnlockBanner: View {
    @State private var unlock = Unlock.shared

    static func text(for entitlement: Unlock.Entitlement) -> String? {
        switch entitlement {
        case .trial(let days) where days <= 1: UnlockOffer.daysLeft(days)
        case .trialExpired: String(localized: "Your free trial has ended", comment: "Headline of the unlock screen after the trial")
        case .notStarted, .trial, .purchased: nil
        }
    }

    var body: some View {
        if unlock.hasLoaded, let text = Self.text(for: unlock.entitlement) {
            Button { unlock.isPresented = true } label: {
                HStack {
                    Text(verbatim: text).font(PizziniStyle.status)
                    Spacer(minLength: PizziniStyle.small)
                    Text(verbatim: String(localized: "Full version", comment: "Row in Settings and short button on the trial banner: the way to the one-time purchase that keeps everything usable after the free trial"))
                        .font(PizziniStyle.status)
                        .underline()
                }
                .foregroundStyle(.white)
                .padding(.horizontal, 14)
                .frame(maxWidth: .infinity, minHeight: PizziniStyle.target)
                .background(PizziniStyle.verified)
            }
            .buttonStyle(.plain)
        }
    }
}

/// Settings: the current state and, unless bought, the way to the offer.
struct UnlockSettingsSection: View {
    @State private var unlock = Unlock.shared
    /// Its own sheet, not `unlock.isPresented`: on the Mac, Settings is a
    /// window of its own and the root view's sheet would open behind it.
    @State private var showsOffer = false

    var body: some View {
        Section {
            if unlock.offer.buy {
                Button { showsOffer = true } label: {
                    LabeledContent {
                        Text(verbatim: value)
                    } label: {
                        Label(String(localized: "Full version", comment: "Row in Settings and short button on the trial banner: the way to the one-time purchase that keeps everything usable after the free trial"), systemImage: "lock.open")
                    }
                }
            } else {
                Label(String(localized: "Pizzini is unlocked", comment: "Headline of the unlock screen after the purchase"), systemImage: "checkmark.seal")
            }
        }
        .sheet(isPresented: $showsOffer) { UnlockSheet() }
    }

    private var value: String {
        switch unlock.entitlement {
        case .notStarted: String(localized: "3 days free", comment: "Trailing value of the Unlock row in Settings before the trial")
        case .trial(let days): UnlockOffer.daysLeft(days)
        case .trialExpired: String(localized: "Trial ended", comment: "Trailing value of the Unlock row in Settings after the trial")
        case .purchased: ""
        }
    }
}
