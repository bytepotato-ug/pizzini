import PizziniCryptoCore
import SwiftUI

/// Unified settings entry point. Reached as a NavigationLink push from
/// the contacts toolbar (gear icon). Lives inside the parent
/// `NavigationStack`, so the back button is automatic and there is no
/// modal feel — Apple's own Settings, WhatsApp, Signal, and Telegram
/// all use push for primary navigation.
///
/// Each toggle row is intentionally bare: just `Label` + the
/// SwiftUI-rendered switch. The 1-line section footer carries the
/// rationale; anyone wanting more taps Help → FAQ. This is the
/// Apple-Settings pattern, and it scales — verbose inline text under
/// every row makes the surface feel cluttered.
///
/// Layout:
/// - Connection: NavigationLink to RelayHostScreen
/// - Security: NavigationLink to SecuritySettingsView
/// - Panic mode: inline Toggle + 1-line footer
/// - Attachments: inline Toggle + 1-line footer
/// - (conditional) Screenshot protection — degraded notice
/// - Help: NavigationLink to FAQ
/// - Advanced: NavigationLink to AdvancedScreen (delete-all-chats /
///   reset-identity)
struct SettingsView: View {
    @Bindable var store: ChatStore
    @State private var passcodeSet = AppPasscode.isPasscodeSet

    /// Face ID wins when both are on; a passcode alone used to show "Off",
    /// which was wrong.
    private var appLockSummary: String {
        if store.state.biometricLockEnabled {
            return Biometry.named(String(localized: "Face ID", comment: "Trailing value of the App lock row in Settings when Face ID unlock is enabled"))
        }
        if passcodeSet {
            return String(localized: "App passcode")
        }
        return String(localized: "Off", comment: "Trailing value of the App lock row in Settings when no lock is enabled")
    }

    var body: some View {
        Form {
            UnlockSettingsSection()

            Section {
                NavigationLink {
                    RelayHostScreen(store: store)
                } label: {
                    SettingsRow(
                        icon: "antenna.radiowaves.left.and.right",
                        title: "Relays",
                        value: relaySummary(),
                    )
                }
            } header: {
                Text("Connection")
            } footer: {
                Text(RelayRegistry.trusted.count > 1
                     ? "Messages fan out across every trusted relay in parallel — peers stay reachable as long as at least one route survives."
                     : "Messages route through the trusted relay. Once additional jurisdictions come online, the app will dial them all in parallel automatically.")
            }

            Section("Security") {
                NavigationLink {
                    SecuritySettingsView(store: store)
                } label: {
                    SettingsRow(
                        icon: Biometry.symbol,
                        title: "App lock",
                        value: appLockSummary,
                    )
                }
            }
            // The passcode lives in the keychain, outside `store.state`:
            // re-read it whenever Settings comes back into view.
            .onAppear { passcodeSet = AppPasscode.isPasscodeSet }

            BackupAndTransferSection(store: store)
            LinkedDevicesSection(store: store)

            Section {
                Toggle(isOn: Binding(
                    get: { store.state.notificationsMuted },
                    set: { store.setNotificationsMuted($0) }
                )) {
                    Label("Pause notifications", systemImage: "bell.slash")
                }
                #if os(iOS)
                Toggle(isOn: Binding(
                    get: { store.state.inAppHapticsEnabled },
                    set: { store.setInAppHapticsEnabled($0) }
                )) {
                    Label("Haptic on new messages", systemImage: "iphone.radiowaves.left.and.right")
                }
                #endif
            } header: {
                Text("Notifications")
            } footer: {
                Text("Pause: messages still arrive and persist, but the app icon badge and in-app haptic stay silent. Per-chat mute in each contact's ⋯ menu is independent. The haptic fires when a new message lands in a chat other than the one you're in — no banner, no sound, no preview.")
            }

            Section {
                Toggle(isOn: Binding(
                    get: { store.state.defaultReadReceiptsEnabled },
                    set: { store.setDefaultReadReceipts($0) }
                )) {
                    Label("Send read receipts", systemImage: "eye")
                }
                NavigationLink {
                    BlockedContactsView(store: store)
                } label: {
                    SettingsRow(
                        icon: "hand.raised.slash",
                        title: "Blocked contacts",
                        value: store.state.blockedIdentities.isEmpty
                            ? String(localized: "None", comment: "Trailing value of the Blocked contacts row in Settings when no contact is blocked")
                            : "\(store.state.blockedIdentities.count)",
                    )
                }
            } header: {
                Text("Privacy")
            } footer: {
                Text("Read receipts off by default. When on, contacts you've enabled will see when you open their messages (✓✓ flips to 👁). Per-chat override in each contact's ⋯ menu. Blocked contacts can't reach you even if they try to re-pair.")
            }

            Section {
                Picker(
                    selection: Binding(
                        get: { store.state.appearanceMode },
                        set: { store.setAppearanceMode($0) }
                    ),
                ) {
                    ForEach(AppearanceMode.allCases, id: \.self) { mode in
                        Text(mode.label).tag(mode)
                    }
                } label: {
                    Label("Theme", systemImage: "circle.lefthalf.filled")
                }
                .navigationLinkPickerStyle()
            } header: {
                Text("Appearance")
            } footer: {
                Text("System follows your iOS Display & Brightness setting. Light or Dark pin the app regardless of the OS.")
            }

            Section {
                Toggle(isOn: Binding(
                    get: { store.state.panicModeEnabled },
                    set: { store.setPanicModeEnabled($0) }
                )) {
                    Label("Panic mode", systemImage: "exclamationmark.octagon")
                }
                Toggle(isOn: Binding(
                    get: { store.state.contactsBeforeGroups },
                    set: { store.setContactsBeforeGroups($0) }
                )) {
                    Label("Contacts before groups", systemImage: "list.bullet.indent")
                }
                Picker(
                    selection: Binding(
                        get: { store.state.attachmentPreviewMode },
                        set: { store.setAttachmentPreviewMode($0) }
                    ),
                ) {
                    Text("Off (filename only)").tag(AttachmentPreviewMode.off)
                    Text("QuickLook (Apple sandbox)").tag(AttachmentPreviewMode.quickLook)
                    Text("Inline thumbnail (in-process)").tag(AttachmentPreviewMode.inlineThumbnail)
                } label: {
                    Label("Attachment preview", systemImage: "eye")
                }
                .navigationLinkPickerStyle()
            } header: {
                Text("Chats")
            } footer: {
                VStack(alignment: .leading, spacing: 10) {
                    SettingsFooterPoint(
                        title: "Panic mode",
                        text: Text("Tap a chat three times quickly to delete it at once. There is no undo.", comment: "Settings, Chats section footer: explains the Panic mode switch")
                    )
                    SettingsFooterPoint(
                        title: "Contacts before groups",
                        text: Text("Shows your 1:1 chats above your groups. Turn it off to show groups first.", comment: "Settings, Chats section footer: explains the Contacts before groups switch")
                    )
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Attachment preview").fontWeight(.semibold)
                        VStack(alignment: .leading, spacing: 8) {
                            SettingsFooterPoint(
                                title: "Off (filename only)",
                                text: Text("Pizzini shows only the file name and opens nothing. Save the file to Files to view it.", comment: "Settings, Chats section footer: explains the attachment preview option Off")
                            )
                            SettingsFooterPoint(
                                title: "QuickLook (Apple sandbox)",
                                text: Text("Apple's previewer opens the file in its own sandbox, outside Pizzini.", comment: "Settings, Chats section footer: explains the attachment preview option QuickLook")
                            )
                            SettingsFooterPoint(
                                title: "Inline thumbnail (in-process)",
                                text: Text("Pizzini shows photos (JPEG, PNG, HEIC) and plays voice messages itself. More convenient, but a harmful file is then read by Pizzini directly.", comment: "Settings, Chats section footer: explains the attachment preview option Inline thumbnail")
                            )
                        }
                        .padding(.leading, 12)
                        .overlay(alignment: .leading) {
                            Capsule().fill(.tertiary).frame(width: 2)
                        }
                    }
                }
                .padding(.top, 4)
            }

            if store.state.qrBlockEffective == false {
                Section {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                        Text("This iOS version blocks the screenshot mask. Screenshots will capture content. We'll ship a fix.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                } header: {
                    Text("Screenshot protection — degraded")
                }
            }

            Section("Help") {
                NavigationLink {
                    FAQContent(initialSection: nil)
                        .navigationTitle("FAQ")
                        .navigationBarTitleDisplayMode(.inline)
                } label: {
                    SettingsRow(icon: "questionmark.circle", title: "FAQ")
                }
                NavigationLink {
                    DiagnosticsView(store: store)
                } label: {
                    SettingsRow(icon: "stethoscope", title: "Diagnostics")
                }
                NavigationLink {
                    RelayAttestationView(store: store)
                } label: {
                    SettingsRow(icon: "checkmark.seal", title: "Relay attestation")
                }
            }

            Section {
                NavigationLink {
                    AdvancedScreen(store: store)
                } label: {
                    SettingsRow(icon: "exclamationmark.triangle", title: "Advanced")
                }
            } footer: {
                Text("Delete all chats, reset your identity.")
            }

            // Brand footer — small logo + wordmark + build version.
            // Lives at the bottom of the form (was the top; moved here
            // to keep first-screen real estate for actionable controls
            // and match the App Store "About" pattern where build
            // metadata trails the settings stack).
            Section {
                VStack(spacing: 8) {
                    Image("AppLogo")
                        .resizable()
                        .interpolation(.high)
                        .aspectRatio(contentMode: .fit)
                        .frame(width: 72, height: 72)
                        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
                        .shadow(color: .black.opacity(0.12), radius: 4, x: 0, y: 2)
                        .accessibilityLabel("Pizzini logo")
                    Text("Pizzini")
                        .font(.title3.bold())
                    if let version = Bundle.main.object(
                        forInfoDictionaryKey: "CFBundleShortVersionString",
                    ) as? String {
                        Text("Version \(version)")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 16)
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets())
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Settings")
        .navigationBarTitleDisplayMode(.inline)
    }

    /// Render the Settings root row's trailing value text. Three
    /// cases:
    ///   - BYO override set → "Custom: <host>".
    ///   - Bundled fleet with exactly one entry → show the relay's
    ///     label (e.g. "Relay Germany") so the user immediately sees
    ///     which jurisdiction they're on without tapping in.
    ///   - Bundled fleet with multiple entries → "N relays" so the
    ///     value scales without overflowing the row.
    private func relaySummary() -> String {
        if !store.state.relayHost.isEmpty {
            return String(localized: "Custom: \(store.state.relayHost)", comment: "Trailing value of the Relays row in Settings when a custom relay address is set. The placeholder is the onion address")
        }
        let trusted = RelayRegistry.trusted
        switch trusted.count {
        case 0:  return String(localized: "No relays configured", comment: "Trailing value of the Relays row in Settings when no relay is available")
        case 1:  return trusted[0].displayLabel
        default:
            // Properly pluralised + localised. The format string
            // `%lld relay(s)` is interpreted as a stringsdict key
            // when the bundle ships a Localizable.stringsdict
            // entry; on a build without that dict the fallback
            // `String.localizedStringWithFormat` still produces a
            // locale-correct numeral (e.g. `1.000 relays` in
            // de_DE rather than `1,000 relays`). Hand-formatting
            // `"\(count) relays"` produced "1 relays" and skipped
            // both pluralisation and locale digit separators.
            return String(localized: "\(trusted.count) relays", comment: "Trailing value of the Relays row in Settings. The placeholder is the number of bundled relays. Needs singular and plural forms")
        }
    }
}

/// A settings row: icon and title on the left, the current value on the right.
/// `LabeledContent` is the system row: it lays the value out beside the title
/// and moves it below when large text or a long translation needs the room.
/// An earlier `ViewThatFits` version mismeasured inside `Form` and rendered
/// rows several times too tall with the title missing.
/// One explained setting in a section footer: the setting's own name in
/// bold on its own line, the explanation below. Easier to scan than one
/// paragraph that explains several switches at once.
private struct SettingsFooterPoint: View {
    let title: LocalizedStringKey
    let text: Text
    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).fontWeight(.semibold).foregroundStyle(.primary)
            text
        }
        .accessibilityElement(children: .combine)
    }
}

private struct SettingsRow: View {
    let icon: String
    let title: LocalizedStringKey
    var value: String? = nil

    var body: some View {
        if let value {
            LabeledContent {
                Text(verbatim: value)
            } label: {
                Label(title, systemImage: icon)
            }
        } else {
            Label(title, systemImage: icon)
        }
    }
}

/// Relay screen — surfaces the bundled trusted fleet (read-only) plus
/// an optional BYO host override per the relay architecture doc (D5).
///
/// The trusted-fleet section is the default routing target: messages
/// fan out across every alive onion (D3). The BYO field is for
/// dev/community deployments — a non-empty value collapses the fleet
/// down to a single client dialling that host instead.
private struct RelayHostScreen: View {
    @Bindable var store: ChatStore
    @Environment(\.dismiss) private var dismiss
    @State private var draft: String
    /// Which descriptor is currently expanded (showing full onion +
    /// failure detail). `nil` means all rows collapsed. Tap-toggle.
    @State private var expanded: String? = nil
    /// Validation error surfaced when the user hits "Save" with a
    /// non-empty draft that isn't a valid v3 onion. The alert tells
    /// them why the value was rejected (Tor-only posture) and gives
    /// them a single OK to dismiss; the draft remains in the field
    /// so they can fix it instead of losing their paste.
    @State private var saveError: String? = nil

    init(store: ChatStore) {
        self.store = store
        self._draft = State(initialValue: store.state.relayHost)
    }

    /// True when the draft is either empty (clear → fleet) or a
    /// strictly-valid v3 onion. The Save button stays enabled even
    /// for invalid drafts so the user gets the explicit error
    /// rather than wondering why the button "doesn't work".
    private var draftIsAcceptable: Bool {
        let t = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        return t.isEmpty || OnionHost.isValid(t)
    }

    var body: some View {
        Form {
            Section {
                ForEach(RelayRegistry.trusted, id: \.host) { descriptor in
                    relayRow(descriptor)
                        .contentShape(Rectangle())
                        .onTapGesture {
                            withAnimation(.snappy) {
                                expanded = (expanded == descriptor.host) ? nil : descriptor.host
                            }
                        }
                }
            } header: {
                Text("Trusted relays")
            } footer: {
                Text("Bundled with this app build and signed under its code-signature. We dial all of them in parallel; the first one that reaches your contact delivers, the others drop the duplicate. Tap a row for the full onion address and any error detail.")
            }

            Section {
                ReconnectButton(store: store)
            } footer: {
                Text("Closes every relay socket and dials again. Tor stays up if it was already bootstrapped — the second connect cycle is sub-5 seconds.")
            }

            Section {
                TextField("custom host (leave empty for trusted)", text: $draft)
                    .hardenedTextInput()
                    .keyboardType(.URL)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
            } header: {
                Text("Custom relay (advanced)")
            } footer: {
                Text("Empty = use the trusted fleet above. Non-empty = collapse to this single host (a community v3 onion, etc.). Port stays 7777. Tor-only — clearnet hosts are refused.")
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Relays")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Save") {
                    if store.setRelayHost(draft) {
                        dismiss()
                    } else {
                        saveError = String(localized: "This isn’t a valid Tor v3 onion address. Pizzini routes all relay traffic through Tor, so the custom host must be a 56-character v3 onion ending in `.onion`. Clearnet hosts, IP addresses, and i2p addresses are rejected to keep the Tor-only posture intact.", comment: "Message of an alert in Settings, Relays, when the entered custom relay address is rejected")
                    }
                }
                .disabled(draft == store.state.relayHost)
            }
        }
        .alert("Relay host rejected", isPresented: Binding(
            get: { saveError != nil },
            set: { if !$0 { saveError = nil } }
        )) {
            Button("OK", role: .cancel) { saveError = nil }
        } message: {
            Text(saveError ?? "")
        }
    }

    @ViewBuilder
    private func relayRow(_ descriptor: RelayDescriptor) -> some View {
        let state = clientState(for: descriptor)
        let isExpanded = (expanded == descriptor.host)
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: PizziniStyle.inset) {
                Image(systemName: "antenna.radiowaves.left.and.right")
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 4) {
                    Text(descriptor.displayLabel).font(.headline)
                    Text(shortOnion(descriptor.host))
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                    statusBadge(state, refused: store.pqRefusals[descriptor.host] != nil)
                }
                Spacer(minLength: 0)
                Image(systemName: isExpanded ? "chevron.down" : "chevron.forward")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
            .frame(minHeight: PizziniStyle.target)
            if isExpanded {
                VStack(alignment: .leading, spacing: 4) {
                    Text(descriptor.host)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                    // `Text("Port \(port)")` would let SwiftUI apply
                    // locale-specific grouping to the integer (e.g.
                    // de_DE renders 7777 as "7.777"). `verbatim`
                    // forces literal string interpolation, no
                    // localization.
                    Text(verbatim: String(localized: "Port \(String(descriptor.port))", comment: "Detail line of an expanded relay row in Settings. The placeholder is the network port number, written without digit grouping"))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    if let refusal = store.pqRefusals[descriptor.host], case .failed = state {
                        Text(ChatStore.pqRefusalText(refusal))
                            .font(.caption)
                            .foregroundStyle(.orange)
                    } else {
                        Text(stateDetail(state))
                            .font(.caption)
                            .foregroundStyle(stateDetailColor(state))
                    }
                }
                .padding(.leading, 34)
                .padding(.top, 2)
            }
        }
    }

    /// Display only the first 12 chars of the onion's vanity prefix +
    /// `…onion` — the full 56-char base32 string is read-only metadata,
    /// not actionable for the user. Tapping the row in a future
    /// iteration could expand to the full address for QR sharing.
    private func shortOnion(_ host: String) -> String {
        let h = host
        if h.count <= 18 { return h }
        return String(h.prefix(12)) + "…" + (h.hasSuffix(".onion") ? "onion" : "")
    }

    /// Map a per-relay `RelayClient.State` to a small dot + label.
    @ViewBuilder
    private func statusBadge(_ state: RelayClient.State?, refused: Bool = false) -> some View {
        let (color, label): (Color, String) = {
            if refused, case .failed = state { return (.orange, ChatStore.pqRefusalBadge) }
            switch state {
            case .connected:                  return (.green, String(localized: "connected", comment: "Short status next to a relay in Settings, Relays"))
            case .connecting:                 return (.orange, String(localized: "connecting…", comment: "Short status next to a relay in Settings, Relays"))
            case let .connectingToTor(p):     return (.orange, String(localized: "Tor \(p)%", comment: "Short status next to a relay in Settings, Relays, while Tor starts. The placeholder is the progress percentage"))
            case .idle:                       return (.gray, String(localized: "idle", comment: "Short status next to a relay in Settings, Relays"))
            case .failed:                     return (.red, String(localized: "failed", comment: "Short status next to a relay in Settings, Relays"))
            case .none:                       return (.gray, String(localized: "offline", comment: "Short status next to a relay in Settings, Relays when the relay is not being contacted"))
            }
        }()
        HStack(spacing: 6) {
            Circle().fill(color).frame(width: 8, height: 8)
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    /// Expanded-row detail text for a given `RelayClient.State`.
    /// Surfaces failure reasons so the user can act (retry, switch
    /// network, file an issue) instead of just seeing "offline".
    private func stateDetail(_ state: RelayClient.State?) -> String {
        switch state {
        case .connected:
            return String(localized: "Connected. Outbound messages are being broadcast through this relay.", comment: "Detail text of an expanded relay row in Settings, Relays")
        case .connecting:
            return String(localized: "Connecting to this relay through Tor.", comment: "Detail text of an expanded relay row in Settings, Relays")
        case let .connectingToTor(p):
            return String(localized: "Connecting to Tor — \(p)%. First launch can take 5-30 seconds on a healthy network.", comment: "Detail text of an expanded relay row in Settings, Relays. The placeholder is the progress percentage")
        case .idle:
            return String(localized: "Not connected yet. Tap \"Reconnect now\" below to retry.", comment: "Detail text of an expanded relay row in Settings, Relays. The quoted button name must match the Reconnect now button")
        case let .failed(msg):
            return String(localized: "Couldn't connect: \(msg)", comment: "Detail text of an expanded relay row in Settings, Relays after a failure. The placeholder is a technical error description")
        case .none:
            return store.state.relayHost.isEmpty
                ? String(localized: "This relay isn't being contacted. Tap \"Reconnect now\" below to retry.", comment: "Detail text of an expanded relay row in Settings, Relays. The quoted button name must match the Reconnect now button")
                : String(localized: "Bundled fleet disabled: a Custom relay is set below. Clear it to re-enable the fleet.", comment: "Detail text of an expanded relay row in Settings, Relays when a custom relay replaces the bundled relays")
        }
    }

    private func stateDetailColor(_ state: RelayClient.State?) -> Color {
        if case .failed = state { return .red }
        if case .none = state { return .orange }
        return .secondary
    }

    /// Look up the per-client state for this descriptor. Reads the
    /// observable `ChatStore.perRelayState` dict so SwiftUI redraws
    /// the row badge live as the client crosses through
    /// `.connectingToTor → .connecting → .connected`. Returns `nil`
    /// when the user is in BYO mode (the bundled fleet isn't being
    /// dialled at all) or the descriptor isn't mounted yet.
    private func clientState(for descriptor: RelayDescriptor) -> RelayClient.State? {
        let isFleetMode = store.state.relayHost.isEmpty
        guard isFleetMode else { return nil }
        return store.perRelayState[descriptor.host]
    }
}

/// Destructive actions live here, one navigation level below the
/// settings root, with explicit confirmation dialogs. Two intents
/// (navigate here + tap destructive + confirm) before anything
/// dangerous happens.
private struct AdvancedScreen: View {
    @Bindable var store: ChatStore
    @Environment(\.dismiss) private var dismiss

    @State private var confirmDeleteAllChats = false
    @State private var confirmReset = false
    @State private var confirmError: String?

    var body: some View {
        Form {
            Section {
                Button(role: .destructive) {
                    confirmDeleteAllChats = true
                } label: {
                    Label("Delete all chats", systemImage: "trash")
                }
            } footer: {
                Text("Wipes every chat log. Contacts and sessions stay.")
            }

            Section {
                Button(role: .destructive) {
                    confirmReset = true
                } label: {
                    Label("Reset identity", systemImage: "arrow.counterclockwise")
                }
            } footer: {
                Text("Generates a fresh keypair and wipes contacts and chats. Every contact must scan you again.")
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Advanced")
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog(
            "Delete every chat log?",
            isPresented: $confirmDeleteAllChats,
            titleVisibility: .visible,
        ) {
            Button("Delete all chats", role: .destructive) {
                store.deleteAllChats()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Contacts stay paired. Only the message history is wiped.")
        }
        .confirmationDialog(
            "Reset your identity?",
            isPresented: $confirmReset,
            titleVisibility: .visible,
        ) {
            Button("Reset identity", role: .destructive) {
                // The dialog is not proof of who taps it: the device owner
                // confirms before the identity is erased.
                PresenceGate.live.perform(
                    reason: String(localized: "Confirm it is you before your identity is reset", comment: "Reason line in the Face ID or passcode prompt before the identity is reset"),
                    message: $confirmError,
                ) {
                    store.resetIdentity()
                    // Pop AdvancedScreen back to Settings. The user can
                    // tap back once more to see the now-empty contacts
                    // list. We deliberately don't pop all the way to root
                    // because that would require threading a NavigationPath
                    // closure through three layers — for an action the
                    // user has already double-confirmed (tap → dialog →
                    // confirm), the extra back-tap is fine.
                    dismiss()
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("All contacts, sessions, and chats will be erased. Peers will need to scan you again.")
        }
        .alert(
            Text(verbatim: PresenceGate.couldNotConfirm),
            isPresented: Binding(get: { confirmError != nil }, set: { if !$0 { confirmError = nil } }),
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(verbatim: confirmError ?? "")
        }
    }
}

/// Settings → Relays → "Reconnect now" row with live state feedback.
///
/// The plain `Button { store.forceReconnectRelays() }` it replaced
/// gave the user no signal that anything happened on tap. Re-tapping
/// while a reconnect was already in flight silently no-op'd (the
/// store guards against teardown-mid-dial), making the affordance
/// read as broken. This row mirrors `store.relayState` directly so
/// the four phases — idle / reconnecting / succeeded / failed — each
/// have a distinct visual.
///
/// Phases:
///   • `.connected` (steady state) → "Reconnect now" + arrow,
///     accent-tinted icon, enabled.
///   • `.idle` / `.connecting` / `.connectingToTor(progress:)` →
///     ProgressView spinner + "Reconnecting…" (or "Connecting via
///     Tor… 75%" when the bootstrap reports a percentage). Disabled
///     so a panic tap-tap-tap can't tear down a healthy in-flight
///     handshake.
///   • `.failed` → red icon + "Try reconnect" + the relay-side
///     reason as a caption. Enabled so the user can retry.
///   • `.connected` AFTER a tap-initiated reconnect → green
///     checkmark + "Connected" + "All relays online." for 1.5 s
///     before reverting to the steady state. Confirms the action
///     worked instead of leaving the user wondering if anything
///     changed.
///
/// Medium haptic on every tap so the user feels the tap landed
/// even before the on-screen state has time to update.
private struct ReconnectButton: View {
    @Bindable var store: ChatStore
    /// Set on tap, cleared once we see `.connected` after the tap.
    /// Drives the one-shot success animation: without it, opening
    /// Settings while the relay is already `.connected` would show
    /// the green check on first render, which would be confusing.
    @State private var tappedAt: Date? = nil
    /// True for ~1.5 s after a tap-initiated reconnect successfully
    /// lands on `.connected`. Toggled off by a sibling Task.
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var showingSuccess: Bool = false

    var body: some View {
        Button {
            Platform.mediumHaptic()
            tappedAt = Date()
            store.forceReconnectRelays()
        } label: {
            HStack(spacing: 12) {
                statusIcon
                    .frame(width: 22, alignment: .center)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .foregroundStyle(titleTint)
                    if let subtitle {
                        Text(subtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer(minLength: 0)
            }
            .contentShape(Rectangle())
        }
        .disabled(isInFlight || showingSuccess)
        .animation(reduceMotion ? nil : PizziniStyle.feedback, value: showingSuccess)
        .animation(reduceMotion ? nil : PizziniStyle.feedback, value: store.relayState)
        .onChange(of: store.relayState) { _, new in
            handleStateChange(new)
        }
    }

    @ViewBuilder
    private var statusIcon: some View {
        if showingSuccess {
            Image(systemName: "checkmark.circle.fill")
                .foregroundStyle(.green)
        } else {
            switch store.relayState {
            case .connected:
                Image(systemName: "arrow.clockwise")
            case .idle, .connecting, .connectingToTor:
                ProgressView().controlSize(.small)
            case .failed:
                Image(systemName: "arrow.clockwise.circle.fill")
                    .foregroundStyle(.red)
            }
        }
    }

    private var title: String {
        if showingSuccess { return String(localized: "Connected", comment: "Title of the reconnect row in Settings, Relays right after a successful reconnect") }
        switch store.relayState {
        case .connected: return String(localized: "Reconnect now", comment: "Title of the reconnect button in Settings, Relays")
        case .idle, .connecting: return String(localized: "Reconnecting…", comment: "Title of the reconnect row in Settings, Relays while reconnecting")
        case .connectingToTor: return String(localized: "Connecting via Tor…", comment: "Title of the reconnect row in Settings, Relays while Tor starts")
        case .failed: return String(localized: "Try reconnect", comment: "Title of the reconnect button in Settings, Relays after a failure")
        }
    }

    private var titleTint: Color {
        if showingSuccess { return .green }
        switch store.relayState {
        case .failed: return .red
        default: return .primary
        }
    }

    private var subtitle: String? {
        if showingSuccess { return String(localized: "All relays online.", comment: "Subtitle of the reconnect row in Settings, Relays after success") }
        switch store.relayState {
        case .connectingToTor(let progress):
            return progress > 0
                ? String(localized: "Tor \(progress)%", comment: "Subtitle of the reconnect row in Settings, Relays while Tor starts. The placeholder is the progress percentage")
                : String(localized: "Starting Tor…", comment: "Subtitle of the reconnect row in Settings, Relays before Tor reports progress")
        case .connecting, .idle:
            return String(localized: "Connecting through Tor…", comment: "Subtitle of the reconnect row in Settings, Relays while connecting")
        case .failed(let reason):
            return reason.isEmpty ? String(localized: "Couldn't reach any relay.", comment: "Subtitle of the reconnect row in Settings, Relays after a failure without details") : reason
        case .connected:
            return nil
        }
    }

    private var isInFlight: Bool {
        switch store.relayState {
        case .idle, .connecting, .connectingToTor:
            return true
        case .connected, .failed:
            return false
        }
    }

    /// Detect the success transition: state went to `.connected`
    /// and the user had previously tapped Reconnect (so this is
    /// the result of their action, not an unrelated state reach).
    /// Surface the green-check "Connected" copy for 1.5 s, then
    /// revert to the steady "Reconnect now" affordance.
    private func handleStateChange(_ newState: RelayClient.State) {
        guard case .connected = newState else { return }
        guard tappedAt != nil else { return }
        tappedAt = nil
        showingSuccess = true
        Task { @MainActor in
            try? await Task.sleep(for: .milliseconds(1500))
            showingSuccess = false
        }
    }
}
