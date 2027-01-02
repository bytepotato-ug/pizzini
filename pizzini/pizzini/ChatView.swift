import SwiftUI
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif
import QuickLook
#if os(macOS)
import QuickLookUI
#endif

struct ChatView: View {
    @Bindable var store: ChatStore
    let contactID: UUID
    /// Deep-link target from the global search results view. Nil for
    /// the normal contacts-list NavigationLink path. When non-nil,
    /// `onAppear` pre-populates the in-chat find-bar with the query
    /// and scrolls to the cited message so the user lands on the
    /// exact row that matched, with prev/next ready to cycle through
    /// other hits in the same chat.
    let initialFocus: ChatSearch.Focus?

    init(
        store: ChatStore,
        contactID: UUID,
        initialFocus: ChatSearch.Focus? = nil,
    ) {
        self.store = store
        self.contactID = contactID
        self.initialFocus = initialFocus
    }

    @State private var draft = ""
    @State private var renaming = false
    @State private var renameDraft = ""
    @State private var confirmDeleteChat = false
    @State private var confirmDeleteContact = false
    @State private var confirmBlockContact = false
    @State private var showAttachSheet = false
    @State private var showPhotoPicker = false
    @State private var showDocumentPicker = false
    @State private var attachmentDraft: AttachmentDraft?
    /// Reply or edit in progress (at most one of the two is set).
    @State private var replyTarget: PersistedMessage?
    @State private var editTarget: PersistedMessage?
    /// What the composer held before an edit replaced it.
    @State private var draftBeforeEdit = ""
    private let voice = VoiceNoteRecorder.shared
    /// Presents the symmetric safety-number comparison sheet. Driven
    /// either from the ⋯ menu's "Safety number" entry or from a tap on
    /// the `VerificationBanner` shown above the message list whenever
    /// the contact's `verificationState` is not `.verified`.
    @State private var showSafetyNumber = false
    @State private var repairCode: String?
    @State private var showRepairScanner = false
    /// Set to a non-nil section when the user taps an (i) info button
    /// on a tier banner — both pre-send and post-receive surfaces use
    /// this to deep-link into FAQView at the right anchor.
    @State private var faqAnchor: FAQSection?
    @FocusState private var composerFocused: Bool
    /// In-chat find-bar state. Drives a CUSTOM inline search bar
    /// that the body renders at the top of the chat ONLY when
    /// `searchActive` is true. We don't use SwiftUI's `.searchable`
    /// because its `isPresented` binding controls focus, not
    /// visibility — the bar stays mounted under the nav bar
    /// regardless. `currentMatchID` tracks which hit the user has
    /// cycled to (index-by-UUID rather than by integer offset so a
    /// row arriving / TTL-expiring under the user's feet doesn't
    /// shift the highlighted "current match" to the wrong bubble).
    @State private var searchQuery = ""
    @State private var searchActive = false
    @State private var currentMatchID: UUID?
    /// Focuses the inline find-bar TextField the instant the user
    /// taps the toolbar magnifying-glass.
    @FocusState private var searchFocused: Bool
    // iOS 18 ScrollPosition binding for the message list. Two roles:
    //   1. Initial position is `.bottom`, so opening the chat lands
    //      on the latest message without any imperative `scrollTo`.
    //      `.defaultScrollAnchor(.bottom, for: .initialOffset)` on the
    //      ScrollView reads this on first layout.
    //   2. After the user hits Send we call `scrollTo(edge: .bottom)`
    //      explicitly — `.defaultScrollAnchor(.bottom, for: .sizeChanges)`
    //      already keeps an at-bottom user pinned when a new row
    //      lands, but a user who scrolled UP to read history then
    //      tapped Send still needs to see their own message arrive,
    //      and the anchor alone won't yank them down for that case.
    @State private var scrollPosition = ScrollPosition(edge: .bottom)
    /// Whether the message list is currently scrolled at (or within
    /// `atBottomThreshold` of) the absolute bottom. Drives the
    /// WhatsApp/Signal-style jump-to-bottom pill: when false AND
    /// new incoming messages land, we show a floating button
    /// instead of yanking the user out of the history they were
    /// reading. Seeded `true` because `.defaultScrollAnchor(
    /// .bottom, for: .initialOffset)` parks the list at the
    /// bottom on first layout; the `.onScrollGeometryChange`
    /// hook below corrects this on the first scroll event if the
    /// initial layout actually landed elsewhere.
    @State private var isAtBottom = true
    /// Count of incoming `.peer` messages that arrived while the
    /// user was NOT at-bottom. Shown as a badge on the
    /// jump-to-bottom pill — matches the WhatsApp/Signal/Telegram
    /// pattern where the user can see how many new messages are
    /// waiting below before deciding to jump down. Reset to 0
    /// whenever the list scrolls back to the bottom (manually or
    /// programmatically) or the chat is opened anew.
    @State private var unreadWhileScrolledUp = 0
    /// Tracks `contact.log.count` between updates so the
    /// `.onChange` below can compute the delta and count only the
    /// NEW rows. SwiftUI's `.onChange` gives us `oldValue` and
    /// `newValue`, but we also need to read the corresponding
    /// log slice — keeping a mirror here avoids an off-by-one when
    /// multiple frames batch.
    @State private var lastSeenLogCount = 0
    /// How close to the bottom (in points) still counts as
    /// "at the bottom" for the jump-to-bottom pill. A few points
    /// of slack absorbs momentum-scroll overshoots, fractional-
    /// pixel rounding inside `visibleRect`, and the implicit
    /// 12pt of bottom padding on the LazyVStack.
    private static let atBottomThreshold: CGFloat = 24
    @Environment(\.dismiss) private var dismiss

    /// Scanning needs a camera: the Mac app has none and only shows its code.
    private var scanAvailable: Bool {
        #if os(iOS)
        true
        #else
        false
        #endif
    }

    private var contact: Contact? {
        store.state.contacts.first { $0.id == contactID }
    }

    var body: some View {
        if let contact {
            VStack(spacing: 0) {
                if searchActive {
                    customSearchBar
                }
                if !contact.sessionEstablished {
                    pairingBanner(reconnecting: store.contactNeedsNewSession(contact))
                    Divider()
                }
                // Above the message list so the user sees the warning
                // every time they open the chat — not buried in a menu
                // they may never tap. Self-hides once `verifiedAt` is
                // set; no separate dismiss state to manage.
                if store.hasHeldSessionReplacement(for: contact.identityPub) || store.needsPairAgain(for: contact.identityPub) {
                    SessionReplacementBanner(
                        needsPairAgain: store.needsPairAgain(for: contact.identityPub),
                        onShowCode: { repairCode = store.repairCodeText() },
                        onScan: scanAvailable ? { showRepairScanner = true } : nil,
                        onCheckSafetyNumber: { showSafetyNumber = true },
                        onAccept: {
                            if let idx = store.contactIndex(forIdentity: contact.identityPub) {
                                store.acceptHeldSessionReplacement(forContactAt: idx)
                            }
                        },
                        onIgnore: {
                            if let idx = store.contactIndex(forIdentity: contact.identityPub) {
                                store.ignoreHeldSessionReplacement(forContactAt: idx)
                            }
                        },
                    )
                    Divider()
                }
                VerificationBanner(contact: contact) {
                    showSafetyNumber = true
                }
                messages(for: contact)
                    // Bitchat-style panic gesture: three fast taps on
                    // the chat-content area instantly delete this
                    // chat (per-contact log only; contact + session
                    // stay). Gated behind the Settings toggle, off
                    // by default — accidental triggers would silently
                    // destroy history with no undo. `simultaneousGesture`
                    // means scrolling, attachment-row buttons, and
                    // (i)-info taps still work; only the specific
                    // three-taps-in-quick-succession pattern triggers.
                    .simultaneousGesture(
                        TapGesture(count: 3).onEnded {
                            guard store.state.panicModeEnabled else { return }
                            Platform.heavyHaptic()
                            let captured = contact
                            dismiss()
                            store.deleteChat(captured)
                        }
                    )
                    // Single-tap dismisses the keyboard. Same gesture
                    // recogniser shape as the panic three-tap above —
                    // both are simultaneous, so a triple-tap also
                    // dismisses on the first tap (and panic-deletes
                    // on the third). On a single tap, only this fires.
                    .simultaneousGesture(
                        TapGesture(count: 1).onEnded {
                            composerFocused = false
                        }
                    )
            }
            // Composer + (optional) attachment-preview live in a
            // `.safeAreaInset(edge: .bottom)` rather than as the
            // tail of the VStack. Two reasons:
            //
            // 1. Bottom-edge layout. Inside a VStack, the composer
            //    sits ABOVE the home-indicator safe-area inset, with
            //    a visible gap of empty space between composer and
            //    indicator. With `.safeAreaInset`, iOS treats the
            //    composer AS the bottom inset — the composer's
            //    background extends through the indicator area and
            //    the system blurs the indicator over our background,
            //    exactly the pattern Messages / WhatsApp / Signal use.
            // 2. Keyboard. `.safeAreaInset` automatically rises with
            //    the keyboard when the composer's TextField becomes
            //    first responder; no manual keyboard-avoidance code.
            .safeAreaInset(edge: .bottom, spacing: 0) {
                VStack(spacing: 0) {
                    // Find-bar pill sits ABOVE the attachment-preview
                    // banner and the composer whenever the user has
                    // a non-empty query. Decoupled from `searchActive`
                    // (which only tracks search-field focus) so that:
                    //   • a global-search deep-link arrives with the
                    //     pill visible and the cited match highlighted
                    //     EVEN THOUGH the search field is not focused
                    //     (no keyboard hiding the chat content);
                    //   • a user who Cancels the search field to read
                    //     context still sees the prev/next pill, and
                    //     the pill's X is the explicit exit.
                    if !searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        findBar
                        Divider()
                    }
                    if let draft = attachmentDraft {
                        attachmentPreview(draft: draft)
                        Divider()
                    }
                    composer(disabled: !contact.sessionEstablished, contact: contact)
                }
                .background(.bar)
            }
            // Cover chat content during a screen recording or external
            // display. We sit inside the NavigationStack's child view
            // so the nav bar (back button, ⋯ menu) stays interactive —
            // the user can pop back out without seeing what they were
            // reading mirror to a TV.
            .screenCaptureShielded()
            .navigationTitle(contact.displayName)
            .navigationBarTitleDisplayMode(.inline)
            // Hide the floating tab pill while a chat is on screen.
            // The composer + keyboard already own the bottom of the
            // view; leaving the pill visible would either clip the
            // textfield or float over draft text. iOS pops it back in
            // automatically on `.popToRoot`.
            .hidingTabBar()
            .onAppear {
                store.activeSurface = .oneOnOne(peerIdentity: contact.identityPub)
                voice.onFinished = { url, _ in sendVoiceNote(url) }
                store.markRead(contactID: contactID)
                applyInitialFocusIfNeeded(contact: contact)
                // Seed the log-count mirror so the first
                // `.onChange` delta is computed correctly. Without
                // this the very first inbound row after open would
                // be counted as unread even when we're at-bottom.
                lastSeenLogCount = contact.log.count
                // Defensive belt-and-braces on
                // `.defaultScrollAnchor(.bottom, for: .initialOffset)`.
                // That anchor is the right idea but is flaky with
                // a LazyVStack of variable-height rows (attachment
                // bubbles especially) — the first layout can land
                // a few hundred points above the absolute bottom
                // because the lazy stack hadn't yet realised the
                // tail rows when the anchor calculated. One
                // explicit `scrollTo(.bottom)` on the next
                // runloop tick after layout closes the gap with
                // no visible jump on a healthy open and a small
                // correcting nudge when the lazy timing slips.
                // No-animation: we want this to be invisible to
                // the user on the common case.
                Task { @MainActor in
                    // Two ticks: one for the lazy stack to
                    // realise the tail, a second for the anchor
                    // to settle.
                    try? await Task.sleep(nanoseconds: 16_000_000)
                    scrollPosition.scrollTo(edge: .bottom)
                    try? await Task.sleep(nanoseconds: 16_000_000)
                    scrollPosition.scrollTo(edge: .bottom)
                    // Reset the unread tally too — opening a chat
                    // ALWAYS lands you at the bottom, so the badge
                    // count from a prior session should not carry
                    // over.
                    unreadWhileScrolledUp = 0
                }
            }
            .onDisappear {
                voice.leaveScreen()
                voice.onFinished = nil
                if store.activeSurface == .oneOnOne(peerIdentity: contact.identityPub) {
                    store.activeSurface = .none
                }
                store.markRead(contactID: contactID)
            }
            .onChange(of: contact.log.count) { oldValue, newValue in
                store.markRead(contactID: contactID)
                // Count the new INCOMING rows since the last
                // observation. Outgoing rows (`side == .me`) and
                // system rows (`kind == .system`) don't count
                // toward the unread badge — only peer messages
                // the user hasn't seen yet. If the user is
                // already at-bottom the new rows are already on
                // screen, so don't bump the badge.
                defer { lastSeenLogCount = newValue }
                guard !isAtBottom else { return }
                guard newValue > oldValue else { return }
                let delta = newValue - oldValue
                let newRows = contact.log.suffix(delta)
                let incoming = newRows.reduce(0) { count, row in
                    (row.side == .peer && row.kind != .system) ? count + 1 : count
                }
                if incoming > 0 {
                    unreadWhileScrolledUp += incoming
                }
            }
            // When the user edits the query the current match anchors
            // to the newest hit so they read forward into history with
            // ↑. Empty query → no anchor; the find pill disappears.
            // Deliberately NOT also clearing on `searchActive` going
            // false: the user might Cancel the field to read context
            // around the highlighted matches without ending search
            // mode entirely. The find-pill's X button is the explicit
            // exit path; Cancel just unfocuses the bar.
            .onChange(of: searchQuery) { _, _ in
                landOnNewestMatch(in: contact.log)
            }
            // NB: the `.confirmationDialog` for the paperclip lives on
            // the paperclip button itself (see `composer`) so iOS uses
            // the button as the popover anchor. Attaching it here at
            // the body level made the popover float at the top of the
            // screen with the arrow pointing nowhere.
            .sheet(item: $faqAnchor) { anchor in
                FAQView(initialSection: anchor) { faqAnchor = nil }
            }
            .attachmentPickers(
                showPhoto: $showPhotoPicker,
                showDocument: $showDocumentPicker,
                onDraft: { attachmentDraft = $0 }
            )
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        if searchActive {
                            // Already open — second tap dismisses.
                            cancelInlineSearch()
                        } else {
                            searchActive = true
                            searchFocused = true
                        }
                    } label: {
                        Image(systemName: "magnifyingglass")
                    }
                    .accessibilityLabel("Find in chat")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Button {
                            showSafetyNumber = true
                        } label: {
                            switch contact.verificationState {
                            case .verified:
                                Label("Safety number (verified)", systemImage: "checkmark.seal.fill")
                            case .scannedUnverified, .pastedUnverified:
                                Label("Verify safety number", systemImage: "checkmark.shield")
                            }
                        }
                        Button {
                            renameDraft = contact.displayName
                            renaming = true
                        } label: { Label("Rename", systemImage: "pencil") }
                        // Submenu label embeds the current selection
                        // ("Expires after — 1 day") so the menu surfaces
                        // state at a glance. SwiftUI's `Menu(_:)` with a
                        // plain String renders the label verbatim,
                        // including the dash + current value.
                        Menu {
                            ForEach(Contact.ttlOptions, id: \.seconds) { opt in
                                Button {
                                    store.setContactTTL(contact, seconds: opt.seconds)
                                } label: {
                                    if contact.ttlSeconds == opt.seconds {
                                        Label(opt.label, systemImage: "checkmark")
                                    } else {
                                        Text(opt.label)
                                    }
                                }
                            }
                        } label: {
                            // Build the menu label as composed Text so
                            // both the constant prefix and the current
                            // TTL token route through Localizable.strings
                            // (LocalizedStringKey, not String). The
                            // previous Label(_:systemImage:) overload
                            // bound to the StringProtocol-taking
                            // initialiser when given a Swift String,
                            // skipping the bundle lookup entirely and
                            // leaving German users with English copy.
                            Label {
                                Text("Expires after — \(currentTTLText(contact.ttlSeconds))")
                            } icon: {
                                Image(systemName: "hourglass")
                            }
                        }
                        // Read-receipts: three-state per-chat override.
                        // The submenu mirrors Apple's standard "On /
                        // Off / Default" pattern (Mail's notification
                        // settings use the same shape). The submenu's
                        // own label inlines the resolved current state
                        // so the user doesn't have to expand to see
                        // what it's set to.
                        Menu {
                            Button {
                                store.setReadReceiptsMode(contact, mode: .followDefault)
                            } label: {
                                let stateText: Text = store.state.defaultReadReceiptsEnabled
                                    ? Text("On")
                                    : Text("Off")
                                if contact.readReceiptsMode == .followDefault {
                                    Label {
                                        Text("Default — \(stateText)")
                                    } icon: {
                                        Image(systemName: "checkmark")
                                    }
                                } else {
                                    Text("Default — \(stateText)")
                                }
                            }
                            Button {
                                store.setReadReceiptsMode(contact, mode: .alwaysOn)
                            } label: {
                                if contact.readReceiptsMode == .alwaysOn {
                                    Label("Always on for this chat", systemImage: "checkmark")
                                } else {
                                    Text("Always on for this chat")
                                }
                            }
                            Button {
                                store.setReadReceiptsMode(contact, mode: .alwaysOff)
                            } label: {
                                if contact.readReceiptsMode == .alwaysOff {
                                    Label("Always off for this chat", systemImage: "checkmark")
                                } else {
                                    Text("Always off for this chat")
                                }
                            }
                        } label: {
                            // Same Label-with-Text pattern as the TTL
                            // row above: the embedded `Text("On")` /
                            // `Text("Off")` are LocalizedStringKey
                            // literals so the substitution goes
                            // through the bundle.
                            Label {
                                readReceiptsMenuLabelText(contact: contact)
                            } icon: {
                                Image(systemName: "eye")
                            }
                        }
                        Button {
                            store.setContactMuted(contact, muted: contact.mutedAt == nil)
                        } label: {
                            if contact.mutedAt != nil {
                                Label("Unmute", systemImage: "bell.fill")
                            } else {
                                Label("Mute", systemImage: "bell.slash")
                            }
                        }
                        Button(role: .destructive) {
                            confirmDeleteChat = true
                        } label: { Label("Delete chat", systemImage: "trash") }
                        Button(role: .destructive) {
                            confirmDeleteContact = true
                        } label: { Label("Delete contact", systemImage: "person.crop.circle.badge.minus") }
                        Button(role: .destructive) {
                            confirmBlockContact = true
                        } label: { Label("Block", systemImage: "hand.raised.slash") }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                            .accessibilityLabel("Settings")
                    }
                }
            }
            .sheet(isPresented: Binding(get: { repairCode != nil }, set: { if !$0 { repairCode = nil } })) {
                VStack(spacing: 16) {
                    Text(RepairCode.showHint()).multilineTextAlignment(.center)
                    if let code = repairCode, let card = store.myCard {
                        ContactQRImage(card: card, sideLength: 260, text: code)
                    }
                    Button("Done") { repairCode = nil }.buttonStyle(.borderedProminent)
                }
                .padding(24)
                .screenCaptureShielded()
                .presentationDetents([.medium])
            }
            #if os(iOS)
            .sheet(isPresented: $showRepairScanner) {
                QRScannerView(
                    onScanned: { value in
                        showRepairScanner = false
                        store.pairAgain(withCode: value)
                    },
                    onCancel: { showRepairScanner = false }
                )
            }
            #endif
            .sheet(isPresented: $showSafetyNumber) {
                SafetyNumberView(store: store, contactID: contactID)
                    .screenCaptureShielded()
            }
            .alert("Rename contact", isPresented: $renaming) {
                TextField("name", text: $renameDraft)
                    .hardenedTextInput(autocap: .words)
                Button("Cancel", role: .cancel) {}
                Button("Save") {
                    store.rename(contact, to: renameDraft)
                }
            }
            .confirmationDialog(
                "Delete this chat? Messages disappear; the contact stays.",
                isPresented: $confirmDeleteChat,
                titleVisibility: .visible
            ) {
                Button("Delete chat", role: .destructive) {
                    store.deleteChat(contact)
                }
                Button("Cancel", role: .cancel) {}
            }
            .confirmationDialog(
                "Delete this contact? You'll need to scan their QR again to chat.",
                isPresented: $confirmDeleteContact,
                titleVisibility: .visible
            ) {
                Button("Delete contact", role: .destructive) {
                    let captured = contact
                    dismiss()
                    store.deleteContact(captured)
                }
                Button("Cancel", role: .cancel) {}
            }
            .confirmationDialog(
                "Block this contact? They won't be able to reach you again unless you unblock them. Unlike Delete, blocking persists even if they try to re-pair.",
                isPresented: $confirmBlockContact,
                titleVisibility: .visible
            ) {
                Button("Block", role: .destructive) {
                    let captured = contact.identityPub
                    dismiss()
                    store.blockIdentity(captured)
                }
                Button("Cancel", role: .cancel) {}
            }
        } else {
            // Contact deleted from another path — bounce out.
            Color.clear.onAppear { dismiss() }
        }
    }

    /// Custom inline find-bar. Rolled our own because SwiftUI's
    /// `.searchable` doesn't actually hide its drawer field when
    /// `isPresented` is false — it just unfocuses. Only mounts in
    /// the view tree when `searchActive == true`, so the chat opens
    /// to a clean top edge.
    private var customSearchBar: some View {
        HStack(spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(.secondary)
                TextField("Find in this chat", text: $searchQuery)
                    .textFieldStyle(.plain)
                    .focused($searchFocused)
                    .submitLabel(.search)
                    .hardenedTextInput()
                if !searchQuery.isEmpty {
                    Button {
                        searchQuery = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                    .accessibilityLabel("Clear search")
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(Color(.secondarySystemBackground))
            .clipShape(RoundedRectangle(cornerRadius: 10))
            Button("Cancel") {
                cancelInlineSearch()
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(Color(.systemBackground))
        .overlay(alignment: .bottom) { Divider() }
    }

    private func cancelInlineSearch() {
        searchActive = false
        searchQuery = ""
        currentMatchID = nil
        searchFocused = false
    }

    /// Inline current state for the parent "Read receipts" menu row,
    /// e.g. `Read receipts — Default (On)` or `Read receipts — On
    /// for this chat`. Returns `Text` (not `String`) so every
    /// segment goes through LocalizedStringKey lookup — the
    /// earlier String-returning helper made the parent Label bind
    /// to its StringProtocol overload and skip the bundle.
    private func readReceiptsMenuLabelText(contact: Contact) -> Text {
        switch contact.readReceiptsMode {
        case .followDefault:
            let stateText: Text = store.state.defaultReadReceiptsEnabled
                ? Text("On")
                : Text("Off")
            return Text("Read receipts — Default (\(stateText))")
        case .alwaysOn:
            return Text("Read receipts — On for this chat")
        case .alwaysOff:
            return Text("Read receipts — Off for this chat")
        }
    }

    /// Map a TTL in seconds to its short user-facing label as a
    /// LocalizedStringKey-rendered `Text`. The preset rows from
    /// `Contact.ttlOptions` are localised by their label key
    /// (with the "(recommended)" annotation stripped); the
    /// fallback "Nh" / "Nd" form uses the bundle for the "h" / "d"
    /// suffix so a German build can render "12h" → "12 Std".
    private func currentTTLText(_ seconds: UInt32) -> Text {
        if let match = Contact.ttlOptions.first(where: { $0.seconds == seconds }) {
            return Text(match.shortLabel)
        }
        let hours = Int(seconds) / 3600
        if hours >= 24 {
            let days = hours / 24
            return Text("\(days) days")
        } else {
            return Text("\(hours) hours")
        }
    }

    /// `reconnecting`: the contact was paired before and its session is being set up again on its own (after a restore or a
    /// detected rollback), so there is nothing to scan.
    private func pairingBanner(reconnecting: Bool) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "hourglass")
                .foregroundStyle(.orange)
            Group {
                if reconnecting {
                    Text("Setting up a new secure session…", comment: "Banner at the top of a one-to-one chat after a restore, while a new secure session with the contact is set up automatically")
                } else {
                    Text("Waiting for them to scan you back…")
                }
            }
                .font(.caption)
            Spacer()
        }
        .padding(.horizontal)
        .padding(.vertical, 8)
        .background(Color.orange.opacity(0.10))
    }

    private func messages(for contact: Contact) -> some View {
        ScrollView {
            LazyVStack(spacing: 12) {
                if contact.log.isEmpty {
                    Group {
                        if contact.sessionEstablished {
                            Text("Say hi.")
                        } else if store.contactNeedsNewSession(contact) {
                            Text("Setting up a new secure session with this contact. This happens on its own and can take a few hours.", comment: "Empty one-to-one chat after a restore, while a new secure session with the contact is set up automatically")
                                .multilineTextAlignment(.center)
                                .padding(.horizontal)
                        } else {
                            Text("Pairing in progress.")
                        }
                    }
                        .foregroundStyle(.secondary)
                        .padding(.top, 48)
                }
                ForEach(contact.log) { entry in
                    let showReads = contact.effectiveReadReceiptsEnabled(
                        globalDefault: store.state.defaultReadReceiptsEnabled,
                    )
                    let peerHasRead = showReads && entry.readAt != nil
                    let full = rowFullStatus(forEntry: entry, peerHasRead: peerHasRead)
                    ChatRow(
                        entry: entry,
                        status: rowStatus(forEntry: entry),
                        fullStatus: full,
                        attachmentProgress: attachmentSendProgress(forEntry: entry, status: full),
                        onRetry: rowRetryAction(forEntry: entry, status: full),
                        onTryAgain: rowTryAgainAction(forEntry: entry, status: full),
                        resolveURL: { info in store.attachmentURL(for: info) },
                        previewMode: store.state.attachmentPreviewMode,
                        onInfoTap: { section in faqAnchor = section },
                        // In-chat find: when the user has an active
                        // query, every matched bubble gets a yellow
                        // AttributedString highlight on the matched
                        // substrings, AND the currently-focused match
                        // (the one prev/next is anchored to) gets an
                        // extra outer orange ring so the user can see
                        // WHERE in the list they just jumped to.
                        // Decoupled from `searchActive` so a deep-link
                        // arrival shows highlights even when the
                        // search field isn't focused.
                        highlightQuery: searchQuery,
                        isFocusedMatch: entry.id == currentMatchID,
                        // Render-time gate: the eye glyph only shows
                        // when the user currently honours receipts
                        // for THIS chat (per-chat override OR
                        // global default). The on-disk `readAt`
                        // is independent so toggling back on
                        // restores the eye without reissuing
                        // anything on the wire.
                        showReadReceipts: showReads,
                        quote: quote(for: entry, in: contact),
                        actions: rowActions(for: entry, contact: contact),
                    ).id(entry.id)
                }
            }
            .padding(.horizontal)
            .padding(.vertical, 12)
        }
        // The three iOS 18 scroll primitives that together replace the
        // old `ScrollViewReader` + 1pt-bottom-anchor + deferred
        // `proxy.scrollTo` workaround:
        //
        //   • `.initialOffset = .bottom` — open the chat with the last
        //     row already in view. Replaces `onAppear { scrollToBottom }`,
        //     which fired one runloop tick after layout and so visibly
        //     "jumped" on first appearance.
        //   • `.sizeChanges = .bottom` — keep the bottom of visible
        //     content stable when the ScrollView's viewport OR content
        //     size changes. Two cases this matters for:
        //       (a) Keyboard rises → bottom safe-area inset grows →
        //           viewport shrinks. The anchor keeps the bottom row
        //           visible just above the composer-on-keyboard instead
        //           of letting it slide behind. This is the core fix
        //           for the "keyboard rises, latest message vanishes"
        //           complaint.
        //       (b) A new row lands. If the user was at-bottom, the
        //           new row scrolls into view. If the user was scrolled
        //           up reading history, they STAY where they are — the
        //           anchor preserves the visible content rather than
        //           yanking them down. The old `onChange(log.count)`
        //           pull-to-bottom did yank, and that misbehavior is
        //           a regression we're fixing here.
        //   • `.scrollPosition($scrollPosition)` — programmatic hook so
        //     `sendDraft` can `scrollTo(edge: .bottom)` AFTER a user-
        //     initiated send. Covers the edge case where the user
        //     scrolled up, then tapped the composer + Send: the
        //     sizeChanges anchor won't reveal the new row on its own
        //     because it preserves the user's position; this jumps to
        //     bottom so they always see their own message land.
        .defaultScrollAnchor(.bottom, for: .initialOffset)
        .defaultScrollAnchor(.bottom, for: .sizeChanges)
        .scrollPosition($scrollPosition)
        .scrollDismissesKeyboard(.interactively)
        // Track "is the bottom of the content currently visible?"
        // by comparing the visible region's bottom edge against
        // the total content height. `visibleRect.maxY` is the
        // y-coordinate (in content space) of the bottom of the
        // currently-visible region; SwiftUI computes it AFTER
        // applying `contentInsets` (which here include the
        // composer's `.safeAreaInset(.bottom)` and the keyboard
        // when it rises). The earlier `contentOffset` formula
        // didn't, so a user parked at the visual bottom showed
        // up as "scrolled up" — leaving the pill permanently
        // visible. visibleRect.maxY is the right primitive.
        .onScrollGeometryChange(for: Bool.self) { geom in
            geom.visibleRect.maxY >= geom.contentSize.height - Self.atBottomThreshold
        } action: { _, atBottom in
            isAtBottom = atBottom
            if atBottom {
                // Reaching the bottom clears the unread tally —
                // the user can see the new rows now. Matches
                // WhatsApp/Signal: the pill counter resets the
                // instant you arrive at the bottom, whether you
                // tapped the pill, manually scrolled, or sent a
                // message.
                unreadWhileScrolledUp = 0
            }
        }
        // Floating jump-to-bottom pill (WhatsApp/Signal/Telegram
        // pattern). Visible only when the user is scrolled up
        // reading history. Tapping animates to the bottom and
        // clears the unread tally (via the at-bottom callback
        // above). Padded so it floats clear of the composer.
        .overlay(alignment: .bottomTrailing) {
            jumpToBottomPill
                .padding(.trailing, 16)
                .padding(.bottom, 12)
        }
    }

    /// Circular jump-to-bottom button with optional unread badge.
    /// Visible only when the user is scrolled away from the
    /// bottom — at-bottom it's invisible AND non-interactive
    /// (no SwiftUI ghost hit-target eating composer taps).
    /// `unreadWhileScrolledUp` drives the orange badge; zero
    /// hides the badge but keeps the chevron button so the user
    /// can still jump down manually when scrolled up with no
    /// new traffic.
    @ViewBuilder
    private var jumpToBottomPill: some View {
        if !isAtBottom {
            Button {
                withAnimation {
                    scrollPosition.scrollTo(edge: .bottom)
                }
                // Optimistic clear; the at-bottom callback will
                // reassert this once layout settles, but the
                // visual response is instant.
                unreadWhileScrolledUp = 0
            } label: {
                ZStack(alignment: .topTrailing) {
                    Image(systemName: "chevron.down.circle.fill")
                        .font(.system(size: 36))
                        .foregroundStyle(.primary, .regularMaterial)
                        .shadow(radius: 2, y: 1)
                    if unreadWhileScrolledUp > 0 {
                        Text("\(unreadWhileScrolledUp)")
                            .font(.caption2.bold().monospacedDigit())
                            .foregroundStyle(Color(.systemBackground))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 2)
                            .background(Color.accentColor, in: Capsule())
                            // Sits just outside the top-right of
                            // the chevron. The offset is hand-
                            // tuned to mirror Telegram's badge
                            // placement on a 36pt SF Symbol.
                            .offset(x: 6, y: -6)
                            .accessibilityHidden(true)
                    }
                }
                .frame(minWidth: PizziniStyle.target, minHeight: PizziniStyle.target)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(
                unreadWhileScrolledUp > 0
                    ? "\(unreadWhileScrolledUp) new messages, jump to bottom"
                    : "Jump to bottom"
            )
            .transition(.opacity.combined(with: .scale(scale: 0.85)))
        }
    }

    private func composer(disabled: Bool, contact: Contact) -> some View {
        // Layout / styling lives in `MessageComposer`; this call-site
        // only owns the placeholder copy (caption vs message), the
        // send action, and the attachment-dialog buttons.
        MessageComposer(
            draft: $draft,
            showAttachSheet: $showAttachSheet,
            placeholder: attachmentDraft == nil ? "type a message" : "add a caption (optional)",
            composerDisabled: disabled,
            sendDisabled: !canSend,
            onSend: { sendDraft(contact: contact) },
            attachDialog: {
                Button("Photo or video") { showPhotoPicker = true }
                Button("File") { showDocumentPicker = true }
                Button("Cancel", role: .cancel) {}
            },
            focused: $composerFocused,
            banner: composerBanner(contact: contact),
            onCancelBanner: { cancelBanner() },
            voice: voice,
        )
    }

    // MARK: - Message actions

    private func quote(for entry: PersistedMessage, in contact: Contact) -> ReplyQuote? {
        guard let target = entry.replyTo, entry.deletedAt == nil else { return nil }
        return ReplyQuoteResolver.resolve(target, in: contact.log, repliedAt: entry.timestamp) { row in
            row.side == .me
                ? String(localized: "You", comment: "Name shown for the user's own message in the quote above a reply")
                : contact.displayName
        }
    }

    private func rowActions(for entry: PersistedMessage, contact: Contact) -> MessageRowActions? {
        guard entry.kind != .system else { return nil }
        var a = MessageRowActions()
        a.deleteUnconfirmed = entry.deletedAt != nil && store.isDeleteUnconfirmed(rowId: entry.id)
        if entry.deletedAt == nil, contact.sessionEstablished {
            a.onReply = {
                editTarget = nil
                replyTarget = entry
                composerFocused = true
            }
            a.onReact = { emoji in _ = store.react(emoji, to: entry, contact: contact) }
            a.onEdit = {
                if editTarget == nil { draftBeforeEdit = draft }
                replyTarget = nil
                editTarget = entry
                draft = entry.text
                composerFocused = true
            }
            a.onDeleteForEveryone = { _ = store.deleteForEveryone(entry, contact: contact) }
        }
        a.onDeleteForMe = { store.deleteForMe(entry, contact: contact) }
        return a
    }

    private func composerBanner(contact: Contact) -> ComposerBanner? {
        if let edit = editTarget {
            return ComposerBanner(
                kind: .edit,
                title: String(localized: "Editing message", comment: "Title of the banner above the message field while the user edits a sent message"),
                preview: ReplyQuoteResolver.snippet(of: edit),
            )
        }
        if let reply = replyTarget {
            let name = reply.side == .me
                ? String(localized: "yourself", comment: "Used in the reply banner when the user replies to their own message: Replying to yourself")
                : contact.displayName
            return ComposerBanner(
                kind: .reply,
                title: String(localized: "Replying to \(name)", comment: "Title of the banner above the message field while the user writes a reply. The placeholder is the name of the person being replied to"),
                preview: ReplyQuoteResolver.snippet(of: reply),
            )
        }
        return nil
    }

    private func cancelBanner() {
        if editTarget != nil { draft = draftBeforeEdit; draftBeforeEdit = "" }
        editTarget = nil
        replyTarget = nil
    }

    /// The recorder hands over a finished recording. Returns true only
    /// when the send pipeline accepted it; on false the recorder keeps the
    /// recording as a draft, so a voice message is never lost silently.
    private func sendVoiceNote(_ url: URL) -> Bool {
        guard Unlock.shared.requireFullUse(),
              let contact, store.canSendFileNow(to: contact),
              let data = try? Data(contentsOf: url, options: [.mappedIfSafe]),
              // Fail closed here, while the recording can still be kept.
              (try? MetadataStripper.stripped(data, filename: VoiceNote.filename, mimeType: VoiceNote.mime)) != nil,
              store.sendFile(
                  url, to: contact, caption: nil,
                  prefetched: data, mimeOverride: VoiceNote.mime,
              )
        else { return false }
        jumpToBottomOnSend()
        return true
    }

    /// Send is enabled if there's an attachment OR a non-blank caption.
    /// "Bare attachment with empty caption" is a perfectly valid send.
    private var canSend: Bool {
        if attachmentDraft != nil { return true }
        return !draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    /// Pre-send banner: filename + size + tier-appropriate warning. NO
    /// image preview — the brief is explicit, parser surface is the
    /// thing we're avoiding. Filename + system icon only.
    private func attachmentPreview(draft: AttachmentDraft) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 12) {
                Image(systemName: iconName(forTier: draft.tier))
                    .foregroundStyle(iconColor(forTier: draft.tier))
                    .font(.title2)
                VStack(alignment: .leading, spacing: 2) {
                    Text(draft.filename)
                        .font(.subheadline)
                        .fixedSize(horizontal: false, vertical: true)
                    Text("\(draft.displaySize) • \(tierLabel(draft.tier))")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button(role: .destructive) {
                    discardAttachmentDraft()
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Remove attachment")
            }
            if let warning = AttachmentCopy.attachWarning(forTier: draft.tier) {
                HStack(alignment: .top, spacing: 6) {
                    Text(warning)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if let anchor = AttachmentCopy.attachFaqAnchor(forTier: draft.tier) {
                        Button {
                            faqAnchor = anchor
                        } label: {
                            Image(systemName: "info.circle")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("More info")
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(Color.yellow.opacity(0.15))
                )
            }
        }
        .padding(.horizontal)
        .padding(.vertical, 10)
        .background(Color(uiColor: .secondarySystemBackground))
    }

    private func iconName(forTier tier: AttachmentTier) -> String {
        switch tier {
        case .textFamily: return "doc.text"
        case .archive: return "doc.zipper"
        case .mediaStripAndWarn: return "photo"
        case .authorLeakingDoc: return "doc.richtext"
        case .codeOnTap: return "exclamationmark.triangle.fill"
        }
    }

    private func iconColor(forTier tier: AttachmentTier) -> Color {
        switch tier {
        case .codeOnTap: return .red
        case .mediaStripAndWarn, .authorLeakingDoc: return .orange
        default: return .secondary
        }
    }

    private func tierLabel(_ tier: AttachmentTier) -> String {
        switch tier {
        case .textFamily: return String(localized: "text", comment: "Attachment kind shown after the file size in the attachment preview above the message box, for example 12 KB bullet text")
        case .archive: return String(localized: "archive", comment: "Attachment kind shown after the file size in the attachment preview, for archives such as ZIP files")
        case .mediaStripAndWarn: return String(localized: "media", comment: "Attachment kind shown after the file size in the attachment preview, for photos and videos")
        case .authorLeakingDoc: return String(localized: "document", comment: "Attachment kind shown after the file size in the attachment preview, for office documents")
        case .codeOnTap: return String(localized: "executable", comment: "Attachment kind shown after the file size in the attachment preview, for executable files")
        }
    }

    private func discardAttachmentDraft() {
        if let url = attachmentDraft?.url {
            AttachmentStaging.remove(url)
        }
        attachmentDraft = nil
    }

    /// Resolve the right OutboxEntry.Status for a chat row. Plain chat
    /// rows look up by their own messageId; attachment rows roll up
    /// across all chunks via OutboxStore.attachmentStatus(forId:).
    /// Kept on the existing ChatStatusIcon surface; the richer
    /// `ChatRowStatus` (with retryable / expired branches) flows
    /// via `rowFullStatus(forEntry:peerHasRead:)` below.
    private func rowStatus(forEntry entry: PersistedMessage) -> OutboxEntry.Status? {
        if entry.kind == .attachment, let aid = entry.attachment?.attachmentId {
            return store.outbox.attachmentStatus(forId: aid)
        }
        return entry.messageId.flatMap { store.outboxEntry(forMessageId: $0)?.status }
    }

    /// Full `ChatRowStatus` for a row: drives the glyph plus the
    /// Retry affordance. Pure mapping lives in
    /// `Outbox.rowStatus(inputs:)`; this is the wiring that
    /// derives the inputs from the persisted entry or — for
    /// chunked attachments — the per-chunk rollup
    /// (`attachmentInputs(forId:...)`). Returns nil for inbound
    /// rows, system rows, and `.me` rows whose outbox entry has
    /// been GC'd.
    private func rowFullStatus(
        forEntry entry: PersistedMessage,
        peerHasRead: Bool,
    ) -> ChatRowStatus? {
        let now = Date()
        if entry.kind == .attachment, let aid = entry.attachment?.attachmentId {
            guard let inputs = store.outbox.attachmentInputs(
                forId: aid, now: now, peerHasRead: peerHasRead,
            ) else { return nil }
            return pizzini.rowStatus(inputs: inputs)
        }
        guard let mid = entry.messageId,
              let outboxEntry = store.outboxEntry(forMessageId: mid)
        else { return nil }
        let inputs = ChatRowStatusInputs.from(
            entry: outboxEntry, now: now, peerHasRead: peerHasRead,
        )
        return pizzini.rowStatus(inputs: inputs)
    }

    /// Send progress (0.0 → 1.0) for an outbound attachment row, or
    /// nil for plain-text rows and inbound rows (U4). Suppressed
    /// once the attachment is delivered so the progress bar
    /// disappears and the row falls back to the standard ✓ glyph.
    private func attachmentSendProgress(
        forEntry entry: PersistedMessage,
        status: ChatRowStatus?,
    ) -> Double? {
        guard entry.kind == .attachment,
              entry.side == .me,
              let aid = entry.attachment?.attachmentId
        else { return nil }
        let counts = store.outbox.attachmentChunkCounts(forId: aid)
        guard counts.total > 0 else { return nil }
        switch status {
        case .delivered, .read: return nil
        default:
            return attachmentProgressPercent(
                chunksAcked: counts.relayed + counts.delivered,
                totalChunks: counts.total,
            )
        }
    }

    /// Build a Retry closure for a stuck pending row. Returns nil
    /// for any other state so the button doesn't render.
    /// Attachments route through `userRetryAttachment(attachmentId:)`
    /// which re-emits only the chunks that never reached a relay.
    private func rowRetryAction(
        forEntry entry: PersistedMessage,
        status: ChatRowStatus?,
    ) -> (() -> Void)? {
        guard case .pending(let retryable) = status, retryable else { return nil }
        if entry.kind == .attachment, let aid = entry.attachment?.attachmentId {
            return { [weak store] in store?.userRetryAttachment(attachmentId: aid) }
        }
        if let mid = entry.messageId {
            return { [weak store] in store?.userRetry(messageId: mid) }
        }
        return nil
    }

    /// Build a Try Again closure for an expired row (S5). Plain
    /// text rows only — chunked attachments aren't covered (the
    /// rollup-expired case is vanishingly rare and out of scope).
    /// `userTryAgainExpired` drops the failed outbox entry and
    /// calls `send(_:to:)` fresh under the current TTL clock.
    private func rowTryAgainAction(
        forEntry entry: PersistedMessage,
        status: ChatRowStatus?,
    ) -> (() -> Void)? {
        guard status == .expired,
              entry.kind != .attachment,
              let mid = entry.messageId else { return nil }
        return { [weak store] in store?.userTryAgainExpired(messageId: mid) }
    }

    private func sendDraft(contact: Contact) {
        // Two paths share this entrypoint: bare-text and attachment+
        // optional-caption. The latter sends one chunked attachment
        // logical message; the caption (if any) is currently embedded
        // as the row's text (sender-side rendering only — receiver gets
        // the attachment row with no caption). A future task can lift
        // the caption into a paired sealed `.chat` envelope so the
        // receiver also sees it; flagged for the maintainer.
        let captionText = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        if let edit = editTarget {
            // Unchanged text is just a cancel. A failed edit keeps the
            // banner and the text so nothing is lost.
            if captionText == edit.text || store.editMessage(edit, newText: captionText, contact: contact) {
                editTarget = nil
                draft = draftBeforeEdit
                draftBeforeEdit = ""
            }
            return
        }
        // Trial over and nothing bought: the draft stays, the unlock screen opens.
        guard Unlock.shared.requireFullUse() else { return }
        if let pending = attachmentDraft {
            store.sendFile(pending.url, to: contact, caption: captionText)
            AttachmentStaging.remove(pending.url)
            attachmentDraft = nil
            draft = ""
            jumpToBottomOnSend()
            return
        }
        guard !captionText.isEmpty else { return }
        if let reply = replyTarget {
            if store.sendReply(captionText, to: reply, contact: contact) {
                replyTarget = nil
                draft = ""
                jumpToBottomOnSend()
            }
            return
        }
        store.send(draft, to: contact)
        draft = ""
        jumpToBottomOnSend()
    }

    /// Jump the chat scroll to the absolute bottom after the user
    /// hit Send. `.defaultScrollAnchor(.bottom, for: .sizeChanges)`
    /// already keeps an at-bottom user pinned through a row append,
    /// but a user who scrolled up to re-read history then sent still
    /// needs to see their own message arrive — the anchor preserves
    /// their reading position, which would otherwise hide the new
    /// row off the bottom of the viewport.
    private func jumpToBottomOnSend() {
        withAnimation { scrollPosition.scrollTo(edge: .bottom) }
    }

    // MARK: - In-chat find-bar

    /// Compact navigation pill docked above the composer when an
    /// in-chat search is active. Shows the current match's 1-based
    /// position out of total matches, with ↑ / ↓ chevrons to cycle.
    /// "No matches" surfaces explicitly so the user knows they're
    /// not just scrolled to an irrelevant spot — the query simply
    /// has zero hits in this chat.
    @ViewBuilder
    private var findBar: some View {
        let matches = matchedIDs(in: contact?.log ?? [])
        HStack(spacing: 14) {
            if matches.isEmpty {
                Text("No matches")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } else {
                let displayIndex = matchedIndex(in: matches).map { $0 + 1 } ?? matches.count
                Text("\(displayIndex) of \(matches.count)")
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button { jumpToPrevMatch(in: matches) } label: {
                Image(systemName: "chevron.up")
            }
            .disabled(matches.isEmpty)
            .accessibilityLabel("Previous match")
            Button { jumpToNextMatch(in: matches) } label: {
                Image(systemName: "chevron.down")
            }
            .disabled(matches.isEmpty)
            .accessibilityLabel("Next match")
            Button {
                // Explicit exit from search mode. Clears the query +
                // current-match-id (which removes the highlights + the
                // pill itself) and unfocuses the search field if it
                // happened to be focused. Separate from the system
                // Cancel button on the search bar so a user who's
                // unfocused the bar to read context can still leave
                // search mode without having to re-focus first.
                searchQuery = ""
                currentMatchID = nil
                searchActive = false
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Exit search")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
    }

    /// All matching message IDs for the current `searchQuery`, in
    /// chronological order. Recomputed on every read so a new row
    /// landing under the user's feet (inbound message, or our own
    /// send) is included immediately; the underlying scan is a
    /// linear pass over the in-RAM log and the cost is negligible.
    /// Driven by `searchQuery` rather than `searchActive` for the
    /// same reason as the highlights and the find-pill: a deep-link
    /// from global search produces a non-empty query without the
    /// search field being focused, and we want prev/next to work
    /// from the moment the chat opens.
    private func matchedIDs(in log: [PersistedMessage]) -> [UUID] {
        ChatSearch.findIDs(in: log, query: searchQuery)
    }

    /// 0-based index of `currentMatchID` within `matches`, or nil if
    /// either is absent or out of sync. Drives the "n of m" pill.
    private func matchedIndex(in matches: [UUID]) -> Int? {
        guard let id = currentMatchID else { return nil }
        return matches.firstIndex(of: id)
    }

    /// On query change, anchor the find-bar to the NEWEST match. The
    /// user reads-forward-from-history pattern: land on the most
    /// recent hit, ↑ goes backward in time. Mirrors the find-bar
    /// behaviour in iMessage / Mail.
    private func landOnNewestMatch(in log: [PersistedMessage]) {
        let matches = matchedIDs(in: log)
        guard let last = matches.last else {
            currentMatchID = nil
            return
        }
        currentMatchID = last
        withAnimation { scrollPosition.scrollTo(id: last, anchor: .center) }
    }

    /// Cycle to the previous (older) match. Wraps to the newest when
    /// already at the oldest, matching browser find-in-page.
    private func jumpToPrevMatch(in matches: [UUID]) {
        guard !matches.isEmpty else { return }
        let current = matchedIndex(in: matches) ?? matches.count - 1
        let prev = (current - 1 + matches.count) % matches.count
        currentMatchID = matches[prev]
        withAnimation { scrollPosition.scrollTo(id: matches[prev], anchor: .center) }
    }

    /// Cycle to the next (newer) match. Wraps to the oldest when
    /// already at the newest. Same browser-find semantics.
    private func jumpToNextMatch(in matches: [UUID]) {
        guard !matches.isEmpty else { return }
        let current = matchedIndex(in: matches) ?? 0
        let next = (current + 1) % matches.count
        currentMatchID = matches[next]
        withAnimation { scrollPosition.scrollTo(id: matches[next], anchor: .center) }
    }

    /// Honour an `initialFocus` deep-link from the global search
    /// results: pre-populate the find-bar with the result's query
    /// and scroll-snap to the cited message. Called from `onAppear`
    /// exactly once per view-lifetime; guards on `currentMatchID`
    /// being nil so a programmatic state reset that happens to
    /// re-run `onAppear` doesn't yank the user back to the original
    /// focus row after they cycled away.
    ///
    /// Deliberately does NOT set `searchActive = true`. Activating
    /// the search field would focus its TextField and raise the
    /// keyboard, hiding the chat content the user is trying to
    /// read — and the user tapped a search-result to READ context,
    /// not to keep typing. The find-pill renders off `searchQuery`'s
    /// non-empty value (not `searchActive`), so the user lands with
    /// the cited match highlighted + prev/next ready while the
    /// chat itself stays unobscured. They can tap the toolbar
    /// magnifying-glass any time to refine the query.
    private func applyInitialFocusIfNeeded(contact: Contact) {
        guard let focus = initialFocus, currentMatchID == nil else { return }
        searchQuery = focus.query
        let matches = ChatSearch.findIDs(in: contact.log, query: focus.query)
        let target = matches.contains(focus.messageID) ? focus.messageID
            : matches.last ?? focus.messageID
        currentMatchID = target
        // Defer the scrollTo to the next runloop tick so the
        // LazyVStack has measured the rows that just became visible
        // before ScrollPosition is asked to jump. Without the defer
        // the position binding sometimes computes against pre-layout
        // offsets and the target row lands clipped under the
        // nav-bar search drawer.
        DispatchQueue.main.async {
            withAnimation {
                scrollPosition.scrollTo(id: target, anchor: .center)
            }
        }
    }
}

struct ChatRow: View {
    let entry: PersistedMessage
    let status: OutboxEntry.Status?
    /// Richer per-row status driving affordances next to the
    /// glyph (Retry on a stuck pending row, Try Again on an
    /// expired row, the inline progress bar on a sending
    /// attachment). Nil for inbound rows, system rows, and `.me`
    /// rows whose outbox entry has been GC'd post-delivery.
    let fullStatus: ChatRowStatus?
    /// Send progress for an in-flight chunked attachment: 0.0 → 1.0.
    /// Drives the thin progress bar at the bottom of the bubble
    /// (U4). Nil for plain-text rows, inbound rows, completed
    /// attachments.
    let attachmentProgress: Double?
    /// User taps "Retry" on a stuck-pending row.
    let onRetry: (() -> Void)?
    /// User taps "Try Again" on a TTL-expired row (S5).
    let onTryAgain: (() -> Void)?
    /// Resolves an attachment's sandbox-relative path to the URL of its
    /// stored file. That file is sealed: the URL says where it is and
    /// whether the row still has one, and is never handed to a viewer or the
    /// share menu (those get a short lived copy made on tap). Closure rather
    /// than direct ChatStore access so the row stays cheap to construct in
    /// tests / previews.
    let resolveURL: (AttachmentInfo) -> URL?
    /// Three-tier attachment-preview opt-in. `.off` is the strict
    /// default. `.quickLook` adds the QLPreviewController button.
    /// `.inlineThumbnail` adds the tap-to-decode in-process render.
    let previewMode: AttachmentPreviewMode
    /// Bubble (i) info-button taps up to the parent ChatView so it
    /// can present the FAQ sheet at the right anchor.
    let onInfoTap: ((FAQSection) -> Void)?
    /// In-chat find query. Non-nil → matched substrings in the bubble
    /// text get a yellow AttributedString background; nil → render
    /// the bubble exactly as before. The text content is unchanged
    /// either way; only the visual styling differs.
    let highlightQuery: String?
    /// True when this row is the currently-focused match in the
    /// find-bar's prev/next cycle. Adds an outer orange ring around
    /// the bubble so the user can see WHERE they landed after a
    /// chevron tap, separate from the yellow text-background that
    /// marks every match generically.
    let isFocusedMatch: Bool
    /// Live "do I currently honour read receipts for this chat?"
    /// flag. Used to render-gate the eye glyph: even if the outbox
    /// row's `readAt` is stamped from an earlier window when
    /// receipts were on, the eye disappears the moment the user
    /// toggles receipts off (globally or per-chat). The on-disk
    /// `readAt` is preserved so re-enabling restores the eye
    /// without re-running the wire exchange.
    let showReadReceipts: Bool
    /// Resolved quote for a reply row; nil for ordinary rows.
    let quote: ReplyQuote?
    /// Long-press actions; nil disables the menu (previews, tests).
    let actions: MessageRowActions?

    init(
        entry: PersistedMessage,
        status: OutboxEntry.Status? = nil,
        fullStatus: ChatRowStatus? = nil,
        attachmentProgress: Double? = nil,
        onRetry: (() -> Void)? = nil,
        onTryAgain: (() -> Void)? = nil,
        resolveURL: @escaping (AttachmentInfo) -> URL? = { _ in nil },
        previewMode: AttachmentPreviewMode = .off,
        onInfoTap: ((FAQSection) -> Void)? = nil,
        highlightQuery: String? = nil,
        isFocusedMatch: Bool = false,
        showReadReceipts: Bool = false,
        quote: ReplyQuote? = nil,
        actions: MessageRowActions? = nil
    ) {
        self.entry = entry
        self.status = status
        self.fullStatus = fullStatus
        self.attachmentProgress = attachmentProgress
        self.onRetry = onRetry
        self.onTryAgain = onTryAgain
        self.resolveURL = resolveURL
        self.previewMode = previewMode
        self.onInfoTap = onInfoTap
        self.highlightQuery = highlightQuery
        self.isFocusedMatch = isFocusedMatch
        self.showReadReceipts = showReadReceipts
        self.quote = quote
        self.actions = actions
    }

    var body: some View {
        HStack(alignment: .bottom) {
            // Standard chat-app convention: my messages on the right,
            // peer's on the left. Spacer goes BEFORE my row's content
            // (pushing it right) and AFTER the peer's (leaving it
            // anchored to the leading edge).
            if entry.side == .me { Spacer(minLength: 32) }
            VStack(alignment: entry.side == .me ? .trailing : .leading, spacing: 4) {
                if entry.deletedAt != nil {
                    DeletedMessageContent(mine: entry.side == .me, unconfirmed: actions?.deleteUnconfirmed ?? false)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .background(bubbleColor)
                        .clipShape(RoundedRectangle(cornerRadius: PizziniStyle.bubble, style: .continuous))
                        .messageContextMenu(row: entry, actions: actions)
                } else if entry.kind == .attachment, let info = entry.attachment {
                    VStack(alignment: entry.side == .me ? .trailing : .leading, spacing: 4) {
                        if let quote {
                            ReplyQuoteView(quote: quote)
                                .padding(.horizontal, 12).padding(.vertical, 6)
                                .background(bubbleColor.opacity(0.6))
                                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                        }
                        if VoiceNote.allowsInProcessPlayback(info, mode: previewMode) {
                            VoiceNoteBubble(
                                rowId: entry.id,
                                info: info,
                                bubbleColor: bubbleColor,
                                resolveURL: resolveURL,
                            )
                            .overlay(focusedMatchRing)
                        } else {
                            AttachmentRowCard(
                                info: info,
                                side: entry.side,
                                bubbleColor: bubbleColor,
                                resolveURL: resolveURL,
                                captionText: entry.text,
                                previewMode: previewMode,
                                onInfoTap: onInfoTap,
                                sendProgress: attachmentProgress,
                                progressTint: fullStatus == .failed ? .red : .accentColor,
                            )
                            .overlay(focusedMatchRing)
                        }
                    }
                    .messageContextMenu(row: entry, actions: actions)
                } else {
                    VStack(alignment: .leading, spacing: 6) {
                        if let quote {
                            ReplyQuoteView(quote: quote)
                        }
                        bubbleText
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(bubbleColor)
                    .clipShape(RoundedRectangle(cornerRadius: PizziniStyle.bubble, style: .continuous))
                    .overlay(focusedMatchRing)
                    .messageContextMenu(row: entry, actions: actions)
                }
                if entry.kind != .system, !entry.reactions.visible.isEmpty {
                    ReactionsRow(reactions: entry.reactions.visible) { emoji in
                        actions?.onReact?(emoji)
                    }
                }
                if entry.side == .me, fullStatus == .expired, entry.kind != .system {
                    expiredBanner
                }
                metadata
            }
            if entry.side == .peer { Spacer(minLength: 32) }
        }
    }

    /// Bubble text rendered as plain `Text` when search is inactive,
    /// or as an AttributedString (`SearchHighlight.attributed`) when
    /// the find-bar is engaged. Same font + colour either way — the
    /// only differences are the per-match yellow background runs and
    /// the forced `.primary` foreground inside those runs (so the
    /// match reads against the yellow fill regardless of light/dark
    /// mode).
    @ViewBuilder
    private var bubbleText: some View {
        if let q = highlightQuery,
           !q.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            Text(SearchHighlight.attributed(text: entry.text, query: q))
                .font(.body)
        } else {
            Text(entry.text)
                .font(.body)
        }
    }

    /// Outer orange ring around a focused-match bubble. The rounded
    /// rectangle matches the bubble's own clipShape so the ring sits
    /// flush against the bubble's edge. Drawn ONLY when this row is
    /// the find-bar's current match; for every other matched row the
    /// per-substring yellow text-background is enough signal.
    @ViewBuilder
    private var focusedMatchRing: some View {
        if isFocusedMatch {
            RoundedRectangle(cornerRadius: PizziniStyle.bubble, style: .continuous)
                .strokeBorder(Color.orange, lineWidth: 2)
        }
    }

    private var bubbleColor: Color {
        switch entry.kind {
        case .system: return Color(.tertiarySystemFill)
        case .preKey, .whisper, .attachment:
            // Monochrome: me-bubbles use the more prominent system
            // fill so the eye still parses sender/receiver at a
            // glance, peer-bubbles use the softer one. Both auto-
            // adapt to light/dark. Semantic colours (verified
            // badge, warnings, errors) stay on their own glyphs.
            return entry.side == .me
                ? Color(.systemFill)
                : Color(.secondarySystemFill)
        }
    }

    private var metadata: some View {
        // System rows (e.g. "Session not established yet…") get no
        // metadata — they're the chat layer talking to itself, not a
        // sent message.
        HStack(spacing: 6) {
            if entry.kind != .system {
                Text(timestampText)
                    .foregroundStyle(.secondary)
                if entry.editedAt != nil, entry.deletedAt == nil {
                    Text("edited")
                        .foregroundStyle(.secondary)
                }
            }
            if entry.side == .me, let status, entry.kind != .system {
                // The eye glyph requires BOTH a stamped `readAt`
                // AND the live "send read receipts" setting being
                // effective for this chat. Without the live gate,
                // a user who toggled the setting off would still
                // see eye icons on messages whose `readAt` was
                // stamped during an earlier window when the
                // setting was on (or under a `.alwaysOn` per-chat
                // override that has since been cleared).
                ChatStatusIcon(
                    status: status,
                    read: showReadReceipts && entry.readAt != nil,
                )
            }
            if entry.side == .me,
               case .pending(let retryable) = fullStatus,
               retryable,
               let onRetry,
               entry.kind != .system {
                Button("Retry", action: onRetry)
                    .font(.caption2.weight(.medium))
                    .buttonStyle(.borderless)
                    .tint(.accentColor)
                    .accessibilityLabel("Retry sending this message")
            }
        }
        .font(.caption2)
    }

    /// Inline "Expired — peer was offline too long" banner with a
    /// "Try Again" button. Rendered on outbound rows whose
    /// `fullStatus == .expired`. Tapping Try Again calls
    /// `onTryAgain` which re-queues the message under a fresh
    /// TTL clock (`ChatStore.userTryAgainExpired`). A queued
    /// message that aged out behind an offline peer must NOT
    /// disappear silently — the banner is the user's signal that
    /// the message did not land.
    private var expiredBanner: some View {
        HStack(spacing: 6) {
            Image(systemName: "nosign")
                .foregroundStyle(.red)
            Text("Couldn't deliver — the recipient was offline too long")
                .font(.caption2)
                .foregroundStyle(.secondary)
            if let onTryAgain {
                Button("Try again", action: onTryAgain)
                    .font(.caption2.weight(.medium))
                    .buttonStyle(.borderless)
                    .tint(.accentColor)
                    .accessibilityLabel("Try sending this message again")
            }
        }
    }

    private var timestampText: String {
        entry.timestamp.formatted(date: .omitted, time: .shortened)
    }
}

/// Status indicator glyph for an outbound row. Used by `ChatRow`,
/// `GroupChatBubble`, and `OnboardingView.iconsStep` (the legend
/// that teaches the user what each glyph means). All three render
/// from the SAME `ChatStatusGlyph` view so the legend matches what
/// the user later sees in a real chat row pixel-for-pixel.
///
/// Progression: hourglass → ✓ → ✓✓ → 👁 → ✗. The eye REPLACES the
/// double-check rather than appending — one glyph scale, no
/// redundant "Read" text. Honours `Contact.readReceiptsEnabled`-off
/// by default: with no incoming readAt timestamp the eye never
/// shows, the row stays at the blue double-check.
struct ChatStatusIcon: View {
    let status: OutboxEntry.Status
    let read: Bool

    var body: some View {
        switch status {
        case .pending:   ChatStatusGlyph(kind: .pending)
        case .relayed:   ChatStatusGlyph(kind: .sent)
        case .delivered:
            if read { ChatStatusGlyph(kind: .read) }
            else    { ChatStatusGlyph(kind: .delivered) }
        case .failed:    ChatStatusGlyph(kind: .failed)
        }
    }
}

/// Single source of truth for the five status glyphs. All five
/// render as SF Symbols at the same nominal size so column
/// alignment is consistent without manual baseline tweaks. The
/// double-check (delivered, not yet read) uses two overlapping
/// `checkmark` symbols rather than a Unicode `✓✓` so it stays in
/// the same rendering pipeline as the rest.
struct ChatStatusGlyph: View {
    enum Kind: Sendable, Equatable, CaseIterable {
        case pending, sent, delivered, read, failed

        /// VoiceOver label for the glyph. `.help()` is surfaced only to
        /// pointer hover (iPadOS) and is ignored by VoiceOver, so each
        /// glyph also needs an explicit accessibility label — otherwise
        /// it reads as a bare, unlabeled image and the send status is
        /// invisible to a VoiceOver user.
        var accessibilityLabel: String {
            switch self {
            case .pending:   return String(localized: "Queued, waiting for the connection", comment: "VoiceOver label of the status icon next to a message that has not been sent yet")
            case .sent:      return String(localized: "Sent", comment: "VoiceOver label of the status icon next to a sent message")
            case .delivered: return String(localized: "Delivered to their phone", comment: "VoiceOver label of the status icon next to a delivered message")
            case .read:      return String(localized: "Read", comment: "VoiceOver label of the status icon next to a message the contact has read")
            case .failed:    return String(localized: "Expired before reaching them", comment: "VoiceOver label of the status icon next to a message that expired without being delivered")
            }
        }
    }
    let kind: Kind

    var body: some View {
        glyph.accessibilityLabel(kind.accessibilityLabel)
    }

    @ViewBuilder
    private var glyph: some View {
        switch kind {
        case .pending:
            // Orange to match the other "waiting" hourglass surfaces
            // in the app — the per-contact "waiting for handshake"
            // row badge and the pairing banner above the chat composer
            // both render `hourglass` in orange. Keeping this colour
            // consistent means the user learns one visual association
            // for "waiting" instead of two.
            Image(systemName: "hourglass")
                .foregroundStyle(.orange)
                .help("Queued — waiting for the connection")
        case .sent:
            Image(systemName: "checkmark")
                .foregroundStyle(.secondary)
                .help("Sent")
        case .delivered:
            DoubleCheckmark()
                .foregroundStyle(.blue)
                .help("Delivered to their phone")
        case .read:
            Image(systemName: "eye.fill")
                .foregroundStyle(.blue)
                .help("They read it")
        case .failed:
            Image(systemName: "xmark")
                .foregroundStyle(.red)
                .help("Expired before reaching them")
        }
    }
}

/// Two `checkmark` SF Symbols overlapped to read as a tidy
/// double-tick. The negative `spacing` brings the second check
/// into the first's tail, mimicking the iMessage / WhatsApp
/// rendering without falling back to a Unicode `✓✓` (which
/// renders inconsistently across iOS versions and Dynamic Type
/// sizes). Color is set by the parent via `.foregroundStyle`.
private struct DoubleCheckmark: View {
    var body: some View {
        HStack(spacing: -3) {
            Image(systemName: "checkmark")
            Image(systemName: "checkmark")
        }
    }
}

/// Card view for an attachment chat row. Renders filename + size + an
/// icon, the tier-appropriate warning banner, Save-to-Files, and —
/// only when the user has explicitly opted in — a tier-2 QuickLook
/// button or a tier-3 inline thumbnail. Default tier `.off` keeps the
/// parser surface fully out-of-process (Pegasus 2021 hard rule).
struct AttachmentRowCard: View {
    let info: AttachmentInfo
    let side: ChatBubbleSide
    let bubbleColor: Color
    let resolveURL: (AttachmentInfo) -> URL?
    let captionText: String
    /// Three-tier preview opt-in. `.off` shows filename + Save-to-Files
    /// only. `.quickLook` adds a Preview button that pops
    /// QLPreviewController (Apple XPC). `.inlineThumbnail` adds the
    /// tap-to-decode in-process thumbnail surface (whitelisted MIMEs +
    /// size + magic-byte guards in `AttachmentThumbnail`).
    let previewMode: AttachmentPreviewMode
    /// Bubble taps on the (i) info button up to the parent ChatView
    /// so the FAQ sheet is presented from a single place. Nil means
    /// "no info button" (e.g. a row in a context where deep-linking
    /// to FAQ doesn't make sense).
    let onInfoTap: ((FAQSection) -> Void)?
    /// Send progress 0.0…1.0 for an in-flight chunked attachment
    /// (U4). Nil hides the progress bar entirely (plain rows,
    /// completed attachments, inbound rows).
    let sendProgress: Double?
    /// Tint for the progress bar — accent while sending, red on
    /// failure. The parent ChatRow computes this off `fullStatus`.
    let progressTint: Color

    @State private var presentingShare = false
    @State private var presentingPreview = false
    /// The plaintext copy the open viewer or menu works on. It exists only
    /// from the tap until the sheet or menu closes (see `AttachmentViewCopy`).
    @State private var viewCopyURL: URL?
    @State private var preparingCopy = false

    init(
        info: AttachmentInfo,
        side: ChatBubbleSide,
        bubbleColor: Color,
        resolveURL: @escaping (AttachmentInfo) -> URL?,
        captionText: String,
        previewMode: AttachmentPreviewMode = .off,
        onInfoTap: ((FAQSection) -> Void)? = nil,
        sendProgress: Double? = nil,
        progressTint: Color = .accentColor
    ) {
        self.info = info
        self.side = side
        self.bubbleColor = bubbleColor
        self.resolveURL = resolveURL
        self.captionText = captionText
        self.previewMode = previewMode
        self.onInfoTap = onInfoTap
        self.sendProgress = sendProgress
        self.progressTint = progressTint
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Image(systemName: icon)
                    .font(.title2)
                    .foregroundStyle(iconColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text(info.filename)
                        .font(.subheadline.weight(.medium))
                        .fixedSize(horizontal: false, vertical: true)
                    Text(sizeText)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            if !captionText.isEmpty {
                Text(captionText)
                    .font(.callout)
            }
            // Receive-side banner only on inbound rows — the sender
            // already saw the attach-time warning at compose time, no
            // value re-litigating it on the outbound row.
            if info.isInbound, let banner = receiveBanner {
                bannerView(banner)
            }
            // Tier-3 inline thumbnail. Only renders on inbound rows
            // that pass the format/size guards — outbound rows came
            // from the user's own picker (no parser-surface concern)
            // and unsupported types fall through to the affordance
            // strip below.
            if previewMode == .inlineThumbnail,
               info.isInbound,
               let resolvedURL = resolveURL(info),
               AttachmentThumbnail.canAttempt(
                   filename: info.filename,
                   byteSize: info.byteSize,
                   url: resolvedURL,
               ) {
                InlineThumbnailView(
                    url: resolvedURL,
                    byteSize: info.byteSize,
                    filename: info.filename,
                )
            }
            // Save-to-Files / Preview show on BOTH sides as long as
            // the sandbox copy still exists. The cleanup pass GCs
            // outbound copies after the 7-day TTL same as inbound;
            // post-cleanup the row stays as a chat record but the
            // bytes are gone, and `resolveURL` will return nil.
            if resolveURL(info) != nil {
                HStack(spacing: 8) {
                    saveToFilesButton
                    if previewMode != .off {
                        previewButton
                    }
                }
            }
            // Thin chunk-by-chunk progress bar at the bottom of
            // the bubble while the attachment is sending (U4).
            // Disappears the instant `sendProgress` clears — the
            // caller suppresses it once the attachment is
            // delivered. On failure the parent ChatRow flips
            // `progressTint` red so the user sees WHY the row
            // didn't progress to ✓.
            if let p = sendProgress {
                ProgressView(value: p)
                    .progressViewStyle(.linear)
                    .tint(progressTint)
                    .accessibilityValue(
                        Text("\(Int(p * 100)) percent sent")
                    )
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(bubbleColor)
        .clipShape(RoundedRectangle(cornerRadius: PizziniStyle.bubble, style: .continuous))
        .quickLookPreview(
            $presentingPreview,
            url: viewCopyURL,
            onDismiss: { discardViewCopy() },
        )
    }

    /// Makes the plaintext copy for one tap, then runs `present`. A copy that
    /// cannot be made (the file is gone or does not open) leaves
    /// `viewCopyURL` nil, which the preview sheet shows as "no longer
    /// available".
    private func openViewCopy(then present: @escaping () -> Void) {
        guard !preparingCopy else { return }
        preparingCopy = true
        let source = resolveURL(info)
        Task {
            let url = await AttachmentViewCopy.makeInBackground(from: source)
            preparingCopy = false
            discardViewCopy()
            viewCopyURL = url
            if url == nil {
                presentingPreview = true
            } else {
                present()
            }
        }
    }

    /// Deletes the copy when its sheet or menu has closed. `keep` leaves the
    /// file for the age sweep: an "Open in" target may still be copying it.
    private func discardViewCopy(keep: Bool = false) {
        if let url = viewCopyURL, !keep {
            AttachmentStaging.remove(url)
        }
        viewCopyURL = nil
    }

    /// In-app preview via `QLPreviewController`. The actual rendering
    /// runs in QuickLook's XPC service, NOT in Pizzini's process —
    /// same as Save-to-Files-then-tap. The integration surface here
    /// is wider than strict mode (we hand QuickLook a file URL), but
    /// the bytes still aren't parsed by us.
    private var previewButton: some View {
        Button {
            openViewCopy { presentingPreview = true }
        } label: {
            Label("Preview", systemImage: "eye")
                .font(.callout)
        }
        .buttonStyle(.bordered)
    }

    private var icon: String {
        switch info.tier {
        case .textFamily: return "doc.text"
        case .archive: return "doc.zipper"
        case .mediaStripAndWarn: return "photo"
        case .authorLeakingDoc: return "doc.richtext"
        case .codeOnTap: return "exclamationmark.triangle.fill"
        }
    }
    private var iconColor: Color {
        if AttachmentTierClassifier.isDesktopExecutable(filename: info.filename) {
            return .red
        }
        switch info.tier {
        case .codeOnTap: return .red
        case .mediaStripAndWarn, .authorLeakingDoc: return .orange
        default: return .secondary
        }
    }

    private var sizeText: String {
        let bcf = ByteCountFormatter()
        bcf.allowedUnits = [.useKB, .useMB, .useGB]
        bcf.countStyle = .file
        return bcf.string(fromByteCount: Int64(info.byteSize))
    }

    private var receiveBanner: AttachmentCopy.ReceiveBanner? {
        AttachmentCopy.receiveWarning(
            forTier: info.tier,
            isDesktopExecutable: AttachmentTierClassifier
                .isDesktopExecutable(filename: info.filename),
        )
    }

    @ViewBuilder
    private func bannerView(_ banner: AttachmentCopy.ReceiveBanner) -> some View {
        let bg: Color = banner.tone == .danger
            ? Color.red.opacity(0.18) : Color.yellow.opacity(0.18)
        let icon = banner.tone == .danger ? "exclamationmark.octagon.fill" : "exclamationmark.triangle.fill"
        let fg: Color = banner.tone == .danger ? .red : .orange
        HStack(alignment: .top, spacing: 6) {
            Image(systemName: icon).font(.system(size: 18)).foregroundStyle(fg)
            Text(banner.text)
                .font(.caption2)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            // (i) button deep-links into FAQ for the curious user.
            // Hidden when the parent didn't pass an onInfoTap (e.g.
            // tests or previews) or the banner has no FAQ section.
            if let faq = banner.faqSection, let onInfoTap {
                Button {
                    onInfoTap(faq)
                } label: {
                    Image(systemName: "info.circle")
                        .font(.system(size: 20))
                        .foregroundStyle(.secondary)
                        .frame(width: PizziniStyle.target, height: PizziniStyle.target)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("More info")
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous).fill(bg)
        )
    }

    /// Save-to-Files button. Resolves the sandbox URL on tap and
    /// presents `UIDocumentInteractionController.presentOptionsMenu`
    /// — that's the standard iOS surface that includes "Save to
    /// Files" and "Open in…" without opening the bytes in-app. We
    /// deliberately do NOT use Quick Look (in-app preview = parser
    /// surface) and do NOT auto-open.
    private var saveToFilesButton: some View {
        Button {
            openViewCopy { presentingShare = true }
        } label: {
            Label("Save to Files", systemImage: "square.and.arrow.down")
                .font(.callout)
        }
        .buttonStyle(.bordered)
        .background(
            DocumentInteractionPresenter(
                isPresented: $presentingShare,
                url: viewCopyURL,
                allowPreviewFallback: previewMode.allowsInAppRender,
                onFinished: { keep in discardViewCopy(keep: keep) },
            )
        )
    }
}

/// SwiftUI modifier that presents `QLPreviewController` for an
/// optional URL, gated on a binding. `View.quickLookPreview(_:url:)`
/// is shipped by Apple but takes a non-optional `URL` (or expects you
/// to use the `[URL]` form) — and our resolver may legitimately return
/// nil if the sandbox copy was already GC'd post-TTL. Wrap with our
/// own modifier so a nil URL is a no-op rather than a crash.
extension View {
    fileprivate func quickLookPreview(
        _ isPresented: Binding<Bool>,
        url: URL?,
        onDismiss: (() -> Void)? = nil
    ) -> some View {
        sheet(isPresented: isPresented, onDismiss: onDismiss) {
            if let url {
                QLPreviewWrapper(url: url) {
                    isPresented.wrappedValue = false
                }
                .ignoresSafeArea()
                // Follow-on: QLPreviewController runs in-
                // process, so the window-level secure mask DOES cover
                // it in screenshots. But live screen-recording is
                // a separate pipeline (the `isCaptured` flag) — apply
                // `screenCaptureShielded()` so recording mid-preview
                // blanks the attachment content too.
                .screenCaptureShielded()
            } else {
                Text("Attachment is no longer available on this device.")
                    .padding()
            }
        }
    }
}

#if os(iOS)
private struct QLPreviewWrapper: UIViewControllerRepresentable {
    let url: URL
    let onDismiss: () -> Void

    func makeUIViewController(context: Context) -> UINavigationController {
        let preview = QLPreviewController()
        preview.dataSource = context.coordinator
        preview.delegate = context.coordinator
        let nav = UINavigationController(rootViewController: preview)
        return nav
    }

    func updateUIViewController(_ uiViewController: UINavigationController, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator(url: url, onDismiss: onDismiss) }

    final class Coordinator: NSObject, QLPreviewControllerDataSource, QLPreviewControllerDelegate {
        let url: URL
        let onDismiss: () -> Void
        init(url: URL, onDismiss: @escaping () -> Void) {
            self.url = url
            self.onDismiss = onDismiss
        }

        func numberOfPreviewItems(in controller: QLPreviewController) -> Int { 1 }
        func previewController(_ controller: QLPreviewController, previewItemAt index: Int) -> QLPreviewItem {
            url as NSURL
        }
        func previewControllerDidDismiss(_ controller: QLPreviewController) {
            onDismiss()
        }
    }
}

/// Bridges `UIDocumentInteractionController` into SwiftUI. Triggered by
/// flipping `isPresented` to true; the controller calls back to clear
/// the binding when dismissed. The brief specifies this controller
/// rather than ShareLink/UIActivityViewController so the user surface
/// is the focused "Save to Files / Open in…" menu rather than a
/// full share sheet.
struct DocumentInteractionPresenter: UIViewControllerRepresentable {
    @Binding var isPresented: Bool
    let url: URL?
    /// When false (preview mode `.off`), the QuickLook `presentPreview`
    /// fallback is suppressed so a "Save to Files" tap can never render
    /// received bytes (F-ATT-01).
    var allowPreviewFallback: Bool = false
    /// Called once the menu or preview has closed, with `true` when the file
    /// may still be read by the chosen action (always after the options
    /// menu). The caller deletes its plaintext copy of `url` only on `false`
    /// and leaves the rest to the age sweep.
    var onFinished: ((_ handedToApp: Bool) -> Void)?

    func makeUIViewController(context: Context) -> UIViewController {
        UIViewController()
    }

    func updateUIViewController(_ uiViewController: UIViewController, context: Context) {
        context.coordinator.onFinished = onFinished
        guard isPresented, let url, uiViewController.view.window != nil else { return }
        let controller = UIDocumentInteractionController(url: url)
        controller.delegate = context.coordinator
        context.coordinator.controller = controller
        context.coordinator.handedToApp = false
        let presented = controller.presentOptionsMenu(
            from: uiViewController.view.bounds,
            in: uiViewController.view,
            animated: true,
        )
        // If iOS refused the menu (no apps registered for this UTI), fall
        // back to the preview sheet only when the user has opted into
        // rendering. Under `.off`, `presentPreview` would render the bytes
        // via QuickLook — exactly what the strict posture forbids — so we
        // suppress it (F-ATT-01).
        let previewing = !presented && allowPreviewFallback && controller.presentPreview(animated: true)
        if !presented, !previewing {
            // Nothing came up, so no delegate callback will follow.
            DispatchQueue.main.async { onFinished?(false) }
        }
        DispatchQueue.main.async {
            isPresented = false
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    final class Coordinator: NSObject, UIDocumentInteractionControllerDelegate {
        var controller: UIDocumentInteractionController?
        var onFinished: ((_ handedToApp: Bool) -> Void)?
        var handedToApp = false

        func documentInteractionController(
            _ controller: UIDocumentInteractionController,
            willBeginSendingToApplication application: String?
        ) {
            handedToApp = true
        }

        func documentInteractionControllerDidDismissOptionsMenu(_ controller: UIDocumentInteractionController) {
            // The menu closes before Save to Files or Copy read the file, and
            // not every action reports `willBeginSendingToApplication`. The
            // copy therefore always stays for the age sweep (10 minutes)
            // instead of vanishing under the action that was just chosen.
            onFinished?(true)
        }

        func documentInteractionControllerDidEndPreview(_ controller: UIDocumentInteractionController) {
            onFinished?(false)
        }

        func documentInteractionControllerViewControllerForPreview(
            _ controller: UIDocumentInteractionController
        ) -> UIViewController {
            // Walk up to the key window's root — UIDocumentInteractionController
            // needs a presenting VC for its preview path even though we
            // primarily use presentOptionsMenu.
            let scene = UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .first(where: { $0.activationState == .foregroundActive })
            return scene?.windows.first(where: { $0.isKeyWindow })?
                .rootViewController ?? UIViewController()
        }
    }
}

#else
// MARK: - macOS: Quick Look view and "Save as…"

/// The Mac stand-in for `QLPreviewController`: a Quick Look view in a sheet
/// of its own, with a Done button. Only reachable when the user has opted
/// into rendering (attachment preview mode), as on iOS.
private struct QLPreviewWrapper: View {
    let url: URL
    let onDismiss: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            MacQuickLookView(url: url)
            HStack {
                Spacer()
                Button(String(localized: "Done", comment: "Button that closes a sheet on the Mac")) { onDismiss() }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(10)
        }
        .frame(minWidth: 640, minHeight: 480)
    }
}

private struct MacQuickLookView: NSViewRepresentable {
    let url: URL

    func makeNSView(context: Context) -> QLPreviewView {
        let view = QLPreviewView(frame: .zero, style: .normal) ?? QLPreviewView()
        view.previewItem = url as NSURL
        return view
    }

    func updateNSView(_ view: QLPreviewView, context: Context) {
        if (view.previewItem as? NSURL) as URL? != url { view.previewItem = url as NSURL }
    }

    static func dismantleNSView(_ view: QLPreviewView, coordinator: ()) {
        view.close()
    }
}

/// The Mac counterpart of the iOS "Save to Files / Open in" menu: a save
/// panel. The user picks the place; the app sandbox grants write access to
/// exactly that file (user-selected read/write entitlement). It never opens
/// the bytes in another app and never renders them, so it honours the strict
/// preview mode the same way the iOS menu does.
struct DocumentInteractionPresenter: View {
    @Binding var isPresented: Bool
    let url: URL?
    /// Not used on the Mac: there is no preview fallback to suppress.
    var allowPreviewFallback: Bool = false
    /// Called once the panel has closed; the file is copied by then, so the
    /// caller can delete its plaintext copy of `url`.
    var onFinished: ((_ handedToApp: Bool) -> Void)?

    var body: some View {
        Color.clear
            .frame(width: 0, height: 0)
            .onChange(of: isPresented) { _, on in
                guard on else { return }
                present()
            }
    }

    private func present() {
        defer { isPresented = false }
        guard let url else {
            onFinished?(false)
            return
        }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = url.lastPathComponent
        panel.canCreateDirectories = true
        panel.isExtensionHidden = false
        let source = url
        let done = onFinished
        let finish: (NSApplication.ModalResponse) -> Void = { response in
            defer { done?(false) }
            guard response == .OK, let destination = panel.url else { return }
            do {
                if FileManager.default.fileExists(atPath: destination.path) {
                    try FileManager.default.removeItem(at: destination)
                }
                try FileManager.default.copyItem(at: source, to: destination)
            } catch {
                pzLog("[pizzini] save attachment failed: \(error)")
            }
        }
        if let window = NSApp.keyWindow {
            panel.beginSheetModal(for: window, completionHandler: finish)
        } else {
            panel.begin(completionHandler: finish)
        }
    }
}
#endif
