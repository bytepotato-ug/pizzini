import SwiftUI

/// In-app FAQ. Reached from:
///   - Settings → Help → FAQ (push presentation, no Done button)
///   - The (i) button on an attachment row's warning banner and the
///     device-integrity / screenshot-degraded banners (sheet
///     presentation, with Done — `FAQView` wraps `FAQContent`)
///
/// Layout: a "Basics" / "Advanced" segmented picker at the top, then
/// sections grouped under category headers. Each section has a
/// short basics body and an optional advanced body that only shows
/// while Advanced is selected. A handful of advanced-only sections
/// exist for techy topics that don't belong in the basics flow.
///
/// Deep-link contract: every section reachable from a banner's (i)
/// button is a stable `FAQSection` enum case. Adding/removing cases
/// is fine; renaming or deleting an existing case breaks the
/// banners' `initialSection:` parameter at compile time.
struct FAQView: View {
    let initialSection: FAQSection?
    let onDone: () -> Void

    init(initialSection: FAQSection? = nil, onDone: @escaping () -> Void) {
        self.initialSection = initialSection
        self.onDone = onDone
    }

    var body: some View {
        NavigationStack {
            FAQContent(initialSection: initialSection)
                .navigationTitle("FAQ")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done", action: onDone)
                    }
                }
        }
    }
}

/// Pure-content scroll view. Embed via `NavigationLink` for push
/// presentation (Settings → Help → FAQ), or via `FAQView` for sheet
/// presentation with a Done button.
struct FAQContent: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    let initialSection: FAQSection?

    /// Persists across launches so a user who flipped to Advanced
    /// once doesn't have to re-flip on the next visit. The default
    /// is Basics — most users never need the deeper material.
    @AppStorage("faq.showAdvanced") private var showAdvanced: Bool = false

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    let level = Picker("Detail level", selection: $showAdvanced) {
                        Text("Basics").tag(false)
                        Text("Advanced").tag(true)
                    }
                    Group {
                        if typeSize.isAccessibilitySize {
                            VStack(spacing: PizziniStyle.small) {
                                levelButton("Basics", advanced: false)
                                levelButton("Advanced", advanced: true)
                            }
                            .accessibilityElement(children: .contain)
                            .accessibilityLabel("Detail level")
                        } else {
                            level.pickerStyle(.segmented)
                        }
                    }
                    .padding(.horizontal, 20)
                    .padding(.top, 12)
                    .padding(.bottom, 4)

                    Text(showAdvanced
                         ? "Mechanism, primitives, and code-level detail. Includes everything in Basics."
                         : "Plain-language answers to the questions people ask most. Switch to Advanced for the technical version.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 20)
                        .padding(.bottom, 12)

                    ForEach(FAQCategory.allCases) { category in
                        let visible = category.sections.filter { showAdvanced || !$0.advancedOnly }
                        if !visible.isEmpty {
                            Text(category.title)
                                .accessibilityAddTraits(.isHeader)
                                .font(.title2.weight(.bold))
                                .padding(.horizontal, 20)
                                .padding(.top, 22)
                                .padding(.bottom, 8)

                            VStack(alignment: .leading, spacing: 22) {
                                ForEach(visible) { section in
                                    sectionView(section)
                                        .id(section)
                                }
                            }
                            .padding(.horizontal, 20)
                        }
                    }

                    Spacer(minLength: 32)
                }
            }
            .onAppear {
                guard let target = initialSection else { return }
                // An advanced-only section deep-linked from a banner
                // would otherwise scroll to a row that's hidden — flip
                // the toggle so the row is visible before we scroll.
                if target.advancedOnly && !showAdvanced {
                    showAdvanced = true
                }
                // Defer one runloop so layout settles before we scroll
                // — without this the scroll fires while the ScrollView
                // is still computing offsets.
                DispatchQueue.main.async {
                    withAnimation(.easeInOut(duration: 0.25)) {
                        proxy.scrollTo(target, anchor: .top)
                    }
                }
            }
        }
    }

    private func levelButton(_ title: LocalizedStringKey, advanced: Bool) -> some View {
        let selected = showAdvanced == advanced
        return Button {
            showAdvanced = advanced
        } label: {
            HStack {
                Text(title)
                    .multilineTextAlignment(.leading)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                if selected { Image(systemName: "checkmark").accessibilityHidden(true) }
            }
            .frame(minHeight: PizziniStyle.target)
        }
        .buttonStyle(.bordered)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    @ViewBuilder
    private func sectionView(_ section: FAQSection) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(section.title)
                .accessibilityAddTraits(.isHeader)
                .font(.title3.weight(.semibold))
            if !section.body.isEmpty {
                Text(section.body)
                    .font(.body)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if showAdvanced, let advanced = section.advancedBody, !advanced.isEmpty {
                if !section.body.isEmpty {
                    Text("More detail")
                        .font(.callout.weight(.medium))
                        .foregroundStyle(.secondary)
                        .padding(.top, 4)
                }
                Text(advanced)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

/// Top-level groupings shown as headers in the FAQ. Order is the
/// reading order the FAQ presents.
enum FAQCategory: String, CaseIterable, Identifiable, Sendable {
    case gettingStarted
    case privacyBasics
    case relayFleet
    case filesAndMedia
    case safetyFeatures
    case knownLimits

    var id: String { rawValue }

    var title: String {
        switch self {
        case .gettingStarted: return String(localized: "Getting started", comment: "FAQ category heading")
        case .privacyBasics:  return String(localized: "Privacy basics", comment: "FAQ category heading")
        case .relayFleet:     return String(localized: "The relay fleet", comment: "FAQ category heading")
        case .filesAndMedia:  return String(localized: "Files and media", comment: "FAQ category heading")
        case .safetyFeatures: return String(localized: "Safety features", comment: "FAQ category heading")
        case .knownLimits:    return String(localized: "Known limits", comment: "FAQ category heading")
        }
    }

    /// Sections in this category, in the order they should render.
    var sections: [FAQSection] {
        FAQSection.allCases.filter { $0.category == self }
    }
}

/// Stable identifiers for each FAQ topic. Used both as the in-page
/// anchor (`ScrollViewReader.scrollTo`) and as the deep-link target
/// from attachment / integrity / screenshot banners.
///
/// Existing cases are deep-link-stable — see `ChatView`,
/// `GroupChatView`, `ContentView`, and `Attachments/AttachmentCopy`
/// for the call sites. Advanced-only cases at the end are unreached
/// by deep links and only appear under the Advanced toggle.
enum FAQSection: String, CaseIterable, Identifiable, Hashable, Sendable {
    // ── Existing cases (deep-link stable) ─────────────────────────
    case purchase
    case encryption
    case relayVisibility
    case runYourOwnRelay
    case qrCode
    case screenCapture
    case deviceIntegrity
    case panicMode
    case noPhoneNumbers
    case pushNotifications
    case mediaStripping
    case prnu
    case documentMetadata
    case noPreview
    case blockedTypes
    case executableWarning
    case wipingData
    case messageActions
    case duressPasscode
    case backupAndTransfer
    case linkedDevices
    case transparencyLog
    case notYetShipped
    // ── Advanced-only (no deep-links) ─────────────────────────────
    case cryptoPrimitives
    case tokenChains
    case reproducibleBuilds
    case threatModelLimits

    var id: String { rawValue }

    var category: FAQCategory {
        switch self {
        case .purchase, .encryption, .noPhoneNumbers, .qrCode, .cryptoPrimitives:
            return .gettingStarted
        case .pushNotifications, .screenCapture, .wipingData, .messageActions:
            return .privacyBasics
        case .relayVisibility, .runYourOwnRelay, .transparencyLog,
             .tokenChains, .reproducibleBuilds:
            return .relayFleet
        case .noPreview, .mediaStripping, .prnu, .documentMetadata,
             .blockedTypes, .executableWarning:
            return .filesAndMedia
        case .panicMode, .duressPasscode, .deviceIntegrity, .backupAndTransfer, .linkedDevices:
            return .safetyFeatures
        case .notYetShipped, .threatModelLimits:
            return .knownLimits
        }
    }

    /// True for sections that only appear under the Advanced toggle.
    /// Advanced-only sections have an empty `body` and put all their
    /// content in `advancedBody`.
    var advancedOnly: Bool {
        switch self {
        case .cryptoPrimitives, .tokenChains,
             .reproducibleBuilds, .threatModelLimits:
            return true
        default:
            return false
        }
    }

    var title: String {
        switch self {
        case .purchase:          return String(localized: "Free trial and purchase", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .encryption:        return String(localized: "How Pizzini encrypts your messages", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .noPhoneNumbers:    return String(localized: "Why no phone numbers", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .qrCode:            return String(localized: "What's in your QR code", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .pushNotifications: return String(localized: "What notifications leak", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .screenCapture:     return String(localized: "Screenshots, recording, and AirPlay", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .wipingData:        return String(localized: "Deleting your data", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .messageActions:    return String(localized: "Voice messages, replies, reactions, edits", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .relayVisibility:   return String(localized: "What the relay can see", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .runYourOwnRelay:   return String(localized: "Running your own relay", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .transparencyLog:   return String(localized: "The transparency log", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .noPreview:         return String(localized: "Why attachment preview defaults off", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .mediaStripping:    return String(localized: "What's stripped from images and videos", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .prnu:              return String(localized: "The sensor-fingerprint warning", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .documentMetadata:  return String(localized: "Why documents can still identify you", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .blockedTypes:      return String(localized: "File types Pizzini won't let you send", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .executableWarning: return String(localized: "Files marked \u{201C}executable on desktop\u{201D}", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .panicMode:         return String(localized: "Panic mode (triple-tap to wipe a chat)", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .duressPasscode:    return String(localized: "The duress passcode (silent wipe)", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .deviceIntegrity:   return String(localized: "Device-integrity warnings", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .backupAndTransfer: return String(localized: "New phone and backups", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .linkedDevices:     return String(localized: "Using Pizzini on more than one device", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .notYetShipped:     return String(localized: "What Pizzini doesn't do yet", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .cryptoPrimitives:  return String(localized: "Cryptography primitives", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .tokenChains:       return String(localized: "Hash-chain delivery tokens", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .reproducibleBuilds:return String(localized: "Reproducible relay builds", comment: "Title of an FAQ section in Settings, Help, FAQ")
        case .threatModelLimits: return String(localized: "What Pizzini doesn't defend against", comment: "Title of an FAQ section in Settings, Help, FAQ")
        }
    }

    /// Basics body. Empty string for advanced-only sections — the
    /// content lives in `advancedBody` instead.
    var body: String {
        switch self {
        case .purchase:
            return String(localized: """
            Pizzini is free to download. The free trial gives you \
            everything for 3 days. It ends by itself and costs nothing. \
            After that, a single purchase unlocks Pizzini for good. There \
            is no subscription.

            Without the purchase, these are locked after the trial:

            • Sending messages, voice messages and files.
            • Adding contacts.
            • Creating groups.

            These always work: receiving and reading messages, backup \
            and transfer, the app lock, the duress passcode and deleting \
            everything.

            The App Store handles the trial and the purchase with your \
            Apple Account, outside Tor. Apple therefore knows that you \
            have Pizzini, as with every app from the App Store. No \
            message, contact or Pizzini ID is part of that, and our \
            relays learn nothing about your purchase.

            One purchase covers iPhone, iPad and Mac with the same Apple \
            Account. On Android, Pizzini is bought separately through \
            Google Play.
            """, comment: "Answer text of the FAQ section titled Free trial and purchase in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .encryption:
            return String(localized: """
            Every message is end-to-end encrypted. Only you and the \
            person you're talking to can read what you say, not the \
            relay, not us, not anyone in between.

            Encryption protects the contents of your messages. To pass a \
            message along, the relay still has to see some delivery \
            metadata: the recipient's address, the timing and the size of \
            each message. It never sees any plaintext. A message carries \
            no sender field (sealed sender), but the relay knows the ID \
            of every connected account, so it can tell which ID sends to \
            which. See "Relay visibility" for the full picture.

            Pizzini uses Signal's libsignal library, the same protocol \
            Signal Messenger uses, with the post-quantum upgrades Signal \
            shipped in 2025. We don't write our own cryptography.
            """, comment: "Answer text of the FAQ section titled How Pizzini encrypts your messages in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .noPhoneNumbers:
            return String(localized: """
            Pizzini doesn't ask for a phone number. There's no signup, \
            no account, no central directory.

            Your identity is a random ID generated on your phone. You \
            share it with friends by scanning each other's QR codes in \
            person. That's the whole pairing flow.

            What this gets you:

            • Nothing to subpoena from a phone carrier.
            • SIM-swap attacks against your account aren't possible — \
            there's no number to redirect.
            • Recycled phone numbers can't inherit someone else's chats.

            Both sides must scan each other for a chat to unlock. A \
            one-way scan does not establish a session.
            """, comment: "Answer text of the FAQ section titled Why no phone numbers in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .qrCode:
            return String(localized: """
            Your QR code encodes two things: your random ID and the \
            relay address your phone uses. That's it. No name, no \
            contact list, no history.

            The QR sheet stays hidden behind a "Tap to reveal" gesture \
            and re-hides as soon as you switch away from the app. \
            Sharing the QR via screenshot, AirDrop, or any other app \
            carries the same risk as handing someone a printed copy.

            Even a photograph of the QR — from across a room, a \
            security camera, or a window reflection — links a face to \
            that ID.
            """, comment: "Answer text of the FAQ section titled What's in your QR code in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .pushNotifications:
            return String(localized: """
            When a message arrives while Pizzini is closed, you get a \
            push notification that just says "New message". No sender \
            name, no preview, no chat ID.

            Why so spartan: iOS keeps every notification you've \
            received in a system-wide database that forensic tools \
            can read. Anything in the notification text sits there in \
            plain text. Pizzini deliberately puts nothing useful in it.

            What Apple still sees: push goes through Apple's servers \
            (APNs), so Apple can link the device token to your Apple ID \
            and learns the timing of when a wake-up was sent to you — \
            even though the content reveals nothing. The relay also adds \
            a random delay before sending each wake-up to blur that \
            timing. If you want zero Apple involvement, leave \
            notifications off and open the app to fetch.

            Pizzini also cleans up after itself: new banners replace \
            old ones instead of stacking, everything is cleared from \
            Notification Center each time you open the app, and the \
            duress wipe removes them too. One caveat is iOS itself — \
            some versions kept notifications around even after they \
            were deleted (Apple fixed this in 2026). Keep iOS updated; \
            Pizzini shows a warning banner if your version is affected.
            """, comment: "Answer text of the FAQ section titled What notifications leak in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .screenCapture:
            return String(localized: """
            Pizzini blocks screenshots of itself. iOS's screenshot \
            pipeline captures a solid black frame instead of your \
            chats, contacts, or QR.

            The same applies to screen recording, AirPlay mirroring, \
            and an external monitor connected over USB-C or Lightning. \
            While any of those are active, Pizzini drops an opaque \
            shield over the screen.

            What this can't stop: a second camera pointed at your \
            screen. Nothing in iOS can. For the highest-risk \
            situations, take the conversation somewhere no screen \
            exists — in person.

            A "Screenshot protection — degraded" banner appears at the \
            top of the chat list if the technique stops working on \
            your iOS version. Encryption is unaffected; treat the \
            screen as visible until the next iOS update restores the \
            protection.
            """, comment: "Answer text of the FAQ section titled Screenshots, recording, and AirPlay in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .wipingData:
            return String(localized: """
            Pizzini offers four levels of delete:

            • Delete chat (per-contact \u{22EF} menu) — wipes that \
            contact's message log only. The contact and the \
            encryption session stay. You can keep chatting; you'll \
            just have an empty chat with them.
            • Delete contact (per-contact \u{22EF} menu) — drops the \
            contact and the encryption session. To talk again, both \
            of you scan again.
            • Delete all chats (Settings → Advanced) — wipes every \
            contact's message log at once. Contacts and sessions stay.
            • Reset identity (Settings → Advanced) — generates a fresh \
            keypair and wipes everything. Everyone you talk to needs \
            to scan you again. Your relay host, app-lock setting, \
            and onboarding state are preserved — those aren't \
            identity-derived.

            To remove a single message, press and hold it. "Delete for \
            me" removes it from this phone only. "Delete for everyone" \
            asks the other phone to remove it too; see "Voice \
            messages, replies, reactions, edits" for what that does \
            and does not do.

            None of these are recoverable. There is no "undelete".
            """, comment: "Answer text of the FAQ section titled Deleting your data in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .messageActions:
            return String(localized: """
            Voice messages: press and hold the microphone next to the \
            message field, slide left to cancel, let go to send. A voice \
            message lasts at most five minutes. When the limit is reached, \
            or when a voice message cannot be sent right now, it is kept \
            as a draft above the keyboard until you send or discard it; \
            it is never sent on its own. It is recorded only while you \
            hold the button, kept in a temporary file inside Pizzini \
            until it is sent or discarded, and never saved to Photos, \
            Files or iCloud. A recording is thrown away if Pizzini leaves \
            the screen or you leave the chat. A voice message you sent \
            stays in the app for up to 7 days.

            Playing a voice message needs a tap, and it follows your \
            attachment preview setting. With Off, Pizzini does not decode \
            received audio: you save the file to Files. With QuickLook, \
            Apple's previewer plays it. Only with Inline thumbnail does \
            Pizzini play it itself, and only after checking that the file \
            looks like a short voice note.

            Replies, reactions, edits and deleting for everyone are sent \
            as ordinary encrypted messages. The relay learns nothing \
            more than it does for a chat message.

            \u{2022} Reply quotes the message you answer. If the original \
            is gone, the quote says so. If the original was edited after \
            your reply, the quote says "edited".
            \u{2022} React with an emoji. Each person has one reaction per \
            message; a new one replaces the old one.
            \u{2022} Edit your own text messages for 48 hours. The new text \
            replaces the old one and the message shows "edited". No \
            earlier version is kept.
            \u{2022} Delete for everyone removes your own message from the \
            other phone for 48 hours after you sent it, leaves a note \
            that it was deleted, and erases an attached file. Your own \
            message shows "Deleting…" until the other phone confirms.

            What to keep in mind:
            \u{2022} These are requests. Pizzini on the other phone carries \
            them out, but nothing can make a person forget what they \
            already read, copied or photographed, and a modified app \
            can ignore them. The other person may have read your message \
            before you deleted it.
            \u{2022} Only the person who wrote a message can edit it or \
            delete it for everyone. Nobody else can change your \
            messages.
            \u{2022} A contact on an older version of Pizzini sees "Received \
            an unknown envelope" and the message stays as it was.
            \u{2022} If an edit or a deletion reaches a phone before the \
            message it is about, the phone keeps it for up to a few days \
            and applies it when the message arrives. If the message is \
            delivered again after it was deleted, it stays deleted.
            \u{2022} "Delete for me" only removes the message from this \
            phone. Deleted content is overwritten in Pizzini's encrypted \
            database; that is not a promise against every forensic \
            copy, for example an older copy in a device backup.
            """, comment: "Answer text of the FAQ section titled Voice messages, replies, reactions, edits in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .relayVisibility:
            return String(localized: """
            The relay shuttles encrypted bytes from your phone to your \
            contact's phone. It can see:

            • Which ID is connected. Your ID is the public key of your \
            identity, and it is the same for all your contacts
            • Who the message is FOR (the recipient's ID)
            • That a message was sent, with its timing and size
            • So it can tell which ID sends to which ID: a message \
            carries no sender field, but it arrives on the connection of \
            the sending ID

            It cannot see:

            • Your IP address, because Tor hides it
            • What you said or what's in your attachments
            • Your name, your phone number or your contacts list
            • Any account history (there's no account)

            Today the fleet is three Tor onion services, all running on \
            one server in Germany. Your phone connects to all three at \
            once; whichever delivers first wins. Spreading them across \
            countries and independent operators is on the roadmap.
            """, comment: "Answer text of the FAQ section titled What the relay can see in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .runYourOwnRelay:
            return String(localized: """
            The relay's source code is in this repo under AGPL-3.0. \
            Anyone can run one — no fee, no token, no vendor.

            To self-host: build with `cargo build -p pizzini-relay \
            --release`, run it on any reachable machine, and each \
            phone in your group enters the address in Settings → \
            Relays → Custom relay.

            You don't have to. Pizzini ships with three relays already \
            set up, currently all on one server in Germany. On a \
            fresh install the \
            relay-host field is empty, which means "use the bundled \
            fleet" — no setup, no address to type.

            One operator currently runs all three bundled relays on a \
            single server. Three relays protect against one relay \
            process going offline, not against that server or its \
            operator; see "What Pizzini doesn't do yet" below.
            """, comment: "Answer text of the FAQ section titled Running your own relay in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .transparencyLog:
            return String(localized: """
            Pizzini publishes a signed log of every relay binary the \
            operator deploys. Each entry is signed twice: with an \
            Ed25519 key and with a post-quantum SLH-DSA key, and your \
            phone accepts an entry only if both signatures are valid. \
            On reconnect your phone checks the binary hash each relay \
            REPORTS about itself against that log. This detects a relay \
            running an unsigned or unannounced build — it does NOT prove \
            a relay host hasn't been compromised, because a tampered host \
            can report a genuine signed hash while running modified code. \
            True tamper-proof attestation needs hardware support and is \
            not yet shipped. No independent audit has taken place: a \
            match means the operator signed that hash and has not \
            withdrawn it, not that it is the newest build.

            If a relay reports a hash that isn't in the log, Settings → \
            Relay attestation warns you ("update the app": most often \
            the relay is newer than your app) and Pizzini keeps \
            sending. Pizzini stops sending new traffic through a relay \
            only when the operator has withdrawn the build it reports, \
            and holds back a built-in relay that has not reported a \
            hash yet until it does. Temporary "could not check" cases \
            warn only, so a blocked log fetch does not stop messaging. \
            Custom relays are not listed in the built-in operator's \
            log.

            The log itself is fetched over plain HTTPS, NOT through \
            Tor. This is one of two documented clearnet exceptions in \
            the app. See the Advanced view for what that leaks and \
            why we accept it today.
            """, comment: "Answer text of the FAQ section titled The transparency log in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .noPreview:
            return String(localized: """
            Attachment preview defaults off. In that strict mode \
            Pizzini renders no received file bytes inside the app — \
            you see the filename, the size, and a Save button.

            This rule exists because of attacks like Pegasus (2021), \
            where a maliciously-crafted image could take over an \
            iPhone the moment iMessage previewed it — the victim \
            never tapped anything. Any code that parses incoming \
            bytes is a potential exploit surface.

            When you tap "Save to Files", the bytes are handed off to \
            iOS. Apple's own services then decode them in sandboxed \
            processes. Settings also offers explicit preview opt-ins: \
            QuickLook hands a file to Apple's preview service, and \
            inline thumbnails render supported images in Pizzini only \
            after a tap. Those modes trade parser hardening for \
            convenience.
            """, comment: "Answer text of the FAQ section titled Why attachment preview defaults off in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .mediaStripping:
            return String(localized: """
            Before any image or video leaves your phone, Pizzini \
            removes its embedded metadata — GPS coordinates, capture \
            timestamp, camera make / model / serial number, software \
            version, and edit history.

            You don't have to do anything; this happens automatically \
            every send.

            What Pizzini does NOT do is alter the actual pixels. The \
            image looks the same on the other side as it did on yours.
            """, comment: "Answer text of the FAQ section titled What's stripped from images and videos in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .prnu:
            return String(localized: """
            Every camera sensor has tiny manufacturing variations that \
            imprint a faint, unique noise pattern into every photo. \
            It's invisible to the eye but identical across every \
            photo from the same physical camera. Researchers call it \
            PRNU (Photo Response Non-Uniformity).

            With access to several photos from your camera — like \
            ones you've already posted publicly — an analyst can \
            match a leaked photo back to your specific device.

            Removing metadata doesn't remove this fingerprint. Pizzini \
            deliberately doesn't try to scrub it: anti-PRNU filters \
            are detectable in their own right, and a photo that looks \
            "cleaned" can become evidence on its own.

            For high-risk material, the safest practice is to take \
            the photo on a device that isn't linked to you (a \
            borrowed phone, a disposable camera) rather than scrub \
            the photo afterwards.
            """, comment: "Answer text of the FAQ section titled The sensor-fingerprint warning in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .documentMetadata:
            return String(localized: """
            PDFs, Word docs, Excel sheets, PowerPoint slides, and \
            ePub files can carry information that isn't visible when \
            you open them: author name, originating computer or \
            printer, tracked-changes history, comments, embedded \
            thumbnails, even invisible printer-tracking dots.

            Pizzini does NOT try to clean these. The formats are too \
            varied and a "sanitized" claim that turns out to be wrong \
            would be more dangerous than no claim at all.

            If the source matters, sanitize the file on a desktop \
            before sending. Free open-source tools like mat2 \
            (metadata-anonymisation toolkit) strip most of these \
            traces. Apple Preview's "print to PDF" also removes most \
            embedded metadata.
            """, comment: "Answer text of the FAQ section titled Why documents can still identify you in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .blockedTypes:
            return String(localized: """
            Three file types — `.mobileconfig`, `.shortcut`, `.svg` — \
            actually run code when tapped on iOS. A configuration \
            profile can change network and security settings; a \
            shortcut can run an arbitrary script; an SVG can carry \
            inline JavaScript that the system viewer executes.

            Pizzini won't let you attach these. The block lives at \
            the picker, not at a runtime check, so a determined \
            sender can't race past a confirmation.

            If you genuinely need to share one with a colleague, \
            AirDrop or email it with explicit context.
            """, comment: "Answer text of the FAQ section titled File types Pizzini won't let you send in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .executableWarning:
            return String(localized: """
            Files like `.exe`, `.dll`, `.bat`, or `.command` won't \
            run on iOS — they're built for Windows or macOS. But \
            people often forward attachments to colleagues on those \
            platforms.

            The red banner is a heads-up: if you save this file and \
            forward it to someone with a desktop, opening it on that \
            desktop runs whatever the file says. Treat it like an \
            email attachment from an unknown sender — assume \
            malicious until verified.
            """, comment: "Answer text of the FAQ section titled Files marked executable on desktop in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .backupAndTransfer:
            return String(localized: """
            There are two ways to bring Pizzini to a new phone: a \
            direct transfer from the old phone, or an encrypted backup \
            file. Pizzini never uploads either one anywhere.

            Transfer to a new phone (both phones in your hands):

            \u{2022} On the new phone choose "Transfer from my old \
            phone". It shows a code. On the old phone open Settings, \
            then "Transfer to a new phone", confirm with Face ID or \
            your passcode and scan the code.
            \u{2022} The data goes straight from phone to phone over \
            your local network, encrypted, not over the internet. Both \
            phones show a six digit number; confirm that it is the same, \
            with the new phone in front of you. Scan only the code on \
            your own new phone, never one that someone sent you.
            \u{2022} What moves: your identity and secret keys, all \
            contacts and groups, chats, the attachments you kept and \
            your settings. What does not: the app passcode, the duress \
            passcode, Face ID and the notification setup. You set those \
            up again on the new phone.
            \u{2022} From the moment you confirm the number, the old \
            phone is offline, so no message can change it after the \
            snapshot. When the new phone has checked and saved \
            everything, the old phone counts down ten seconds, which \
            you can stop, and then erases itself the way the duress \
            passcode erases it. The new phone goes online only after \
            that. Two phones must never share one identity, because \
            their message keys would drift apart.
            \u{2022} If the connection breaks after everything was sent, \
            the old phone cannot know whether the new phone saved it. \
            It then stays offline and asks you: if the new phone shows \
            your chats, erase the old phone; if the new phone shows an \
            error or is empty, say so and the old phone comes back.

            Encrypted backup (for a lost phone, or when the old one is \
            gone):

            \u{2022} In Settings, "Backup and transfer", turn on backups. \
            Pizzini shows a recovery key of 8 groups of 4 characters \
            once. Write it on paper. Pizzini does not store it. Without \
            it nobody can restore a backup on a new phone, not even us. \
            This phone keeps a key derived from it, so it can make and \
            open its own backups until it is erased or you make a new \
            recovery key. Creating a backup and changing the recovery \
            key ask for Face ID or your passcode.
            \u{2022} "Create backup now" makes one encrypted file with \
            the same content that a transfer moves. You save it \
            through the Files app, for example on a USB drive.
            \u{2022} To restore, install Pizzini on the new phone, choose \
            "Restore from backup", pick the file and type the recovery \
            key.
            \u{2022} Messages that people sent you after the backup was \
            made are not in it and are lost. Messages you deleted after \
            the backup was made, and chats you removed, come back, \
            because the backup is a copy of that moment. Pizzini drops \
            the old secure sessions and sets up a new one with each \
            contact; messages you write meanwhile wait until it is \
            ready, and a few messages around that moment may be \
            missing. Your safety number does not change.
            \u{2022} The duress passcode cannot reach a backup file you \
            stored somewhere else, for example on a laptop or a USB \
            drive. Keep backup files and the recovery key apart, and \
            somewhere you can control.
            """, comment: "Answer text of the FAQ section titled New phone and backups in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")


        case .linkedDevices:
            return String(localized: """
            You can use one Pizzini account on up to five devices, for \
            example an iPhone and an iPad. Settings, Linked devices, \
            Link a new device, then scan the code the new device shows \
            (on the new device choose Link to my iPhone). The two \
            devices talk to each other over your local network, not \
            over the internet, and both show a number you compare \
            before anything moves.

            What changes:

            \u{2022} Your contacts send every message once to each of \
            your devices. Your safety number does not change.
            \u{2022} A device you link can only talk to contacts who have \
            updated Pizzini. Contacts on an older version still reach \
            your main iPhone only, and get none of the protection \
            described below: they cannot tell your devices apart and \
            do not check which device sends.

            What your devices share:

            \u{2022} Everything you do in a chat shows on all your devices: \
            messages, replies, edits, deletions, reactions, voice notes \
            and files, in chats and in groups. So do delete for me, \
            delete chat and what you have read.
            \u{2022} Contacts: a contact you add, rename, verify, mute, \
            block, unblock or delete, and the message timer and read \
            receipt choice of a chat, change on all your devices. \
            Whether read receipts are on by default is shared too.
            \u{2022} Groups: a group you create, a group invitation you \
            accept or decline, leaving a group and every change made as \
            an admin apply on all your devices. Each device has its own \
            group key, and every member's devices get it, so each of \
            your devices can write in the group and read it.

            What stays on each device:

            \u{2022} Your app passcode, duress passcode, Face ID or Touch \
            ID choice, notification, appearance and haptics settings, \
            panic mode and the choice about automatic media and previews. \
            A file you receive is treated by each device by its own \
            setting; a file you sent yourself shows on your other \
            devices like on the one you sent it from.
            \u{2022} Older messages. A new device starts with an empty \
            history, or the text of the last days if you chose that \
            while linking. A message, a file or a change made while \
            another device of yours was offline for days, or not yet \
            linked, does not reach it later: a file only reaches a \
            device that is reachable while you send it.
            \u{2022} A group you are invited to shows as an invitation on \
            every device; if one device missed the invitation when you \
            accepted on another, accept there too.

            Security, plainly:

            \u{2022} EVERY linked device holds your identity key, and \
            each device also has a key of its own that never leaves \
            it. Your main iPhone holds one more key, the one that \
            signs the list of your devices. Your contacts accept a \
            message only from a device that proves it holds the key \
            listed for it, and accept a new list of devices only \
            when your main iPhone signed it.
            \u{2022} A device you link can read your new messages and \
            write as you until you remove it. Link only devices you \
            own and keep locked.
            \u{2022} Remove a device in Settings, Linked devices, on your \
            main iPhone. Your contacts stop sending to it as soon as \
            they receive the new list, and from then on it can no \
            longer write as you, sign a device list or read new \
            messages, because it lacks the keys for that. It erases \
            itself when it connects and receives the list.
            \u{2022} What removal cannot do: a removed device that stays \
            offline keeps a copy of your identity key and everything \
            it already received, and whoever holds it can read that. \
            A contact who has not received your new list yet still \
            sends to it. A copy of a device that is still listed \
            stays valid until you remove it. If you need to be sure \
            that no old copy can ever act as you again, start a new \
            identity; your safety number then changes.
            \u{2022} A contact trusts the first device list it receives \
            from you and pins the key that signed it. Your main \
            iPhone publishes that first list before you link anything. \
            Your QR code also carries a short fingerprint of that key, \
            so a contact who scanned it in person already knows which \
            key to expect. The Safety number screen of a chat shows \
            this fingerprint as a second line: compare it too. If \
            the contact scanned an older card, or your contact has no \
            device list yet, the screen says so.
            \u{2022} Until you remove it, a device that is still on your \
            list is you: a stolen one can delete chats, mark them read \
            and change contacts and blocks on all your devices. Remove \
            it at once in Settings, Linked devices.
            \u{2022} If you lose your main iPhone and have no backup, \
            nothing can sign a new device list: a linked device cannot \
            take over. You start with a new identity, your safety \
            number changes and your contacts add you again.
            \u{2022} Restoring a backup on your main iPhone: the backup \
            has the device list as it was then. If you linked a device \
            afterwards, your restored iPhone first waits a few minutes \
            for the newest list from that device, so as not to remove \
            it by mistake. A device linked after a backup that knew no \
            linked device does not know your restored iPhone and \
            erases itself; link it again. A backup made before this \
            version of Pizzini cannot bring back the key that signs \
            your device list. Pizzini then tells you before it \
            restores: use a newer backup, or restore it anyway, after \
            which contacts who saved your old key ignore your device \
            lists until you add each other again with a new QR code.
            \u{2022} A relay can refuse your linked devices, so that they \
            cannot connect through it. It cannot read anything, and a \
            device on another relay still works.
            \u{2022} The duress passcode wipes ONLY the device it is entered \
            on. On a linked device, your main iPhone keeps your \
            account and can remove it. On your main iPhone, remove \
            the other devices first (Settings offers Remove all other \
            devices next to the duress passcode): a wiped main iPhone \
            can no longer remove them until you restore it from a \
            backup.
            \u{2022} Because every device gets its own copy, a relay you \
            use can see that your messages go to more than one \
            device, and it sees the copies for your own devices \
            leave right after you send. It cannot read them.
            \u{2022} Your devices and when you linked them are visible in \
            Settings, and every change shows as a line in all your chats.
            """, comment: "Answer text of the FAQ section titled Using Pizzini on more than one device in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .panicMode:
            return String(localized: """
            Panic mode is OFF by default. Turn it on in Settings → \
            Panic mode. Once on, three fast taps anywhere on the chat \
            content inside an open chat instantly delete that chat. \
            Heavy haptic confirms; no dialog, no undo.

            What gets deleted: the message log for that one chat. The \
            contact stays in your list, the encryption session stays \
            intact, you can keep talking — you'll just have an empty \
            chat with them.

            What does NOT happen: your other chats, contacts, \
            identity, and relay settings are untouched. The other \
            side does NOT see a "deleted by you" marker; messages \
            they sent that you already received are gone from your \
            phone but still live on theirs.

            Why off by default: an accidental triple-tap on a chat \
            you wanted to keep would silently destroy it. The only \
            way to arm it is to read this paragraph and decide.
            """, comment: "Answer text of the FAQ section titled Panic mode (triple-tap to wipe a chat) in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .duressPasscode:
            return String(localized: """
            The duress passcode is a SECOND passcode you can set in \
            Settings → Security → Set duress passcode. If someone forces \
            you to unlock Pizzini, you can enter the duress passcode. It \
            LOOKS like an unlock, but actually wipes every chat, every \
            contact, every key before the lock screen drops.

            The person watching sees an empty app that starts over with \
            the setup screens, as on a first launch.

            How to use it:

            • Pick a passcode different from your real one. Six \
            characters minimum. Pick something you can type quickly under \
            pressure.
            • To enter it from the lock screen: long-press and hold for \
            about a second anywhere on the lock screen. A passcode entry \
            sheet appears. Type the duress passcode and tap Unlock. The \
            same gesture lets you enter your real passcode as a Face-ID \
            fallback.
            • After the wipe, you go through onboarding again, as on a \
            first launch.

            The duress feature defeats a real-time coercer who hands you \
            back your phone and demands an unlock. It is not retroactive \
            cover for prior leaks.
            """, comment: "Answer text of the FAQ section titled The duress passcode (silent wipe) in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .deviceIntegrity:
            return String(localized: """
            Pizzini runs three lightweight checks on launch to spot \
            an obviously-compromised iOS:

            • Jailbreak indicators — files and folders that only \
            exist on a jailbroken device (Cydia, Sileo, Substrate \
            dylibs, an SSH server) and a sandbox-escape canary \
            write outside our container.
            • Debugger attachment — only flagged on release builds. \
            A development build with Xcode attached doesn't show \
            the banner.
            • Hook frameworks — loaded dynamic libraries scanned for \
            the names of common iOS hook tools (Frida, Cycript, \
            MobileSubstrate, libhooker).

            What the warning means: encryption is unaffected. Messages \
            still encrypt and decrypt correctly. What weakens is the \
            screen-capture stack — a jailbreak with a kernel-level \
            screen-recording tweak can capture frames without iOS's \
            flags noticing, which is what our shield reads.

            What the warning does NOT mean: Pizzini does not refuse \
            to run, does not phone home, and does not log who you \
            are. The detection is local-only.
            """, comment: "Answer text of the FAQ section titled Device-integrity warnings in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .notYetShipped:
            return String(localized: """
            The protocol surface, storage layer, and relay fleet are \
            feature-complete. Honest open items:

            • Independent review. The complete source code of the app and \
            the relays is public under AGPL-3.0, and no independent audit \
            has taken place yet. We invite security researchers to audit \
            Pizzini and to report findings through the process in \
            SECURITY.md in the GitHub repository.
            • Multi-maintainer signing on the transparency log. Today one \
            operator signs every relay release; co-signing is the right \
            shape but not built.
            • Independent relay operators. All three onions today run on \
            one server of one provider. Spreading them across \
            jurisdictions needs N \u{2265} 3 independent operators.

            If any of these matter to your threat model, hold off. The \
            README on GitHub is the authoritative status source.
            """, comment: "Answer text of the FAQ section titled What Pizzini doesn't do yet in Settings, Help, FAQ. Basics text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .cryptoPrimitives,
             .tokenChains,
             .reproducibleBuilds,
             .threatModelLimits:
            return ""
        }
    }

    /// Advanced body. Nil when there's no extra detail to surface
    /// under the Advanced toggle.
    var advancedBody: String? {
        switch self {
        case .encryption:
            return String(localized: """
            Key exchange uses PQXDH, combining classical X25519 with \
            NIST-standardized ML-KEM-1024 (FIPS 203), the post-quantum \
            key-encapsulation standard. Ongoing messages ride the Triple \
            Ratchet: Signal's classical Double Ratchet plus the SPQR \
            post-quantum ratchet that Signal shipped in October 2025. \
            Message bytes are sealed with ChaCha20-Poly1305.

            Pairwise sessions wrap each outgoing message in a \
            sealed-sender envelope, so the message itself names no sender \
            and the relay routes it by the recipient's address. The relay \
            still sees which connected ID sends it: see "What the relay \
            can see".

            libsignal is pinned at v0.108.8. See the cryptography \
            primitives section below for the full list of algorithms in \
            use.
            """, comment: "Answer text of the FAQ section titled How Pizzini encrypts your messages in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .qrCode:
            return String(localized: """
            The URL scheme is `pizzini1://` and carries two fields: a \
            33-byte IdentityKey in hex and a `host:port` for the \
            relay endpoint. When the QR encodes the bundled fleet \
            (the default), the host field is empty — the receiving \
            phone uses its own copy of the trusted fleet.

            Encoding a BYO host into a QR you hand to a stranger \
            would pin them to your relay and narrow their anonymity \
            set, so the QR always emits the bundled-fleet sentinel \
            even when you're on a BYO relay yourself.
            """, comment: "Answer text of the FAQ section titled What's in your QR code in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .pushNotifications:
            return String(localized: """
            The actual encrypted message stays in the relay's offline \
            queue and only reaches your device when the app \
            reconnects to fetch it.

            The unread badge is incremented by a small Notification \
            Service Extension that never sees plaintext — it just \
            bumps a shared counter.

            Push is optional on the relay side. If the operator \
            hasn't configured an APNs auth key, push is simply \
            disabled — Pizzini still works, you just won't be woken \
            up on incoming messages until you open the app.

            Retention hardening (CVE-2026-28950): in April 2026 Apple \
            patched an iOS bug where notifications marked for deletion \
            were retained on-device — it let investigators recover \
            deleted Signal notification content from a seized iPhone. \
            Pizzini's exposure is limited to arrival timestamps, since \
            the payload is content-free, and four defences bound even \
            that: the relay sends a static collapse ID so successive \
            wake-ups replace each other instead of stacking; delivered \
            banners are cleared on every app open; the duress wipe \
            purges Notification Center; and pushes arriving while the \
            app is open are never added to Notification Center at all. \
            What the app cannot do is delete records an unpatched iOS \
            already failed to delete — on versions below 18.7.8 or \
            26.4.2 an update advisory appears at the top of the chat \
            list.
            """, comment: "Answer text of the FAQ section titled What notifications leak in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .screenCapture:
            return String(localized: """
            Two pipelines, two threats.

            The screenshot mask is a Core Animation reparent of the \
            app window under a secure-text-entry container — the \
            same flag Apple uses for password fields. The SwiftUI \
            view hierarchy itself is left untouched, so VoiceOver, \
            long-press → Copy on a chat bubble, and dictation in the \
            composer all keep working. There is no toggle to disable \
            it.

            The live-recording shield is a separate flag-watcher on \
            `UIScreen.isCaptured` and the external-display \
            notifications. A self-test runs on first launch and \
            after every iOS major-version update — if it ever fails, \
            the mask isn't installed and Settings shows the \
            degraded-mode notice.

            What the mask doesn't cover: system-rendered chrome \
            (permission alerts, confirmation-dialog titles, status \
            bar), and the iOS Photo / Document Picker. The picker \
            composites into Pizzini's window but renders in a \
            separate process the secure-text-entry flag doesn't \
            reach — a screenshot taken while the picker is open \
            captures the picker's contents. Treat that screen as \
            fully visible.

            A jailbroken iOS with a kernel-level screen-recording \
            tweak bypasses both pipelines entirely.
            """, comment: "Answer text of the FAQ section titled Screenshots, recording, and AirPlay in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .relayVisibility:
            return String(localized: """
            Most relay state is in memory only and is wiped on \
            restart: live route table, verify-key cache, HELLO replay \
            set, hashcash buckets. Other bounded state persists across \
            restarts under ChaCha20-Poly1305 with 0600 permissions:

            • The offline-message queue (sealed ciphertexts waiting \
            for the recipient to come online — per-peer cap, TTL \
            up to 7 days).
            • The APNs push-token map (30 days).
            • V2 chain-validator cursors and bundle-request rate \
            buckets, so restart does not reset replay or rate state.

            Without that persistence, a relay reboot would silently \
            drop messages and break push for paired devices.

            What the at-rest encryption protects against: operator \
            mistakes — a stray `cp -r`, a forgotten tarball, a \
            careless rsync. The key file lives next to the data, so \
            it's not a defense against someone who physically seizes \
            the machine. Message content is libsignal end-to-end and \
            the relay can't read it regardless of disk-level seizure.
            """, comment: "Answer text of the FAQ section titled What the relay can see in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .runYourOwnRelay:
            return String(localized: """
            Access control is layered. Relay-address secrecy is a \
            bonus, not the lock:

            • Contact-gate. Even if a stranger reaches your relay, \
            your phone drops every inbound frame whose sender \
            isn't already in your contacts. Both sides must scan \
            each other.
            • Hashcash. First-contact bundle requests cost ~1 second \
            of CPU work — a speed bump, not a hard wall (a single \
            core can still grind out proofs in bulk). The \
            load-bearing flood control is the relay-side \
            per-recipient cap on accepted bundle requests, \
            enforced per recipient per hour and persisted across \
            relay restarts.
            • Recipient-issued hash-chain tokens. Once paired, every \
            send carries a token derived from a chain seed only \
            you and the relay know. A hostile peer cannot forge \
            one.

            There is no inter-relay federation. Both peers in a \
            conversation must be reachable through a shared relay \
            for messages to route — the bundled fleet satisfies that \
            for everyone on a default install. If your group moves \
            to a BYO relay, everyone updates Settings → Relays → \
            Custom relay on the same day.
            """, comment: "Answer text of the FAQ section titled Running your own relay in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .transparencyLog:
            return String(localized: """
            Four attestation states surfaced in Settings → Relay \
            attestation:

            • Matches a signed build: the relay reports a binary \
            SHA-256 that matches a signed log entry. It is the relay's \
            own report, and it does not mean "the newest build".
            • Mismatch: the binary is in no signed entry (most often \
            a relay newer than this app, possibly a modified build). \
            Shown as a warning; sending continues.
            • Withdrawn: the operator revoked that build with a signed \
            entry. Pizzini stops sending through the relay.
            • Could not verify — the log fetch failed or was blocked. \
            Shown amber, not as a neutral "not loaded yet".

            The log is hosted on GitHub at \
            `raw.githubusercontent.com` and fetched over plain HTTPS \
            — NOT through Tor. This is one of two documented \
            clearnet exceptions (the other is a captive-portal probe \
            to `captive.apple.com` on stalled-bootstrap networks).

            What that leaks to GitHub / Cloudflare:

            • Your IP address.
            • The fact that you're running Pizzini.
            • The rough cadence at which you reconnect to a relay.

            What it does NOT leak: who you talk to, what you say, or \
            which relay you're using.

            Why we accept it: the end-to-end signature on each log \
            entry is what gives the log its integrity, not the \
            transport. An attacker who controls the host can only \
            delay or truncate the log, never forge an entry.

            Why this isn't routed through Tor today: the embedded \
            Tor daemon runs in "onion traffic only" mode and refuses \
            clearnet exits. Routing the log fetch through Tor would \
            require relaxing that flag, a worse trade-off than the \
            current IP leak.

            What changes this: an operator-hosted .onion mirror of \
            the log. When that ships, your phone fetches it through \
            Tor automatically — the code already detects .onion \
            hosts and routes them through the relay's Tor circuit.
            """, comment: "Answer text of the FAQ section titled The transparency log in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .noPreview:
            return String(localized: """
            Attachment bytes never live in `PHPhotoLibrary` or the \
            iOS `Documents` folder. They land in \
            `Application Support/attachments/` with \
            `FileProtectionType.completeUntilFirstUserAuthentication` \
            and are excluded from iCloud backup at the directory \
            level. The protection class and the backup-exclusion \
            flag are re-asserted on every directory access so a \
            future refactor can't silently downgrade either.

            If you set "Attachment preview" to "QuickLook (Apple \
            sandbox)" in Settings, Apple's \
            QuickLook service is invoked from inside Pizzini's \
            process — still sandboxed, slightly more convenient, \
            slightly less paranoid. The default is off.
            """, comment: "Answer text of the FAQ section titled Why attachment preview defaults off in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .deviceIntegrity:
            return String(localized: """
            All three checks are bypassable. A determined attacker \
            with a tweak that hides their dylib name and spoofs \
            `sysctl` will not trigger any of them. We treat the \
            checks the same way we treat the screenshot-detection \
            notification: a best-effort signal we surface honestly, \
            not a security boundary.

            The check log is emitted at a debug level that release \
            iOS drops, so a coercer who reads a sysdiagnose later \
            cannot even confirm the check fired on your device.

            We deliberately do not block jailbroken devices. Some \
            users in our threat model have legitimate reasons to \
            use them (research, accessibility, privacy tooling iOS \
            won't allow). A "blocked" splash would be theatre — \
            anyone who can jailbreak can patch it out.
            """, comment: "Answer text of the FAQ section titled Device-integrity warnings in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .duressPasscode:
            return String(localized: """
            What the duress wipe touches:

            • Every chat log (1:1 and group).
            • Every contact and every libsignal session, including the \
            long-term identity key. You'll have a new identity on next \
            launch.
            • Every received attachment file on disk, including those \
            saved to Files via Pizzini. These are separate files, not \
            part of the database: they are deleted, not made unreadable \
            by a key.
            • The SQLCipher database file and its WAL/SHM sidecars. Its \
            key is erased first, so the database cannot be opened again.
            • The Secure-Enclave wrap, the Argon2id salt, the wrapped \
            seed, and BOTH passcode slots (real and duress).
            • The APNs push token under the old identity. A new token is \
            minted when you re-register through onboarding.
            • Delivered "New message" banners in Notification Center. \
            They contain no message content, but their count and \
            timestamps would otherwise betray recent activity after the \
            wipe. (On iOS versions predating Apple's CVE-2026-28950 fix, \
            the OS itself could retain deleted notification records. That \
            part only iOS can fix.)

            What survives the wipe:

            • Nothing you set up inside Pizzini. The app returns to its \
            first-launch state: the relay host, the screenshot self-test \
            cache, and every other setting are reset to their defaults, \
            and you set up again in onboarding. This describes what the \
            app itself keeps. Copies that the system or other places keep \
            outside the app are not part of it, see the list below.

            What it does NOT cover:

            • A forensic image taken before the wipe.
            • Messages already in flight at other relays.
            • Copies of your QR photographed or sent via another app.
            • Backup files you saved somewhere else (a USB drive, a \
            laptop, a cloud folder). They stay encrypted, but only the \
            recovery key protects them. See "New phone and backups".
            """, comment: "Answer text of the FAQ section titled The duress passcode (silent wipe) in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .linkedDevices:
            return String(localized: """
            Every device has its own device number (1 to 5), its own \
            sessions with every contact device and its own device key \
            pair, which never leaves it (it is not in backups or \
            transfers); the identity key is shared. Your list of \
            devices names each device with its key, is signed with \
            the identity key and with a list key that only device 1 \
            holds, carries a counter derived from the clock and is \
            sent to every contact that understands it. A contact \
            trusts the list key of the first list it accepts and \
            afterwards accepts only lists under that key. Every \
            message carries a proof by the sending device's key; a \
            contact accepts it only from a device in the newest list \
            it holds, and only with a valid proof, before anything is \
            decrypted. A contact without a list is a single-device \
            contact. What you do on one device reaches the others as \
            sealed messages between your own devices: a copy of each \
            message, edit, deletion, reaction and file chunk you send \
            (a transcript), what you have read, and changes to \
            contacts, blocks, group invitations and settings. A device \
            accepts them only from another device in your own list, \
            and applies a change once; of two changes to one value the \
            newer wins. In a group every device of a member has its \
            own sender key; a device other than the main one changes \
            its key without a signed group operation. A device you \
            remove cannot write as you or sign \
            a list any more, but a copy that stays offline keeps what \
            it already has. A device list that rides along with a \
            message sits inside the padding, so the size of a message \
            does not show it. Each device also signs its login to a \
            relay, and a relay pins the device keys and the list key \
            of an account: a removed device cannot take over a \
            route, and a relay that refuses version 4 makes linked \
            devices unusable but reads nothing. Your contact card \
            carries a fingerprint of the list key, which a scanning \
            contact pins. A restored main device waits for the \
            newest list from its devices before it publishes its own. \
            Group operations are signed with the identity key only, \
            so a removed device that keeps a copy of it could still \
            sign them. A contact whose clock is more than two days \
            behind refuses your device lists until the clock is right. \
            The relay sees that more than one device \
            receives your messages, and when the copies for your own \
            devices leave, never what is in them. Protocol details \
            are in docs/PROTOCOL.md, sections 7.13 and 11.9.
            """, comment: "Answer text of the FAQ section titled Using Pizzini on more than one device in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .backupAndTransfer:
            return String(localized: """
            Transfer channel: the new phone shows a QR code with a fresh \
            X25519 public key, a random 32-byte code and the name of a \
            Bonjour service. The old phone connects over the local \
            network (peer-to-peer Wi-Fi allowed, cellular refused). The \
            handshake is Noise NKpsk0 with X25519, ChaCha20-Poly1305 \
            and SHA-256: the code is the pre-shared key, and the service \
            name and a hash of the code are in the transcript. Every \
            frame is authenticated with a counter nonce, so a replayed, \
            dropped or reordered frame is rejected. The six digit \
            number is derived from the handshake hash.

            The snapshot is the SQLCipher content (including the \
            libsignal store with the identity key and every session), \
            the attachment files, cut into 64 KiB chunks. The new phone \
            checks every chunk's position and a SHA-256 over the whole \
            stream, writes everything in one database transaction and \
            only then confirms. The old phone erases itself after that \
            confirmation and never before.

            Backup file: the recovery key (128 bits) is turned into a key \
            with Argon2id (128 MiB, 4 passes), then every 64 KiB chunk is \
            sealed with ChaCha20-Poly1305. The file header, the chunk \
            number and the number of chunks are authenticated with each \
            chunk, so a cut-off file, swapped or reordered chunks and \
            chunks from another backup are detected. A backup made \
            under an older recovery key stays locked with that key.

            Delivery-token chains are tied to relay state and are not \
            copied. After a transfer or restore Pizzini sets up fresh \
            ones with every contact.
            """, comment: "Answer text of the FAQ section titled New phone and backups in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")


        case .panicMode:
            return String(localized: """
            The gesture only works inside an open chat. The contacts \
            list, settings, the QR sheet, and onboarding all ignore \
            it. Composer text-input also ignores it — typing \
            involves taps on the keyboard, which iOS routes \
            separately from the chat-content area.

            Modelled on the triple-tap panic gesture in Bitchat, \
            scoped per-chat rather than wiping the whole app.
            """, comment: "Answer text of the FAQ section titled Panic mode (triple-tap to wipe a chat) in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .cryptoPrimitives:
            return String(localized: """
            The full list of primitives in use:

            • KEM — X25519 + ML-KEM-1024 (FIPS 203), a hybrid key \
            agreement via libsignal PQXDH.
            • Ratchet — Double Ratchet + SPQR (libsignal Triple \
            Ratchet, October 2025).
            • Signature — XEd25519 and Ed25519 (identity keys, \
            delivery-token verify keys, group-op signatures, \
            transparency-log operator key), plus SLH-DSA-SHA2-128s \
            (FIPS 205, hash-based) as the second, post-quantum \
            signature on every transparency-log entry. Post-quantum \
            identity signature (ML-DSA-65 or SLH-DSA-SHA2-128s) is \
            roadmap.
            • AEAD — ChaCha20-Poly1305 for relay state files. \
            libsignal uses AES-256-GCM internally for sealed-sender \
            envelopes.
            • Hash — BLAKE3 for hashcash, group-op and \
            group-bootstrap digests, delivery-token chains, and \
            SAS digits via BLAKE3-XOF. libsignal uses SHA-256 / \
            SHA-512 internally; application code does not call \
            SHA-3 or SHAKE-256.
            • KDF — HKDF-SHA-512.
            • Password hashing — Argon2id (RustCrypto `argon2` 0.5; \
            M=64 MiB, T=3, P=1, per OWASP 2025 mobile guidance). \
            Two call sites: SQLCipher key derivation and \
            passcode-verification.

            libsignal is pinned at v0.108.8. No custom crypto, ever.
            """, comment: "Answer text of the FAQ section titled Cryptography primitives in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .tokenChains:
            return String(localized: """
            After pairing, you mint a 32-byte chain seed for each \
            contact and register the root with each relay in the \
            fleet under a relay-specific chain ID. Every outgoing \
            message derives one delivery token by hashing one step \
            along the chain (BLAKE3).

            The relay verifies that the token hash-chains back to \
            your registered root. A hostile peer cannot forge a \
            valid token without your seed, and a replayed token is \
            rejected by the relay's per-recipient replay set.

            Hashcash is layered on top for first-contact only — a \
            sender who isn't yet a chain-holder pays ~1 second of \
            CPU work per bundle request. The relay-side \
            per-recipient hourly cap is what actually bounds \
            incoming-bundle pressure; hashcash is a small speed \
            bump.
            """, comment: "Answer text of the FAQ section titled Hash-chain delivery tokens in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .reproducibleBuilds:
            return String(localized: """
            The relay binary is reproducible under a pinned Docker \
            toolchain (`scripts/build-relay-release.sh`):

            • `rust:1.95.0-bookworm` container, pinned by digest.
            • `cargo vendor` for offline dependency resolution.
            • `--remap-path-prefix` to strip build-host paths from \
            the binary.
            • `SOURCE_DATE_EPOCH` pinned to the source commit \
            timestamp.

            Anyone with the source can rebuild the exact same bytes \
            and verify the SHA-256 published in \
            `transparency-log.ndjson`. Each transparency-log entry \
            is signed by the operator twice, with Ed25519 and with \
            SLH-DSA-SHA2-128s.

            What this gets you: a relay-binary swap can't be silently \
            slipped past auditors. What it doesn't get you: \
            protection against the operator running a fork of the \
            source — the signed-binary chain only tells you "this \
            is what the operator declared they deployed", not "what \
            the operator deployed is the open-source code". Diffing \
            the source is the user's responsibility.
            """, comment: "Answer text of the FAQ section titled reproducibleBuilds in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        case .threatModelLimits:
            return String(localized: """
            The threat model assumes a healthy iOS underneath. \
            Specifically:

            • A compromised iOS kernel. Pizzini's screenshot mask, \
            QR-block, and live-recording shield all rely on iOS rendering \
            and event flags. A kernel-level capture tweak bypasses all of \
            them. Encryption still holds; UI defenses don't.
            • A physically seized phone. SQLCipher + Argon2id + the \
            Secure-Enclave wrap protect the database against an attacker \
            who has the device but no passcode. Received attachments are \
            separate files, covered by iOS file protection instead. None \
            of this protects against an attacker who has the device AND \
            coerces you into entering the passcode (that's what duress \
            mode is for).
            • A camera pointed at your screen. No iOS messenger can stop \
            a second device from photographing your display.
            • Operator compromise of the relay. A malicious operator sees \
            the metadata listed in "What the relay can see": account IDs, \
            recipient IDs, timing, sizes. Content is libsignal end-to-end \
            and they can't read it. Today all three relays run on one \
            server of one operator, so a compromise of that server or \
            operator exposes the metadata of all three.
            • The transparency-log fetch (one of two documented clearnet \
            exceptions). Your IP leaks to GitHub / Cloudflare at most once \
            a day, with a neutral request that names no app or build; the \
            app ships with the log of its own build, so it works without \
            the fetch. The captive-portal probe to `captive.apple.com` \
            leaks an IP only when Tor bootstrap stalls, typically a sign \
            you're behind a hotel / airport sign-in page.
            • Endpoint malware that the user installed. A keylogger, \
            screenrecorder, or modified Pizzini build still sees what you \
            type and see. Pizzini's device-integrity checks try to \
            surface obvious compromise but they are detection only, see \
            the Device-integrity warnings section.

            Nothing on this list is an unsolved problem in messenger \
            design generally. They are the structural limits of running \
            on someone else's phone.
            """, comment: "Answer text of the FAQ section titled What Pizzini doesn't defend against in Settings, Help, FAQ. Advanced detail text. Paragraphs are separated by blank lines and lines starting with a bullet character are list items. Keep the same structure")

        // Sections with no advanced-only detail.
        case .purchase,
             .noPhoneNumbers,
             .wipingData,
             .messageActions,
             .mediaStripping,
             .prnu,
             .documentMetadata,
             .blockedTypes,
             .executableWarning,
             .notYetShipped:
            return nil
        }
    }
}
