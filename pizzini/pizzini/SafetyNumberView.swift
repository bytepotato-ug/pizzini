import PizziniCryptoCore
import SwiftUI

/// Out-of-band verification screen for a 1:1 contact's safety number.
///
/// The 60-digit symmetric code shown here is derived from both
/// identity public keys in the Rust core
/// (`pizzini_safety_number_derive`). It is the user-visible answer to
/// the "what if someone copies their identity into WhatsApp" attack:
/// if a network-positioned attacker substitutes either side's
/// identity bytes in transit, Alice's screen and Bob's screen show
/// different digits. Read aloud over a voice call or compared in
/// person, the mismatch surfaces the MITM before the chat starts to
/// be useful.
///
/// The view is presented as a sheet from `ChatView`'s ⋯ menu. It
/// reads + mutates only one row of `ChatStore.state.contacts` (the
/// chat being verified). Re-rendering on every `verifiedAt` change is
/// intentional — the user pressing "matches" must flip the banner
/// without dismissing the sheet, so they can immediately see they're
/// in the green state.
struct SafetyNumberView: View {
    @Bindable var store: ChatStore
    let contactID: UUID
    @Environment(\.dismiss) private var dismiss

    private var contact: Contact? {
        store.state.contacts.first { $0.id == contactID }
    }

    var body: some View {
        NavigationStack {
            if let contact, let sas = store.safetyNumber(for: contact) {
                content(contact: contact, safetyNumber: sas)
            } else {
                missingState
            }
        }
    }

    private func content(contact: Contact, safetyNumber: String) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                stateBanner(for: contact)
                explanation(for: contact)
                codeBlock(safetyNumber)
                listKeyBlock(for: contact)
                pqIdentityBlock(for: contact)
                instructions(for: contact)
                actions(for: contact)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 16)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .navigationTitle("Safety number")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("Done") { dismiss() }
            }
        }
    }

    // MARK: - Sections

    /// Top-of-sheet status pill. Mirrors the three-state
    /// `ContactVerificationState` from `Models.swift` — colour is the
    /// load-bearing cue for users skimming the screen.
    @ViewBuilder
    private func stateBanner(for contact: Contact) -> some View {
        let (icon, title, subtitle, tint): (String, String, String, Color) = {
            switch contact.verificationState {
            case .verified:
                let when = contact.verifiedAt.map { Self.dateFormatter.string(from: $0) } ?? String(localized: "earlier", comment: "Fallback inside the sentence You confirmed this safety number with a contact on a date, when the date is unknown")
                return (
                    "checkmark.seal.fill",
                    String(localized: "Verified", comment: "Title of the status banner at the top of the Safety number screen"),
                    String(localized: "You confirmed this safety number with \(contact.displayName) on \(when).", comment: "Subtitle of the status banner on the Safety number screen. Placeholders: contact name, date"),
                    PizziniStyle.verified
                )
            case .scannedUnverified:
                return (
                    "qrcode.viewfinder",
                    String(localized: "Scanned in person", comment: "Title of the status banner at the top of the Safety number screen"),
                    String(localized: "You scanned \(contact.displayName)'s QR code on this device. Compare the safety number to upgrade to full trust.", comment: "Subtitle of the status banner on the Safety number screen. The placeholder is the contact name"),
                    PizziniStyle.warning
                )
            case .pastedUnverified:
                return (
                    "exclamationmark.triangle.fill",
                    String(localized: "Pasted — not yet verified", comment: "Title of the status banner at the top of the Safety number screen"),
                    String(localized: "This identity was pasted from another app. Anything could have edited the bytes in transit. Compare the safety number with \(contact.displayName) before sharing anything sensitive.", comment: "Subtitle of the status banner on the Safety number screen. The placeholder is the contact name"),
                    PizziniStyle.danger
                )
            }
        }()
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .font(.title3)
                .foregroundStyle(.white)
                .frame(width: 28)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(.white)
                Text(subtitle).font(.caption).foregroundStyle(.white)
            }
            Spacer(minLength: 0)
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 12).fill(tint))
    }

    private func explanation(for contact: Contact) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Why this matters")
                .font(.subheadline.weight(.semibold))
            Text(
                """
                The 60 digits below are computed from your identity and \
                \(contact.displayName)'s. Both phones show the same digits \
                when nothing is wrong. If someone replaced an identity \
                while you were sharing them — through SMS, another \
                messenger, or a photo of a QR — the digits won't match.
                """
            )
            .font(.caption)
            .foregroundStyle(.secondary)
        }
    }

    /// The fingerprint of the key that signs this contact's device lists. It is NOT part of the
    /// safety number (which stays the same however many devices the contact links); it is a second
    /// line to compare, and the one that shows a thief's device list.
    @ViewBuilder
    private func listKeyBlock(for contact: Contact) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Device list key", comment: "Heading of an extra line on the Safety number screen: the fingerprint of the key that signs a contact's device list")
                .font(.subheadline.weight(.semibold))
            if let found = store.listKeyFingerprint(of: contact) {
                Text(verbatim: found.text)
                    .font(.system(.footnote, design: .monospaced))
                    .textSelection(.enabled)
                Text(found.fromList
                     ? String(localized: "From the device list \(contact.displayName) sent. Both phones show the same line when nothing is wrong. It does not change when \(contact.displayName) links another device.", comment: "Caption under the device list key on the Safety number screen. The placeholder is the contact name")
                     : String(localized: "From the QR code you scanned. \(contact.displayName) has not sent a device list yet.", comment: "Caption under the device list key on the Safety number screen. The placeholder is the contact name"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                Text("\(contact.displayName) has no device list yet. Until one arrives, nothing protects this chat from a copy of \(contact.displayName)'s identity pretending to be a new device, and the QR code you scanned did not carry a device list key. Scan the QR code again in person, or compare the safety number, once \(contact.displayName) has updated the app.", comment: "Note on the Safety number screen for a contact whose app has not sent a device list. The placeholder is the contact name")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    /// What the digits above commit to besides the two identity keys: the post-quantum identities (docs/PROTOCOL.md 11.11, 14).
    @ViewBuilder
    private func pqIdentityBlock(for contact: Contact) -> some View {
        let status = store.pqStatus(for: contact.identityPub)
        VStack(alignment: .leading, spacing: 6) {
            Text("Post-quantum identity", comment: "Heading of an extra line on the Safety number screen: the fingerprint of the contact's post-quantum identity, a key that stays secure against quantum computers")
                .font(.subheadline.weight(.semibold))
            Group {
                if status.level == 3 && status.fromCard {
                    Text("Post-quantum identity matched a verification code")
                } else if status.level == 3 {
                    Text("Post-quantum identity first seen online. Compare in person.")
                } else if status.level == 2 && status.fromCard {
                    Text("Scanned post-quantum identity awaiting proof")
                } else {
                    Text("Post-quantum identity not established")
                }
            }
            .font(.footnote.weight(.medium))
            if let text = store.pqFingerprintText(of: contact) {
                Text(verbatim: text)
                    .font(.system(.footnote, design: .monospaced))
                    .textSelection(.enabled)
            }
            Text(pqCaption(status: status, contact: contact))
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private func pqCaption(status: Session.PQStatus, contact: Contact) -> String {
        let isV2 = store.safetyNumberWithVersion(for: contact)?.isV2 ?? false
        if isV2 {
            return status.fromCard
                ? String(localized: "The digits above include the post-quantum identities of you and \(contact.displayName). The line above is the one from the QR code you scanned.", comment: "Caption under the post-quantum identity on the Safety number screen. The placeholder is the contact name")
                : String(localized: "The digits above include the post-quantum identities of you and \(contact.displayName). The line above was first seen when \(contact.displayName) sent it, so compare the digits to be sure.", comment: "Caption under the post-quantum identity on the Safety number screen. The placeholder is the contact name")
        }
        return String(localized: "\(contact.displayName) has not shown a post-quantum identity yet, so the digits above cover the two identity keys only. They change once it does, and you will see a line in the chat.", comment: "Note on the Safety number screen for a contact whose app has not shown a post-quantum identity. The placeholder is the contact name")
    }

    private func codeBlock(_ sas: String) -> some View {
        let groups = sas.split(separator: " ").map(String.init)
        // Two columns of six groups feels tighter for hand-to-hand
        // reading than a single 12-row column, and stays inside the
        // narrow iPhone safe area without the digits shrinking below
        // accessible size at the default Dynamic Type setting.
        let columns = [GridItem(.flexible(), spacing: 16), GridItem(.flexible(), spacing: 16)]
        return VStack(alignment: .leading, spacing: 8) {
            Text("Compare these digits")
                .font(.subheadline.weight(.semibold))
            LazyVGrid(columns: columns, alignment: .leading, spacing: 8) {
                ForEach(Array(groups.enumerated()), id: \.offset) { _, group in
                    Text(group)
                        .font(.system(.title3, design: .monospaced).weight(.medium))
                        .accessibilityLabel(Self.accessibilityReading(of: group))
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 12).fill(Color(.secondarySystemBackground)))
            .accessibilityElement(children: .combine)
            .accessibilityLabel("Safety number: \(Self.accessibilityReading(of: sas))")
        }
    }

    private func instructions(for contact: Contact) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("How to compare")
                .font(.subheadline.weight(.semibold))
            Text("1. Call \(contact.displayName) — voice or video, not a messenger they could have lost.")
            Text("2. Read the digits to each other group by group.")
            Text("3. If every group matches, tap \"They match\". If even one differs, tap \"They don't match\" and reach out by another channel — do not send anything sensitive.")
        }
        .font(.caption)
        .foregroundStyle(.secondary)
    }

    @ViewBuilder
    private func actions(for contact: Contact) -> some View {
        VStack(spacing: 8) {
            if contact.verifiedAt == nil {
                Button {
                    store.markVerified(contactId: contact.id)
                } label: {
                    Label("They match — mark as verified", systemImage: "checkmark.seal.fill")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(.green)
                Button(role: .destructive) {
                    store.clearVerification(contactId: contact.id)
                    // Leave the sheet open so the user can re-check the
                    // digits and pivot — closing it would hide the very
                    // information they need to debug "wait, is this the
                    // right person?"
                } label: {
                    Label("They don't match", systemImage: "exclamationmark.triangle")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
            } else {
                Button(role: .destructive) {
                    store.clearVerification(contactId: contact.id)
                } label: {
                    Label("Mark as not verified", systemImage: "arrow.uturn.backward")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
            }
        }
        .padding(.top, 8)
    }

    private var missingState: some View {
        VStack(spacing: 12) {
            Image(systemName: "questionmark.app.dashed")
                .font(.largeTitle)
                .foregroundStyle(.secondary)
            Text("Safety number unavailable")
                .font(.headline)
            Text("Pizzini is still loading your identity. Try again in a moment.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 32)
            Button("Close") { dismiss() }
                .buttonStyle(.bordered)
                .padding(.top, 8)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .navigationTitle("Safety number")
        .navigationBarTitleDisplayMode(.inline)
    }

    // MARK: - Helpers

    /// Space-separates each digit so VoiceOver reads "one two three"
    /// instead of pronouncing "12345" as twelve-thousand-three-hundred-
    /// forty-five. Critical for users who actually rely on assistive
    /// tech to perform the comparison.
    private static func accessibilityReading(of digits: String) -> String {
        digits.map { c in c == " " ? "," : String(c) }.joined(separator: " ")
    }

    private static let dateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        return f
    }()
}

/// Inline strip rendered above the chat composer when the contact
/// hasn't been SAS-verified yet. Tap → opens `SafetyNumberView`.
/// Hidden the moment `verifiedAt` is set, even mid-session.
struct VerificationBanner: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    let contact: Contact
    let onVerify: () -> Void

    var body: some View {
        let (icon, headline, tint): (String, String, Color) = {
            switch contact.verificationState {
            case .verified:
                return ("checkmark.seal.fill", "", .clear) // hidden
            case .scannedUnverified:
                return ("qrcode.viewfinder", String(localized: "Compare safety number to fully verify", comment: "Headline of the orange strip above the message box for a contact who was scanned but not verified"), PizziniStyle.warning)
            case .pastedUnverified:
                return ("exclamationmark.triangle.fill", String(localized: "Identity was pasted — verify safety number before sharing", comment: "Headline of the red strip above the message box for a contact whose identity was pasted"), PizziniStyle.danger)
            }
        }()
        if contact.verificationState != .verified {
            let action = Button(action: onVerify) {
                HStack(spacing: PizziniStyle.small) {
                    Image(systemName: icon)
                        .font(.system(size: 18))
                        .accessibilityHidden(true)
                    Text(headline)
                        .font(typeSize.isAccessibilitySize ? .caption2.weight(.semibold) : PizziniStyle.status)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                    Image(systemName: "chevron.forward")
                        .font(.caption2.weight(.bold))
                        .accessibilityHidden(true)
                }
                .foregroundStyle(.primary)
                .padding(.horizontal, PizziniStyle.inset)
                .padding(.vertical, PizziniStyle.small)
                .frame(minHeight: PizziniStyle.target)
                .background(tint.opacity(0.16), in: RoundedRectangle(cornerRadius: PizziniStyle.inset))
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint("Opens the safety-number comparison screen")
            Group {
                if typeSize.isAccessibilitySize {
                    ViewThatFits(in: .vertical) {
                        action.fixedSize(horizontal: false, vertical: true)
                        // Keep the entire warning visible when possible while
                        // leaving room for the conversation and composer.
                        action.dynamicTypeSize(...DynamicTypeSize.accessibility2)
                            .fixedSize(horizontal: false, vertical: true)
                        ScrollView { action }
                    }
                    .frame(maxHeight: 160)
                } else {
                    action.fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.horizontal, PizziniStyle.inset)
            .padding(.vertical, PizziniStyle.small)
        }
    }
}
