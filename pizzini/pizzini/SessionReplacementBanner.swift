import SwiftUI

/// Strip above the message list while a new secure session of this contact is on hold (PROTOCOL 11.8, "Session
/// replacement"). The user compares the safety number with the contact in person, then accepts or ignores. Same
/// placement and tone as `VerificationBanner`: it sits where the user sees it every time the chat opens.
///
/// For a contact that proved it holds the pair key (PROTOCOL 11.10) there is no "accept": a thief of the identity key
/// passes a safety number check. The strip says what to do instead, scan their code again in person, and offers only the
/// safety number and "ignore".
struct SessionReplacementBanner: View {
    let needsPairAgain: Bool
    /// The pairing code flow (PROTOCOL 11.10): show our code, scan theirs. `onScan` is nil on a Mac, which has no camera in the
    /// app: it shows its code and the contact's phone scans it.
    var onShowCode: () -> Void = {}
    var onScan: (() -> Void)? = nil
    let onCheckSafetyNumber: () -> Void
    let onAccept: () -> Void
    let onIgnore: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "exclamationmark.shield.fill")
                    .foregroundStyle(.orange)
                    .accessibilityHidden(true)
                if needsPairAgain {
                    Text("This contact could not prove it is them. Their new messages wait. To continue, meet in person: one of you shows a code, the other scans it.")
                        .font(.caption.weight(.semibold))
                        .multilineTextAlignment(.leading)
                } else {
                    Text("A new secure session from this contact is on hold. Their new messages wait until you decide.")
                        .font(.caption.weight(.semibold))
                        .multilineTextAlignment(.leading)
                }
                Spacer(minLength: 0)
            }
            HStack(spacing: 8) {
                Button(action: onCheckSafetyNumber) {
                    Text("Safety number")
                }
                .buttonStyle(.bordered)
                if needsPairAgain {
                    Button(action: onShowCode) {
                        Text("Show my code")
                    }
                    .buttonStyle(.borderedProminent)
                    if let onScan {
                        Button(action: onScan) {
                            Text("Scan their code")
                        }
                        .buttonStyle(.borderedProminent)
                    }
                } else {
                    Button(action: onAccept) {
                        Text("Accept new session")
                    }
                    .buttonStyle(.borderedProminent)
                }
                Button(role: .destructive, action: onIgnore) {
                    Text("Ignore")
                }
                .buttonStyle(.bordered)
            }
            .controlSize(.small)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.12))
        .accessibilityElement(children: .contain)
    }
}
