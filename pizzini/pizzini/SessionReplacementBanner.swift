import SwiftUI

/// Strip above the message list while a new secure session of this contact is on hold (PROTOCOL 11.8, "Session
/// replacement"). The user compares the safety number with the contact in person, then accepts or ignores. Same
/// placement and tone as `VerificationBanner`: it sits where the user sees it every time the chat opens.
struct SessionReplacementBanner: View {
    let onCheckSafetyNumber: () -> Void
    let onAccept: () -> Void
    let onIgnore: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "exclamationmark.shield.fill")
                    .foregroundStyle(.orange)
                    .accessibilityHidden(true)
                Text("A new secure session from this contact is on hold. Their new messages wait until you decide.")
                    .font(.caption.weight(.semibold))
                    .multilineTextAlignment(.leading)
                Spacer(minLength: 0)
            }
            HStack(spacing: 8) {
                Button(action: onCheckSafetyNumber) {
                    Text("Safety number")
                }
                .buttonStyle(.bordered)
                Button(action: onAccept) {
                    Text("Accept new session")
                }
                .buttonStyle(.borderedProminent)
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
