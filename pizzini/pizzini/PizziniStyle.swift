import SwiftUI

/// The brand uses the system foreground and background. Status fills
/// carry white text in both appearances, always paired with a label.
enum PizziniStyle {
    static let small: CGFloat = 8
    static let inset: CGFloat = 12
    static let section: CGFloat = 16
    static let page: CGFloat = 24
    static let target: CGFloat = 44
    static let bubble: CGFloat = 16
    static let field: CGFloat = 22
    static let heading = Font.title.bold()
    static let status = Font.footnote.weight(.semibold)
    static let verified = Color(red: 0.09, green: 0.40, blue: 0.25)
    static let warning = Color(red: 0.56, green: 0.27, blue: 0.02)
    static func warningForeground(in scheme: ColorScheme) -> Color {
        scheme == .dark ? .orange : warning
    }
    static let danger = Color(red: 0.65, green: 0.13, blue: 0.12)
    static let feedback = Animation.easeOut(duration: 0.18)
}

/// Center short steps, but keep the first line and the last action
/// reachable on short windows, with the keyboard up and at large type.
struct StepPage<Content: View>: View {
    @ViewBuilder let content: () -> Content

    var body: some View {
        ScrollView {
            content()
                .frame(maxWidth: 560)
                .frame(maxWidth: .infinity)
                .padding(.vertical, PizziniStyle.section)
                .fixedSize(horizontal: false, vertical: true)
        }
        .defaultScrollAnchor(.center, for: .alignment)
        .scrollBounceBehavior(.basedOnSize)
    }
}

extension View {
    /// Preserve the label for VoiceOver and keep space for the inline title.
    @ViewBuilder
    func compactToolbarLabel() -> some View {
        #if os(iOS)
        self.labelStyle(.iconOnly)
        #else
        self.labelStyle(.titleOnly)
        #endif
    }
}
