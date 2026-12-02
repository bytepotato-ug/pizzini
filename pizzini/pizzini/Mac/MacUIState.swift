#if os(macOS)
import Observation

/// Requests from menu commands to views that own the state they act on.
/// A menu item cannot reach a `@State` inside a view; it bumps a counter
/// here and the view reacts with `.onChange`.
@MainActor
@Observable
final class MacUIState {
    static let shared = MacUIState()
    private init() {}

    /// "New chat" from the File menu or its shortcut.
    private(set) var newChatRequests = 0

    func requestNewChat() { newChatRequests += 1 }
}
#endif
