import Foundation
import Testing

/// `textSelection` offers the system's Copy, which writes to the pasteboard
/// that syncs to other devices and never expires. Message bubbles must not.
@Suite("Message bubbles offer no system copy")
struct GroupBubbleCopyTests {
    @Test("no chat view enables text selection", arguments: ["ChatView.swift", "GroupChatView.swift", "MessageActionViews.swift"])
    func noSelection(file: String) throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("pizzini/\(file)")
        #expect(try !String(contentsOf: url, encoding: .utf8).contains(".textSelection("))
    }
}
