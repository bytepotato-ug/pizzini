#if os(macOS)
import AppKit
import SwiftUI

/// Menu bar commands of the Mac app (docs/MAC.md, "Menus").
///
/// - File > New Chat (Command-N): the same "add a contact or group" dialog
///   as the "+" button. It replaces "New Window": there is one window and
///   one store, a second window would only be a second view of the same
///   chats.
/// - Window > Open Pizzini (Command-0): brings the main window back, or
///   opens it if it was closed. App Store guideline 2.4.5 wants a menu path
///   to the main window; closing the window leaves the app running.
/// - Pizzini > Lock Now (Command-L): puts the lock screen up at once, when
///   a lock (biometrics or app passcode) is set.
struct MacCommands: Commands {
    @Environment(\.openWindow) private var openWindow
    @State private var lockManager = LockManager.shared

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button(String(localized: "New Chat…", comment: "Menu item in the File menu on the Mac that starts adding a contact or group")) {
                MacWindows.showMainWindow(open: { openWindow(id: MacWindows.mainWindowID) })
                MacUIState.shared.requestNewChat()
            }
            .keyboardShortcut("n", modifiers: .command)
            .disabled(lockManager.isLocked)
        }
        CommandGroup(after: .appInfo) {
            Button(String(localized: "Lock Now", comment: "Menu item in the app menu on the Mac that locks Pizzini immediately")) {
                lockManager.lockNow()
            }
            .keyboardShortcut("l", modifiers: .command)
            .disabled(!lockManager.isLockGateActive || lockManager.isLocked)
        }
        CommandGroup(before: .windowList) {
            Button(String(localized: "Open Pizzini", comment: "Menu item in the Window menu on the Mac that shows the main window, also after it was closed")) {
                MacWindows.showMainWindow(open: { openWindow(id: MacWindows.mainWindowID) })
            }
            .keyboardShortcut("0", modifiers: .command)
            Divider()
        }
    }
}

enum MacWindows {
    static let mainWindowID = "main"

    /// Brings the main window to the front. If there is none (the user
    /// closed it), asks SwiftUI to open one. Never opens a second one.
    @MainActor
    static func showMainWindow(open: () -> Void) {
        NSApp.activate()
        if let existing = NSApp.windows.first(where: { isMainWindow($0) }) {
            if existing.isMiniaturized { existing.deminiaturize(nil) }
            existing.makeKeyAndOrderFront(nil)
        } else {
            open()
        }
    }

    /// The main window is the one that is not a panel, a sheet, one of our
    /// covers or the settings window.
    @MainActor
    static func isMainWindow(_ w: NSWindow) -> Bool {
        !(w is NSPanel) && !(w is MacShieldWindow) && w.sheetParent == nil
            && w.identifier?.rawValue.contains(mainWindowID) == true
    }
}
#endif
