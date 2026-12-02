import AVFoundation
import Foundation
import SwiftUI
import UserNotifications

#if os(iOS)
import UIKit
#else
import AppKit
#endif

// One small seam between the UIKit and AppKit builds of the same sources
// (docs/MAC.md). Everything here either forwards to the iOS call the code
// used before, or to the closest honest macOS equivalent. Anything with a
// security consequence does NOT live here: it has its own file under
// `Mac/` (window protection, privacy shield, text input hardening) or is
// iOS-only on purpose (jailbreak checks, BGTaskScheduler).

/// Names of the four app lifecycle moments the lock, the privacy shield and
/// the relay connection react to. On iOS they are the UIScene notifications
/// the code always used. On macOS the equivalents are the NSApplication
/// activation notifications, which fire in the same order:
///
///     willDeactivate  (willResignActive)
///     didEnterBackground  (didResignActive)
///     willEnterForeground  (willBecomeActive)
///     didActivate  (didBecomeActive)
enum AppLifecycle {
    static var willDeactivate: Notification.Name {
        #if os(iOS)
        UIScene.willDeactivateNotification
        #else
        NSApplication.willResignActiveNotification
        #endif
    }

    static var didEnterBackground: Notification.Name {
        #if os(iOS)
        UIScene.didEnterBackgroundNotification
        #else
        NSApplication.didResignActiveNotification
        #endif
    }

    static var willEnterForeground: Notification.Name {
        #if os(iOS)
        UIScene.willEnterForegroundNotification
        #else
        NSApplication.willBecomeActiveNotification
        #endif
    }

    static var didActivate: Notification.Name {
        #if os(iOS)
        UIScene.didActivateNotification
        #else
        NSApplication.didBecomeActiveNotification
        #endif
    }
}

/// `AVAudioSession` exists only on iOS. On macOS the audio hardware is
/// shared without a session to configure, so these are no-ops there.
enum PlatformAudioSession {
    static func beginRecording() throws {
        #if os(iOS)
        let session = AVAudioSession.sharedInstance()
        try session.setCategory(.playAndRecord, mode: .default, options: [])
        try session.setActive(true)
        #endif
    }

    static func beginPlayback() throws {
        #if os(iOS)
        let session = AVAudioSession.sharedInstance()
        try session.setCategory(.playback, mode: .default, options: [])
        try session.setActive(true)
        #endif
    }

    static func end() {
        #if os(iOS)
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        #endif
    }
}

extension View {
    /// Hides the floating tab pill while a chat is open. The Mac has no tab
    /// bar, the chat sits in the detail column of the split view.
    func hidingTabBar() -> some View {
        #if os(iOS)
        toolbar(.hidden, for: .tabBar)
        #else
        self
        #endif
    }
}

extension View {
    /// A picker that opens its choices on a pushed screen on iOS and as a
    /// pop-up menu on a Mac (there is no pushed-screen picker there).
    func navigationLinkPickerStyle() -> some View {
        #if os(iOS)
        pickerStyle(.navigationLink)
        #else
        pickerStyle(.menu)
        #endif
    }
}

/// Platform calls that exist on both systems under different names.
enum Platform {
    static let isMac: Bool = {
        #if os(macOS)
        true
        #else
        false
        #endif
    }()

    /// Asks the OS to deliver (or stop delivering) APNs device tokens.
    @MainActor
    static func registerForRemoteNotifications() {
        #if os(iOS)
        UIApplication.shared.registerForRemoteNotifications()
        #else
        NSApplication.shared.registerForRemoteNotifications()
        #endif
    }

    @MainActor
    static func unregisterForRemoteNotifications() {
        #if os(iOS)
        UIApplication.shared.unregisterForRemoteNotifications()
        #else
        NSApplication.shared.unregisterForRemoteNotifications()
        #endif
    }

    /// The system settings page where the user can fix a denied permission.
    @MainActor
    static func openSystemPrivacySettings() {
        #if os(iOS)
        if let url = URL(string: UIApplication.openSettingsURLString) {
            UIApplication.shared.open(url)
        }
        #else
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Microphone") {
            NSWorkspace.shared.open(url)
        }
        #endif
    }

    /// Soft tap on a new message while the app is in the background. A Mac
    /// has no Taptic Engine to speak of (trackpads only click on touch), and
    /// a haptic that the user cannot feel is a setting that lies, so the Mac
    /// build neither offers the setting nor performs anything here.
    @MainActor
    static func lightHaptic() {
        #if os(iOS)
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        #endif
    }

    @MainActor
    static func heavyHaptic() {
        #if os(iOS)
        UIImpactFeedbackGenerator(style: .heavy).impactOccurred()
        #endif
    }

    @MainActor
    static func mediumHaptic() {
        #if os(iOS)
        UIImpactFeedbackGenerator(style: .medium).impactOccurred()
        #endif
    }
}

/// The one place the app writes sensitive text to the system pasteboard, so
/// the "local only, short lived, wiped by us if nobody replaced it" policy
/// is the same on both systems (see the long comment at the Copy button in
/// `ProfileView`). On iOS this is exactly the `UIPasteboard` call the code
/// used before. On macOS it is `NSPasteboard` with `.currentHostOnly` (no
/// Universal Clipboard) and the two conventional marker types that make
/// clipboard managers skip the item.
enum PlatformPasteboard {
    /// Writes `text`, schedules the wipe, returns nothing the caller needs.
    @MainActor
    static func writeLocalOnly(_ text: String, expiringAfter seconds: TimeInterval, log: String? = nil) {
        #if os(iOS)
        UIPasteboard.general.setObjects(
            [text],
            localOnly: true,
            expirationDate: Date().addingTimeInterval(seconds),
        )
        let generation = UIPasteboard.general.changeCount
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds) {
            guard UIPasteboard.general.changeCount == generation else { return }
            UIPasteboard.general.items = []
            if let log { pzLog(log) }
        }
        #else
        let pb = NSPasteboard.general
        pb.prepareForNewContents(with: [.currentHostOnly])
        let item = NSPasteboardItem()
        item.setString(text, forType: .string)
        // nspasteboard.org conventions: clipboard managers leave these out
        // of their history.
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        pb.writeObjects([item])
        let generation = pb.changeCount
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds) {
            guard NSPasteboard.general.changeCount == generation else { return }
            NSPasteboard.general.clearContents()
            if let log { pzLog(log) }
        }
        #endif
    }
}

#if os(macOS)

// MARK: - UIKit names the shared views use, mapped onto AppKit

/// `UIImage` is used by the QR renderer and the attachment thumbnails. On
/// macOS it is an `NSImage`; the two spots that need `init(cgImage:)` get it
/// from the extension below.
typealias UIImage = NSImage

extension NSImage {
    nonisolated convenience init(cgImage: CGImage) {
        self.init(cgImage: cgImage, size: NSSize(width: cgImage.width, height: cgImage.height))
    }

    /// `UIImage.cgImage`.
    nonisolated var cgImage: CGImage? {
        cgImage(forProposedRect: nil, context: nil, hints: nil)
    }
}

extension Image {
    init(uiImage: NSImage) {
        self.init(nsImage: uiImage)
    }
}

extension Color {
    init(uiColor: NSColor) {
        self.init(nsColor: uiColor)
    }
}

/// The semantic UIColors the views name, with the AppKit colours that play
/// the same role in a window (not the iOS "grouped table" look).
extension NSColor {
    static var systemBackground: NSColor { .windowBackgroundColor }
    static var secondarySystemBackground: NSColor { .controlBackgroundColor }
    static var tertiarySystemBackground: NSColor { .underPageBackgroundColor }
    static var systemGroupedBackground: NSColor { .windowBackgroundColor }
    static var secondarySystemGroupedBackground: NSColor { .controlBackgroundColor }
    static var systemFill: NSColor { .quaternaryLabelColor }
    static var secondarySystemFill: NSColor { .quaternaryLabelColor }
    static var tertiarySystemFill: NSColor { .quaternaryLabelColor }
    static var separator: NSColor { .separatorColor }
    static var label: NSColor { .labelColor }
    static var secondaryLabel: NSColor { .secondaryLabelColor }
    static var tertiaryLabel: NSColor { .tertiaryLabelColor }
}

// MARK: - SwiftUI modifiers that exist only on iOS

/// Same cases as the iOS type so call sites need no `#if`.
enum TextInputAutocapitalization {
    case never, words, sentences, characters
}

enum PlatformKeyboardType {
    case `default`, URL, numberPad, decimalPad, emailAddress, asciiCapable
}

enum PlatformTitleDisplayMode {
    case automatic, inline, large
}

extension ToolbarItemPlacement {
    /// The iPhone nav bar's leading and trailing slots are the window
    /// toolbar's leading and trailing parts on a Mac.
    static var topBarLeading: ToolbarItemPlacement { .navigation }
    static var topBarTrailing: ToolbarItemPlacement { .automatic }
}

extension View {
    /// There is no full screen cover on macOS; the closest thing is a sheet.
    func fullScreenCover<Item: Identifiable, Content: View>(
        item: Binding<Item?>,
        @ViewBuilder content: @escaping (Item) -> Content
    ) -> some View {
        sheet(item: item, content: content)
    }

    func fullScreenCover<Content: View>(
        isPresented: Binding<Bool>,
        @ViewBuilder content: @escaping () -> Content
    ) -> some View {
        sheet(isPresented: isPresented, content: content)
    }

    /// macOS has no software keyboard.
    func textInputAutocapitalization(_ value: TextInputAutocapitalization?) -> some View { self }
    func keyboardType(_ type: PlatformKeyboardType) -> some View { self }
    func navigationBarTitleDisplayMode(_ mode: PlatformTitleDisplayMode) -> some View { self }
}

#endif
