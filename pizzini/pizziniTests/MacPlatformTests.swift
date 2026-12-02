#if os(macOS)
import AppKit
import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The macOS-only security behaviour (docs/MAC.md, "Security parity").
@MainActor
@Suite("macOS platform behaviour", .serialized)
struct MacPlatformTests {
    private func makeWindow() -> NSWindow {
        NSWindow(contentRect: NSRect(x: 0, y: 0, width: 200, height: 120),
                 styleMask: [.titled], backing: .buffered, defer: false)
    }

    @Test("capture protection: a window is excluded from sharing and the guard applies it")
    func protectsWindow() {
        let w = makeWindow()
        w.isReleasedWhenClosed = false
        #expect(w.sharingType != .none)
        #expect(MacWindowGuard.protect(w))
        #expect(w.sharingType == .none)
        // Idempotent.
        #expect(!MacWindowGuard.protect(w))
    }

    @Test("the shield cover is a borderless opaque window, never key, never captured")
    func coverProperties() {
        let w = makeWindow()
        w.isReleasedWhenClosed = false
        let cover = MacShieldWindow(covering: w)
        #expect(cover.styleMask == [.borderless])
        #expect(cover.isOpaque)
        #expect(cover.backgroundColor == .black)
        #expect(!cover.canBecomeKey && !cover.canBecomeMain)
        #expect(cover.sharingType == .none)
        #expect(cover.frame == w.frame)
    }

    @Test("lifecycle names map to the NSApplication activation notifications")
    func lifecycleNames() {
        #expect(AppLifecycle.willDeactivate == NSApplication.willResignActiveNotification)
        #expect(AppLifecycle.didEnterBackground == NSApplication.didResignActiveNotification)
        #expect(AppLifecycle.willEnterForeground == NSApplication.willBecomeActiveNotification)
        #expect(AppLifecycle.didActivate == NSApplication.didBecomeActiveNotification)
    }

    @Test("keychain queries carry the data-protection flag on macOS")
    func keychainFlag() {
        let attrs = Keychain.platformAttributes
        #expect(attrs[kSecUseDataProtectionKeychain as String] as? Bool == true)
    }

    @Test("the app group is team-prefixed on macOS and matches the entitlement form")
    func appGroupIdentifier() {
        #expect(SharedAppGroup.identifier == "N3WYDR67GB.group.com.bytepotato.pizzini")
    }

    @Test("jailbreak indicators are not evaluated on a Mac")
    func noJailbreakCheck() {
        #expect(DeviceIntegrityMonitor.checkJailbroken() == false)
    }

    @Test("a closed main window can be told apart from other windows")
    func mainWindowDetection() {
        let w = makeWindow()
        w.isReleasedWhenClosed = false
        // No identifier: not the main window.
        #expect(!MacWindows.isMainWindow(w))
        w.identifier = NSUserInterfaceItemIdentifier("main-AppWindow-1")
        #expect(MacWindows.isMainWindow(w))
    }
}
#endif
