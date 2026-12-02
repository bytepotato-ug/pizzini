#if os(macOS)
import AppKit
import os

private let guardLog = Logger(subsystem: "app.pizzini", category: "macguard")

/// What the Mac build does instead of the iOS screenshot mask
/// (`WindowSecureMask`), the window-level privacy shield
/// (`PrivacyShieldWindow`) and the recording monitor
/// (`ScreenCaptureMonitor`). docs/MAC.md, "Security parity".
///
/// 1. **Capture protection.** Every window the app owns gets
///    `sharingType = .none`: the window server leaves it out of screenshots,
///    window captures and screen sharing. This is a documented AppKit
///    property and replaces the secure-text-field layer trick the iOS build
///    has to use because iOS offers nothing like it. It is applied to
///    windows the moment they exist (SwiftUI creates them, sheets, popovers
///    and panels included), not once at launch.
/// 2. **Cover when inactive.** While the app is not the active app, and
///    while a window is minimised (the Dock keeps a snapshot of it), an
///    opaque black borderless child window sits over that window,
///    title bar included, so neither Mission Control, an App Exposé nor the
///    Dock thumbnail show a chat.
/// 3. **Sleep and screen sleep count as leaving the app**, so the auto-lock
///    timer runs while the Mac sleeps.
@MainActor
final class MacWindowGuard: NSObject {
    static let shared = MacWindowGuard()

    private var covers: [ObjectIdentifier: MacShieldWindow] = [:]
    private var installed = false
    /// Number of windows `sharingType = .none` was applied to, for tests.
    private(set) var protectedWindowCount = 0

    private override init() { super.init() }

    func install() {
        guard !installed else { return }
        installed = true
        let nc = NotificationCenter.default
        // `didUpdate` fires after every pass through the event loop; the
        // work per call is one comparison per window, and it is what
        // catches a window in the first frame after SwiftUI created it.
        nc.addObserver(self, selector: #selector(windowsMayHaveChanged), name: NSApplication.didUpdateNotification, object: nil)
        nc.addObserver(self, selector: #selector(windowsMayHaveChanged), name: NSWindow.didBecomeKeyNotification, object: nil)
        nc.addObserver(self, selector: #selector(windowsMayHaveChanged), name: NSWindow.didExposeNotification, object: nil)
        nc.addObserver(self, selector: #selector(appWillResignActive), name: NSApplication.willResignActiveNotification, object: nil)
        nc.addObserver(self, selector: #selector(appDidBecomeActive), name: NSApplication.didBecomeActiveNotification, object: nil)
        nc.addObserver(self, selector: #selector(windowWillMiniaturize(_:)), name: NSWindow.willMiniaturizeNotification, object: nil)
        nc.addObserver(self, selector: #selector(windowDidDeminiaturize(_:)), name: NSWindow.didDeminiaturizeNotification, object: nil)
        nc.addObserver(self, selector: #selector(windowWillClose(_:)), name: NSWindow.willCloseNotification, object: nil)
        nc.addObserver(self, selector: #selector(windowDidResize(_:)), name: NSWindow.didResizeNotification, object: nil)

        let ws = NSWorkspace.shared.notificationCenter
        ws.addObserver(self, selector: #selector(systemWillSleep), name: NSWorkspace.willSleepNotification, object: nil)
        ws.addObserver(self, selector: #selector(systemWillSleep), name: NSWorkspace.screensDidSleepNotification, object: nil)
        ws.addObserver(self, selector: #selector(systemDidWake), name: NSWorkspace.didWakeNotification, object: nil)
        ws.addObserver(self, selector: #selector(systemDidWake), name: NSWorkspace.screensDidWakeNotification, object: nil)
        applyToAllWindows()
    }

    // MARK: - Capture protection

    /// Sets `sharingType = .none`. Returns true if it changed anything.
    @discardableResult
    static func protect(_ window: NSWindow) -> Bool {
        guard window.sharingType != .none else { return false }
        window.sharingType = .none
        return true
    }

    func applyToAllWindows() {
        for w in NSApp.windows where Self.protect(w) {
            protectedWindowCount += 1
        }
        MacTextInputHardening.hardenFocused()
    }

    @objc private func windowsMayHaveChanged() {
        applyToAllWindows()
    }

    // MARK: - Cover

    /// Windows that should carry a cover: everything the app owns that is
    /// on screen or minimised, except covers themselves.
    private func coverableWindows() -> [NSWindow] {
        NSApp.windows.filter { !($0 is MacShieldWindow) && ($0.isVisible || $0.isMiniaturized) }
    }

    func raiseCovers() {
        for w in coverableWindows() { raiseCover(on: w) }
    }

    func lowerCovers() {
        for cover in covers.values {
            cover.parent?.removeChildWindow(cover)
            cover.orderOut(nil)
        }
        covers.removeAll()
    }

    private func raiseCover(on window: NSWindow) {
        let key = ObjectIdentifier(window)
        if let existing = covers[key] {
            existing.setFrame(window.frame, display: true)
            return
        }
        let cover = MacShieldWindow(covering: window)
        covers[key] = cover
        window.addChildWindow(cover, ordered: .above)
        cover.orderFront(nil)
    }

    private func lowerCover(on window: NSWindow) {
        guard let cover = covers.removeValue(forKey: ObjectIdentifier(window)) else { return }
        window.removeChildWindow(cover)
        cover.orderOut(nil)
    }

    /// Number of covers currently up, for tests.
    var activeCoverCount: Int { covers.count }

    @objc private func appWillResignActive() {
        raiseCovers()
    }

    @objc private func appDidBecomeActive() {
        // `LockManager` has decided lock or no lock on willBecomeActive,
        // so by the time this runs whatever is under the cover is right.
        lowerCovers()
        applyToAllWindows()
    }

    @objc private func windowWillMiniaturize(_ note: Notification) {
        guard let w = note.object as? NSWindow, !(w is MacShieldWindow) else { return }
        raiseCover(on: w)
    }

    @objc private func windowDidDeminiaturize(_ note: Notification) {
        guard let w = note.object as? NSWindow, !(w is MacShieldWindow) else { return }
        if NSApp.isActive { lowerCover(on: w) }
    }

    @objc private func windowWillClose(_ note: Notification) {
        guard let w = note.object as? NSWindow, !(w is MacShieldWindow) else { return }
        lowerCover(on: w)
    }

    @objc private func windowDidResize(_ note: Notification) {
        guard let w = note.object as? NSWindow, let cover = covers[ObjectIdentifier(w)] else { return }
        cover.setFrame(w.frame, display: true)
    }

    // MARK: - Sleep

    /// Sleep and screen sleep each post their own notifications, often both.
    /// `LockManager.handleWillEnterForeground` fails closed when it finds no
    /// recorded departure, so a second wake notification would lock an app
    /// that was only just unlocked. One departure, one return.
    private var asleep = false

    @objc private func systemWillSleep() {
        guard !asleep else { return }
        asleep = true
        // A sleeping Mac is a Mac nobody is watching. Start the auto-lock
        // clock and put the shield up before the screen goes dark, so the
        // first frame after wake is already covered.
        LockManager.shared.handleWillDeactivate()
        LockManager.shared.handleDidEnterBackground()
        raiseCovers()
    }

    @objc private func systemDidWake() {
        guard asleep else { return }
        asleep = false
        // Only the lock decision is taken here. The shield and covers stay
        // up until the app is active again, which is when the user can see
        // it, and `didBecomeActive` clears them.
        LockManager.shared.handleWillEnterForeground()
        if NSApp.isActive {
            LockManager.shared.handleDidActivate()
            lowerCovers()
        }
    }
}

/// Opaque black borderless window laid over another window of the app.
final class MacShieldWindow: NSWindow {
    init(covering window: NSWindow) {
        super.init(contentRect: window.frame, styleMask: [.borderless], backing: .buffered, defer: false)
        isReleasedWhenClosed = false
        backgroundColor = .black
        isOpaque = true
        hasShadow = false
        // The cover itself must never appear in a capture either.
        sharingType = .none
        collectionBehavior = [.transient, .ignoresCycle, .fullScreenAuxiliary]
        isExcludedFromWindowsMenu = true
        setAccessibilityElement(false)
    }

    override var canBecomeKey: Bool { false }
    override var canBecomeMain: Bool { false }
}
#endif
