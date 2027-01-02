//
//  pizziniApp.swift
//  pizzini
//
//  Created by username on 08.05.26.
//

import SwiftUI

#if os(iOS)
@main
struct pizziniApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        WindowGroup {
            RootView()
        }
    }
}
#else
/// The Mac app (docs/MAC.md): one main window, a Settings window, menu
/// commands. Same `ContentView` and the same stores as the iPhone.
@main
struct pizziniApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        // A `WindowGroup`, not a single `Window`: it appears in the Window
        // menu and the Dock reopens it after it was closed (App Store
        // guideline 2.4.5). "New Window" is removed in `MacCommands`;
        // there is one window and one store. State restoration is off: a
        // restored window would come back on the chat that was open.
        WindowGroup(String("Pizzini"), id: MacWindows.mainWindowID) {
            RootView()
                .frame(minWidth: 780, minHeight: 520)
        }
        .defaultSize(width: 1060, height: 720)
        .restorationBehavior(.disabled)
        .commands { MacCommands() }

        Settings {
            MacSettingsRoot()
        }
    }
}

/// The Settings window. It is a window of its own, so it needs its own
/// lock and shield layers; the ones in `ContentView` do not cover it.
struct MacSettingsRoot: View {
    @State private var store = ChatStore.shared
    @State private var lockManager = LockManager.shared

    var body: some View {
        ZStack {
            NavigationStack {
                SettingsView(store: store)
            }
            if lockManager.isLocked {
                LockOverlayView(lockManager: lockManager, store: store)
            }
            if lockManager.isShielded {
                PrivacyShieldView()
            }
        }
        .frame(minWidth: 520, idealWidth: 560, minHeight: 560, idealHeight: 640)
        .preferredColorScheme(store.state.appearanceMode.preferredColorScheme)
        .screenCaptureShielded()
    }
}
#endif

/// `ContentView`, or in Debug builds a screen for the store screenshots.
private struct RootView: View {
    var body: some View {
        #if DEBUG
        if let screen = StoreShots.screen { StoreShots.root(screen) } else { ContentView() }
        #else
        ContentView()
        #endif
    }
}
