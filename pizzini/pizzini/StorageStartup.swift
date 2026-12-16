import Foundation
import PizziniCryptoCore
import os
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

private let startupLog = Logger(subsystem: "app.pizzini", category: "storage-startup")

extension Storage {
    /// The state of the start of the store (see `StartupState`). Set by `bootstrap(open:migrate:)`, `eraseAndReinitialize`
    /// and the retry round.
    static var startupState: StartupState = .notStarted
    private static var startupRetryTask: Task<Void, Never>?
    private static var startupTriggersInstalled = false

    /// Where the start of the store stands. The Keychain rows the key
    /// material lives in are not readable before the first unlock after a
    /// restart; the app can be launched in that window (background
    /// refresh, a push), and "cannot read" must never be mistaken for "is
    /// not there" (which deletes). So the start can wait.
    enum StartupState: Equatable {
        /// `bootstrapIfNeeded()` has not run (tests and the very first moment of a launch).
        case notStarted
        /// The database is open.
        case ready
        /// A lookup was not readable. Nothing was changed; the start is tried again on the next trigger.
        case awaitingKeychain(OSStatus)
        /// The start ended without opening the database.
        case failed(StartupFailure)
    }

    enum StartupFailure: Equatable {
        /// No key the code can derive opens the database (see `unrecoverableKeyMaterialFailure`). Final.
        case keyMaterialUnavailable
        /// The database was written by a newer build (see `dataNewerThanApp`). Final.
        case dataNewerThanApp
        /// The Keychain stayed unreadable although the device had protected data available for the whole retry round.
        /// Nothing was deleted; a later trigger (unlock, foreground) tries once more.
        case keychainUnreadable(OSStatus)

        var isFinal: Bool {
            if case .keychainUnreadable = self { return false }
            return true
        }
    }

    /// Retry round while the Keychain is unreadable although protected data is available (the Keychain service can need a
    /// moment). The count and the spacing are assumptions, not measurements.
    static let startupRetryCount = 5
    static let startupRetryInterval: Duration = .seconds(1)

    /// Idempotent. Opens the store unless it is open or the start ended for good. Never throws: the outcome is
    /// `startupState`. Callers: the launch, `UIApplication.protectedDataDidBecomeAvailableNotification`, every foreground
    /// (Mac: wake and becoming active) and the retry round below.
    @discardableResult
    static func bootstrapIfNeeded() -> StartupState {
        bootstrapIfNeeded(open: { try SQLiteStorage.bootstrap() }, migrate: { try StorageMigration.run(storage: SQLiteStorage.shared) })
    }

    @discardableResult
    static func bootstrapIfNeeded(open: () throws -> Void, migrate: () throws -> Void) -> StartupState {
        switch startupState {
        case .ready:
            return startupState
        case .failed(let why) where why.isFinal:
            return startupState
        default:
            break
        }
        // A store that is open already (a duress wipe re-bootstrapped it, or only the migration threw last time) is ready.
        if SQLiteStorage.shared != nil {
            startupState = .ready
            return startupState
        }
        let wasUnreadable: OSStatus?
        if case .failed(.keychainUnreadable(let s)) = startupState { wasUnreadable = s } else { wasUnreadable = nil }
        do {
            try bootstrap(open: open, migrate: migrate)
        } catch {
            startupLog.notice("store not opened: \(String(describing: error), privacy: .private)")
        }
        // A start that already gave up on the Keychain stays given up (the message stays up) until one attempt works.
        if let wasUnreadable, case .awaitingKeychain = startupState {
            startupState = .failed(.keychainUnreadable(wasUnreadable))
        }
        return startupState
    }

    /// The whole retry round: up to `startupRetryCount` attempts, one interval apart, only while the device reports
    /// protected data as available (before that, the unlock notification is the trigger, not a timer). When every attempt
    /// fails the state becomes `failed(.keychainUnreadable)` with nothing deleted.
    static func runStartupRetryRound(
        attempts: Int = startupRetryCount,
        protectedDataAvailable: () -> Bool,
        attempt: () -> Void,
        sleep: (Duration) async -> Void,
    ) async {
        for _ in 0..<attempts {
            guard case .awaitingKeychain = startupState else { return }
            guard protectedDataAvailable() else { return }
            await sleep(startupRetryInterval)
            attempt()
        }
        if case .awaitingKeychain(let status) = startupState {
            startupState = .failed(.keychainUnreadable(status))
        }
    }

    /// One trigger: try to open the store; if it is still waiting, start the retry round (at most one at a time); then let
    /// the chat store follow the outcome.
    @MainActor
    static func startupTrigger() {
        bootstrapIfNeeded()
        ChatStore.shared.resumeAfterStorageReady()
        startRetryRoundIfWaiting()
    }

    /// Start the retry round when the start is waiting and none is running. The launch calls this alone (it must not build
    /// the chat store yet).
    @MainActor
    static func startRetryRoundIfWaiting() {
        guard case .awaitingKeychain = startupState, startupRetryTask == nil else { return }
        startupRetryTask = Task { @MainActor in
            await runStartupRetryRound(
                protectedDataAvailable: { isProtectedDataAvailable },
                attempt: {
                    bootstrapIfNeeded()
                    ChatStore.shared.resumeAfterStorageReady()
                },
                sleep: { try? await Task.sleep(for: $0) },
            )
            startupRetryTask = nil
            ChatStore.shared.resumeAfterStorageReady()
        }
    }

    /// `UIApplication.isProtectedDataAvailable` is only a gate for the timer: it is false again on a locked phone that was
    /// unlocked once, although the rows are readable then, so it never decides anything about the data itself.
    @MainActor
    static var isProtectedDataAvailable: Bool {
        #if os(iOS)
        UIApplication.shared.isProtectedDataAvailable
        #else
        true
        #endif
    }

    /// Arm the triggers once per process: unlock, foreground, and on the Mac wake and becoming active.
    @MainActor
    static func installStartupTriggers() {
        guard !startupTriggersInstalled else { return }
        startupTriggersInstalled = true
        let center = NotificationCenter.default
        #if os(iOS)
        let names: [Notification.Name] = [UIApplication.protectedDataDidBecomeAvailableNotification, UIApplication.willEnterForegroundNotification]
        for name in names {
            center.addObserver(forName: name, object: nil, queue: .main) { _ in
                Task { @MainActor in startupTrigger() }
            }
        }
        // Rows with no background reader move to the unlocked-only class once the app is active.
        center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { _ in
            Task { @MainActor in KeychainAccessibilityMigration.runIfForeground() }
        }
        #else
        center.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { _ in
            Task { @MainActor in startupTrigger() }
        }
        NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { _ in
            Task { @MainActor in startupTrigger() }
        }
        #endif
    }
}
