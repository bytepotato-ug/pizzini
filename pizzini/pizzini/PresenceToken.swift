import Foundation
import LocalAuthentication
import SwiftUI

/// Proof that the person holding the device confirmed it is them (Face ID or
/// the device passcode) a moment ago, for exactly one sensitive action.
///
/// Why a value the action has to be handed: a confirmation that lives only in
/// the view that asked for it is skipped by every other way into the same
/// code (a retry button, a second screen). Flows that move data off the
/// device or hand the account to another device take the token as a
/// parameter and refuse to start without a valid one.
///
/// The token is valid for `lifetime` seconds on the monotonic clock, so
/// winding the wall clock back extends nothing, and it can be redeemed once.
@MainActor
final class PresenceToken {
    /// One pass of confirm, scan and compare number takes well under this.
    static let lifetime: TimeInterval = 120

    private let issuedAt: TimeInterval
    private let clock: () -> TimeInterval
    private var redeemed = false

    init(issuedAt: TimeInterval, clock: @escaping () -> TimeInterval) {
        self.issuedAt = issuedAt
        self.clock = clock
    }

    /// True the first time, while the token is fresh. False after that, after
    /// `lifetime`, or when the clock reads earlier than the issue time (a
    /// different boot: the reading means nothing).
    func redeem() -> Bool {
        guard !redeemed else { return false }
        redeemed = true
        let age = clock() - issuedAt
        return age >= 0 && age <= Self.lifetime
    }
}

extension LockManager {
    /// Asks for Face ID, with the device passcode as fallback, and returns a
    /// fresh single-use token. Throws like `authenticate`. Every sensitive
    /// action asks again: there is no remembered confirmation window.
    func confirmPresence(reason: String) async throws -> PresenceToken {
        try await authenticate(reason: reason)
        return PresenceToken(issuedAt: Self.uptimeSeconds(), clock: { Self.uptimeSeconds() })
    }

    /// True when the device has no passcode at all, so there is nothing to
    /// confirm against.
    static func deviceHasNoPasscode() -> Bool {
        var error: NSError?
        let context = LAContext()
        guard !context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else { return false }
        return error?.code == LAError.passcodeNotSet.rawValue
    }
}

/// Runs a sensitive action only after a fresh confirmation of the device
/// owner. Used for the actions that change or switch off the protection of
/// the account, where the app passcode itself is not the right proof.
@MainActor
struct PresenceGate {
    enum Outcome: Equatable {
        case done
        case cancelled
        case failed(String)
    }

    var confirm: (String) async throws -> PresenceToken = { try await LockManager.shared.confirmPresence(reason: $0) }
    var deviceHasNoPasscode: () -> Bool = { LockManager.deviceHasNoPasscode() }

    static let live = PresenceGate()

    /// Confirms, then runs `action`. A device without any passcode has
    /// nothing to confirm against: the action runs after its own dialog, as
    /// refusing would lock the owner out of their own settings. Pass
    /// `requiresDeviceLock` for actions that hand data to another device,
    /// which stay blocked in that case.
    func perform(reason: String, requiresDeviceLock: Bool = false, _ action: () -> Void) async -> Outcome {
        do {
            let token = try await confirm(reason)
            guard token.redeem() else { return .failed(Self.couldNotConfirm) }
            action()
            return .done
        } catch LockManager.AuthError.cancelled {
            return .cancelled
        } catch LockManager.AuthError.unavailable(let message) {
            if !requiresDeviceLock, deviceHasNoPasscode() {
                action()
                return .done
            }
            return .failed(message)
        } catch LockManager.AuthError.failed(let message) {
            return .failed(message)
        } catch {
            return .failed(Self.couldNotConfirm)
        }
    }

    /// Like `perform`, for a view: shows the failure text in `message`.
    func perform(reason: String, requiresDeviceLock: Bool = false, message: Binding<String?>, _ action: @escaping () -> Void) {
        message.wrappedValue = nil
        Task { @MainActor in
            if case .failed(let text) = await perform(reason: reason, requiresDeviceLock: requiresDeviceLock, action) {
                message.wrappedValue = text
            }
        }
    }

    static var couldNotConfirm: String {
        String(localized: "Could not confirm it is you.", comment: "Error when Face ID or passcode confirmation before a sensitive action fails")
    }
}

extension AutoLockTimeout {
    /// True when `new` keeps the app unlocked for longer than `old`. Only
    /// that direction weakens the lock, so only that direction asks.
    static func isLoosening(from old: AutoLockTimeout, to new: AutoLockTimeout) -> Bool {
        new.seconds > old.seconds
    }
}
