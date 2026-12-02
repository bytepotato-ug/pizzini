import Foundation

/// Hardware-free state machine for the press-and-hold voice recorder.
/// The recorder object (`VoiceNoteRecorder`) feeds it events and carries
/// out the effects it returns, so every rule below is unit-testable
/// without a microphone.
///
/// Rules:
/// - Press and hold starts the flow; the first press may have to wait for
///   the microphone permission prompt. If the finger is lifted while the
///   prompt is up, nothing is recorded.
/// - Sliding left past `cancelThreshold` arms "cancel"; letting go there
///   discards the recording. Sliding back disarms it.
/// - Letting go earlier than `minDuration` discards (and hints).
/// - Reaching `maxDuration` stops and KEEPS the recording as a draft: it is
///   never sent on its own. The user sends it or throws it away.
/// - Backgrounding the app, losing the touch (system gesture cancel, the
///   button leaving the screen), an audio interruption, a recorder
///   failure and the duress wipe all stop and DISCARD; none of them ever
///   sends.
/// - The system permission prompt makes the app resign active and
///   cancels the touch; neither ends the wait for the permission.
struct VoiceNoteMachine: Equatable {
    static let maxDuration: TimeInterval = 5 * 60
    static let minDuration: TimeInterval = 1.0
    /// Horizontal drag (points, negative is left) that arms cancel.
    static let cancelThreshold: Double = -80

    enum State: Equatable {
        case idle
        /// `held` is false once the finger was lifted during the prompt.
        case awaitingPermission(held: Bool)
        case recording(elapsed: TimeInterval, willCancel: Bool)
    }

    enum Event: Equatable {
        case pressBegan
        case permissionResolved(granted: Bool)
        case dragMoved(horizontal: Double)
        case tick(elapsed: TimeInterval)
        case released
        /// The touch was cancelled by the system or the button went away.
        case cancelled
        /// The app resigned active (permission prompt, control centre).
        case resignedActive
        /// The app really went to the background.
        case backgrounded
        case interrupted
        case recorderFailed
        case wipe
    }

    enum Effect: Equatable {
        case requestPermission
        case startRecorder
        case stopAndSend
        /// Stop and keep the recording as a draft the user must send.
        case stopAndKeepDraft
        case stopAndDiscard
        case showPermissionDenied
        case showTooShort
    }

    private(set) var state: State = .idle

    var isRecording: Bool {
        if case .recording = state { return true }
        return false
    }
    var isBusy: Bool { state != .idle }

    mutating func handle(_ event: Event) -> [Effect] {
        switch (state, event) {

        // MARK: Start
        case (.idle, .pressBegan):
            state = .awaitingPermission(held: true)
            return [.requestPermission]

        case (.awaitingPermission(let held), .permissionResolved(let granted)):
            guard granted else {
                state = .idle
                // A tap that was already lifted still deserves the hint.
                return [.showPermissionDenied]
            }
            guard held else {
                // The finger already left (the prompt takes the touch), so
                // nothing is recorded; point the user at press and hold.
                state = .idle
                return [.showTooShort]
            }
            state = .recording(elapsed: 0, willCancel: false)
            return [.startRecorder]

        case (.awaitingPermission, .released), (.awaitingPermission, .cancelled):
            state = .awaitingPermission(held: false)
            return []

        // The permission prompt itself resigns the app active.
        case (.awaitingPermission, .resignedActive):
            return []

        // MARK: Recording
        case (.recording(let elapsed, _), .dragMoved(let x)):
            state = .recording(elapsed: elapsed, willCancel: x <= Self.cancelThreshold)
            return []

        case (.recording(_, let willCancel), .tick(let elapsed)):
            if elapsed >= Self.maxDuration {
                state = .idle
                return willCancel ? [.stopAndDiscard] : [.stopAndKeepDraft]
            }
            state = .recording(elapsed: elapsed, willCancel: willCancel)
            return []

        case (.recording(let elapsed, let willCancel), .released):
            state = .idle
            if willCancel { return [.stopAndDiscard] }
            if elapsed < Self.minDuration { return [.stopAndDiscard, .showTooShort] }
            return [.stopAndSend]

        // MARK: Anything that must end the recording without sending
        case (.recording, .backgrounded), (.recording, .interrupted), (.recording, .resignedActive),
             (.recording, .cancelled), (.recording, .recorderFailed), (.recording, .wipe):
            state = .idle
            return [.stopAndDiscard]

        case (.awaitingPermission, .backgrounded), (.awaitingPermission, .interrupted),
             (.awaitingPermission, .recorderFailed), (.awaitingPermission, .wipe):
            state = .idle
            return []

        // Everything else (a second press while busy, ticks when idle,
        // late events after the recording ended) changes nothing.
        default:
            return []
        }
    }
}
