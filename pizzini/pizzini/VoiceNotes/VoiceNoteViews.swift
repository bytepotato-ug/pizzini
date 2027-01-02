import SwiftUI

enum VoiceNote {
    static let mime = "audio/opus"
    static let filename = "voice-note.caf"
    /// A five minute note at 24 kbit/s is about 0.9 MB; anything far
    /// above that is not a voice note.
    static let maxBytes: UInt64 = 4 * 1024 * 1024

    static func isVoiceNote(_ info: AttachmentInfo) -> Bool {
        info.mime == mime && info.filename == filename && info.byteSize <= maxBytes
    }

    /// Whether Pizzini itself may read and decode this voice note.
    ///
    /// The attachment preview setting promises that with "Off" no received
    /// bytes are parsed or rendered inside Pizzini; QuickLook hands the file
    /// to Apple's sandboxed previewer; only "Inline thumbnail" opts in to
    /// in-process parsing. Playing a peer's CAF means reading its header and
    /// running the system audio decoder in this process, which is exactly
    /// that, so it follows the same switch. A note I recorded myself (an
    /// outbound row) never came from a peer and is always playable.
    static func allowsInProcessPlayback(_ info: AttachmentInfo, mode: AttachmentPreviewMode) -> Bool {
        guard isVoiceNote(info) else { return false }
        return !info.isInbound || mode == .inlineThumbnail
    }

    static func format(_ t: TimeInterval) -> String {
        let s = max(0, Int(t.rounded()))
        return String(format: "%d:%02d", s / 60, s % 60)
    }
}

// MARK: - Playback bubble

/// Play/pause, progress and duration for one voice note. Nothing is
/// decoded until the user taps play; the duration comes from the CAF
/// header (`CAFAudio`).
struct VoiceNoteBubble: View {
    let rowId: UUID
    let info: AttachmentInfo
    let bubbleColor: Color
    let resolveURL: (AttachmentInfo) -> URL?

    @State private var duration: TimeInterval?
    @State private var available = true
    @State private var unplayable = false
    private let player = VoiceNotePlayer.shared

    private var playing: Bool { player.isPlaying(rowId) }

    var body: some View {
        HStack(spacing: 10) {
            Button {
                if !unplayable, let url = resolveURL(info) { player.toggle(id: rowId, url: url) }
            } label: {
                Image(systemName: playing ? "pause.circle.fill" : "play.circle.fill")
                    .font(.system(size: 34))
                    .foregroundStyle(available ? Color.accentColor : Color.secondary)
                    .frame(width: PizziniStyle.target, height: PizziniStyle.target)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(!available || unplayable)
            .accessibilityLabel(
                playing
                    ? String(localized: "Pause voice message", comment: "VoiceOver label of the pause button on a voice message")
                    : String(localized: "Play voice message", comment: "VoiceOver label of the play button on a voice message")
            )
            VStack(alignment: .leading, spacing: 4) {
                ProgressView(value: playing ? player.progress : 0)
                    .progressViewStyle(.linear)
                    .tint(Color.accentColor)
                    .accessibilityHidden(true)
                if player.failedId == rowId || unplayable {
                    Text("Can't play this voice message")
                        .font(.caption2)
                        .foregroundStyle(.red)
                } else if !available {
                    Text("Audio is no longer on this phone")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                } else {
                    Text(duration.map(VoiceNote.format) ?? "")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
            .frame(minWidth: 120)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(bubbleColor)
        .clipShape(RoundedRectangle(cornerRadius: PizziniStyle.bubble, style: .continuous))
        .accessibilityElement(children: .contain)
        .task(id: info.attachmentId) {
            if let url = resolveURL(info) {
                available = true
                let header = CAFAudio.info(ofSealedFileAt: url)
                duration = header?.duration
                // A header that does not describe a short voice note (for
                // example a data chunk far larger than its length allows)
                // is never handed to the decoder.
                unplayable = header.map { !CAFAudio.isPlayableVoiceNote($0) } ?? true
            } else {
                available = false
            }
        }
    }
}

// MARK: - Composer pieces

/// Replaces the text field while a recording is in progress.
struct VoiceRecorderBar: View {
    let recorder: VoiceNoteRecorder

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "mic.fill")
                .foregroundStyle(.red)
                .symbolEffect(.pulse)
                .accessibilityHidden(true)
            Text(VoiceNote.format(recorder.elapsed))
                .font(.body.monospacedDigit())
            Spacer(minLength: 8)
            if recorder.willCancel {
                Text("Release to cancel")
                    .font(.subheadline)
                    .foregroundStyle(.red)
            } else {
                Label("Slide to cancel", systemImage: "chevron.left")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .frame(minHeight: PizziniStyle.target)
        .background(
            RoundedRectangle(cornerRadius: PizziniStyle.field, style: .continuous)
                .fill(Color(uiColor: .secondarySystemBackground))
        )
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(
            String(localized: "Recording, \(VoiceNote.format(recorder.elapsed))", comment: "VoiceOver label while a voice message is being recorded. The placeholder is the elapsed time")
        )
    }
}

/// Press and hold to record; slide left to cancel.
///
/// SwiftUI calls `DragGesture.onEnded` only when the touch ends normally;
/// a cancelled touch (system gesture, the view going away) skips it. A
/// `@GestureState` resets in both cases, so its reset is the one signal
/// that the touch is over, and `onEnded` only says which kind of end it was.
struct VoiceMicButton: View {
    let recorder: VoiceNoteRecorder
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @GestureState private var touching = false
    /// The recorder was told about the current touch.
    @State private var pressed = false
    @State private var endedNormally = false

    var body: some View {
        Image(systemName: "mic.fill")
            .font(.system(size: 17, weight: .semibold))
            .foregroundStyle(recorder.isRecording ? Color.white : Color.accentColor)
            .frame(width: recorder.isRecording ? 52 : PizziniStyle.target, height: recorder.isRecording ? 52 : PizziniStyle.target)
            .background(Circle().fill(recorder.isRecording ? Color.red : Color.clear))
            .contentShape(Circle())
            .gesture(
                DragGesture(minimumDistance: 0)
                    .updating($touching) { _, state, _ in state = true }
                    .onChanged { value in
                        if !pressed {
                            pressed = true
                            endedNormally = false
                            recorder.pressBegan()
                        }
                        recorder.dragMoved(horizontal: value.translation.width)
                    }
                    .onEnded { _ in endedNormally = true }
            )
            .onChange(of: touching) { _, isTouching in
                guard !isTouching, pressed else { return }
                // End and cancel both reset the state; one turn later
                // `endedNormally` says which it was.
                Task { @MainActor in
                    await Task.yield()
                    guard pressed else { return }
                    pressed = false
                    if endedNormally { recorder.released() } else { recorder.touchCancelled() }
                    endedNormally = false
                }
            }
            // The button leaves the screen when the composer changes (a
            // draft is typed, sending gets disabled, the chat closes):
            // a recording in progress must not run on without it.
            .onDisappear {
                pressed = false
                recorder.cancelRecording()
            }
            .animation(reduceMotion ? nil : PizziniStyle.feedback, value: recorder.isRecording)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(String(localized: "Record a voice message", comment: "VoiceOver label of the microphone button in the message field"))
            .accessibilityHint(String(localized: "Touch and hold to record, slide left to cancel", comment: "VoiceOver hint of the microphone button in the message field"))
            .accessibilityAddTraits(.isButton)
            .accessibilityDirectTouch(true, options: .silentOnTouch)
    }
}

/// Shown in place of the text field while a finished recording waits to
/// be sent (the five minute limit stopped it, or sending failed).
struct VoiceDraftBar: View {
    let draft: VoiceNoteRecorder.Draft
    let onDiscard: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Button(action: onDiscard) {
                Image(systemName: "trash")
                    .font(.system(size: 20))
                    .foregroundStyle(.red)
                    .frame(width: PizziniStyle.target, height: PizziniStyle.target)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(String(localized: "Discard voice message", comment: "VoiceOver label of the button that throws away a recorded voice message that was not sent yet"))
            Image(systemName: "waveform")
                .font(.system(size: 18))
                .foregroundStyle(Color.accentColor)
                .accessibilityHidden(true)
            Text(verbatim: String(localized: "Voice message \(VoiceNote.format(draft.duration))", comment: "Label of a recorded voice message that waits to be sent, in the message field. The placeholder is its length, for example 0:42"))
                .font(.body.monospacedDigit())
                .dynamicTypeSize(...DynamicTypeSize.accessibility2)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .frame(minHeight: PizziniStyle.target)
        .background(
            RoundedRectangle(cornerRadius: PizziniStyle.field, style: .continuous)
                .fill(Color(uiColor: .secondarySystemBackground))
        )
        .accessibilityElement(children: .contain)
    }
}

/// Hint line above the composer (permission off, recording too short).
struct VoiceHintView: View {
    let hint: VoiceNoteRecorder.Hint
    let onDismiss: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: hint == .permissionDenied ? "mic.slash"
                : (hint == .limitReached || hint == .sendFailed) ? "exclamationmark.circle" : "hand.tap")
                .foregroundStyle(.secondary)
            switch hint {
            case .permissionDenied:
                VStack(alignment: .leading, spacing: 0) {
                    Text("Microphone access is off. Turn it on in Settings to record voice messages.")
                        .font(.caption)
                        .fixedSize(horizontal: false, vertical: true)
                    Button {
                        Platform.openSystemPrivacySettings()
                    } label: {
                        Text("Open Settings")
                            .font(.caption.weight(.semibold))
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(minHeight: PizziniStyle.target)
                            .contentShape(Rectangle())
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            case .tooShort:
                Text("Touch and hold the microphone to record.")
                    .font(.caption)
                Spacer(minLength: 4)
            case .limitReached:
                Text(verbatim: String(localized: "The five minute limit was reached. Send the voice message or discard it.", comment: "Hint above the message field after a voice message recording stopped at the five minute limit"))
                    .font(.caption)
                Spacer(minLength: 4)
            case .sendFailed:
                Text(verbatim: String(localized: "Couldn't send the voice message. It is kept here until you send or discard it.", comment: "Hint above the message field when a recorded voice message could not be sent right now and waits as a draft"))
                    .font(.caption)
                Spacer(minLength: 4)
            }
            Button(action: onDismiss) {
                Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
                    .frame(width: PizziniStyle.target, height: PizziniStyle.target)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(String(localized: "Dismiss", comment: "VoiceOver label of a button that closes a small hint above the message field"))
        }
        .dynamicTypeSize(...DynamicTypeSize.accessibility2)
        .padding(.horizontal, 14)
        .padding(.vertical, 6)
        .background(Color(.secondarySystemBackground))
        .task(id: hint) {
            if hint == .tooShort {
                try? await Task.sleep(nanoseconds: 2_500_000_000)
                onDismiss()
            }
        }
    }
}
