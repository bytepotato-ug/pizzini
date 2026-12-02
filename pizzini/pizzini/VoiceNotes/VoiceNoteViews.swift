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
    private let player = VoiceNotePlayer.shared

    private var playing: Bool { player.isPlaying(rowId) }

    var body: some View {
        HStack(spacing: 10) {
            Button {
                if let url = resolveURL(info) { player.toggle(id: rowId, url: url) }
            } label: {
                Image(systemName: playing ? "pause.circle.fill" : "play.circle.fill")
                    .font(.system(size: 34))
                    .foregroundStyle(available ? Color.accentColor : Color.secondary)
                    .frame(width: 44, height: 44)
            }
            .buttonStyle(.plain)
            .disabled(!available)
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
                if player.failedId == rowId {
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
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .accessibilityElement(children: .contain)
        .task(id: info.attachmentId) {
            if let url = resolveURL(info) {
                available = true
                duration = CAFAudio.info(ofFileAt: url)?.duration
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
        .frame(minHeight: 38)
        .background(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .fill(Color(uiColor: .secondarySystemBackground))
        )
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(
            String(localized: "Recording, \(VoiceNote.format(recorder.elapsed))", comment: "VoiceOver label while a voice message is being recorded. The placeholder is the elapsed time")
        )
    }
}

/// Press and hold to record; slide left to cancel.
struct VoiceMicButton: View {
    let recorder: VoiceNoteRecorder
    @State private var pressed = false

    var body: some View {
        Image(systemName: "mic.fill")
            .font(.system(size: 17, weight: .semibold))
            .foregroundStyle(recorder.isRecording ? Color.white : Color.accentColor)
            .frame(width: recorder.isRecording ? 52 : 36, height: recorder.isRecording ? 52 : 36)
            .background(Circle().fill(recorder.isRecording ? Color.red : Color.clear))
            .contentShape(Circle())
            .gesture(
                DragGesture(minimumDistance: 0)
                    .onChanged { value in
                        if !pressed {
                            pressed = true
                            recorder.pressBegan()
                        }
                        recorder.dragMoved(horizontal: value.translation.width)
                    }
                    .onEnded { _ in
                        pressed = false
                        recorder.released()
                    }
            )
            .animation(.snappy(duration: 0.15), value: recorder.isRecording)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(String(localized: "Record a voice message", comment: "VoiceOver label of the microphone button in the message field"))
            .accessibilityHint(String(localized: "Touch and hold to record, slide left to cancel", comment: "VoiceOver hint of the microphone button in the message field"))
            .accessibilityAddTraits(.isButton)
            .accessibilityDirectTouch(true, options: .silentOnTouch)
    }
}

/// Hint line above the composer (permission off, recording too short).
struct VoiceHintView: View {
    let hint: VoiceNoteRecorder.Hint
    let onDismiss: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: hint == .permissionDenied ? "mic.slash" : "hand.tap")
                .foregroundStyle(.secondary)
            switch hint {
            case .permissionDenied:
                Text("Microphone access is off. Turn it on in Settings to record voice messages.")
                    .font(.caption)
                Spacer(minLength: 4)
                Button("Open Settings") {
                    if let url = URL(string: UIApplication.openSettingsURLString) {
                        UIApplication.shared.open(url)
                    }
                }
                .font(.caption.weight(.semibold))
            case .tooShort:
                Text("Touch and hold the microphone to record.")
                    .font(.caption)
                Spacer(minLength: 4)
            }
            Button(action: onDismiss) {
                Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(String(localized: "Dismiss", comment: "VoiceOver label of a button that closes a small hint above the message field"))
        }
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
