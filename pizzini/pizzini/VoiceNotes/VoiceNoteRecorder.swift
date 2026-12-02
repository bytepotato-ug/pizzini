import AVFoundation
import Observation
import UIKit

extension Notification.Name {
    /// Posted by the duress wipe. Stops a running recording and playback.
    static let pizziniVoiceWipe = Notification.Name("app.pizzini.voice.wipe")
}

/// Press-and-hold voice recorder. Owns the microphone and the temporary
/// recording; every decision lives in `VoiceNoteMachine`.
///
/// Storage: a recording in progress lives only in
/// `<tmp>/pizzini-voice/<uuid>/voice-note.caf`, inside the app container,
/// excluded from backup, file-protected. It is deleted when the recording
/// is cancelled, discarded, or handed to the send path (which reads the
/// bytes first). Nothing is ever written to a shared or iCloud location.
@MainActor
@Observable
final class VoiceNoteRecorder {
    static let shared = VoiceNoteRecorder()

    enum Hint: Equatable {
        case permissionDenied, tooShort
        /// The five minute limit stopped the recording; it waits as a draft.
        case limitReached
        /// The recording could not be sent right now; it waits as a draft.
        case sendFailed
    }

    /// A finished recording that has not been sent. It is only ever sent
    /// by an explicit tap, and thrown away when the chat is left.
    struct Draft: Equatable {
        let url: URL
        let duration: TimeInterval
    }

    /// Opus in a CAF file, 16 kHz mono, about 24 kbit/s.
    nonisolated static let recorderSettings: [String: Any] = [
        AVFormatIDKey: kAudioFormatOpus,
        AVSampleRateKey: 16_000.0,
        AVNumberOfChannelsKey: 1,
        AVEncoderBitRateKey: 24_000,
    ]
    nonisolated static let fileName = "voice-note.caf"

    private(set) var machine = VoiceNoteMachine()
    private(set) var hint: Hint?
    private(set) var draft: Draft?

    /// Called with a finished recording (temp file and duration). The
    /// callee reads the file and returns true when it took responsibility
    /// for sending it; on false the recording stays as a draft.
    var onFinished: ((URL, TimeInterval) -> Bool)?

    var state: VoiceNoteMachine.State { machine.state }
    var isRecording: Bool { machine.isRecording }
    var isBusy: Bool { machine.isBusy }
    var elapsed: TimeInterval {
        if case .recording(let e, _) = machine.state { return e }
        return 0
    }
    var willCancel: Bool {
        if case .recording(_, let c) = machine.state { return c }
        return false
    }

    private var recorder: AVAudioRecorder?
    private var directory: URL?
    private var ticker: Task<Void, Never>?
    private var observers: [NSObjectProtocol] = []

    private init() {
        Self.purgeTemporaryFiles()
        let nc = NotificationCenter.default
        // Resigning active is what the microphone permission prompt does,
        // so it is a different event from really going to the background.
        observers.append(nc.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.send(.resignedActive) }
        })
        observers.append(nc.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.send(.backgrounded) }
        })
        observers.append(nc.addObserver(forName: AVAudioSession.interruptionNotification, object: nil, queue: .main) { [weak self] note in
            let began = (note.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt)
                == AVAudioSession.InterruptionType.began.rawValue
            guard began else { return }
            MainActor.assumeIsolated { self?.send(.interrupted) }
        })
        observers.append(nc.addObserver(forName: .pizziniVoiceWipe, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.send(.wipe)
                self?.discardDraft()
            }
        })
    }

    // MARK: Gesture input

    func pressBegan() {
        hint = nil
        send(.pressBegan)
    }
    func dragMoved(horizontal x: Double) { send(.dragMoved(horizontal: x)) }
    func released() { send(.released) }
    /// The touch was cancelled by the system (or the button left the
    /// screen) instead of being lifted: never send.
    func touchCancelled() { send(.cancelled) }
    func clearHint() { hint = nil }
    /// Stop and discard a recording in progress. A kept draft stays.
    func cancelRecording() { if machine.isBusy { send(.interrupted) } }
    /// Leaving the chat: stop and discard the recording and any draft.
    func leaveScreen() {
        cancelRecording()
        discardDraft()
        hint = nil
    }

    /// Send the kept draft (the user tapped send).
    func sendDraft() {
        guard let d = draft else { return }
        if onFinished?(d.url, d.duration) == true {
            Self.discard(d.url)
            draft = nil
            hint = nil
        } else {
            hint = .sendFailed
        }
    }

    func discardDraft() {
        if let d = draft { Self.discard(d.url) }
        draft = nil
    }

    // MARK: Machine plumbing

    private func send(_ event: VoiceNoteMachine.Event) {
        let effects = machine.handle(event)
        for e in effects { perform(e) }
    }

    private func perform(_ effect: VoiceNoteMachine.Effect) {
        switch effect {
        case .requestPermission:
            switch AVAudioApplication.shared.recordPermission {
            case .granted:
                send(.permissionResolved(granted: true))
            case .denied:
                send(.permissionResolved(granted: false))
            default:
                Task { @MainActor [weak self] in
                    let ok = await AVAudioApplication.requestRecordPermission()
                    self?.send(.permissionResolved(granted: ok))
                }
            }
        case .startRecorder:
            if !startRecorder() { send(.recorderFailed) }
        case .stopAndSend:
            finish(.send)
        case .stopAndKeepDraft:
            finish(.keepDraft)
        case .stopAndDiscard:
            finish(.discard)
        case .showPermissionDenied:
            hint = .permissionDenied
        case .showTooShort:
            hint = .tooShort
        }
    }

    // MARK: Recording

    private func startRecorder() -> Bool {
        do {
            let dir = try Self.makeTemporaryDirectory()
            let url = dir.appendingPathComponent(Self.fileName)
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playAndRecord, mode: .default, options: [])
            try session.setActive(true)
            let rec = try AVAudioRecorder(url: url, settings: Self.recorderSettings)
            guard rec.record(forDuration: VoiceNoteMachine.maxDuration + 2) else {
                try? FileManager.default.removeItem(at: dir)
                return false
            }
            recorder = rec
            directory = dir
            ticker = Task { @MainActor [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 100_000_000)
                    guard let self, let rec = self.recorder else { return }
                    self.send(.tick(elapsed: rec.currentTime))
                }
            }
            return true
        } catch {
            pzLog("[pizzini.voice] could not start recording: \(error)")
            return false
        }
    }

    enum FinishMode { case send, keepDraft, discard }

    private func finish(_ mode: FinishMode) {
        ticker?.cancel()
        ticker = nil
        let rec = recorder
        let dir = directory
        let duration = rec?.currentTime ?? 0
        rec?.stop()
        recorder = nil
        directory = nil
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        guard let dir else { return }
        adopt(directory: dir, duration: duration, mode: mode)
    }

    /// What happens to a stopped recording in `dir`: handed to the sender,
    /// kept as a draft, or deleted. Split from `finish` so the rules can be
    /// tested without a microphone.
    func adopt(directory dir: URL, duration: TimeInterval, mode: FinishMode) {
        let url = dir.appendingPathComponent(Self.fileName)
        guard mode != .discard, FileManager.default.fileExists(atPath: url.path) else {
            try? FileManager.default.removeItem(at: dir)
            return
        }
        // Only one draft at a time.
        discardDraft()
        switch mode {
        case .send:
            if onFinished?(url, duration) == true {
                // The consumer has read the bytes; the temporary copy goes.
                try? FileManager.default.removeItem(at: dir)
            } else {
                // Could not be handed over (no connection, no session): keep
                // it as a draft instead of losing it.
                draft = Draft(url: url, duration: duration)
                hint = .sendFailed
            }
        case .keepDraft:
            draft = Draft(url: url, duration: duration)
            hint = .limitReached
        case .discard:
            break
        }
    }

    /// Delete a finished recording's temporary directory.
    nonisolated static func discard(_ url: URL) {
        try? FileManager.default.removeItem(at: url.deletingLastPathComponent())
    }

    // MARK: Temporary files

    nonisolated static var temporaryRoot: URL {
        URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("pizzini-voice", isDirectory: true)
    }

    nonisolated static func makeTemporaryDirectory() throws -> URL {
        var root = temporaryRoot
        let fm = FileManager.default
        try fm.createDirectory(
            at: root, withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
        )
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? root.setResourceValues(values)
        let dir = root.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try fm.createDirectory(
            at: dir, withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
        )
        return dir
    }

    /// Remove every temporary recording. Called at start-up (a crash can
    /// leave one behind) and by the duress wipe.
    nonisolated static func purgeTemporaryFiles() {
        try? FileManager.default.removeItem(at: temporaryRoot)
    }

    /// Duress wipe hook: stop anything running, delete the files.
    nonisolated static func purgeForWipe() {
        purgeTemporaryFiles()
        NotificationCenter.default.post(name: .pizziniVoiceWipe, object: nil)
    }
}

/// Plays one voice note at a time, only when the user taps play.
@MainActor
@Observable
final class VoiceNotePlayer {
    static let shared = VoiceNotePlayer()

    private(set) var playingId: UUID?
    private(set) var progress: Double = 0
    /// Set when the file failed the header check or the decoder.
    private(set) var failedId: UUID?

    private var player: AVAudioPlayer?
    private var ticker: Task<Void, Never>?
    private var observers: [NSObjectProtocol] = []

    private init() {
        let nc = NotificationCenter.default
        observers.append(nc.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.stop() }
        })
        observers.append(nc.addObserver(forName: .pizziniVoiceWipe, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.stop() }
        })
    }

    func isPlaying(_ id: UUID) -> Bool { playingId == id }

    func toggle(id: UUID, url: URL) {
        if playingId == id { stop(); return }
        stop()
        failedId = nil
        // Header check in plain Swift first; the decoder only ever sees
        // a file that claims to be a short Opus voice note.
        guard let info = CAFAudio.info(ofFileAt: url), CAFAudio.isPlayableVoiceNote(info) else {
            failedId = id
            return
        }
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playback, mode: .default, options: [])
            try session.setActive(true)
            let p = try AVAudioPlayer(contentsOf: url)
            guard p.play() else { failedId = id; return }
            player = p
            playingId = id
            progress = 0
            ticker = Task { @MainActor [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 100_000_000)
                    guard let self, let p = self.player else { return }
                    if !p.isPlaying { self.stop(); return }
                    self.progress = p.duration > 0 ? p.currentTime / p.duration : 0
                }
            }
        } catch {
            pzLog("[pizzini.voice] playback failed: \(error)")
            failedId = id
        }
    }

    func stop() {
        ticker?.cancel()
        ticker = nil
        player?.stop()
        player = nil
        playingId = nil
        progress = 0
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
    }
}
