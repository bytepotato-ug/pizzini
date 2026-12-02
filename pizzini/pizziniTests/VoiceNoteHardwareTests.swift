import AVFoundation
import Foundation
import Testing
@testable import pizzini

/// Exercises the real encoder once. Needs microphone permission for the
/// test host (`xcrun simctl privacy <sim> grant microphone
/// com.bytepotato.pizzini`); without it the test records that it was
/// skipped instead of failing, so CI machines without audio pass.
@MainActor
@Suite("Voice note encoder (needs a microphone)")
struct VoiceNoteHardwareTests {
    @Test("AVAudioRecorder Opus CAF output parses, strips and plays")
    func realRecording() throws {
        guard AVAudioApplication.shared.recordPermission == .granted else {
            Issue.record("skipped: microphone permission not granted to the test host")
            return
        }
        let dir = try VoiceNoteRecorder.makeTemporaryDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent(VoiceNoteRecorder.fileName)
        let session = AVAudioSession.sharedInstance()
        try session.setCategory(.playAndRecord, mode: .default, options: [])
        try session.setActive(true)
        let rec = try AVAudioRecorder(url: url, settings: VoiceNoteRecorder.recorderSettings)
        #expect(rec.record())
        // Blocking on purpose: an `await` here would let other main-actor
        // suites run (and reset shared storage) in the middle of the test.
        Thread.sleep(forTimeInterval: 1.6)
        rec.stop()
        try? session.setActive(false)

        let data = try Data(contentsOf: url)
        #expect(data.count > 100)
        let info = try CAFAudio.info(of: data)
        #expect(info.formatID == "opus")
        #expect(info.channels == 1)
        #expect(CAFAudio.isPlayableVoiceNote(info))
        let seconds = try #require(info.duration)
        #expect(seconds > 1.0 && seconds < 2.5, "duration \(seconds)")

        let stripped = try CAFAudio.stripped(data)
        let info2 = try CAFAudio.info(of: stripped)
        #expect(info2.formatID == "opus" && info2.duration == info.duration)
        #expect(stripped.count <= data.count)
        // Nothing but playback chunks is left.
        let strippedURL = dir.appendingPathComponent("stripped.caf")
        try stripped.write(to: strippedURL)
        let player = try AVAudioPlayer(contentsOf: strippedURL)
        #expect(player.prepareToPlay())
        #expect(abs(player.duration - seconds) < 0.2, "player \(player.duration) vs header \(seconds)")
        // The raw file carries a large reserved "free" chunk (hundreds of
        // KB); the audio itself is 24 kbit/s, which only shows once the
        // non-playback chunks are gone. This is what goes on the wire.
        let kbps = Double(stripped.count) * 8 / seconds / 1000
        #expect(kbps < 40, "stripped size \(stripped.count) B for \(seconds) s = \(kbps) kbit/s")
        #expect(stripped.count * 4 < data.count, "the reserved free chunk must be gone")
    }
}
