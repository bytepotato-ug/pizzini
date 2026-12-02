import AVFoundation
import Foundation
import Testing
@testable import pizzini

// MARK: - CAF

private func be(_ v: UInt64, bytes: Int) -> Data {
    var out = Data()
    for i in (0 ..< bytes).reversed() { out.append(UInt8((v >> (8 * UInt64(i))) & 0xFF)) }
    return out
}

private func chunk(_ type: String, _ body: Data, sizeOverride: Int64? = nil) -> Data {
    var d = Data(type.utf8)
    d.append(be(UInt64(bitPattern: sizeOverride ?? Int64(body.count)), bytes: 8))
    d.append(body)
    return d
}

private func makeCAF(
    rate: Double = 16_000, format: String = "opus", channels: UInt32 = 1,
    validFrames: Int64 = 48_000, withExtras: Bool = true, openEndedData: Bool = true,
) -> Data {
    var file = Data("caff".utf8) + be(1, bytes: 2) + be(0, bytes: 2)
    var desc = be(rate.bitPattern, bytes: 8) + Data(format.utf8)
    desc += be(0, bytes: 4) + be(0, bytes: 4) + be(320, bytes: 4) + be(UInt64(channels), bytes: 4) + be(0, bytes: 4)
    file += chunk("desc", desc)
    if withExtras {
        file += chunk("info", Data("tool\0Mac OS\0location\0here\0".utf8))
        file += chunk("uuid", Data(repeating: 0xEE, count: 16))
        file += chunk("free", Data(repeating: 0, count: 40))
    }
    file += chunk("kuki", Data(repeating: 1, count: 19))
    let pakt = be(150, bytes: 8) + be(UInt64(bitPattern: validFrames), bytes: 8) + be(0, bytes: 4) + be(0, bytes: 4) + Data(repeating: 7, count: 30)
    file += chunk("pakt", pakt)
    let audio = be(0, bytes: 4) + Data(repeating: 0x55, count: 500)
    file += chunk("data", audio, sizeOverride: openEndedData ? -1 : Int64(audio.count))
    return file
}

@Suite("CAFAudio")
struct CAFAudioTests {
    @Test("reads format, rate and duration from the header without decoding")
    func info() throws {
        let i = try CAFAudio.info(of: makeCAF())
        #expect(i.formatID == "opus" && i.sampleRate == 16_000 && i.channels == 1)
        #expect(i.validFrames == 48_000)
        #expect(i.duration == 3.0)
        #expect(CAFAudio.isPlayableVoiceNote(i))
    }

    @Test("rejects other formats, absurd durations and missing packet table")
    func notPlayable() throws {
        #expect(!CAFAudio.isPlayableVoiceNote(try CAFAudio.info(of: makeCAF(format: "aac "))))
        #expect(!CAFAudio.isPlayableVoiceNote(try CAFAudio.info(of: makeCAF(validFrames: 16_000 * 3600))))
        #expect(!CAFAudio.isPlayableVoiceNote(try CAFAudio.info(of: makeCAF(validFrames: 0))))
        #expect(!CAFAudio.isPlayableVoiceNote(try CAFAudio.info(of: makeCAF(channels: 6))))
    }

    @Test("malformed and hostile files throw, never trap")
    func malformed() throws {
        #expect(throws: CAFAudio.CAFError.notCAF) { _ = try CAFAudio.info(of: Data("RIFF....".utf8)) }
        #expect(throws: CAFAudio.CAFError.notCAF) { _ = try CAFAudio.info(of: Data()) }
        let good = makeCAF()
        for cut in [9, 12, 20, 60, good.count - 3] {
            // Truncations either parse (cut inside open-ended data) or throw; they never crash.
            _ = try? CAFAudio.info(of: good.prefix(cut))
        }
        #expect(throws: CAFAudio.CAFError.truncated) { _ = try CAFAudio.info(of: good.prefix(14)) }
        // A chunk claiming to be larger than the file.
        var lying = Data("caff".utf8) + be(1, bytes: 2) + be(0, bytes: 2)
        lying += chunk("desc", Data(count: 32), sizeOverride: 1 << 40)
        #expect(throws: CAFAudio.CAFError.truncated) { _ = try CAFAudio.info(of: lying) }
        // Negative size on a chunk that is not the data chunk.
        var neg = Data("caff".utf8) + be(1, bytes: 2) + be(0, bytes: 2)
        neg += chunk("desc", Data(count: 32), sizeOverride: -1)
        #expect(throws: CAFAudio.CAFError.truncated) { _ = try CAFAudio.info(of: neg) }
        // Too many chunks.
        var many = Data("caff".utf8) + be(1, bytes: 2) + be(0, bytes: 2)
        for _ in 0 ..< 70 { many += chunk("free", Data()) }
        #expect(throws: CAFAudio.CAFError.tooManyChunks) { _ = try CAFAudio.info(of: many) }
        // Oversize input.
        var big = makeCAF(openEndedData: true)
        big.append(Data(count: CAFAudio.maxFileBytes))
        #expect(throws: CAFAudio.CAFError.tooLarge) { _ = try CAFAudio.info(of: big) }
        // No audio chunk.
        var noData = Data("caff".utf8) + be(1, bytes: 2) + be(0, bytes: 2)
        noData += chunk("desc", Data(count: 32))
        #expect(throws: CAFAudio.CAFError.noAudio) { _ = try CAFAudio.info(of: noData) }
    }

    @Test("stripping keeps only playback chunks and fixes the open-ended size")
    func stripping() throws {
        let src = makeCAF()
        let out = try CAFAudio.stripped(src)
        #expect(out.count < src.count)
        for dropped in ["info", "uuid", "free"] {
            #expect(out.range(of: Data(dropped.utf8)) == nil, "\(dropped)")
        }
        #expect(out.range(of: Data("location".utf8)) == nil)
        #expect(out.range(of: Data("Mac OS".utf8)) == nil)
        let i = try CAFAudio.info(of: out)
        #expect(i.duration == 3.0 && i.formatID == "opus")
        // Idempotent.
        #expect(try CAFAudio.stripped(out) == out)
        // The audio bytes survive unchanged.
        #expect(out.suffix(500) == Data(repeating: 0x55, count: 500))
    }
}

// MARK: - State machine

@Suite("VoiceNoteMachine")
struct VoiceNoteMachineTests {
    private func recording(_ m: inout VoiceNoteMachine, elapsed: TimeInterval = 0) {
        _ = m.handle(.pressBegan)
        _ = m.handle(.permissionResolved(granted: true))
        if elapsed > 0 { _ = m.handle(.tick(elapsed: elapsed)) }
    }

    @Test("press asks for permission, grant starts recording")
    func startFlow() {
        var m = VoiceNoteMachine()
        #expect(m.handle(.pressBegan) == [.requestPermission])
        #expect(m.state == .awaitingPermission(held: true))
        #expect(m.handle(.permissionResolved(granted: true)) == [.startRecorder])
        #expect(m.isRecording)
    }

    @Test("denied permission never records and shows the hint")
    func denied() {
        var m = VoiceNoteMachine()
        _ = m.handle(.pressBegan)
        #expect(m.handle(.permissionResolved(granted: false)) == [.showPermissionDenied])
        #expect(m.state == .idle)
    }

    @Test("lifting the finger during the permission prompt records nothing and points at press and hold")
    func releasedDuringPrompt() {
        var m = VoiceNoteMachine()
        _ = m.handle(.pressBegan)
        #expect(m.handle(.released) == [])
        #expect(m.handle(.permissionResolved(granted: true)) == [.showTooShort])
        #expect(m.state == .idle)
    }

    @Test("the permission prompt (resign active, cancelled touch) does not end the wait")
    func permissionPromptEvents() {
        // First press: the prompt resigns the app active and takes the touch.
        var m = VoiceNoteMachine()
        #expect(m.handle(.pressBegan) == [.requestPermission])
        #expect(m.handle(.resignedActive) == [])
        #expect(m.state == .awaitingPermission(held: true))
        #expect(m.handle(.cancelled) == [])
        #expect(m.state == .awaitingPermission(held: false))
        // Granted: nothing records (finger is gone), the hint explains how.
        #expect(m.handle(.permissionResolved(granted: true)) == [.showTooShort])
        #expect(m.state == .idle)
        // The press after granting works.
        #expect(m.handle(.pressBegan) == [.requestPermission])
        #expect(m.handle(.permissionResolved(granted: true)) == [.startRecorder])
        #expect(m.isRecording)

        // Denied through the same events: the hint is shown (it was lost before).
        var d = VoiceNoteMachine()
        _ = d.handle(.pressBegan)
        _ = d.handle(.resignedActive)
        _ = d.handle(.cancelled)
        #expect(d.handle(.permissionResolved(granted: false)) == [.showPermissionDenied])
        #expect(d.state == .idle)

        // Really going to the background still ends the wait, and a late
        // answer then starts nothing.
        var b = VoiceNoteMachine()
        _ = b.handle(.pressBegan)
        #expect(b.handle(.backgrounded) == [])
        #expect(b.state == .idle)
        #expect(b.handle(.permissionResolved(granted: true)) == [])
    }

    @Test("a cancelled touch or resigning active while recording discards")
    func cancelledWhileRecording() {
        for event in [VoiceNoteMachine.Event.cancelled, .resignedActive] {
            var m = VoiceNoteMachine()
            recording(&m, elapsed: 20)
            #expect(m.handle(event) == [.stopAndDiscard], "\(event)")
            #expect(m.handle(.released) == [], "a late release must not send")
        }
    }

    @Test("release after the minimum duration sends")
    func sends() {
        var m = VoiceNoteMachine()
        recording(&m, elapsed: 2.5)
        #expect(m.handle(.released) == [.stopAndSend])
        #expect(m.state == .idle)
    }

    @Test("too-short recordings are discarded with a hint")
    func tooShort() {
        var m = VoiceNoteMachine()
        recording(&m, elapsed: 0.4)
        #expect(m.handle(.released) == [.stopAndDiscard, .showTooShort])
    }

    @Test("slide to cancel arms, disarms, and discards on release")
    func slideCancel() {
        var m = VoiceNoteMachine()
        recording(&m, elapsed: 5)
        _ = m.handle(.dragMoved(horizontal: -120))
        #expect(m.state == .recording(elapsed: 5, willCancel: true))
        _ = m.handle(.dragMoved(horizontal: -10))
        #expect(m.state == .recording(elapsed: 5, willCancel: false))
        _ = m.handle(.dragMoved(horizontal: -81))
        #expect(m.handle(.released) == [.stopAndDiscard])
    }

    @Test("the five minute limit keeps a draft once and never sends by itself")
    func maxDuration() {
        var m = VoiceNoteMachine()
        recording(&m)
        #expect(m.handle(.tick(elapsed: VoiceNoteMachine.maxDuration - 0.1)) == [])
        #expect(m.handle(.tick(elapsed: VoiceNoteMachine.maxDuration)) == [.stopAndKeepDraft])
        #expect(m.handle(.tick(elapsed: VoiceNoteMachine.maxDuration + 1)) == [])
        #expect(m.handle(.released) == [], "the finger still being down must not send the draft")
        #expect(VoiceNoteMachine.maxDuration == 300)
        // Slid to cancel when the limit hits: thrown away, not kept.
        var c = VoiceNoteMachine()
        recording(&c, elapsed: 10)
        _ = c.handle(.dragMoved(horizontal: -200))
        #expect(c.handle(.tick(elapsed: VoiceNoteMachine.maxDuration)) == [.stopAndDiscard])
    }

    @Test("backgrounding, interruption, failure and wipe always discard, never send")
    func endsWithoutSending() {
        for event in [VoiceNoteMachine.Event.backgrounded, .interrupted, .recorderFailed, .wipe] {
            var m = VoiceNoteMachine()
            recording(&m, elapsed: 30)
            #expect(m.handle(event) == [.stopAndDiscard], "\(event)")
            #expect(m.state == .idle)
            #expect(m.handle(.released) == [], "a late release must not send")
        }
        var waiting = VoiceNoteMachine()
        _ = waiting.handle(.pressBegan)
        #expect(waiting.handle(.backgrounded) == [])
        #expect(waiting.handle(.permissionResolved(granted: true)) == [], "a late grant must not start")
    }

    @Test("a second press while busy is ignored")
    func secondPress() {
        var m = VoiceNoteMachine()
        recording(&m, elapsed: 3)
        #expect(m.handle(.pressBegan) == [])
        #expect(m.state == .recording(elapsed: 3, willCancel: false))
    }

    @Test("recorder settings are Opus, 16 kHz, mono, 24 kbit/s")
    func settings() {
        let s = VoiceNoteRecorder.recorderSettings
        #expect(s[AVFormatIDKey] as? UInt32 == kAudioFormatOpus)
        #expect(s[AVSampleRateKey] as? Double == 16_000)
        #expect(s[AVNumberOfChannelsKey] as? Int == 1)
        #expect(s[AVEncoderBitRateKey] as? Int == 24_000)
        #expect(VoiceNoteRecorder.fileName == "voice-note.caf")
    }

    @Test("temporary recordings live in the app's tmp folder and are purged")
    func tempFiles() throws {
        let dir = try VoiceNoteRecorder.makeTemporaryDirectory()
        #expect(dir.path.hasPrefix(NSTemporaryDirectory().hasSuffix("/") ? String(NSTemporaryDirectory().dropLast()) : NSTemporaryDirectory()))
        try Data("x".utf8).write(to: dir.appendingPathComponent("voice-note.caf"))
        #expect(FileManager.default.fileExists(atPath: dir.path))
        VoiceNoteRecorder.discard(dir.appendingPathComponent("voice-note.caf"))
        #expect(!FileManager.default.fileExists(atPath: dir.path))
        let again = try VoiceNoteRecorder.makeTemporaryDirectory()
        VoiceNoteRecorder.purgeTemporaryFiles()
        #expect(!FileManager.default.fileExists(atPath: again.path))
        let values = try? VoiceNoteRecorder.temporaryRoot.resourceValues(forKeys: [.isExcludedFromBackupKey])
        _ = values
    }
}

