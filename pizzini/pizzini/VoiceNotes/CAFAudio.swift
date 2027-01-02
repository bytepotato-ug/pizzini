import Foundation

/// Minimal, bounds-checked reader and metadata filter for Core Audio
/// Format (CAF) files, the container of voice notes.
///
/// Why it exists: a voice note's duration has to be shown before the user
/// taps play, and nothing sent by a peer may be handed to a media decoder
/// before the user asks for it. Reading the few header fields in plain
/// Swift gives the duration without invoking any decoder. The same chunk
/// walk is used on send to drop every chunk that is not needed to play
/// the audio (info, markers, UUIDs, free space, ...).
enum CAFAudio {
    struct Info: Equatable {
        let sampleRate: Double
        let formatID: String       // four characters, "opus" for voice notes
        let channels: UInt32
        let validFrames: Int64?    // from the packet table
        /// Bytes in the audio data chunk (everything the decoder would read).
        let dataBytes: Int
        /// Seconds, when the packet table says how many frames are valid.
        var duration: TimeInterval? {
            guard let validFrames, sampleRate > 0 else { return nil }
            return TimeInterval(validFrames) / sampleRate
        }
    }

    enum CAFError: Error, Equatable {
        case notCAF, truncated, tooLarge, noDescription, noAudio, tooManyChunks
    }

    /// Largest file the reader or filter will look at.
    static let maxFileBytes = 8 * 1024 * 1024
    private static let maxChunks = 64
    /// Chunks that are needed to play the audio. Everything else is dropped.
    static let keptChunkTypes: Set<String> = ["desc", "chan", "kuki", "pakt", "data"]

    private struct Chunk {
        let type: String
        let bodyStart: Int
        let bodyLength: Int        // already resolved for the "-1 means to the end" case
    }

    private static func be32(_ d: Data, _ o: Int) -> UInt32 {
        d.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: o, as: UInt32.self)) }
    }
    private static func be64(_ d: Data, _ o: Int) -> UInt64 {
        d.withUnsafeBytes { UInt64(bigEndian: $0.loadUnaligned(fromByteOffset: o, as: UInt64.self)) }
    }

    private static func chunks(in data: Data) throws -> [Chunk] {
        guard data.count <= maxFileBytes else { throw CAFError.tooLarge }
        guard data.count >= 8, data.prefix(4) == Data("caff".utf8) else { throw CAFError.notCAF }
        var out: [Chunk] = []
        var pos = 8
        while pos < data.count {
            guard out.count < maxChunks else { throw CAFError.tooManyChunks }
            guard pos + 12 <= data.count else { throw CAFError.truncated }
            let type = String(decoding: data[pos ..< pos + 4], as: UTF8.self)
            let raw = Int64(bitPattern: be64(data, pos + 4))
            let bodyStart = pos + 12
            let length: Int
            if raw == -1 {
                // Only the data chunk may run to the end of the file.
                guard type == "data" else { throw CAFError.truncated }
                length = data.count - bodyStart
            } else {
                guard raw >= 0, raw <= Int64(data.count - bodyStart) else { throw CAFError.truncated }
                length = Int(raw)
            }
            out.append(Chunk(type: type, bodyStart: bodyStart, bodyLength: length))
            pos = bodyStart + length
        }
        return out
    }

    /// Read the header fields. Never decodes audio.
    static func info(of data: Data) throws -> Info {
        let data = Data(data)
        let all = try chunks(in: data)
        guard let desc = all.first(where: { $0.type == "desc" }), desc.bodyLength >= 32 else {
            throw CAFError.noDescription
        }
        guard all.contains(where: { $0.type == "data" }) else { throw CAFError.noAudio }
        let o = desc.bodyStart
        let rate = Double(bitPattern: be64(data, o))
        let fmt = String(decoding: data[o + 8 ..< o + 12], as: UTF8.self)
        let channels = be32(data, o + 24)
        var frames: Int64?
        if let pakt = all.first(where: { $0.type == "pakt" }), pakt.bodyLength >= 24 {
            let valid = Int64(bitPattern: be64(data, pakt.bodyStart + 8))
            if valid >= 0 { frames = valid }
        }
        guard rate.isFinite, rate > 0, rate <= 384_000 else { throw CAFError.noDescription }
        let audio = all.first(where: { $0.type == "data" })?.bodyLength ?? 0
        return Info(sampleRate: rate, formatID: fmt, channels: channels, validFrames: frames, dataBytes: audio)
    }

    /// Header read straight from a file; reads at most `maxFileBytes`.
    static func info(ofFileAt url: URL) -> Info? {
        guard let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize,
              size > 0, size <= maxFileBytes,
              let data = try? Data(contentsOf: url, options: [.mappedIfSafe])
        else { return nil }
        return try? info(of: data)
    }

    /// Header of a stored voice note, which is a sealed file: the plaintext
    /// is opened in memory and never written out. Nothing larger than
    /// `maxFileBytes` is opened.
    static func info(ofSealedFileAt url: URL) -> Info? {
        guard let data = sealedContents(at: url) else { return nil }
        return try? info(of: data)
    }

    /// The plaintext of a sealed voice note file, within the size bound.
    static func sealedContents(at url: URL) -> Data? {
        guard let size = SealedFile.plainSize(of: url), size > 0, size <= UInt64(maxFileBytes),
              let data = try? SealedFile.read(url: url)
        else { return nil }
        return data
    }

    /// Copy of `data` holding only the chunks in `keptChunkTypes`, with
    /// every size rewritten to the real length (no "-1" chunks).
    static func stripped(_ data: Data) throws -> Data {
        let data = Data(data)
        let all = try chunks(in: data)
        guard all.contains(where: { $0.type == "desc" }) else { throw CAFError.noDescription }
        guard all.contains(where: { $0.type == "data" }) else { throw CAFError.noAudio }
        var out = Data(data.prefix(8))
        for c in all where keptChunkTypes.contains(c.type) {
            out.append(Data(c.type.utf8))
            var size = UInt64(c.bodyLength).bigEndian
            withUnsafeBytes(of: &size) { out.append(contentsOf: $0) }
            out.append(data[c.bodyStart ..< c.bodyStart + c.bodyLength])
        }
        return out
    }

    /// Highest bitrate a voice note may plausibly have: 64 kbit/s, more
    /// than two and a half times what the recorder produces (24 kbit/s).
    static let maxVoiceBytesPerSecond = 64_000 / 8
    /// Fixed allowance for the first packets and padding.
    static let voiceDataSlackBytes = 16 * 1024

    /// Largest data chunk a voice note of `duration` seconds may carry.
    static func maxDataBytes(forDuration duration: TimeInterval) -> Int {
        Int(duration.rounded(.up)) * maxVoiceBytesPerSecond + voiceDataSlackBytes
    }

    /// True when `info` describes a voice note this app would play:
    /// Opus, mono or stereo, a plausible duration, and an audio chunk that
    /// is not far larger than that duration allows. The size check keeps a
    /// short-looking header in front of a huge payload (a decoder
    /// resource attack) away from the decoder.
    static func isPlayableVoiceNote(_ info: Info) -> Bool {
        guard info.formatID == "opus",
              (1 ... 2).contains(info.channels),
              let d = info.duration, d > 0, d <= VoiceNoteMachine.maxDuration + 5
        else { return false }
        return info.dataBytes <= maxDataBytes(forDuration: d)
    }
}
