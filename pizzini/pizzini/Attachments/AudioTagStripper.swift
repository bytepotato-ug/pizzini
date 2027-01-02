import Foundation

/// Byte-level removal of the tags in MP3, ADTS AAC and WAV files.
///
/// The system exporter cannot rewrite these formats (it ends the process for
/// MP3), so the tags are cut from the bytes. The same rules run on Android
/// and are pinned by the shared vectors in `client-core`.
///
/// A size that does not add up is refused, because a tag that cannot be
/// measured cannot be shown to be gone.
enum AudioTagStripper {
    enum Failure: Error, Equatable {
        /// Truncated, overlong or otherwise malformed structure.
        case refused
    }

    // MARK: - MP3 and AAC

    /// Cuts all ID3v2 tags at the start, then at the end, each at most once
    /// and in this order: ID3v1 (with its extended `TAG+` block) and APEv2.
    /// A file without tags comes back unchanged.
    static func stripID3(_ data: Data) throws -> Data {
        let d = [UInt8](data)

        var start = 0
        while matches(d, at: start, "ID3") {
            guard d.count - start >= 10 else { throw Failure.refused }
            var size = 0
            for k in 6...9 {
                let byte = d[start + k]
                guard byte & 0x80 == 0 else { throw Failure.refused }
                size = (size << 7) | Int(byte)
            }
            let footer = d[start + 5] & 0x10 != 0 ? 10 : 0
            let length = 10 + size + footer
            guard length <= d.count - start else { throw Failure.refused }
            start += length
        }

        var end = d.count
        if end - start >= 128, matches(d, at: end - 128, "TAG") {
            end -= 128
            if end - start >= 227, matches(d, at: end - 227, "TAG+") {
                end -= 227
            }
        }
        if end - start >= 32, matches(d, at: end - 32, "APETAGEX") {
            // The size counts the items and the footer; the 32 byte header
            // (flag bit 31) comes on top. 64 bit so that no value can wrap.
            let size = Int64(le32(d, end - 20))
            let hasHeader = le32(d, end - 12) & 0x8000_0000 != 0
            let total = size + (hasHeader ? 32 : 0)
            guard size >= 32, total <= Int64(end - start) else { throw Failure.refused }
            end -= Int(total)
        }
        return Data(d[start..<end])
    }

    // MARK: - WAV

    /// Keeps the `fmt `, `data` and `fact` chunks in their order and drops
    /// everything else (`LIST`, `id3 `, `bext`, `iXML`, `JUNK` and so on),
    /// then writes the RIFF size again. Bytes behind the size the header
    /// declares are not part of the file and are dropped.
    static func stripWAV(_ data: Data) throws -> Data {
        let d = [UInt8](data)
        guard d.count >= 12, matches(d, at: 0, "RIFF"), matches(d, at: 8, "WAVE") else {
            throw Failure.refused
        }
        let end = Int(min(Int64(d.count), Int64(le32(d, 4)) + 8))
        guard end >= 12 else { throw Failure.refused }

        var kept: [UInt8] = []
        var hasFormat = false
        var hasData = false
        var position = 12
        while end - position >= 8 {
            let bodyStart = position + 8
            let length = Int(le32(d, position + 4))
            guard length <= end - bodyStart else { throw Failure.refused }
            let isFormat = matches(d, at: position, "fmt ")
            let isData = matches(d, at: position, "data")
            if isFormat || isData || matches(d, at: position, "fact") {
                hasFormat = hasFormat || isFormat
                hasData = hasData || isData
                kept += d[position..<(bodyStart + length)]
                if length & 1 == 1 { kept.append(0) }
            }
            position = bodyStart + length + (length & 1)
        }
        guard hasFormat, hasData, let riffSize = UInt32(exactly: kept.count + 4) else {
            throw Failure.refused
        }

        var out = Data("RIFF".utf8)
        withUnsafeBytes(of: riffSize.littleEndian) { out.append(contentsOf: $0) }
        out.append(contentsOf: "WAVE".utf8)
        out.append(contentsOf: kept)
        return out
    }

    // MARK: - Helpers

    private static func matches(_ d: [UInt8], at offset: Int, _ tag: String) -> Bool {
        let t = tag.utf8
        guard offset >= 0, d.count - offset >= t.count else { return false }
        return d[offset..<(offset + t.count)].elementsEqual(t)
    }

    /// Little endian u32 at `offset`; the caller has checked the bounds.
    private static func le32(_ d: [UInt8], _ offset: Int) -> UInt32 {
        (0..<4).reduce(0) { $0 | UInt32(d[offset + $1]) << (8 * $1) }
    }
}
