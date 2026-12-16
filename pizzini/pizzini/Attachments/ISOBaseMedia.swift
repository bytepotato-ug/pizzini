import Foundation

/// Byte-level scrubber for ISO base media files (mp4, m4v, mov, m4a).
///
/// `AVAssetExportSession` in passthrough mode rewrites the container but,
/// as measured, keeps QuickTime location and model entries unless the
/// sharing filter is applied, and it writes a fresh creation time. This
/// walker is the second layer: it runs over the exporter's output and
/// blanks every box that can carry free-form metadata, so a mistake in
/// either layer alone does not leak.
///
/// Boxes are blanked in place (type becomes `free`, content becomes zero,
/// size is unchanged) so that no chunk offset in `stco` or `co64` moves.
/// A file the walker cannot follow to the end is refused, because what it
/// cannot read it cannot clean.
enum ISOBaseMedia {
    enum Failure: Error, Equatable {
        /// Truncated, overlong, malformed or unsupported structure.
        case refused
    }

    /// Boxes whose children are walked. Metadata boxes can sit directly
    /// below any of these.
    private static let containers: Set<UInt32> = [
        fourCC("moov"), fourCC("trak"), fourCC("mdia"), fourCC("edts"),
    ]
    /// Boxes blanked wherever they appear in a walked container.
    private static let blanked: Set<UInt32> = [
        fourCC("udta"), fourCC("meta"), fourCC("uuid"), fourCC("xml "),
    ]
    /// Boxes that start with a version and flags field followed by a
    /// creation and a modification time.
    private static let timeBoxes: Set<UInt32> = [
        fourCC("mvhd"), fourCC("tkhd"), fourCC("mdhd"),
    ]
    private static let maxDepth = 8
    private static let free = fourCC("free")

    /// Blanks metadata boxes and zeroes creation and modification times.
    /// Throws `Failure.refused` and leaves `data` possibly partly changed
    /// (callers discard it on error).
    static func sanitize(_ data: inout Data) throws {
        try data.withUnsafeMutableBytes { (buf: UnsafeMutableRawBufferPointer) in
            try walk(buf, from: 0, to: buf.count, depth: 0, inMedia: false)
        }
    }

    private static func walk(
        _ buf: UnsafeMutableRawBufferPointer,
        from start: Int,
        to end: Int,
        depth: Int,
        inMedia: Bool
    ) throws {
        var pos = start
        while pos < end {
            let remaining = end - pos
            if remaining < 8 {
                // Old QuickTime writers end the file with a zero
                // terminator. Anything else this short is not a box.
                for i in pos..<end where buf[i] != 0 { throw Failure.refused }
                return
            }
            let size32 = be32(buf, pos)
            let type = be32(buf, pos + 4)
            var headerLength = 8
            let boxEnd: Int
            switch size32 {
            case 0:
                boxEnd = end
            case 1:
                guard remaining >= 16 else { throw Failure.refused }
                let large = be64(buf, pos + 8)
                guard large >= 16, large <= UInt64(remaining) else { throw Failure.refused }
                headerLength = 16
                boxEnd = pos + Int(large)
            default:
                guard size32 >= 8, Int(size32) <= remaining else { throw Failure.refused }
                boxEnd = pos + Int(size32)
            }
            let contentStart = pos + headerLength

            if blanked.contains(type) {
                for i in contentStart..<boxEnd { buf[i] = 0 }
                putBE32(buf, pos + 4, free)
            } else if containers.contains(type) {
                guard depth < maxDepth else { throw Failure.refused }
                try walk(
                    buf, from: contentStart, to: boxEnd, depth: depth + 1,
                    inMedia: type == fourCC("mdia")
                )
            } else if timeBoxes.contains(type) {
                try zeroTimes(buf, contentStart, boxEnd)
            } else if inMedia, type == fourCC("hdlr") {
                // Timed metadata tracks (handler `meta` or `mebx`) can
                // carry positions per sample. Their payload is not
                // understood here, so the whole file is refused.
                guard boxEnd - contentStart >= 12 else { throw Failure.refused }
                let handler = be32(buf, contentStart + 8)
                if handler == fourCC("meta") || handler == fourCC("mebx") {
                    throw Failure.refused
                }
            }
            pos = boxEnd
        }
    }

    /// Version 0 stores two 32 bit times, version 1 two 64 bit times,
    /// both right after the version and flags word.
    private static func zeroTimes(
        _ buf: UnsafeMutableRawBufferPointer, _ contentStart: Int, _ boxEnd: Int
    ) throws {
        guard boxEnd - contentStart >= 4 else { throw Failure.refused }
        let timesLength: Int
        switch buf[contentStart] {
        case 0: timesLength = 8
        case 1: timesLength = 16
        default: throw Failure.refused
        }
        guard boxEnd - contentStart >= 4 + timesLength else { throw Failure.refused }
        for i in (contentStart + 4)..<(contentStart + 4 + timesLength) { buf[i] = 0 }
    }

    private static func fourCC(_ s: StaticString) -> UInt32 {
        var v: UInt32 = 0
        for i in 0..<4 { v = (v << 8) | UInt32(s.utf8Start[i]) }
        return v
    }

    private static func be32(_ buf: UnsafeMutableRawBufferPointer, _ at: Int) -> UInt32 {
        var v: UInt32 = 0
        for i in 0..<4 { v = (v << 8) | UInt32(buf[at + i]) }
        return v
    }

    private static func be64(_ buf: UnsafeMutableRawBufferPointer, _ at: Int) -> UInt64 {
        var v: UInt64 = 0
        for i in 0..<8 { v = (v << 8) | UInt64(buf[at + i]) }
        return v
    }

    private static func putBE32(_ buf: UnsafeMutableRawBufferPointer, _ at: Int, _ v: UInt32) {
        for i in 0..<4 { buf[at + i] = UInt8(truncatingIfNeeded: v >> UInt32(24 - 8 * i)) }
    }
}
