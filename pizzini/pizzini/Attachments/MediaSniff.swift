import Foundation

/// Decides, per file, whether Pizzini can remove the hidden information
/// of a photo, video or audio file before it is sent.
///
/// Two inputs decide: the file name (extension after the last dot, as
/// `AttachmentTierClassifier` reads it) and the first bytes. The bytes win
/// where they identify a container, because a renamed file keeps its
/// metadata. The lists here are mirrored on Android and in `client-core`;
/// the shared vectors keep the three copies equal.
enum MediaSniff {
    /// What the extension alone says about a file.
    enum Policy: Equatable {
        /// A format Pizzini cleans on this platform.
        case clean
        /// A known photo, video or audio format Pizzini cannot clean. Such
        /// a file is not sent, because the recipient would read its
        /// location, time and device tags.
        case refuse
        /// Anything else (text, archives, documents, unknown extensions).
        /// Sent unchanged with the warning of its tier.
        case other
    }

    /// What the first bytes say about a file the app can clean.
    enum Container: Equatable {
        case jpeg, png, webp, gif
        /// ISO base media with a still image brand (heic, heif, mif1, ...).
        case heif
        /// ISO base media with any other brand; `ext` is the extension the
        /// AV export needs to treat the file as the right kind.
        case isoMedia(ext: String)
        /// RIFF/WAVE.
        case wave
        /// An ID3v2 head (mp3 or ADTS aac).
        case id3
    }

    static func policy(forFilename name: String) -> Policy {
        let ext = (FilenameSanitizer.trailingExtension(of: name) ?? "").lowercased()
        if cleanExtensions.contains(ext) { return .clean }
        if refusedExtensions.contains(ext) { return .refuse }
        return .other
    }

    /// True when `data` starts like a format that carries metadata the app
    /// cannot remove, whatever the file is called.
    static func isRefused(_ data: Data) -> Bool {
        let b = [UInt8](data.prefix(12))
        if b.count >= 4 {
            if b.starts(with: [0x49, 0x49, 0x2A, 0x00]) { return true }   // TIFF, little endian
            if b.starts(with: [0x4D, 0x4D, 0x00, 0x2A]) { return true }   // TIFF, big endian
            if b.starts(with: [0x4F, 0x67, 0x67, 0x53]) { return true }   // Ogg
            if b.starts(with: [0x66, 0x4C, 0x61, 0x43]) { return true }   // FLAC
            if b.starts(with: [0x1A, 0x45, 0xDF, 0xA3]) { return true }   // Matroska, WebM
            if b.starts(with: [0x4D, 0x54, 0x68, 0x64]) { return true }   // MIDI
        }
        if b.starts(with: [0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11]) { return true } // ASF
        if b.starts(with: [0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20]) { return true } // JPEG 2000
        if b.starts(with: [0x00, 0x00, 0x00, 0x0C, 0x4A, 0x58, 0x4C, 0x20]) { return true } // JPEG XL box
        if b.starts(with: [0xFF, 0x0A]) { return true }                                      // JPEG XL
        if b.count >= 12 {
            let form = Array(b[8..<12])
            if b.starts(with: [0x52, 0x49, 0x46, 0x46]), form == [0x41, 0x56, 0x49, 0x20] {
                return true                                                                  // RIFF AVI
            }
            if b.starts(with: [0x46, 0x4F, 0x52, 0x4D]),
               form == [0x41, 0x49, 0x46, 0x46] || form == [0x41, 0x49, 0x46, 0x43] {
                return true                                                                  // AIFF, AIFC
            }
        }
        return false
    }

    /// Identifies a container the app can clean, nil when the bytes are
    /// none of them. ISO files with an AVIF brand are not listed here: they
    /// are refused through `isRefusedBrand`.
    static func container(of data: Data) -> Container? {
        let b = [UInt8](data.prefix(12))
        if b.starts(with: [0xFF, 0xD8, 0xFF]) { return .jpeg }
        if b.starts(with: [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) { return .png }
        if b.starts(with: Array("GIF87a".utf8)) || b.starts(with: Array("GIF89a".utf8)) { return .gif }
        if b.count >= 12, b.starts(with: Array("RIFF".utf8)) {
            let form = String(decoding: b[8..<12], as: UTF8.self)
            if form == "WEBP" { return .webp }
            if form == "WAVE" { return .wave }
        }
        if b.count >= 12, String(decoding: b[4..<8], as: UTF8.self) == "ftyp" {
            let brand = String(decoding: b[8..<12], as: UTF8.self)
            if imageBrands.contains(brand) { return .heif }
            switch brand {
            case "qt  ": return .isoMedia(ext: "mov")
            case "M4A ", "M4B ": return .isoMedia(ext: "m4a")
            default: return .isoMedia(ext: "mp4")
            }
        }
        if isID3Head(data) { return .id3 }
        return nil
    }

    /// An ISO file whose major brand says AVIF. The still image
    /// pipeline cannot rewrite it, so it is refused even under another name.
    static func isRefusedBrand(_ data: Data) -> Bool {
        let b = [UInt8](data.prefix(12))
        guard b.count >= 12, String(decoding: b[4..<8], as: UTF8.self) == "ftyp" else { return false }
        return refusedBrands.contains(String(decoding: b[8..<12], as: UTF8.self))
    }

    /// `ID3`, a version byte of 2 to 4, a revision byte below 0xFF and four
    /// synchsafe size bytes. A text file that only starts with "ID3" does
    /// not match.
    private static func isID3Head(_ data: Data) -> Bool {
        let b = [UInt8](data.prefix(10))
        guard b.count == 10, b.starts(with: [0x49, 0x44, 0x33]) else { return false }
        guard (2...4).contains(b[3]), b[4] != 0xFF else { return false }
        return b[6...9].allSatisfy { $0 < 0x80 }
    }

    private static let imageBrands: Set<String> = [
        "heic", "heix", "heim", "heis", "hevc", "hevx", "hevm", "hevs", "mif1", "msf1",
    ]
    private static let refusedBrands: Set<String> = ["avif", "avis"]

    private static let cleanExtensions: Set<String> =
        MetadataStripper.imageExtensions
        .union(["gif", "mp4", "m4v", "mov", "m4a", "wav", "mp3", "aac", "caf"])

    private static let refusedExtensions: Set<String> = [
        // Photos
        "heics", "avif", "tif", "tiff", "bmp", "jp2", "j2k", "jpx", "jxl", "psd",
        "dng", "cr2", "cr3", "nef", "nrw", "arw", "orf", "rw2", "raf", "srw", "pef", "raw",
        // Video
        "3gp", "3g2", "mkv", "webm", "avi", "wmv", "flv", "mpg", "mpeg", "mts", "m2ts", "qt", "ogv",
        // Audio
        "flac", "ogg", "oga", "opus", "wma", "aiff", "aif", "aifc", "amr", "mid", "midi",
    ]
}
