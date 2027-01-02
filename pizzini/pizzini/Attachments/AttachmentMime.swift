import Foundation

/// The media type of a received file comes from the sender. Wherever it is
/// stored or handed to the system it is this cleaned form; the value on the
/// wire stays as it is. The same rule runs on Android and in `client-core`.
enum AttachmentMime {
    static let fallback = "application/octet-stream"

    /// `raw` with ASCII letters lowered, if it is exactly `type/subtype` with
    /// 1 to 127 characters each, otherwise `application/octet-stream`.
    static func safe(_ raw: String) -> String {
        let bytes = raw.utf8.map { (0x41...0x5A).contains($0) ? $0 + 32 : $0 }
        let parts = bytes.split(separator: UInt8(ascii: "/"), omittingEmptySubsequences: false)
        guard parts.count == 2, parts.allSatisfy(isName) else { return fallback }
        return String(decoding: bytes, as: UTF8.self)
    }

    private static func isName(_ part: ArraySlice<UInt8>) -> Bool {
        guard (1...127).contains(part.count), let first = part.first, isAlphanumeric(first) else { return false }
        return part.allSatisfy { isAlphanumeric($0) || ".+_-".utf8.contains($0) }
    }

    private static func isAlphanumeric(_ c: UInt8) -> Bool {
        (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(c) || (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(c)
    }
}
