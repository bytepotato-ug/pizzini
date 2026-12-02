import CryptoKit
import Foundation

/// The 128-bit recovery key of the encrypted backup (docs/DEVICES-AND-BACKUP.md
/// section 2). It is shown to the user once, as 8 groups of 4 characters, and is
/// NEVER stored: the app keeps only a key derived from it (`BackupKeyStore`).
///
/// Encoding: 20 bytes, the 16 key bytes followed by a 4-byte check value (the
/// first four bytes of SHA-256 over a domain tag and the key), written as 32
/// characters of Crockford base32 (5 bits per character, 160 bits in total).
/// The alphabet has no I, L, O or U. On input, `O` reads as `0`, `I` and `L`
/// read as `1`, case, spaces and hyphens are ignored, so the commonly mixed-up
/// characters do not break a hand-copied key, and the check value catches
/// every single-character typo and most transpositions before any
/// (expensive) key derivation runs.
nonisolated struct RecoveryKey: Equatable, Sendable {
    static let byteCount = 16
    static let groupCount = 8
    static let groupLength = 4
    static let checkLength = 4
    private static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    private static let checkTag = Data("pizzini.recovery-key.v1".utf8)

    let bytes: Data

    enum ParseError: Error, Equatable {
        case wrongLength
        case invalidCharacter
        case checkMismatch
    }

    init(bytes: Data) {
        precondition(bytes.count == Self.byteCount)
        self.bytes = bytes
    }

    static func generate() -> RecoveryKey {
        var raw = [UInt8](repeating: 0, count: byteCount)
        let rc = SecRandomCopyBytes(kSecRandomDefault, raw.count, &raw)
        precondition(rc == errSecSuccess, "SecRandom must succeed")
        return RecoveryKey(bytes: Data(raw))
    }

    private static func check(for key: Data) -> Data {
        var h = SHA256()
        h.update(data: checkTag)
        h.update(data: key)
        return Data(h.finalize().prefix(checkLength))
    }

    /// The 8 display groups, e.g. `["7K2M", "Q9XD", ...]`.
    var groups: [String] {
        let payload = bytes + Self.check(for: bytes)
        var acc: UInt32 = 0
        var bits = 0
        var chars: [Character] = []
        for byte in payload {
            acc = (acc << 8) | UInt32(byte)
            bits += 8
            while bits >= 5 {
                chars.append(Self.alphabet[Int((acc >> UInt32(bits - 5)) & 31)])
                bits -= 5
            }
            acc &= (1 << UInt32(bits)) - 1
        }
        precondition(bits == 0 && chars.count == Self.groupCount * Self.groupLength)
        return stride(from: 0, to: chars.count, by: Self.groupLength).map {
            String(chars[$0..<($0 + Self.groupLength)])
        }
    }

    /// The key as shown to the user: groups separated by spaces.
    var displayString: String { groups.joined(separator: " ") }

    /// Parse user input. Lenient about case, separators and the look-alike
    /// characters described above; strict about length and the check value.
    static func parse(_ text: String) -> Result<RecoveryKey, ParseError> {
        var values: [UInt8] = []
        for scalar in text.uppercased() {
            if scalar == " " || scalar == "-" || scalar == "\n" || scalar == "\t" { continue }
            var c = scalar
            if c == "O" { c = "0" }
            if c == "I" || c == "L" { c = "1" }
            guard let v = alphabet.firstIndex(of: c) else { return .failure(.invalidCharacter) }
            values.append(UInt8(v))
        }
        guard values.count == groupCount * groupLength else { return .failure(.wrongLength) }
        var acc: UInt32 = 0
        var bits = 0
        var out = Data()
        for v in values {
            acc = (acc << 5) | UInt32(v)
            bits += 5
            if bits >= 8 {
                out.append(UInt8((acc >> UInt32(bits - 8)) & 0xFF))
                bits -= 8
                acc &= (1 << UInt32(bits)) - 1
            }
        }
        guard out.count == byteCount + checkLength else { return .failure(.wrongLength) }
        let key = out.prefix(byteCount)
        let given = out.suffix(checkLength)
        guard Data(given) == check(for: Data(key)) else { return .failure(.checkMismatch) }
        return .success(RecoveryKey(bytes: Data(key)))
    }

    // MARK: - Confirmation before backups are enabled

    /// Pick `count` distinct group positions (0-based, ascending) the user must
    /// type back before backups are enabled, to prove they wrote the key down.
    static func confirmationPositions(count: Int = 3) -> [Int] {
        var positions = Set<Int>()
        while positions.count < min(count, groupCount) {
            positions.insert(Int.random(in: 0..<groupCount))
        }
        return positions.sorted()
    }

    /// True if `input` is group `index` of this key (same leniency as `parse`).
    func confirms(group index: Int, input: String) -> Bool {
        guard index >= 0, index < Self.groupCount else { return false }
        var normalized = ""
        for scalar in input.uppercased() where scalar != " " && scalar != "-" {
            var c = scalar
            if c == "O" { c = "0" }
            if c == "I" || c == "L" { c = "1" }
            normalized.append(c)
        }
        return normalized == groups[index]
    }
}
