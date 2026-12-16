import CryptoKit
import Foundation
import PizziniCryptoCore

/// Pure evaluation of the operator-signed transparency log (format v2).
///
/// `evaluate(_:keys:)` takes the bytes of the whole log file and either
/// returns one immutable `Snapshot` or exactly one `LogError`. It touches
/// no network, no file and no global state, and it checks every line
/// exactly once (shape, time, chain, rules, then both signatures), so the
/// callers can ask the snapshot as often as they like without repeating
/// the expensive SLH-DSA verification.
///
/// Why lines are never parsed as JSON: the signed text is the byte range
/// of the entry inside the line itself, so nothing is re-serialised and no
/// number is ever converted through a floating point type. The grammar is
/// fixed byte for byte (see `Parser`), which also makes hostile input such
/// as `1e30` a plain shape error instead of a crash. The same grammar,
/// limits and rule order are implemented in the Rust core, in the shell
/// verifier and on Android; the shared vectors in
/// `scripts/testvectors/transparency-log-v2.json` keep them identical.
extension TransparencyLog {
    /// Limits shared by every implementation of the format.
    nonisolated enum Limits {
        /// The ten lines of the original format, valid for all time.
        static let legacyLines = 10
        /// Largest valid line: a `revoke` with 32 hashes and a full reason.
        static let maxLineBytes = 16_384
        /// About seven years at one entry a week.
        static let maxLines = 360
        static let maxLogBytes = 5_242_880
        static let maxRevokes = 32
        static let maxReason = 120
    }

    /// Why a log was rejected. The whole log is rejected, never a prefix:
    /// accepting a prefix would let the removal of a revoke line turn an
    /// old build green again.
    nonisolated struct LogError: Error, Equatable, Sendable {
        enum Code: String, Sendable {
            case empty
            case tooLarge = "too_large"
            case tooManyLines = "too_many_lines"
            case badShape = "bad_shape"
            case badTime = "bad_time"
            case badSeq = "bad_seq"
            case badPrev = "bad_prev"
            case badRule = "bad_rule"
            case badSignature = "bad_signature"
        }

        let code: Code
        /// 1-based line number, 0 for errors about the whole file.
        let line: Int
    }

    /// The four raw 32-byte public keys the log is checked against. The
    /// recovery pair is optional only until it is pinned in the app; a
    /// line signed by a missing key fails with `bad_signature`.
    nonisolated struct Keys: Sendable {
        let primaryEd: Data
        let primarySlh: Data
        let recoveryEd: Data?
        let recoverySlh: Data?

        init(primaryEd: Data, primarySlh: Data, recoveryEd: Data? = nil, recoverySlh: Data? = nil) {
            self.primaryEd = primaryEd
            self.primarySlh = primarySlh
            self.recoveryEd = recoveryEd
            self.recoverySlh = recoverySlh
        }
    }

    /// One effective `build` line.
    nonisolated struct Build: Equatable, Sendable {
        let binary: String
        let binarySha256: String
        let binarySize: UInt64
        let gitSha: String
        let seq: Int
        let signedAt: String
    }

    /// The state a fully valid log describes.
    nonisolated struct Snapshot: Equatable, Sendable {
        /// Builds that still count after any `retire`, in log order. A
        /// revoked hash can still be listed here; use `activeHashes`.
        let builds: [Build]
        /// Every hash a standing `revoke` names, also hashes that were
        /// never built. A revoke holds for all time, also for a build
        /// line appended later.
        let revoked: [String]
        let headSeq: Int
        let headLineSha256: String
        let headSignedAt: String
        /// `last_good_seq` of the `retire` line, if the primary key was
        /// retired.
        let retiredAfter: Int?
        /// SHA-256 of every line (without its LF), index 0 is line 1. The
        /// rollback guard compares a stored head against these.
        let lineSha256: [String]

        /// Hashes of all effective builds of any binary kind, minus the
        /// revoked ones, sorted.
        var activeHashes: [String] {
            let gone = Set(revoked)
            return Set(builds.map(\.binarySha256)).subtracting(gone).sorted()
        }

        /// Like `activeHashes`, for the relay program only. The apps judge
        /// nothing else: the review-contact and probe builds are invisible
        /// to them.
        var activeRelayHashes: [String] {
            let gone = Set(revoked)
            return Set(builds.filter { $0.binary == Parser.relayBinary }.map(\.binarySha256))
                .subtracting(gone).sorted()
        }

        /// True when this log is an extension of the log whose head is
        /// `seq` and `hash`: it is at least as long and carries the same
        /// line at that position.
        func extends(headSeq seq: Int, headLineSha256 hash: String) -> Bool {
            guard seq >= 1, headSeq >= seq, lineSha256.count >= seq else { return false }
            return lineSha256[seq - 1] == hash
        }
    }

    /// Evaluate a whole log file. Order of checks (identical everywhere):
    /// file size, line count, then per line shape, time, seq and prev,
    /// rules and finally both signatures. The first failure wins.
    nonisolated static func evaluate(_ data: Data, keys: Keys) -> Result<Snapshot, LogError> {
        if data.count > Limits.maxLogBytes {
            return .failure(LogError(code: .tooLarge, line: 0))
        }
        let bytes = [UInt8](data)
        var lines = bytes.split(separator: 0x0A, omittingEmptySubsequences: false)
        if lines.last?.isEmpty == true { lines.removeLast() }
        if lines.isEmpty {
            return .failure(LogError(code: .empty, line: 0))
        }
        if lines.count > Limits.maxLines {
            return .failure(LogError(code: .tooManyLines, line: 0))
        }
        let verifier = SignatureVerifier(keys: keys)
        var state = RuleState()
        var lineHashes: [String] = []
        lineHashes.reserveCapacity(lines.count)
        var previousSignedAt = ""

        for (offset, slice) in lines.enumerated() {
            let number = offset + 1
            func fail(_ code: LogError.Code) -> Result<Snapshot, LogError> {
                .failure(LogError(code: code, line: number))
            }
            let line = Array(slice)
            // a. shape
            guard line.count <= Limits.maxLineBytes,
                  let parsed = Parser.parse(line),
                  parsed.isLegacy == (number <= Limits.legacyLines)
            else { return fail(.badShape) }
            // b. time
            guard Parser.isCalendarValid(parsed.signedAt), parsed.signedAt >= previousSignedAt else {
                return fail(.badTime)
            }
            // c. chain
            if number > Limits.legacyLines {
                guard parsed.seq == number else { return fail(.badSeq) }
                guard parsed.prev == lineHashes[offset - 1] else { return fail(.badPrev) }
            }
            // d. rules
            guard state.apply(parsed, number: number) else { return fail(.badRule) }
            // e. signatures
            guard verifier.verify(parsed, in: line) else { return fail(.badSignature) }

            lineHashes.append(sha256Hex(slice))
            previousSignedAt = parsed.signedAt
        }

        let head = lines.count
        return .success(Snapshot(
            builds: state.effectiveBuilds,
            revoked: state.revoked.sorted(),
            headSeq: head,
            headLineSha256: lineHashes[head - 1],
            headSignedAt: previousSignedAt,
            retiredAfter: state.retiredAfter,
            lineSha256: lineHashes,
        ))
    }

    /// What the app concludes about the program hash a relay reported.
    /// `reportedSha256Hex` is nil when the relay did not answer. `snapshot`
    /// is nil when no log could be checked.
    nonisolated static func verdict(
        reportedSha256Hex: String?,
        snapshot: Snapshot?,
    ) -> ChatStore.RelayAttestationVerdict {
        guard let reported = reportedSha256Hex?.lowercased() else { return .notEvaluated }
        guard let snapshot else { return .unverifiable }
        if snapshot.revoked.contains(reported) { return .revoked }
        if snapshot.activeRelayHashes.contains(reported) { return .verified }
        return .mismatch
    }

    /// Whether sealed traffic and push registration may go through a relay
    /// with this verdict. `revoked` blocks every relay, bundled or custom:
    /// the operator withdrew that program, whoever runs it. A program the
    /// app merely does not know (`mismatch`, for example a relay newer than
    /// this app's log) and an unverifiable log only warn: the reported hash
    /// is the relay's own word, so blocking on it would cost reachability
    /// without stopping a host that lies. The one other block is a bundled
    /// relay that has not answered yet (`notEvaluated`), so a silent relay
    /// cannot skip the check. Custom relays are not required to appear in
    /// the bundled operator's log.
    nonisolated static func outboundAllowed(
        verdict: ChatStore.RelayAttestationVerdict,
        isBundled: Bool,
    ) -> Bool {
        if verdict == .revoked { return false }
        guard isBundled else { return true }
        switch verdict {
        case .notEvaluated, .revoked:
            return false
        case .verified, .mismatch, .unverifiable:
            return true
        }
    }

    /// The text both signatures of a line cover: the entry bytes exactly as
    /// they stand in the line, a LF, then `signed_at`. Nil if the line does
    /// not fit the grammar. This is the one place the text is assembled; the
    /// verifier uses it too.
    nonisolated static func signedMessage(forLine line: [UInt8]) -> Data? {
        Parser.parse(line).map { signedMessage($0, in: line) }
    }

    // MARK: - private

    nonisolated private static func signedMessage(_ line: ParsedLine, in bytes: [UInt8]) -> Data {
        var message = Data(bytes[line.entryRange])
        message.append(0x0A)
        message.append(contentsOf: line.signedAt.utf8)
        return message
    }

    nonisolated private static func sha256Hex(_ bytes: ArraySlice<UInt8>) -> String {
        SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }

    nonisolated private enum Signer { case primary, recovery }

    /// A line that passed the grammar. Fields of kinds that do not carry
    /// them stay empty.
    nonisolated private struct ParsedLine {
        enum Kind { case legacy, build, revoke, retire }
        var kind: Kind
        var signer: Signer = .primary
        var binary = ""
        var binarySha256 = ""
        var binarySize: UInt64 = 0
        var gitSha = ""
        var seq = 0
        var prev = ""
        var revokes: [String] = []
        var lastGoodSeq = 0
        var signedAt = ""
        /// Byte range of the entry inside the line: the signed text.
        var entryRange: Range<Int> = 0..<0
        var edSigBase64 = ""
        var slhSigBase64 = ""
        var isLegacy: Bool { kind == .legacy }
    }

    /// Strict, byte-for-byte parser of one line (grammar in the design of
    /// format v2): ASCII only, fixed key order, no whitespace, numbers
    /// without sign, fraction, exponent or leading zero.
    nonisolated private enum Parser {
        static let relayBinary = "pizzini-relay"
        static let binaryKinds = ["pizzini-relay", "pizzini-review-contact", "pizzini-review-probe"]

        struct Cursor {
            let b: [UInt8]
            var i = 0

            init(_ b: [UInt8]) { self.b = b }

            mutating func literal(_ s: String) -> Bool {
                let u = Array(s.utf8)
                guard i + u.count <= b.count, b[i..<(i + u.count)].elementsEqual(u) else { return false }
                i += u.count
                return true
            }

            /// Exactly `n` characters of `[0-9a-f]`.
            mutating func hex(_ n: Int) -> String? {
                guard i + n <= b.count else { return nil }
                for k in i..<(i + n) {
                    let c = b[k]
                    guard (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66) else { return nil }
                }
                defer { i += n }
                return String(decoding: b[i..<(i + n)], as: UTF8.self)
            }

            /// `[1-9][0-9]{0,maxDigits-1}`, and no further digit may follow.
            mutating func number(maxDigits: Int) -> UInt64? {
                var k = i
                var value: UInt64 = 0
                while k < b.count, b[k] >= 0x30, b[k] <= 0x39 {
                    value = value &* 10 &+ UInt64(b[k] - 0x30)
                    k += 1
                    if k - i > maxDigits { return nil }
                }
                let digits = k - i
                guard digits >= 1, b[i] != 0x30 else { return nil }
                i = k
                return value
            }

            /// `n` characters of the base64 alphabet (no padding).
            mutating func base64(_ n: Int) -> String? {
                guard i + n <= b.count else { return nil }
                for k in i..<(i + n) {
                    let c = b[k]
                    let ok = (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A)
                        || (c >= 0x30 && c <= 0x39) || c == 0x2B || c == 0x2F
                    guard ok else { return nil }
                }
                defer { i += n }
                return String(decoding: b[i..<(i + n)], as: UTF8.self)
            }

            /// `R` = 1 to 120 characters of `[A-Za-z0-9 .,:;_/()+=-]`.
            mutating func reason() -> Bool {
                var k = i
                while k < b.count, Parser.isReasonByte(b[k]) { k += 1 }
                let n = k - i
                guard n >= 1, n <= Limits.maxReason else { return false }
                i = k
                return true
            }

            /// `T` = `dddd-dd-ddTdd:dd:ddZ`.
            mutating func timestamp() -> String? {
                let pattern = Array("dddd-dd-ddTdd:dd:ddZ".utf8)
                guard i + pattern.count <= b.count else { return nil }
                for (k, p) in pattern.enumerated() {
                    let c = b[i + k]
                    if p == UInt8(ascii: "d") {
                        guard c >= 0x30, c <= 0x39 else { return nil }
                    } else if c != p {
                        return nil
                    }
                }
                defer { i += pattern.count }
                return String(decoding: b[i..<(i + pattern.count)], as: UTF8.self)
            }
        }

        static func isReasonByte(_ c: UInt8) -> Bool {
            (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A) || (c >= 0x30 && c <= 0x39)
                || c == 0x20 || c == 0x2E || c == 0x2C || c == 0x3A || c == 0x3B || c == 0x5F
                || c == 0x2F || c == 0x28 || c == 0x29 || c == 0x2B || c == 0x3D || c == 0x2D
        }

        /// Month 01-12, day 01-31, hour 00-23, minute 00-59, second 00-59.
        static func isCalendarValid(_ t: String) -> Bool {
            let u = Array(t.utf8)
            func two(_ at: Int) -> Int { Int(u[at] - 0x30) * 10 + Int(u[at + 1] - 0x30) }
            let month = two(5), day = two(8), hour = two(11), minute = two(14), second = two(17)
            return (1...12).contains(month) && (1...31).contains(day) && hour <= 23
                && minute <= 59 && second <= 59
        }

        static func parse(_ line: [UInt8]) -> ParsedLine? {
            var c = Cursor(line)
            guard c.literal(#"{"entry":"#) else { return nil }
            let entryStart = c.i
            var p: ParsedLine
            if c.literal(#"{"binary_sha256":""#) {
                guard let sha = c.hex(64), c.literal(#"","binary_size":"#),
                      let size = c.number(maxDigits: 10), c.literal(#","git_sha":""#),
                      let git = c.hex(40), c.literal(#""}"#)
                else { return nil }
                p = ParsedLine(kind: .legacy)
                p.binary = relayBinary
                p.binarySha256 = sha
                p.binarySize = size
                p.gitSha = git
            } else if c.literal(#"{"binary":""#) {
                guard let name = binaryKinds.first(where: { c.literal($0) }),
                      c.literal(#"","binary_sha256":""#), let sha = c.hex(64),
                      c.literal(#"","binary_size":"#), let size = c.number(maxDigits: 10),
                      c.literal(#","git_sha":""#), let git = c.hex(40),
                      c.literal(#"","kind":"build","pins_sha256":""#), c.hex(64) != nil,
                      c.literal(#"","prev":""#), let prev = c.hex(64),
                      c.literal(#"","seq":"#), let seq = c.number(maxDigits: 4),
                      c.literal(#","signer":""#), let signer = signer(&c), c.literal(#""}"#)
                else { return nil }
                p = ParsedLine(kind: .build)
                p.binary = name
                p.binarySha256 = sha
                p.binarySize = size
                p.gitSha = git
                p.prev = prev
                p.seq = Int(seq)
                p.signer = signer
            } else if c.literal(#"{"kind":"revoke","prev":""#) {
                guard let prev = c.hex(64), c.literal(#"","reason":""#), c.reason(),
                      c.literal(#"","revokes":[""#)
                else { return nil }
                var hashes: [String] = []
                while true {
                    guard let h = c.hex(64) else { return nil }
                    // Strictly ascending, so no duplicates and one canonical order.
                    if let last = hashes.last, !(last < h) { return nil }
                    hashes.append(h)
                    if hashes.count > Limits.maxRevokes { return nil }
                    if c.literal(#"",""#) { continue }
                    break
                }
                guard c.literal(#""],"seq":"#), let seq = c.number(maxDigits: 4),
                      c.literal(#","signer":""#), let signer = signer(&c), c.literal(#""}"#)
                else { return nil }
                p = ParsedLine(kind: .revoke)
                p.prev = prev
                p.revokes = hashes
                p.seq = Int(seq)
                p.signer = signer
            } else if c.literal(#"{"kind":"retire","last_good_seq":"#) {
                guard let last = c.number(maxDigits: 4), c.literal(#","prev":""#),
                      let prev = c.hex(64), c.literal(#"","reason":""#), c.reason(),
                      c.literal(#"","seq":"#), let seq = c.number(maxDigits: 4),
                      c.literal(#","signer":"recovery"}"#)
                else { return nil }
                p = ParsedLine(kind: .retire)
                p.lastGoodSeq = Int(last)
                p.prev = prev
                p.seq = Int(seq)
                p.signer = .recovery
            } else {
                return nil
            }
            p.entryRange = entryStart..<c.i
            guard c.literal(#","signed_at":""#), let at = c.timestamp(),
                  c.literal(#"","sig_b64":""#), let ed = c.base64(86),
                  c.literal(#"==","sig_slh_dsa_b64":""#), let slh = c.base64(10_475),
                  c.literal(#"="}"#), c.i == line.count
            else { return nil }
            p.signedAt = at
            p.edSigBase64 = ed + "=="
            p.slhSigBase64 = slh + "="
            return p
        }

        private static func signer(_ c: inout Cursor) -> Signer? {
            if c.literal("primary") { return .primary }
            if c.literal("recovery") { return .recovery }
            return nil
        }
    }

    /// The rules of the line kinds and the state they build up.
    nonisolated private struct RuleState {
        struct Record {
            let signer: Signer
            let build: Build?
            let revokes: [String]
        }

        /// Index 0 is line 1. Lines without effect (retire, ignored) hold
        /// an empty record so the line numbers stay aligned.
        private var records: [Record] = []
        private(set) var retiredAfter: Int?
        private(set) var effectiveBuilds: [Build] = []
        private(set) var revoked: Set<String> = []
        private var builtHashes: Set<String> = []

        /// Applies one line; false is a rule violation (`bad_rule`).
        mutating func apply(_ line: ParsedLine, number: Int) -> Bool {
            let empty = Record(signer: line.signer, build: nil, revokes: [])
            switch line.kind {
            case .legacy, .build:
                if line.kind == .build, line.signer == .recovery, retiredAfter == nil { return false }
                if line.signer == .primary, retiredAfter != nil {
                    // Signed with the retired key: checked, but without effect.
                    records.append(empty)
                    return true
                }
                // One effective build line per program hash.
                guard !builtHashes.contains(line.binarySha256) else { return false }
                let build = Build(
                    binary: line.binary, binarySha256: line.binarySha256,
                    binarySize: line.binarySize, gitSha: line.gitSha,
                    seq: number, signedAt: line.signedAt,
                )
                records.append(Record(signer: line.signer, build: build, revokes: []))
                effectiveBuilds.append(build)
                builtHashes.insert(build.binarySha256)
                return true
            case .revoke:
                if line.signer == .primary, retiredAfter != nil {
                    records.append(empty)
                    return true
                }
                records.append(Record(signer: line.signer, build: nil, revokes: line.revokes))
                revoked.formUnion(line.revokes)
                return true
            case .retire:
                guard retiredAfter == nil,
                      line.lastGoodSeq >= Limits.legacyLines, line.lastGoodSeq < number
                else { return false }
                records.append(empty)
                retiredAfter = line.lastGoodSeq
                // Primary lines after the last good one lose their effect;
                // recovery lines in that range keep it.
                for index in line.lastGoodSeq..<(number - 1) where records[index].signer == .primary {
                    records[index] = Record(signer: .primary, build: nil, revokes: [])
                }
                effectiveBuilds = records.compactMap(\.build)
                builtHashes = Set(effectiveBuilds.map(\.binarySha256))
                revoked = Set(records.flatMap(\.revokes))
                return true
            }
        }
    }

    /// Checks both signatures of a line against the key pair of its signer.
    nonisolated private struct SignatureVerifier {
        let primary: (ed: Curve25519.Signing.PublicKey, slh: Data)?
        let recovery: (ed: Curve25519.Signing.PublicKey, slh: Data)?

        init(keys: Keys) {
            func pair(_ ed: Data?, _ slh: Data?) -> (ed: Curve25519.Signing.PublicKey, slh: Data)? {
                guard let ed, let slh, slh.count == 32,
                      let key = try? Curve25519.Signing.PublicKey(rawRepresentation: ed)
                else { return nil }
                return (key, slh)
            }
            primary = pair(keys.primaryEd, keys.primarySlh)
            recovery = pair(keys.recoveryEd, keys.recoverySlh)
        }

        /// Both signatures cover `entry || LF || signed_at`, with the
        /// FIPS 205 context `TransparencyLogConfig.pqSignatureContext`.
        func verify(_ line: ParsedLine, in bytes: [UInt8]) -> Bool {
            guard let keys = line.signer == .primary ? primary : recovery,
                  let edSig = Data(base64Encoded: line.edSigBase64),
                  let slhSig = Data(base64Encoded: line.slhSigBase64)
            else { return false }
            let message = TransparencyLog.signedMessage(line, in: bytes)
            guard keys.ed.isValidSignature(edSig, for: message) else { return false }
            guard let ok = try? Session.verifySlhDsaSha2_128s(
                publicKey: keys.slh,
                context: TransparencyLogConfig.pqSignatureContext,
                message: message,
                signature: slhSig,
            ) else { return false }
            return ok
        }
    }
}
