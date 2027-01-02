import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Golden vectors for stage 1b of the shared Rust client core (docs/ANDROID.md 3.4): delivery token chains,
/// the contact card, every inner envelope kind, the session refresh limits, the outbox rules and the
/// message action ledger, recorded from the live Swift code.
///
/// `client-core/tests/vectors/client_core.json` is what Swift produces for the inputs below;
/// `client-core/tests/client_vectors.rs` replays every vector against the Rust code byte for byte. Swift is the
/// specification: when the Rust side disagrees, Rust is wrong unless the case is listed in the replay's
/// `KNOWN_DIVERGENCES` with a reason.
///
/// This test builds the vector set from the live Swift functions and compares it with the committed file. If Swift
/// changes behaviour, the test fails and the file is re-recorded on purpose:
///
///     TEST_RUNNER_PIZZINI_RECORD_VECTORS=1 xcodebuild test ... \
///         -only-testing:pizziniTests/ClientCoreGoldenVectorTests
@Suite("Client core: golden vectors for the shared Rust client core, stage 1b")
struct ClientCoreGoldenVectorTests {
    // MARK: plumbing

    private typealias Obj = [String: Any]

    private static func seq(_ from: Int, _ count: Int) -> Data { Data((0..<count).map { UInt8(truncatingIfNeeded: from + $0) }) }
    private static func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
    private static func unhex(_ s: String) -> Data {
        var out = Data()
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            out.append(UInt8(s[i..<j], radix: 16)!)
            i = j
        }
        return out
    }
    private static func vec(_ name: String, _ op: String, _ input: Obj, _ out: Any?) -> Obj {
        ["name": name, "op": op, "in": input, "out": out ?? NSNull()]
    }
    private static func secs(_ d: Date?) -> Any { d.map { Int($0.timeIntervalSince1970) } ?? NSNull() }
    private static func date(_ v: Any?) -> Date? { (v as? Int).map { Date(timeIntervalSince1970: TimeInterval($0)) } }
    private static func hexOrNull(_ d: Data?) -> Any { d.map { hex($0) } ?? NSNull() }

    // MARK: tokens

    private static func chainJSON(_ c: HashChainToken.Chain) -> Obj {
        ["chain_id": hex(c.chainID), "seed": hex(c.seed), "root": hex(c.root), "length": c.length, "next_index": c.nextIndex]
    }

    private static func tokens(_ v: inout [Obj]) {
        let id16 = seq(1, 16), seed32 = seq(100, 32)
        // Roots: H^length(seed).
        for length in [1, 2, 5, 16, 100, 1000, 16_384] {
            v.append(vec("chain_root_\(length)", "chain_root", ["seed": hex(seed32), "length": length],
                         hex(HashChainToken.applyHash(seed32, times: length))))
        }
        // The cursor walk of a short chain, until it is exhausted.
        for length in [1, 5, 10] {
            var chain = HashChainToken.Chain(chainID: id16, seed: seed32, length: length, root: HashChainToken.applyHash(seed32, times: length), nextIndex: 1)
            var steps: [Obj] = []
            for _ in 0..<(length + 2) {
                let t = HashChainToken.nextToken(in: &chain)
                steps.append([
                    "token": t.map { ["chain_id": hex($0.chainID), "index": $0.index, "value": hex($0.value), "wire": hex(HashChainToken.encode($0))] as Obj } ?? NSNull(),
                    "next_index": chain.nextIndex, "should_rotate": chain.shouldRotate, "is_exhausted": chain.isExhausted,
                ])
            }
            v.append(vec("chain_walk_\(length)", "chain_walk", ["chain_id": hex(id16), "seed": hex(seed32), "length": length, "steps": length + 2], steps))
        }
        // Tokens at the far end of a default length chain, and the rotation threshold (length * 4 / 5 = 13107).
        for next in [1, 13_107, 13_108, 13_109, 16_383, 16_384, 16_385] {
            var chain = HashChainToken.Chain(chainID: id16, seed: seed32, length: 16_384, root: Data(repeating: 0, count: 32), nextIndex: next)
            let t = HashChainToken.nextToken(in: &chain)
            v.append(vec("chain_default_at_\(next)", "chain_default_at",
                         ["chain_id": hex(id16), "seed": hex(seed32), "length": 16_384, "next_index": next],
                         ["token": t.map { hex(HashChainToken.encode($0)) } ?? NSNull(), "next_index": chain.nextIndex,
                          "should_rotate": chain.shouldRotate, "is_exhausted": chain.isExhausted] as Obj))
        }
        for (n, length, next) in [("small_80", 10, 9), ("small_90", 10, 10), ("len5_4", 5, 4), ("len5_5", 5, 5), ("len7", 7, 6), ("len1", 1, 2)] as [(String, Int, Int)] {
            let c = HashChainToken.Chain(chainID: id16, seed: seed32, length: length, root: Data(repeating: 0, count: 32), nextIndex: next)
            v.append(vec("chain_state_\(n)", "chain_state", ["length": length, "next_index": next], ["should_rotate": c.shouldRotate, "is_exhausted": c.isExhausted] as Obj))
        }
        // The 88 byte chain codec.
        let good = HashChainToken.encodeChain(HashChainToken.Chain(chainID: id16, seed: seed32, length: 16_384, root: HashChainToken.applyHash(seed32, times: 16_384), nextIndex: 1))
        func be32(_ x: UInt32) -> Data { Data([UInt8(x >> 24), UInt8((x >> 16) & 255), UInt8((x >> 8) & 255), UInt8(x & 255)]) }
        // A real root when the length is within the bound, so seed deliveries are judged by length and cursor alone.
        func chainBytes(length: UInt32, next: UInt32, root: Data? = nil) -> Data {
            let r = root ?? (length > 0 && length <= UInt32(HashChainToken.maxChainLength) ? HashChainToken.applyHash(seed32, times: Int(length)) : seq(50, 32))
            return id16 + seed32 + r + be32(length) + be32(next)
        }
        var wires: [(String, Data)] = [
            ("good", good), ("short_87", good.prefix(87)), ("long_89", good + Data([0])), ("empty", Data()),
            ("length_zero", chainBytes(length: 0, next: 1)), ("next_zero", chainBytes(length: 10, next: 0)),
            ("next_mid", chainBytes(length: 10, next: 5)), ("next_last", chainBytes(length: 10, next: 10)),
            ("next_len_plus_1", chainBytes(length: 10, next: 11)), ("next_len_plus_2", chainBytes(length: 10, next: 12)),
            ("max_u32_length", chainBytes(length: UInt32.max, next: 1)), ("max_u32_next", chainBytes(length: UInt32.max, next: UInt32.max)),
            ("next_len_plus_1_max", chainBytes(length: UInt32.max - 1, next: UInt32.max)),
        ]
        wires.append(("one_length", chainBytes(length: 1, next: 1)))
        wires.append(("max_length", chainBytes(length: 32_768, next: 1)))
        wires.append(("over_max_length", chainBytes(length: 32_769, next: 1)))
        wires.append(("bad_root", chainBytes(length: 10, next: 1, root: seq(50, 32))))
        for (n, w) in wires {
            for (op, fn) in [("chain_decode", HashChainToken.decodeChain), ("seed_delivery_decode", HashChainToken.decodeSeedDelivery)] as [(String, (Data) -> HashChainToken.Chain?)] {
                v.append(vec("\(op)_\(n)", op, ["wire": hex(w)], fn(w).map { chainJSON($0) }))
            }
        }
        // The 52 byte token codec and the relay scoped chain id.
        let tokenWire = HashChainToken.encode(HashChainToken.Token(chainID: id16, index: 7, value: seq(9, 32)))
        for (n, w) in [("good", tokenWire), ("short_51", tokenWire.prefix(51)), ("long_53", tokenWire + Data([1])), ("empty", Data()),
                       ("index_zero", id16 + be32(0) + seq(9, 32)), ("index_max", id16 + be32(UInt32.max) + seq(9, 32))] as [(String, Data)] {
            let t = HashChainToken.decode(w)
            v.append(vec("token_decode_\(n)", "token_decode", ["wire": hex(w)],
                         t.map { ["chain_id": hex($0.chainID), "index": $0.index, "value": hex($0.value)] as Obj }))
        }
        let ns1 = RelayClient.deliveryTokenNamespace(host: "pizzini2rblrswjmq7axintrq55lhnqwudf7vawckrt3toqps26vxxyd.onion", port: 7777)
        let ns2 = RelayClient.deliveryTokenNamespace(host: "pizzini3gqotemflwi3i5sq73bqntk4thllpmfu6fmnbezlprsy5wmid.onion", port: 7777)
        let ns3 = RelayClient.deliveryTokenNamespace(host: "127.0.0.1", port: 4242)
        for (n, ns) in [("relay_a", ns1), ("relay_b", ns2), ("loopback", ns3), ("one_byte", Data([1]))] as [(String, Data)] {
            for (bn, base) in [("id1", id16), ("id2", seq(200, 16))] as [(String, Data)] {
                let scoped = HashChainToken.relayScopedChainID(baseChainID: base, relayNamespace: ns)
                v.append(vec("scoped_id_\(n)_\(bn)", "scoped_chain_id", ["base": hex(base), "namespace": hex(ns)], hex(scoped)))
            }
        }
        let tok = HashChainToken.Token(chainID: id16, index: 42, value: seq(60, 32))
        let scopedTok = HashChainToken.relayScopedToken(tok, relayNamespace: ns1)
        v.append(vec("scoped_token", "scoped_token", ["token": hex(HashChainToken.encode(tok)), "namespace": hex(ns1)], hex(HashChainToken.encode(scopedTok))))
        // Verification and the replay protected validator, on a real chain.
        let length = 12
        let root = HashChainToken.applyHash(seed32, times: length)
        var chain = HashChainToken.Chain(chainID: id16, seed: seed32, length: length, root: root, nextIndex: 1)
        var minted: [HashChainToken.Token] = []
        while let t = HashChainToken.nextToken(in: &chain) { minted.append(t) }
        var verifyCases: [(String, HashChainToken.Token)] = [("first", minted[0]), ("middle", minted[5]), ("last", minted[11])]
        verifyCases.append(("wrong_value", HashChainToken.Token(chainID: id16, index: 3, value: minted[4].value)))
        verifyCases.append(("index_zero", HashChainToken.Token(chainID: id16, index: 0, value: root)))
        verifyCases.append(("index_over", HashChainToken.Token(chainID: id16, index: 13, value: seed32)))
        verifyCases.append(("short_value", HashChainToken.Token(chainID: id16, index: 1, value: Data(minted[0].value.prefix(31)))))
        for (n, t) in verifyCases {
            v.append(vec("verify_\(n)", "token_verify",
                         ["token": ["chain_id": hex(t.chainID), "index": t.index, "value": hex(t.value)] as Obj, "root": hex(root), "length": length],
                         HashChainToken.verify(t, againstRoot: root, length: length)))
        }
        func presentation(_ t: HashChainToken.Token) -> Obj { ["chain_id": hex(t.chainID), "index": t.index, "value": hex(t.value)] }
        let scenarios: [(String, [HashChainToken.Token])] = [
            ("in_order", Array(minted.prefix(4))),
            ("skip_ahead", [minted[2], minted[9]]),
            ("replay", [minted[3], minted[3], minted[2], minted[5]]),
            ("wrong_chain", [HashChainToken.Token(chainID: Data(repeating: 9, count: 16), index: 1, value: minted[0].value), minted[0]]),
            ("bad_value_then_good", [HashChainToken.Token(chainID: id16, index: 2, value: minted[5].value), minted[1]]),
            ("to_the_end", minted),
            ("over_length", [minted[11], HashChainToken.Token(chainID: id16, index: 13, value: seed32)]),
        ]
        for (n, list) in scenarios {
            var state = HashChainToken.Validator(chainID: id16, root: root, length: length)
            let results = list.map { HashChainToken.validate($0, against: &state) }
            v.append(vec("validator_\(n)", "validator",
                         ["chain_id": hex(id16), "root": hex(root), "length": length, "presentations": list.map(presentation)],
                         ["results": results, "last_index": state.lastIndex, "last_value": hex(state.lastValue)] as Obj))
        }
    }

    // MARK: contact card

    /// A stable code for every refusal of `ContactCard.validate`, found from the English reason it carries.
    private static func cardCode(_ reason: String) -> String {
        let table: [(String, String)] = [
            ("The pasted text is too long", "too_long"), ("Your clipboard is empty", "empty"),
            ("The pasted text contains non-standard characters", "not_printable_ascii"),
            ("The pasted text contains characters that don't belong", "not_printable_ascii"),
            ("This is not a Pizzini contact card", "bad_scheme"), ("The contact card is malformed (missing @", "missing_at"),
            ("The contact card has too many @", "too_many_at"), ("The contact card is missing the :port", "missing_port"),
            ("The contact card has an unreadable device list key", "bad_list_key"), ("The contact card has an unreadable post-quantum fingerprint", "bad_pq_fingerprint"), ("The contact card has too many : separators", "colon_in_host"),
            ("The contact card's identity is the wrong length", "wrong_length"), ("The contact card's identity contains non-hex", "non_hex"),
            ("The contact card's identity is all zeros", "all_zero"), ("The contact card's identity has no entropy", "no_entropy"),
            ("The contact card's identity is not a valid key", "bad_key_type"), ("The contact card has an invalid port", "bad_port"),
        ]
        for (prefix, code) in table where reason.hasPrefix(prefix) { return code }
        return "unknown:\(reason)"
    }

    private static func cards(_ v: inout [Obj]) {
        let id = "05" + String(repeating: "ab", count: 32)
        let idMixed = "05" + String(repeating: "aB", count: 32)
        let fp = String(repeating: "07", count: 16)
        let pq = String(repeating: "0b", count: 32)
        let onion = "pizzini2rblrswjmq7axintrq55lhnqwudf7vawckrt3toqps26vxxyd.onion"
        var raws: [(String, String)] = [
            ("plain_empty_host", "pizzini1://\(id)@:7777"), ("with_host", "pizzini1://\(id)@relay.example:7777"), ("onion_host", "pizzini1://\(id)@\(onion):7777"),
            ("with_list_key", "pizzini1://\(id)@:7777?l=\(fp)"), ("list_key_upper", "pizzini1://\(id)@:7777?l=\(fp.uppercased().replacingOccurrences(of: "0", with: "A"))"),
            ("list_key_mixed", "pizzini1://\(id)@:7777?l=0aBc0aBc0aBc0aBc0aBc0aBc0aBc0aBc"),
            ("uppercase_identity", "pizzini1://\(idMixed)@:7777"), ("port_1", "pizzini1://\(id)@:1"), ("port_65535", "pizzini1://\(id)@:65535"),
            ("port_leading_zero", "pizzini1://\(id)@:07777"), ("port_plus", "pizzini1://\(id)@:+7777"), ("port_minus_zero", "pizzini1://\(id)@:-0"),
            ("port_0", "pizzini1://\(id)@:0"), ("port_65536", "pizzini1://\(id)@:65536"), ("port_text", "pizzini1://\(id)@:abc"), ("port_empty", "pizzini1://\(id)@:"),
            ("port_space", "pizzini1://\(id)@:77 77"), ("port_negative", "pizzini1://\(id)@:-1"), ("port_huge", "pizzini1://\(id)@:99999999999999999999"),
            ("trailing_newline", "pizzini1://\(id)@:7777\n"), ("leading_crlf", "\r\n pizzini1://\(id)@:7777 \t"), ("nbsp_around", "\u{00A0}pizzini1://\(id)@:7777\u{00A0}"),
            ("ideographic_space_around", "\u{3000}pizzini1://\(id)@:7777\u{3000}"), ("line_separator_around", "\u{2028}pizzini1://\(id)@:7777\u{2029}"),
            ("nel_around", "\u{0085}pizzini1://\(id)@:7777"), ("mongolian_vs_around", "\u{180E}pizzini1://\(id)@:7777"), ("zwsp_around", "\u{200B}pizzini1://\(id)@:7777"),
            ("bom_prefix", "\u{FEFF}pizzini1://\(id)@:7777"), ("empty", ""), ("spaces_only", "   \n\t "),
            ("wrong_scheme", "pizzini2://\(id)@:7777"), ("upper_scheme", "PIZZINI1://\(id)@:7777"), ("no_scheme", "\(id)@:7777"), ("http", "https://example.com"),
            ("no_at", "pizzini1://\(id):7777"), ("two_at", "pizzini1://\(id)@@:7777"), ("two_at_far", "pizzini1://\(id)@host:7777@x"),
            ("no_colon", "pizzini1://\(id)@host"), ("host_colon", "pizzini1://\(id)@a:b:7777"), ("ipv6ish", "pizzini1://\(id)@[::1]:7777"),
            ("list_key_31", "pizzini1://\(id)@:7777?l=\(fp.dropLast(2))"), ("list_key_33", "pizzini1://\(id)@:7777?l=\(fp)0"),
            ("list_key_non_hex", "pizzini1://\(id)@:7777?l=\(String(repeating: "zz", count: 16))"), ("list_key_plus_pair", "pizzini1://\(id)@:7777?l=+a\(String(repeating: "ab", count: 15))"),
            ("with_pq", "pizzini1://\(id)@:7777?q=\(pq)"), ("with_list_and_pq", "pizzini1://\(id)@:7777?l=\(fp)&q=\(pq)"),
            ("pq_short", "pizzini1://\(id)@:7777?q=\(pq.dropLast(2))"), ("pq_long", "pizzini1://\(id)@:7777?q=\(pq)0"),
            ("pq_non_hex", "pizzini1://\(id)@:7777?q=\(String(repeating: "zz", count: 32))"), ("pq_plus_pair", "pizzini1://\(id)@:7777?q=+b\(String(repeating: "0b", count: 31))"),
            ("pq_before_list", "pizzini1://\(id)@:7777?q=\(pq)&l=\(fp)"), ("pq_twice", "pizzini1://\(id)@:7777?l=\(fp)&q=\(pq)&q=\(pq)"),
            ("list_pq_extra", "pizzini1://\(id)@:7777?l=\(fp)&q=\(pq)&x=1"), ("pq_empty", "pizzini1://\(id)@:7777?q="), ("list_pq_empty_second", "pizzini1://\(id)@:7777?l=\(fp)&"),
            ("query_other", "pizzini1://\(id)@:7777?x=\(fp)"), ("query_empty", "pizzini1://\(id)@:7777?"), ("query_l_empty", "pizzini1://\(id)@:7777?l="),
            ("query_twice", "pizzini1://\(id)@:7777?l=\(fp)?l=\(fp)"), ("query_amp", "pizzini1://\(id)@:7777?l=\(fp)&x=1"), ("query_before_port", "pizzini1://\(id)@host?l=\(fp):7777"),
            ("fragment", "pizzini1://\(id)@:7777#x"), ("path", "pizzini1://\(id)@:7777/x"),
            ("id_65", "pizzini1://\(id.dropLast())@:7777"), ("id_67", "pizzini1://\(id)a@:7777"), ("id_empty", "pizzini1://@:7777"),
            ("id_non_hex", "pizzini1://05\(String(repeating: "zz", count: 32))@:7777"), ("id_plus_pair", "pizzini1://05+a\(String(repeating: "cd", count: 31))@:7777"),
            ("id_minus_pair", "pizzini1://05-a\(String(repeating: "cd", count: 31))@:7777"), ("id_space_inside", "pizzini1://05 a\(String(repeating: "cd", count: 31))@:7777"),
            ("id_all_zero", "pizzini1://\(String(repeating: "00", count: 33))@:7777"), ("id_all_05", "pizzini1://\(String(repeating: "05", count: 33))@:7777"),
            ("id_all_ff", "pizzini1://\(String(repeating: "ff", count: 33))@:7777"), ("id_type_06", "pizzini1://06\(String(repeating: "ab", count: 32))@:7777"),
            ("id_type_00_rest", "pizzini1://00\(String(repeating: "ab", count: 32))@:7777"),
            ("tab_inside", "pizzini1://\(id)@ho\tst:7777"), ("space_inside_host", "pizzini1://\(id)@ho st:7777"), ("del_char", "pizzini1://\(id)@h\u{7F}:7777"),
            ("accent", "pizzini1://\(id)@h\u{00E9}:7777"), ("fullwidth_digits", "pizzini1://\(id)@:\u{FF17}\u{FF17}\u{FF17}\u{FF17}"), ("emoji", "pizzini1://\(id)@:7777\u{1F600}"),
            ("combining", "pizzini1://\(id)@:7777\u{0301}"),
        ]
        raws.append(("just_over_4096", "pizzini1://\(id)@" + String(repeating: "a", count: 4096 - 11 - 66 - 1 - 5 + 1) + ":7777"))
        raws.append(("exactly_4096", "pizzini1://\(id)@" + String(repeating: "a", count: 4096 - 11 - 66 - 1 - 5) + ":7777"))
        raws.append(("huge_whitespace_padded", String(repeating: " ", count: 5000) + "pizzini1://\(id)@:7777"))
        for (n, raw) in raws {
            var out: Any = NSNull()
            do {
                let c = try ContactCard.validate(raw)
                var ok: Obj = ["peer_id": hex(c.peerId), "host": c.host, "port": Int(c.port), "list_fp": hexOrNull(c.listFingerprint), "encoded": c.encoded,
                               "fingerprint_short": c.fingerprintShort]
                // Written only when the card carries one, so the vectors recorded before `?q=` stay as they are.
                if let q = c.pqFingerprint { ok["pq_fp"] = hex(q) }
                out = ["ok": ok] as Obj
            } catch {
                let reason = (error as? ContactCardDecodeError)?.reason ?? "not a ContactCardDecodeError"
                out = ["err": cardCode(reason), "reason": reason] as Obj
            }
            v.append(vec("card_\(n)", "card_validate", ["raw": raw], out))
        }
        // The scalars `trimmingCharacters(in: .whitespacesAndNewlines)` takes off both ends: Foundation's set is wider than
        // Unicode White_Space (it holds U+200B), and the Rust trim has to be exactly this.
        var trim: [[Int]] = []
        var trimStart: Int? = nil
        for value in 0...0x10FFFF {
            let inSet = Unicode.Scalar(UInt32(value)).map { CharacterSet.whitespacesAndNewlines.contains($0) } ?? false
            if inSet { if trimStart == nil { trimStart = value } } else if let s = trimStart { trim.append([s, value - 1]); trimStart = nil }
        }
        v.append(vec("card_trim_set", "trim_set", [:], trim))
        for (n, host, port, withFp) in [("empty_host", "", UInt16(7777), true), ("host", "relay.test", 80, false), ("no_fp", "", 7777, false)] as [(String, String, UInt16, Bool)] {
            let c = ContactCard(peerId: unhex(id), host: host, port: port, listFingerprint: withFp ? unhex(fp) : nil)
            v.append(vec("card_encode_\(n)", "card_encode", ["peer_id": id, "host": host, "port": Int(port), "list_fp": withFp ? fp : NSNull()] as Obj,
                         ["encoded": c.encoded, "fingerprint_short": c.fingerprintShort] as Obj))
        }
        for (n, withList) in [("with_list_and_pq", true), ("pq_only", false)] as [(String, Bool)] {
            let c = ContactCard(peerId: unhex(id), host: "", port: 7777, listFingerprint: withList ? unhex(fp) : nil, pqFingerprint: unhex(pq))
            v.append(vec("card_encode_\(n)", "card_encode", ["peer_id": id, "host": "", "port": 7777, "list_fp": withList ? fp : NSNull(), "pq_fp": pq] as Obj,
                         ["encoded": c.encoded, "fingerprint_short": c.fingerprintShort] as Obj))
        }
    }

    // MARK: inner envelope

    private static func actionJSON(_ a: MessageAction) -> Obj {
        switch a {
        case .reply(let t, let text): return ["type": "reply", "target": hex(t), "text": text]
        case .edit(let t, let text): return ["type": "edit", "target": hex(t), "text": text]
        case .deleteForEveryone(let t): return ["type": "delete", "target": hex(t)]
        case .reaction(let t, let e): return ["type": "reaction", "target": hex(t), "emoji": e ?? NSNull()]
        }
    }

    private static func errorName(_ e: Error) -> String {
        guard let e = e as? MessageActionCodecError else { return "other" }
        switch e {
        case .tooShort: return "too_short"
        case .badTargetLength: return "bad_target_length"
        case .invalidUTF8: return "invalid_utf8"
        case .emptyText: return "empty_text"
        case .textTooLong: return "text_too_long"
        case .invalidEmoji: return "invalid_emoji"
        case .lengthMismatch: return "length_mismatch"
        case .trailingBytes: return "trailing_bytes"
        case .unsupportedVersion(let n): return "unsupported_version:\(n)"
        case .unknownAction(let n): return "unknown_action:\(n)"
        case .wrongKind: return "wrong_kind"
        }
    }

    private static func accountSyncJSON(_ a: AccountSync) -> Obj {
        ["encoded": hex(a.encode()), "type": Int(a.change.typeByte), "stamp": String(a.stampMillis), "key": a.lastWriterKey ?? NSNull()]
    }

    /// What Swift does with one inner plaintext, as the receive ladder calls the decoders (ChatStore.handleSealedFrame).
    private static func describeInner(_ plaintext: Data) -> Obj {
        guard let kindByte = plaintext.first else { return ["result": "unknown_kind", "kind": NSNull()] }
        guard let kind = RelayClient.InnerEnvelopeKind(rawValue: kindByte) else { return ["result": "unknown_kind", "kind": Int(kindByte)] }
        let body = Data(plaintext.dropFirst())
        func malformed() -> Obj { ["result": "malformed", "kind": Int(kindByte)] }
        switch kind {
        case .chat:
            if let s = String(data: body, encoding: .utf8) { return ["result": "chat", "text": s, "utf8": true] }
            return ["result": "chat", "text": "<\(body.count) non-utf8 bytes>", "utf8": false]
        case .ack:
            return body.count == 16 ? ["result": "ack", "id": hex(body)] : malformed()
        case .readReceipt:
            return body.count == 16 ? ["result": "read_receipt", "id": hex(body)] : malformed()
        case .fileChunk:
            return ["result": "file_chunk", "body": hex(body)]
        case .groupChat, .groupKeyDistribution, .groupBootstrap, .groupFileChunk, .groupAction:
            let parsed: (groupId: Data, rest: Data)?
            switch kind {
            case .groupKeyDistribution: parsed = GroupEnvelope.decodeKeyDistribution(body).map { ($0.groupId, $0.skdm) }
            case .groupBootstrap: parsed = GroupEnvelope.decodeBootstrap(body).map { ($0.groupId, $0.bootstrapBytes) }
            case .groupFileChunk: parsed = GroupEnvelope.decodeGroupFileChunk(body).map { ($0.groupId, $0.senderKeyMessage) }
            default: parsed = GroupEnvelope.decodeGroupChat(body).map { ($0.groupId, $0.senderKeyMessage) }
            }
            guard let p = parsed else { return malformed() }
            return ["result": "group", "kind": Int(kindByte), "group_id": hex(p.groupId), "rest": hex(p.rest)]
        case .groupOp:
            return ["result": "group_op", "body": hex(body)]
        case .chainSeedDelivery:
            guard let c = HashChainToken.decodeSeedDelivery(body) else { return malformed() }
            return ["result": "chain_seed", "chain": chainJSON(c)]
        case .chainRefreshRequest:
            return ["result": "chain_refresh_request"]
        case .reply, .edit, .deleteForEveryone, .reaction:
            do {
                let (a, ms) = try MessageActionCodec.decodeStamped(kind: kindByte, body: body)
                return ["result": "action", "action": actionJSON(a), "sent_at_ms": String(ms)]
            } catch {
                return ["result": "bad_action", "kind": Int(kindByte), "error": errorName(error)]
            }
        case .sessionRefresh:
            return ["result": "session_refresh", "empty_body": body.isEmpty]
        case .deviceList:
            return ["result": "device_list", "body": hex(body)]
        case .pqIdentity:
            return body.count == 5371 ? ["result": "pq_identity", "body": hex(body)] : malformed()
        case .pqDeviceList:
            return (!body.isEmpty && body.count <= 16 * 1024) ? ["result": "pq_device_list", "body": hex(body)] : malformed()
        case .sentTranscript:
            guard let t = SentTranscript.decode(body) else { return malformed() }
            return ["result": "sent_transcript", "encoded": hex(t.encode()), "message_id": hex(t.messageId), "sent_at": String(t.sentAtMillis)]
        case .readSync:
            guard let r = ReadSync.decode(body) else { return malformed() }
            return ["result": "read_sync", "encoded": hex(r.encode()), "read_at": String(r.readAtMillis)]
        case .accountSync:
            guard let a = AccountSync.decode(body) else { return malformed() }
            var o = accountSyncJSON(a)
            o["result"] = "account_sync"
            return o
        }
    }

    private static func emojiStrings() -> [(String, String)] {
        var out: [(String, String)] = [
            ("thumbs_up", "\u{1F44D}"), ("thumbs_up_tone", "\u{1F44D}\u{1F3FD}"), ("heart", "\u{2764}"), ("heart_vs16", "\u{2764}\u{FE0F}"),
            ("family_zwj", "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{200D}\u{1F466}"), ("flag_de", "\u{1F1E9}\u{1F1EA}"), ("flag_three_ri", "\u{1F1E9}\u{1F1EA}\u{1F1E9}"),
            ("flag_england", "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}"), ("keycap_1", "1\u{FE0F}\u{20E3}"), ("keycap_1_bare", "1\u{20E3}"),
            ("keycap_hash", "#\u{FE0F}\u{20E3}"), ("keycap_star", "*\u{FE0F}\u{20E3}"), ("digit", "1"), ("hash", "#"), ("star", "*"), ("letter", "a"), ("letter_keycap", "a\u{20E3}"),
            ("two_emoji", "\u{1F44D}\u{1F44D}"), ("emoji_space", "\u{1F44D} "), ("space_emoji", " \u{1F44D}"), ("empty", ""), ("copyright", "\u{00A9}"), ("registered_vs16", "\u{00AE}\u{FE0F}"),
            ("tm", "\u{2122}"), ("zwj_alone", "\u{200D}"), ("vs16_alone", "\u{FE0F}"), ("keycap_alone", "\u{20E3}"), ("tone_alone", "\u{1F3FD}"), ("ri_alone", "\u{1F1E9}"),
            ("tag_alone", "\u{E0067}"), ("rlo_emoji", "\u{202E}\u{1F44D}"), ("lrm_emoji", "\u{200E}\u{1F44D}"), ("nul_emoji", "\u{0000}\u{1F44D}"), ("newline", "\n"),
            ("man_technologist", "\u{1F468}\u{200D}\u{1F4BB}"), ("woman_tone_zwj", "\u{1F469}\u{1F3FB}\u{200D}\u{1F680}"), ("rainbow_flag", "\u{1F3F3}\u{FE0F}\u{200D}\u{1F308}"),
            ("pirate_flag", "\u{1F3F4}\u{200D}\u{2620}\u{FE0F}"), ("couple_kiss", "\u{1F469}\u{200D}\u{2764}\u{FE0F}\u{200D}\u{1F48B}\u{200D}\u{1F468}"), ("fire", "\u{1F525}"), ("party", "\u{1F389}"),
            ("sparkles", "\u{2728}"), ("check", "\u{2705}"), ("x", "\u{274C}"), ("cjk", "\u{4E2D}"), ("arrow", "\u{2192}"), ("arrow_emoji", "\u{27A1}\u{FE0F}"), ("sun", "\u{2600}"),
            ("sun_text_vs15", "\u{2600}\u{FE0E}"), ("hourglass", "\u{231B}"), ("mahjong", "\u{1F004}"), ("new_emoji_1f979", "\u{1F979}"), ("new_emoji_1fae8", "\u{1FAE8}"),
            ("new_emoji_1fac6", "\u{1FAC6}"), ("new_emoji_1fa89", "\u{1FA89}"), ("zwj_chain_25_bytes", String(repeating: "\u{1F44D}\u{200D}", count: 3) + "\u{1F44D}"),
            ("zwj_trailing", "\u{1F44D}\u{200D}"), ("zwj_text", "\u{1F44D}\u{200D}a"),
        ]
        out.append(("family_with_tone_and_two_vs16_35_bytes", "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{200D}\u{1F466}\u{1F3FB}\u{FE0F}\u{FE0F}"))
        return out
    }

    private static func envelopes(_ v: inout [Obj]) {
        let id16 = seq(1, 16), id16b = seq(17, 16), id33 = Data([5]) + seq(20, 32)
        let stamp: UInt64 = 1_800_000_000_123
        // Action encoders and decoders, every limit.
        let long32k = String(repeating: "a", count: MessageActionLimits.maxTextBytes)
        var actions: [(String, MessageAction)] = [
            ("reply", .reply(target: id16, text: "hello")), ("reply_unicode", .reply(target: id16, text: "h\u{00E9}llo \u{1F44D}")),
            ("reply_whitespace_only", .reply(target: id16, text: "   ")), ("reply_newline_only", .reply(target: id16, text: "\n\t")),
            ("reply_32k", .reply(target: id16, text: long32k)), ("reply_over_32k", .reply(target: id16, text: long32k + "a")),
            ("reply_empty", .reply(target: id16, text: "")), ("edit", .edit(target: id16, text: "new")), ("edit_empty", .edit(target: id16, text: "")),
            ("delete", .deleteForEveryone(target: id16)), ("reaction", .reaction(target: id16, emoji: "\u{1F44D}")), ("reaction_remove", .reaction(target: id16, emoji: nil)),
            ("reaction_bad_letter", .reaction(target: id16, emoji: "a")), ("reaction_bad_two", .reaction(target: id16, emoji: "\u{1F44D}\u{1F44D}")),
            ("reaction_family", .reaction(target: id16, emoji: "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{200D}\u{1F466}")),
            ("reaction_empty_string", .reaction(target: id16, emoji: "")),
        ]
        actions.append(("reply_non_bmp_text", .reply(target: id16b, text: String(repeating: "\u{1F600}", count: 5))))
        for (n, a) in actions {
            var out: Any
            do {
                out = ["ok": hex(try MessageActionCodec.encodeInner(a, sentAtMs: stamp)), "group_plaintext": (try? MessageActionCodec.encodeGroupPlaintext(a, sentAtMs: stamp)).map { hex($0) } ?? NSNull()] as Obj
            } catch { out = ["err": errorName(error)] as Obj }
            v.append(vec("action_encode_\(n)", "action_encode", ["action": actionJSON(a), "sent_at_ms": String(stamp)], out))
        }
        // The inner plaintexts to decode: valid ones, then every way a body can be wrong.
        var plaintexts: [(String, Data)] = []
        func add(_ n: String, _ d: Data) { plaintexts.append((n, d)) }
        func k(_ b: UInt8, _ body: Data = Data()) -> Data { Data([b]) + body }
        func be64(_ x: UInt64) -> Data { Data((0..<8).map { UInt8((x >> UInt64(56 - 8 * $0)) & 255) }) }
        add("empty", Data())
        for b in [0x00, 0x03, 0x19, 0x1A, 0x7F, 0x80, 0xFF] as [UInt8] { add("unknown_\(b)", k(b, Data([1, 2, 3]))) }
        add("chat", k(0x01, Data("hello".utf8))); add("chat_empty", k(0x01)); add("chat_unicode", k(0x01, Data("h\u{00E9} \u{1F44D}".utf8)))
        add("chat_invalid_utf8", k(0x01, Data([0xFF, 0xFE, 0x41]))); add("chat_truncated_utf8", k(0x01, Data([0xE2, 0x82]))); add("chat_overlong", k(0x01, Data([0xC0, 0x80])))
        add("chat_surrogate", k(0x01, Data([0xED, 0xA0, 0x80]))); add("chat_bom", k(0x01, Data([0xEF, 0xBB, 0xBF, 0x41]))); add("chat_nul", k(0x01, Data([0x41, 0x00, 0x42])))
        add("chat_bom_only", k(0x01, Data([0xEF, 0xBB, 0xBF])))
        add("ack", k(0x02, id16)); add("ack_short", k(0x02, id16.prefix(15))); add("ack_long", k(0x02, id16 + Data([0]))); add("ack_empty", k(0x02))
        add("read_receipt", k(0x04, id16)); add("read_receipt_short", k(0x04, id16.prefix(15))); add("read_receipt_long", k(0x04, id16 + Data([0])))
        add("file_chunk", k(0x05, seq(0, 40))); add("file_chunk_empty", k(0x05))
        for b in [0x06, 0x07, 0x09, 0x0A, 0x11] as [UInt8] {
            add("group_\(b)", k(b, id16 + seq(0, 20))); add("group_\(b)_exact", k(b, id16)); add("group_\(b)_short", k(b, id16.prefix(15))); add("group_\(b)_empty", k(b))
        }
        add("group_op", k(0x08, seq(0, 30))); add("group_op_empty", k(0x08))
        let chain = HashChainToken.Chain(chainID: id16, seed: seq(100, 32), length: 16_384, root: HashChainToken.applyHash(seq(100, 32), times: 16_384), nextIndex: 1)
        add("chain_seed_bad_root", k(0x0B, HashChainToken.encodeChain(HashChainToken.Chain(chainID: id16, seed: seq(100, 32), length: 16_384, root: seq(50, 32), nextIndex: 1))))
        add("chain_seed", k(0x0B, HashChainToken.encodeChain(chain))); add("chain_seed_next_2", k(0x0B, HashChainToken.encodeChain(HashChainToken.Chain(chainID: id16, seed: seq(100, 32), length: 10, root: seq(50, 32), nextIndex: 2))))
        add("chain_seed_short", k(0x0B, Data(HashChainToken.encodeChain(chain).prefix(87)))); add("chain_seed_empty", k(0x0B))
        add("chain_refresh", k(0x0C)); add("chain_refresh_with_body", k(0x0C, Data([1, 2, 3])))
        add("reply", k(0x0D, id16 + be64(stamp) + Data("hi".utf8))); add("reply_no_text", k(0x0D, id16 + be64(stamp))); add("reply_short_head", k(0x0D, id16 + Data([0, 1, 2])))
        add("reply_ws_text", k(0x0D, id16 + be64(stamp) + Data("  \n".utf8))); add("reply_bad_utf8", k(0x0D, id16 + be64(stamp) + Data([0xFF])))
        add("reply_bom", k(0x0D, id16 + be64(stamp) + Data([0xEF, 0xBB, 0xBF, 0x41]))); add("reply_over", k(0x0D, id16 + be64(stamp) + Data(repeating: 0x61, count: 32 * 1024 + 1)))
        add("reply_max", k(0x0D, id16 + be64(stamp) + Data(repeating: 0x61, count: 32 * 1024))); add("reply_over_bad_utf8", k(0x0D, id16 + be64(stamp) + Data(repeating: 0xFF, count: 32 * 1024 + 1)))
        add("reply_stamp_max", k(0x0D, id16 + be64(UInt64.max) + Data("x".utf8)))
        add("edit", k(0x0E, id16 + be64(stamp) + Data("fixed".utf8))); add("edit_no_text", k(0x0E, id16 + be64(stamp)))
        add("delete", k(0x0F, id16 + be64(stamp))); add("delete_trailing", k(0x0F, id16 + be64(stamp) + Data([0]))); add("delete_short", k(0x0F, id16 + be64(stamp).prefix(7)))
        add("reaction", k(0x10, id16 + be64(stamp) + Data([4]) + Data("\u{1F44D}".utf8))); add("reaction_remove", k(0x10, id16 + be64(stamp) + Data([0])))
        add("reaction_no_len", k(0x10, id16 + be64(stamp))); add("reaction_len_mismatch", k(0x10, id16 + be64(stamp) + Data([5]) + Data("\u{1F44D}".utf8)))
        add("reaction_remove_with_bytes", k(0x10, id16 + be64(stamp) + Data([0, 0x41]))); add("reaction_len_33", k(0x10, id16 + be64(stamp) + Data([33]) + Data(repeating: 0xF0, count: 33)))
        add("reaction_bom_emoji", k(0x10, id16 + be64(stamp) + Data([7, 0xEF, 0xBB, 0xBF]) + Data("\u{1F44D}".utf8)))
        add("reaction_letter", k(0x10, id16 + be64(stamp) + Data([1, 0x61]))); add("reaction_bad_utf8", k(0x10, id16 + be64(stamp) + Data([2, 0xFF, 0xFE])))
        add("reaction_two", k(0x10, id16 + be64(stamp) + Data([8]) + Data("\u{1F44D}\u{1F44D}".utf8))); add("reaction_digit_keycap", k(0x10, id16 + be64(stamp) + Data([7]) + Data("1\u{FE0F}\u{20E3}".utf8)))
        add("session_refresh", k(0x12)); add("session_refresh_body", k(0x12, Data([1])))
        add("device_list", k(0x13, seq(0, 50))); add("device_list_empty", k(0x13))
        add("pq_identity", k(0x17, seq(0, 5371))); add("pq_identity_short", k(0x17, seq(0, 5370))); add("pq_identity_long", k(0x17, seq(0, 5372))); add("pq_identity_empty", k(0x17))
        add("pq_device_list", k(0x18, seq(0, 8900))); add("pq_device_list_max", k(0x18, seq(0, 16 * 1024))); add("pq_device_list_long", k(0x18, seq(0, 16 * 1024 + 1))); add("pq_device_list_empty", k(0x18))
        let transcriptInner = Data([0x01]) + Data("hi".utf8)
        func transcript(recipient: Data, inner: Data, id: Data = id16) -> Data { id + be64(stamp) + Data([UInt8(recipient.count >> 8), UInt8(recipient.count & 255)]) + recipient + inner }
        add("transcript_peer", k(0x14, transcript(recipient: id33, inner: transcriptInner))); add("transcript_group", k(0x14, transcript(recipient: id16b, inner: transcriptInner)))
        for kb in [0x02, 0x04, 0x06, 0x08, 0x0B, 0x0C, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x05, 0x0D, 0x0E, 0x0F, 0x10, 0x00, 0x17, 0x18] as [UInt8] {
            add("transcript_kind_\(kb)", k(0x14, transcript(recipient: id33, inner: Data([kb, 1, 2]))))
        }
        add("transcript_recipient_32", k(0x14, transcript(recipient: Data(repeating: 1, count: 32), inner: transcriptInner)))
        add("transcript_recipient_34", k(0x14, transcript(recipient: Data(repeating: 1, count: 34), inner: transcriptInner)))
        add("transcript_no_inner", k(0x14, transcript(recipient: id33, inner: Data()))); add("transcript_no_inner_group", k(0x14, transcript(recipient: id16b, inner: Data())))
        add("transcript_short_head", k(0x14, seq(0, 30)))
        func readSync(scope: Data, upTo: Data = id16, at: UInt64 = 5) -> Data { Data([UInt8(scope.count >> 8), UInt8(scope.count & 255)]) + scope + upTo + be64(at) }
        add("read_sync_peer", k(0x15, readSync(scope: id33))); add("read_sync_group", k(0x15, readSync(scope: id16b))); add("read_sync_scope_20", k(0x15, readSync(scope: Data(repeating: 1, count: 20))))
        add("read_sync_trailing", k(0x15, readSync(scope: id33) + Data([0]))); add("read_sync_short", k(0x15, Data(readSync(scope: id33).dropLast()))); add("read_sync_empty", k(0x15))
        add("read_sync_one_byte", k(0x15, Data([0])))
        // Account sync: every type valid, then the strict rules.
        let reference = seq(40, 16)
        let state = AccountSync.ContactState(identity: id33, verifiedAtMillis: 5, mutedAtMillis: 0, ttlSeconds: 86_400, receiptsMode: 2, name: "Alice \u{1F44D}")
        let syncs: [(String, AccountSync.Change)] = [
            ("chat_cleared_peer", .chatCleared(scope: id33)), ("chat_cleared_group", .chatCleared(scope: id16b)), ("message_removed", .messageRemoved(scope: id33, reference: reference)),
            ("block", .blockChanged(identity: id33, blocked: true)), ("unblock", .blockChanged(identity: id33, blocked: false)),
            ("contact_added", .contactAdded(identity: id33, source: 2, addedAtMillis: 77, name: "Bob", deviceList: seq(0, 30))), ("contact_added_empty", .contactAdded(identity: id33, source: 0, addedAtMillis: 0, name: "", deviceList: Data())),
            ("contact_added_bom_name", .contactAdded(identity: id33, source: 1, addedAtMillis: 5, name: "\u{FEFF}ab", deviceList: Data())),
            ("contact_changed", .contactChanged(state)), ("contact_removed", .contactRemoved(identity: id33)),
            ("group_accepted", .groupDecision(groupId: id16b, decision: .accepted)), ("group_declined", .groupDecision(groupId: id16b, decision: .declined)), ("group_left", .groupDecision(groupId: id16b, decision: .left)),
            ("settings", .settings([(key: 1, value: 1)])), ("settings_off", .settings([(key: 1, value: 0)])),
        ]
        for (n, c) in syncs {
            let a = AccountSync(stampMillis: stamp, change: c)
            let enc = a.encode()
            add("account_sync_\(n)", k(0x16, enc))
            add("account_sync_\(n)_trailing", k(0x16, enc + Data([0]))); add("account_sync_\(n)_truncated", k(0x16, Data(enc.dropLast())))
        }
        let baseSync = AccountSync(stampMillis: stamp, change: .blockChanged(identity: id33, blocked: true)).encode()
        func mutate(_ at: Int, _ value: UInt8) -> Data { var d = baseSync; d[at] = value; return d }
        add("account_sync_version_2", k(0x16, mutate(0, 2))); add("account_sync_version_0", k(0x16, mutate(0, 0)))
        add("account_sync_type_0", k(0x16, mutate(1, 0))); add("account_sync_type_9", k(0x16, mutate(1, 9)))
        add("account_sync_block_flag_2", k(0x16, mutate(baseSync.count - 1, 2)))
        let contactAdded = AccountSync(stampMillis: stamp, change: .contactAdded(identity: id33, source: 1, addedAtMillis: 1, name: "n", deviceList: Data())).encode()
        var badSource = contactAdded; badSource[10 + 33] = 3
        add("account_sync_source_3", k(0x16, badSource))
        let longName = AccountSync(stampMillis: stamp, change: .contactAdded(identity: id33, source: 1, addedAtMillis: 1, name: String(repeating: "a", count: AccountSync.maximumNameBytes), deviceList: Data())).encode()
        add("account_sync_name_512", k(0x16, longName))
        let overName = AccountSync(stampMillis: stamp, change: .contactAdded(identity: id33, source: 1, addedAtMillis: 1, name: String(repeating: "a", count: AccountSync.maximumNameBytes + 1), deviceList: Data())).encode()
        add("account_sync_name_513", k(0x16, overName))
        let bigList = AccountSync(stampMillis: stamp, change: .contactAdded(identity: id33, source: 1, addedAtMillis: 1, name: "n", deviceList: Data(repeating: 1, count: AccountSync.maximumListBytes))).encode()
        add("account_sync_list_512", k(0x16, bigList))
        let overList = AccountSync(stampMillis: stamp, change: .contactAdded(identity: id33, source: 1, addedAtMillis: 1, name: "n", deviceList: Data(repeating: 1, count: AccountSync.maximumListBytes + 1))).encode()
        add("account_sync_list_513", k(0x16, overList))
        var badUtf8Name = AccountSync(stampMillis: stamp, change: .contactAdded(identity: id33, source: 1, addedAtMillis: 1, name: "ab", deviceList: Data())).encode()
        badUtf8Name[10 + 33 + 1 + 8 + 2] = 0xFF
        add("account_sync_name_invalid_utf8", k(0x16, badUtf8Name))
        let settingsBytes: [(String, [UInt8])] = [
            ("none", [0]), ("one_ok", [1, 1, 1]), ("unknown_key", [1, 2, 0]), ("value_2", [1, 1, 2]), ("duplicate", [2, 1, 0, 1, 1]), ("nine", [9] + Array(repeating: UInt8(1), count: 18)),
            ("eight_dups", [8] + Array([1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0])), ("count_without_pairs", [3, 1, 1]),
        ]
        for (n, tail) in settingsBytes { add("account_sync_settings_\(n)", k(0x16, Data([1, 0x08]) + be64(stamp) + Data(tail))) }
        let contactChanged = AccountSync(stampMillis: stamp, change: .contactChanged(state)).encode()
        var badMode = contactChanged; badMode[10 + 33 + 8 + 8 + 4] = 3
        add("account_sync_receipts_mode_3", k(0x16, badMode))
        var scope20 = Data([1, 0x01]) + be64(stamp) + Data([0, 20]) + Data(repeating: 1, count: 20)
        add("account_sync_scope_20", k(0x16, scope20))
        scope20 = Data([1, 0x01]) + be64(stamp) + Data([0, 34]) + Data(repeating: 1, count: 34)
        add("account_sync_scope_34", k(0x16, scope20))
        var decision0 = AccountSync(stampMillis: stamp, change: .groupDecision(groupId: id16b, decision: .left)).encode(); decision0[decision0.count - 1] = 0
        add("account_sync_decision_0", k(0x16, decision0))
        var decision4 = decision0; decision4[decision4.count - 1] = 4
        add("account_sync_decision_4", k(0x16, decision4))
        for (n, p) in plaintexts { v.append(vec("inner_\(n)", "inner_decode", ["plaintext": hex(p)], describeInner(p))) }
        // Group plaintext, group reference id.
        let gcases: [(String, MessageAction)] = [("reply", .reply(target: id16, text: "g")), ("edit", .edit(target: id16, text: "g")), ("delete", .deleteForEveryone(target: id16)), ("reaction", .reaction(target: id16, emoji: "\u{1F525}"))]
        for (n, a) in gcases {
            let enc = try! MessageActionCodec.encodeGroupPlaintext(a, sentAtMs: stamp)
            for (cn, bytes) in [("good", enc), ("trailing", enc + Data([0])), ("truncated", Data(enc.dropLast()))] as [(String, Data)] {
                var out: Any
                do {
                    let (act, ms) = try MessageActionCodec.decodeGroupPlaintextStamped(bytes)
                    out = ["ok": ["action": actionJSON(act), "sent_at_ms": String(ms)] as Obj] as Obj
                } catch { out = ["err": errorName(error)] as Obj }
                v.append(vec("group_plaintext_\(n)_\(cn)", "group_plaintext_decode", ["plaintext": hex(bytes)], out))
            }
        }
        for (n, bytes) in [("empty", Data()), ("one", Data([1])), ("version_2", Data([2, 1]) + id16 + be64(1)), ("action_0", Data([1, 0]) + id16 + be64(1)), ("action_5", Data([1, 5]) + id16 + be64(1)), ("action_255", Data([1, 255]))] as [(String, Data)] {
            var out: Any
            do {
                let (act, ms) = try MessageActionCodec.decodeGroupPlaintextStamped(bytes)
                out = ["ok": ["action": actionJSON(act), "sent_at_ms": String(ms)] as Obj] as Obj
            } catch { out = ["err": errorName(error)] as Obj }
            v.append(vec("group_plaintext_\(n)", "group_plaintext_decode", ["plaintext": hex(bytes)], out))
        }
        v.append(vec("group_ref", "group_ref", ["group_id": hex(id16), "sender": hex(id33), "skm": hex(seq(0, 60))],
                     hex(MessageActionCodec.groupReferenceId(groupId: id16, senderIdentity: id33, senderKeyMessage: seq(0, 60)))))
        v.append(vec("group_ref_empty_skm", "group_ref", ["group_id": hex(id16), "sender": hex(id33), "skm": ""],
                     hex(MessageActionCodec.groupReferenceId(groupId: id16, senderIdentity: id33, senderKeyMessage: Data()))))
        // Emoji validity (also covers Swift's grapheme counting against unicode-segmentation).
        for (n, s) in emojiStrings() {
            v.append(vec("emoji_\(n)", "emoji_valid", ["utf8": hex(Data(s.utf8))], MessageActionCodec.isValidReactionEmoji(s)))
        }
        // Device receive rules.
        for (n, sentAt, nowMs) in [("now", UInt64(1_800_000_000_000), Int64(1_800_000_000_000)), ("day_ahead", UInt64(1_800_086_400_000), 1_800_000_000_000), ("day_ahead_plus1", UInt64(1_800_086_400_001), 1_800_000_000_000),
                                    ("eight_days", UInt64(1_800_000_000_000 - 8 * 86_400_000), 1_800_000_000_000), ("eight_days_minus1", UInt64(1_800_000_000_000 - 8 * 86_400_000 - 1), 1_800_000_000_000),
                                    ("max", UInt64.max, 1_800_000_000_000), ("zero", 0, 1_800_000_000_000)] as [(String, UInt64, Int64)] {
            v.append(vec("transcript_plausible_\(n)", "transcript_plausible", ["sent_at": String(sentAt), "now_ms": String(nowMs)],
                         DeviceReceiveRules.isPlausible(sentAtMillis: sentAt, now: Date(timeIntervalSince1970: TimeInterval(nowMs) / 1000))))
        }
        let own = id33, other = Data([5]) + seq(80, 32)
        for (n, sender, dev, ownDev, devs) in [("sibling", own, UInt8(2), UInt8(1), [UInt8(1), 2]), ("same_device", own, 1, 1, [1, 2]), ("not_listed", own, 3, 1, [1, 2]), ("contact", other, 2, 1, [1, 2])] as [(String, Data, UInt8, UInt8, [UInt8])] {
            v.append(vec("own_sibling_\(n)", "own_sibling", ["sender": hex(sender), "sender_device": Int(dev), "own": hex(own), "own_device": Int(ownDev), "own_devices": devs.map { Int($0) }],
                         DeviceReceiveRules.isOwnSibling(sender: sender, senderDevice: dev, ownIdentity: own, ownDevice: ownDev, ownDevices: devs)))
        }
        // The table of emoji scalars the Rust validator uses.
        v.append(vec("emoji_table", "emoji_table", [:], emojiRanges().map { [$0.0, $0.1] }))
    }

    static func emojiRanges() -> [(Int, Int)] {
        var ranges: [(Int, Int)] = []
        var start: Int? = nil
        var prev = 0
        for value in 0...0x10FFFF {
            guard let u = Unicode.Scalar(UInt32(value)) else {
                if let s = start { ranges.append((s, prev)); start = nil }
                continue
            }
            if u.properties.isEmoji {
                if start == nil { start = value }
                prev = value
            } else if let s = start {
                ranges.append((s, prev)); start = nil
            }
        }
        if let s = start { ranges.append((s, prev)) }
        return ranges
    }

    // MARK: session refresh

    private static func refresh(_ v: inout [Obj]) {
        let now = 1_000_000.0
        let attemptSets: [(String, [Double])] = [
            ("none", []), ("one_old", [now - 3_600]), ("one_9min", [now - 540]), ("one_10min", [now - 600]), ("one_10min_minus_1", [now - 599]), ("two_spaced", [now - 7_200, now - 3_600]),
            ("three_in_day", [now - 80_000, now - 40_000, now - 20_000]), ("three_one_expired", [now - 86_401, now - 40_000, now - 20_000]), ("three_edge", [now - 86_399, now - 40_000, now - 20_000]),
            ("three_at_boundary", [now - 86_400, now - 40_000, now - 20_000]), ("future_attempt", [now + 100]), ("four_old", [now - 100_000, now - 99_000, now - 98_000, now - 97_000]),
            ("two_recent_one_soon", [now - 7_200, now - 3_600, now - 30]), ("unordered", [now - 30, now - 7_200, now - 3_600]),
        ]
        for (n, a) in attemptSets {
            let d = SessionRefreshPolicy.decide(previousAttempts: a.map { Date(timeIntervalSince1970: $0) }, now: Date(timeIntervalSince1970: now))
            let name = d == .allow ? "allow" : (d == .tooSoon ? "too_soon" : "daily_limit")
            v.append(vec("refresh_decide_\(n)", "refresh_decide", ["attempts": a.map { Int($0) }, "now": Int(now)], name))
        }
        let rowSets: [(String, [Double])] = [("none", []), ("recent", [now - 30]), ("just_inside", [now - 599]), ("exact", [now - 600]), ("old", [now - 5_000]), ("two", [now - 5_000, now - 30])]
        for (n, r) in rowSets {
            v.append(vec("refresh_row_\(n)", "refresh_row", ["rows": r.map { Int($0) }, "now": Int(now)],
                         SessionRefreshPolicy.mayShowIncomingRow(previousRows: r.map { Date(timeIntervalSince1970: $0) }, now: Date(timeIntervalSince1970: now))))
        }
        for (empty, prekey) in [(true, true), (true, false), (false, true), (false, false)] {
            let o = SessionRefreshReceiver.outcome(payload: empty ? Data() : Data([1]), wasPrekey: prekey)
            v.append(vec("refresh_receiver_\(empty)_\(prekey)", "refresh_receiver", ["empty_body": empty, "was_prekey": prekey], o == .sessionRenewed ? "session_renewed" : "ignored"))
        }
        // The used bundle guard: ops in order, the answers of `wasUsed`.
        let bundles = (0..<12).map { seq($0 * 3, 40 + $0) }
        let peerA = seq(1, 33), peerB = seq(2, 33)
        var ops: [Obj] = []
        for i in 0..<10 { ops.append(["op": "mark", "peer": hex(peerA), "bundle": hex(bundles[i])]) }
        ops.append(["op": "mark", "peer": hex(peerA), "bundle": hex(bundles[9])])
        ops.append(["op": "mark", "peer": hex(peerB), "bundle": hex(bundles[0])])
        for i in 0..<12 { ops.append(["op": "used", "peer": hex(peerA), "bundle": hex(bundles[i])]) }
        ops.append(["op": "used", "peer": hex(peerB), "bundle": hex(bundles[0])]); ops.append(["op": "used", "peer": hex(peerB), "bundle": hex(bundles[1])])
        let suite = "pizzini.vectors.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let guardObj = BundleReplayGuard(defaults: defaults)
        var results: [Bool] = []
        for o in ops {
            let peer = unhex(o["peer"] as! String), bundle = unhex(o["bundle"] as! String)
            if (o["op"] as! String) == "mark" { guardObj.markUsed(bundle, peer: peer) } else { results.append(guardObj.wasUsed(bundle, peer: peer)) }
        }
        v.append(vec("bundle_guard_sequence", "bundle_guard", ["ops": ops], results))
    }

    // MARK: outbox

    private static func entryJSON(id: UInt8, recipient: UInt8 = 9, sentAt: Int, ttl: Int = 3_600, retries: Int = 0, delivered: Int? = nil, failed: Int? = nil, relayed: Int? = nil,
                                  attachment: UInt8? = nil, chunkIndex: Int? = nil, chunkCount: Int? = nil, group: UInt8? = nil, readAt: Int? = nil, token: Bool = true, companions: Bool = false) -> Obj {
        var o: Obj = [
            "id": hex(Data(repeating: id, count: 16)), "recipient": hex(Data(repeating: recipient, count: 33)), "sealed": hex(seq(Int(id), 20)),
            "token": token ? hex(Data(repeating: 7, count: 52)) : "", "ttl": ttl, "sent_at": sentAt, "retries": retries,
            "delivered_at": delivered as Any? ?? NSNull(), "failed_at": failed as Any? ?? NSNull(), "relayed_at": relayed as Any? ?? NSNull(),
            "attachment_id": attachment.map { hex(Data(repeating: $0, count: 16)) } as Any? ?? NSNull(), "chunk_index": chunkIndex as Any? ?? NSNull(), "chunk_count": chunkCount as Any? ?? NSNull(),
            "group_message_id": group.map { hex(Data(repeating: $0, count: 16)) } as Any? ?? NSNull(), "read_at": readAt as Any? ?? NSNull(), "recipient_device": NSNull(),
        ]
        o["companions"] = companions ? [["device": 2, "sealed": hex(seq(1, 5)), "token": hex(Data(repeating: 3, count: 52))] as Obj, ["device": 3, "sealed": hex(seq(2, 7)), "token": hex(Data(repeating: 4, count: 52))] as Obj] as Any : NSNull()
        return o
    }

    private static func entry(_ o: Obj) -> OutboxEntry {
        var comps: [OutboxCompanion]? = nil
        if let l = o["companions"] as? [Obj] {
            comps = l.map { OutboxCompanion(device: UInt8($0["device"] as! Int), sealedCiphertext: unhex($0["sealed"] as! String), token: unhex($0["token"] as! String)) }
        }
        return OutboxEntry(
            messageId: unhex(o["id"] as! String), recipientPeerId: unhex(o["recipient"] as! String), sealedCiphertext: unhex(o["sealed"] as! String), token: unhex(o["token"] as! String),
            ttl: TimeInterval(o["ttl"] as! Int), sentAt: date(o["sent_at"])!, retries: o["retries"] as! Int, deliveredAt: date(o["delivered_at"]), failedAt: date(o["failed_at"]), relayedAt: date(o["relayed_at"]),
            attachmentId: (o["attachment_id"] as? String).map { unhex($0) }, chunkIndex: (o["chunk_index"] as? Int).map { UInt32($0) }, chunkCount: (o["chunk_count"] as? Int).map { UInt32($0) },
            groupMessageId: (o["group_message_id"] as? String).map { unhex($0) }, readAt: date(o["read_at"]), recipientDevice: nil, companions: comps,
        )
    }

    private static func rowName(_ s: ChatRowStatus) -> String {
        switch s {
        case .pending(let r): return "pending:\(r)"
        case .sending: return "sending"
        case .delivered: return "delivered"
        case .read: return "read"
        case .expired: return "expired"
        case .failed: return "failed"
        }
    }

    private static func statusName(_ s: OutboxEntry.Status?) -> Any {
        guard let s else { return NSNull() }
        switch s {
        case .pending: return "pending"
        case .relayed: return "relayed"
        case .delivered: return "delivered"
        case .failed: return "failed"
        }
    }

    private static func entryState(_ e: OutboxEntry, now: Date) -> Obj {
        [
            "status": statusName(e.status), "should_retry": e.shouldRetry(now: now), "has_expired": e.hasExpired(now: now),
            "row_unread": rowName(rowStatus(inputs: ChatRowStatusInputs.from(entry: e, now: now, peerHasRead: false))),
            "row_read": rowName(rowStatus(inputs: ChatRowStatusInputs.from(entry: e, now: now, peerHasRead: true))),
            "retries": e.retries, "relayed_at": secs(e.relayedAt), "token": hex(e.token),
            "companion_tokens": (e.companions ?? []).map { hex($0.token) },
        ]
    }

    private static func outbox(_ v: inout [Obj]) {
        // One entry through its whole life: pending, retried, relayed, delivered, failed, expired.
        let elapsed = [0, 1, 29, 30, 31, 59, 60, 61, 89, 90, 119, 120, 121, 179, 181, 599, 601, 3_599, 3_600, 3_601, 86_400]
        let phases: [(String, Int, Int?, Int?, Int?)] = [("fresh", 0, nil, nil, nil), ("r1", 1, nil, nil, nil), ("r3", 3, nil, nil, nil), ("r9", 9, nil, nil, nil), ("r10", 10, nil, nil, nil),
                                                         ("relayed", 0, 5, nil, nil), ("delivered", 0, nil, 40, nil), ("failed", 2, nil, nil, 50), ("delivered_failed", 0, 5, 40, 50)]
        for (pn, retries, relayed, delivered, failed) in phases {
            for e in elapsed {
                let sent = 1_000_000
                let o = entryJSON(id: 1, sentAt: sent, retries: retries, delivered: delivered.map { sent + $0 }, failed: failed.map { sent + $0 }, relayed: relayed.map { sent + $0 }, companions: true)
                v.append(vec("entry_\(pn)_\(e)s", "outbox_entry", ["entry": o, "now": sent + e], entryState(entry(o), now: Date(timeIntervalSince1970: TimeInterval(sent + e)))))
            }
        }
        // ttl corner cases.
        for (n, ttl, el) in [("ttl0_now", 0, 0), ("ttl0_1", 0, 1), ("ttl60_60", 60, 60), ("ttl60_61", 60, 61), ("ttl7d", 604_800, 604_801)] as [(String, Int, Int)] {
            let o = entryJSON(id: 1, sentAt: 1_000_000, ttl: ttl)
            v.append(vec("entry_\(n)", "outbox_entry", ["entry": o, "now": 1_000_000 + el], entryState(entry(o), now: Date(timeIntervalSince1970: TimeInterval(1_000_000 + el)))))
        }
        // The row status table, every input.
        let outboxTiers: [(String, ChatRowStatusInputs.Outbox, Obj)] = [
            ("pending_0", .pending(pendingFor: 0, retriesExhausted: false), ["kind": "pending", "pending_for": 0, "exhausted": false]),
            ("pending_59", .pending(pendingFor: 59, retriesExhausted: false), ["kind": "pending", "pending_for": 59, "exhausted": false]),
            ("pending_60", .pending(pendingFor: 60, retriesExhausted: false), ["kind": "pending", "pending_for": 60, "exhausted": false]),
            ("pending_600", .pending(pendingFor: 600, retriesExhausted: false), ["kind": "pending", "pending_for": 600, "exhausted": false]),
            ("pending_exhausted", .pending(pendingFor: 5, retriesExhausted: true), ["kind": "pending", "pending_for": 5, "exhausted": true]),
            ("relayed", .relayed, ["kind": "relayed"]), ("delivered", .delivered, ["kind": "delivered"]), ("failed", .failed, ["kind": "failed"]),
        ]
        for (n, tier, json) in outboxTiers {
            for ack in [ChatRowStatusInputs.Ack.unread, .read] {
                for ttl in [ChatRowStatusInputs.Ttl.active, .expired] {
                    let name = "\(n)_\(ack == .read ? "read" : "unread")_\(ttl == .expired ? "expired" : "active")"
                    v.append(vec("row_\(name)", "row_status", ["outbox": json, "ack": ack == .read ? "read" : "unread", "ttl": ttl == .expired ? "expired" : "active"],
                                 rowName(rowStatus(inputs: ChatRowStatusInputs(outbox: tier, ack: ack, ttl: ttl)))))
                }
            }
        }
        for (a, t) in [(0, 0), (0, 5), (3, 5), (5, 5), (7, 5), (-1, 5), (2, -3), (0, -1)] {
            v.append(vec("progress_\(a)_of_\(t)", "attachment_progress", ["acked": a, "total": t], attachmentProgressPercent(chunksAcked: a, totalChunks: t)))
        }
        // The `recordRetry` rule added with this vector set.
        for (n, relayedAt, reached) in [("not_relayed_reached", nil, true), ("not_relayed_missed", nil, false), ("relayed_before", 77, true), ("relayed_before_missed", 77, false)] as [(String, Int?, Bool)] {
            let o = entryJSON(id: 1, sentAt: 1_000_000, retries: 2, relayed: relayedAt, companions: true)
            var e = entry(o)
            e.recordRetry(reachedRelay: reached, now: Date(timeIntervalSince1970: 1_000_900))
            v.append(vec("record_retry_\(n)", "record_retry", ["entry": o, "reached_relay": reached, "now": 1_000_900], entryState(e, now: Date(timeIntervalSince1970: 1_001_900))))
        }
        // A store: ordering, expiry-free rollups, groups, attachments, read receipts.
        var entries: [Obj] = []
        entries.append(entryJSON(id: 1, sentAt: 1_000_300))
        entries.append(entryJSON(id: 2, sentAt: 1_000_100))
        entries.append(entryJSON(id: 3, sentAt: 1_000_200, retries: 1))
        entries.append(entryJSON(id: 4, sentAt: 1_000_050, relayed: 1_000_060))
        entries.append(entryJSON(id: 5, sentAt: 1_000_010, delivered: 1_000_090))
        entries.append(entryJSON(id: 6, sentAt: 999_000, retries: 10))
        entries.append(entryJSON(id: 7, sentAt: 1_000_101))
        for i in 0..<4 { entries.append(entryJSON(id: UInt8(20 + i), sentAt: 1_000_000 + i, attachment: 0xA1, chunkIndex: i, chunkCount: 6)) }
        entries.append(entryJSON(id: 30, sentAt: 1_000_011, relayed: 1_000_001, attachment: 0xA2, chunkIndex: 0, chunkCount: 2))
        entries.append(entryJSON(id: 31, sentAt: 1_000_012, delivered: 1_000_002, attachment: 0xA2, chunkIndex: 1, chunkCount: 2))
        entries.append(entryJSON(id: 32, sentAt: 1_000_013, delivered: 1_000_002, attachment: 0xA3, chunkIndex: 0, chunkCount: 1))
        entries.append(entryJSON(id: 33, sentAt: 1_000_014, failed: 1_000_020, attachment: 0xA4, chunkIndex: 0, chunkCount: 2))
        entries.append(entryJSON(id: 34, sentAt: 1_000_015, attachment: 0xA4, chunkIndex: 1, chunkCount: 2))
        entries.append(entryJSON(id: 35, sentAt: 1_000_016, delivered: 1_000_004, attachment: 0xA5))
        for (i, r) in [(40, 1_000_500), (41, 1_000_501)] as [(Int, Int?)] { entries.append(entryJSON(id: UInt8(i), recipient: UInt8(i), sentAt: 1_000_000, delivered: 1_000_010, group: 0xB1, readAt: r)) }
        entries.append(entryJSON(id: 42, recipient: 42, sentAt: 1_000_000, delivered: 1_000_010, group: 0xB2, readAt: 1_000_500))
        entries.append(entryJSON(id: 43, recipient: 43, sentAt: 1_000_000, relayed: 1_000_011, group: 0xB3))
        entries.append(entryJSON(id: 44, recipient: 44, sentAt: 1_000_000, delivered: 1_000_012, group: 0xB3, readAt: 1_000_500))
        let nowTs = 1_000_400
        var store = OutboxStore()
        for e in entries { let en = entry(e); store.entries[en.messageId] = en }
        let now = Date(timeIntervalSince1970: TimeInterval(nowTs))
        func ids(_ list: [OutboxEntry]) -> [String] { list.map { hex($0.messageId) } }
        let aids = [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xAF].map { hex(Data(repeating: UInt8($0), count: 16)) }
        let gids = [0xB1, 0xB2, 0xB3, 0xBF].map { hex(Data(repeating: UInt8($0), count: 16)) }
        var attach: [Obj] = []
        for a in aids {
            let aid = unhex(a)
            let c = store.attachmentChunkCounts(forId: aid)
            let inputs = store.attachmentInputs(forId: aid, now: now, peerHasRead: false)
            let inputsRead = store.attachmentInputs(forId: aid, now: now, peerHasRead: true)
            attach.append(["id": a, "counts": [c.total, c.pending, c.relayed, c.delivered, c.failed], "status": statusName(store.attachmentStatus(forId: aid)),
                           "row": inputs.map { rowName(rowStatus(inputs: $0)) } as Any? ?? NSNull(), "row_read": inputsRead.map { rowName(rowStatus(inputs: $0)) } as Any? ?? NSNull()])
        }
        var groups: [Obj] = []
        for g in gids {
            let gid = unhex(g)
            groups.append(["id": g, "status": statusName(store.groupMessageStatus(forId: gid)), "read_by_all": store.groupMessageReadByAll(forId: gid)])
        }
        let ownRows: [(Data, Int)] = [(Data(repeating: 1, count: 16), 1_000_350), (Data(repeating: 2, count: 16), 1_000_150), (Data(repeating: 1, count: 16), 1_000_360)]
        let log = ownRows.map { PersistedMessage(side: .me, text: "x", kind: .whisper, bytes: 1, timestamp: Date(timeIntervalSince1970: TimeInterval($0.1)), messageId: $0.0) }
        var cutoffs: [Obj] = []
        for target in [UInt8(1), 2, 3, 99] {
            let c = OutboxStore.readReceiptCutoff(highest: Data(repeating: target, count: 16), log: log, outbox: store)
            cutoffs.append(["id": hex(Data(repeating: target, count: 16)), "cutoff": secs(c)])
        }
        v.append(vec("outbox_store", "outbox_store",
                     ["entries": entries, "now": nowTs, "attachments": aids, "groups": gids, "own_rows": ownRows.map { ["id": hex($0.0), "ts": $0.1] as Obj }, "cutoff_ids": [1, 2, 3, 99]],
                     ["retryable": ids(store.retryableEntries(now: now)), "by_newest_sent_at": store.byNewest.map { Int($0.sentAt.timeIntervalSince1970) },
                      "attachments": attach, "groups": groups, "cutoffs": cutoffs] as Obj))
        // Companions codec.
        let comps = [OutboxCompanion(device: 2, sealedCiphertext: seq(1, 5), token: Data(repeating: 3, count: 52)), OutboxCompanion(device: 3, sealedCiphertext: Data(), token: Data())]
        var compWires: [(String, Data?)] = [("two", OutboxCompanion.encodeList(comps)), ("nil", nil), ("empty_list", OutboxCompanion.encodeList([])), ("none_marker", OutboxCompanion.encodeList(nil))]
        let good = OutboxCompanion.encodeList(comps)!
        compWires += [("zero_count", Data([0])), ("count_5", Data([5]) + Data(good.dropFirst())), ("truncated", Data(good.dropLast())), ("trailing", good + Data([0])), ("count_only", Data([1])),
                      ("bad_sealed_len", Data([1, 2, 0xFF, 0xFF, 0xFF, 0xFF])), ("one_byte_dev", Data([1, 2, 0, 0, 0, 0, 0, 0])), ("four", OutboxCompanion.encodeList((0..<4).map { OutboxCompanion(device: UInt8($0 + 2), sealedCiphertext: Data([UInt8($0)]), token: Data([9])) }))]
        for (n, w) in compWires {
            let enc = w.map { hex($0) } as Any? ?? NSNull()
            let dec = OutboxCompanion.decodeList(w)
            v.append(vec("companions_\(n)", "companions", ["wire": enc],
                         dec.map { $0.map { ["device": Int($0.device), "sealed": hex($0.sealedCiphertext), "token": hex($0.token)] as Obj } } as Any? ?? NSNull()))
        }
        for (n, list) in [("two", comps)] as [(String, [OutboxCompanion])] {
            v.append(vec("companions_encode_\(n)", "companions_encode", ["list": list.map { ["device": Int($0.device), "sealed": hex($0.sealedCiphertext), "token": hex($0.token)] as Obj }], hexOrNull(OutboxCompanion.encodeList(list))))
        }
        v.append(vec("ack_scope_same", "ack_scope", ["recipient": hex(seq(1, 33)), "sender": hex(seq(1, 33))], ChatStore.ackMayMarkEntry(entryRecipient: seq(1, 33), ackSender: seq(1, 33))))
        v.append(vec("ack_scope_other", "ack_scope", ["recipient": hex(seq(1, 33)), "sender": hex(seq(2, 33))], ChatStore.ackMayMarkEntry(entryRecipient: seq(1, 33), ackSender: seq(2, 33))))
    }

    // MARK: ledger

    private static func ledgerState(_ l: MessageActionLedger) -> Obj {
        let t = l.tombstones.map { ["scope": hex($0.scope), "ref": hex($0.ref), "author": hex($0.author), "expires": Int($0.expiresAt.timeIntervalSince1970)] as Obj }
            .sorted { "\($0["scope"]!)\($0["ref"]!)\($0["author"]!)" < "\($1["scope"]!)\($1["ref"]!)\($1["author"]!)" }
        let p = l.pending.map { ["scope": hex($0.scope), "target": hex($0.target), "author": hex($0.author), "kind": $0.kind.rawValue, "text": $0.text as Any? ?? NSNull(),
                                 "sent_at": Int($0.sentAt.timeIntervalSince1970), "expires": Int($0.expiresAt.timeIntervalSince1970)] as Obj }
            .sorted { "\($0["scope"]!)\($0["target"]!)\($0["author"]!)\($0["kind"]!)" < "\($1["scope"]!)\($1["target"]!)\($1["author"]!)\($1["kind"]!)" }
        return ["tombstones": t, "pending": p]
    }

    private static func ledgerRun(_ ops: [Obj]) -> Obj {
        var l = MessageActionLedger()
        var results: [Any] = []
        for o in ops {
            let scope = unhex(o["scope"] as! String)
            let now = Date(timeIntervalSince1970: TimeInterval(o["now"] as! Int))
            switch o["op"] as! String {
            case "add_tombstones":
                l.addTombstones(scope: scope, refs: (o["refs"] as! [String]).map { unhex($0) }, author: unhex(o["author"] as! String), now: now, queueTTL: TimeInterval(o["queue_ttl"] as! Int))
                results.append(NSNull())
            case "is_tombstoned":
                results.append(l.isTombstoned(scope: scope, refs: (o["refs"] as! [String]).map { unhex($0) }, author: unhex(o["author"] as! String), now: now))
            case "add_pending":
                results.append(l.addPending(scope: scope, target: unhex(o["target"] as! String), author: unhex(o["author"] as! String), kind: (o["kind"] as! Int) == 1 ? .edit : .delete,
                                            text: o["text"] as? String, sentAt: Date(timeIntervalSince1970: TimeInterval(o["sent_at"] as! Int)), now: now, queueTTL: TimeInterval(o["queue_ttl"] as! Int)))
            case "take_pending":
                let taken = l.takePending(scope: scope, author: unhex(o["author"] as! String), references: (o["refs"] as! [String]).map { unhex($0) }, now: now)
                results.append(taken.map { ["target": hex($0.target), "kind": $0.kind.rawValue, "text": $0.text as Any? ?? NSNull(), "sent_at": Int($0.sentAt.timeIntervalSince1970)] as Obj })
            case "prune":
                results.append(l.prune(now: now))
            case "remove_scope":
                l.removeScope(scope); results.append(NSNull())
            default: fatalError("op")
            }
        }
        return ["results": results, "state": ledgerState(l)]
    }

    private static func ledger(_ v: inout [Obj]) {
        let s1 = hex(Data(repeating: 5, count: 33)), s2 = hex(Data(repeating: 6, count: 33)), a1 = hex(Data(repeating: 7, count: 33)), a2 = hex(Data(repeating: 8, count: 33))
        func ref(_ i: Int) -> String { var d = Data(count: 16); d[0] = UInt8(i >> 8); d[1] = UInt8(i & 255); d[15] = 0xEE; return hex(d) }
        let day = 86_400
        var scenarios: [(String, [Obj])] = []
        scenarios.append(("retention_values", [
            ["op": "add_tombstones", "scope": s1, "refs": [ref(1)], "author": a1, "now": 1_000, "queue_ttl": 0],
            ["op": "add_tombstones", "scope": s1, "refs": [ref(2)], "author": a1, "now": 1_000, "queue_ttl": day],
            ["op": "add_tombstones", "scope": s1, "refs": [ref(3)], "author": a1, "now": 1_000, "queue_ttl": 7 * day],
            ["op": "add_tombstones", "scope": s1, "refs": [ref(4)], "author": a1, "now": 1_000, "queue_ttl": -500],
        ]))
        scenarios.append(("tombstone_lookup_and_expiry", [
            ["op": "add_tombstones", "scope": s1, "refs": [ref(1), ref(2), hex(Data([1, 2, 3]))], "author": a1, "now": 1_000, "queue_ttl": day],
            ["op": "is_tombstoned", "scope": s1, "refs": [ref(1)], "author": a1, "now": 1_001],
            ["op": "is_tombstoned", "scope": s1, "refs": [ref(9), ref(2)], "author": a1, "now": 1_001],
            ["op": "is_tombstoned", "scope": s1, "refs": [ref(1)], "author": a2, "now": 1_001],
            ["op": "is_tombstoned", "scope": s2, "refs": [ref(1)], "author": a1, "now": 1_001],
            ["op": "is_tombstoned", "scope": s1, "refs": [hex(Data([1, 2, 3]))], "author": a1, "now": 1_001],
            ["op": "is_tombstoned", "scope": s1, "refs": [ref(1)], "author": a1, "now": 1_000 + 3 * day - 1],
            ["op": "is_tombstoned", "scope": s1, "refs": [ref(1)], "author": a1, "now": 1_000 + 3 * day],
            ["op": "prune", "scope": s1, "now": 1_000 + 3 * day - 1], ["op": "prune", "scope": s1, "now": 1_000 + 3 * day], ["op": "prune", "scope": s1, "now": 1_000 + 3 * day],
        ]))
        scenarios.append(("tombstone_refresh_moves_expiry", [
            ["op": "add_tombstones", "scope": s1, "refs": [ref(1), ref(1)], "author": a1, "now": 1_000, "queue_ttl": 0],
            ["op": "add_tombstones", "scope": s1, "refs": [ref(1)], "author": a1, "now": 5_000, "queue_ttl": 0],
        ]))
        var cap: [Obj] = []
        for i in 0..<205 { cap.append(["op": "add_tombstones", "scope": s1, "refs": [ref(i)], "author": a1, "now": 1_000 + i, "queue_ttl": 0]) }
        cap.append(["op": "is_tombstoned", "scope": s1, "refs": [ref(0)], "author": a1, "now": 2_000]); cap.append(["op": "is_tombstoned", "scope": s1, "refs": [ref(4)], "author": a1, "now": 2_000])
        cap.append(["op": "is_tombstoned", "scope": s1, "refs": [ref(5)], "author": a1, "now": 2_000]); cap.append(["op": "is_tombstoned", "scope": s1, "refs": [ref(204)], "author": a1, "now": 2_000])
        scenarios.append(("tombstone_per_author_cap", cap))
        var isolated: [Obj] = []
        for i in 0..<200 { isolated.append(["op": "add_tombstones", "scope": s1, "refs": [ref(i)], "author": a1, "now": 1_000 + i, "queue_ttl": 0]) }
        for i in 0..<201 { isolated.append(["op": "add_tombstones", "scope": s1, "refs": [ref(1_000 + i)], "author": a2, "now": 2_000 + i, "queue_ttl": 0]) }
        isolated.append(["op": "is_tombstoned", "scope": s1, "refs": [ref(0)], "author": a1, "now": 3_000])
        isolated.append(["op": "is_tombstoned", "scope": s1, "refs": [ref(1_000)], "author": a2, "now": 3_000])
        isolated.append(["op": "is_tombstoned", "scope": s1, "refs": [ref(1_001)], "author": a2, "now": 3_000])
        scenarios.append(("tombstone_cap_is_per_author", isolated))
        var total: [Obj] = []
        // 11 scopes x 200 refs = 2200 > 2000: the oldest 200 go, whichever scope they belong to.
        for sc in 0..<11 {
            let scope = hex(Data(repeating: UInt8(100 + sc), count: 33))
            for half in 0..<2 {
                // 100 references per call: one expiry per call, the 200 that go are exactly the first scope's two calls.
                total.append(["op": "add_tombstones", "scope": scope, "refs": (half * 100..<half * 100 + 100).map { ref($0) }, "author": a1, "now": 10_000 + sc * 1_000 + half * 100, "queue_ttl": 0])
            }
        }
        total.append(["op": "is_tombstoned", "scope": hex(Data(repeating: 100, count: 33)), "refs": [ref(0)], "author": a1, "now": 30_000])
        total.append(["op": "is_tombstoned", "scope": hex(Data(repeating: 110, count: 33)), "refs": [ref(199)], "author": a1, "now": 30_000])
        scenarios.append(("tombstone_total_cap", total))
        scenarios.append(("pending_rules", [
            ["op": "add_pending", "scope": s1, "target": ref(1), "author": a1, "kind": 1, "text": "a", "sent_at": 100, "now": 1_000, "queue_ttl": 0],
            ["op": "add_pending", "scope": s1, "target": ref(1), "author": a1, "kind": 1, "text": "older", "sent_at": 50, "now": 1_001, "queue_ttl": 0],
            ["op": "add_pending", "scope": s1, "target": ref(1), "author": a1, "kind": 1, "text": "newer", "sent_at": 200, "now": 1_002, "queue_ttl": 0],
            ["op": "add_pending", "scope": s1, "target": ref(1), "author": a1, "kind": 2, "sent_at": 300, "now": 1_003, "queue_ttl": 0],
            ["op": "add_pending", "scope": s1, "target": ref(1), "author": a1, "kind": 1, "text": "after delete", "sent_at": 400, "now": 1_004, "queue_ttl": 0],
            ["op": "add_pending", "scope": s1, "target": ref(1), "author": a1, "kind": 2, "sent_at": 100, "now": 1_005, "queue_ttl": 0],
            ["op": "add_pending", "scope": s1, "target": ref(1), "author": a1, "kind": 2, "sent_at": 500, "now": 1_006, "queue_ttl": 0],
            ["op": "add_pending", "scope": s1, "target": hex(Data([1])), "author": a1, "kind": 2, "sent_at": 500, "now": 1_007, "queue_ttl": 0],
            ["op": "add_pending", "scope": s1, "target": ref(2), "author": a1, "kind": 1, "sent_at": 5, "now": 1_008, "queue_ttl": 0],
            ["op": "add_pending", "scope": s1, "target": ref(2), "author": a1, "kind": 1, "text": String(repeating: "a", count: 32 * 1_024 + 1), "sent_at": 5, "now": 1_009, "queue_ttl": 0],
            ["op": "add_pending", "scope": s1, "target": ref(2), "author": a1, "kind": 1, "text": String(repeating: "a", count: 32 * 1_024), "sent_at": 5, "now": 1_010, "queue_ttl": 0],
            ["op": "take_pending", "scope": s1, "author": a2, "refs": [ref(1)], "now": 1_011],
            ["op": "take_pending", "scope": s1, "author": a1, "refs": [ref(1), ref(2)], "now": 1_012],
            ["op": "take_pending", "scope": s1, "author": a1, "refs": [ref(1), ref(2)], "now": 1_013],
        ]))
        scenarios.append(("pending_edits_then_take_order", [
            ["op": "add_pending", "scope": s1, "target": ref(7), "author": a1, "kind": 1, "text": "x", "sent_at": 100, "now": 1_000, "queue_ttl": 0],
            ["op": "add_pending", "scope": s1, "target": ref(8), "author": a1, "kind": 2, "sent_at": 90, "now": 1_001, "queue_ttl": 0],
            ["op": "add_pending", "scope": s1, "target": ref(9), "author": a1, "kind": 1, "text": "y", "sent_at": 50, "now": 1_002, "queue_ttl": 0],
            ["op": "take_pending", "scope": s1, "author": a1, "refs": [ref(8), ref(9), ref(7)], "now": 1_003],
        ]))
        scenarios.append(("tombstone_cancels_pending_and_blocks_new", [
            ["op": "add_pending", "scope": s1, "target": ref(1), "author": a1, "kind": 1, "text": "x", "sent_at": 100, "now": 1_000, "queue_ttl": 0],
            ["op": "add_pending", "scope": s1, "target": ref(2), "author": a2, "kind": 1, "text": "x", "sent_at": 100, "now": 1_000, "queue_ttl": 0],
            ["op": "add_tombstones", "scope": s1, "refs": [ref(1)], "author": a1, "now": 1_001, "queue_ttl": 0],
            ["op": "add_pending", "scope": s1, "target": ref(1), "author": a1, "kind": 2, "sent_at": 100, "now": 1_002, "queue_ttl": 0],
            ["op": "add_pending", "scope": s1, "target": ref(1), "author": a2, "kind": 2, "sent_at": 100, "now": 1_003, "queue_ttl": 0],
        ]))
        var pcap: [Obj] = []
        for i in 0..<20 { pcap.append(["op": "add_pending", "scope": s1, "target": ref(i), "author": a1, "kind": 2, "sent_at": 100 + i, "now": 1_000 + i, "queue_ttl": 0]) }
        pcap.append(["op": "take_pending", "scope": s1, "author": a1, "refs": (0..<20).map { ref($0) }, "now": 1_100])
        scenarios.append(("pending_per_author_cap", pcap))
        var ptotal: [Obj] = []
        for au in 0..<9 {
            let author = hex(Data(repeating: UInt8(150 + au), count: 33))
            for i in 0..<16 { ptotal.append(["op": "add_pending", "scope": s1, "target": ref(i), "author": author, "kind": 2, "sent_at": 100 + i, "now": 1_000 + au * 100 + i, "queue_ttl": 0]) }
        }
        ptotal.append(["op": "take_pending", "scope": s1, "author": hex(Data(repeating: 150, count: 33)), "refs": (0..<16).map { ref($0) }, "now": 5_000])
        ptotal.append(["op": "take_pending", "scope": s1, "author": hex(Data(repeating: 158, count: 33)), "refs": (0..<16).map { ref($0) }, "now": 5_000])
        scenarios.append(("pending_total_cap", ptotal))
        scenarios.append(("pending_expiry_and_scope_removal", [
            ["op": "add_pending", "scope": s1, "target": ref(1), "author": a1, "kind": 2, "sent_at": 100, "now": 1_000, "queue_ttl": 0],
            ["op": "add_pending", "scope": s2, "target": ref(1), "author": a1, "kind": 2, "sent_at": 100, "now": 1_000, "queue_ttl": 0],
            ["op": "add_tombstones", "scope": s2, "refs": [ref(5)], "author": a1, "now": 1_000, "queue_ttl": 0],
            ["op": "take_pending", "scope": s1, "author": a1, "refs": [ref(1)], "now": 1_000 + 2 * day],
            ["op": "remove_scope", "scope": s2, "now": 0],
            ["op": "prune", "scope": s1, "now": 1_000 + 2 * day - 1],
        ]))
        for (n, ops) in scenarios { v.append(vec("ledger_\(n)", "ledger", ["ops": ops], ledgerRun(ops))) }
    }

    // MARK: the whole set

    private static func build() -> [Obj] {
        var v: [Obj] = []
        tokens(&v)
        cards(&v)
        envelopes(&v)
        refresh(&v)
        outbox(&v)
        ledger(&v)
        return v
    }

    private static func render() throws -> Data {
        let doc: Obj = [
            "format": 1,
            "generator": "pizzini/pizziniTests/ClientCoreGoldenVectorTests.swift",
            "spec": "pizzini/pizzini/HashChainToken.swift, ContactCard.swift, MessageActions.swift, MessageActionLedger.swift, SessionRefresh.swift, Outbox.swift, GroupEnvelope.swift, Devices/DeviceMessages.swift, Devices/AccountSync.swift",
            "vectors": build(),
        ]
        var data = try JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        data.append(0x0A)
        return data
    }

    /// `<repo>/client-core/tests/vectors/client_core.json`, found from this source file.
    private static var vectorFile: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("client-core/tests/vectors/client_core.json")
    }

    /// `<repo>/client-core/src/emoji_table.rs`.
    private static var emojiTableFile: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("client-core/src/emoji_table.rs")
    }

    // MARK: tests

    @Test("the committed vector file is what Swift produces today")
    func committedFileMatchesSwift() throws {
        let fresh = try Self.render()
        let record = ProcessInfo.processInfo.environment["PIZZINI_RECORD_VECTORS"] != nil
        if record || !FileManager.default.fileExists(atPath: Self.vectorFile.path) {
            try fresh.write(to: Self.vectorFile)
            // A first recording is not a pass: review the file, commit it, run again.
            #expect(record, "client_core.json did not exist and was written; review and commit it")
            return
        }
        let committed = try Data(contentsOf: Self.vectorFile)
        #expect(fresh == committed, "client core output changed: re-record with PIZZINI_RECORD_VECTORS=1 and review the diff")
    }

    @Test("the Rust emoji table is the scalar set this runtime reports")
    func emojiTableMatches() throws {
        let text = try String(contentsOf: Self.emojiTableFile, encoding: .utf8)
        var parsed: [(Int, Int)] = []
        for line in text.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            guard t.hasPrefix("(0x"), let close = t.firstIndex(of: ")") else { continue }
            let parts = t[t.index(after: t.startIndex)..<close].split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces).dropFirst(2) }
            parsed.append((Int(parts[0], radix: 16)!, Int(parts[1], radix: 16)!))
        }
        let live = Self.emojiRanges()
        #expect(parsed.count == live.count, "range count \(parsed.count) vs \(live.count)")
        #expect(zip(parsed, live).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }, "emoji_table.rs differs from Unicode.Scalar.Properties.isEmoji: run scripts/gen-emoji-table.swift")
    }

    @Test("vector inputs are real: spot checks against hand written layouts")
    func spotChecks() {
        // The 88 byte chain layout, by hand.
        let chain = HashChainToken.Chain(chainID: Data(repeating: 1, count: 16), seed: Data(repeating: 2, count: 32), length: 3, root: Data(repeating: 3, count: 32), nextIndex: 1)
        let wire = HashChainToken.encodeChain(chain)
        #expect(wire.count == 88)
        #expect(wire.suffix(8) == Data([0, 0, 0, 3, 0, 0, 0, 1]))
        // Token 1 of a chain of 3 is H(H(seed)) and the root is H(H(H(seed))).
        let seed = Data(repeating: 2, count: 32)
        let h1 = Blake3.hash(seed), h2 = Blake3.hash(h1), h3 = Blake3.hash(h2)
        var c = HashChainToken.Chain(chainID: Data(repeating: 1, count: 16), seed: seed, length: 3, root: h3, nextIndex: 1)
        #expect(HashChainToken.nextToken(in: &c)?.value == h2)
        #expect(HashChainToken.nextToken(in: &c)?.value == h1)
        #expect(HashChainToken.nextToken(in: &c)?.value == seed)
        #expect(HashChainToken.nextToken(in: &c) == nil)
        // The plus sign pair of a contact card no longer parses (the fix this vector set found).
        let plus = "pizzini1://05+a" + String(repeating: "cd", count: 31) + "@:7777"
        #expect(ContactCard.decode(plus) == nil)
        // `recordRetry` flips an entry to relayed and keeps the first time.
        var e = OutboxEntry(messageId: Data(repeating: 1, count: 16), recipientPeerId: Data(repeating: 9, count: 33), sealedCiphertext: Data([1]), token: Data(repeating: 7, count: 52),
                            ttl: 3_600, sentAt: Date(timeIntervalSince1970: 100), retries: 0, deliveredAt: nil, failedAt: nil, relayedAt: nil)
        e.recordRetry(reachedRelay: false, now: Date(timeIntervalSince1970: 200))
        #expect(e.retries == 1 && e.relayedAt == nil && !e.token.isEmpty)
        e.recordRetry(reachedRelay: true, now: Date(timeIntervalSince1970: 300))
        #expect(e.retries == 2 && e.relayedAt == Date(timeIntervalSince1970: 300) && e.token.isEmpty && !e.shouldRetry(now: Date(timeIntervalSince1970: 10_000)))
        let build = Self.build()
        #expect(build.count > 700, "got \(build.count) vectors")
        #expect(Set(build.compactMap { $0["name"] as? String }).count == build.count, "vector names are unique")
    }
}
