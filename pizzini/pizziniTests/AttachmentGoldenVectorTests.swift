import CryptoKit
import Foundation
import Testing
@testable import pizzini

/// Golden vectors for the attachment protocol of the shared Rust client core (docs/ANDROID.md 3.4):
/// the `FileChunkEnvelope` codec, the size limits, the filename sanitizer, the tier classifier, the sender
/// side cut into chunks and the receiver state machine (`AttachmentReassembler`), recorded from the live
/// Swift code.
///
/// `client-core/tests/vectors/client_attachments.json` is what Swift produces for the inputs below;
/// `client-core/tests/attachment_vectors.rs` replays every vector against the Rust code byte for byte. Swift
/// is the specification: when the Rust side disagrees, Rust is wrong unless the case is listed in the replay's
/// `KNOWN_DIVERGENCES` with a reason.
///
/// This test builds the vector set from the live Swift functions and compares it with the committed file. If
/// Swift changes behaviour, the test fails and the file is re-recorded on purpose:
///
///     TEST_RUNNER_PIZZINI_RECORD_VECTORS=1 xcodebuild test ... \
///         -only-testing:pizziniTests/AttachmentGoldenVectorTests
///
/// The reassembler walks run the real, disk backed `AttachmentReassembler` with injected time and (for the
/// budget cases) a small in flight budget, and clean up every directory they touch.
@MainActor
@Suite("Attachments: golden vectors for the shared Rust client core", .serialized)
struct AttachmentGoldenVectorTests {
    // MARK: plumbing

    private typealias Obj = [String: Any]

    private static func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
    private static func hex(_ s: String) -> String { hex(Data(s.utf8)) }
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
    private static func sha(_ d: Data) -> String { hex(Data(SHA256.hash(data: d))) }
    /// Deterministic payload: byte i is `fill + 7 i` (mod 256).
    private static func payload(_ len: Int, _ fill: Int) -> Data {
        Data((0..<len).map { UInt8(truncatingIfNeeded: fill &+ $0 &* 7) })
    }
    private static func seq(_ from: Int, _ count: Int) -> Data { Data((0..<count).map { UInt8(truncatingIfNeeded: from + $0) }) }
    private static func be(_ x: UInt64, _ bytes: Int) -> Data {
        Data((0..<bytes).map { UInt8((x >> UInt64(8 * (bytes - 1 - $0))) & 0xFF) })
    }

    // MARK: constants and the size limits

    private static func constants(_ v: inout [Obj]) {
        v.append(vec("constants", "constants", [:], [
            "max_chunk_plaintext_bytes": FileChunkEnvelope.maxChunkPlaintextBytes,
            "max_chunk_count": Int(FileChunkEnvelope.maxChunkCount),
            "max_filename_bytes": FileChunkEnvelope.maxFilenameBytes,
            "max_mime_bytes": FileChunkEnvelope.maxMimeBytes,
            "max_total_size": FileChunkEnvelope.maxTotalSize,
            "sanitizer_max_length": FilenameSanitizer.maxLength,
            "sanitizer_fallback": FilenameSanitizer.fallbackName,
            "partial_ttl": Int(AttachmentReassembler.partialTTL),
            "per_peer_pending_cap": AttachmentReassembler.perPeerPendingCap,
            "global_in_flight_byte_budget": AttachmentReassembler.globalInFlightByteBudget,
        ] as Obj))
        // The pure budget predicate, around n - 1 / n / n + 1 and the u64 ceiling.
        let budget: UInt64 = 1_000
        let cases: [(String, UInt64, UInt64, UInt64)] = [
            ("empty", 0, 0, budget), ("small", 0, 100, budget), ("fills_exactly", 900, 100, budget),
            ("one_over", 900, 101, budget), ("whole_budget", 0, budget, budget), ("whole_budget_plus_1", 0, budget + 1, budget),
            ("full_plus_1", budget, 1, budget), ("full_plus_0", budget, 0, budget), ("already_over", budget + 1, 0, budget),
            ("n_minus_1", 999, 1, budget), ("n_plus_1", 999, 2, budget),
            ("max_inflight", .max - 10, 100, .max), ("max_ok", .max - 10, 5, .max), ("max_exact", .max - 10, 10, .max),
            ("max_one_over", .max - 10, 11, .max), ("zero_budget", 0, 1, 0), ("zero_budget_zero", 0, 0, 0),
        ]
        for (n, inflight, incoming, b) in cases {
            v.append(vec("budget_\(n)", "budget_exceeded", ["in_flight": inflight, "incoming": incoming, "budget": b],
                         AttachmentReassembler.wouldExceedDiskBudget(inFlight: inflight, incoming: incoming, budget: b)))
        }
    }

    // MARK: codec

    private static func fieldsJSON(_ e: FileChunkEnvelope) -> Obj {
        ["attachment_id": hex(e.attachmentId), "total_size": e.totalSize, "chunk_index": Int(e.chunkIndex), "chunk_count": Int(e.chunkCount),
         "mime": e.mime, "filename": e.filename, "chunk": hex(e.chunkBytes)]
    }

    private static func codecError(_ e: Error) -> String {
        switch e as? FileChunkEnvelope.CodecError {
        case .truncated: "truncated"
        case .attachmentIdLength: "attachmentIdLength"
        case .oversizedChunkCount: "oversizedChunkCount"
        case .oversizedTotalSize: "oversizedTotalSize"
        case .oversizedFilename: "oversizedFilename"
        case .oversizedMime: "oversizedMime"
        case .chunkIndexOutOfRange: "chunkIndexOutOfRange"
        case .oversizedChunk: "oversizedChunk"
        case nil: "other"
        }
    }

    private static func raw(
        aid: Data? = nil, total: UInt64 = 10, idx: UInt32 = 0, count: UInt32 = 1,
        mimeLen: Int? = nil, mime: Data = Data("text/plain".utf8),
        fnLen: Int? = nil, filename: Data = Data("a.txt".utf8), chunk: Data = Data("0123456789".utf8),
    ) -> Data {
        (aid ?? seq(1, 16)) + be(total, 8) + be(UInt64(idx), 4) + be(UInt64(count), 4)
            + be(UInt64(mimeLen ?? mime.count), 2) + mime + be(UInt64(fnLen ?? filename.count), 2) + filename + chunk
    }

    private static func codec(_ v: inout [Obj]) {
        let maxTotal = FileChunkEnvelope.maxTotalSize
        var wires: [(String, Data)] = [
            ("good", raw()),
            ("good_empty_strings_and_chunk", raw(total: 0, mime: Data(), filename: Data(), chunk: Data())),
            ("good_unicode", raw(mime: Data("image/svg+xml".utf8), filename: Data("café 😀.png".utf8))),
            ("good_last_index", raw(idx: 1023, count: 1024)),
            ("good_max_total", raw(total: maxTotal, chunk: Data())),
            ("good_chunk_65536", raw(total: 65_536, chunk: payload(65_536, 3))),
            ("good_mime_256", raw(mime: Data(repeating: 0x61, count: 256))),
            ("good_filename_1024", raw(filename: Data(repeating: 0x62, count: 1024))),
            ("good_total_smaller_than_chunk", raw(total: 3, chunk: Data("0123456789".utf8))),
            ("empty", Data()),
            ("trunc_in_id_15", raw().prefix(15)), ("trunc_in_total_16", raw().prefix(16)), ("trunc_in_total_23", raw().prefix(23)),
            ("trunc_before_index_24", raw().prefix(24)), ("trunc_in_index_27", raw().prefix(27)),
            ("trunc_before_count_28", raw().prefix(28)), ("trunc_in_count_31", raw().prefix(31)),
            ("trunc_before_mime_len_32", raw().prefix(32)), ("trunc_in_mime_len_33", raw().prefix(33)),
            ("trunc_in_mime_35", raw().prefix(34 + 3)),
            ("trunc_before_filename_len", raw().prefix(34 + 10)), ("trunc_in_filename_len", raw().prefix(34 + 10 + 1)),
            ("trunc_in_filename", raw().prefix(34 + 10 + 2 + 2)),
            ("count_zero", raw(idx: 0, count: 0)), ("count_1025", raw(idx: 0, count: 1025)), ("count_max_u32", raw(idx: 0, count: .max)),
            ("idx_equals_count", raw(idx: 1, count: 1)), ("idx_over_count", raw(idx: 5, count: 3)), ("idx_max", raw(idx: .max, count: 1024)),
            ("idx_1024_count_1024", raw(idx: 1024, count: 1024)),
            ("total_max_plus_1", raw(total: maxTotal + 1)), ("total_u64_max", raw(total: .max)),
            ("total_max_u64_minus_1", raw(total: .max - 1)),
            // Order of the checks: count, then total, then index, then mime length, then filename length, then chunk size.
            ("order_count_before_total", raw(total: .max, idx: 0, count: 0)),
            ("order_total_before_index", raw(total: maxTotal + 1, idx: 9, count: 2)),
            ("order_index_before_mime", raw(idx: 9, count: 2, mimeLen: 5000)),
            ("order_index_before_truncation", raw(idx: 9, count: 2).prefix(33)),
            ("mime_257", raw(mime: Data(repeating: 0x61, count: 257))),
            ("mime_len_65535_truncated", raw(mimeLen: 65_535)),
            ("mime_len_longer_than_data", raw(mimeLen: 40)),
            ("mime_len_256_but_short", raw(mimeLen: 256)),
            ("filename_1025", raw(filename: Data(repeating: 0x62, count: 1025))),
            ("filename_len_65535", raw(fnLen: 65_535)),
            ("filename_len_longer_than_data", raw(fnLen: 400, chunk: Data())),
            ("chunk_65537", raw(total: 65_537, chunk: payload(65_537, 1))),
            ("chunk_131072", raw(total: 131_072, chunk: payload(131_072, 1))),
            ("mime_invalid_utf8", raw(mime: Data([0xFF, 0xFE, 0x61]))),
            ("mime_overlong_utf8", raw(mime: Data([0xC0, 0xAF]))),
            ("mime_surrogate_utf8", raw(mime: Data([0xED, 0xA0, 0x80]))),
            ("mime_truncated_multibyte", raw(mime: Data([0x61, 0xE2, 0x82]))),
            ("mime_with_bom", raw(mime: Data([0xEF, 0xBB, 0xBF, 0x61]))),
            ("mime_with_two_boms", raw(mime: Data([0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF, 0x61]))),
            ("mime_bom_only", raw(mime: Data([0xEF, 0xBB, 0xBF]))),
            ("mime_bom_in_the_middle", raw(mime: Data([0x61, 0xEF, 0xBB, 0xBF, 0x62]))),
            ("mime_bom_then_invalid", raw(mime: Data([0xEF, 0xBB, 0xBF, 0xFF]))),
            ("mime_utf16_bom_is_invalid_utf8", raw(mime: Data([0xFF, 0xFE, 0x61, 0x00]))),
            ("filename_bom_only", raw(filename: Data([0xEF, 0xBB, 0xBF]))),
            ("filename_two_boms", raw(filename: Data([0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF, 0x78]))),
            ("mime_with_nul", raw(mime: Data([0x61, 0x00, 0x62]))),
            ("filename_invalid_utf8", raw(filename: Data([0x80, 0x61]))),
            ("filename_with_bom", raw(filename: Data([0xEF, 0xBB, 0xBF] + Array("x".utf8)))),
            ("filename_with_nul_and_slash", raw(filename: Data("a\0b/c".utf8))),
            ("filename_bidi", raw(filename: Data("report\u{202E}gpj.exe".utf8))),
            ("filename_noncharacter", raw(filename: Data("a\u{FFFE}b".utf8))),
            ("chunk_may_hold_anything", raw(chunk: Data([0, 1, 2, 255, 254]))),
        ]
        // Structural fuzz: every prefix length of a good wire up to the end of the headers.
        let good = raw()
        for n in 0..<good.count where n % 3 == 0 && n < 50 { wires.append(("prefix_\(n)", good.prefix(n))) }
        for (n, w) in wires {
            let wire = Data(w)
            let out: Any
            do {
                out = ["ok": fieldsJSON(try FileChunkEnvelope.decode(wire))] as Obj
            } catch {
                out = ["err": codecError(error)] as Obj
            }
            v.append(vec("decode_\(n)", "chunk_decode", ["wire": hex(wire)], out))
        }
        // Encode, and the round trip through decode.
        let encodes: [(String, FileChunkEnvelope)] = [
            ("plain", FileChunkEnvelope(attachmentId: seq(1, 16), totalSize: 10, chunkIndex: 0, chunkCount: 1, mime: "text/plain", filename: "a.txt", chunkBytes: Data("0123456789".utf8))),
            ("empty", FileChunkEnvelope(attachmentId: seq(9, 16), totalSize: 0, chunkIndex: 0, chunkCount: 1, mime: "", filename: "", chunkBytes: Data())),
            ("unicode", FileChunkEnvelope(attachmentId: seq(30, 16), totalSize: 7, chunkIndex: 2, chunkCount: 5, mime: "application/octet-stream", filename: "übung 😀.zip", chunkBytes: payload(7, 9))),
            ("last_of_max", FileChunkEnvelope(attachmentId: seq(40, 16), totalSize: maxTotal, chunkIndex: 1023, chunkCount: 1024, mime: "image/jpeg", filename: "IMG_0001.JPG", chunkBytes: payload(300, 5))),
            ("not_validated_index", FileChunkEnvelope(attachmentId: seq(50, 16), totalSize: 5, chunkIndex: 9, chunkCount: 2, mime: "x", filename: "y", chunkBytes: Data([1]))),
            ("not_validated_total", FileChunkEnvelope(attachmentId: seq(60, 16), totalSize: .max, chunkIndex: 0, chunkCount: 0, mime: "x", filename: "y", chunkBytes: Data([1]))),
            ("mime_257", FileChunkEnvelope(attachmentId: seq(70, 16), totalSize: 1, chunkIndex: 0, chunkCount: 1, mime: String(repeating: "m", count: 257), filename: "y", chunkBytes: Data([1]))),
        ]
        for (n, e) in encodes {
            let wire = e.encode()
            let rt: Any
            do { rt = ["ok": fieldsJSON(try FileChunkEnvelope.decode(wire))] as Obj } catch { rt = ["err": codecError(error)] as Obj }
            v.append(vec("encode_\(n)", "chunk_encode", fieldsJSON(e), ["wire": hex(wire), "decoded": rt] as Obj))
        }
    }

    // MARK: sender side cut

    private static func splitVectors(_ v: inout [Obj]) {
        let aid = seq(77, 16)
        let chunk = FileChunkEnvelope.maxChunkPlaintextBytes
        // Chunk counts, also far past what a test could allocate.
        let sizes: [Int] = [0, 1, 2, chunk - 1, chunk, chunk + 1, 2 * chunk - 1, 2 * chunk, 2 * chunk + 1, 3 * chunk,
                            1023 * chunk, 1023 * chunk + 1, 1024 * chunk - 1, 1024 * chunk, 1024 * chunk + 1, 1025 * chunk,
                            1025 * chunk + 1, 2000 * chunk, 100_000_000, Int(UInt32.max) * 4]
        for size in sizes {
            let count = FileChunkEnvelope.chunkCount(forSize: size)
            let allowed = UInt32(truncatingIfNeeded: count) <= FileChunkEnvelope.maxChunkCount && count <= Int(UInt32.max)
            v.append(vec("chunk_plan_\(size)", "chunk_plan", ["size": size], ["chunk_count": count, "allowed": allowed] as Obj))
        }
        // Real cuts of small and edge sized payloads. Each chunk is listed by its header (every wire byte before the
        // chunk bytes), the length and the SHA-256 of its bytes; the payload is `payload(size, fill)`.
        let cuts: [(String, Int, Int, String, String)] = [
            ("empty", 0, 1, "text/plain", "empty.txt"), ("one_byte", 1, 2, "application/octet-stream", "b"),
            ("below_chunk", chunk - 1, 3, "image/png", "a.png"), ("exact_chunk", chunk, 4, "application/pdf", "doc.pdf"),
            ("chunk_plus_1", chunk + 1, 5, "audio/opus", "voice-note.caf"), ("two_chunks", 2 * chunk, 6, "video/mp4", "clip.mp4"),
            ("two_chunks_plus_1", 2 * chunk + 1, 7, "", ""), ("five_chunks_short_tail", 4 * chunk + 17, 8, "application/zip", "a b é.zip"),
            ("three_exact", 3 * chunk, 9, "text/markdown", "n.md"),
        ]
        for (n, size, fill, mime, name) in cuts {
            let data = payload(size, fill)
            switch FileChunkEnvelope.split(attachmentId: aid, mime: mime, filename: name, bytes: data) {
            case .success(let envs):
                let list: [Obj] = envs.map { e in
                    let wire = e.encode()
                    return ["header": hex(wire.prefix(wire.count - e.chunkBytes.count)), "len": e.chunkBytes.count, "sha256": sha(e.chunkBytes)]
                }
                var joined = Data()
                for e in envs { joined.append(e.chunkBytes) }
                v.append(vec("split_\(n)", "chunk_split",
                             ["attachment_id": hex(aid), "mime": mime, "filename": name, "size": size, "fill": fill],
                             ["chunks": list, "joined_sha256": sha(joined)] as Obj))
            case .failure:
                v.append(vec("split_\(n)", "chunk_split", ["attachment_id": hex(aid), "mime": mime, "filename": name, "size": size, "fill": fill], ["error": "tooLarge"] as Obj))
            }
        }
        // One byte past the limit with a real buffer (64 MiB + 1 is cheap enough to allocate).
        let big = Data(count: 1024 * chunk + 1)
        let r = FileChunkEnvelope.split(attachmentId: aid, mime: "x", filename: "big", bytes: big)
        v.append(vec("split_too_large", "chunk_split", ["attachment_id": hex(aid), "mime": "x", "filename": "big", "size": big.count, "fill": 0],
                     ["error": { if case .failure = r { return "tooLarge" } else { return "none" } }()] as Obj))
    }

    // MARK: sanitizer and tiers

    private static func sanitizerVectors(_ v: inout [Obj]) {
        var corpus: [(String, String)] = [
            ("empty", ""), ("plain", "photo.jpg"), ("spaces_inside", "my photo 1.jpg"), ("fallback_dot", "."), ("fallback_dotdot", ".."),
            ("fallback_dots", "..."), ("fallback_dot_space_dot", ". ."), ("fallback_dot_space", ". "), ("fallback_spaces", "   "),
            ("hidden_file", ".bashrc"), ("hidden_after_space", " .bashrc"), ("hidden_after_two_spaces", "  .hidden"),
            ("hidden_after_nbsp", "\u{A0}.hidden"), ("dots_then_space_then_dots", ".. ..x"), ("dot_in_the_middle", "a.b.c"),
            ("dot_combining_mark", ".\u{301}x"), ("dot_dot_combining_mark", "..\u{301}x"), ("trailing_dots", "name.."),
            ("trailing_dot", "name."), ("only_extension", ".jpg"), ("path_traversal", "../../etc/passwd"),
            ("windows_path", "C:\\Users\\a\\b.txt"), ("backslashes", "a\\b\\c.txt"), ("nul_inside", "name\0with\0null.bin"),
            ("slash_only", "/"), ("slashes_around", "/a/"), ("rtl_attack", "report\u{202E}gpj.exe"),
            ("bidi_202a", "a\u{202A}b"), ("bidi_202b", "a\u{202B}b"), ("bidi_202c", "a\u{202C}b"), ("bidi_202d", "a\u{202D}b"),
            ("bidi_202e", "a\u{202E}b"), ("bidi_2066", "a\u{2066}b"), ("bidi_2067", "a\u{2067}b"), ("bidi_2068", "a\u{2068}b"),
            ("bidi_2069", "a\u{2069}b"), ("bidi_only", "\u{202E}\u{202D}"), ("bidi_lrm_rlm_kept", "a\u{200E}b\u{200F}c"),
            ("bidi_just_outside_range", "a\u{2029}b\u{206A}c\u{2065}d\u{2029}"),
            ("ctl_tab", "a\tb"), ("ctl_lf", "a\nb"), ("ctl_cr", "a\rb"), ("ctl_crlf", "a\r\nb"), ("ctl_esc", "a\u{1B}b"),
            ("ctl_del", "a\u{7F}b"), ("ctl_1f", "a\u{1F}b"), ("ctl_20_kept", "a b"), ("ctl_c1_80", "a\u{80}b"), ("ctl_c1_85", "a\u{85}b"),
            ("ctl_c1_9f", "a\u{9F}b"), ("line_separator_kept", "a\u{2028}b"), ("zero_width_space_kept", "a\u{200B}b"),
            ("zwnj_zwj_kept", "a\u{200C}b\u{200D}c"), ("bom_kept", "\u{FEFF}a"), ("word_joiner_kept", "a\u{2060}b"),
            ("tag_chars_kept", "a\u{E0041}b"), ("variation_selector", "a\u{FE0F}b"), ("noncharacter_kept", "a\u{FFFF}b"),
            ("ws_nbsp", "\u{A0}a\u{A0}"), ("ws_ideographic", "\u{3000}a\u{3000}"), ("ws_em_space", "\u{2003}a\u{2003}"),
            ("ws_thin_space", "\u{2009}a\u{2009}"), ("ws_hair", "\u{200A}a\u{200A}"), ("ws_narrow_nbsp", "\u{202F}a\u{202F}"),
            ("ws_medium_math", "\u{205F}a\u{205F}"), ("ws_ogham", "\u{1680}a\u{1680}"), ("ws_mongolian_vs", "\u{180E}a\u{180E}"),
            ("ws_only_unicode", "\u{2003}\u{3000}"), ("ws_before_combining", " \u{301}x"), ("ws_trailing_after_combining", "x\u{301} "),
            ("ws_inside_kept", "a  b"), ("ws_both_ends", "  a  "),
            ("nfc_composed", "caf\u{E9}.jpg"), ("nfc_decomposed", "cafe\u{301}.jpg"), ("nfc_angstrom_sign", "\u{212B}"),
            ("nfc_ohm_sign", "\u{2126}.txt"), ("nfc_long_s_dot", "\u{1E9B}\u{323}"), ("nfc_hangul_jamo", "\u{1100}\u{1161}\u{11A8}.txt"),
            ("nfc_hangul_syllable", "\u{AC01}.txt"), ("nfc_reorder_marks", "a\u{323}\u{307}"), ("nfc_reorder_marks_reverse", "a\u{307}\u{323}"),
            ("nfc_after_removed_scalar", "e\0\u{301}"), ("nfc_after_removed_bidi", "e\u{202E}\u{301}x"),
            ("nfc_singleton_kelvin", "\u{212A}.txt"), ("nfc_compat_ligature_kept", "\u{FB01}le.txt"), ("fullwidth_slash_kept", "a\u{FF0F}b"),
            ("fullwidth_dot_kept", "\u{FF0E}hidden"), ("fullwidth_backslash_kept", "a\u{FF3C}b"), ("division_slash_kept", "a\u{2215}b"),
            ("devanagari", "\u{0928}\u{092E}\u{0938}\u{094D}\u{0924}\u{0947}.txt"), ("arabic", "\u{0645}\u{0644}\u{0641}.pdf"),
            ("hebrew_mixed", "a\u{05D0}\u{05D1}b.txt"), ("cjk", "\u{6587}\u{4EF6}.docx"), ("thai", "\u{0E44}\u{0E17}\u{0E22}.txt"),
            ("emoji", "\u{1F600}.png"), ("emoji_zwj_family", "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{200D}\u{1F466}.txt"),
            ("emoji_flag", "\u{1F1E9}\u{1F1EA}.txt"), ("emoji_skin_tone", "\u{1F44D}\u{1F3FD}.txt"), ("emoji_keycap", "1\u{FE0F}\u{20E3}.txt"),
            ("reserved_con", "CON"), ("reserved_nul_txt", "nul.txt"), ("reserved_aux_dot", "AUX."), ("reserved_com1", "COM1"),
            ("reserved_lpt1_txt", "LPT1.txt"), ("reserved_con_dot", "con."), ("reserved_prn_lower", "prn"),
            ("reserved_desktop_ini", "desktop.ini"), ("reserved_thumbs", "Thumbs.db"), ("reserved_dash_rf", "-rf"), ("reserved_tilde", "~"),
            ("reserved_colon", "a:b"), ("reserved_wildcards", "a*b?<>|\"c"), ("reserved_dollar", "$HOME"), ("reserved_backtick", "`id`"),
            ("reserved_pct", "%00"), ("reserved_semicolon", "a;b&c"), ("reserved_trailing_space_dot", "name. "),
            ("reserved_ds_store", ".DS_Store"), ("reserved_nul_device", "\\\\.\\nul"), ("url_like", "https://x.test/a.pdf"),
            ("double_ext", "archive.tar.gz"), ("exe_as_jpg", "invoice.pdf.exe"), ("upper_ext", "IMG.JPG"),
            ("ext_only_dot_end", "a."), ("two_dots_end", "a.b."), ("single_char", "a"), ("single_space_char", " "),
        ]
        // Length cap, by bytes, with and without an extension.
        let a = "a"
        corpus += [
            ("len_254", String(repeating: a, count: 254)), ("len_255", String(repeating: a, count: 255)),
            ("len_256", String(repeating: a, count: 256)), ("len_300", String(repeating: a, count: 300)),
            ("len_1000", String(repeating: a, count: 1000)),
            ("len_255_ext", String(repeating: a, count: 251) + ".jpg"), ("len_256_ext", String(repeating: a, count: 252) + ".jpg"),
            ("len_260_ext", String(repeating: a, count: 256) + ".jpg"), ("len_300_ext_tar_gz", String(repeating: a, count: 300) + ".tar.gz"),
            ("len_255_dotted_ext_254", "a." + String(repeating: "e", count: 252)),
            ("ext_244", "n." + String(repeating: "e", count: 244) + "x"), ("ext_hundred_stem_long", String(repeating: a, count: 300) + "." + String(repeating: "e", count: 100)),
            ("ext_250_long", String(repeating: a, count: 20) + "." + String(repeating: "e", count: 250)),
            ("ext_252_long", String(repeating: a, count: 20) + "." + String(repeating: "e", count: 252)),
            ("ext_253_long", String(repeating: a, count: 20) + "." + String(repeating: "e", count: 253)),
            ("ext_254_long", String(repeating: a, count: 20) + "." + String(repeating: "e", count: 254)),
            ("ext_255_long", String(repeating: a, count: 20) + "." + String(repeating: "e", count: 255)),
            ("ext_300_long", String(repeating: a, count: 20) + "." + String(repeating: "e", count: 300)),
            ("ext_300_multibyte", "x." + String(repeating: "\u{E9}", count: 300)),
            ("ext_multibyte_overflow_chars", "x." + String(repeating: "\u{1F600}", count: 100)),
            ("mb_127_e_acute", String(repeating: "\u{E9}", count: 127)), ("mb_128_e_acute", String(repeating: "\u{E9}", count: 128)),
            ("mb_128_e_acute_ext", String(repeating: "\u{E9}", count: 126) + ".png"), ("mb_129_e_acute_ext", String(repeating: "\u{E9}", count: 129) + ".png"),
            ("mb_emoji_64", String(repeating: "\u{1F600}", count: 64)), ("mb_emoji_63_ext", String(repeating: "\u{1F600}", count: 63) + ".png"),
            ("mb_emoji_64_ext", String(repeating: "\u{1F600}", count: 64) + ".png"), ("mb_emoji_200_ext", String(repeating: "\u{1F600}", count: 200) + ".png"),
            ("mb_cjk_85", String(repeating: "\u{6587}", count: 85)), ("mb_cjk_86", String(repeating: "\u{6587}", count: 86)),
            ("mb_cjk_90_ext", String(repeating: "\u{6587}", count: 90) + ".txt"),
            ("mb_flag_32", String(repeating: "\u{1F1E9}\u{1F1EA}", count: 32)), ("mb_flag_40_ext", String(repeating: "\u{1F1E9}\u{1F1EA}", count: 40) + ".txt"),
            ("mb_combining_cluster_long", "a" + String(repeating: "\u{301}", count: 200) + ".txt"),
            ("mb_combining_cluster_overlong", String(repeating: "e\u{301}\u{302}\u{303}", count: 60)),
            ("mb_zwj_family_20", String(repeating: "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{200D}\u{1F466}", count: 9) + ".txt"),
            ("trunc_ends_in_space_no_ext", String(repeating: a, count: 254) + " b"),
            ("trunc_ends_in_space_ext_kept", String(repeating: a, count: 250) + " b.jpg"),
            ("trunc_leaves_trailing_space_before_ext", String(repeating: a, count: 249) + " " + String(repeating: "b", count: 10) + ".jpg"),
            ("trunc_trailing_nbsp_no_ext", String(repeating: a, count: 254) + "\u{A0}b"),
            ("trunc_trailing_dot_no_ext", String(repeating: a, count: 254) + ".b"),
            ("len_with_leading_dots", "...." + String(repeating: a, count: 300)),
            ("len_with_slashes", String(repeating: "a/", count: 200)), ("len_only_dots_long", String(repeating: ".", count: 400)),
            ("len_dot_a_repeated", String(repeating: ".a", count: 200)), ("len_space_dot_repeated", String(repeating: " .", count: 200)),
            ("len_only_spaces_long", String(repeating: " ", count: 400)),
        ]
        for (n, raw) in corpus {
            let once = FilenameSanitizer.sanitize(raw)
            let twice = FilenameSanitizer.sanitize(once)
            v.append(vec("sanitize_\(n)", "sanitize", ["raw": hex(raw)], ["out": hex(once), "idempotent": once.utf8.elementsEqual(twice.utf8)] as Obj))
        }
        for (n, raw) in [("photo.jpg", "photo.jpg"), ("none", "photo"), ("trailing_dot", "photo."), ("dot_only", "."), ("leading_dot", ".jpg"),
                         ("two", "a.b.c"), ("empty", ""), ("upper", "A.JPG"), ("combining", "a.\u{301}b"), ("space_ext", "a. b")] as [(String, String)] {
            let ext = FilenameSanitizer.trailingExtension(of: raw)
            v.append(vec("trailing_extension_\(n)", "trailing_extension", ["name": hex(raw)], ext.map { hex($0) } as Any?))
        }
    }

    private static func tierVectors(_ v: inout [Obj]) {
        var names: [(String, String)] = [
            ("empty", ""), ("noext", "README"), ("dot_only", "a."), ("hidden", ".bashrc"), ("untitled", "untitled"),
            ("trailing_dot_after_ext", "a.svg."), ("svg_bare", "svg"), ("exe_bare", "exe"), ("mobileconfig_bare", "mobileconfig"),
            ("shortcut_bare", "shortcut"), ("dot_svg", ".svg"), ("double", "a.tar.gz"), ("double_ext_pdf_exe", "a.pdf.exe"),
            ("double_ext_exe_pdf", "a.exe.pdf"), ("combining_after_dot", "a.\u{301}svg"), ("kelvin_key", "k.\u{212A}EY"),
            ("kelvin_k", "\u{212A}"), ("dotted_capital_i", "\u{130}.pdf"), ("turkish_i_ext", "a.P\u{130}F"), ("sigma", "\u{3A3}.\u{3A3}"),
            ("german_sharp_s", "a.\u{DF}"), ("fullwidth_dot_ext", "a\u{FF0E}svg"), ("upper_ext", "A.SVG"), ("mixed", "a.JpEg"),
            ("space_in_ext", "a.sv g"), ("ext_with_nbsp", "a.svg\u{A0}"), ("trailing_space", "a.svg "), ("long", String(repeating: "a", count: 300) + ".mp4"),
        ]
        let sets: [String: [String]] = [
            "code_on_tap_ios": ["mobileconfig", "shortcut", "svg"],
            "desktop_exec": ["exe", "dll", "bat", "cmd", "command", "applescript", "scpt", "app", "msi", "ps1", "vbs", "jar"],
            "author_leaking": ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "iwa", "pages", "numbers", "key", "epub"],
            "media": ["jpg", "jpeg", "heic", "heif", "png", "webp", "tiff", "tif", "gif", "mp4", "mov", "m4v", "mp3", "m4a", "wav", "aac"],
            "archive": ["zip", "7z", "tar", "gz", "tgz", "bz2", "tbz2", "xz", "rar"],
            "text_default": ["txt", "md", "json", "csv", "avi", "webm", "ogg", "flac", "opus", "amr", "caf", "html", "js", "swift", "bin", "dmg", "apk", "ipa", "sh", "py", "rtf", "odt", "heics", "jpe", "svgz", "xhtml", "mobileconfigx", "z", "lzma", "zst"],
        ]
        for (set, exts) in sets.sorted(by: { $0.key < $1.key }) {
            for e in exts {
                names.append(("\(set)_\(e)", "file.\(e)"))
                names.append(("\(set)_\(e)_upper", "FILE.\(e.uppercased())"))
            }
        }
        for (n, raw) in names {
            let t = AttachmentTierClassifier.tier(forFilename: raw)
            v.append(vec("tier_\(n)", "tier", ["filename": hex(raw)], [
                "tier": t.rawValue,
                "blocked_at_send": AttachmentTierClassifier.isBlockedAtSend(filename: raw),
                "desktop_executable": AttachmentTierClassifier.isDesktopExecutable(filename: raw),
            ] as Obj))
        }
    }

    // MARK: reassembler walks

    private struct Peer { let id: Data; init(_ tag: UInt8) { id = Data([0x05]) + Data(repeating: tag, count: 32) } }

    private static func feedStep(
        peer: UInt8, now: Int, aid: Int, idx: Int, count: Int, total: Int, len: Int, fill: Int = 1,
        mime: String = "application/octet-stream", filename: String = "f.bin",
    ) -> Obj {
        ["op": "feed", "peer": hex(Peer(UInt8(peer)).id), "now": now, "attachment_id": hex(seq(aid, 16)), "chunk_index": idx, "chunk_count": count,
         "total_size": total, "mime": mime, "filename": filename, "len": len, "fill": fill]
    }
    private static func staleStep(now: Int) -> Obj { ["op": "stale", "now": now] }
    private static func discardStep(peer: UInt8, aid: Int) -> Obj { ["op": "discard", "peer": hex(Peer(UInt8(peer)).id), "attachment_id": hex(seq(aid, 16))] }

    private static func reasonName(_ r: AttachmentReassembler.Reason) -> String {
        switch r {
        case .sizeMismatch: "sizeMismatch"
        case .attachmentIdMismatch: "attachmentIdMismatch"
        case .duplicateChunk: "duplicateChunk"
        case .oversizedChunk: "oversizedChunk"
        case .writeFailed: "writeFailed"
        case .storageFailed: "storageFailed"
        }
    }

    /// Runs the steps against a fresh reassembler and returns one result per step.
    private static func run(_ steps: [Obj], budget: UInt64?) throws -> [Obj] {
        SealingTestSupport.install()
        let r = AttachmentReassembler(namespace: Data("vec".utf8), inFlightByteBudget: budget ?? AttachmentReassembler.globalInFlightByteBudget)
        var touched: [(Data, Data)] = []
        var out: [Obj] = []
        for s in steps {
            switch s["op"] as! String {
            case "feed":
                let peer = unhex(s["peer"] as! String), aid = unhex(s["attachment_id"] as! String)
                touched.append((peer, aid))
                let env = FileChunkEnvelope(
                    attachmentId: aid, totalSize: UInt64(s["total_size"] as! Int), chunkIndex: UInt32(s["chunk_index"] as! Int),
                    chunkCount: UInt32(s["chunk_count"] as! Int), mime: s["mime"] as! String, filename: s["filename"] as! String,
                    chunkBytes: payload(s["len"] as! Int, s["fill"] as! Int),
                )
                switch r.feed(envelope: env, fromPeer: peer, now: Date(timeIntervalSince1970: TimeInterval(s["now"] as! Int))) {
                case .progress(let got, let expected): out.append(["r": "progress", "received": got, "expected": expected])
                case .rejected(let reason): out.append(["r": "rejected", "reason": reasonName(reason)])
                case .complete(let c):
                    let bytes = try SealingTestSupport.read(c.url)
                    out.append(["r": "complete", "filename": c.sanitizedFilename, "mime": c.mime, "total_size": c.totalSize, "tier": c.tier.rawValue,
                                "len": bytes.count, "sha256": sha(bytes), "attachment_id": hex(c.attachmentId)])
                }
            case "stale":
                let list = r.staleEntries(now: Date(timeIntervalSince1970: TimeInterval(s["now"] as! Int)))
                    .map { ["peer": hex($0.peer), "attachment_id": hex($0.attachmentId), "filename": $0.claimedFilename] }
                    .sorted { ($0["peer"]! + $0["attachment_id"]!) < ($1["peer"]! + $1["attachment_id"]!) }
                out.append(["r": "stale", "entries": list])
            case "discard":
                let peer = unhex(s["peer"] as! String), aid = unhex(s["attachment_id"] as! String)
                touched.append((peer, aid))
                r.discard(peer: peer, attachmentId: aid)
                out.append(["r": "ok"])
            default: fatalError("unknown step")
            }
        }
        // Leave no directory behind: `discard` removes the per attachment directory (also of completed files).
        for (peer, aid) in touched { r.discard(peer: peer, attachmentId: aid) }
        return out
    }

    private static func walk(_ v: inout [Obj], _ name: String, budget: UInt64? = nil, _ steps: [Obj]) throws {
        var input: Obj = ["steps": steps]
        if let budget { input["budget"] = budget }
        v.append(vec("walk_\(name)", "reassemble", input, try run(steps, budget: budget)))
    }

    private static func reassembler(_ v: inout [Obj]) throws {
        let ttl = 86_400
        let t0 = 1_000_000
        // f: sender 1, time t0, id 1. g: all three given. h: sender and id given, time t0.
        func g(_ peer: UInt8, _ now: Int, aid: Int, _ idx: Int, of count: Int, total: Int, len: Int, fill: Int = 1,
               mime: String = "application/octet-stream", filename: String = "f.bin") -> Obj {
            Self.feedStep(peer: peer, now: now, aid: aid, idx: idx, count: count, total: total, len: len, fill: fill, mime: mime, filename: filename)
        }
        func h(_ peer: UInt8, aid: Int, _ idx: Int, of count: Int, total: Int, len: Int, fill: Int = 1,
               mime: String = "application/octet-stream", filename: String = "f.bin") -> Obj {
            g(peer, t0, aid: aid, idx, of: count, total: total, len: len, fill: fill, mime: mime, filename: filename)
        }
        func f(_ idx: Int, of count: Int, total: Int, len: Int, fill: Int = 1,
               mime: String = "application/octet-stream", filename: String = "f.bin") -> Obj {
            g(1, t0, aid: 1, idx, of: count, total: total, len: len, fill: fill, mime: mime, filename: filename)
        }

        // The happy paths.
        try walk(&v, "single_chunk", [f(0, of: 1, total: 5, len: 5)])
        try walk(&v, "empty_file", [f(0, of: 1, total: 0, len: 0, mime: "text/plain", filename: "empty.txt")])
        try walk(&v, "in_order_3", [f(0, of: 3, total: 30, len: 10, fill: 1), f(1, of: 3, total: 30, len: 10, fill: 2), f(2, of: 3, total: 30, len: 10, fill: 3)])
        try walk(&v, "out_of_order_3", [f(2, of: 3, total: 30, len: 10, fill: 3), f(0, of: 3, total: 30, len: 10, fill: 1), f(1, of: 3, total: 30, len: 10, fill: 2)])
        try walk(&v, "uneven_chunk_sizes", [f(1, of: 3, total: 25, len: 20, fill: 2), f(2, of: 3, total: 25, len: 0, fill: 3), f(0, of: 3, total: 25, len: 5, fill: 1)])
        try walk(&v, "reverse_40", (0..<40).reversed().map { f($0, of: 40, total: 400, len: 10, fill: $0) })
        try walk(&v, "real_chunk_size", [f(1, of: 2, total: 65_536 + 100, len: 100, fill: 4), f(0, of: 2, total: 65_536 + 100, len: 65_536, fill: 5)])
        try walk(&v, "complete_sanitizes_and_classifies", [
            f(0, of: 1, total: 3, len: 3, mime: "application/pdf", filename: "../r\u{202E}gpj.pdf"),
            h(1, aid: 2, 0, of: 1, total: 3, len: 3, mime: "", filename: ""),
            h(1, aid: 3, 0, of: 1, total: 3, len: 3, mime: "image/png", filename: " .bashrc.PNG"),
            h(1, aid: 4, 0, of: 1, total: 3, len: 3, mime: "x/y", filename: "setup.EXE"),
            h(1, aid: 5, 0, of: 1, total: 3, len: 3, mime: "image/svg+xml", filename: "a.svg"),
            h(1, aid: 6, 0, of: 1, total: 3, len: 3, mime: "application/zip", filename: String(repeating: "\u{1F600}", count: 100) + ".zip"),
        ])
        // Progress counts.
        try walk(&v, "progress_counts", [f(0, of: 5, total: 50, len: 10), f(3, of: 5, total: 50, len: 10), f(4, of: 5, total: 50, len: 10), f(1, of: 5, total: 50, len: 10), f(2, of: 5, total: 50, len: 10)])

        // Duplicates, conflicts and bad indices.
        try walk(&v, "duplicate_chunk", [f(0, of: 2, total: 20, len: 10), f(0, of: 2, total: 20, len: 10), f(0, of: 2, total: 20, len: 10, fill: 9), f(1, of: 2, total: 20, len: 10)])
        for (n, change) in [
            ("total", f(1, of: 2, total: 21, len: 10)), ("count", f(1, of: 3, total: 20, len: 10)), ("filename", f(1, of: 2, total: 20, len: 10, filename: "g.bin")),
            ("mime", f(1, of: 2, total: 20, len: 10, mime: "text/plain")), ("filename_case", f(1, of: 2, total: 20, len: 10, filename: "F.bin")),
            ("filename_unsanitized_equal", f(1, of: 2, total: 20, len: 10, filename: "f.bin")),
        ] as [(String, Obj)] {
            try walk(&v, "conflict_\(n)", [f(0, of: 2, total: 20, len: 10), change, f(1, of: 2, total: 20, len: 10)])
        }
        try walk(&v, "index_out_of_range_new", [f(2, of: 2, total: 20, len: 10), f(0, of: 2, total: 20, len: 10), f(1, of: 2, total: 20, len: 10)])
        try walk(&v, "index_out_of_range_open", [f(0, of: 2, total: 20, len: 10), f(2, of: 2, total: 20, len: 10), f(7, of: 2, total: 20, len: 10), f(1, of: 2, total: 20, len: 10)])
        try walk(&v, "index_equals_count_zero_count", [f(0, of: 0, total: 0, len: 0)])

        // A foreign sender with the same attachment id has its own transfer, never overwrites or erases.
        try walk(&v, "foreign_sender_same_id_interleaved", [
            g(1, 100, aid: 9, 0, of: 2, total: 20, len: 10, fill: 1, filename: "a.bin"), g(2, 101, aid: 9, 0, of: 2, total: 20, len: 10, fill: 50, filename: "b.bin"),
            g(2, 102, aid: 9, 1, of: 2, total: 20, len: 10, fill: 60, filename: "b.bin"), g(1, 103, aid: 9, 1, of: 2, total: 20, len: 10, fill: 2, filename: "a.bin"),
        ])
        try walk(&v, "foreign_sender_other_shape", [
            g(1, 100, aid: 9, 0, of: 2, total: 20, len: 10), g(2, 101, aid: 9, 0, of: 5, total: 999, len: 10, mime: "x/y", filename: "other.pdf"),
            g(1, 102, aid: 9, 1, of: 2, total: 20, len: 10), g(2, 103, aid: 9, 1, of: 5, total: 999, len: 10, mime: "x/y", filename: "other.pdf"),
        ])
        try walk(&v, "foreign_sender_after_complete", [
            g(1, 100, aid: 9, 0, of: 1, total: 4, len: 4), g(2, 101, aid: 9, 0, of: 1, total: 4, len: 4, fill: 9), g(1, 102, aid: 9, 0, of: 1, total: 4, len: 4),
            g(2, 103, aid: 9, 0, of: 1, total: 4, len: 4),
        ])
        try walk(&v, "foreign_sender_discard_scope", [
            g(1, 100, aid: 9, 0, of: 2, total: 20, len: 10), g(2, 100, aid: 9, 0, of: 2, total: 20, len: 10), discardStep(peer: 1, aid: 9),
            g(2, 101, aid: 9, 1, of: 2, total: 20, len: 10), g(1, 101, aid: 9, 1, of: 2, total: 20, len: 10),
        ])
        try walk(&v, "foreign_sender_conflicting_fields_dont_clash", [
            g(1, 100, aid: 9, 0, of: 2, total: 20, len: 10, filename: "a"), g(2, 100, aid: 9, 0, of: 2, total: 30, len: 10, filename: "b"),
            g(1, 101, aid: 9, 1, of: 2, total: 30, len: 10, filename: "a"), g(2, 101, aid: 9, 1, of: 2, total: 30, len: 20, filename: "b"),
        ])

        // Replays of a completed transfer, around the 24 h edge.
        for (n, delta) in [("1s", 1), ("ttl_minus_1", ttl - 1), ("ttl", ttl), ("ttl_plus_1", ttl + 1), ("two_ttl", 2 * ttl)] {
            try walk(&v, "completed_replay_\(n)", [
                g(1, t0, aid: 4, 0, of: 2, total: 6, len: 3), g(1, t0 + 5, aid: 4, 1, of: 2, total: 6, len: 3),
                g(1, t0 + 5 + delta, aid: 4, 0, of: 2, total: 6, len: 3, fill: 7), g(1, t0 + 6 + delta, aid: 4, 1, of: 2, total: 6, len: 3, fill: 8),
            ])
        }
        try walk(&v, "completed_replay_different_shape", [
            g(1, t0, aid: 4, 0, of: 1, total: 3, len: 3), g(1, t0 + 1, aid: 4, 0, of: 2, total: 6, len: 3, filename: "z"), g(1, t0 + 1, aid: 4, 1, of: 2, total: 6, len: 3, filename: "z"),
        ])
        try walk(&v, "completed_memo_is_reaped_by_a_chunk_of_another_transfer", [
            g(1, t0, aid: 4, 0, of: 1, total: 3, len: 3), g(1, t0 + ttl + 10, aid: 5, 0, of: 2, total: 6, len: 3), g(1, t0 + ttl + 11, aid: 4, 0, of: 1, total: 3, len: 3, fill: 3),
        ])

        // Size rules at completion.
        try walk(&v, "size_mismatch_smaller", [f(0, of: 2, total: 20, len: 10), f(1, of: 2, total: 20, len: 9), f(0, of: 2, total: 20, len: 10), f(1, of: 2, total: 20, len: 10)])
        try walk(&v, "size_mismatch_larger", [f(0, of: 2, total: 20, len: 10), f(1, of: 2, total: 20, len: 11), f(1, of: 2, total: 20, len: 10)])
        try walk(&v, "size_mismatch_after_failure_not_remembered", [
            f(0, of: 1, total: 4, len: 5, filename: "x"), f(0, of: 1, total: 5, len: 5, filename: "x"),
        ])
        try walk(&v, "size_mismatch_single_chunk_total_larger", [f(0, of: 1, total: 6, len: 5), f(0, of: 1, total: 6, len: 6)])
        try walk(&v, "chunk_larger_than_total", [f(0, of: 2, total: 5, len: 6), f(0, of: 2, total: 5, len: 5), f(1, of: 2, total: 5, len: 0)])
        try walk(&v, "chunk_equal_total", [f(0, of: 2, total: 5, len: 5), f(1, of: 2, total: 5, len: 0)])
        try walk(&v, "total_zero_with_bytes", [f(0, of: 1, total: 0, len: 1)])
        try walk(&v, "oversized_chunk_midway_leaves_transfer", [f(0, of: 3, total: 12, len: 4), f(1, of: 3, total: 12, len: 13), f(1, of: 3, total: 12, len: 4), f(2, of: 3, total: 12, len: 4)])
        try walk(&v, "size_mismatch_then_replay_allowed", [f(0, of: 2, total: 4, len: 3), f(1, of: 2, total: 4, len: 3), f(0, of: 2, total: 6, len: 3, fill: 2), f(1, of: 2, total: 6, len: 3, fill: 2)])

        // Per peer cap of 32 open transfers.
        var cap: [Obj] = (1...32).map { g(1, t0, aid: $0, 0, of: 2, total: 10, len: 5) }
        cap.append(g(1, t0, aid: 33, 0, of: 2, total: 10, len: 5))
        cap.append(g(1, t0, aid: 33, 1, of: 2, total: 10, len: 5))
        cap.append(g(2, t0, aid: 33, 0, of: 2, total: 10, len: 5))
        cap.append(g(1, t0, aid: 1, 1, of: 2, total: 10, len: 5))
        cap.append(g(1, t0, aid: 33, 0, of: 2, total: 10, len: 5))
        cap.append(g(1, t0, aid: 34, 0, of: 2, total: 10, len: 5))
        cap.append(discardStep(peer: 1, aid: 2))
        cap.append(g(1, t0, aid: 34, 0, of: 2, total: 10, len: 5))
        try walk(&v, "per_peer_cap_32", cap)
        // A rejected opening chunk must not take a slot.
        var capReject: [Obj] = (1...31).map { g(1, t0, aid: $0, 0, of: 2, total: 10, len: 5) }
        capReject.append(g(1, t0, aid: 40, 0, of: 2, total: 5, len: 6)) // chunk larger than total: rejected, no slot taken
        capReject.append(g(1, t0, aid: 41, 2, of: 2, total: 10, len: 5)) // index out of range: rejected, no slot taken
        capReject.append(g(1, t0, aid: 32, 0, of: 2, total: 10, len: 5))
        capReject.append(g(1, t0, aid: 33, 0, of: 2, total: 10, len: 5))
        capReject.append(g(1, t0, aid: 40, 0, of: 2, total: 6, len: 5))
        try walk(&v, "per_peer_cap_rejected_opening_chunk_takes_no_slot", capReject)
        // Completed transfers free their slot at once.
        var capDone: [Obj] = (1...32).map { g(1, t0, aid: $0, 0, of: 2, total: 10, len: 5) }
        capDone.append(g(1, t0, aid: 1, 1, of: 2, total: 10, len: 5))
        capDone.append(g(1, t0, aid: 40, 0, of: 2, total: 10, len: 5))
        capDone.append(g(1, t0, aid: 41, 0, of: 2, total: 10, len: 5))
        try walk(&v, "per_peer_cap_completion_frees_slot", capDone)
        var capSingle: [Obj] = (1...32).map { g(1, t0, aid: $0, 0, of: 1, total: 2, len: 2) } // all complete at once
        capSingle.append(g(1, t0, aid: 33, 0, of: 2, total: 10, len: 5))
        try walk(&v, "per_peer_cap_complete_transfers_not_counted", capSingle)

        // Global in flight budget (tiny budget so the boundary is cheap).
        for (n, len) in [("n_minus_1", 99), ("n", 100), ("n_plus_1", 101)] {
            try walk(&v, "budget_first_chunk_\(n)", budget: 100, [f(0, of: 3, total: 300, len: len), f(0, of: 3, total: 300, len: len), f(1, of: 3, total: 300, len: 1)])
        }
        try walk(&v, "budget_fills_exactly_then_blocks", budget: 100, [
            h(1, aid: 1, 0, of: 3, total: 100, len: 40), h(1, aid: 1, 1, of: 3, total: 100, len: 40),
            h(2, aid: 2, 0, of: 2, total: 40, len: 21), h(2, aid: 2, 0, of: 2, total: 40, len: 20),
            h(1, aid: 1, 2, of: 3, total: 100, len: 20), h(2, aid: 2, 1, of: 2, total: 40, len: 20),
        ])
        try walk(&v, "budget_completion_frees_bytes", budget: 100, [
            h(1, aid: 1, 0, of: 2, total: 100, len: 50), h(2, aid: 2, 0, of: 1, total: 50, len: 50), h(3, aid: 3, 0, of: 1, total: 50, len: 50),
            h(1, aid: 1, 1, of: 2, total: 100, len: 50), h(3, aid: 3, 0, of: 1, total: 50, len: 50),
        ])
        try walk(&v, "budget_discard_frees_bytes", budget: 100, [
            h(1, aid: 1, 0, of: 2, total: 200, len: 100), h(2, aid: 2, 0, of: 2, total: 200, len: 1), discardStep(peer: 1, aid: 1), h(2, aid: 2, 0, of: 2, total: 200, len: 1),
        ])
        try walk(&v, "budget_rejected_chunk_takes_nothing", budget: 100, [
            h(1, aid: 1, 0, of: 4, total: 400, len: 60), h(1, aid: 1, 1, of: 4, total: 400, len: 41), h(1, aid: 1, 1, of: 4, total: 400, len: 40), h(1, aid: 1, 2, of: 4, total: 400, len: 1),
        ])
        try walk(&v, "budget_rejected_opening_chunk_leaves_no_transfer", budget: 10, [
            h(1, aid: 1, 0, of: 2, total: 100, len: 11), h(1, aid: 1, 0, of: 2, total: 100, len: 10), h(1, aid: 1, 1, of: 2, total: 100, len: 1), staleStep(now: t0 + ttl + 1),
        ])
        try walk(&v, "budget_zero", budget: 0, [f(0, of: 1, total: 0, len: 0), h(1, aid: 2, 0, of: 1, total: 1, len: 1)])
        // Re-sent chunks with the same bytes are duplicates and cost nothing.
        try walk(&v, "budget_duplicate_costs_nothing", budget: 50, [f(0, of: 2, total: 100, len: 50), f(0, of: 2, total: 100, len: 50), f(1, of: 2, total: 100, len: 1)])

        // Expiry: only a pure listing, 24 h after the FIRST chunk.
        try walk(&v, "stale_edges", [
            g(1, t0, aid: 1, 0, of: 2, total: 10, len: 5, filename: "first.bin"), staleStep(now: t0 + ttl - 1), staleStep(now: t0 + ttl), staleStep(now: t0 + ttl + 1),
            staleStep(now: t0 - 5), staleStep(now: t0),
        ])
        try walk(&v, "stale_not_extended_by_later_chunks", [
            g(1, t0, aid: 1, 0, of: 3, total: 15, len: 5), g(1, t0 + 50_000, aid: 1, 1, of: 3, total: 15, len: 5), staleStep(now: t0 + ttl), staleStep(now: t0 + ttl + 1),
        ])
        try walk(&v, "stale_still_accepts_chunks_until_discarded", [
            g(1, t0, aid: 1, 0, of: 2, total: 10, len: 5), staleStep(now: t0 + ttl + 1000), g(1, t0 + ttl + 1000, aid: 1, 1, of: 2, total: 10, len: 5), staleStep(now: t0 + ttl + 1000),
        ])
        try walk(&v, "stale_discard_then_fresh", [
            g(1, t0, aid: 1, 0, of: 2, total: 10, len: 5), staleStep(now: t0 + ttl + 1), discardStep(peer: 1, aid: 1), staleStep(now: t0 + ttl + 1),
            g(1, t0 + ttl + 2, aid: 1, 1, of: 2, total: 10, len: 5), g(1, t0 + ttl + 3, aid: 1, 0, of: 2, total: 10, len: 5), staleStep(now: t0 + ttl + 3),
        ])
        try walk(&v, "stale_multiple_sorted", [
            g(2, t0, aid: 7, 0, of: 2, total: 10, len: 5, filename: "b"), g(1, t0 + 10, aid: 8, 0, of: 2, total: 10, len: 5, filename: "c"),
            g(1, t0 + 20, aid: 3, 0, of: 2, total: 10, len: 5, filename: "a"), g(1, t0 + 30_000, aid: 4, 0, of: 2, total: 10, len: 5, filename: "late"),
            staleStep(now: t0 + ttl + 15), staleStep(now: t0 + ttl + 25), staleStep(now: t0 + ttl + 40_000),
        ])
        try walk(&v, "stale_completed_not_listed", [
            g(1, t0, aid: 1, 0, of: 1, total: 5, len: 5), staleStep(now: t0 + 10 * ttl),
        ])
        try walk(&v, "stale_unsanitized_filename_reported", [
            g(1, t0, aid: 1, 0, of: 2, total: 10, len: 5, filename: "../x\u{202E}y"), staleStep(now: t0 + ttl + 1),
        ])
        try walk(&v, "discard_unknown_and_twice", [discardStep(peer: 1, aid: 1), h(1, aid: 1, 0, of: 2, total: 10, len: 5), discardStep(peer: 1, aid: 1), discardStep(peer: 1, aid: 1), h(1, aid: 1, 0, of: 2, total: 10, len: 5)])
        try walk(&v, "discard_completed_does_not_reopen", [
            h(1, aid: 1, 0, of: 1, total: 5, len: 5), discardStep(peer: 1, aid: 1), h(1, aid: 1, 0, of: 1, total: 5, len: 5),
        ])
        // The identity of a transfer is the peer bytes and the id, so a prefix trick cannot merge two keys.
        let p1: Obj = ["op": "feed", "peer": hex(Data([1, 2])), "now": t0, "attachment_id": hex(seq(1, 16)), "chunk_index": 0, "chunk_count": 2, "total_size": 10,
                       "mime": "m", "filename": "f", "len": 5, "fill": 1]
        var p2 = p1; p2["peer"] = hex(Data([1])); p2["attachment_id"] = hex(Data([2]) + seq(1, 15))
        try walk(&v, "key_is_peer_plus_id_without_ambiguity_for_fixed_ids", [p1, p2, p1])
    }

    // MARK: the whole set

    private static func build() throws -> [Obj] {
        var v: [Obj] = []
        constants(&v)
        codec(&v)
        splitVectors(&v)
        sanitizerVectors(&v)
        tierVectors(&v)
        try reassembler(&v)
        return v
    }

    private static func render() throws -> Data {
        let doc: Obj = [
            "format": 1,
            "generator": "pizzini/pizziniTests/AttachmentGoldenVectorTests.swift",
            "spec": "pizzini/pizzini/Attachments/FileChunkEnvelope.swift, AttachmentReassembler.swift, AttachmentTier.swift, FilenameSanitizer.swift",
            "vectors": try build(),
        ]
        var data = try JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        data.append(0x0A)
        return data
    }

    /// `<repo>/client-core/tests/vectors/client_attachments.json`, found from this source file.
    private static var vectorFile: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("client-core/tests/vectors/client_attachments.json")
    }

    // MARK: tests

    @Test("the committed vector file is what Swift produces today")
    func committedFileMatchesSwift() throws {
        let fresh = try Self.render()
        let record = ProcessInfo.processInfo.environment["PIZZINI_RECORD_VECTORS"] != nil
        if record || !FileManager.default.fileExists(atPath: Self.vectorFile.path) {
            try fresh.write(to: Self.vectorFile)
            // A first recording is not a pass: review the file, commit it, run again.
            #expect(record, "client_attachments.json did not exist and was written; review and commit it")
            return
        }
        let committed = try Data(contentsOf: Self.vectorFile)
        #expect(fresh == committed, "attachment output changed: re-record with PIZZINI_RECORD_VECTORS=1 and review the diff")
    }

    @Test("vector inputs are real: spot checks against hand written layouts")
    func spotChecks() throws {
        // The wire layout by hand.
        let e = FileChunkEnvelope(attachmentId: Data(repeating: 1, count: 16), totalSize: 9, chunkIndex: 2, chunkCount: 3, mime: "m", filename: "ab", chunkBytes: Data([7, 8]))
        let wire = e.encode()
        #expect(wire == Data(repeating: 1, count: 16) + Data([0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 2, 0, 0, 0, 3, 0, 1, 0x6D, 0, 2, 0x61, 0x62, 7, 8]))
        #expect(try FileChunkEnvelope.decode(wire) == e)
        // The sanitizer is idempotent on the cases that were not before the fix.
        for s in [" .bashrc", "  .hidden", String(repeating: "a", count: 254) + " b", "x." + String(repeating: "\u{1F600}", count: 100)] {
            let once = FilenameSanitizer.sanitize(s)
            #expect(FilenameSanitizer.sanitize(once) == once, "not idempotent: \(s)")
            #expect(once.utf8.count <= FilenameSanitizer.maxLength, "over the byte cap: \(s)")
        }
        #expect(FilenameSanitizer.sanitize(" .bashrc") == "bashrc")
        // Splitting then decoding then joining returns the file.
        let data = Self.payload(2 * FileChunkEnvelope.maxChunkPlaintextBytes + 5, 3)
        guard case .success(let envs) = FileChunkEnvelope.split(attachmentId: Data(repeating: 2, count: 16), mime: "m", filename: "f", bytes: data) else {
            Issue.record("split failed"); return
        }
        #expect(envs.count == 3)
        var joined = Data()
        for env in envs { joined.append(try FileChunkEnvelope.decode(env.encode()).chunkBytes) }
        #expect(joined == data)
        let build = try Self.build()
        #expect(build.count > 400, "got \(build.count) vectors")
        #expect(Set(build.compactMap { $0["name"] as? String }).count == build.count, "vector names are unique")
    }
}
