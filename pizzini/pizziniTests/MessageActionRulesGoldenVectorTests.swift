import Foundation
import Testing
@testable import pizzini

/// Golden vectors for the message action rules of the shared Rust client core (docs/ANDROID.md 3.4, PROTOCOL 11.7),
/// recorded from the live Swift code: `MessageActionRules`, `MessageActionLedger` and `MessageActionFlow` (the receive
/// and send decisions that `ChatStore+MessageActions.swift` calls and then persists).
///
/// A vector is a scenario: a chat (1:1 or group), the rows it starts with, the outbox entries it starts with and a walk of
/// events (a row arrives, an action arrives as wire bytes, a local send, an ack, a clock step) with the exact outcome of
/// every step and the final rows, ledger, outbox and tracker. Times are whole milliseconds. Rows are numbered
/// (the Swift row id is a UUID built from the number).
///
/// `client-core/tests/vectors/client_actions.json` is what Swift produces for the inputs below;
/// `client-core/tests/actions_vectors.rs` replays every scenario against `client-core/src/actions.rs` and compares the
/// result byte for byte. Swift is the specification: when Rust disagrees, Rust is wrong unless the case is in the
/// replay's `KNOWN_DIVERGENCES`.
///
/// Re-record on purpose after a behavior change:
///
///     TEST_RUNNER_PIZZINI_RECORD_VECTORS=1 xcodebuild test ... \
///         -only-testing:pizziniTests/MessageActionRulesGoldenVectorTests
@Suite("Message action rules: golden vectors for the shared Rust client core")
struct MessageActionRulesGoldenVectorTests {
    private typealias Obj = [String: Any]

    // MARK: plumbing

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
    private static func hexOrNull(_ d: Data?) -> Any { d.map { hex($0) } ?? NSNull() }
    private static func optData(_ v: Any?) -> Data? { (v as? String).map { unhex($0) } }
    private static func ms(_ d: Date) -> Int { Int((d.timeIntervalSince1970 * 1000).rounded()) }
    private static func date(ms: Int) -> Date { Date(timeIntervalSince1970: TimeInterval(ms) / 1000) }
    private static func msOrNull(_ d: Date?) -> Any { d.map { ms($0) } ?? NSNull() }
    private static func dateOrNil(_ v: Any?) -> Date? { (v as? Int).map { date(ms: $0) } }
    private static func vec(_ name: String, _ op: String, _ input: Obj, _ out: Any?) -> Obj {
        ["name": name, "op": op, "in": input, "out": out ?? NSNull()]
    }

    private static let T0 = 1_800_000_000_000
    private static let H48 = 48 * 60 * 60 * 1000
    private static func id16(_ n: Int) -> Data { Data(repeating: UInt8(n & 255), count: 16) }
    private static func who(_ n: Int) -> Data { Data(repeating: UInt8(n & 255), count: 33) }
    private static func seq(_ from: Int, _ count: Int) -> Data { Data((0..<count).map { UInt8(truncatingIfNeeded: from + $0) }) }
    private static let A = who(0xA1), B = who(0xB2), C = who(0xC3)
    private static let GID = id16(0x6E)

    // MARK: row and action JSON

    private static func uuid(_ n: Int) -> UUID { UUID(uuidString: String(format: "00000000-0000-0000-0000-%012d", n))! }
    private static func rowNum(_ u: UUID) -> Int { Int(u.uuidString.suffix(12))! }

    private static func row(
        _ id: Int, side: String = "peer", kind: String = "text", text: String = "", ts: Int = T0,
        mid: Data? = nil, att: (Data, String?)? = nil, sender: Data? = nil, gmid: Data? = nil, reply: Data? = nil,
        edited: Int? = nil, deleted: Int? = nil, reactions: [Obj] = [], ref: Data? = nil, refInputs: Obj? = nil,
    ) -> Obj {
        var o: Obj = [
            "id": id, "side": side, "kind": kind, "text": text, "ts": ts, "mid": hexOrNull(mid),
            "sender": hexOrNull(sender), "gmid": hexOrNull(gmid), "reply": hexOrNull(reply),
            "edited": edited as Any? ?? NSNull(), "deleted": deleted as Any? ?? NSNull(),
            "reactions": reactions, "ref": hexOrNull(ref),
        ]
        o["att"] = att.map { ["id": hex($0.0), "path": $0.1 as Any? ?? NSNull()] as Obj } ?? NSNull()
        if let refInputs { o["ref_inputs"] = refInputs }
        return o
    }

    private static func persisted(_ o: Obj) -> PersistedMessage {
        let kindName = o["kind"] as! String
        let kind: ChatMessageKind = kindName == "system" ? .system : kindName == "attachment" ? .attachment : kindName == "prekey" ? .preKey : .whisper
        let att = (o["att"] as? Obj).map {
            AttachmentInfo(
                attachmentId: unhex($0["id"] as! String), filename: "f", byteSize: 1, mime: "application/octet-stream",
                tier: .textFamily, sandboxRelativePath: $0["path"] as? String, isInbound: true,
            )
        }
        var m = PersistedMessage(
            id: uuid(o["id"] as! Int), side: (o["side"] as! String) == "me" ? .me : .peer, text: o["text"] as! String,
            kind: kind, bytes: 1, timestamp: date(ms: o["ts"] as! Int), messageId: optData(o["mid"]), attachment: att,
            senderPeerId: optData(o["sender"]), groupMessageId: optData(o["gmid"]), replyTo: optData(o["reply"]),
            refId: optData(o["ref"]),
        )
        m.editedAt = dateOrNil(o["edited"])
        m.deletedAt = dateOrNil(o["deleted"])
        m.reactions = (o["reactions"] as! [Obj]).map {
            MessageReaction(reactor: unhex($0["reactor"] as! String), emoji: $0["emoji"] as! String, at: date(ms: $0["at"] as! Int))
        }
        return m
    }

    private static func rowJSON(_ m: PersistedMessage) -> Obj {
        let kind = m.kind == .system ? "system" : m.kind == .attachment ? "attachment" : "text"
        return [
            "id": rowNum(m.id), "side": m.side == .me ? "me" : "peer", "kind": kind, "text": m.text, "ts": ms(m.timestamp),
            "mid": hexOrNull(m.messageId),
            "att": m.attachment.map { ["id": hex($0.attachmentId), "path": $0.sandboxRelativePath as Any? ?? NSNull()] as Obj } as Any? ?? NSNull(),
            "sender": hexOrNull(m.senderPeerId), "gmid": hexOrNull(m.groupMessageId), "reply": hexOrNull(m.replyTo),
            "edited": msOrNull(m.editedAt), "deleted": msOrNull(m.deletedAt),
            "reactions": m.reactions.map { ["reactor": hex($0.reactor), "emoji": $0.emoji, "at": ms($0.at)] as Obj },
            "ref": hexOrNull(m.refId),
        ]
    }

    private static func reaction(_ who: Data, _ emoji: String, _ at: Int) -> Obj { ["reactor": hex(who), "emoji": emoji, "at": at] }

    private static func edit(_ t: Data, _ text: String) -> Obj { ["type": "edit", "target": hex(t), "text": text] }
    private static func reply(_ t: Data, _ text: String) -> Obj { ["type": "reply", "target": hex(t), "text": text] }
    private static func del(_ t: Data) -> Obj { ["type": "delete", "target": hex(t)] }
    private static func react(_ t: Data, _ emoji: String?) -> Obj { ["type": "reaction", "target": hex(t), "emoji": emoji as Any? ?? NSNull()] }

    private static func action(_ o: Obj) -> MessageAction {
        let t = unhex(o["target"] as! String)
        switch o["type"] as! String {
        case "reply": return .reply(target: t, text: o["text"] as! String)
        case "edit": return .edit(target: t, text: o["text"] as! String)
        case "delete": return .deleteForEveryone(target: t)
        default: return .reaction(target: t, emoji: o["emoji"] as? String)
        }
    }

    // MARK: steps

    /// An action arrives as wire bytes: `kind || body` (1:1) or the tagged group plaintext. `stamp` defaults to `now`.
    private static func W(_ now: Int, _ author: Data, _ a: Obj, stamp: Int? = nil, group: Bool = false) -> Obj {
        let act = action(a)
        let st = UInt64(stamp ?? now)
        let bytes = group
            ? try! MessageActionCodec.encodeGroupPlaintext(act, sentAtMs: st)
            : try! MessageActionCodec.encodeInner(act, sentAtMs: st)
        return ["op": "wire", "now": now, "author": hex(author), "wire": hex(bytes)]
    }
    private static func rawWire(_ now: Int, _ author: Data, _ bytes: Data) -> Obj {
        ["op": "wire", "now": now, "author": hex(author), "wire": hex(bytes)]
    }
    private static func ROW(_ now: Int, _ r: Obj) -> Obj { ["op": "row", "now": now, "row": r] }
    private static func SEND(_ now: Int, _ a: Obj, _ mid: Data, ship: Bool = true) -> Obj {
        ["op": "send", "now": now, "action": a, "message_id": hex(mid), "ship": ship]
    }
    private static func DELETE_ALL(_ now: Int, rowId: Int, _ mid: Data) -> Obj {
        ["op": "delete_everyone", "now": now, "row_id": rowId, "message_id": hex(mid)]
    }
    private static func ACK(_ now: Int, _ id: Data) -> Obj { ["op": "ack", "now": now, "id": hex(id)] }
    private static func PRUNE(_ now: Int) -> Obj { ["op": "prune", "now": now] }

    private static func entryJSON(_ id: Data, delivered: Bool = false, failed: Bool = false, attachment: Data? = nil, group: Data? = nil) -> Obj {
        ["id": hex(id), "delivered": delivered, "failed": failed, "attachment_id": hexOrNull(attachment), "group_message_id": hexOrNull(group)]
    }

    private static func entry(_ o: Obj, sentAt: Date) -> OutboxEntry {
        OutboxEntry(
            messageId: unhex(o["id"] as! String), recipientPeerId: Data(repeating: 9, count: 33), sealedCiphertext: Data([1]),
            token: Data(), ttl: 3_600, sentAt: sentAt, retries: 0,
            deliveredAt: (o["delivered"] as? Bool) == true ? sentAt : nil,
            failedAt: (o["failed"] as? Bool) == true ? sentAt : nil, relayedAt: nil,
            attachmentId: optData(o["attachment_id"]), groupMessageId: optData(o["group_message_id"]),
        )
    }

    // MARK: the runner (the Rust replay implements the same walk)

    private static func outcomeName(_ o: MessageActionOutcome) -> String {
        switch o {
        case .applied: return "applied"
        case .ignored(let r):
            switch r {
            case .unknownTarget: return "ignored:unknown_target"
            case .stale: return "ignored:stale"
            case .outsideWindow: return "ignored:outside_window"
            case .alreadyDeleted: return "ignored:already_deleted"
            case .notEditable: return "ignored:not_editable"
            case .invalid: return "ignored:invalid"
            }
        }
    }

    private static func resultJSON(_ r: MessageActionResult) -> Obj {
        [
            "outcome": outcomeName(r.outcome),
            "changed": r.changedRowId.map { rowNum($0) } as Any? ?? NSNull(),
            "removed": r.removedAttachment.map { hex($0.attachmentId) + "|" + ($0.sandboxRelativePath ?? "") } as Any? ?? NSNull(),
        ]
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

    private static func ledgerJSON(_ l: MessageActionLedger) -> Obj {
        let t = l.tombstones.map { ["scope": hex($0.scope), "ref": hex($0.ref), "author": hex($0.author), "expires": ms($0.expiresAt)] as Obj }
            .sorted { "\($0["scope"]!)\($0["ref"]!)\($0["author"]!)" < "\($1["scope"]!)\($1["ref"]!)\($1["author"]!)" }
        let p = l.pending.map {
            ["scope": hex($0.scope), "target": hex($0.target), "author": hex($0.author), "kind": $0.kind.rawValue,
             "text": $0.text as Any? ?? NSNull(), "sent_at": ms($0.sentAt), "expires": ms($0.expiresAt)] as Obj
        }
        .sorted { "\($0["scope"]!)\($0["target"]!)\($0["author"]!)\($0["kind"]!)" < "\($1["scope"]!)\($1["target"]!)\($1["author"]!)\($1["kind"]!)" }
        return ["tombstones": t, "pending": p]
    }

    private static func runScenario(_ input: Obj) -> Obj {
        let sc = input["scope"] as! Obj
        let scope = unhex(sc["id"] as! String)
        let inGroup = sc["group"] as! Bool
        let queueTTL: TimeInterval = inGroup ? MessageActionLedger.maxRetention : TimeInterval(sc["ttl"] as! Int)
        var log = (input["log"] as! [Obj]).map(persisted)
        var ledger = MessageActionLedger()
        var entries: [Data: OutboxEntry] = [:]
        for e in input["outbox"] as! [Obj] {
            let en = entry(e, sentAt: date(ms: T0))
            entries[en.messageId] = en
        }
        var tracker: [String: Data] = [:]
        var out: [Obj] = []
        for s in input["steps"] as! [Obj] {
            let now = date(ms: (s["now"] as? Int) ?? T0)
            switch s["op"] as! String {
            case "row":
                let arrival = MessageActionFlow.receiveRow(
                    persisted(s["row"] as! Obj), log: &log, ledger: &ledger, scope: scope, inGroup: inGroup, now: now, queueTTL: queueTTL,
                )
                out.append(["dropped": arrival.dropped, "results": arrival.results.map(resultJSON)])
            case "wire":
                let w = unhex(s["wire"] as! String)
                let author = unhex(s["author"] as! String)
                do {
                    let decoded = inGroup
                        ? try MessageActionCodec.decodeGroupPlaintextStamped(w)
                        : try MessageActionCodec.decodeStamped(kind: w[0], body: w.dropFirst())
                    if case .reply = decoded.action {
                        out.append(["decode": "reply"])
                    } else {
                        let o = MessageActionFlow.receivePeerAction(
                            decoded.action, log: &log, ledger: &ledger, scope: scope, author: author, inGroup: inGroup,
                            sentAt: messageActionTime(stamp: decoded.sentAtMs, now: now), now: now, queueTTL: queueTTL,
                        )
                        var r = resultJSON(o.result)
                        r["decode"] = "ok"
                        r["ledger_changed"] = o.ledgerChanged
                        out.append(r)
                    }
                } catch {
                    out.append(["decode": errorName(error)])
                }
            case "send":
                let act = action(s["action"] as! Obj)
                let mid = unhex(s["message_id"] as! String)
                guard let plan = MessageActionFlow.planLocal(act, log: log, now: now) else {
                    out.append(["plan": NSNull()])
                    continue
                }
                var o: Obj = ["plan": ["when": ms(plan.when), "stamp": Int(plan.stampMs)] as Obj]
                if (s["ship"] as? Bool) ?? true {
                    entries[mid] = entry(entryJSON(mid), sentAt: now)
                    let c = MessageActionFlow.commitLocal(
                        act, log: &log, tracker: &tracker, entries: &entries, scope: scope, messageId: mid,
                        when: plan.when, track: !inGroup,
                    )
                    o["result"] = resultJSON(c.result)
                    o["withdrawn"] = c.withdrawn.map { hex($0) }.sorted()
                }
                out.append(o)
            case "delete_everyone":
                // `deleteForEveryone` / `deleteGroupMessageForEveryone`: guard, perform, then cancel the original.
                let snapshot = log.first { rowNum($0.id) == s["row_id"] as! Int }!
                guard MessageActionRules.canEditOrDeleteOwn(snapshot, now: now), let ref = MessageActionRules.referenceId(of: snapshot) else {
                    out.append(["guard": false])
                    continue
                }
                let act = MessageAction.deleteForEveryone(target: ref)
                let mid = unhex(s["message_id"] as! String)
                guard let plan = MessageActionFlow.planLocal(act, log: log, now: now) else {
                    out.append(["guard": true, "plan": NSNull()])
                    continue
                }
                entries[mid] = entry(entryJSON(mid), sentAt: now)
                let c = MessageActionFlow.commitLocal(
                    act, log: &log, tracker: &tracker, entries: &entries, scope: scope, messageId: mid,
                    when: plan.when, track: !inGroup,
                )
                let cancelled = MessageActionFlow.withdrawUndeliveredOriginal(of: snapshot, entries: &entries)
                out.append([
                    "guard": true, "plan": ["when": ms(plan.when), "stamp": Int(plan.stampMs)] as Obj, "result": resultJSON(c.result),
                    "withdrawn": c.withdrawn.map { hex($0) }.sorted(), "cancelled": cancelled.map { hex($0) }.sorted(),
                ])
            case "ack":
                let id = unhex(s["id"] as! String)
                entries[id]?.deliveredAt = now
                out.append([:])
            case "prune":
                out.append(["changed": ledger.prune(now: now)])
            default:
                fatalError("step op")
            }
        }
        let outbox = entries.values.map {
            ["id": hex($0.messageId), "delivered": $0.deliveredAt != nil, "failed": $0.failedAt != nil] as Obj
        }.sorted { ($0["id"] as! String) < ($1["id"] as! String) }
        let trackerOut = tracker.map { ["key": $0.key, "id": hex($0.value)] as Obj }.sorted { ($0["key"] as! String) < ($1["key"] as! String) }
        return ["steps": out, "log": log.map(rowJSON), "ledger": ledgerJSON(ledger), "outbox": outbox, "tracker": trackerOut]
    }

    private static func scenario(
        _ v: inout [Obj], _ name: String, group: Bool = false, scope: Data? = nil, ttl: Int = 86_400,
        log: [Obj], outbox: [Obj] = [], steps: [Obj],
    ) {
        let sc: Obj = ["id": hex(scope ?? (group ? GID : A)), "group": group, "ttl": ttl]
        let input: Obj = ["scope": sc, "log": log, "outbox": outbox, "steps": steps]
        v.append(vec(name, "scenario", input, runScenario(input)))
    }

    // MARK: scenarios

    private static func scenarios(_ v: inout [Obj]) {
        let m1 = id16(1), m2 = id16(2), m3 = id16(3), a1 = id16(0xA1)
        let H = H48

        // Rule 3: the 48 hour window, n-1, n, n+1 milliseconds (edit, and delete on separate rows).
        scenario(&v, "window_edit_boundary", log: [row(1, text: "v0", mid: m1)], steps: [
            W(T0 + H - 1, A, edit(m1, "e1")),
            W(T0 + H, A, edit(m1, "e2")),
            W(T0 + H + 1, A, edit(m1, "e3")),
        ])
        scenario(&v, "window_delete_boundary", log: [row(1, text: "a", mid: m1), row(2, text: "b", mid: m2), row(3, text: "c", mid: m3)], steps: [
            W(T0 + H - 1, A, del(m1)),
            W(T0 + H, A, del(m2)),
            W(T0 + H + 1, A, del(m3)),
        ])

        // Rule 6a: clamp to the receiver clock, stale edits, equal time is not stale, stamp 0.
        scenario(&v, "edit_clamp_and_stale", log: [row(1, text: "v0", mid: m1)], steps: [
            W(T0 + 10_000, A, edit(m1, "future"), stamp: T0 + 3_600_000),
            W(T0 + 11_000, A, edit(m1, "older"), stamp: T0 + 5_000),
            W(T0 + 20_000, A, edit(m1, "newer")),
            W(T0 + 30_000, A, edit(m1, "late older"), stamp: T0 + 15_000),
            W(T0 + 30_000, A, edit(m1, "equal"), stamp: T0 + 20_000),
            W(T0 + 40_000, A, edit(m1, "zero"), stamp: 0),
        ])

        // Rule 6 and 6a: a removal is remembered as a marker, an older reaction stays out; system rows and unknown ids.
        scenario(&v, "reaction_order_and_removal", log: [row(1, text: "hi", mid: m1), row(2, kind: "system", text: "sys", mid: id16(9))], steps: [
            W(T0 + 10_000, A, react(m1, "👍")),
            W(T0 + 20_000, A, react(m1, nil)),
            W(T0 + 30_000, A, react(m1, "❤️"), stamp: T0 + 15_000),
            W(T0 + 30_000, A, react(m1, "🔥"), stamp: T0 + 25_000),
            W(T0 + 31_000, A, react(id16(9), "👍")),
            W(T0 + 32_000, A, react(id16(0x77), "👍")),
            W(T0 + 33_000, A, react(m1, nil), stamp: T0 + 40_000),
        ])

        // Rule 4: only text rows are editable; an attachment can be deleted and reacted to; a system row is not a target.
        scenario(&v, "edit_kinds", log: [
            row(1, kind: "attachment", mid: nil, att: (a1, "p/a1")),
            row(2, kind: "prekey", text: "pk", mid: m2),
            row(3, kind: "system", text: "sys", mid: m3),
        ], steps: [
            W(T0 + 1_000, A, edit(a1, "x")),
            W(T0 + 2_000, A, edit(m2, "edited prekey")),
            W(T0 + 3_000, A, edit(m3, "x")),
            W(T0 + 4_000, A, react(a1, "👍")),
            W(T0 + 5_000, A, del(a1)),
        ])

        // Rule 1: authorship. A wrong author is indistinguishable from an unknown target (only an unknown one is kept as pending).
        scenario(&v, "wrong_author_1to1", log: [row(1, side: "me", text: "mine", mid: m1), row(2, text: "theirs", mid: m2)], steps: [
            W(T0 + 1_000, A, edit(m1, "hacked")),
            W(T0 + 2_000, A, del(m1)),
            W(T0 + 3_000, A, edit(id16(5), "nobody")),
            W(T0 + 4_000, A, react(m1, "👍")),
            W(T0 + 5_000, A, edit(m2, "ok")),
        ])
        let r41 = id16(0x41), r42 = id16(0x42), r43 = id16(0x43)
        scenario(&v, "wrong_author_group", group: true, log: [
            row(1, text: "alice", mid: id16(0x31), sender: A, ref: r41),
            row(2, text: "bob", mid: id16(0x32), sender: B, ref: r42),
            row(3, side: "me", text: "mine", gmid: id16(0x51), ref: r43),
        ], steps: [
            W(T0 + 1_000, B, edit(r41, "hacked"), group: true),
            W(T0 + 2_000, B, del(r41), group: true),
            W(T0 + 3_000, B, edit(r43, "hacked"), group: true),
            W(T0 + 4_000, B, del(r43), group: true),
            W(T0 + 5_000, B, edit(id16(0x77), "nobody"), group: true),
            W(T0 + 6_000, B, edit(r42, "bob edit"), group: true),
            W(T0 + 7_000, B, react(r43, "👍"), group: true),
            W(T0 + 8_000, B, react(id16(0x32), "👍"), group: true),
            W(T0 + 9_000, A, react(r43, "🔥"), group: true),
        ])

        // Rule 5: a tombstone is final; the attachment and its id are reported; reply link and reactions are cleared.
        scenario(&v, "tombstone_final", log: [
            row(1, text: "hello", mid: m1, reply: id16(8)),
            row(2, kind: "attachment", mid: nil, att: (a1, "p/a1")),
        ], steps: [
            W(T0 + 1_000, A, react(m1, "👍")),
            W(T0 + 2_000, A, edit(m1, "edited")),
            W(T0 + 60_000, A, del(m1)),
            W(T0 + 61_000, A, edit(m1, "again")),
            W(T0 + 62_000, A, react(m1, "🔥")),
            W(T0 + 63_000, A, del(m1)),
            W(T0 + 64_000, A, del(a1)),
            W(T0 + 65_000, A, react(a1, "🔥")),
        ])

        // Rule 9: retransmission after a delete (1:1, queue TTL 3600 s so the entry lives 49 h), expiry boundary.
        let exp = T0 + 1_000 + 49 * 3_600_000
        scenario(&v, "retransmission_after_delete", ttl: 3_600, log: [], steps: [
            ROW(T0, row(1, text: "hello", mid: m1)),
            W(T0 + 1_000, A, del(m1)),
            ROW(T0 + 2_000, row(2, text: "hello", mid: m1)),
            ROW(T0 + 2_500, row(3, text: "re", mid: m1, reply: m2)),
            ROW(T0 + 3_000, row(4, kind: "attachment", mid: nil, att: (a1, "p/a1"))),
            W(T0 + 3_500, A, del(a1)),
            ROW(T0 + 4_000, row(5, kind: "attachment", mid: nil, att: (a1, "p/a1b"))),
            ROW(exp - 1, row(6, text: "late", mid: m1)),
            ROW(exp, row(7, text: "after expiry", mid: m1)),
            PRUNE(exp),
        ])
        scenario(&v, "retransmission_group", group: true, log: [], steps: [
            ROW(T0, row(1, text: "hello", mid: id16(0x31), sender: A, ref: r41)),
            W(T0 + 1_000, A, del(r41), group: true),
            ROW(T0 + 2_000, row(2, text: "other author same ref", mid: id16(0x32), sender: B, ref: r41)),
            ROW(T0 + 3_000, row(3, text: "same author same ref", mid: id16(0x33), sender: A, ref: r41)),
            ROW(T0 + 4_000, row(4, text: "other ref", mid: id16(0x31), sender: A, ref: r42)),
        ])

        // Rule 10: action before target (1:1).
        scenario(&v, "action_before_target", log: [], steps: [
            W(T0 + 11_000, A, edit(m1, "v2"), stamp: T0 + 10_000),
            W(T0 + 12_000, A, edit(m1, "v1"), stamp: T0 + 5_000),
            W(T0 + 21_000, A, edit(m1, "v3"), stamp: T0 + 20_000),
            W(T0 + 31_000, A, del(m1), stamp: T0 + 30_000),
            W(T0 + 41_000, A, edit(m1, "v4"), stamp: T0 + 40_000),
            W(T0 + 42_000, A, react(m1, "👍")),
            ROW(T0 + 50_000, row(1, text: "original", mid: m1)),
            ROW(T0 + 51_000, row(2, text: "retry", mid: m1)),
        ])
        scenario(&v, "pending_edit_applied", log: [], steps: [
            W(T0 + 11_000, A, edit(m1, "v2"), stamp: T0 + 10_000),
            W(T0 + 21_000, A, edit(m1, "v3"), stamp: T0 + 20_000),
            W(T0 + 22_000, A, edit(a1, "on an attachment"), stamp: T0 + 20_000),
            W(T0 + 23_000, A, edit(m3, "future stamp"), stamp: T0 + 3_600_000),
            ROW(T0 + 30_000, row(1, text: "original", mid: m1)),
            ROW(T0 + 31_000, row(2, kind: "attachment", mid: nil, att: (a1, "p/a1"))),
            ROW(T0 + 32_000, row(3, text: "third", mid: m3)),
        ])
        // Retention is min(7 d, 48 h + 24 h) = 72 h here: expired at exactly that time, alive one ms before.
        let pend72 = 72 * 3_600_000
        scenario(&v, "pending_expiry", log: [], steps: [
            W(T0, A, edit(m1, "x")),
            W(T0, A, edit(m2, "y")),
            ROW(T0 + pend72 - 1, row(1, text: "m2 arrives in time", mid: m2)),
            ROW(T0 + pend72, row(2, text: "m1 arrives too late", mid: m1)),
        ])
        scenario(&v, "pending_group_author", group: true, log: [], steps: [
            W(T0 + 1_000, B, edit(r41, "bob wants to edit alice"), group: true),
            ROW(T0 + 2_000, row(1, text: "alice", mid: id16(0x31), sender: A, ref: r41)),
            W(T0 + 3_000, A, edit(id16(0x44), "alice early edit"), group: true),
            ROW(T0 + 4_000, row(2, text: "alice 2", mid: id16(0x32), sender: A, ref: id16(0x44))),
            W(T0 + 5_000, A, del(id16(0x45)), group: true),
            ROW(T0 + 6_000, row(3, kind: "attachment", att: (id16(0x45), "p/x"), sender: A)),
            ROW(T0 + 7_000, row(4, text: "alice again", mid: id16(0x34), sender: A, ref: id16(0x45))),
        ])

        // Rule 10 caps: 16 per chat and author (earliest expiry goes), a newer edit replaces an older one.
        var capSteps: [Obj] = []
        for i in 1...17 { capSteps.append(W(T0 + i * 1_000, A, edit(id16(i), "x\(i)"))) }
        capSteps.append(W(T0 + 18_000, A, edit(id16(17), "x17b")))
        capSteps.append(ROW(T0 + 19_000, row(1, text: "m1 arrives", mid: id16(1))))
        capSteps.append(ROW(T0 + 20_000, row(2, text: "m2 arrives", mid: id16(2))))
        scenario(&v, "pending_cap_per_author", log: [], steps: capSteps)

        // Total cap 128 across authors in a group.
        var totalSteps: [Obj] = []
        for a in 1...9 {
            for j in 0..<16 {
                let target = Data([UInt8(a), UInt8(j)]) + Data(repeating: 0x99, count: 14)
                totalSteps.append(W(T0 + (a * 16 + j) * 1_000, who(0xE0 + a), edit(target, "x"), group: true))
            }
        }
        scenario(&v, "pending_cap_total", group: true, log: [], steps: totalSteps)

        // Rule 8: duplicate references, the oldest row (in log order) wins, per author for edit and delete.
        scenario(&v, "duplicate_refs_1to1", log: [
            row(3, side: "me", text: "mine", mid: m1),
            row(1, text: "first", mid: m1),
            row(2, text: "second", ts: T0 + 1_000, mid: m1),
        ], steps: [
            W(T0 + 2_000, A, edit(m1, "edited first")),
            W(T0 + 3_000, A, react(m1, "👍")),
            W(T0 + 4_000, A, del(m1)),
            W(T0 + 5_000, A, del(m1)),
            W(T0 + 6_000, A, edit(m1, "never reaches the second")),
        ])
        scenario(&v, "duplicate_refs_group", group: true, log: [
            row(1, text: "alice", mid: id16(0x31), sender: A, ref: r41),
            row(2, text: "bob same ref", mid: id16(0x32), sender: B, ref: r41),
        ], steps: [
            W(T0 + 1_000, B, edit(r41, "bob edit"), group: true),
            W(T0 + 2_000, A, edit(r41, "alice edit"), group: true),
            W(T0 + 3_000, C, react(r41, "👍"), group: true),
            W(T0 + 4_000, B, del(r41), group: true),
            W(T0 + 5_000, C, react(r41, "🔥"), group: true),
        ])

        // Group references (SHA-256 "pizzini.group-ref.v1"): a leg id is not a reference; the group reference id is.
        let skm1 = seq(1, 40), skm2 = seq(77, 33)
        let g1 = MessageActionCodec.groupReferenceId(groupId: GID, senderIdentity: A, senderKeyMessage: skm1)
        let g2 = MessageActionCodec.groupReferenceId(groupId: GID, senderIdentity: A, senderKeyMessage: skm2)
        func refInputs(_ skm: Data) -> Obj { ["group_id": hex(GID), "sender": hex(A), "skm": hex(skm)] }
        scenario(&v, "group_refs", group: true, log: [
            row(1, text: "alice", mid: id16(0x31), sender: A, ref: g1, refInputs: refInputs(skm1)),
            row(3, kind: "attachment", att: (a1, "p/a1"), sender: A),
        ], steps: [
            W(T0 + 1_000, A, edit(id16(0x31), "by leg id"), group: true),
            W(T0 + 2_000, A, edit(g1, "by group ref"), group: true),
            ROW(T0 + 3_000, row(2, text: "reply", mid: id16(0x32), sender: A, reply: g1, ref: g2, refInputs: refInputs(skm2))),
            W(T0 + 4_000, A, react(g2, "👍"), group: true),
            W(T0 + 5_000, A, del(a1), group: true),
            ROW(T0 + 6_000, row(4, kind: "attachment", att: (a1, "p/again"), sender: A)),
        ])

        // Wire decode failures change nothing (1:1 and group), a reply is a row and not an action.
        func body(_ target: Data, _ stamp: UInt64, _ rest: Data) -> Data {
            var d = target
            for i in 0..<8 { d.append(UInt8((stamp >> UInt64(56 - 8 * i)) & 255)) }
            return d + rest
        }
        let st = UInt64(T0)
        scenario(&v, "wire_decode_errors_1to1", log: [row(1, text: "hello", mid: m1)], steps: [
            rawWire(T0 + 1_000, A, Data([0x0E]) + m1 + Data(repeating: 0, count: 7)),
            rawWire(T0 + 2_000, A, Data([0x0F]) + body(m1, st, Data([0x00]))),
            rawWire(T0 + 3_000, A, Data([0x10]) + body(m1, st, Data([0x03, 0xF0, 0x9F]))),
            rawWire(T0 + 4_000, A, Data([0x10]) + body(m1, st, Data([0x01, 0x61]))),
            rawWire(T0 + 5_000, A, Data([0x0E]) + body(m1, st, Data("   ".utf8))),
            rawWire(T0 + 6_000, A, Data([0x0E]) + body(m1, st, Data([0xFF, 0xFE]))),
            rawWire(T0 + 7_000, A, Data([0x0C]) + body(m1, st, Data())),
            W(T0 + 8_000, A, reply(m1, "a reply")),
            rawWire(T0 + 9_000, A, Data([0x0E]) + body(m1, st, Data()))
            ,
            W(T0 + 10_000, A, edit(m1, "still works")),
        ])
        scenario(&v, "wire_decode_errors_group", group: true, log: [row(1, text: "hello", mid: id16(0x31), sender: A, ref: r41)], steps: [
            rawWire(T0 + 1_000, A, Data([0x02, 0x02]) + body(r41, st, Data("x".utf8))),
            rawWire(T0 + 2_000, A, Data([0x01, 0x09]) + body(r41, st, Data("x".utf8))),
            rawWire(T0 + 3_000, A, Data([0x01])),
            rawWire(T0 + 4_000, A, Data([0x01, 0x03]) + body(r41, st, Data([0x00]))),
            rawWire(T0 + 5_000, A, Data([0x01, 0x01]) + body(r41, st, Data("a reply".utf8))),
            W(T0 + 6_000, A, edit(r41, "group edit"), group: true),
            rawWire(T0 + 7_000, A, Data([0x01, 0x03]) + body(r41, st, Data())),
        ])

        // Sender side: max(now, previous + 1 ms) stamping, own rows as author, withdrawing an unacknowledged predecessor.
        let e1 = id16(0xE1), e2 = id16(0xE2), e3 = id16(0xE3), e4 = id16(0xE4)
        let x1 = id16(0xF1), x2 = id16(0xF2), x3 = id16(0xF3)
        scenario(&v, "send_stamping_and_withdrawal", log: [
            row(1, side: "me", text: "mine", mid: m1),
            row(2, text: "theirs", mid: m2),
        ], steps: [
            SEND(T0 + 10_000, edit(m1, "a"), e1),
            SEND(T0 + 5_000, edit(m1, "b"), e2),
            SEND(T0 + 20_000, edit(m1, "c"), e3),
            ACK(T0 + 21_000, e3),
            SEND(T0 + 30_000, edit(m1, "d"), e4),
            SEND(T0 + 31_000, edit(m1, "   "), id16(0xE5)),
            SEND(T0 + 32_000, edit(m1, "dry run"), id16(0xE6), ship: false),
            SEND(T0 + 1_000, react(m2, "👍"), x1),
            SEND(T0 + 500, react(m2, nil), x2),
            SEND(T0 + 3_000, react(m2, "🔥"), x3),
            SEND(T0 + 3_500, react(m1, "👍"), id16(0xF4)),
        ])
        scenario(&v, "send_refusals", log: [
            row(1, side: "me", text: "mine", mid: m1),
            row(2, text: "theirs", mid: m2),
            row(3, side: "me", mid: m3, deleted: T0 + 500),
            row(4, side: "me", kind: "system", text: "sys", mid: id16(4)),
            row(5, side: "me", kind: "attachment", mid: nil, att: (a1, "p/a1")),
        ], steps: [
            SEND(T0 + 1_000, edit(m2, "not mine"), e1),
            SEND(T0 + 2_000, edit(m3, "deleted"), e2),
            SEND(T0 + 3_000, react(m3, "👍"), e3),
            SEND(T0 + 4_000, react(m2, "a"), e4),
            SEND(T0 + 5_000, edit(id16(4), "system"), x1),
            SEND(T0 + 6_000, edit(a1, "attachment"), x2),
            SEND(T0 + H48 + 1, del(m1), x3),
            SEND(T0 + H48, del(m1), id16(0xF4)),
        ])
        scenario(&v, "send_delete_cancels_original", log: [
            row(1, side: "me", text: "mine", mid: m1),
            row(2, side: "me", kind: "attachment", mid: nil, att: (a1, "p/a1")),
            row(3, text: "theirs", mid: m2),
        ], outbox: [
            entryJSON(m1), entryJSON(id16(0xC1), attachment: a1), entryJSON(id16(0xC2), attachment: a1),
            entryJSON(id16(0xC3), delivered: true, attachment: a1), entryJSON(id16(0xC4)),
        ], steps: [
            SEND(T0 + 1_000, edit(m1, "edit before delete"), e1),
            SEND(T0 + 1_500, react(m1, "👍"), x1),
            DELETE_ALL(T0 + 2_000, rowId: 1, e2),
            DELETE_ALL(T0 + 3_000, rowId: 2, e3),
            DELETE_ALL(T0 + 4_000, rowId: 3, e4),
            DELETE_ALL(T0 + 5_000, rowId: 1, x2),
        ])
        scenario(&v, "send_group_actions", group: true, log: [
            row(1, side: "me", text: "mine", gmid: id16(0x51), ref: r43),
        ], outbox: [
            entryJSON(id16(0x61), group: id16(0x51)), entryJSON(id16(0x62), group: id16(0x51)),
            entryJSON(id16(0x63), delivered: true, group: id16(0x51)), entryJSON(id16(0x64)),
        ], steps: [
            SEND(T0 + 1_000, edit(r43, "edited"), id16(0x71)),
            SEND(T0 + 1_500, react(r43, "👍"), id16(0x73)),
            DELETE_ALL(T0 + 2_000, rowId: 1, id16(0x72)),
        ])

        // Rule 6, cap of 256 per message in a group. Removal markers count towards the cap of a later add, and a
        // removal itself is not capped (this is what the code does).
        func reactor(_ i: Int) -> Data { Data([0xD0, UInt8(i >> 8), UInt8(i & 255)]) + Data(repeating: 0xD1, count: 30) }
        var capReact: [Obj] = []
        for i in 1...256 { capReact.append(W(T0 + 1_000 + i, reactor(i), react(r41, "👍"), group: true)) }
        capReact.append(W(T0 + 2_000, reactor(257), react(r41, "👍"), group: true))
        capReact.append(W(T0 + 2_001, reactor(1), react(r41, "🔥"), group: true))
        capReact.append(W(T0 + 2_002, reactor(2), react(r41, nil), group: true))
        capReact.append(W(T0 + 2_003, reactor(258), react(r41, "👍"), group: true))
        capReact.append(W(T0 + 2_004, reactor(259), react(r41, nil), group: true))
        scenario(&v, "reaction_cap_256_group", group: true, log: [row(1, text: "alice", mid: id16(0x31), sender: A, ref: r41)], steps: capReact)
    }

    private static func units(_ v: inout [Obj]) {
        // `messageActionTime`: the sender's stamp, never later than the local clock.
        for (i, (stamp, now)) in [(100, 200), (200, 200), (300, 200), (0, 200)].enumerated() {
            let t = messageActionTime(stamp: UInt64(stamp), now: date(ms: now))
            v.append(vec("action_time_\(i)", "action_time", ["stamp": stamp, "now": now], ms(t)))
        }
    }

    private static func build() -> [Obj] {
        var v: [Obj] = []
        units(&v)
        scenarios(&v)
        return v
    }

    private static func render() throws -> Data {
        let doc: Obj = [
            "format": 1,
            "generator": "pizzini/pizziniTests/MessageActionRulesGoldenVectorTests.swift",
            "spec": "pizzini/pizzini/MessageActions.swift, MessageActionFlow.swift, MessageActionLedger.swift, ChatStore+MessageActions.swift",
            "vectors": build(),
        ]
        var data = try JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        data.append(0x0A)
        return data
    }

    /// `<repo>/client-core/tests/vectors/client_actions.json`, found from this source file.
    private static var vectorFile: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("client-core/tests/vectors/client_actions.json")
    }

    @Test("the committed vector file is what Swift produces today")
    func committedFileMatchesSwift() throws {
        let fresh = try Self.render()
        let record = ProcessInfo.processInfo.environment["PIZZINI_RECORD_VECTORS"] != nil
        if record || !FileManager.default.fileExists(atPath: Self.vectorFile.path) {
            try fresh.write(to: Self.vectorFile)
            #expect(record, "client_actions.json did not exist and was written; review and commit it")
            return
        }
        let committed = try Data(contentsOf: Self.vectorFile)
        #expect(fresh == committed, "message action output changed: re-record with PIZZINI_RECORD_VECTORS=1 and review the diff")
    }

    @Test("spot checks that do not depend on the recorded file")
    func spotChecks() throws {
        let out = Self.runScenario([
            "scope": ["id": Self.hex(Self.A), "group": false, "ttl": 86_400] as Obj,
            "log": [Self.row(1, text: "v0", mid: Self.id16(1))],
            "outbox": [Obj](),
            "steps": [Self.W(Self.T0 + Self.H48, Self.A, Self.edit(Self.id16(1), "x")), Self.W(Self.T0 + Self.H48 + 1, Self.A, Self.edit(Self.id16(1), "y"))],
        ])
        let steps = out["steps"] as! [Obj]
        #expect(steps[0]["outcome"] as? String == "applied")
        #expect(steps[1]["outcome"] as? String == "ignored:outside_window")
    }
}
