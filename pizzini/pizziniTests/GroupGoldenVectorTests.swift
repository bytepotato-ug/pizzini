import CryptoKit
import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Golden vectors for the group protocol of the shared Rust client core (docs/ANDROID.md 3.4, PROTOCOL.md 13): the
/// signed `GroupOp` codec and signature domain, the member set root, the bootstrap snapshot, `ChatGroup.apply` with every
/// rule (signature, group id, ordering, queue, authorization, member set mismatch, caps, last admin, rotation, pre join
/// history, epoch exhaustion), the sender key bookkeeping and the receive side gates, recorded from the live Swift code.
///
/// `client-core/tests/vectors/client_groups.json` is what Swift produces for the inputs below;
/// `client-core/tests/group_vectors.rs` replays every vector against the Rust code byte for byte. Swift is the
/// specification: when the Rust side disagrees, Rust is wrong unless the case is listed in the replay's
/// `KNOWN_DIVERGENCES` with a reason.
///
/// XEd25519 signing is randomized, so a fresh run would never reproduce its own file. The test keeps the identities (the
/// `cache.actors` section: serialized test keypairs) and every signature it made (`cache.sigs`, keyed by
/// sha256(public key || tag || message)) in the committed file and reuses them. A message that is not in the cache is
/// signed anew, which changes the output and fails the comparison: that is how a behaviour change shows up. The cache is
/// plumbing, Rust ignores it.
///
///     TEST_RUNNER_PIZZINI_RECORD_VECTORS=1 xcodebuild test ... \
///         -only-testing:pizziniTests/GroupGoldenVectorTests
///
/// What is NOT run against the live ChatStore (it needs a session and relays): the guards of `createGroup`,
/// `inviteToGroup` and friends. Their vectors transcribe the order of the checks from `ChatStoreGroups.swift` around the
/// real model calls (`receiveBootstrap`, `receiveCreate`, `skdmGate`, `groupMessageGate` below).
@Suite("Groups: golden vectors for the shared Rust client core", .serialized)
struct GroupGoldenVectorTests {
    typealias Obj = [String: Any]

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
    private static func vec(_ name: String, _ op: String, _ input: Obj, _ out: Any?) -> Obj {
        ["name": name, "op": op, "in": input, "out": out ?? NSNull()]
    }
    private static func sha(_ d: Data) -> String { hex(Data(SHA256.hash(data: d))) }
    private static func seq(_ from: Int, _ count: Int) -> Data { Data((0..<count).map { UInt8(truncatingIfNeeded: from + $0) }) }
    private static func be(_ x: UInt64, _ bytes: Int) -> Data {
        Data((0..<bytes).map { UInt8((x >> UInt64(8 * (bytes - 1 - $0))) & 0xFF) })
    }
    private static let gid = Data(repeating: 0x42, count: 16)
    private static func cat(_ parts: Data...) -> Data { parts.reduce(Data()) { $0 + $1 } }
    private static let t0: UInt64 = 1_700_000_000_000
    private static func dist(_ n: Int) -> Data { Data(repeating: UInt8(n), count: 16) }

    private struct Actor {
        let name: String
        let session: Session
        let id: Data
    }

    /// Identities and signatures, loaded from the committed file and extended when something new is made.
    private final class Ctx {
        var actorsIn: [String: String]
        var sigsIn: [String: String]
        var actorsOut: [String: String] = [:]
        var sigsOut: [String: String] = [:]
        var cache: [String: Actor] = [:]

        init(cache c: Obj) {
            actorsIn = (c["actors"] as? [String: String]) ?? [:]
            sigsIn = (c["sigs"] as? [String: String]) ?? [:]
        }

        func actor(_ name: String) -> Actor {
            if let a = cache[name] { return a }
            let s: Session
            if let h = actorsIn[name] {
                s = try! Session(identitySeed: GroupGoldenVectorTests.unhex(h))
            } else {
                s = try! Session()
            }
            let a = Actor(name: name, session: s, id: try! s.identityPublic())
            actorsOut[name] = GroupGoldenVectorTests.hex(try! s.identityKeypairBytes())
            cache[name] = a
            return a
        }

        func sign(_ a: Actor, tag: Data, _ payload: Data) -> Data {
            let key = GroupGoldenVectorTests.sha(a.id + tag + payload)
            if let h = sigsOut[key] ?? sigsIn[key] {
                sigsOut[key] = h
                return GroupGoldenVectorTests.unhex(h)
            }
            let sig = try! a.session.identitySign(payload, contextTag: tag)
            sigsOut[key] = GroupGoldenVectorTests.hex(sig)
            return sig
        }

        func cacheJSON() -> Obj { ["actors": actorsOut, "sigs": sigsOut] }

        /// A signed op (the `signOp` of ChatStoreGroups.swift:2424 with a given clock).
        func op(
            _ a: Actor, _ kind: GroupOpKind, epoch: UInt64, parent: Data, prior: Data,
            groupId: Data = GroupGoldenVectorTests.gid, ts: UInt64? = nil, tag: Data = Session.SignatureContext.groupOp
        ) -> GroupOp {
            let unsigned = GroupOp(
                groupId: groupId, epoch: epoch, parentDigest: parent, operatorIdentity: a.id,
                timestampMillis: ts ?? (GroupGoldenVectorTests.t0 &+ epoch &* 1000), priorMemberSetRoot: prior, kind: kind,
                signature: Data(repeating: 0, count: GroupOp.signatureSize)
            )
            let sig = sign(a, tag: tag, try! unsigned.encodedHeader())
            return GroupOp(
                groupId: unsigned.groupId, epoch: unsigned.epoch, parentDigest: unsigned.parentDigest,
                operatorIdentity: unsigned.operatorIdentity, timestampMillis: unsigned.timestampMillis,
                priorMemberSetRoot: unsigned.priorMemberSetRoot, kind: unsigned.kind, signature: sig
            )
        }

        func bootstrap(
            _ a: Actor, group g: ChatGroup, ts: UInt64 = GroupGoldenVectorTests.t0 + 500_000,
            members: [GroupMember]? = nil, root: Data? = nil, epoch: UInt64? = nil, name: String? = nil,
            tag: Data = Session.SignatureContext.groupBootstrap
        ) -> GroupBootstrap {
            let ms = members ?? g.members
            let unsigned = GroupBootstrap(
                groupId: g.id, displayName: name ?? g.displayName, members: ms, currentEpoch: epoch ?? g.currentEpoch,
                lastOpDigest: g.lastOpDigest, operatorIdentity: a.id, timestampMillis: ts,
                memberSetRoot: root ?? ChatGroup.memberSetRoot(of: ms), signature: Data(repeating: 0, count: 64)
            )
            let sig = sign(a, tag: tag, try! unsigned.encodedHeader())
            return GroupBootstrap(
                groupId: unsigned.groupId, displayName: unsigned.displayName, members: unsigned.members,
                currentEpoch: unsigned.currentEpoch, lastOpDigest: unsigned.lastOpDigest,
                operatorIdentity: unsigned.operatorIdentity, timestampMillis: unsigned.timestampMillis,
                memberSetRoot: unsigned.memberSetRoot, signature: sig
            )
        }
    }

    // MARK: JSON of the model

    private static func roleName(_ r: GroupRole) -> String { r == .admin ? "admin" : "member" }
    private static func roleFrom(_ s: String) -> GroupRole { s == "admin" ? .admin : .member }
    private static func statusName(_ s: MemberStatus) -> String {
        switch s {
        case .active: "active"
        case .pendingSKDM: "pending"
        case .removed: "removed"
        }
    }
    private static func statusFrom(_ s: String) -> MemberStatus {
        switch s {
        case "active": .active
        case "pending": .pendingSKDM
        default: .removed
        }
    }

    private static func memberJSON(_ m: GroupMember) -> Obj {
        ["peer": hex(m.peerId), "name": m.displayName, "role": roleName(m.role), "joined": m.joinedAtEpoch,
         "status": statusName(m.status), "added_by": m.addedBy.map { hex($0) } ?? NSNull()]
    }
    private static func memberFrom(_ o: Obj) -> GroupMember {
        GroupMember(peerId: unhex(o["peer"] as! String), displayName: o["name"] as! String, role: roleFrom(o["role"] as! String),
                    joinedAtEpoch: (o["joined"] as! NSNumber).uint64Value, status: statusFrom(o["status"] as! String),
                    addedBy: (o["added_by"] as? String).map { unhex($0) })
    }

    private static func kindJSON(_ k: GroupOpKind) -> Obj {
        switch k {
        case let .create(name, ms):
            ["type": "create", "name": name, "members": ms.map { ["peer": hex($0.peerId), "role": roleName($0.role), "name": $0.displayName] as Obj }]
        case let .addMember(p, r, n): ["type": "add", "peer": hex(p), "role": roleName(r), "name": n]
        case let .removeMember(p): ["type": "remove", "peer": hex(p)]
        case let .rename(n): ["type": "rename", "name": n]
        case let .promoteAdmin(p): ["type": "promote", "peer": hex(p)]
        case let .demoteAdmin(p): ["type": "demote", "peer": hex(p)]
        case let .rotateSenderKey(d): ["type": "rotate", "dist": hex(d.dataBytes)]
        }
    }
    private static func kindFrom(_ o: Obj) -> GroupOpKind {
        switch o["type"] as! String {
        case "create":
            .create(name: o["name"] as! String, initialMembers: (o["members"] as! [Obj]).map {
                GroupOpInitialMember(peerId: unhex($0["peer"] as! String), role: roleFrom($0["role"] as! String), displayName: $0["name"] as! String)
            })
        case "add": .addMember(peerId: unhex(o["peer"] as! String), role: roleFrom(o["role"] as! String), displayName: o["name"] as! String)
        case "remove": .removeMember(peerId: unhex(o["peer"] as! String))
        case "rename": .rename(newName: o["name"] as! String)
        case "promote": .promoteAdmin(peerId: unhex(o["peer"] as! String))
        case "demote": .demoteAdmin(peerId: unhex(o["peer"] as! String))
        default: .rotateSenderKey(newDistributionId: UUID(dataBytes: unhex(o["dist"] as! String)))
        }
    }

    private static func opJSON(_ o: GroupOp) -> Obj {
        var d: Obj = ["group_id": hex(o.groupId), "epoch": o.epoch, "parent": hex(o.parentDigest), "operator": hex(o.operatorIdentity),
         "ts": o.timestampMillis, "prior": hex(o.priorMemberSetRoot), "kind": kindJSON(o.kind), "signature": hex(o.signature)]
        // Version 3 (docs/PROTOCOL.md 13.10) names its version and carries its post-quantum block; version 2 vectors stay as they were.
        if o.version == GroupOp.opVersionPQ || o.pq != nil { d["version"] = Int(o.version); d["pq"] = hex(o.pq ?? Data()) }
        return d
    }

    /// A block of the shape of the real one (three length prefixed fields), filled with a constant: the codec checks the shape and the
    /// core checks the signatures.
    private static let dummyPQBlock: Data = {
        var d = Data()
        for len in [3309, 1952, 3309] { d.append(contentsOf: [UInt8(len >> 8), UInt8(len & 0xFF)]); d.append(Data(repeating: 0xAB, count: len)) }
        return d
    }()

    private static func bootJSON(_ b: GroupBootstrap) -> Obj {
        var d: Obj = ["group_id": hex(b.groupId), "name": b.displayName, "epoch": b.currentEpoch, "last_digest": hex(b.lastOpDigest),
         "operator": hex(b.operatorIdentity), "ts": b.timestampMillis, "root": hex(b.memberSetRoot), "signature": hex(b.signature),
         "members": b.members.map { memberJSON($0) }]
        if b.version == GroupBootstrap.bootstrapVersionPQ || b.pq != nil { d["version"] = Int(b.version); d["pq"] = hex(b.pq ?? Data()) }
        return d
    }

    private static func ms(_ d: Date) -> Int { Int((d.timeIntervalSince1970 * 1000).rounded()) }

    /// The whole protocol state of a group as JSON. Pending ops are listed by an 8 byte BLAKE3 prefix (the bytes go in
    /// as `pending_raw`).
    private static func stateJSON(_ g: ChatGroup) -> Obj {
        let digests = g.recentOpDigests.compactMap { k, v in UInt64(k).map { ($0, v) } }.sorted { $0.0 < $1.0 }
        let recent: Any
        if digests.count <= 40 {
            recent = digests.map { [$0.0, hex($0.1)] as [Any] }
        } else {
            recent = ["count": digests.count, "min": digests.first!.0, "max": digests.last!.0,
                      "min_digest": hex(digests.first!.1), "max_digest": hex(digests.last!.1)] as Obj
        }
        func dists(_ m: [Data: UUID]) -> Obj { Dictionary(uniqueKeysWithValues: m.map { (hex($0.key), hex($0.value.dataBytes)) }) }
        return [
            "id": hex(g.id), "name": g.displayName, "members": g.members.map { memberJSON($0) }, "created_ms": ms(g.createdAt),
            "epoch": g.currentEpoch, "last_digest": hex(g.lastOpDigest),
            "pending_ops": g.pendingOps.map { hex(Blake3.hash($0).prefix(8)) },
            "my_dist": g.myCurrentDistributionId.map { hex($0.dataBytes) } ?? NSNull(),
            "member_dist": dists(g.memberDistributionIds),
            "device_dist": Dictionary(uniqueKeysWithValues: g.deviceDistributionIds.map { p, m in
                (hex(p), Dictionary(uniqueKeysWithValues: m.map { (String($0.key), hex($0.value.dataBytes)) }) as Obj)
            }) as Obj,
            "prev_dist": Dictionary(uniqueKeysWithValues: g.previousMemberDistributionIds.map { (hex($0.key), $0.value.map { hex($0.dataBytes) }) }) as Obj,
            "device_recipients": g.skdmDeviceRecipients.map { "\(hex($0.peer)):\($0.device)" }.sorted(),
            "sent": Int(g.sentSinceRotation), "last_rotated_ms": ms(g.lastRotatedAt),
            "skdm_recipients": g.mySkdmRecipients.map { hex($0) }.sorted(), "invited": g.pendingInvitation, "recent": recent,
            "undo": g.undo.epochs.map { $0 as Any }, "lost": g.undo.lost.count,
        ]
    }

    private static func groupFromState(_ o: Obj) -> ChatGroup {
        func uuids(_ m: Any?) -> [Data: UUID] {
            Dictionary(uniqueKeysWithValues: ((m as? [String: String]) ?? [:]).map { (unhex($0.key), UUID(dataBytes: unhex($0.value))) })
        }
        var recent: [String: Data] = [:]
        for e in (o["recent"] as? [[Any]]) ?? [] { recent[String((e[0] as! NSNumber).uint64Value)] = unhex(e[1] as! String) }
        var g = ChatGroup(
            id: unhex(o["id"] as! String), displayName: o["name"] as! String, members: (o["members"] as! [Obj]).map { memberFrom($0) },
            createdAt: Date(timeIntervalSince1970: Double((o["created_ms"] as! NSNumber).intValue) / 1000),
            currentEpoch: (o["epoch"] as! NSNumber).uint64Value, lastOpDigest: unhex(o["last_digest"] as! String),
            pendingOps: ((o["pending_raw"] as? [String]) ?? []).map { unhex($0) }, log: [], lastSeenAt: nil, lastMessageAt: nil,
            myCurrentDistributionId: (o["my_dist"] as? String).map { UUID(dataBytes: unhex($0)) },
            memberDistributionIds: uuids(o["member_dist"]), sentSinceRotation: UInt32((o["sent"] as? NSNumber)?.intValue ?? 0),
            lastRotatedAt: Date(timeIntervalSince1970: Double((o["last_rotated_ms"] as! NSNumber).intValue) / 1000),
            mySkdmRecipients: Set(((o["skdm_recipients"] as? [String]) ?? []).map { unhex($0) }), recentOpDigests: recent,
            pendingInvitation: (o["invited"] as? Bool) ?? false,
            deviceDistributionIds: Dictionary(uniqueKeysWithValues: ((o["device_dist"] as? [String: [String: String]]) ?? [:]).map { p, m in
                (unhex(p), Dictionary(uniqueKeysWithValues: m.map { (UInt8($0.key)!, UUID(dataBytes: unhex($0.value))) }))
            })
        )
        g.previousMemberDistributionIds = Dictionary(uniqueKeysWithValues: ((o["prev_dist"] as? [String: [String]]) ?? [:]).map {
            (unhex($0.key), $0.value.map { UUID(dataBytes: unhex($0)) })
        })
        return g
    }

    private static func outcomeJSON(_ o: ChatGroup.ApplyOutcome) -> Obj {
        switch o {
        case let .applied(e): ["type": "applied", "epoch": e]
        case let .queued(e): ["type": "queued", "epoch": e]
        case .rejectedDuplicate: ["type": "duplicate"]
        case let .rejectedEquivocation(e): ["type": "equivocation", "epoch": e]
        case .rejectedSignature: ["type": "signature"]
        case .rejectedAuthorization: ["type": "authorization"]
        case let .rejectedMalformed(r): ["type": "malformed", "reason": r]
        case let .rejectedMemberSetMismatch(l, c): ["type": "mismatch", "local": hex(l), "claimed": hex(c)]
        case let .rejectedPreJoinHistory(e): ["type": "prejoin", "epoch": e]
        case let .rejectedLostFork(e): ["type": "lost_fork", "epoch": e]
        }
    }

    private static func sxJSON(_ sx: ChatGroup.ApplySideEffects) -> Obj {
        ["new_active": sx.newActiveMembers.map { hex($0) }.sorted(), "rotate": sx.requestSelfRotation, "clear": sx.requestSelfChainClear,
         "equivocation": sx.equivocationEpoch.map { $0 as Any } ?? NSNull(), "roles": sx.rolesChanged,
         "reorg": sx.reorgEpoch.map { $0 as Any } ?? NSNull(), "undone": sx.undoneOps.map { hex(Blake3.hash($0)) }]
    }

    // MARK: constants

    private static func constants(_ v: inout [Obj]) {
        v.append(vec("constants", "constants", [:], [
            "max_members": ChatGroup.maxMembers, "rotation_time": Int(ChatGroup.rotationTimeThreshold),
            "rotation_messages": Int(ChatGroup.rotationMessageThreshold), "recent_window": ChatGroup.recentOpDigestsWindow,
            "pending_cap": ChatGroup.pendingOpsCap, "pending_per_operator": ChatGroup.pendingOpsPerOperatorCap,
            "dist_history": ChatGroup.distIdHistoryDepth, "op_version": Int(GroupOp.opVersion),
            "pending_unknown": ChatGroup.pendingUnknownOperatorOpsCap, "pending_unknown_per_operator": ChatGroup.pendingUnknownPerOperatorCap,
            "undo_depth": ChatGroup.undoDepth,
            "bootstrap_version": Int(GroupBootstrap.bootstrapVersion), "op_version_pq": Int(GroupOp.opVersionPQ), "pq_block_size": GroupOp.pqBlockSize, "tag_op": hex(Session.SignatureContext.groupOp),
            "tag_bootstrap": hex(Session.SignatureContext.groupBootstrap), "zero_parent": hex(GroupOp.zeroParentDigest),
            "empty_root": hex(ChatGroup.memberSetRoot(of: [])),
        ] as Obj))
    }

    // MARK: op codec

    private static func opCodec(_ v: inout [Obj], _ ctx: Ctx) {
        let a = ctx.actor("A"), b = ctx.actor("B"), c = ctx.actor("C")
        let sig = Data(repeating: 0x77, count: 64)
        let prior = Data(repeating: 0xEF, count: 32)
        func mk(_ k: GroupOpKind, epoch: UInt64 = 1, ts: UInt64 = 1_700_000_000_000) -> GroupOp {
            GroupOp(groupId: gid, epoch: epoch, parentDigest: seq(9, 32), operatorIdentity: a.id, timestampMillis: ts, priorMemberSetRoot: prior, kind: k, signature: sig)
        }
        let m50 = (0..<50).map { i in GroupOpInitialMember(peerId: Data([5]) + seq(i, 32), role: i == 0 ? .admin : .member, displayName: "m\(i)") }
        let big = String(repeating: "a", count: 65_535)
        let bigMulti = String(repeating: "\u{20AC}", count: 21_845)
        let cases: [(String, GroupOp)] = [
            ("create_2", mk(.create(name: "Grüße 🎉", initialMembers: [GroupOpInitialMember(peerId: a.id, role: .admin, displayName: ""), GroupOpInitialMember(peerId: b.id, role: .member, displayName: "Bob")]), epoch: 0)),
            ("create_empty_name_no_members", mk(.create(name: "", initialMembers: []), epoch: 0)),
            ("create_50", mk(.create(name: "full", initialMembers: m50), epoch: 0)),
            ("create_51", mk(.create(name: "over", initialMembers: m50 + [GroupOpInitialMember(peerId: Data([5]) + seq(99, 32), role: .member, displayName: "x")]), epoch: 0)),
            ("add_member", mk(.addMember(peerId: c.id, role: .member, displayName: "Carol"))),
            ("add_admin_empty_name", mk(.addMember(peerId: c.id, role: .admin, displayName: ""))),
            ("remove", mk(.removeMember(peerId: c.id))),
            ("rename", mk(.rename(newName: "new name"))),
            ("rename_empty", mk(.rename(newName: ""))),
            ("promote", mk(.promoteAdmin(peerId: c.id))),
            ("demote", mk(.demoteAdmin(peerId: c.id))),
            ("rotate", mk(.rotateSenderKey(newDistributionId: UUID(dataBytes: seq(40, 16))))),
            ("epoch_max_ts_max", mk(.rename(newName: "x"), epoch: .max, ts: .max)),
            ("epoch_0_ts_0", mk(.rename(newName: "x"), epoch: 0, ts: 0)),
            ("v3_rename", GroupOp(groupId: gid, epoch: 1, parentDigest: seq(9, 32), operatorIdentity: a.id, timestampMillis: 1_700_000_000_000, priorMemberSetRoot: prior,
                                  kind: .rename(newName: "post-quantum"), signature: sig, version: GroupOp.opVersionPQ, pq: dummyPQBlock)),
            ("v3_create", GroupOp(groupId: gid, epoch: 0, parentDigest: seq(9, 32), operatorIdentity: a.id, timestampMillis: 1_700_000_000_000, priorMemberSetRoot: prior,
                                  kind: .create(name: "g3", initialMembers: [GroupOpInitialMember(peerId: a.id, role: .admin, displayName: ""), GroupOpInitialMember(peerId: b.id, role: .member, displayName: "Bob")]),
                                  signature: sig, version: GroupOp.opVersionPQ, pq: dummyPQBlock)),
            ("v3_without_block", GroupOp(groupId: gid, epoch: 1, parentDigest: seq(9, 32), operatorIdentity: a.id, timestampMillis: 1, priorMemberSetRoot: prior,
                                         kind: .rename(newName: "x"), signature: sig, version: GroupOp.opVersionPQ, pq: nil)),
            ("v2_with_block", GroupOp(groupId: gid, epoch: 1, parentDigest: seq(9, 32), operatorIdentity: a.id, timestampMillis: 1, priorMemberSetRoot: prior,
                                      kind: .rename(newName: "x"), signature: sig, version: GroupOp.opVersion, pq: dummyPQBlock)),
            ("rename_bom", mk(.rename(newName: "\u{FEFF}bom"))),
            ("rename_nul_and_controls", mk(.rename(newName: "a\u{0}b\u{7}\u{202E}c"))),
        ]
        for (n, o) in cases {
            if let enc = try? o.encoded() {
                v.append(vec("op_encode_\(n)", "op_encode", ["op": opJSON(o)], ["header": hex(try! o.encodedHeader()), "encoded": hex(enc), "digest": hex(try! o.digest())] as Obj))
                v.append(vec("op_decode_roundtrip_\(n)", "op_decode", ["bytes": hex(enc)], opJSON(GroupOp.decode(enc)!)))
            } else {
                v.append(vec("op_encode_\(n)", "op_encode", ["op": opJSON(o)], ["error": true] as Obj))
            }
        }
        // 65535 byte names fit, 65536 do not. The big ones are given by length and checked by hash.
        for (n, name, count) in [("name_65535_ascii", big, 65_535), ("name_65535_euro", bigMulti, 65_535)] {
            let o = mk(.rename(newName: name))
            let enc = try! o.encoded()
            var i = opJSON(o)
            i["kind"] = ["type": "rename", "repeat": String(name.prefix(1)), "count": name.count] as Obj
            v.append(vec("op_encode_\(n)", "op_encode_big", ["op": i], ["header_len": try! o.encodedHeader().count, "encoded_len": enc.count, "encoded_sha256": sha(enc), "digest": hex(try! o.digest()), "name_bytes": count] as Obj))
            #expect(GroupOp.decode(enc) != nil)
        }
        let over = mk(.rename(newName: big + "a"))
        var oi = opJSON(over)
        oi["kind"] = ["type": "rename", "repeat": "a", "count": 65_536] as Obj
        v.append(vec("op_encode_name_65536_error", "op_encode_big", ["op": oi], ["error": true] as Obj))

        // Raw wire cases built by hand around a payload.
        func raw(kind: UInt8, payload: Data, version: UInt8 = 2, plen: UInt32? = nil, sigLen: Int = 64, trailing: Data = Data()) -> Data {
            let len = be(UInt64(plen ?? UInt32(payload.count)), 4)
            return cat(Data([version]), gid, be(1, 8), seq(9, 32), a.id, be(1_700_000_000_000, 8), prior, Data([kind]), len, payload, Data(repeating: 0x77, count: sigLen), trailing)
        }
        func u16s(_ s: Data) -> Data { be(UInt64(s.count), 2) + s }
        let rawCases: [(String, Data)] = [
            ("version_1", raw(kind: 4, payload: u16s(Data("n".utf8)), version: 1)),
            ("version_3", raw(kind: 4, payload: u16s(Data("n".utf8)), version: 3)),
            ("version_0", raw(kind: 4, payload: u16s(Data("n".utf8)), version: 0)),
            ("kind_0", raw(kind: 0, payload: Data())),
            ("kind_8", raw(kind: 8, payload: Data())),
            ("kind_255", raw(kind: 255, payload: Data())),
            ("rename_ok", raw(kind: 4, payload: u16s(Data("ok".utf8)))),
            ("rename_trailing_in_payload", raw(kind: 4, payload: u16s(Data("ok".utf8)) + Data([0]))),
            ("rename_len_longer_than_payload", raw(kind: 4, payload: be(5, 2) + Data("ab".utf8))),
            ("rename_bad_utf8_c080", raw(kind: 4, payload: u16s(Data([0xC0, 0x80])))),
            ("rename_bad_utf8_surrogate", raw(kind: 4, payload: u16s(Data([0xED, 0xA0, 0x80])))),
            ("rename_bad_utf8_truncated_multibyte", raw(kind: 4, payload: u16s(Data([0xE2, 0x82])))),
            ("rename_bad_utf8_over_10ffff", raw(kind: 4, payload: u16s(Data([0xF4, 0x90, 0x80, 0x80])))),
            ("rename_bom_prefix", raw(kind: 4, payload: u16s(Data([0xEF, 0xBB, 0xBF, 0x61])))),
            ("rename_bom_only", raw(kind: 4, payload: u16s(Data([0xEF, 0xBB, 0xBF])))),
            ("rename_bom_middle", raw(kind: 4, payload: u16s(Data([0x61, 0xEF, 0xBB, 0xBF, 0x62])))),
            ("rename_empty", raw(kind: 4, payload: u16s(Data()))),
            ("rename_no_payload", raw(kind: 4, payload: Data())),
            ("payload_len_too_long", raw(kind: 4, payload: u16s(Data("n".utf8)), plen: 100)),
            ("payload_len_too_short", raw(kind: 4, payload: u16s(Data("n".utf8)), plen: 2)),
            ("payload_len_max", raw(kind: 4, payload: u16s(Data("n".utf8)), plen: .max)),
            ("signature_63", raw(kind: 4, payload: u16s(Data("n".utf8)), sigLen: 63)),
            ("signature_65", raw(kind: 4, payload: u16s(Data("n".utf8)), sigLen: 65)),
            ("trailing_byte", raw(kind: 4, payload: u16s(Data("n".utf8)), trailing: Data([0]))),
            ("add_role_2", raw(kind: 2, payload: c.id + Data([2]) + u16s(Data()))),
            ("add_role_255", raw(kind: 2, payload: c.id + Data([255]) + u16s(Data()))),
            ("add_ok_admin", raw(kind: 2, payload: c.id + Data([1]) + u16s(Data("C".utf8)))),
            ("add_short_peer", raw(kind: 2, payload: c.id.prefix(32) + Data([1]) + u16s(Data()))),
            ("remove_ok", raw(kind: 3, payload: c.id)),
            ("remove_short", raw(kind: 3, payload: c.id.prefix(32))),
            ("remove_long", raw(kind: 3, payload: c.id + Data([0]))),
            ("promote_ok", raw(kind: 5, payload: c.id)),
            ("demote_ok", raw(kind: 6, payload: c.id)),
            ("rotate_ok", raw(kind: 7, payload: seq(1, 16))),
            ("rotate_15", raw(kind: 7, payload: seq(1, 15))),
            ("rotate_17", raw(kind: 7, payload: seq(1, 17))),
            ("create_ok_zero_members", raw(kind: 1, payload: u16s(Data("g".utf8)) + Data([0]))),
            ("create_count_51_no_members", raw(kind: 1, payload: u16s(Data("g".utf8)) + Data([51]))),
            ("create_count_255", raw(kind: 1, payload: u16s(Data("g".utf8)) + Data([255]))),
            ("create_count_2_one_member", raw(kind: 1, payload: cat(u16s(Data("g".utf8)), Data([2]), a.id, Data([1]), u16s(Data())))),
            ("create_one_member_role_3", raw(kind: 1, payload: cat(u16s(Data("g".utf8)), Data([1]), a.id, Data([3]), u16s(Data())))),
            ("create_trailing_in_payload", raw(kind: 1, payload: cat(u16s(Data("g".utf8)), Data([1]), a.id, Data([1]), u16s(Data()), Data([9])))),
            ("create_duplicate_member_decodes", raw(kind: 1, payload: cat(u16s(Data("g".utf8)), Data([2]), a.id, Data([1]), u16s(Data()), a.id, Data([0]), u16s(Data())))),
            ("empty", Data()),
            ("one_byte", Data([2])),
        ]
        for (n, bytes) in rawCases {
            v.append(vec("op_decode_\(n)", "op_decode", ["bytes": hex(bytes)], GroupOp.decode(bytes).map { opJSON($0) }))
        }
        // Every truncation of a valid Create with two members and of a rotate op, and every single byte of the version.
        let valid = try! cases[0].1.encoded()
        for cut in [0, 1, 2, 17, 18, 25, 26, 57, 58, 90, 91, 98, 99, 130, 131, 135, 136, 140, 141, valid.count - 65, valid.count - 64, valid.count - 1] where cut < valid.count {
            v.append(vec("op_decode_create_cut_\(cut)", "op_decode", ["bytes": hex(valid.prefix(cut))], GroupOp.decode(Data(valid.prefix(cut))).map { opJSON($0) }))
        }
    }

    // MARK: signatures

    private static func opVerify(_ v: inout [Obj], _ ctx: Ctx) {
        let a = ctx.actor("A"), b = ctx.actor("B"), c = ctx.actor("C")
        let root = ChatGroup.memberSetRoot(of: [])
        func real(_ k: GroupOpKind, by who: Actor = a, epoch: UInt64 = 1, tag: Data = Session.SignatureContext.groupOp) -> GroupOp {
            ctx.op(who, k, epoch: epoch, parent: seq(1, 32), prior: root, tag: tag)
        }
        func rec(_ n: String, _ bytes: Data) {
            let op = GroupOp.decode(bytes)
            v.append(vec("op_verify_\(n)", "op_verify", ["bytes": hex(bytes)], ["decoded": op != nil, "valid": (try? op?.verifySignature()) == true] as Obj))
        }
        let kinds: [(String, GroupOpKind)] = [
            ("create", .create(name: "g", initialMembers: [GroupOpInitialMember(peerId: a.id, role: .admin, displayName: "A")])),
            ("add", .addMember(peerId: c.id, role: .member, displayName: "C")), ("remove", .removeMember(peerId: c.id)),
            ("rename", .rename(newName: "n")), ("promote", .promoteAdmin(peerId: c.id)), ("demote", .demoteAdmin(peerId: c.id)),
            ("rotate", .rotateSenderKey(newDistributionId: UUID(dataBytes: seq(3, 16)))),
        ]
        for (n, k) in kinds { rec("valid_\(n)", try! real(k).encoded()) }
        let good = try! real(.rename(newName: "n")).encoded()
        // One flipped byte in each region of the header and of the signature.
        let spots: [(String, Int)] = [("group_id", 1), ("epoch", 24), ("parent", 30), ("operator", 60), ("operator_prefix", 57), ("timestamp", 100), ("prior", 110), ("kind", 141), ("payload_len", 145), ("payload", good.count - 64 - 1), ("signature_first", good.count - 64), ("signature_last", good.count - 1)]
        for (n, i) in spots {
            var d = good
            d[i] ^= 0x01
            rec("flip_\(n)", d)
        }
        // A signature made by another key, under another domain, over a zero header, or all zeros.
        let foreign = real(.rename(newName: "n"), by: b)
        var claimed = foreign
        claimed = GroupOp(groupId: foreign.groupId, epoch: foreign.epoch, parentDigest: foreign.parentDigest, operatorIdentity: a.id, timestampMillis: foreign.timestampMillis, priorMemberSetRoot: foreign.priorMemberSetRoot, kind: foreign.kind, signature: foreign.signature)
        rec("signed_by_other_key_claims_operator", try! claimed.encoded())
        rec("signed_by_operator_itself_b", try! foreign.encoded())
        rec("bootstrap_tag", try! real(.rename(newName: "n"), tag: Session.SignatureContext.groupBootstrap).encoded())
        rec("old_v1_tag", try! real(.rename(newName: "n"), tag: Data("pizzini.group.op.v1".utf8)).encoded())
        rec("hello_tag", try! real(.rename(newName: "n"), tag: Session.SignatureContext.hello).encoded())
        let zeroSig = GroupOp(groupId: gid, epoch: 1, parentDigest: seq(1, 32), operatorIdentity: a.id, timestampMillis: t0, priorMemberSetRoot: root, kind: .rename(newName: "n"), signature: Data(repeating: 0, count: 64))
        rec("zero_signature", try! zeroSig.encoded())
        var badKey = Data([0x04]) + a.id.dropFirst()
        badKey = Data(badKey)
        let badKeyOp = GroupOp(groupId: gid, epoch: 1, parentDigest: seq(1, 32), operatorIdentity: badKey, timestampMillis: t0, priorMemberSetRoot: root, kind: .rename(newName: "n"), signature: foreign.signature)
        rec("operator_key_prefix_04", try! badKeyOp.encoded())
        let zeroKeyOp = GroupOp(groupId: gid, epoch: 1, parentDigest: seq(1, 32), operatorIdentity: Data(repeating: 0, count: 33), timestampMillis: t0, priorMemberSetRoot: root, kind: .rename(newName: "n"), signature: foreign.signature)
        rec("operator_key_zero", try! zeroKeyOp.encoded())
        // A BOM name signed by its author verifies at the receiver (the fix in readUTF8U16LenBlob).
        rec("bom_name_valid", try! real(.rename(newName: "\u{FEFF}Team")).encoded())
        rec("bom_add_member_name_valid", try! real(.addMember(peerId: c.id, role: .member, displayName: "\u{FEFF}")).encoded())
        // Domain separation: the signed message is u16(len tag) || tag || header.
        let o = real(.rename(newName: "n"))
        let hdr = try! o.encodedHeader()
        v.append(vec("op_signed_message", "op_signed_message", ["op": opJSON(o)], ["header": hex(hdr), "message": hex(Data([0, UInt8(Session.SignatureContext.groupOp.count)]) + Session.SignatureContext.groupOp + hdr), "valid": (try? o.verifySignature()) == true] as Obj))
    }

    // MARK: member set root

    private static func memberRoot(_ v: inout [Obj], _ ctx: Ctx) {
        let a = ctx.actor("A"), b = ctx.actor("B"), c = ctx.actor("C")
        func m(_ x: Actor, _ name: String = "n", _ r: GroupRole = .member, _ j: UInt64 = 0, _ s: MemberStatus = .active, _ by: Data? = nil) -> GroupMember {
            GroupMember(peerId: x.id, displayName: name, role: r, joinedAtEpoch: j, status: s, addedBy: by)
        }
        let cases: [(String, [GroupMember])] = [
            ("empty", []), ("one", [m(a)]), ("three_sorted", [m(a), m(b), m(c)]), ("three_reversed", [m(c), m(b), m(a)]),
            ("names_do_not_matter", [m(a, "x"), m(b, "y")]), ("names_do_not_matter_2", [m(a, "q"), m(b, "")]),
            ("pending_equals_active", [m(a, "n", .member, 0, .pendingSKDM), m(b)]), ("active", [m(a), m(b)]),
            ("removed_differs", [m(a, "n", .member, 0, .removed), m(b)]),
            ("role_admin", [m(a, "n", .admin), m(b)]), ("joined_epoch", [m(a, "n", .member, 7), m(b)]),
            ("joined_epoch_max", [m(a, "n", .member, .max), m(b)]), ("added_by_none", [m(a), m(b)]),
            ("added_by_set", [m(a, "n", .member, 0, .active, b.id), m(b)]), ("added_by_zero_equals_none", [m(a, "n", .member, 0, .active, Data(repeating: 0, count: 33)), m(b)]),
            ("fifty", (0..<50).map { i in GroupMember(peerId: Data([5]) + seq(i * 3, 32), displayName: "", role: i == 0 ? .admin : .member, joinedAtEpoch: UInt64(i), status: i % 7 == 0 ? .removed : .pendingSKDM, addedBy: i == 0 ? nil : Data([5]) + seq(0, 32)) }),
            ("prefix_ordering", [GroupMember(peerId: Data([5, 1]) + Data(repeating: 0, count: 31), displayName: "", role: .member, joinedAtEpoch: 0, status: .active, addedBy: nil), GroupMember(peerId: Data([5, 0]) + Data(repeating: 255, count: 31), displayName: "", role: .member, joinedAtEpoch: 0, status: .active, addedBy: nil)]),
        ]
        for (n, ms) in cases {
            v.append(vec("member_root_\(n)", "member_root", ["members": ms.map { memberJSON($0) }], hex(ChatGroup.memberSetRoot(of: ms))))
        }
    }

    // MARK: bootstrap codec

    private static func bootstrapCodec(_ v: inout [Obj], _ ctx: Ctx) {
        let a = ctx.actor("A"), b = ctx.actor("B"), c = ctx.actor("C")
        let sim = Sim(ctx, creator: a, members: [(b, .member, "Bob"), (c, .admin, "Carol")])
        _ = sim.go(a, .rename(newName: "Rock Group \u{1F3B8}"))
        _ = sim.go(a, .removeMember(peerId: c.id))
        sim.g.members[1].status = .active
        let g = sim.g
        let boot = ctx.bootstrap(a, group: g)
        let enc = try! boot.encoded()
        v.append(vec("bootstrap_encode_valid", "bootstrap_encode", ["bootstrap": bootJSON(boot)], ["header": hex(try! boot.encodedHeader()), "encoded": hex(enc)] as Obj))
        v.append(vec("bootstrap_decode_valid", "bootstrap_decode", ["bytes": hex(enc)], bootJSON(GroupBootstrap.decode(enc)!)))
        func rec(_ n: String, _ bytes: Data, local: Data? = nil) {
            let d = GroupBootstrap.decode(bytes)
            var out: Obj = ["decoded": d != nil]
            if let d {
                out["bootstrap"] = bootJSON(d)
                out["valid"] = (try? d.verifySignature()) == true
                out["root_ok"] = d.verifyMemberSetRoot()
                for (i, who) in [a, b, c, ctx.actor("X")].enumerated() {
                    out["into_group_\(i)"] = d.intoChatGroup(localIdentityPub: who.id).map { stateJSON($0) } ?? NSNull()
                }
            }
            v.append(vec("bootstrap_\(n)", "bootstrap_decode_verify", ["bytes": hex(bytes), "locals": [a, b, c, ctx.actor("X")].map { hex($0.id) }], out))
        }
        rec("valid", enc)
        for cut in [0, 1, 16, 17, 25, 57, 90, 91, 123, 155, 157, 158, 159, enc.count - 65, enc.count - 64, enc.count - 1] where cut < enc.count {
            rec("cut_\(cut)", Data(enc.prefix(cut)))
        }
        rec("trailing", enc + Data([0]))
        var d = enc; d[0] = 1; rec("version_1", d)
        d = enc; d[0] = 3; rec("version_3", d)
        var flipped = enc; flipped[20] ^= 1; rec("flip_epoch", flipped)
        flipped = enc; flipped[enc.count - 1] ^= 1; rec("flip_signature", flipped)
        flipped = enc; flipped[130] ^= 1; rec("flip_root", flipped)
        // Hand built header with bad member rows.
        func rawBoot(count: Int, rows: Data, name: Data = Data("g".utf8)) -> Data {
            cat(Data([2]), gid, be(3, 8), seq(1, 32), a.id, be(t0, 8), ChatGroup.memberSetRoot(of: []), be(UInt64(name.count), 2), name, Data([UInt8(count)]), rows, Data(repeating: 0x55, count: 64))
        }
        func row(_ p: Data, role: UInt8 = 1, status: UInt8 = 0, joined: UInt64 = 0, hasBy: UInt8 = 0, by: Data = Data(), name: Data = Data()) -> Data {
            cat(p, Data([role, status]), be(joined, 8), Data([hasBy]), by, be(UInt64(name.count), 2), name)
        }
        rec("raw_zero_members", rawBoot(count: 0, rows: Data()))
        rec("raw_one_row", rawBoot(count: 1, rows: row(a.id)))
        rec("raw_row_role_2", rawBoot(count: 1, rows: row(a.id, role: 2)))
        rec("raw_row_status_3", rawBoot(count: 1, rows: row(a.id, status: 3)))
        rec("raw_row_status_2_removed", rawBoot(count: 1, rows: row(a.id, status: 2)))
        rec("raw_row_status_1_pending", rawBoot(count: 1, rows: row(a.id, status: 1)))
        rec("raw_has_added_by_2", rawBoot(count: 1, rows: row(a.id, hasBy: 2, by: a.id)))
        rec("raw_has_added_by_1", rawBoot(count: 1, rows: row(a.id, hasBy: 1, by: b.id)))
        rec("raw_has_added_by_1_short", rawBoot(count: 1, rows: row(a.id, hasBy: 1, by: b.id.prefix(32))))
        rec("raw_count_51", rawBoot(count: 51, rows: Data()))
        rec("raw_count_2_one_row", rawBoot(count: 2, rows: row(a.id)))
        rec("raw_bad_utf8_name", rawBoot(count: 0, rows: Data(), name: Data([0xC0, 0x80])))
        rec("raw_bom_name", rawBoot(count: 0, rows: Data(), name: Data([0xEF, 0xBB, 0xBF, 0x61])))
        rec("raw_member_bad_utf8", rawBoot(count: 1, rows: row(a.id, name: Data([0xFF]))))
        rec("raw_duplicate_rows", rawBoot(count: 2, rows: row(a.id) + row(a.id, role: 0)))
        rec("raw_epoch_max", cat(Data([2]), gid, be(.max, 8), seq(1, 32), a.id, be(t0, 8), ChatGroup.memberSetRoot(of: []), be(1, 2), Data("g".utf8), Data([1]), row(a.id), Data(repeating: 0x55, count: 64)))
        // Real signed variants: wrong tag, wrong signer, root lie, listed twice, epoch max, 50 and 51 members.
        rec("signed_op_tag", try! ctx.bootstrap(a, group: g, tag: Session.SignatureContext.groupOp).encoded())
        rec("signed_root_lie", try! ctx.bootstrap(a, group: g, root: Data(repeating: 1, count: 32)).encoded())
        rec("signed_by_b_claims_a", try! { () throws -> Data in
            let x = ctx.bootstrap(b, group: g)
            return try GroupBootstrap(groupId: x.groupId, displayName: x.displayName, members: x.members, currentEpoch: x.currentEpoch, lastOpDigest: x.lastOpDigest, operatorIdentity: a.id, timestampMillis: x.timestampMillis, memberSetRoot: x.memberSetRoot, signature: x.signature).encoded()
        }())
        let dup = g.members + [g.members[1]]
        rec("signed_duplicate_peer", try! ctx.bootstrap(a, group: g, members: dup).encoded())
        rec("signed_epoch_max", try! ctx.bootstrap(a, group: g, epoch: .max).encoded())
        rec("signed_epoch_max_minus_1", try! ctx.bootstrap(a, group: g, epoch: .max - 1).encoded())
        let fifty = (0..<50).map { i in GroupMember(peerId: i == 0 ? a.id : Data([5]) + seq(i * 3, 32), displayName: "", role: i == 0 ? .admin : .member, joinedAtEpoch: 0, status: .pendingSKDM, addedBy: a.id) }
        rec("signed_fifty", try! ctx.bootstrap(a, group: g, members: fifty).encoded())
        let fiftyOne = fifty + [GroupMember(peerId: Data([5]) + seq(200, 32), displayName: "", role: .member, joinedAtEpoch: 0, status: .active, addedBy: nil)]
        let b51 = GroupBootstrap(groupId: gid, displayName: "g", members: fiftyOne, currentEpoch: 1, lastOpDigest: seq(1, 32), operatorIdentity: a.id, timestampMillis: t0, memberSetRoot: ChatGroup.memberSetRoot(of: fiftyOne), signature: Data(repeating: 0, count: 64))
        v.append(vec("bootstrap_encode_51_members", "bootstrap_encode", ["bootstrap": bootJSON(b51)], ["error": true] as Obj))
        let bigName = GroupBootstrap(groupId: gid, displayName: String(repeating: "a", count: 65_536), members: [], currentEpoch: 1, lastOpDigest: seq(1, 32), operatorIdentity: a.id, timestampMillis: t0, memberSetRoot: ChatGroup.memberSetRoot(of: []), signature: Data(repeating: 0, count: 64))
        // Version 3 bootstrap with its block (docs/PROTOCOL.md 13.10).
        let boot3 = GroupBootstrap(groupId: boot.groupId, displayName: boot.displayName, members: boot.members, currentEpoch: boot.currentEpoch,
                                   lastOpDigest: boot.lastOpDigest, operatorIdentity: boot.operatorIdentity, timestampMillis: boot.timestampMillis,
                                   memberSetRoot: boot.memberSetRoot, signature: boot.signature, version: GroupBootstrap.bootstrapVersionPQ, pq: dummyPQBlock)
        let enc3 = try! boot3.encoded()
        v.append(vec("bootstrap_encode_v3", "bootstrap_encode", ["bootstrap": bootJSON(boot3)], ["header": hex(try! boot3.encodedHeader()), "encoded": hex(enc3)] as Obj))
        v.append(vec("bootstrap_decode_v3", "bootstrap_decode", ["bytes": hex(enc3)], bootJSON(GroupBootstrap.decode(enc3)!)))
        rec("v3_without_block", Data(enc3.prefix(enc3.count - GroupOp.pqBlockSize)))
        rec("v3_block_trailing", enc3 + Data([0]))
        var bj = bootJSON(bigName)
        bj["name"] = ""
        bj["name_repeat"] = ["unit": "a", "count": 65_536] as Obj
        v.append(vec("bootstrap_encode_name_65536", "bootstrap_encode", ["bootstrap": bj], ["error": true] as Obj))
        // Signed message domain.
        v.append(vec("bootstrap_signed_message", "bootstrap_signed_message", ["bootstrap": bootJSON(boot)],
                     ["message": hex(Data([0, UInt8(Session.SignatureContext.groupBootstrap.count)]) + Session.SignatureContext.groupBootstrap + (try! boot.encodedHeader()))] as Obj))
    }

    // MARK: a simulated sender that keeps the signing state

    private final class Sim {
        let ctx: Ctx
        var g: ChatGroup
        let createOp: GroupOp
        init(_ ctx: Ctx, creator: Actor, members: [(Actor, GroupRole, String)], name: String = "team", groupId: Data = GroupGoldenVectorTests.gid) {
            self.ctx = ctx
            var initial = [GroupOpInitialMember(peerId: creator.id, role: .admin, displayName: "")]
            initial += members.map { GroupOpInitialMember(peerId: $0.0.id, role: $0.1, displayName: $0.2) }
            createOp = ctx.op(creator, .create(name: name, initialMembers: initial), epoch: 0, parent: GroupOp.zeroParentDigest, prior: ChatGroup.memberSetRoot(of: []), groupId: groupId)
            g = ChatGroup.create(fromCreate: createOp, signedBytes: try! createOp.encoded(), localIdentityPub: creator.id)!
            g.pendingInvitation = false
        }
        func op(_ a: Actor, _ k: GroupOpKind) -> GroupOp {
            ctx.op(a, k, epoch: g.currentEpoch + 1, parent: g.lastOpDigest, prior: g.memberSetRoot, groupId: g.id)
        }
        @discardableResult func go(_ a: Actor, _ k: GroupOpKind) -> GroupOp {
            let o = op(a, k)
            let r = g.apply(o)
            guard case .applied = r else { fatalError("sim op rejected: \(r)") }
            return o
        }
        var createHex: String { GroupGoldenVectorTests.hex(try! createOp.encoded()) }
    }

    // MARK: walks

    private struct Walk {
        var name: String
        var initObj: Obj
        var steps: [Obj] = []
        var local: Data?
        var device = 1

        init(_ name: String, create sim: Sim, accepted: Bool = true, local: Actor?, device: Int = 1) {
            self.name = name
            initObj = ["kind": "create", "op": sim.createHex, "invited": !accepted]
            self.local = local?.id
            self.device = device
        }
        init(_ name: String, state: Obj, local: Actor?, device: Int = 1) {
            self.name = name
            initObj = ["kind": "state", "state": state]
            self.local = local?.id
            self.device = device
        }
        init(_ name: String, bootstrap: GroupBootstrap, local: Actor, device: Int = 1) {
            self.name = name
            initObj = ["kind": "bootstrap", "bytes": GroupGoldenVectorTests.hex(try! bootstrap.encoded()), "local": GroupGoldenVectorTests.hex(local.id)]
            self.local = local.id
            self.device = device
        }

        mutating func apply(_ op: GroupOp, local: Data?? = nil, device: Int? = nil, quiet: Bool = false) {
            apply(raw: try! op.encoded(), local: local, device: device, quiet: quiet)
        }
        mutating func apply(raw: Data, local: Data?? = nil, device: Int? = nil, quiet: Bool = false) {
            let l: Data? = local ?? self.local
            steps.append(["t": "apply", "op": GroupGoldenVectorTests.hex(raw), "local": l.map { GroupGoldenVectorTests.hex($0) } ?? NSNull(), "device": device ?? self.device, "quiet": quiet])
        }
        mutating func replay() { steps.append(["t": "replay"]) }
        mutating func clearUndo() { steps.append(["t": "clear_undo"]) }
        /// An admin resync (13.5) of a group we hold: `payload` is the body of a kind 0x09 envelope.
        mutating func resync(_ payload: Data, sender: Actor, local: Actor? = nil, contact: Bool = true) {
            steps.append(["t": "resync", "payload": GroupGoldenVectorTests.hex(payload), "sender": GroupGoldenVectorTests.hex(sender.id),
                          "local": GroupGoldenVectorTests.hex((local?.id ?? self.local)!), "operator_is_contact": contact])
        }
        mutating func step(_ o: Obj) { steps.append(o) }
    }

    private static func runWalk(_ w: Walk) -> Obj {
        var g: ChatGroup
        switch w.initObj["kind"] as! String {
        case "create":
            let bytes = unhex(w.initObj["op"] as! String)
            g = ChatGroup.create(fromCreate: GroupOp.decode(bytes)!, signedBytes: bytes, localIdentityPub: Data())!
            g.pendingInvitation = w.initObj["invited"] as! Bool
        case "bootstrap":
            g = GroupBootstrap.decode(unhex(w.initObj["bytes"] as! String))!.intoChatGroup(localIdentityPub: unhex(w.initObj["local"] as! String))!
        default:
            g = groupFromState(w.initObj["state"] as! Obj)
        }
        var outs: [Obj] = []
        var prev: NSDictionary?
        for s in w.steps {
            var out: Any = NSNull()
            func peer(_ k: String) -> Data { unhex(s[k] as! String) }
            switch s["t"] as! String {
            case "apply":
                let local = (s["local"] as? String).map { unhex($0) }
                var sx = ChatGroup.ApplySideEffects(localIdentityPub: local, localDevice: UInt8(s["device"] as! Int))
                let op = GroupOp.decode(unhex(s["op"] as! String))!
                out = ["outcome": outcomeJSON(g.apply(op, sideEffects: &sx)), "sx": sxJSON(sx)] as Obj
            case "replay": g.replayPending()
            case "clear_undo": g.undo.clear()
            case "resync":
                let r = g.evaluateIncomingResync(
                    payload: unhex(s["payload"] as! String), sender: peer("sender"), local: peer("local"),
                    operatorIsContact: { _ in s["operator_is_contact"] as! Bool }
                )
                switch r {
                case let .success(sx): out = ["result": "Ok", "sx": sxJSON(sx)] as Obj
                case let .failure(why): out = ["result": why.rawValue] as Obj
                }
            case "set_member_dist": g.setMemberDistId(UUID(dataBytes: peer("dist")), for: peer("peer"))
            case "set_device_dist": g.setDeviceDistId(UUID(dataBytes: peer("dist")), for: peer("peer"), device: UInt8(s["device"] as! Int))
            case "forget_chains": g.forgetChains(of: peer("peer"))
            case "forget_device": g.forgetDeviceChain(of: peer("peer"), device: UInt8(s["device"] as! Int))
            case "record_superseded": g.recordSupersededDistId(for: peer("peer"), oldDist: UUID(dataBytes: peer("dist")))
            case "record_digests":
                for e in (s["from"] as! Int)...(s["to"] as! Int) { g.recordDigest(Blake3.hash(be(UInt64(e), 8)), atEpoch: UInt64(e)) }
            case "record_digest": g.recordDigest(peer("digest"), atEpoch: (s["epoch"] as! NSNumber).uint64Value)
            case "q_accepts_dist": out = g.acceptsDistId(UUID(dataBytes: peer("dist")), from: peer("peer"))
            case "q_can_send": out = g.canSend(asLocal: peer("peer"))
            case "q_accepts_msg": out = g.acceptsIncomingMessage(from: peer("peer"))
            case "q_role": out = g.role(of: peer("peer")).map { roleName($0) as Any } ?? NSNull()
            case "q_digest": out = g.digest(forEpoch: (s["epoch"] as! NSNumber).uint64Value).map { hex($0) as Any } ?? NSNull()
            case "q_root": out = hex(g.memberSetRoot)
            case "q_active": out = g.activeMembers.count
            case "q_current_dist": out = g.currentDistId(of: peer("peer"), device: UInt8(s["device"] as! Int)).map { hex($0.dataBytes) as Any } ?? NSNull()
            case "head":
                // A chain head received from `peer` (docs/PROTOCOL.md 13.6): the verdict is judged before the automaton runs.
                let h = GroupChatHead(epoch: (s["epoch"] as! NSNumber).uint64Value, lastOpDigest: peer("digest"))
                let verdict = g.headVerdict(h)
                let warn = g.noteHead(h, from: peer("peer"))
                out = ["verdict": "\(verdict)", "warn": warn] as Obj
            case "note_lost": g.undo.noteLost(peer("digest"))
            case "set_own":
                g.currentEpoch = (s["epoch"] as! NSNumber).uint64Value
                g.lastOpDigest = peer("digest")
                g.recordDigest(g.lastOpDigest, atEpoch: g.currentEpoch)
            default: fatalError("unknown step \(s)")
            }
            var rec: Obj = ["out": out]
            // The state is listed when it changed since the step before (and not for quiet steps); no `state` key
            // means "the same as before".
            let now = stateJSON(g) as NSDictionary
            if (s["quiet"] as? Bool) != true, prev == nil || !prev!.isEqual(now) {
                rec["state"] = now
                prev = now
            }
            outs.append(rec)
        }
        return ["steps": outs, "final": stateJSON(g)]
    }

    private static func addWalk(_ v: inout [Obj], _ w: Walk) {
        var input: Obj = ["init": w.initObj, "steps": w.steps]
        input["name"] = w.name
        v.append(vec("walk_\(w.name)", "walk", input, runWalk(w)))
    }

    private static func walks(_ v: inout [Obj], _ ctx: Ctx) {
        let A = ctx.actor("A"), B = ctx.actor("B"), C = ctx.actor("C"), D = ctx.actor("D"), E = ctx.actor("E"), X = ctx.actor("X")
        func base() -> Sim { Sim(ctx, creator: A, members: [(B, .member, "Bob"), (C, .member, "Carol")]) }
        let uuid = { (n: Int) in UUID(dataBytes: dist(n)) }

        // The happy path as member B, and the same ops seen by the creator.
        do {
            let s = base()
            var w = Walk("happy_chain_as_member", create: s, accepted: false, local: B)
            w.step(["t": "q_root"])
            w.apply(s.go(A, .addMember(peerId: D.id, role: .member, displayName: "Dave")))
            w.apply(s.go(A, .rename(newName: "Renamed")))
            w.apply(s.go(A, .promoteAdmin(peerId: B.id)))
            w.apply(s.go(C, .rotateSenderKey(newDistributionId: uuid(1))))
            w.apply(s.go(B, .addMember(peerId: E.id, role: .admin, displayName: "Eve")))
            w.apply(s.go(C, .rotateSenderKey(newDistributionId: uuid(2))))
            w.apply(s.go(A, .removeMember(peerId: C.id)))
            w.apply(s.go(A, .demoteAdmin(peerId: B.id)))                                       // only the senior admin demotes an admin
            w.apply(s.go(E, .addMember(peerId: C.id, role: .member, displayName: "Carol again")))
            w.step(["t": "q_active"])
            addWalk(&v, w)
            var wa = Walk("happy_chain_as_creator", create: s, accepted: true, local: A)
            let s2 = base()
            wa.apply(s2.go(A, .addMember(peerId: D.id, role: .member, displayName: "Dave")))
            wa.apply(s2.go(A, .removeMember(peerId: B.id)))
            wa.apply(s2.op(A, .removeMember(peerId: A.id)))
            addWalk(&v, wa)
        }

        // Group id, signature and unknown shapes.
        do {
            let s = base()
            var w = Walk("signature_and_group_id", create: s, local: B)
            let good = s.op(A, .rename(newName: "n"))
            let wrongGroup = ctx.op(A, .rename(newName: "n"), epoch: 1, parent: s.g.lastOpDigest, prior: s.g.memberSetRoot, groupId: Data(repeating: 9, count: 16))
            w.apply(wrongGroup)
            var tampered = try! good.encoded(); tampered[tampered.count - 90] ^= 1
            w.apply(raw: tampered)
            var tamperedSig = try! good.encoded(); tamperedSig[tamperedSig.count - 1] ^= 1
            w.apply(raw: tamperedSig)
            let foreign = ctx.op(X, .rename(newName: "n"), epoch: 1, parent: s.g.lastOpDigest, prior: s.g.memberSetRoot)
            let claims = GroupOp(groupId: foreign.groupId, epoch: 1, parentDigest: foreign.parentDigest, operatorIdentity: A.id, timestampMillis: foreign.timestampMillis, priorMemberSetRoot: foreign.priorMemberSetRoot, kind: foreign.kind, signature: foreign.signature)
            w.apply(claims)
            w.apply(ctx.op(A, .rename(newName: "n"), epoch: 1, parent: s.g.lastOpDigest, prior: s.g.memberSetRoot, tag: Session.SignatureContext.groupBootstrap))
            w.apply(ctx.op(A, .rename(newName: "n"), epoch: 1, parent: s.g.lastOpDigest, prior: s.g.memberSetRoot, tag: Data("pizzini.group.op.v1".utf8)))
            // Signature is checked before anything about the epoch: a bad signature at a future epoch is not queued.
            let futureBad = ctx.op(A, .rename(newName: "n"), epoch: 9, parent: s.g.lastOpDigest, prior: s.g.memberSetRoot, tag: Session.SignatureContext.groupBootstrap)
            w.apply(futureBad)
            w.apply(good)
            w.apply(good)
            addWalk(&v, w)
        }

        // Ordering: duplicate, equivocation, wrong parent, queue and replay.
        do {
            let s = base()
            var w = Walk("ordering_duplicate_equivocation", create: s, local: B)
            let o1 = s.go(A, .rename(newName: "one"))
            let create = base()
            let altAt1 = ctx.op(A, .rename(newName: "other one"), epoch: 1, parent: create.g.lastOpDigest, prior: create.g.memberSetRoot)
            w.apply(o1)
            w.apply(o1)
            // The fork rule (see forkWalks) decides a contested epoch while the undo state is there; without it (after a
            // restart) the same situation is an equivocation, which is what this walk is about.
            w.clearUndo()
            w.apply(altAt1)
            let o2 = s.go(A, .rename(newName: "two"))
            w.apply(o2)
            // Wrong parent at the next epoch (signed over the correct prior root).
            let badParent = ctx.op(A, .rename(newName: "forked"), epoch: 3, parent: Data(repeating: 7, count: 32), prior: s.g.memberSetRoot)
            w.apply(badParent)
            let badParentZero = ctx.op(A, .rename(newName: "forked"), epoch: 3, parent: GroupOp.zeroParentDigest, prior: s.g.memberSetRoot)
            w.apply(badParentZero)
            // Epoch 0 and epoch 2 again with different content.
            w.apply(ctx.op(A, .rename(newName: "zero"), epoch: 0, parent: GroupOp.zeroParentDigest, prior: s.g.memberSetRoot))
            w.clearUndo()
            w.apply(ctx.op(A, .rename(newName: "two b"), epoch: 2, parent: o1.digestOrFail(), prior: s.g.memberSetRoot))
            w.apply(o2)
            w.step(["t": "q_digest", "epoch": 1]); w.step(["t": "q_digest", "epoch": 2]); w.step(["t": "q_digest", "epoch": 3])
            addWalk(&v, w)
        }
        do {
            let s = base()
            var w = Walk("queue_out_of_order_and_drain", create: s, local: B)
            let o1 = s.go(A, .addMember(peerId: D.id, role: .member, displayName: "D"))
            let o2 = s.go(A, .rename(newName: "two"))
            let o3 = s.go(A, .promoteAdmin(peerId: D.id))
            let o4 = s.go(D, .addMember(peerId: E.id, role: .member, displayName: "E"))
            let o5 = s.go(A, .rotateSenderKey(newDistributionId: uuid(5)))
            w.apply(o4); w.apply(o2); w.apply(o5); w.apply(o4); w.apply(o3)
            w.step(["t": "replay"])
            w.apply(o1)
            w.step(["t": "replay"])
            // A queued op that fails its gates when its turn comes is dropped for good (a ghost member witness).
            let s3 = base()
            var w3 = Walk("queue_failing_op_is_dropped", create: s3, local: B)
            let p1 = s3.go(A, .rename(newName: "one"))
            let ghost = ctx.op(A, .addMember(peerId: D.id, role: .member, displayName: "ghost"), epoch: 2, parent: s3.g.lastOpDigest, prior: Data(repeating: 3, count: 32))
            let p3 = ctx.op(A, .rename(newName: "three"), epoch: 3, parent: p1.digestOrFail(), prior: s3.g.memberSetRoot)
            w3.apply(ghost); w3.apply(p3); w3.apply(p1); w3.step(["t": "replay"])
            addWalk(&v, w); addWalk(&v, w3)
            // A queued op whose parent does not chain, a queued bad authorization, and a queue entry older than the epoch.
            let s4 = base()
            var w4 = Walk("queue_parent_and_authorization_failures", create: s4, local: B)
            let q1 = s4.go(A, .rename(newName: "one"))
            let q2 = ctx.op(A, .rename(newName: "two"), epoch: 2, parent: Data(repeating: 1, count: 32), prior: s4.g.memberSetRoot)
            let q3 = ctx.op(B, .rename(newName: "by member"), epoch: 3, parent: q2.digestOrFail(), prior: s4.g.memberSetRoot)
            w4.apply(q3); w4.apply(q2); w4.apply(q1)
            let q2ok = s4.go(A, .rename(newName: "two ok"))
            w4.apply(q2ok)
            addWalk(&v, w4)
        }
        // Queue caps.
        do {
            let s = base()
            var w = Walk("queue_per_operator_cap_64", create: s, local: B)
            // The operator is a member (the lane of operators the group knows allows 64 each; a stranger gets 4, see forkWalks).
            var ops: [GroupOp] = []
            for i in 0..<66 { ops.append(ctx.op(C, .removeMember(peerId: B.id), epoch: UInt64(5 + i), parent: Data(repeating: UInt8(i), count: 32), prior: s.g.memberSetRoot)) }
            for (i, o) in ops.enumerated() { w.apply(o, quiet: i != 62 && i != 63 && i != 64 && i != 65) }
            // A different operator is not blocked by the full one.
            w.apply(ctx.op(A, .removeMember(peerId: C.id), epoch: 5, parent: Data(repeating: 0xAA, count: 32), prior: s.g.memberSetRoot))
            w.apply(ops[0])
            addWalk(&v, w)
            // Undecodable entries in the queue count in neither lane (the caps count parked ops that decode): 1023 of them do
            // not keep a genuine op out. The lane caps themselves are walked in forkWalks (1008 and 16 slots).
            var st = stateJSON(s.g)
            st["invited"] = false
            st["pending_raw"] = (0..<1023).map { hex(be(UInt64($0), 2)) }
            var w2 = Walk("queue_undecodable_entries_take_no_slot", state: st, local: B)
            w2.apply(ops[0], quiet: true)
            w2.apply(ops[1], quiet: false)
            w2.apply(ops[2], quiet: false)
            w2.step(["t": "replay"])
            addWalk(&v, w2)
        }

        // Authorization.
        do {
            let s = base()
            var w = Walk("authorization", create: s, local: B)
            let kinds: [(String, GroupOpKind)] = [
                ("add", .addMember(peerId: D.id, role: .member, displayName: "D")), ("remove", .removeMember(peerId: C.id)),
                ("rename", .rename(newName: "n")), ("promote", .promoteAdmin(peerId: C.id)), ("demote", .demoteAdmin(peerId: A.id)),
                ("create", .create(name: "again", initialMembers: [GroupOpInitialMember(peerId: A.id, role: .admin, displayName: "")])),
            ]
            for (_, k) in kinds { w.apply(s.op(B, k)) }            // a member
            for (_, k) in kinds { w.apply(s.op(X, k)) }            // a stranger
            w.apply(s.op(A, kinds[5].1))                           // Create through apply, even by the admin
            w.apply(s.op(X, .rotateSenderKey(newDistributionId: uuid(1))))   // a stranger rotating
            w.apply(s.go(B, .rotateSenderKey(newDistributionId: uuid(2))))   // a member rotating: fine
            w.apply(s.go(A, .removeMember(peerId: C.id)))
            w.apply(s.op(C, .rotateSenderKey(newDistributionId: uuid(3))))   // removed member rotating
            w.apply(s.op(C, .rename(newName: "n")))
            w.apply(s.go(A, .promoteAdmin(peerId: B.id)))
            w.apply(s.go(B, .rename(newName: "now admin")))
            w.apply(s.go(A, .demoteAdmin(peerId: B.id)))
            w.apply(s.op(B, .rename(newName: "no longer")))
            // A removed admin loses the power.
            w.apply(s.go(A, .promoteAdmin(peerId: B.id)))
            w.apply(s.go(A, .removeMember(peerId: B.id)))
            w.apply(s.op(B, .rename(newName: "removed admin")))
            addWalk(&v, w)
        }

        // Member set root.
        do {
            let s = base()
            var w = Walk("member_set_root", create: s, local: B)
            let stale = s.g.memberSetRoot
            let o1 = s.go(A, .addMember(peerId: D.id, role: .member, displayName: "D"))
            let staleOp = ctx.op(A, .rename(newName: "stale root"), epoch: 2, parent: s.g.lastOpDigest, prior: stale)
            w.apply(o1)
            w.apply(staleOp)
            w.apply(ctx.op(A, .rename(newName: "zero root"), epoch: 2, parent: s.g.lastOpDigest, prior: Data(repeating: 0, count: 32)))
            w.apply(ctx.op(A, .rename(newName: "empty root"), epoch: 2, parent: s.g.lastOpDigest, prior: ChatGroup.memberSetRoot(of: [])))
            // Names are not part of the root; a promote is (role), a rename is not, SKDM pending vs active is not.
            let sameDespiteNames = ctx.op(A, .rename(newName: "names are free"), epoch: 2, parent: s.g.lastOpDigest, prior: ChatGroup.memberSetRoot(of: s.g.members.map { var m = $0; m.displayName = "other"; m.status = .active; return m }))
            w.apply(sameDespiteNames)
            addWalk(&v, w)
        }

        // Membership rules.
        do {
            let s = base()
            var w = Walk("membership_rules", create: s, local: B)
            w.apply(s.op(A, .addMember(peerId: B.id, role: .member, displayName: "again")))     // active already
            w.apply(s.op(A, .addMember(peerId: A.id, role: .member, displayName: "self")))      // the admin himself
            w.apply(s.op(A, .removeMember(peerId: D.id)))                                       // unknown
            w.apply(s.op(A, .promoteAdmin(peerId: D.id)))
            w.apply(s.op(A, .demoteAdmin(peerId: D.id)))
            w.apply(s.op(A, .removeMember(peerId: A.id)))                                       // last admin removing himself
            w.apply(s.op(A, .demoteAdmin(peerId: A.id)))                                        // last admin demoted
            w.apply(s.go(A, .promoteAdmin(peerId: B.id)))
            w.apply(s.go(A, .promoteAdmin(peerId: B.id)))                                       // twice
            w.apply(s.go(A, .demoteAdmin(peerId: C.id)))                                        // member demoted: a no-op that applies
            w.apply(s.go(B, .removeMember(peerId: B.id)))                                       // an admin removing himself, another admin left
            w.apply(s.op(B, .removeMember(peerId: B.id)))                                       // no longer a member
            w.apply(s.op(A, .removeMember(peerId: B.id)))                                       // already removed
            w.apply(s.op(A, .promoteAdmin(peerId: B.id)))                                       // removed target
            w.apply(s.go(A, .addMember(peerId: B.id, role: .admin, displayName: "Bob back")))   // re-add as admin
            w.apply(s.go(A, .rename(newName: "")))                                              // apply allows an empty name
            w.apply(s.go(A, .rename(newName: "\u{FEFF}Team")))                                  // a BOM name
            w.apply(s.go(A, .rename(newName: "\u{FEFF}Team")))                                  // same name again
            addWalk(&v, w)
            // Self removal of a member (not an admin) needs an admin.
            let s2 = base()
            var w2 = Walk("member_cannot_remove_self", create: s2, local: C)
            w2.apply(s2.op(C, .removeMember(peerId: C.id)))
            w2.apply(s2.go(A, .removeMember(peerId: C.id)))
            w2.step(["t": "q_can_send", "peer": hex(C.id)])
            addWalk(&v, w2)
        }

        // The cap of 50 active members: n-1, n, n+1, with removals and re-adds.
        do {
            let ms = (1..<49).map { ctx.actor("M\($0)") }
            let s = Sim(ctx, creator: A, members: ms.map { ($0, .member, "") })
            // 1 + 48 = 49 members.
            let extra1 = ctx.actor("N1"), extra2 = ctx.actor("N2")
            var w = Walk("cap_50", create: s, local: ms[0])
            w.step(["t": "q_active"])
            w.apply(s.go(A, .addMember(peerId: extra1.id, role: .member, displayName: "fiftieth")))        // 50th: ok
            w.step(["t": "q_active"])
            w.apply(s.op(A, .addMember(peerId: extra2.id, role: .member, displayName: "fifty-first")), quiet: true)   // 51st: refused
            w.apply(s.go(A, .removeMember(peerId: ms[5].id)), quiet: true)                                   // 49
            w.apply(s.go(A, .addMember(peerId: extra2.id, role: .member, displayName: "fifty-first")), quiet: true)  // 50 again
            w.apply(s.op(A, .addMember(peerId: ms[5].id, role: .member, displayName: "re-add over the cap")), quiet: true) // re-add refused at 50
            w.apply(s.go(A, .removeMember(peerId: ms[6].id)), quiet: true)
            w.apply(s.go(A, .addMember(peerId: ms[5].id, role: .member, displayName: "re-add")), quiet: false) // re-add at 49: ok
            w.step(["t": "q_active"])
            addWalk(&v, w)
            // A Create with 50 and the bootstrap of 50 take, 51 cannot even be built; create_from_create with 51 is below.
        }

        // Rotation and the history of superseded ids.
        do {
            let s = base()
            var w = Walk("rotate_history", create: s, local: B)
            for i in 1...6 { w.apply(s.go(C, .rotateSenderKey(newDistributionId: uuid(i)))) }
            for i in 1...7 { w.step(["t": "q_accepts_dist", "peer": hex(C.id), "dist": hex(dist(i))]) }
            w.step(["t": "q_accepts_dist", "peer": hex(B.id), "dist": hex(dist(6))])
            // The same id twice does not duplicate the history.
            w.apply(s.go(C, .rotateSenderKey(newDistributionId: uuid(6))))
            w.apply(s.go(C, .rotateSenderKey(newDistributionId: uuid(5))))
            w.step(["t": "q_current_dist", "peer": hex(C.id), "device": 1])
            addWalk(&v, w)
            // Own rotation on another device, own rotation on device 1, and removals that ask for a rotation or a clear.
            let s2 = base()
            var w2 = Walk("rotate_own_other_device", create: s2, local: B, device: 2)
            w2.step(["t": "set_member_dist", "peer": hex(B.id), "dist": hex(dist(100))])
            w2.apply(s2.go(B, .rotateSenderKey(newDistributionId: uuid(7))))
            w2.apply(s2.go(C, .rotateSenderKey(newDistributionId: uuid(8))))
            addWalk(&v, w2)
            let s2b = base()
            var w2b = Walk("rotate_own_device_1", create: s2b, local: B, device: 1)
            w2b.step(["t": "set_member_dist", "peer": hex(B.id), "dist": hex(dist(100))])
            w2b.apply(s2b.go(B, .rotateSenderKey(newDistributionId: uuid(7))))
            addWalk(&v, w2b)
            let s3 = base()
            var w3 = Walk("removal_side_effects", create: s3, local: B)
            w3.step(["t": "set_member_dist", "peer": hex(C.id), "dist": hex(dist(30))])
            w3.step(["t": "set_device_dist", "peer": hex(C.id), "dist": hex(dist(31)), "device": 2])
            w3.apply(s3.go(A, .addMember(peerId: D.id, role: .member, displayName: "D")))
            w3.apply(s3.go(A, .removeMember(peerId: C.id)))                      // someone else: rotate
            w3.apply(s3.go(A, .removeMember(peerId: B.id)))                      // me: clear
            w3.apply(s3.op(A, .removeMember(peerId: D.id)), local: .some(nil))   // a viewer without identity
            addWalk(&v, w3)
            // Without a local identity nothing is requested; with another identity (a stranger) a removal rotates nothing.
            let s4 = base()
            var w4 = Walk("removal_without_local_identity", create: s4, local: nil)
            w4.apply(s4.go(A, .removeMember(peerId: C.id)))
            w4.apply(s4.go(A, .addMember(peerId: C.id, role: .member, displayName: "back")))
            w4.apply(s4.go(A, .removeMember(peerId: B.id)), local: .some(X.id))
            addWalk(&v, w4)
        }

        // Re-add resets the chains and the joined epoch.
        do {
            let s = base()
            var w = Walk("readd_forgets_chains", create: s, local: B)
            w.step(["t": "set_member_dist", "peer": hex(C.id), "dist": hex(dist(10))])
            w.step(["t": "set_member_dist", "peer": hex(C.id), "dist": hex(dist(11))])
            w.step(["t": "set_device_dist", "peer": hex(C.id), "dist": hex(dist(12)), "device": 3])
            w.step(["t": "set_device_dist", "peer": hex(C.id), "dist": hex(dist(13)), "device": 3])
            w.step(["t": "set_device_dist", "peer": hex(C.id), "dist": hex(dist(14)), "device": 1])
            w.apply(s.go(A, .removeMember(peerId: C.id)))
            w.apply(s.go(A, .addMember(peerId: C.id, role: .member, displayName: "C2")))
            w.step(["t": "q_accepts_dist", "peer": hex(C.id), "dist": hex(dist(11))])
            w.step(["t": "q_role", "peer": hex(C.id)])
            addWalk(&v, w)
        }

        // Dist id bookkeeping on its own.
        do {
            let s = base()
            var w = Walk("dist_bookkeeping", create: s, local: B)
            for i in 1...6 { w.step(["t": "set_member_dist", "peer": hex(C.id), "dist": hex(dist(i))]) }
            w.step(["t": "set_member_dist", "peer": hex(C.id), "dist": hex(dist(6))])
            for i in 1...5 { w.step(["t": "set_device_dist", "peer": hex(C.id), "dist": hex(dist(20 + i)), "device": 2]) }
            w.step(["t": "set_device_dist", "peer": hex(C.id), "dist": hex(dist(25)), "device": 5])
            w.step(["t": "set_device_dist", "peer": hex(C.id), "dist": hex(dist(30)), "device": 1])
            for q in [3, 6, 25, 21, 22, 30, 99] { w.step(["t": "q_accepts_dist", "peer": hex(C.id), "dist": hex(dist(q))]) }
            w.step(["t": "q_current_dist", "peer": hex(C.id), "device": 2]); w.step(["t": "q_current_dist", "peer": hex(C.id), "device": 4])
            w.step(["t": "record_superseded", "peer": hex(C.id), "dist": hex(dist(77))])
            w.step(["t": "forget_device", "peer": hex(C.id), "device": 2])
            w.step(["t": "forget_device", "peer": hex(C.id), "device": 5])
            w.step(["t": "forget_device", "peer": hex(C.id), "device": 5])
            w.step(["t": "forget_chains", "peer": hex(C.id)])
            w.step(["t": "q_accepts_dist", "peer": hex(C.id), "dist": hex(dist(30))])
            addWalk(&v, w)
        }

        // Pre join history and the bootstrap seam.
        do {
            let s = base()
            _ = s.go(A, .rename(newName: "one"))
            _ = s.go(A, .addMember(peerId: D.id, role: .member, displayName: "D"))
            let preState = s.g
            let o3 = s.go(A, .rename(newName: "three"))
            let boot = ctx.bootstrap(A, group: s.g)
            var w = Walk("bootstrap_adoption_then_ops", bootstrap: boot, local: D)
            let o1 = ctx.op(A, .rename(newName: "one"), epoch: 1, parent: preState.recentOpDigests["0"]!, prior: base().g.memberSetRoot)
            w.apply(o1)                                                    // before the join (D joined at epoch 2)
            w.apply(o3)                                                    // at the snapshot epoch: duplicate (digest is the snapshot's)
            w.apply(ctx.op(A, .rename(newName: "forged three"), epoch: 3, parent: Data(repeating: 1, count: 32), prior: s.g.memberSetRoot))   // equivocation at the snapshot epoch
            w.apply(ctx.op(A, .rename(newName: "forged two"), epoch: 2, parent: Data(repeating: 1, count: 32), prior: s.g.memberSetRoot))    // epoch of the join: no cached digest, so duplicate
            w.apply(s.go(A, .rename(newName: "four")))
            w.apply(s.go(A, .addMember(peerId: E.id, role: .member, displayName: "E")))
            w.apply(o1, local: .some(nil))                                // the same pre join op without a local identity: duplicate
            addWalk(&v, w)
            // Without the identity the pre join rule cannot fire.
            var w2 = Walk("prejoin_needs_local_identity", bootstrap: boot, local: D)
            w2.apply(o1, local: .some(nil))
            w2.apply(o1, local: .some(X.id))                              // a local identity that is not a member: no join epoch
            addWalk(&v, w2)
        }

        // Epoch exhaustion: the epoch range ends at `groupEpochMax` (2^32). The group is built from a bootstrap one epoch
        // below the end; the last epoch is taken once, then every op is refused, whatever its epoch.
        do {
            let s = base()
            let last = ChatGroup.groupEpochMax
            let boot = ctx.bootstrap(A, group: s.g, epoch: last - 1)
            var w = Walk("epoch_exhaustion", bootstrap: boot, local: B)
            let g1 = boot.intoChatGroup(localIdentityPub: B.id)!
            w.apply(ctx.op(A, .rename(newName: "last"), epoch: last, parent: g1.lastOpDigest, prior: g1.memberSetRoot))
            w.apply(ctx.op(A, .rename(newName: "beyond"), epoch: last + 1, parent: Data(repeating: 1, count: 32), prior: g1.memberSetRoot))
            w.apply(ctx.op(A, .rename(newName: "far beyond"), epoch: .max, parent: Data(repeating: 1, count: 32), prior: g1.memberSetRoot))
            w.apply(ctx.op(A, .rename(newName: "again"), epoch: last, parent: Data(repeating: 1, count: 32), prior: g1.memberSetRoot))
            w.apply(ctx.op(A, .rename(newName: "old"), epoch: 1, parent: Data(repeating: 1, count: 32), prior: g1.memberSetRoot))
            w.apply(ctx.op(A, .rename(newName: "future"), epoch: 5, parent: Data(repeating: 1, count: 32), prior: g1.memberSetRoot), local: .some(nil))
            w.apply(ctx.op(X, .rename(newName: "future"), epoch: 5, parent: Data(repeating: 1, count: 32), prior: g1.memberSetRoot), local: .some(nil))
            addWalk(&v, w)
            // An op beyond the range is refused as malformed on a group that is nowhere near the end, and never parked.
            let s2 = base()
            var w2 = Walk("epoch_out_of_range", create: s2, local: B)
            w2.apply(ctx.op(A, .rename(newName: "beyond"), epoch: last + 1, parent: Data(repeating: 1, count: 32), prior: s2.g.memberSetRoot))
            w2.apply(ctx.op(A, .rename(newName: "at the end"), epoch: last, parent: Data(repeating: 1, count: 32), prior: s2.g.memberSetRoot))
            addWalk(&v, w2)
        }

        // The window of recent digests.
        do {
            let s = base()
            var w = Walk("recent_digest_window", create: s, local: B)
            let n = ChatGroup.recentOpDigestsWindow
            func digest(_ e: Int) -> String { hex(Blake3.hash(be(UInt64(e), 8))) }
            w.step(["t": "record_digests", "from": 1, "to": n, "quiet": true])
            w.step(["t": "q_digest", "epoch": 0]); w.step(["t": "q_digest", "epoch": 1])
            w.step(["t": "record_digest", "epoch": n + 1, "digest": digest(n + 1)])
            w.step(["t": "record_digest", "epoch": n + 2, "digest": digest(n + 2)])
            w.step(["t": "record_digest", "epoch": n + 40, "digest": digest(n + 40)])
            w.step(["t": "record_digest", "epoch": 3, "digest": digest(3)])
            w.step(["t": "q_digest", "epoch": 3]); w.step(["t": "q_digest", "epoch": 41]); w.step(["t": "q_digest", "epoch": 40])
            addWalk(&v, w)
        }
    }

    // MARK: fork rule, queue lanes, resync (PROTOCOL 13.3 and 13.5)

    private static func forkWalks(_ v: inout [Obj], _ ctx: Ctx) {
        let A = ctx.actor("A"), B = ctx.actor("B"), C = ctx.actor("C"), D = ctx.actor("D"), E = ctx.actor("E"), X = ctx.actor("X")
        /// Admins A and B, member C, one rename applied (epoch 1): the contest is at epoch 2.
        func chain() -> (Sim, GroupOp) {
            let s = Sim(ctx, creator: A, members: [(B, .admin, "Bob"), (C, .member, "Carol")])
            let o1 = s.go(A, .rename(newName: "base"))
            return (s, o1)
        }
        func ranked(_ x: GroupOp, _ y: GroupOp, in g: ChatGroup) -> (win: GroupOp, lose: GroupOp) {
            let rx = ChatGroup.forkRank(rows: g.members, op: x, digest: x.digestOrFail())!, ry = ChatGroup.forkRank(rows: g.members, op: y, digest: y.digestOrFail())!
            return ry.isLess(than: rx) ? (y, x) : (x, y)
        }

        // Two admins sign at epoch 2 with the same parent, in both orders of arrival: the lower digest wins everywhere.
        do {
            let (s, o1) = chain()
            let (win, lose) = ranked(s.op(A, .rename(newName: "from A")), s.op(B, .rename(newName: "from B")), in: s.g)
            let c = Sim(ctx, creator: A, members: [(B, .admin, "Bob"), (C, .member, "Carol")])
            _ = c.go(A, .rename(newName: "base"))
            _ = c.g.apply(win)
            // The chain goes on from the winner on both.
            let later = c.op(A, .rename(newName: "later"))
            var w1 = Walk("fork_winner_first", create: s, local: C)
            w1.apply(o1); w1.apply(win); w1.apply(lose); w1.apply(later)
            w1.step(["t": "q_digest", "epoch": 2]); w1.step(["t": "q_digest", "epoch": 3])
            addWalk(&v, w1)
            var w2 = Walk("fork_loser_first", create: s, local: C)
            w2.apply(o1); w2.apply(lose); w2.apply(win); w2.apply(later)
            w2.step(["t": "q_digest", "epoch": 2]); w2.step(["t": "q_digest", "epoch": 3])
            addWalk(&v, w2)
            // The same as the loser's author sees it, on device 2 (the take back still reports what was undone).
            var w3 = Walk("fork_loser_first_as_author_device_2", create: s, local: lose.operatorIdentity == A.id ? A : B, device: 2)
            w3.apply(o1); w3.apply(lose); w3.apply(win); w3.apply(later)
            addWalk(&v, w3)
        }

        // Taking away authority (RemoveMember, DemoteAdmin) outranks whatever is signed at the same epoch, whatever the digests say.
        do {
            let (s, o1) = chain()
            let removal = s.op(A, .removeMember(peerId: B.id))
            let renameB = s.op(B, .rename(newName: "b stays"))
            var w1 = Walk("fork_class0_removal_first", create: s, local: C)
            w1.apply(o1); w1.apply(removal); w1.apply(renameB)
            addWalk(&v, w1)
            // B signs more on top of his rename before the removal arrives: all of it goes, and B's late op is dropped quietly.
            let bl = Sim(ctx, creator: A, members: [(B, .admin, "Bob"), (C, .member, "Carol")])
            _ = bl.go(A, .rename(newName: "base"))
            _ = bl.go(B, .rename(newName: "b stays"))
            let onTop = bl.go(B, .promoteAdmin(peerId: C.id))
            let late = ctx.op(B, .rename(newName: "late"), epoch: 3, parent: renameB.digestOrFail(), prior: s.g.memberSetRoot)   // built on B's rename
            var w2 = Walk("fork_class0_rename_first_then_removal", create: s, local: C)
            w2.apply(o1); w2.apply(renameB); w2.apply(onTop); w2.apply(removal); w2.apply(late)
            w2.step(["t": "q_role", "peer": hex(C.id)])
            addWalk(&v, w2)
            // DemoteAdmin is class 0 too.
            let demotion = s.op(A, .demoteAdmin(peerId: B.id))
            var w3 = Walk("fork_class0_demotion_outranks", create: s, local: C)
            w3.apply(o1); w3.apply(renameB); w3.apply(demotion)
            w3.apply(ctx.op(B, .rename(newName: "demoted"), epoch: 3, parent: demotion.digestOrFail(), prior: s.g.memberSetRoot))
            addWalk(&v, w3)
        }

        // A deep take back: three ops on the loser, then the winner. The undo list and the lost digests show in the state.
        do {
            let (s, o1) = chain()
            let (win, lose) = ranked(s.op(A, .rename(newName: "from A")), s.op(B, .rename(newName: "from B")), in: s.g)
            let bl = Sim(ctx, creator: A, members: [(B, .admin, "Bob"), (C, .member, "Carol")])
            _ = bl.go(A, .rename(newName: "base"))
            func apply(_ op: GroupOp) { guard case .applied = bl.g.apply(op) else { fatalError("loser branch op rejected") } }
            apply(lose)
            let t1 = bl.go(A, .rename(newName: "on the loser"))
            let t2 = bl.go(A, .promoteAdmin(peerId: C.id))
            let t3 = bl.go(A, .rename(newName: "still on the loser"))
            let c = Sim(ctx, creator: A, members: [(B, .admin, "Bob"), (C, .member, "Carol")])
            _ = c.go(A, .rename(newName: "base"))
            _ = c.g.apply(win)
            let next = c.op(A, .rename(newName: "winner side"))
            var w = Walk("fork_deep_take_back", create: s, local: C)
            w.apply(o1); w.apply(lose); w.apply(t1); w.apply(t2); w.apply(t3)
            w.step(["t": "q_role", "peer": hex(C.id)])
            w.apply(win)                                    // takes back four ops (epochs 2 to 5)
            w.step(["t": "q_role", "peer": hex(C.id)])
            w.apply(t1)                                     // built on the loser, the next epoch: dropped quietly
            w.apply(next)                                   // the winner's chain goes on
            w.apply(t2)                                     // built on the dropped op: dropped quietly too
            w.apply(ctx.op(A, .rename(newName: "stranger"), epoch: 4, parent: Data(repeating: 9, count: 32), prior: s.g.memberSetRoot))   // a parent nobody saw: equivocation
            addWalk(&v, w)
            // A descendant of the loser at an epoch we already hold goes the same quiet way (the contested path).
            var w2 = Walk("fork_descendant_of_loser_at_a_held_epoch", create: s, local: C)
            w2.apply(o1); w2.apply(lose); w2.apply(t1); w2.apply(win); w2.apply(next); w2.apply(t1)
            addWalk(&v, w2)
        }

        // No state to go back to: after a restart (nothing stored) or beyond the depth, a contest is an equivocation.
        do {
            let (s, o1) = chain()
            let (win, lose) = ranked(s.op(A, .rename(newName: "from A")), s.op(B, .rename(newName: "from B")), in: s.g)
            var w = Walk("fork_no_undo_state_is_equivocation", create: s, local: C)
            w.apply(o1); w.apply(lose); w.clearUndo(); w.apply(win)
            addWalk(&v, w)
            let bl = Sim(ctx, creator: A, members: [(B, .admin, "Bob"), (C, .member, "Carol")])
            _ = bl.go(A, .rename(newName: "base"))
            _ = bl.g.apply(lose)
            var w2 = Walk("fork_beyond_undo_depth", create: s, local: C)
            w2.apply(o1); w2.apply(lose)
            for i in 0...ChatGroup.undoDepth {          // depth + 1 ops: the loser's point falls out
                w2.apply(bl.go(A, .rename(newName: "n\(i)")), quiet: i != 0 && i != ChatGroup.undoDepth)
            }
            w2.apply(win)
            addWalk(&v, w2)
        }

        // A contesting op that does not apply changes nothing.
        do {
            let (s, o1) = chain()
            let ours = s.op(A, .rename(newName: "ours"))
            // C is no admin: a lower rank must not take our op back; the op is refused for its authorization.
            var byC = ctx.op(C, .rename(newName: "c 0"), epoch: 2, parent: s.g.lastOpDigest, prior: s.g.memberSetRoot)
            var tries = 0
            while !(byC.digestOrFail().lexicographicallyPrecedes(ours.digestOrFail())) && tries < 64 {
                tries += 1
                byC = ctx.op(C, .rename(newName: "c \(tries)"), epoch: 2, parent: s.g.lastOpDigest, prior: s.g.memberSetRoot)
            }
            // A class 0 op that outranks ours (same operator, so the seniority is equal) and fails its mutation (the member is
            // not in the group): the trial is dropped. A junior admin's removal would lose on seniority before it was tried.
            let badRemoval = s.op(A, .removeMember(peerId: X.id))
            var forged = try! ours.encoded(); forged[forged.count - 1] ^= 1
            var w = Walk("fork_contesting_op_that_does_not_apply", create: s, local: C)
            w.apply(o1); w.apply(ours); w.apply(byC); w.apply(badRemoval)
            w.apply(ctx.op(B, .rename(newName: "wrong root"), epoch: 2, parent: s.g.lastOpDigest, prior: Data(repeating: 4, count: 32)))
            w.apply(raw: forged)
            addWalk(&v, w)
        }

        // Queue lanes.
        do {
            // A flood of throwaway keys takes the 16 slots of the unknown lane and nothing else; the genuine op survives.
            let s = Sim(ctx, creator: A, members: [(B, .member, "Bob"), (C, .member, "Carol")])
            var w = Walk("queue_flood_does_not_displace_genuine_op", create: s, local: B)
            let throwaways = (0..<20).map { ctx.actor("T\($0)") }
            for (i, t) in throwaways.enumerated() {
                w.apply(ctx.op(t, .rename(newName: "spam"), epoch: 9, parent: Data(repeating: UInt8(i), count: 32), prior: s.g.memberSetRoot), quiet: i != 15 && i != 16 && i != 19)
            }
            let o1 = s.go(A, .rename(newName: "one"))
            let o2 = s.go(A, .rename(newName: "two"))
            let o3 = s.go(A, .rename(newName: "three"))
            let o4 = s.go(A, .rename(newName: "four"))
            let genuine = s.op(A, .rename(newName: "genuine five"))
            w.apply(genuine)
            w.apply(o3); w.apply(o2); w.apply(o4)
            w.apply(o1)
            addWalk(&v, w)
            // One unknown operator gets 4 slots, the unknown lane 16 in all; a member operator is not held back by either.
            var w2 = Walk("queue_unknown_operator_cap_4", create: s, local: B)
            for i in 0..<6 { w2.apply(ctx.op(X, .rename(newName: "x\(i)"), epoch: UInt64(5 + i), parent: Data(repeating: UInt8(i), count: 32), prior: s.g.memberSetRoot)) }
            w2.apply(ctx.op(X, .rename(newName: "x0"), epoch: 5, parent: Data(repeating: 0, count: 32), prior: s.g.memberSetRoot))   // a copy is not parked twice
            addWalk(&v, w2)
            var w3 = Walk("queue_unknown_lane_cap_16", create: s, local: B)
            let strangers = (0..<5).map { ctx.actor("U\($0)") }
            for (k, u) in strangers.enumerated() {
                for i in 0..<4 { w3.apply(ctx.op(u, .rename(newName: "u\(k)-\(i)"), epoch: UInt64(5 + i), parent: Data(repeating: UInt8(k), count: 32), prior: s.g.memberSetRoot), quiet: k != 3 && k != 4) }
            }
            w3.apply(ctx.op(C, .rename(newName: "member op"), epoch: 5, parent: Data(repeating: 9, count: 32), prior: s.g.memberSetRoot))   // known lane: still room
            addWalk(&v, w3)
        }
        do {
            // The known lane has 1008 slots, 64 per operator: 16 member operators (15 full, one with 48) fill it.
            let ops = (0..<16).map { ctx.actor("K\($0)") }
            let s = Sim(ctx, creator: A, members: ops.map { ($0, GroupRole.member, "") })
            var w = Walk("queue_known_lane_cap_1008", create: s, local: ops[0])
            var total = 0
            for (k, o) in ops.enumerated() {
                let n = k < 15 ? ChatGroup.pendingOpsPerOperatorCap : 48
                for i in 0..<n {
                    total += 1
                    w.apply(ctx.op(o, .rename(newName: "k"), epoch: UInt64(5 + i), parent: Data(repeating: UInt8(k), count: 32), prior: s.g.memberSetRoot), quiet: true)
                }
            }
            precondition(total == ChatGroup.pendingOpsCap - ChatGroup.pendingUnknownOperatorOpsCap)
            let late = ctx.actor("K16")
            // The lane is full: another member, even the creator, is refused; a stranger still has the unknown lane.
            w.apply(ctx.op(A, .rename(newName: "creator late"), epoch: 5, parent: Data(repeating: 0xEE, count: 32), prior: s.g.memberSetRoot))
            w.apply(ctx.op(ops[15], .rename(newName: "k"), epoch: 60, parent: Data(repeating: 0xEF, count: 32), prior: s.g.memberSetRoot))
            w.apply(ctx.op(late, .rename(newName: "stranger"), epoch: 5, parent: Data(repeating: 0xF0, count: 32), prior: s.g.memberSetRoot))
            addWalk(&v, w)
        }
        do {
            // Closure: a peer named by a parked AddMember of a current admin is known, so its ops get a slot of the first lane
            // even when the unknown lane is full. A parked AddMember of a mere member does not count.
            let s = Sim(ctx, creator: A, members: [(B, .member, "Bob"), (C, .member, "Carol")])
            let o1 = s.go(A, .rename(newName: "one"))
            let o2 = s.go(A, .rename(newName: "two"))
            let addD = s.go(A, .addMember(peerId: D.id, role: .admin, displayName: "Dave"))
            let byD = s.op(D, .rename(newName: "by Dave"))
            let addEbyC = ctx.op(C, .addMember(peerId: E.id, role: .member, displayName: "Eve"), epoch: 4, parent: Data(repeating: 5, count: 32), prior: s.g.memberSetRoot)
            let byE = ctx.op(E, .rename(newName: "by Eve"), epoch: 5, parent: Data(repeating: 6, count: 32), prior: s.g.memberSetRoot)
            var w = Walk("queue_closure_rule", create: s, local: B)
            for (k, u) in (0..<4).map({ ctx.actor("W\($0)") }).enumerated() {
                for i in 0..<4 { w.apply(ctx.op(u, .rename(newName: "w\(k)-\(i)"), epoch: UInt64(20 + i), parent: Data(repeating: UInt8(k), count: 32), prior: s.g.memberSetRoot), quiet: true) }
            }
            w.apply(byE)                    // unknown lane is full: refused
            w.apply(addEbyC)                // the AddMember itself is by a member: known lane
            w.apply(byE)                    // named by a member's AddMember only: still refused
            w.apply(addD)                   // an admin's AddMember, parked
            w.apply(byD)                    // named by it: parked in the first lane although the unknown lane is full
            w.apply(o1); w.apply(o2)        // the chain closes: AddMember, then the op of the new admin apply
            addWalk(&v, w)
        }

        // The admin resync (13.5).
        do {
            func body(_ b: GroupBootstrap, envelopeGroup: Data? = nil) -> Data {
                GroupEnvelope.encodeBootstrap(groupId: envelopeGroup ?? b.groupId, bootstrapBytes: try! b.encoded())
            }
            func fresh() -> Sim { Sim(ctx, creator: A, members: [(B, .member, "Bob"), (C, .member, "Carol")]) }
            // What an admin holds that we do not yet: epochs 1 to 3, a new member D.
            let s = fresh()
            let o1 = s.go(A, .rename(newName: "one"))
            let ahead = fresh()
            _ = ahead.go(A, .rename(newName: "one"))
            _ = ahead.go(A, .addMember(peerId: D.id, role: .member, displayName: "Dave"))
            _ = ahead.go(A, .rename(newName: "three"))
            let good = ctx.bootstrap(A, group: ahead.g)
            var w = Walk("resync_refusals_then_accept", create: s, local: B)
            w.apply(o1)
            w.resync(Data(repeating: 0, count: 15), sender: A)
            w.resync(cat(gid, Data(repeating: 1, count: 40)), sender: A)
            w.resync(body(good, envelopeGroup: Data(repeating: 1, count: 16)), sender: A)
            let other = Sim(ctx, creator: A, members: [(B, .member, "Bob")], groupId: Data(repeating: 3, count: 16))
            w.resync(body(ctx.bootstrap(A, group: other.g)), sender: A)
            w.resync(body(good), sender: C)
            w.resync(body(good), sender: A, contact: false)
            w.resync(body(ctx.bootstrap(A, group: ahead.g, tag: Session.SignatureContext.groupOp)), sender: A)
            w.resync(body(ctx.bootstrap(A, group: ahead.g, root: Data(repeating: 1, count: 32))), sender: A)
            var noAdmin = ahead.g.members; noAdmin[0].role = .member
            w.resync(body(ctx.bootstrap(A, group: ahead.g, members: noAdmin)), sender: A)
            w.resync(body(good), sender: A, local: X)
            w.resync(body(ctx.bootstrap(A, group: ahead.g, members: ahead.g.members + [ahead.g.members[1]])), sender: A)
            w.resync(body(ctx.bootstrap(A, group: ahead.g, epoch: .max)), sender: A)
            w.resync(body(ctx.bootstrap(A, group: ahead.g, epoch: ChatGroup.groupEpochMax + 1)), sender: A)
            let xAdmin = ahead.g.members + [GroupMember(peerId: X.id, displayName: "X", role: .admin, joinedAtEpoch: 3, status: .active, addedBy: A.id)]
            w.resync(body(ctx.bootstrap(X, group: ahead.g, members: xAdmin)), sender: X)          // an admin there, not here
            w.resync(body(ctx.bootstrap(A, group: s.g)), sender: A)                               // the same epoch and digest
            var higher = s.g; higher.lastOpDigest = Data(repeating: 0xFF, count: 32)
            w.resync(body(ctx.bootstrap(A, group: higher)), sender: A)                            // same epoch, higher digest
            var lowerEpoch = s.g; lowerEpoch.currentEpoch = 0
            w.resync(body(ctx.bootstrap(A, group: lowerEpoch)), sender: A)                        // an older epoch
            w.resync(body(good), sender: A)                                                       // accepted
            w.resync(body(good), sender: A)                                                       // and then it is nothing new
            w.step(["t": "q_root"])
            addWalk(&v, w)

            // The epoch jump is bounded and a resync cannot touch the operator's seniors (an admin created with the group is
            // older than the admins added after it).
            let hs = Sim(ctx, creator: A, members: [(C, .member, "Carol")])
            let h1 = hs.go(A, .addMember(peerId: B.id, role: .member, displayName: "Bob"))
            let h2 = hs.go(A, .promoteAdmin(peerId: B.id))
            var wj = Walk("resync_epoch_jump_and_seniors", create: hs, local: C)
            wj.apply(h1); wj.apply(h2)
            let jump = ChatGroup.resyncMaxEpochJump
            let at = hs.g.currentEpoch
            func snap(_ signer: Actor, members: [GroupMember]? = nil, epoch: UInt64) -> Data {
                body(ctx.bootstrap(signer, group: hs.g, members: members, epoch: epoch))
            }
            wj.resync(snap(B, epoch: at + jump + 1), sender: B)                                     // one beyond the window
            wj.resync(snap(B, epoch: ChatGroup.groupEpochMax), sender: B)                           // the end of the range is far beyond
            wj.resync(snap(B, epoch: ChatGroup.groupEpochMax + 1), sender: B)                       // beyond the range: structural
            var aDemoted = hs.g.members; aDemoted[aDemoted.firstIndex { $0.peerId == A.id }!].role = .member
            wj.resync(snap(B, members: aDemoted, epoch: at + 1), sender: B)                         // the senior admin demoted
            var aGone = hs.g.members; aGone[aGone.firstIndex { $0.peerId == A.id }!].status = .removed
            wj.resync(snap(B, members: aGone, epoch: at + 1), sender: B)                            // the senior admin removed
            var bOlder = hs.g.members; bOlder[bOlder.firstIndex { $0.peerId == B.id }!].joinedAtEpoch = 0
            wj.resync(snap(B, members: bOlder, epoch: at + 1), sender: B)                           // the operator's own row rewritten
            var cAdmin = hs.g.members; cAdmin[cAdmin.firstIndex { $0.peerId == C.id }!].role = .admin
            wj.resync(snap(A, members: cAdmin, epoch: at + 1), sender: A)                           // a member made admin by the senior: fine
            addWalk(&v, wj)

            // Same epoch, lower digest wins; the undo points go; the queue is replayed on top of the snapshot.
            let (fs, fo1) = chain()
            let (win, lose) = ranked(fs.op(A, .rename(newName: "from A")), fs.op(B, .rename(newName: "from B")), in: fs.g)
            let lowSide = Sim(ctx, creator: A, members: [(B, .admin, "Bob"), (C, .member, "Carol")])
            _ = lowSide.go(A, .rename(newName: "base"))
            _ = lowSide.g.apply(win)
            let highSide = Sim(ctx, creator: A, members: [(B, .admin, "Bob"), (C, .member, "Carol")])
            _ = highSide.go(A, .rename(newName: "base"))
            _ = highSide.g.apply(lose)
            let lowAt2 = lowSide.g
            let step3 = lowSide.go(A, .rename(newName: "three"))
            let parkedAt4 = lowSide.op(A, .rename(newName: "four"))
            var w2 = Walk("resync_heals_a_fork", create: fs, local: C)
            w2.apply(fo1); w2.apply(lose)
            w2.apply(parkedAt4)                                                                    // epoch 4 while we are at 2: parked
            w2.resync(body(ctx.bootstrap(A, group: highSide.g)), sender: A)                        // our own state: nothing new
            w2.resync(body(ctx.bootstrap(A, group: lowAt2)), sender: A)                            // lower digest at the same epoch
            w2.apply(step3)                                                                        // the next epoch: applies, and the parked op follows
            addWalk(&v, w2)

            // The queue is replayed on the adopted state (the snapshot is at epoch 3, a parked op waits at 4).
            let q = fresh()
            let qo1 = q.go(A, .rename(newName: "one"))
            let qAhead = fresh()
            _ = qAhead.go(A, .rename(newName: "one")); _ = qAhead.go(A, .rename(newName: "two")); _ = qAhead.go(A, .rename(newName: "three"))
            let parkedNext = qAhead.op(A, .rename(newName: "four"))
            var w3 = Walk("resync_replays_the_queue", create: q, local: B)
            w3.apply(qo1); w3.apply(parkedNext)
            w3.resync(body(ctx.bootstrap(A, group: qAhead.g)), sender: A)
            addWalk(&v, w3)

            // Chains of members that stay are kept, of members that were removed or came back are forgotten; roles and new
            // members show in the side effects, a removal elsewhere asks for a rotation.
            let r = fresh()
            let r1 = r.go(A, .addMember(peerId: D.id, role: .member, displayName: "Dave"))
            let rAhead = fresh()
            _ = rAhead.go(A, .addMember(peerId: D.id, role: .member, displayName: "Dave"))
            _ = rAhead.go(A, .removeMember(peerId: D.id))
            _ = rAhead.go(A, .addMember(peerId: D.id, role: .member, displayName: "Dave again"))
            _ = rAhead.go(A, .promoteAdmin(peerId: C.id))
            _ = rAhead.go(A, .addMember(peerId: E.id, role: .member, displayName: "Eve"))
            var w4 = Walk("resync_chains_kept_and_forgotten", create: r, local: B)
            w4.apply(r1)
            w4.step(["t": "set_member_dist", "peer": hex(C.id), "dist": hex(dist(5))])
            w4.step(["t": "set_member_dist", "peer": hex(D.id), "dist": hex(dist(6))])
            w4.step(["t": "set_device_dist", "peer": hex(D.id), "dist": hex(dist(7)), "device": 2])
            w4.resync(body(ctx.bootstrap(A, group: rAhead.g)), sender: A)
            w4.step(["t": "q_current_dist", "peer": hex(C.id), "device": 1])
            w4.step(["t": "q_current_dist", "peer": hex(D.id), "device": 1])
            w4.step(["t": "q_current_dist", "peer": hex(D.id), "device": 2])
            addWalk(&v, w4)

            // A removal: someone else asks for our rotation, we ourselves clear our chain.
            let m = fresh()
            let m1 = m.go(A, .rename(newName: "one"))
            let mCarol = fresh()
            _ = mCarol.go(A, .rename(newName: "one")); _ = mCarol.go(A, .removeMember(peerId: C.id))
            let mSelf = fresh()
            _ = mSelf.go(A, .rename(newName: "one")); _ = mSelf.go(A, .removeMember(peerId: C.id)); _ = mSelf.go(A, .removeMember(peerId: B.id))
            var w5 = Walk("resync_removals", create: m, local: B)
            w5.apply(m1)
            w5.step(["t": "set_member_dist", "peer": hex(C.id), "dist": hex(dist(5))])
            w5.resync(body(ctx.bootstrap(A, group: mCarol.g)), sender: A)
            w5.step(["t": "q_current_dist", "peer": hex(C.id), "device": 1])
            w5.resync(body(ctx.bootstrap(A, group: mSelf.g)), sender: A)
            addWalk(&v, w5)

            // The undo points are gone after a resync, so a contest at an older epoch is an equivocation again.
            var w6 = Walk("resync_clears_the_undo_points", create: fs, local: C)
            w6.apply(fo1); w6.apply(lose)
            w6.resync(body(ctx.bootstrap(A, group: lowAt2)), sender: A)
            w6.apply(lose)
            addWalk(&v, w6)
        }
    }

    // MARK: seniority rank and hierarchy of concurrent operations (PROTOCOL 13.3)

    private static func fixedPeer(_ n: UInt8) -> Data { Data([5]) + Data(repeating: n, count: 32) }

    /// Rows G2 of the shared design: A founder admin, B admin and C member (both initial), D admin (joined 2) and X member
    /// (joined 4), all added by A, all active. `tweak` builds the variants some vectors need.
    private static func authorityRows(_ tweak: (inout [GroupMember]) -> Void = { _ in }) -> [GroupMember] {
        let (a, b, c, d, x) = (fixedPeer(1), fixedPeer(2), fixedPeer(3), fixedPeer(4), fixedPeer(5))
        func row(_ p: Data, _ role: GroupRole, _ joined: UInt64) -> GroupMember {
            GroupMember(peerId: p, displayName: "", role: role, joinedAtEpoch: joined, status: .active, addedBy: a)
        }
        var rows = [row(a, .admin, 0), row(b, .admin, 0), row(c, .member, 0), row(d, .admin, 2), row(x, .member, 4)]
        tweak(&rows)
        return rows
    }

    private static func dummyOp(_ operatorId: Data, _ kind: GroupOpKind) -> GroupOp {
        GroupOp(
            groupId: gid, epoch: 4, parentDigest: Data(repeating: 0, count: 32), operatorIdentity: operatorId, timestampMillis: 0,
            priorMemberSetRoot: Data(repeating: 0, count: 32), kind: kind, signature: Data(repeating: 0, count: GroupOp.signatureSize)
        )
    }

    private struct AuthorityCase {
        let name: String
        let rows: [GroupMember]
        let op: Data
        let kind: GroupOpKind
        let want: Bool
    }

    /// Who may sign what against G2 (design table), plus the cases the mutation itself judges.
    private static func authorityCases() -> [AuthorityCase] {
        let (a, b, c, d, x, nobody) = (fixedPeer(1), fixedPeer(2), fixedPeer(3), fixedPeer(4), fixedPeer(5), fixedPeer(9))
        let g2 = authorityRows(), cGone = authorityRows { $0[2].status = .removed }
        let key = GroupOpKind.rotateSenderKey(newDistributionId: UUID(dataBytes: dist(1)))
        let add = GroupOpKind.addMember(peerId: nobody, role: .member, displayName: "n")
        var out: [AuthorityCase] = []
        func t(_ n: String, _ rows: [GroupMember], _ op: Data, _ k: GroupOpKind, _ want: Bool) {
            out.append(AuthorityCase(name: n, rows: rows, op: op, kind: k, want: want))
        }
        t("a_removes_b", g2, a, .removeMember(peerId: b), true)
        t("a_removes_d", g2, a, .removeMember(peerId: d), true)
        t("a_demotes_d", g2, a, .demoteAdmin(peerId: d), true)
        t("a_removes_c", g2, a, .removeMember(peerId: c), true)
        t("b_removes_a", g2, b, .removeMember(peerId: a), false)
        t("b_demotes_a", g2, b, .demoteAdmin(peerId: a), false)
        t("b_removes_d", g2, b, .removeMember(peerId: d), true)
        t("b_removes_c", g2, b, .removeMember(peerId: c), true)
        t("d_removes_a", g2, d, .removeMember(peerId: a), false)
        t("d_removes_b", g2, d, .removeMember(peerId: b), false)
        t("d_demotes_b", g2, d, .demoteAdmin(peerId: b), false)
        t("d_removes_c", g2, d, .removeMember(peerId: c), true)
        t("d_leaves", g2, d, .removeMember(peerId: d), true)
        t("d_demotes_self", g2, d, .demoteAdmin(peerId: d), true)
        t("a_promotes_c", g2, a, .promoteAdmin(peerId: c), true)
        t("a_promotes_x", g2, a, .promoteAdmin(peerId: x), true)
        t("b_promotes_c", g2, b, .promoteAdmin(peerId: c), true)
        t("d_promotes_c", g2, d, .promoteAdmin(peerId: c), false)
        t("d_promotes_x", g2, d, .promoteAdmin(peerId: x), true)
        t("b_promotes_d", g2, b, .promoteAdmin(peerId: d), true)
        t("a_promotes_stranger", g2, a, .promoteAdmin(peerId: nobody), true)
        t("b_removes_stranger", g2, b, .removeMember(peerId: nobody), true)
        t("c_rotates", g2, c, key, true)
        t("c_removes_d", g2, c, .removeMember(peerId: d), false)
        t("c_adds", g2, c, add, false)
        t("c_renames", g2, c, .rename(newName: "n"), false)
        t("removed_rotates", cGone, c, key, false)
        t("stranger_rotates", g2, nobody, key, false)
        t("a_creates", g2, a, .create(name: "n", initialMembers: []), false)
        return out
    }

    private static func rankJSON(_ r: ForkRank?) -> Any {
        guard let r else { return NSNull() }
        return ["tier": Int(r.tier), "joined": r.seniority.joinedAtEpoch, "flag": Int(r.seniority.flag), "peer": hex(r.seniority.peer),
                "class": Int(r.cls), "digest": hex(r.digest)] as Obj
    }

    private struct RankOperand {
        let rows: [GroupMember]
        let op: Data
        let kind: GroupOpKind
        let digest: UInt8
        var rank: ForkRank? { ChatGroup.forkRank(rows: rows, op: GroupGoldenVectorTests.dummyOp(op, kind), digest: Data(repeating: digest, count: 32)) }
        var json: Obj {
            ["members": rows.map { GroupGoldenVectorTests.memberJSON($0) }, "operator": GroupGoldenVectorTests.hex(op),
             "kind": GroupGoldenVectorTests.kindJSON(kind), "digest": GroupGoldenVectorTests.hex(Data(repeating: digest, count: 32))]
        }
    }

    /// The comparisons of the design (7.1): the first operand is meant to win.
    private static func rankCases() -> [(name: String, winner: RankOperand, loser: RankOperand)] {
        let (a, b, c, d, x) = (fixedPeer(1), fixedPeer(2), fixedPeer(3), fixedPeer(4), fixedPeer(5))
        let g2 = authorityRows()
        let aIsMember = authorityRows { $0[0].role = .member }
        let cIsAdmin = authorityRows { $0[2].role = .admin }
        let rename = GroupOpKind.rename(newName: "n"), remove = GroupOpKind.removeMember(peerId: x)
        return [
            ("seniority_before_digest", RankOperand(rows: g2, op: a, kind: remove, digest: 0x22), RankOperand(rows: g2, op: b, kind: remove, digest: 0x11)),
            ("seniority_before_class", RankOperand(rows: g2, op: b, kind: rename, digest: 0xFF), RankOperand(rows: g2, op: d, kind: remove, digest: 0x00)),
            ("tier_before_seniority", RankOperand(rows: g2, op: d, kind: rename, digest: 0xFF), RankOperand(rows: aIsMember, op: a, kind: remove, digest: 0x00)),
            ("same_operator_class_before_digest", RankOperand(rows: g2, op: b, kind: remove, digest: 0xFF), RankOperand(rows: g2, op: b, kind: rename, digest: 0x00)),
            ("same_operator_digest_last", RankOperand(rows: g2, op: b, kind: remove, digest: 0x01), RankOperand(rows: g2, op: b, kind: remove, digest: 0x02)),
            ("initial_members_by_peer_id", RankOperand(rows: cIsAdmin, op: b, kind: remove, digest: 0x33), RankOperand(rows: cIsAdmin, op: c, kind: remove, digest: 0x33)),
        ]
    }

    private static func authorityPure(_ v: inout [Obj]) {
        let g2 = authorityRows()
        let (a, b, c, d, x) = (fixedPeer(1), fixedPeer(2), fixedPeer(3), fixedPeer(4), fixedPeer(5))
        let legacy = authorityRows { $0[0].addedBy = nil }
        let cGone = authorityRows { $0[2].status = .removed }
        let senior: [(String, [GroupMember], Data)] = [
            ("a", g2, a), ("b", g2, b), ("c", g2, c), ("d", g2, d), ("x", g2, x), ("row_without_added_by", legacy, a),
            ("removed", cGone, c), ("stranger", g2, fixedPeer(9)),
        ]
        for (n, rows, p) in senior {
            let s = memberSeniority(rows: rows, of: p)
            let out: Any = s.map { ["joined": $0.joinedAtEpoch, "flag": Int($0.flag), "peer": hex($0.peer)] as Obj } ?? NSNull()
            v.append(vec("seniority_\(n)", "seniority", ["members": rows.map { memberJSON($0) }, "peer": hex(p)], out))
        }
        for k in authorityCases() {
            v.append(vec("authorised_in_\(k.name)", "authorised_in",
                         ["members": k.rows.map { memberJSON($0) }, "operator": hex(k.op), "kind": kindJSON(k.kind)],
                         authorisedIn(rows: k.rows, operatorIdentity: k.op, kind: k.kind)))
        }
        for k in rankCases() {
            v.append(vec("fork_rank_\(k.name)_winner", "fork_rank", k.winner.json, rankJSON(k.winner.rank)))
            v.append(vec("fork_rank_\(k.name)_loser", "fork_rank", k.loser.json, rankJSON(k.loser.rank)))
            for (n, lhs, rhs) in [("wins", k.winner, k.loser), ("loses", k.loser, k.winner)] {
                v.append(vec("fork_rank_less_\(k.name)_\(n)", "fork_rank_less", ["a": lhs.json, "b": rhs.json],
                             ChatGroup.forkRank(rows: lhs.rows, op: dummyOp(lhs.op, lhs.kind), digest: Data(repeating: lhs.digest, count: 32))!
                                 .isLess(than: rhs.rank!)))
            }
        }
        let none = RankOperand(rows: g2, op: fixedPeer(9), kind: .rename(newName: "n"), digest: 0)
        let gone = RankOperand(rows: cGone, op: c, kind: .rename(newName: "n"), digest: 0)
        v.append(vec("fork_rank_stranger", "fork_rank", none.json, rankJSON(none.rank)))
        v.append(vec("fork_rank_removed", "fork_rank", gone.json, rankJSON(gone.rank)))
    }

    /// Walks F1 to F19 of the shared design. A founds the group and `b` (the one of B and C with the smaller peer id) is
    /// promoted at epoch 1 (G1); D joins as admin and X as member (G2, epoch 3). Where a digest could decide, the walk
    /// runs once with the second signer's digest below and once above the first one's, and in both orders of arrival.
    private static func authorityWalks(_ v: inout [Obj], _ ctx: Ctx) {
        let A = ctx.actor("A"), D = ctx.actor("D"), xm = ctx.actor("X")
        let (b, c) = byteLexLess(ctx.actor("B").id, ctx.actor("C").id) ? (ctx.actor("B"), ctx.actor("C")) : (ctx.actor("C"), ctx.actor("B"))
        let key = { (n: Int) in GroupOpKind.rotateSenderKey(newDistributionId: UUID(dataBytes: dist(n))) }

        func g1() -> (Sim, [GroupOp]) {
            let s = Sim(ctx, creator: A, members: [(b, .member, "Bob"), (c, .member, "Carol")])
            let promote = s.go(A, .promoteAdmin(peerId: b.id))
            return (s, [promote])
        }
        func g2() -> (Sim, [GroupOp]) {
            let (s, pre) = g1()
            let addD = s.go(A, .addMember(peerId: D.id, role: .admin, displayName: "Dave"))
            let addX = s.go(A, .addMember(peerId: xm.id, role: .member, displayName: "Xena"))
            return (s, pre + [addD, addX])
        }
        /// An op of `who` on the current state of `s` whose digest lies below (or above) the one of `other`: what a signer does by
        /// signing again. The clock is the one thing that changes between tries, and every try is kept in the signature cache.
        func ground(_ s: Sim, _ who: Actor, _ kind: GroupOpKind, against other: GroupOp, lower: Bool) -> GroupOp {
            let epoch = s.g.currentEpoch + 1, target = other.digestOrFail()
            for k in 0..<UInt64(4000) {
                let o = ctx.op(who, kind, epoch: epoch, parent: s.g.lastOpDigest, prior: s.g.memberSetRoot, groupId: s.g.id, ts: t0 &+ epoch &* 1000 &+ k)
                if byteLexLess(o.digestOrFail(), target) == lower { return o }
            }
            fatalError("no digest on the wanted side")
        }
        func run(_ name: String, _ s: Sim, _ pre: [GroupOp], local: Actor, _ ops: [GroupOp]) {
            var w = Walk("authority_" + name, create: s, local: local)
            for o in pre + ops { w.apply(o) }
            addWalk(&v, w)
        }
        /// X as it is, Y ground below and above X, both orders of arrival.
        func pairs(_ name: String, _ s: Sim, _ pre: [GroupOp], local: Actor, x: GroupOp, y: (Bool) -> GroupOp) {
            for (label, lower) in [("ylow", true), ("yhigh", false)] {
                let yo = y(lower)
                run("\(name)__xy_\(label)", s, pre, local: local, [x, yo])
                run("\(name)__yx_\(label)", s, pre, local: local, [yo, x])
            }
        }
        func orders<T>(_ items: [T]) -> [[Int]] {
            let idx = Array(items.indices)
            return idx.flatMap { i in idx.filter { $0 != i }.flatMap { j in idx.filter { $0 != i && $0 != j }.map { [i, j, $0] } } }
        }

        // F1: two admins remove each other. The senior one wins, the junior one's op is refused outright.
        do {
            let (s, pre) = g1()
            let x = s.op(A, .removeMember(peerId: b.id))
            pairs("f1", s, pre, local: c, x: x) { ground(s, b, .removeMember(peerId: A.id), against: x, lower: $0) }
        }
        // F2: a removal against a rename of the removed admin.
        do {
            let (s, pre) = g1()
            let x = s.op(A, .removeMember(peerId: b.id))
            pairs("f2", s, pre, local: c, x: x) { ground(s, b, .rename(newName: "b stays"), against: x, lower: $0) }
        }
        // F3: an admin's rename against a member's key rotation.
        do {
            let (s, pre) = g1()
            let x = s.op(A, .rename(newName: "neu"))
            pairs("f3", s, pre, local: b, x: x) { ground(s, c, key(5), against: x, lower: $0) }
        }
        // F4: of two admins the one who joined first wins.
        do {
            let (s, pre) = g2()
            let x = s.op(b, .rename(newName: "b"))
            pairs("f4", s, pre, local: c, x: x) { ground(s, D, .rename(newName: "d"), against: x, lower: $0) }
        }
        // F5: the founder against the admin he promoted.
        do {
            let (s, pre) = g1()
            let x = s.op(A, .rename(newName: "a"))
            pairs("f5", s, pre, local: c, x: x) { ground(s, b, .rename(newName: "b"), against: x, lower: $0) }
        }
        // F6: the junior admin cannot remove or demote the founder.
        do {
            let (s, pre) = g1()
            run("f6_remove", s, pre, local: c, [s.op(b, .removeMember(peerId: A.id))])
            run("f6_demote", s, pre, local: c, [s.op(b, .demoteAdmin(peerId: A.id))])
        }
        // F7: an admin promotes only members who joined after him.
        do {
            let (s, pre) = g2()
            run("f7_junior_promotes_senior", s, pre, local: xm, [s.op(D, .promoteAdmin(peerId: c.id))])
            run("f7_founder_promotes", s, pre, local: xm, [s.op(A, .promoteAdmin(peerId: c.id))])
        }
        // F8: a circle of removals, all six orders.
        do {
            let (s, pre) = g2()
            let ops = [s.op(A, .removeMember(peerId: b.id)), s.op(b, .removeMember(peerId: D.id)), s.op(D, .removeMember(peerId: A.id))]
            for o in orders(ops) { run("f8__" + o.map { ["x", "y", "z"][$0] }.joined(), s, pre, local: xm, o.map { ops[$0] }) }
        }
        // F9: three renames of three admins, all six orders.
        do {
            let (s, pre) = g2()
            let ops = [s.op(A, .rename(newName: "a")), s.op(b, .rename(newName: "b")), s.op(D, .rename(newName: "d"))]
            for o in orders(ops) { run("f9__" + o.map { ["a", "b", "d"][$0] }.joined(), s, pre, local: c, o.map { ops[$0] }) }
        }
        // F10: the senior op takes back eight ops of the junior admin but not nine.
        do {
            for (label, count) in [("eight", 8), ("nine", 9)] {
                let (s, pre) = g1()
                let y = s.op(A, .rename(newName: "a"))
                let chain = (1...count).map { s.go(b, .rename(newName: "b\($0)")) }
                run("f10_\(label)", s, pre, local: c, chain + [y])
            }
        }
        // F11: an admin who was removed one epoch earlier cannot contest the next one.
        do {
            let (s, pre) = g1()
            let removal = s.go(A, .removeMember(peerId: b.id))
            let x = s.op(A, .rename(newName: "c"))
            pairs("f11", s, pre + [removal], local: c, x: x) { ground(s, b, .rename(newName: "b"), against: x, lower: $0) }
        }
        // F12 and F14: a removal beats a rename of the same operator, whatever the digests say.
        do {
            let (s, pre) = g1()
            let removal = s.op(A, .removeMember(peerId: c.id)), rename = s.op(A, .rename(newName: "x"))
            run("f12__removal_first", s, pre, local: b, [removal, rename])
            run("f12__rename_first", s, pre, local: b, [rename, removal])
            pairs("f14", s, pre, local: b, x: rename) { ground(s, A, .removeMember(peerId: c.id), against: rename, lower: $0) }
        }
        // F13: of two key rotations the admin's wins.
        do {
            let (s, pre) = g1()
            let x = s.op(b, key(1))
            pairs("f13", s, pre, local: A, x: x) { ground(s, c, key(2), against: x, lower: $0) }
        }
        // F15: the founder's removal of a junior admin against that admin's own rename.
        do {
            let (s, pre) = g2()
            let x = s.op(D, .rename(newName: "d"))
            pairs("f15", s, pre, local: c, x: x) { ground(s, A, .removeMember(peerId: D.id), against: x, lower: $0) }
        }
        // F16: a rollback at an older epoch, answered by signing the removal again on top of the winner.
        do {
            let (s, pre) = g2()
            let d3 = s.g.lastOpDigest, root3 = s.g.memberSetRoot
            let d4 = s.go(D, .rename(newName: "d"))
            let a5 = s.go(A, .removeMember(peerId: b.id))
            let n = ctx.op(b, .rename(newName: "b"), epoch: 4, parent: d3, prior: root3, groupId: s.g.id)
            let r = ctx.op(A, .removeMember(peerId: b.id), epoch: 5, parent: n.digestOrFail(), prior: root3, groupId: s.g.id)
            run("f16__late_loser", s, pre, local: c, [d4, a5, n, r])
            run("f16__early_loser", s, pre, local: c, [d4, n, a5, r])
        }
        // F17: leaving stays allowed.
        do {
            let (s, pre) = g2()
            run("f17_remove_self", s, pre, local: c, [s.op(D, .removeMember(peerId: D.id))])
            run("f17_demote_self", s, pre, local: c, [s.op(D, .demoteAdmin(peerId: D.id))])
        }
        // F18: a member's admin op is refused outright and fills no slot of the lost list.
        do {
            let (s, pre) = g2()
            let x = s.op(A, .rename(newName: "a"))
            pairs("f18", s, pre, local: b, x: x) { ground(s, c, .rename(newName: "z"), against: x, lower: $0) }
        }
        // F19: the junior admin cannot remove or demote the senior one.
        do {
            let (s, pre) = g2()
            run("f19_remove", s, pre, local: c, [s.op(D, .removeMember(peerId: b.id))])
            run("f19_demote", s, pre, local: c, [s.op(D, .demoteAdmin(peerId: b.id))])
        }
    }

    private static func authorityVectors(_ v: inout [Obj], _ ctx: Ctx) {
        authorityPure(&v)
        authorityWalks(&v, ctx)
    }

    // MARK: chain head in group messages

    /// The codec and the verdict table of design 4.2 and 4.3, the warning automaton, and three walks over real operations.
    private static func headVectors(_ v: inout [Obj], _ ctx: Ctx) {
        let A = ctx.actor("A"), B = ctx.actor("B"), C = ctx.actor("C"), D = ctx.actor("D"), X = ctx.actor("X")
        func rep(_ b: UInt8) -> Data { Data(repeating: b, count: 32) }
        let hi = Data("hi".utf8)

        // Codec.
        func wrap(_ n: String, _ epoch: UInt64, _ digest: Data, _ plain: Data) {
            v.append(vec("head_wrap_\(n)", "head_wrap", ["epoch": epoch, "digest": hex(digest), "plaintext": hex(plain)],
                         GroupChatHead.wrap(epoch: epoch, lastOpDigest: digest, plaintext: plain).map { hex($0) as Any } ?? NSNull()))
        }
        wrap("hi", 3, rep(0xAB), hi)
        wrap("empty_text", 0, rep(0), Data())
        wrap("max_epoch", UInt64.max, rep(0xFF), hi)
        wrap("short_digest", 3, Data(repeating: 1, count: 31), hi)
        wrap("long_digest", 3, Data(repeating: 1, count: 33), hi)
        func split(_ n: String, _ bytes: Data) {
            let out: Any = GroupChatHead.split(bytes).map { ["epoch": $0.head.epoch, "digest": hex($0.head.lastOpDigest), "rest": hex($0.rest)] as Obj as Any } ?? NSNull()
            v.append(vec("head_split_\(n)", "head_split", ["bytes": hex(bytes)], out))
        }
        split("valid", Data([0xFF, 0x01]) + be(3, 8) + rep(0xAB) + hi)
        split("no_head", hi)
        split("too_short", Data([0xFF, 0x01]) + seq(0, 10))
        split("one_byte_short", Data([0xFF, 0x01]) + be(3, 8) + Data(repeating: 0xAB, count: 31))
        split("wrong_version", Data([0xFF, 0x02]) + seq(0, 40))
        split("wrong_marker", Data([0xFE, 0x01]) + seq(0, 40))
        split("empty_rest", Data([0xFF, 0x01]) + seq(0, 40))
        split("empty", Data())

        // A group at epoch 3 with the digests of epochs 0 to 3 in the window.
        func synthetic() -> ChatGroup {
            let s = Sim(ctx, creator: A, members: [(B, .member, "Bob"), (C, .member, "Carol")])
            var g = s.g
            g.currentEpoch = 3
            g.lastOpDigest = rep(0x13)
            g.recentOpDigests = [:]
            for e in 0...3 { g.recordDigest(rep(UInt8(0x10 + e)), atEpoch: UInt64(e)) }
            return g
        }
        func head(_ epoch: UInt64, _ digest: Data, from who: Actor = B) -> Obj {
            ["t": "head", "peer": hex(who.id), "epoch": epoch, "digest": hex(digest)]
        }
        // Verdicts, every row of the table.
        do {
            var w = Walk("head_verdicts", state: stateJSON(synthetic()), local: A)
            w.step(["t": "note_lost", "digest": hex(rep(0x99))])
            // A fresh sender per row so the automaton never mixes two rows.
            let senders = [A, B, C, D, X]
            let rows: [(UInt64, Data)] = [(3, rep(0x13)), (3, rep(0x77)), (2, rep(0x12)), (2, rep(0x77)), (1, rep(0x11)), (4, rep(0x77)), (3, rep(0x99)), (2, rep(0x99)), (0, rep(0x10))]
            for (i, r) in rows.enumerated() { w.step(head(r.0, r.1, from: senders[i % senders.count])) }
            addWalk(&v, w)
            // After a snapshot only the head epoch is known.
            var g = synthetic()
            g.recentOpDigests = [:]
            g.recordDigest(rep(0x13), atEpoch: 3)
            var w2 = Walk("head_verdicts_after_snapshot", state: stateJSON(g), local: A)
            w2.step(head(2, rep(0x12)))
            w2.step(head(2, rep(0x77), from: C))
            w2.step(head(3, rep(0x13), from: D))
            addWalk(&v, w2)
        }
        // The warning automaton.
        do {
            var w = Walk("head_automaton", state: stateJSON(synthetic()), local: A)
            w.step(head(3, rep(0x77)))                      // count 1, no warning
            w.step(head(3, rep(0x77)))                      // count 2, one warning
            w.step(head(3, rep(0x77)))                      // no second warning
            w.step(["t": "set_own", "epoch": 4, "digest": hex(rep(0x14))])
            w.step(head(3, rep(0x77)))                      // our state changed: count 1 again
            w.step(head(4, rep(0x14)))                      // consistent: the entry is gone
            w.step(head(3, rep(0x77)))                      // count 1 again
            w.step(head(3, rep(0x78)))                      // another divergent head replaces the entry: count 1
            w.step(head(3, rep(0x77), from: C))             // another member counts on its own
            w.step(head(3, rep(0x77), from: C))
            w.step(head(5, rep(0x15)))                      // ahead: the entry is gone
            w.step(head(3, rep(0x78)))                      // count 1, no warning
            addWalk(&v, w)
        }
        // Walks over real operations. A signs two different operations for one epoch.
        func fresh() -> (Sim, GroupOp) {
            let s = Sim(ctx, creator: A, members: [(B, .member, "Bob"), (C, .member, "Carol")])
            return (s, s.go(A, .rename(newName: "base")))
        }
        func ranked(_ x: GroupOp, _ y: GroupOp, in g: ChatGroup) -> (win: GroupOp, lose: GroupOp) {
            let rx = ChatGroup.forkRank(rows: g.members, op: x, digest: x.digestOrFail())!, ry = ChatGroup.forkRank(rows: g.members, op: y, digest: y.digestOrFail())!
            return ry.isLess(than: rx) ? (y, x) : (x, y)
        }
        do {
            // B holds AddMember X, C holds AddMember Y, and each writes to the other: C warns on the second message of B.
            let (s, o1) = fresh()
            let forB = s.op(A, .addMember(peerId: X.id, role: .member, displayName: "Xavier"))
            let forC = s.op(A, .addMember(peerId: D.id, role: .member, displayName: "Dave"))
            var w = Walk("head_split_detected", create: s, local: C)
            w.apply(o1); w.apply(forC)
            w.step(head(2, forB.digestOrFail()))
            w.step(head(2, forB.digestOrFail()))
            w.step(head(2, forB.digestOrFail()))
            addWalk(&v, w)
        }
        do {
            // The contest settles: C takes the winner after the first message of B, so there is nothing to warn about.
            let (s, o1) = fresh()
            let (win, lose) = ranked(s.op(A, .addMember(peerId: X.id, role: .member, displayName: "Xavier")),
                                     s.op(A, .addMember(peerId: D.id, role: .member, displayName: "Dave")), in: s.g)
            var w = Walk("head_settles", create: s, local: C)
            w.apply(o1); w.apply(lose)
            w.step(head(2, win.digestOrFail()))
            w.apply(win)
            w.step(head(2, win.digestOrFail()))
            w.step(head(2, win.digestOrFail()))
            addWalk(&v, w)
        }
        do {
            // B is still on the branch that lost here: its heads are stale, never a warning.
            let (s, o1) = fresh()
            let (win, lose) = ranked(s.op(A, .addMember(peerId: X.id, role: .member, displayName: "Xavier")),
                                     s.op(A, .addMember(peerId: D.id, role: .member, displayName: "Dave")), in: s.g)
            var w = Walk("head_loser", create: s, local: C)
            w.apply(o1); w.apply(lose); w.apply(win)
            w.step(head(2, lose.digestOrFail()))
            w.step(head(2, lose.digestOrFail()))
            w.step(head(2, lose.digestOrFail()))
            addWalk(&v, w)
        }
    }

    // MARK: create from create

    private static func createCases(_ v: inout [Obj], _ ctx: Ctx) {
        let A = ctx.actor("A"), B = ctx.actor("B")
        func im(_ a: Actor, _ r: GroupRole, _ n: String = "") -> GroupOpInitialMember { GroupOpInitialMember(peerId: a.id, role: r, displayName: n) }
        let ok: [GroupOpInitialMember] = [im(A, .member, "A is forced admin"), im(B, .admin, "B stays admin")]
        let m50 = (0..<50).map { i in GroupOpInitialMember(peerId: i == 0 ? A.id : Data([5]) + seq(i, 32), role: .member, displayName: "") }
        let m51 = m50 + [GroupOpInitialMember(peerId: Data([5]) + seq(99, 32), role: .member, displayName: "")]
        let cases: [(String, UInt64, Data, Data, Actor, GroupOpKind, Data?)] = [
            ("valid", 0, GroupOp.zeroParentDigest, gid, A, .create(name: "g", initialMembers: ok), nil),
            ("epoch_1", 1, GroupOp.zeroParentDigest, gid, A, .create(name: "g", initialMembers: ok), nil),
            ("parent_not_zero", 0, seq(1, 32), gid, A, .create(name: "g", initialMembers: ok), nil),
            ("operator_not_listed", 0, GroupOp.zeroParentDigest, gid, ctx.actor("X"), .create(name: "g", initialMembers: ok), nil),
            ("duplicate_member", 0, GroupOp.zeroParentDigest, gid, A, .create(name: "g", initialMembers: ok + [im(B, .member)]), nil),
            ("fifty", 0, GroupOp.zeroParentDigest, gid, A, .create(name: "g", initialMembers: m50), nil),
            ("fifty_one", 0, GroupOp.zeroParentDigest, gid, A, .create(name: "g", initialMembers: m51), Data([1, 2, 3])),
            ("only_operator", 0, GroupOp.zeroParentDigest, gid, A, .create(name: "solo", initialMembers: [im(A, .member)]), nil),
            ("empty_members", 0, GroupOp.zeroParentDigest, gid, A, .create(name: "none", initialMembers: []), nil),
            ("not_a_create", 0, GroupOp.zeroParentDigest, gid, A, .rename(newName: "x"), nil),
            ("short_group_id", 0, GroupOp.zeroParentDigest, Data(repeating: 1, count: 15), A, .create(name: "g", initialMembers: ok), Data([9])),
        ]
        for (n, epoch, parent, groupId, who, kind, forcedBytes) in cases {
            let op = GroupOp(groupId: groupId, epoch: epoch, parentDigest: parent, operatorIdentity: who.id, timestampMillis: t0 + 123, priorMemberSetRoot: ChatGroup.memberSetRoot(of: []), kind: kind, signature: Data(repeating: 0x33, count: 64))
            let bytes = forcedBytes ?? (try! op.encoded())
            let g = ChatGroup.create(fromCreate: op, signedBytes: bytes, localIdentityPub: B.id)
            v.append(vec("create_from_create_\(n)", "create_from_create", ["op": opJSON(op), "signed_bytes": hex(bytes)], g.map { stateJSON($0) }))
        }
    }

    // MARK: the receive side, transcribed around the real model calls

    private static func receiveBootstrap(_ payload: Data, sender: Data, local: Data, contacts: Set<Data>, existing: Set<Data>) -> Obj {
        func drop(_ r: String) -> Obj { ["result": r] }
        guard let parsed = GroupEnvelope.decodeBootstrap(payload) else { return drop("MalformedBody") }
        guard let b = GroupBootstrap.decode(parsed.bootstrapBytes) else { return drop("MalformedBootstrap") }
        guard parsed.groupId == b.groupId else { return drop("GroupIdMismatch") }
        guard sender == b.operatorIdentity else { return drop("SenderNotOperator") }
        guard contacts.contains(b.operatorIdentity) else { return drop("OperatorNotContact") }
        guard (try? b.verifySignature()) == true else { return drop("BadSignature") }
        guard b.verifyMemberSetRoot() else { return drop("RootMismatch") }
        guard b.members.contains(where: { $0.peerId == b.operatorIdentity && $0.role == .admin && $0.status != .removed }) else { return drop("OperatorNotActiveAdmin") }
        guard b.members.contains(where: { $0.peerId == local }) else { return drop("LocalNotListed") }
        if existing.contains(b.groupId) { return drop("AlreadyHaveGroup") }
        guard let g = b.intoChatGroup(localIdentityPub: local) else { return drop("Structural") }
        return ["result": "Ok", "state": stateJSON(g)]
    }

    private static func receiveCreate(_ op: GroupOp, sender: Data, local: Data, operatorIsContact: Bool, exists: Bool) -> Obj {
        func drop(_ r: String) -> Obj { ["result": r] }
        guard sender == op.operatorIdentity else { return drop("SenderNotOperator") }
        let own = sender == local
        guard own || operatorIsContact else { return drop("OperatorNotContact") }
        if exists { return drop("GroupExists") }
        guard (try? op.verifySignature()) == true else { return drop("BadSignature") }
        guard case let .create(_, members) = op.kind else { return drop("Structural") }
        guard members.contains(where: { $0.peerId == local }) else { return drop("LocalNotListed") }
        guard let bytes = try? op.encoded(), var g = ChatGroup.create(fromCreate: op, signedBytes: bytes, localIdentityPub: local) else { return drop("Structural") }
        if own {
            g.pendingInvitation = false
            return ["result": "AdoptOnSibling", "state": stateJSON(g)]
        }
        return ["result": "Invitation", "state": stateJSON(g)]
    }

    private static func receive(_ v: inout [Obj], _ ctx: Ctx) {
        let A = ctx.actor("A"), B = ctx.actor("B"), C = ctx.actor("C"), D = ctx.actor("D"), X = ctx.actor("X")
        let s = Sim(ctx, creator: A, members: [(B, .member, "Bob"), (C, .admin, "Carol")])
        _ = s.go(A, .rename(newName: "Rock \u{1F3B8}"))
        var g = s.g
        g.members[1].status = .active
        let contacts: Set<Data> = [A.id, C.id]
        func rb(_ n: String, _ boot: GroupBootstrap, envelopeGroup: Data? = nil, sender: Actor? = nil, local: Actor = B, contacts cs: Set<Data>? = nil, existing: Set<Data> = [], rawBody: Data? = nil) {
            let body = rawBody ?? GroupEnvelope.encodeBootstrap(groupId: envelopeGroup ?? boot.groupId, bootstrapBytes: try! boot.encoded())
            let sndr = (sender ?? A).id
            let cc = cs ?? contacts
            v.append(vec("receive_bootstrap_\(n)", "receive_bootstrap",
                         ["payload": hex(body), "sender": hex(sndr), "local": hex(local.id), "contacts": cc.map { hex($0) }.sorted(), "existing": existing.map { hex($0) }.sorted()],
                         receiveBootstrap(body, sender: sndr, local: local.id, contacts: cc, existing: existing)))
        }
        let boot = ctx.bootstrap(A, group: g)
        rb("ok", boot)
        rb("ok_as_other_member", boot, local: C)
        rb("local_not_listed", boot, local: D)
        rb("sender_not_operator", boot, sender: C)
        rb("operator_not_contact", boot, contacts: [C.id])
        rb("already_have_group", boot, existing: [gid])
        rb("other_group_exists", boot, existing: [Data(repeating: 1, count: 16)])
        rb("envelope_group_mismatch", boot, envelopeGroup: Data(repeating: 1, count: 16))
        rb("short_body", boot, rawBody: Data(repeating: 0, count: 15))
        rb("body_16_only", boot, rawBody: Data(repeating: 0, count: 16))
        rb("bad_signature_tag", ctx.bootstrap(A, group: g, tag: Session.SignatureContext.groupOp))
        rb("root_lie", ctx.bootstrap(A, group: g, root: Data(repeating: 1, count: 32)))
        var noAdmin = g.members; noAdmin[0].role = .member
        rb("operator_not_admin", ctx.bootstrap(A, group: g, members: noAdmin))
        var removedAdmin = g.members; removedAdmin[0].status = .removed
        rb("operator_removed", ctx.bootstrap(A, group: g, members: removedAdmin))
        var nonOperatorAdmin = g.members; nonOperatorAdmin[0].role = .member; nonOperatorAdmin[2].role = .admin
        rb("sender_c_admin_but_signed_by_c", ctx.bootstrap(C, group: g, members: nonOperatorAdmin), sender: C, contacts: [A.id, C.id])
        rb("duplicate_peer", ctx.bootstrap(A, group: g, members: g.members + [g.members[1]]))
        rb("epoch_max", ctx.bootstrap(A, group: g, epoch: .max))
        rb("local_removed_in_snapshot", ctx.bootstrap(A, group: g, members: { var m = g.members; m[1].status = .removed; return m }()))
        rb("pending_and_active_statuses", ctx.bootstrap(A, group: g, members: { var m = g.members; m[1].status = .pendingSKDM; m[2].status = .active; return m }()))

        func rc(_ n: String, _ op: GroupOp, sender: Actor? = nil, local: Actor = B, contact: Bool = true, exists: Bool = false) {
            let sndr = (sender ?? Actor(name: "", session: A.session, id: op.operatorIdentity)).id
            v.append(vec("receive_create_\(n)", "receive_create",
                         ["op": hex(try! op.encoded()), "sender": hex(sndr), "local": hex(local.id), "operator_is_contact": contact, "exists": exists],
                         receiveCreate(op, sender: sndr, local: local.id, operatorIsContact: contact, exists: exists)))
        }
        let create = s.createOp
        rc("ok", create)
        rc("forwarded_by_other", create, sender: C)
        rc("not_a_contact", create, contact: false)
        rc("exists", create, exists: true)
        rc("local_not_listed", create, local: X)
        let badSig = GroupOp(groupId: create.groupId, epoch: 0, parentDigest: create.parentDigest, operatorIdentity: create.operatorIdentity, timestampMillis: create.timestampMillis, priorMemberSetRoot: create.priorMemberSetRoot, kind: create.kind, signature: Data(repeating: 1, count: 64))
        rc("bad_signature", badSig)
        let epoch1 = ctx.op(A, create.kind, epoch: 1, parent: GroupOp.zeroParentDigest, prior: ChatGroup.memberSetRoot(of: []))
        rc("epoch_1_structural", epoch1)
        let rename = s.op(A, .rename(newName: "x"))
        rc("not_a_create_kind", rename)
        // From our own other device: sender is our identity, no contact needed, joined at once.
        rc("own_device_adopted", create, sender: A, local: A, contact: false)
        rc("own_device_exists", create, sender: A, local: A, contact: false, exists: true)
        let others = ctx.op(B, .create(name: "b's", initialMembers: [GroupOpInitialMember(peerId: B.id, role: .admin, displayName: ""), GroupOpInitialMember(peerId: A.id, role: .member, displayName: "A")]), epoch: 0, parent: GroupOp.zeroParentDigest, prior: ChatGroup.memberSetRoot(of: []), groupId: Data(repeating: 2, count: 16))
        rc("own_device_but_not_operator", others, sender: A, local: A, contact: true)
    }

    // MARK: SKDM and group message gates

    private static func gates(_ v: inout [Obj], _ ctx: Ctx) {
        let A = ctx.actor("A"), B = ctx.actor("B"), C = ctx.actor("C"), X = ctx.actor("X")
        let s1 = Sim(ctx, creator: A, members: [(B, .member, ""), (C, .member, "")])
        let s2 = Sim(ctx, creator: A, members: [(B, .member, ""), (C, .member, "")], name: "second", groupId: Data(repeating: 0x43, count: 16))
        _ = s1.go(A, .removeMember(peerId: C.id))
        var g1 = s1.g
        var g2 = s2.g
        g1.memberDistributionIds[B.id] = UUID(dataBytes: dist(1))
        g2.deviceDistributionIds[B.id] = [2: UUID(dataBytes: dist(2))]
        g2.previousMemberDistributionIds[B.id] = [UUID(dataBytes: dist(3))]
        g2.pendingInvitation = true
        // The undo points are memory only: the inputs the Rust replay rebuilds from JSON do not carry them.
        g1.undo.clear()
        g2.undo.clear()
        let groups = [g1, g2]
        let groupsJSON = groups.map { stateJSON($0) }
        // The cross group check on its own.
        for (n, target, sender, d) in [("same_group_ignored", g1.id, B.id, 1), ("other_group_current", g2.id, B.id, 1), ("other_group_device", g1.id, B.id, 2), ("other_group_superseded", g1.id, B.id, 3), ("free", g1.id, B.id, 9), ("other_sender", g1.id, C.id, 2)] {
            v.append(vec("collides_\(n)", "collides", ["groups": groupsJSON, "target": hex(target), "sender": hex(sender), "dist": hex(dist(d))],
                         ChatStore.distributionIdCollidesAcrossGroups(groups, targetGroupId: target, sender: sender, dist: UUID(dataBytes: dist(d)))))
        }
        // The SKDM gate: body, group, active sender, then the id is installed (or refused as bound elsewhere).
        func skdm(_ n: String, body: Data, sender: Actor, device: Int, d: Int) {
            var gs = groups
            var out: Obj
            if let parsed = GroupEnvelope.decodeKeyDistribution(body) {
                if let gIdx = gs.firstIndex(where: { $0.id == parsed.groupId }) {
                    if gs[gIdx].members.contains(where: { $0.peerId == sender.id && $0.status != .removed }) {
                        if ChatStore.distributionIdCollidesAcrossGroups(gs, targetGroupId: parsed.groupId, sender: sender.id, dist: UUID(dataBytes: dist(d))) {
                            out = ["result": "DistIdBoundElsewhere"]
                        } else {
                            gs[gIdx].setDeviceDistId(UUID(dataBytes: dist(d)), for: sender.id, device: UInt8(device))
                            if let mIdx = gs[gIdx].members.firstIndex(where: { $0.peerId == sender.id && $0.status == .pendingSKDM }) { gs[gIdx].members[mIdx].status = .active }
                            out = ["result": "Ok", "index": gIdx, "state": stateJSON(gs[gIdx])]
                        }
                    } else { out = ["result": "SenderNotActiveMember"] }
                } else { out = ["result": "UnknownGroup"] }
            } else { out = ["result": "MalformedBody"] }
            v.append(vec("skdm_gate_\(n)", "skdm_gate", ["groups": groupsJSON, "body": hex(body), "sender": hex(sender.id), "device": device, "dist": hex(dist(d))], out))
        }
        let skdmBytes = Data("SKDM".utf8)
        skdm("ok_pending_becomes_active", body: GroupEnvelope.encodeKeyDistribution(groupId: g1.id, skdm: skdmBytes), sender: B, device: 1, d: 5)
        skdm("ok_device_2", body: GroupEnvelope.encodeKeyDistribution(groupId: g1.id, skdm: skdmBytes), sender: B, device: 2, d: 6)
        skdm("sender_removed", body: GroupEnvelope.encodeKeyDistribution(groupId: g1.id, skdm: skdmBytes), sender: C, device: 1, d: 5)
        skdm("sender_stranger", body: GroupEnvelope.encodeKeyDistribution(groupId: g1.id, skdm: skdmBytes), sender: X, device: 1, d: 5)
        skdm("unknown_group", body: GroupEnvelope.encodeKeyDistribution(groupId: Data(repeating: 1, count: 16), skdm: skdmBytes), sender: B, device: 1, d: 5)
        skdm("short_body", body: Data(repeating: 1, count: 15), sender: B, device: 1, d: 5)
        skdm("id_bound_in_other_group", body: GroupEnvelope.encodeKeyDistribution(groupId: g1.id, skdm: skdmBytes), sender: B, device: 1, d: 2)
        skdm("id_bound_as_superseded_in_other_group", body: GroupEnvelope.encodeKeyDistribution(groupId: g1.id, skdm: skdmBytes), sender: B, device: 1, d: 3)
        skdm("other_group_sender_pending", body: GroupEnvelope.encodeKeyDistribution(groupId: g2.id, skdm: skdmBytes), sender: B, device: 1, d: 1)

        // The group message gate.
        func skm(_ distBytes: Data, version: UInt8 = 0x40, tag: UInt8 = 0x0A, len: UInt8 = 0x10, extra: Int = 8) -> Data {
            Data([version, tag, len]) + distBytes + Data(repeating: 0xEE, count: extra)
        }
        func gm(_ n: String, body: Data, sender: Actor) {
            var out: Obj
            if let parsed = GroupEnvelope.decodeGroupChat(body) {
                if let gIdx = groups.firstIndex(where: { $0.id == parsed.groupId }) {
                    if groups[gIdx].members.contains(where: { $0.peerId == sender.id && $0.status != .removed }) {
                        if let d = GroupEnvelope.distributionId(fromSenderKeyMessage: parsed.senderKeyMessage), groups[gIdx].acceptsDistId(d, from: sender.id),
                           !ChatStore.distributionIdCollidesAcrossGroups(groups, targetGroupId: parsed.groupId, sender: sender.id, dist: d) {
                            out = ["result": groups[gIdx].pendingInvitation ? "Hold" : "Show", "index": gIdx]
                        } else { out = ["result": "DistIdRejected"] }
                    } else { out = ["result": "SenderNotActiveMember"] }
                } else { out = ["result": "UnknownGroup"] }
            } else { out = ["result": "MalformedBody"] }
            v.append(vec("group_message_gate_\(n)", "group_message_gate", ["groups": groupsJSON, "body": hex(body), "sender": hex(sender.id)], out))
        }
        gm("current", body: GroupEnvelope.encodeGroupChat(groupId: g1.id, senderKeyMessage: skm(dist(1))), sender: B)
        gm("not_recorded", body: GroupEnvelope.encodeGroupChat(groupId: g1.id, senderKeyMessage: skm(dist(8))), sender: B)
        gm("sender_removed", body: GroupEnvelope.encodeGroupChat(groupId: g1.id, senderKeyMessage: skm(dist(1))), sender: C)
        gm("unknown_group", body: GroupEnvelope.encodeGroupChat(groupId: Data(repeating: 1, count: 16), senderKeyMessage: skm(dist(1))), sender: B)
        gm("pending_invitation_holds", body: GroupEnvelope.encodeGroupChat(groupId: g2.id, senderKeyMessage: skm(dist(2))), sender: B)
        gm("pending_superseded_holds", body: GroupEnvelope.encodeGroupChat(groupId: g2.id, senderKeyMessage: skm(dist(3))), sender: B)
        gm("spliced_from_other_group", body: GroupEnvelope.encodeGroupChat(groupId: g1.id, senderKeyMessage: skm(dist(2))), sender: B)
        gm("no_distribution_id", body: GroupEnvelope.encodeGroupChat(groupId: g1.id, senderKeyMessage: Data([0x40, 0x0B, 0x10] + [UInt8](repeating: 1, count: 20))), sender: B)
        gm("short_body", body: Data(repeating: 1, count: 3), sender: B)

        // Distribution id extraction and the group bodies.
        let cases: [(String, Data)] = [
            ("ok", skm(dist(7))), ("ok_other_version", skm(dist(7), version: 0xFF)), ("exactly_19", Data([0x40, 0x0A, 0x10]) + dist(7)),
            ("18_bytes", Data([0x40, 0x0A, 0x10]) + dist(7).prefix(15)), ("empty", Data()), ("tag_wrong", skm(dist(7), tag: 0x12)), ("len_wrong", skm(dist(7), len: 0x11)),
            ("version_only", Data([0x40])), ("with_trailing_signature", skm(dist(7), extra: 64 + 20)),
        ]
        for (n, d) in cases {
            v.append(vec("distribution_id_\(n)", "distribution_id", ["skm": hex(d)], GroupEnvelope.distributionId(fromSenderKeyMessage: d).map { hex($0.dataBytes) as Any } ?? NSNull()))
        }
        for (n, payload) in [("empty", Data()), ("15", Data(repeating: 1, count: 15)), ("16", Data(repeating: 1, count: 16)), ("17", Data(repeating: 1, count: 17)), ("300", seq(0, 300))] {
            let parsed = GroupEnvelope.decodeGroupChat(payload)
            v.append(vec("group_body_decode_\(n)", "group_body_decode", ["payload": hex(payload)], parsed.map { ["group_id": hex($0.groupId), "rest": hex($0.senderKeyMessage)] as Obj }))
        }
        for (n, rest) in [("empty", Data()), ("one", Data([1])), ("long", seq(0, 100))] {
            v.append(vec("group_body_encode_\(n)", "group_body_encode", ["group_id": hex(gid), "rest": hex(rest)], hex(GroupEnvelope.encodeGroupChat(groupId: gid, senderKeyMessage: rest))))
            #expect(GroupEnvelope.encodeKeyDistribution(groupId: gid, skdm: rest) == GroupEnvelope.encodeGroupChat(groupId: gid, senderKeyMessage: rest))
            #expect(GroupEnvelope.encodeBootstrap(groupId: gid, bootstrapBytes: rest) == GroupEnvelope.encodeGroupChat(groupId: gid, senderKeyMessage: rest))
            #expect(GroupEnvelope.encodeGroupFileChunk(groupId: gid, senderKeyMessage: rest) == GroupEnvelope.encodeGroupChat(groupId: gid, senderKeyMessage: rest))
        }
        // canSend, role and message acceptance straight off the model.
        for (n, g) in [("g1", g1), ("g2_pending", g2)] {
            var steps: [Obj] = []
            for who in [A, B, C, X] {
                steps.append(["t": "q_can_send", "peer": hex(who.id)])
                steps.append(["t": "q_accepts_msg", "peer": hex(who.id)])
                steps.append(["t": "q_role", "peer": hex(who.id)])
            }
            var gg = g
            gg.myCurrentDistributionId = UUID(dataBytes: dist(1))
            var w = Walk("model_queries_\(n)", state: stateJSON(gg), local: nil)
            var w2 = Walk("model_queries_\(n)_no_chain", state: stateJSON(g), local: nil)
            w.steps = steps; w2.steps = steps
            addWalk(&v, w); addWalk(&v, w2)
        }
    }

    // MARK: the whole set

    private static func build(cache: Obj) -> (vectors: [Obj], cache: Obj) {
        let ctx = Ctx(cache: cache)
        var v: [Obj] = []
        constants(&v)
        opCodec(&v, ctx)
        opVerify(&v, ctx)
        memberRoot(&v, ctx)
        bootstrapCodec(&v, ctx)
        createCases(&v, ctx)
        walks(&v, ctx)
        forkWalks(&v, ctx)
        authorityVectors(&v, ctx)
        headVectors(&v, ctx)
        receive(&v, ctx)
        gates(&v, ctx)
        return (v, ctx.cacheJSON())
    }

    private static func render(cache: Obj) throws -> Data {
        let built = build(cache: cache)
        let doc: Obj = [
            "format": 1,
            "generator": "pizzini/pizziniTests/GroupGoldenVectorTests.swift",
            "spec": "pizzini/pizzini/Group.swift, GroupOp.swift, GroupApply.swift, GroupBootstrap.swift, GroupEnvelope.swift, ChatStoreGroups.swift",
            "cache": built.cache,
            "vectors": built.vectors,
        ]
        var data = try JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        data.append(0x0A)
        return data
    }

    /// `<repo>/client-core/tests/vectors/client_groups.json`, found from this source file.
    private static var vectorFile: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("client-core/tests/vectors/client_groups.json")
    }

    private static func committedCache() -> Obj {
        guard let d = try? Data(contentsOf: vectorFile), let o = try? JSONSerialization.jsonObject(with: d) as? Obj else { return [:] }
        return (o["cache"] as? Obj) ?? [:]
    }

    // MARK: tests

    @Test("the committed vector file is what Swift produces today")
    func committedFileMatchesSwift() throws {
        let record = ProcessInfo.processInfo.environment["PIZZINI_RECORD_VECTORS"] != nil
        let fresh = try Self.render(cache: Self.committedCache())
        if record || !FileManager.default.fileExists(atPath: Self.vectorFile.path) {
            try fresh.write(to: Self.vectorFile)
            // A first recording is not a pass: review the file, commit it, run again.
            #expect(record, "client_groups.json did not exist and was written; review and commit it")
            return
        }
        let committed = try Data(contentsOf: Self.vectorFile)
        #expect(fresh == committed, "group output changed: re-record with PIZZINI_RECORD_VECTORS=1 and review the diff")
    }

    @Test("the seniority vectors say what the hierarchy table says")
    func authorityPureVectorsMatchTheDesign() throws {
        for k in Self.authorityCases() {
            #expect(authorisedIn(rows: k.rows, operatorIdentity: k.op, kind: k.kind) == k.want, "\(k.name)")
        }
        for k in Self.rankCases() {
            let (w, l) = try (#require(k.winner.rank), #require(k.loser.rank))
            #expect(w.isLess(than: l), "\(k.name)")
            #expect(!l.isLess(than: w), "\(k.name)")
        }
        var v: [Obj] = []
        Self.authorityPure(&v)
        let less = v.filter { ($0["op"] as? String) == "fork_rank_less" }
        #expect(less.count == 2 * Self.rankCases().count)
        #expect(less.filter { ($0["out"] as? Bool) == true }.count == Self.rankCases().count)
    }

    /// Where a scenario ends (name, epoch, who is removed), and that every order of arrival and every digest the second signer
    /// could grind ends the same: no walk of one scenario may differ from its siblings.
    @Test("concurrent operations end the same in every order and for every digest")
    func authorityWalksConverge() throws {
        let ctx = Ctx(cache: Self.committedCache())
        var v: [Obj] = []
        Self.authorityWalks(&v, ctx)
        let (b, c) = Self.byteLexLessActors(ctx)
        let label: [String: String] = [
            Self.hex(ctx.actor("A").id): "A", Self.hex(b.id): "b", Self.hex(c.id): "c", Self.hex(ctx.actor("D").id): "D", Self.hex(ctx.actor("X").id): "X",
        ]
        let want: [String: (name: String, epoch: Int, removed: [String])] = [
            "f1": ("team", 2, ["b"]), "f2": ("team", 2, ["b"]), "f3": ("neu", 2, []), "f4": ("b", 4, []), "f5": ("a", 2, []),
            "f6_remove": ("team", 1, []), "f6_demote": ("team", 1, []), "f7_junior_promotes_senior": ("team", 3, []), "f7_founder_promotes": ("team", 4, []),
            "f8": ("team", 4, ["b"]), "f9": ("a", 4, []), "f10_eight": ("a", 2, []), "f10_nine": ("b9", 10, []), "f11": ("c", 3, ["b"]),
            "f12": ("team", 2, ["c"]), "f13": ("team", 2, []), "f14": ("team", 2, ["c"]), "f15": ("team", 4, ["D"]), "f16": ("b", 5, ["b"]),
            "f17_remove_self": ("team", 4, ["D"]), "f17_demote_self": ("team", 4, []), "f18": ("a", 4, []),
            "f19_remove": ("team", 3, []), "f19_demote": ("team", 3, []),
        ]
        var seen = Set<String>()
        var finals: [String: NSDictionary] = [:]
        /// The member set root does not tell a pending member from an active one (that is local chain bookkeeping), so the
        /// comparison does not either.
        func protocolMembers(_ state: NSDictionary) -> [String] {
            (state["members"] as! [Obj]).map { m in
                let live = m["status"] as? String == "removed" ? "removed" : "live"
                return "\(m["peer"]!) \(m["role"]!) \(m["joined"]!) \(live) \(m["added_by"]!)"
            }
        }
        for vec in v {
            let name = (vec["name"] as! String).replacingOccurrences(of: "walk_authority_", with: "")
            let parts = name.components(separatedBy: "__")
            let scenario = parts[0]
            let rest = parts.count > 1 ? parts[1] : ""
            let group = scenario + ((rest.hasPrefix("xy_") || rest.hasPrefix("yx_")) ? "|" + rest.dropFirst(3) : "")
            let final = ((vec["out"] as! Obj)["final"] as! Obj) as NSDictionary
            if let first = finals[group] {
                #expect(first.value(forKey: "last_digest") as? String == final.value(forKey: "last_digest") as? String, "\(name) head")
                #expect(protocolMembers(first) == protocolMembers(final), "\(name) members")
                #expect(first.value(forKey: "epoch") as? NSNumber == final.value(forKey: "epoch") as? NSNumber, "\(name) epoch")
            } else {
                finals[group] = final
            }
            guard let w = want[scenario] else { Issue.record("no expectation for \(scenario)"); continue }
            seen.insert(scenario)
            #expect(final["name"] as? String == w.name, "\(name) name")
            #expect((final["epoch"] as? NSNumber)?.intValue == w.epoch, "\(name) epoch")
            let removed = ((final["members"] as! [Obj]).filter { $0["status"] as? String == "removed" }).compactMap { label[$0["peer"] as! String] }.sorted()
            #expect(removed == w.removed.sorted(), "\(name) removed")
        }
        #expect(seen == Set(want.keys))
        // F10: eight ops of the junior admin go in one take back, the ninth is out of reach.
        func lastStep(_ scenario: String) -> Obj {
            let vec = v.first { ($0["name"] as! String) == "walk_authority_" + scenario }!
            return (((vec["out"] as! Obj)["steps"] as! [Obj]).last!)["out"] as! Obj
        }
        let eight = lastStep("f10_eight"), nine = lastStep("f10_nine")
        #expect(((eight["sx"] as! Obj)["reorg"] as? NSNumber)?.intValue == 2)
        #expect(((eight["sx"] as! Obj)["undone"] as! [Any]).count == 8)
        #expect((nine["outcome"] as! Obj)["type"] as? String == "equivocation")
        #expect(v.count == Set(v.map { $0["name"] as! String }).count)
    }

    private static func byteLexLessActors(_ ctx: Ctx) -> (Actor, Actor) {
        byteLexLess(ctx.actor("B").id, ctx.actor("C").id) ? (ctx.actor("B"), ctx.actor("C")) : (ctx.actor("C"), ctx.actor("B"))
    }

    @Test("vector inputs are real: spot checks against hand written layouts")
    func spotChecks() throws {
        let ctx = Ctx(cache: Self.committedCache())
        let a = ctx.actor("A")
        // The wire layout by hand: a RemoveMember.
        let target = Data([5]) + Self.seq(0, 32)
        let op = GroupOp(groupId: Self.gid, epoch: 3, parentDigest: Data(repeating: 1, count: 32), operatorIdentity: a.id, timestampMillis: 7, priorMemberSetRoot: Data(repeating: 2, count: 32), kind: .removeMember(peerId: target), signature: Data(repeating: 9, count: 64))
        let want = Self.cat(Data([2]), Self.gid, Self.be(3, 8), Data(repeating: 1, count: 32), a.id, Self.be(7, 8), Data(repeating: 2, count: 32), Data([3]), Self.be(33, 4), target, Data(repeating: 9, count: 64))
        #expect(try op.encoded() == want)
        #expect(try op.digest() == Blake3.hash(want))
        // The root of the empty set by hand.
        #expect(ChatGroup.memberSetRoot(of: []) == Blake3.hash(Data("pizzini.group.member-set.v1".utf8) + Data([0, 0, 0, 0])))
        // A BOM name now survives the codec (it used to lose the BOM and fail its own signature).
        let bom = ctx.op(a, .rename(newName: "\u{FEFF}Team"), epoch: 1, parent: Data(repeating: 0, count: 32), prior: Data(repeating: 0, count: 32))
        let back = try #require(GroupOp.decode(bom.encoded()))
        #expect(back == bom)
        #expect(try back.verifySignature())
        #expect(GroupOp.decode(Self.unhexRaw(kind: 4, name: Data([0xC0, 0x80]))) == nil)
        // Epoch at the end of the range: the apply refuses, and an op beyond the range is refused as malformed.
        var g = ChatGroup.create(fromCreate: Sim(ctx, creator: a, members: []).createOp, signedBytes: try Sim(ctx, creator: a, members: []).createOp.encoded(), localIdentityPub: a.id)!
        g.currentEpoch = ChatGroup.groupEpochMax
        let late = ctx.op(a, .rename(newName: "x"), epoch: ChatGroup.groupEpochMax, parent: g.lastOpDigest, prior: g.memberSetRoot)
        #expect(g.apply(late) == .rejectedMalformed("group epoch exhausted"))
        let beyond = ctx.op(a, .rename(newName: "x"), epoch: ChatGroup.groupEpochMax + 1, parent: g.lastOpDigest, prior: g.memberSetRoot)
        #expect(g.apply(beyond) == .rejectedMalformed("epoch out of range"))
        let build = Self.build(cache: Self.committedCache()).vectors
        #expect(build.count > 250, "got \(build.count) vectors")
        #expect(Set(build.compactMap { $0["name"] as? String }).count == build.count, "vector names are unique")
    }

    private static func unhexRaw(kind: UInt8, name: Data) -> Data {
        let payload = cat(be(UInt64(name.count), 2), name)
        return cat(Data([2]), gid, be(1, 8), Data(repeating: 0, count: 32), Data([5]), seq(0, 32), be(1, 8), Data(repeating: 0, count: 32), Data([kind]), be(UInt64(payload.count), 4), payload, Data(repeating: 0, count: 64))
    }
}

private extension GroupOp {
    /// Digest that cannot fail for the test inputs.
    func digestOrFail() -> Data { try! digest() }
}
