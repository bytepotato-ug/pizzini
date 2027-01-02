import Foundation
import PizziniCryptoCore

/// Apply state machine for `ChatGroup`. Receivers call `apply(_:)` on
/// every signed `GroupOp` they receive; the call mutates the group's
/// membership / name / role / dist-id state in-place if the op is the
/// next one in the chain, queues it on `pendingOps` if there's an
/// epoch gap, and returns a structured outcome the host surfaces to
/// the user (e.g. equivocation warnings) or to logs (e.g. dropped
/// signatures).
///
/// The state machine is deliberately small — one entry point — so
/// every op flows through the exact same signature/epoch/parent
/// checks before any mutation. The Create op is NOT applied via this
/// path: `ChatGroup.create(fromCreate:signedBytes:localIdentityPub:)`
/// is the bootstrap constructor because there is no prior `ChatGroup`
/// to mutate.
extension ChatGroup {
    /// Outcome of a single apply attempt. The applied/queued cases
    /// carry the op's epoch so callers can wire up UI affordances
    /// (e.g. "5 ops queued, oldest at epoch 7").
    enum ApplyOutcome: Sendable, Equatable {
        case applied(epoch: UInt64)
        /// Op's epoch is beyond `currentEpoch + 1`. Stored on
        /// `pendingOps` and reattempted after subsequent successful
        /// applies via `replayPending()`.
        case queued(epoch: UInt64)
        /// We already applied this exact op (idempotent re-receive
        /// from a relay retry / sealed-sender redelivery). No-op.
        case rejectedDuplicate
        /// Two divergent ops have been observed at the same epoch.
        /// Either:
        ///   - We applied a different op at this epoch already (the
        ///     incoming op's digest does not match the one in
        ///     `recentOpDigests`), or
        ///   - The op is the next-in-chain (`epoch == currentEpoch + 1`)
        ///     but its `parentDigest` does not chain to our
        ///     `lastOpDigest` — the operator is forking the log.
        /// Both cases mean an admin equivocated; the host surfaces a
        /// "group integrity warning" to the user.
        case rejectedEquivocation(epoch: UInt64)
        /// Signature failed to verify against `operatorIdentity`.
        case rejectedSignature
        /// Operator is not authorised to perform this op (admin-only
        /// rules, or operator is no longer a member). Drop silently —
        /// a stale op from a removed member is the common cause and
        /// is not worth surfacing.
        case rejectedAuthorization
        /// Op is structurally malformed (e.g. payload references a
        /// peer not in the group, group is at member cap, would brick
        /// the group by removing the last admin). The string is for
        /// developer logs; the host surfaces a generic "operation
        /// failed" if anything user-facing is needed.
        case rejectedMalformed(String)
        /// Op's `priorMemberSetRoot` does not match the
        /// receiver's locally-computed canonical root over the
        /// current member set. The operator either:
        ///   - Forked the membership (silently added a ghost member
        ///     visible only on their side), OR
        ///   - Operated on stale state (didn't see a peer's removal
        ///     before issuing this op).
        /// Either way the apply is unsafe — surfaces a stronger
        /// "group integrity warning" than the equivocation case,
        /// because the operator's signature is valid but the state
        /// they witnessed disagrees with ours. Carries both digests
        /// for the diagnostic UI / dev logs.
        case rejectedMemberSetMismatch(local: Data, claimed: Data)
        /// Past-epoch op for an epoch BEFORE the local user joined the
        /// group. A member bootstrapped via `GroupBootstrap` seeds
        /// `recentOpDigests` with a single entry, so for any epoch
        /// below the bootstrap epoch the equivocation check has no
        /// cached digest to compare against and would silently
        /// classify a divergent op as `.rejectedDuplicate`. That
        /// would let an inviting admin equivocate undetectably on
        /// every pre-join epoch. We instead surface this distinct
        /// outcome: the receiver genuinely cannot verify history from
        /// before they joined, and the host shows a "cannot verify
        /// history before you joined" state rather than a misleading
        /// silent duplicate-drop.
        case rejectedPreJoinHistory(epoch: UInt64)
        /// A contested epoch (PROTOCOL 13.3, fork rule): the op has the same
        /// parent as the one applied here at its epoch and ranks behind it, or it
        /// builds on an op that lost. Nothing changes and nobody is warned; the
        /// author takes it back when he sees the winner.
        case rejectedLostFork(epoch: UInt64)
    }

    /// Side effects accumulated during `apply(_:sideEffects:)`. The host
    /// (`ChatStoreGroups`) consults these to decide whether to ship our
    /// SKDM to a freshly-active member, schedule our own chain
    /// rotation in response to a member-remove, or surface a UI
    /// notification. The struct intentionally has no `Date` /
    /// counter / op-payload fields — anything time-sensitive lives in
    /// the persisted `ChatGroup` proper.
    struct ApplySideEffects: Sendable {
        /// Peers who became active members in this apply (or in any
        /// queue-drained op chained from it). Drives the bidirectional
        /// SKDM exchange: for every entry, the host broadcasts its
        /// current SKDM to that peer if it hasn't already done so
        /// since the last rotation. Audit fix HIGH-2.
        var newActiveMembers: Set<Data> = []

        /// True when an inbound `RemoveMember` op landed where the
        /// target is NOT the local user. Per design point 5 (audit
        /// HIGH-1), every remaining active member rotates their own
        /// chain on a member-remove so the removed member can no
        /// longer decrypt subsequent messages from anyone — not just
        /// the admin who issued the remove.
        var requestSelfRotation: Bool = false

        /// True when the local user is the target of an inbound
        /// `RemoveMember` op. The host clears self's chain state
        /// (myCurrentDistributionId, mySkdmRecipients,
        /// sentSinceRotation) and refuses subsequent
        /// `sendGroupMessage` calls. Audit fix HIGH-3 / MEDIUM-5.
        var requestSelfChainClear: Bool = false

        /// Equivocation epoch when the apply produced
        /// `.rejectedEquivocation` and the host should surface a
        /// system row. Mirrored from the outcome for callers that
        /// want a single inspection point post-apply.
        var equivocationEpoch: UInt64? = nil

        /// True when this apply lowered or raised an admin slot. The
        /// host can use this to refresh any cached `isAdmin` state.
        /// Currently informational only.
        var rolesChanged: Bool = false

        /// Set when the op took the place of ops applied here before (fork rule):
        /// the epoch it was applied at.
        var reorgEpoch: UInt64? = nil

        /// The signed bytes of the ops that were taken back, oldest first. The
        /// host re-issues those it authored (PROTOCOL 13.3).
        var undoneOps: [Data] = []

        /// Identity-pub of the local user, captured at the start of
        /// `apply(_:sideEffects:)` so post-mutation predicates
        /// (`requestSelfChainClear`, `newActiveMembers`-not-self) can
        /// run without re-threading the value. Set by the convenience
        /// overload from the host's `myCard.peerId`.
        fileprivate var localIdentityPub: Data?

        /// Device id of this install (1 unless it is a linked device). An
        /// operation that rotates device 1's chain must not overwrite the
        /// chain of a linked device of the same account.
        fileprivate var localDevice: UInt8 = 1

        public init(localIdentityPub: Data? = nil, localDevice: UInt8 = 1) {
            self.localIdentityPub = localIdentityPub
            self.localDevice = localDevice
        }
    }

    /// Apply a signed op. Mutates `members`, `displayName`,
    /// `currentEpoch`, `lastOpDigest`, `memberDistributionIds`,
    /// `pendingOps`, and `recentOpDigests`. Replays the pending queue
    /// after a successful apply.
    @discardableResult
    mutating func apply(_ op: GroupOp) -> ApplyOutcome {
        var sx = ApplySideEffects()
        return apply(op, sideEffects: &sx)
    }

    /// Side-effect-aware overload. The host passes a `sideEffects`
    /// accumulator that the state machine populates; the host then
    /// inspects it after the call to decide whether to broadcast
    /// SKDMs, rotate chains, surface UI rows, etc.
    @discardableResult
    mutating func apply(_ op: GroupOp, sideEffects sx: inout ApplySideEffects) -> ApplyOutcome {
        // Phase 1: structural sanity — wrong group ID is the easy
        // way to catch a misrouted op (e.g. host applied to the
        // wrong ChatGroup).
        guard op.groupId == self.id else {
            return .rejectedMalformed("groupId mismatch")
        }
        // A group stays on the version of its Create: no operation of the other version is taken, in either direction
        // (docs/PROTOCOL.md 13.10).
        guard (op.version == GroupOp.opVersionPQ) == self.pq else {
            return .rejectedMalformed("group version mismatch")
        }

        // Compute the op's digest once; we need it for both
        // equivocation detection (at this-or-prior epoch) and the
        // hash-chain update (after a successful apply). Failure here
        // would mean the op didn't survive a re-encode — either
        // malformed or codec broken. Either way: reject as malformed,
        // don't crash. Bound to a local variable name that doesn't
        // shadow `digest(forEpoch:)`.
        guard let signedBytes = try? op.encoded() else {
            return .rejectedMalformed("could not encode op")
        }
        let opDigest = Blake3.hash(signedBytes)

        // Phase 2: signature. We do this BEFORE epoch checks so a
        // malicious peer can't probe our state by sending unsigned
        // future-epoch ops to learn our `currentEpoch` from queue
        // behaviour.
        guard let valid = try? op.verifySignature(), valid else {
            return .rejectedSignature
        }

        // Phase 3: epoch ordering.
        // The epoch range is bounded (`groupEpochMax`): an op beyond it is never parked, and a group
        // at the last epoch takes no further op (`currentEpoch + 1` cannot overflow either).
        guard op.epoch <= ChatGroup.groupEpochMax else {
            return .rejectedMalformed("epoch out of range")
        }
        guard currentEpoch < ChatGroup.groupEpochMax else {
            return .rejectedMalformed("group epoch exhausted")
        }
        let expectedEpoch = currentEpoch + 1
        if op.epoch < expectedEpoch {
            // Past-epoch op for an epoch BEFORE the local user joined:
            // we have no cached digest for that epoch (a bootstrapped
            // member's `recentOpDigests` starts with a single entry at
            // the bootstrap epoch), so the equivocation check below
            // cannot fire and would mislabel a divergent op as a
            // benign `.rejectedDuplicate`. Surface it as explicitly
            // out-of-scope instead — the receiver cannot verify
            // history from before their join, and the host shows that
            // state rather than silently swallowing the op.
            if let localId = sx.localIdentityPub,
               let localJoinedAt = members.first(where: { $0.peerId == localId })?.joinedAtEpoch,
               op.epoch < localJoinedAt {
                return .rejectedPreJoinHistory(epoch: op.epoch)
            }
            // Past-epoch op at or after our join epoch. Distinguish
            // equivocation from idempotent re-receive via the cached
            // digest at that epoch.
            if let known = digest(forEpoch: op.epoch), known != opDigest {
                return contestedEpoch(op, opDigest: opDigest, sideEffects: &sx)
            }
            return .rejectedDuplicate
        }
        if op.epoch > expectedEpoch {
            // Future-epoch op. Park it; `replayPending()` will retry
            // after the missing parents arrive.
            queuePending(signedBytes: signedBytes)
            return .queued(epoch: op.epoch)
        }

        // Phase 4: parent hash chain. The op's `parentDigest` must
        // match the digest of our most-recently-applied op, otherwise
        // the operator is forking the chain.
        if op.parentDigest != lastOpDigest {
            if undo.lost.contains(op.parentDigest) {
                // Built on an op that lost a contested epoch: it lost with it.
                undo.noteLost(opDigest)
                return .rejectedLostFork(epoch: op.epoch)
            }
            if isReissueOfHeldOp(op) {
                // The reissue of the op we hold: its operator took the op back at a contested epoch (docs/PROTOCOL.md 13.3)
                // and signed it again on top of the winner, whose op has not reached us yet. Park it: when the winner
                // replaces the held op it applies on top of it; without the winner it is dropped on the next replay.
                queuePending(signedBytes: signedBytes)
                return .queued(epoch: op.epoch)
            }
            sx.equivocationEpoch = op.epoch
            return .rejectedEquivocation(epoch: op.epoch)
        }

        // Phase 5: authorisation.
        guard isAuthorised(operatorIdentity: op.operatorIdentity, kind: op.kind) else {
            return .rejectedAuthorization
        }

        // Phase 5.5: Verifiable group membership.
        //
        // The operator stamped this op with a canonical hash of the
        // member set they believed to be current at signing time.
        // Recompute against our local view; mismatch means our two
        // views of "who is in this group" differ — either someone
        // added a ghost member on one side and not the other, or an
        // earlier op didn't propagate, or somebody is operating on
        // stale state. None of those are safe to apply: the
        // resulting state would diverge from every other honest
        // member's view, and a malicious admin would be able to
        // inject ghost members the rest of us never authorised.
        //
        // Two-byte equality compare via the Data == implementation,
        // which is constant-time enough for a 32-byte BLAKE3 digest
        // — there is no secret on either side anyway (both digests
        // are derived from public membership state).
        if let mismatch = memberSetRootMismatch(for: op) {
            return mismatch
        }

        // Phase 6: domain mutation.
        let before = core
        switch executeMutation(op: op, sideEffects: &sx) {
        case .ok:
            currentEpoch = op.epoch
            lastOpDigest = opDigest
            recordDigest(opDigest, atEpoch: op.epoch)
            pushUndo(op, digest: opDigest, signedBytes: signedBytes, before: before)
            replayPending(sideEffects: &sx)
            return .applied(epoch: op.epoch)
        case let .rejected(reason):
            return .rejectedMalformed(reason)
        }
    }

    /// Drain any queued ops whose `epoch == currentEpoch + 1` after a
    /// successful apply. A single landed op can unblock a long chain
    /// of queued descendants; we sort by epoch ascending and walk
    /// forward, applying each next-epoch op until the chain breaks
    /// again. Idempotent.
    ///
    /// Sorting + index-based walk gives us O(N log N) up front then
    /// O(N) drain, vs. the previous O(N²) "scan-and-restart" pattern
    /// which a malicious admin could weaponise into multi-second main-
    /// thread pins by shipping a queue-filling reverse-order chain
    /// (audit HIGH-6).
    mutating func replayPending() {
        var sx = ApplySideEffects()
        replayPending(sideEffects: &sx)
    }

    /// Side-effect-aware drain. Side effects accumulate across all
    /// applied ops, so the host sees the union of (e.g.) "new active
    /// members" from a chain of AddMembers that drained at once.
    mutating func replayPending(sideEffects sx: inout ApplySideEffects) {
        guard !pendingOps.isEmpty else { return }

        // Decode + sort once so the drain is monotonic. Ops we can't
        // decode are dropped here rather than surviving the queue.
        //
        // retention is enforced at queue-INSERT time via
        // `queuePending`'s per-operator cap rather than as a
        // timestamp filter here. The audit's original suggestion
        // ("drop ops whose claimed timestamp is > 30d old") is
        // attractive but `timestampMillis` is operator-chosen — a
        // malicious admin can claim any value. The per-operator cap
        // is the architectural fix: one bad admin can occupy at
        // most `pendingOpsPerOperatorCap` slots regardless of what
        // they sign or when. A future-claimed timestamp doesn't
        // change the queue-fill math.
        var decoded: [(epoch: UInt64, bytes: Data, op: GroupOp)] = []
        decoded.reserveCapacity(pendingOps.count)
        for bytes in pendingOps {
            guard let op = GroupOp.decode(bytes) else { continue }
            decoded.append((op.epoch, bytes, op))
        }
        decoded.sort { $0.epoch < $1.epoch }

        var keptBytes: [Data] = []
        keptBytes.reserveCapacity(decoded.count)

        var idx = 0
        while idx < decoded.count {
            let entry = decoded[idx]
            if entry.epoch <= currentEpoch {
                // Already-superseded queued op. Drop.
                idx += 1
                continue
            }
            if entry.epoch == currentEpoch + 1 {
                // Apply this op. If it succeeds, currentEpoch
                // advances and the same loop pass picks up the next
                // entry (now at the new currentEpoch + 1).
                let outcome = applyAlreadyParked(entry.op, signedBytes: entry.bytes, sideEffects: &sx)
                if case .applied = outcome {
                    idx += 1
                    continue
                }
                // Apply failed (e.g. signature or auth). Drop this op
                // and continue — no point re-applying a known-bad op.
                idx += 1
                continue
            }
            // Epoch is strictly in the future relative to currentEpoch
            // (gap not yet closed). Keep for later.
            keptBytes.append(entry.bytes)
            idx += 1
        }

        pendingOps = keptBytes
    }

    // ─── helpers ────────────────────────────────────────────────────

    /// Two lanes (PROTOCOL 13.3). Ops of somebody the group knows
    /// (`operatorMayQueue`) share 1008 slots, at most 64 per operator. Ops of a
    /// key the group does not know (a member added in the gap that is still to
    /// close, or a throwaway key) share 16 slots, at most 4 per operator, and never
    /// take a slot of the first lane: a flood of ops signed by throwaway keys used
    /// to fill all slots and no genuine op was parked any more. Neither lane
    /// evicts. A copy is not parked twice; a Create is never parked.
    /// Is `op` the reissue of the op we hold at `currentEpoch` (PROTOCOL 13.3, "A reissue ahead of the winner")? The same
    /// operator, a kind the host signs again after a take back (add, remove, promote, demote, rename), the same kind with the
    /// same target (the peer, or the new name of a rename), and the operator is authorised here now. Needs the held state
    /// (memory only).
    private func isReissueOfHeldOp(_ op: GroupOp) -> Bool {
        guard let point = undo.points.last, point.epoch == currentEpoch,
              let held = GroupOp.decode(point.opBytes),
              held.operatorIdentity == op.operatorIdentity else { return false }
        let sameTarget: Bool
        switch (held.kind, op.kind) {
        case let (.addMember(a, _, _), .addMember(b, _, _)),
             let (.removeMember(a), .removeMember(b)),
             let (.promoteAdmin(a), .promoteAdmin(b)),
             let (.demoteAdmin(a), .demoteAdmin(b)):
            sameTarget = a == b
        case let (.rename(a), .rename(b)):
            sameTarget = a == b
        default:
            sameTarget = false
        }
        return sameTarget && isAuthorised(operatorIdentity: op.operatorIdentity, kind: op.kind)
    }

    private mutating func queuePending(signedBytes: Data) {
        if pendingOps.contains(signedBytes) { return }
        guard let incoming = GroupOp.decode(signedBytes) else { return }
        if case .create = incoming.kind { return }
        let known = operatorMayQueue(incoming)
        var laneLen = 0
        var laneOwned = 0
        for bytes in pendingOps {
            guard let o = GroupOp.decode(bytes), operatorMayQueue(o) == known else { continue }
            laneLen += 1
            if o.operatorIdentity == incoming.operatorIdentity { laneOwned += 1 }
        }
        let laneCap = known
            ? ChatGroup.pendingOpsCap - ChatGroup.pendingUnknownOperatorOpsCap
            : ChatGroup.pendingUnknownOperatorOpsCap
        let perOperator = known ? ChatGroup.pendingOpsPerOperatorCap : ChatGroup.pendingUnknownPerOperatorCap
        if laneLen >= laneCap || laneOwned >= perOperator { return }
        pendingOps.append(signedBytes)
    }

    /// Is the operator somebody this group knows: a member row (removed rows count,
    /// a removed member can be added again), or a peer that an already parked
    /// AddMember of a current admin names.
    func operatorMayQueue(_ op: GroupOp) -> Bool {
        if members.contains(where: { $0.peerId == op.operatorIdentity }) { return true }
        for bytes in pendingOps {
            guard let q = GroupOp.decode(bytes), case let .addMember(peerId, _, _) = q.kind,
                  peerId == op.operatorIdentity else { continue }
            if members.contains(where: { $0.peerId == q.operatorIdentity && $0.role == .admin && $0.status != .removed }) {
                return true
            }
        }
        return false
    }

    private var core: GroupCore {
        GroupCore(displayName: displayName, members: members, currentEpoch: currentEpoch, lastOpDigest: lastOpDigest)
    }

    /// The rank of `op` as seen from the member list `rows` of the state it was signed on top of, nil if its operator is
    /// not an active member there.
    static func forkRank(rows: [GroupMember], op: GroupOp, digest: Data) -> ForkRank? {
        guard let seniority = memberSeniority(rows: rows, of: op.operatorIdentity) else { return nil }
        let cls: UInt8 = switch op.kind {
        case .removeMember, .demoteAdmin: 0
        default: 1
        }
        return ForkRank(
            tier: isAdmin(rows: rows, peer: op.operatorIdentity) ? 0 : 1,
            seniority: seniority,
            cls: cls,
            digest: digest,
        )
    }

    private mutating func pushUndo(_ op: GroupOp, digest: Data, signedBytes: Data, before: GroupCore) {
        undo.points.append(UndoPoint(
            epoch: op.epoch,
            opBytes: signedBytes,
            rank: ChatGroup.forkRank(rows: before.members, op: op, digest: digest) ?? .worst,
            before: before,
        ))
        if undo.points.count > ChatGroup.undoDepth {
            undo.points.removeFirst(undo.points.count - ChatGroup.undoDepth)
        }
    }

    /// An op for an epoch we already applied another op at (PROTOCOL 13.3 step 3,
    /// the fork rule). Same parent, so the two are siblings: every member decides
    /// the same way, the better rank wins. If it is the new one and we still hold
    /// the state before ours, we take back ours (and everything above it) and apply
    /// the new one on top of the common parent; if ours wins, the new one is
    /// dropped. Without the same parent, or without the state to go back to (after
    /// a restart, or past `undoDepth`), it stays an equivocation and the group
    /// needs a resync (13.5).
    private mutating func contestedEpoch(
        _ op: GroupOp,
        opDigest: Data,
        sideEffects sx: inout ApplySideEffects,
    ) -> ApplyOutcome {
        if undo.lost.contains(op.parentDigest) {
            undo.noteLost(opDigest)
            return .rejectedLostFork(epoch: op.epoch)
        }
        let sibling = op.epoch >= 1 && digest(forEpoch: op.epoch - 1) == op.parentDigest
        guard let idx = undo.points.firstIndex(where: { $0.epoch == op.epoch }) else {
            sx.equivocationEpoch = op.epoch
            return .rejectedEquivocation(epoch: op.epoch)
        }
        if !sibling || undo.points[idx].before.lastOpDigest != op.parentDigest {
            sx.equivocationEpoch = op.epoch
            return .rejectedEquivocation(epoch: op.epoch)
        }
        // The op must have been allowed in the state it competes in. This is what keeps an op that only worked on
        // a later state (an admin removed in the meantime, a member signing an admin op) from displacing the held one,
        // and a stranger cannot fill the lost list with it.
        let parentState = undo.points[idx].before
        guard authorisedIn(rows: parentState.members, operatorIdentity: op.operatorIdentity, kind: op.kind) else {
            return .rejectedAuthorization
        }
        let newRank = ChatGroup.forkRank(rows: parentState.members, op: op, digest: opDigest) ?? .worst
        if !newRank.isLess(than: undo.points[idx].rank) {
            undo.noteLost(opDigest)
            return .rejectedLostFork(epoch: op.epoch)
        }
        // The new op wins. Try it on a copy of the state before ours, so a bad op
        // changes nothing.
        var candidate = self
        let undonePoints = Array(candidate.undo.points[idx...])
        candidate.undo.points.removeSubrange(idx...)
        for u in undonePoints { candidate.undo.noteLost(Blake3.hash(u.opBytes)) }
        let before = undo.points[idx].before
        candidate.restoreCore(before, atEpoch: op.epoch)
        var inner = ApplySideEffects(localIdentityPub: sx.localIdentityPub, localDevice: sx.localDevice)
        let out = candidate.apply(op, sideEffects: &inner)
        guard case .applied = out else { return out }
        self = candidate
        sx.newActiveMembers.formUnion(inner.newActiveMembers)
        sx.requestSelfRotation = sx.requestSelfRotation || inner.requestSelfRotation
        sx.requestSelfChainClear = sx.requestSelfChainClear || inner.requestSelfChainClear
        sx.rolesChanged = sx.rolesChanged || inner.rolesChanged
        sx.reorgEpoch = op.epoch
        sx.undoneOps = undonePoints.map(\.opBytes)
        return out
    }

    /// Go back to the protocol state before the op at `epoch`. Local chain
    /// bookkeeping stays: a member we hold a chain of is active again, chains of
    /// members the restored state no longer lists are forgotten.
    private mutating func restoreCore(_ restored: GroupCore, atEpoch epoch: UInt64) {
        displayName = restored.displayName
        currentEpoch = restored.currentEpoch
        lastOpDigest = restored.lastOpDigest
        var restoredMembers = restored.members
        for i in restoredMembers.indices
        where restoredMembers[i].status == .pendingSKDM && currentDistId(of: restoredMembers[i].peerId, device: 1) != nil {
            restoredMembers[i].status = .active
        }
        let gone = members.filter { m in
            m.status != .removed && !restoredMembers.contains { $0.peerId == m.peerId && $0.status != .removed }
        }.map(\.peerId)
        members = restoredMembers
        for p in gone {
            forgetChains(of: p)
            mySkdmRecipients.remove(p)
        }
        recentOpDigests = recentOpDigests.filter { entry in
            guard let e = UInt64(entry.key) else { return false }
            return e < epoch
        }
    }

    /// Same path as `apply(_:)` but skips the queue check — invoked
    /// from `replayPending(sideEffects:)` when we know the op is at
    /// the next-epoch boundary. Re-runs signature/parent checks
    /// because they're cheap and the queue may have been re-ordered
    /// relative to the signing time. Defensive guard: refuse to apply
    /// anything not at `currentEpoch + 1` even though the caller
    /// promises this — audit LOW-1.
    private mutating func applyAlreadyParked(
        _ op: GroupOp,
        signedBytes: Data,
        sideEffects sx: inout ApplySideEffects,
    ) -> ApplyOutcome {
        guard op.epoch == currentEpoch + 1 else {
            return .rejectedMalformed("applyAlreadyParked invariant: epoch != currentEpoch + 1")
        }
        let opDigest = Blake3.hash(signedBytes)
        guard let valid = try? op.verifySignature(), valid else {
            return .rejectedSignature
        }
        if op.parentDigest != lastOpDigest {
            sx.equivocationEpoch = op.epoch
            return .rejectedEquivocation(epoch: op.epoch)
        }
        guard isAuthorised(operatorIdentity: op.operatorIdentity, kind: op.kind) else {
            return .rejectedAuthorization
        }
        // Queued ops must re-enter through every security gate the
        // fresh-op path enforces. Without this check, a ghost-member
        // op parked before its parent arrives can skip the membership
        // witness validation when `replayPending` drains it.
        if let mismatch = memberSetRootMismatch(for: op) {
            return mismatch
        }
        let before = core
        switch executeMutation(op: op, sideEffects: &sx) {
        case .ok:
            currentEpoch = op.epoch
            lastOpDigest = opDigest
            recordDigest(opDigest, atEpoch: op.epoch)
            pushUndo(op, digest: opDigest, signedBytes: signedBytes, before: before)
            return .applied(epoch: op.epoch)
        case let .rejected(reason):
            return .rejectedMalformed(reason)
        }
    }

    private func isAuthorised(operatorIdentity opId: Data, kind: GroupOpKind) -> Bool {
        authorisedIn(rows: members, operatorIdentity: opId, kind: kind)
    }

    private func memberSetRootMismatch(for op: GroupOp) -> ApplyOutcome? {
        let localRoot = self.memberSetRoot
        guard op.priorMemberSetRoot != localRoot else { return nil }
        return .rejectedMemberSetMismatch(local: localRoot, claimed: op.priorMemberSetRoot)
    }

    private mutating func executeMutation(
        op: GroupOp,
        sideEffects sx: inout ApplySideEffects,
    ) -> MutationOutcome {
        switch op.kind {
        case .create:
            // Caught by `isAuthorised` above; defensive duplicate.
            return .rejected("Create must use ChatGroup.create(fromCreate:...)")
        case let .addMember(peerId, role, displayName):
            return mutateAddMember(
                peerId: peerId,
                role: role,
                displayName: displayName,
                addedBy: op.operatorIdentity,
                atEpoch: op.epoch,
                sideEffects: &sx,
            )
        case let .removeMember(peerId):
            return mutateRemoveMember(peerId: peerId, sideEffects: &sx)
        case let .rename(newName):
            displayName = newName
            return .ok
        case let .promoteAdmin(peerId):
            sx.rolesChanged = true
            return mutatePromoteAdmin(peerId: peerId)
        case let .demoteAdmin(peerId):
            sx.rolesChanged = true
            return mutateDemoteAdmin(peerId: peerId)
        case let .rotateSenderKey(newDistributionId):
            // Updates only the operator's chain — other members'
            // entries are untouched. The local user's
            // `myCurrentDistributionId` is set by the host at
            // SKDM-create time; this branch never overwrites it,
            // even when the op is our own (the host calls apply on
            // its own freshly-signed RotateSenderKey op).
            // Keep the superseded dist-id so in-flight messages under the
            // operator's previous chain still validate (acceptsDistId).
            // On a linked device of the operator's own account the operation is the
            // chain of device 1, which this device never reads (it gets what device 1
            // sends as a transcript): its own chain stays untouched.
            if !(op.operatorIdentity == sx.localIdentityPub && sx.localDevice != 1) {
                setMemberDistId(newDistributionId, for: op.operatorIdentity)
            }
            return .ok
        }
    }

    private mutating func mutateAddMember(
        peerId: Data,
        role: GroupRole,
        displayName: String,
        addedBy: Data,
        atEpoch epoch: UInt64,
        sideEffects sx: inout ApplySideEffects,
    ) -> MutationOutcome {
        guard peerId.count == GroupOp.identityKeySize else {
            return .rejected("invalid peerId length")
        }

        // Re-add of a previously-removed peer: replace the row in
        // place rather than appending so member-history-order stays
        // consistent across the op log replay. Audit fix HIGH-4: the
        // member cap must apply on this branch too — otherwise
        // remove-then-readd cycles the cap upward without bound.
        if let idx = members.firstIndex(where: { $0.peerId == peerId }) {
            if members[idx].status != .removed {
                return .rejected("member already active in group")
            }
            // Re-add bumps activeMembers by 1; reject if it would
            // cross the hard cap.
            if activeMembers.count >= ChatGroup.maxMembers {
                return .rejected("group at member cap")
            }
            members[idx] = GroupMember(
                peerId: peerId,
                displayName: displayName,
                role: role,
                joinedAtEpoch: epoch,
                status: .pendingSKDM,
                addedBy: addedBy,
            )
            // Drop any lingering dist-id binding from before the
            // remove so the next SKDM cleanly installs the fresh chain.
            forgetChains(of: peerId)
            if peerId != sx.localIdentityPub {
                sx.newActiveMembers.insert(peerId)
            }
            return .ok
        }

        if activeMembers.count >= ChatGroup.maxMembers {
            return .rejected("group at member cap")
        }
        members.append(GroupMember(
            peerId: peerId,
            displayName: displayName,
            role: role,
            joinedAtEpoch: epoch,
            status: .pendingSKDM,
            addedBy: addedBy,
        ))
        if peerId != sx.localIdentityPub {
            sx.newActiveMembers.insert(peerId)
        }
        return .ok
    }

    private mutating func mutateRemoveMember(
        peerId: Data,
        sideEffects sx: inout ApplySideEffects,
    ) -> MutationOutcome {
        guard let idx = members.firstIndex(where: {
            $0.peerId == peerId && $0.status != .removed
        }) else {
            return .rejected("member not in group")
        }
        // Last-admin protection: removing the only remaining admin
        // would brick the group. Reject — admins must be replaced
        // before being removed.
        let activeAdmins = activeMembers.filter { $0.role == .admin }
        if activeAdmins.count == 1, activeAdmins[0].peerId == peerId {
            return .rejected("cannot remove the last admin")
        }
        members[idx].status = .removed
        // Drop the removed member's dist_id binding so we don't
        // accidentally reuse a stale chain if the same peerId is
        // later re-added at a fresh dist_id.
        forgetChains(of: peerId)
        // Drop them from the "we've shipped our SKDM" set so a
        // subsequent re-add gets a fresh broadcast.
        mySkdmRecipients.remove(peerId)

        if let me = sx.localIdentityPub, peerId == me {
            // We're the target. Host will clear our own chain state.
            sx.requestSelfChainClear = true
        } else if let me = sx.localIdentityPub,
                  members.contains(where: { $0.peerId == me && $0.status != .removed }) {
            // We're still active — design point 5 mandates we rotate
            // our own chain so the removed peer can't decrypt our
            // future messages. Audit fix HIGH-1.
            sx.requestSelfRotation = true
        }
        return .ok
    }

    private mutating func mutatePromoteAdmin(peerId: Data) -> MutationOutcome {
        guard let idx = members.firstIndex(where: {
            $0.peerId == peerId && $0.status != .removed
        }) else {
            return .rejected("target not in group")
        }
        members[idx].role = .admin
        return .ok
    }

    private mutating func mutateDemoteAdmin(peerId: Data) -> MutationOutcome {
        guard let idx = members.firstIndex(where: {
            $0.peerId == peerId && $0.status != .removed
        }) else {
            return .rejected("target not in group")
        }
        let activeAdmins = activeMembers.filter { $0.role == .admin }
        if activeAdmins.count == 1, activeAdmins[0].peerId == peerId {
            return .rejected("cannot demote the last admin")
        }
        members[idx].role = .member
        return .ok
    }

    private enum MutationOutcome {
        case ok
        case rejected(String)
    }
}

extension ChatGroup {
    /// Construct a fresh `ChatGroup` from a freshly-received (or
    /// just-signed) `Create` op. The caller must verify the op's
    /// signature *before* invoking this — at the bootstrap moment we
    /// have no prior `ChatGroup` state and no membership chain to
    /// authorise against, so the trust anchor for accepting the
    /// Create comes one layer up: post-audit, the host MUST also
    /// verify (a) the immediate sender of the inner-envelope IS the
    /// operator of the Create op (no forwarding), and (b) the
    /// operator is in the local user's 1:1 contacts. See
    /// `handleGroupOp` in `ChatStoreGroups.swift` for both checks.
    /// Returns nil for a structurally-invalid Create.
    ///
    /// `localIdentityPub` is currently unused at construction time —
    /// kept in the signature for symmetry with future paths that
    /// derive the local user's initial `MemberStatus` (e.g. `.active`
    /// if we are the creator, `.pendingSKDM` otherwise).
    static func create(
        fromCreate op: GroupOp,
        signedBytes: Data,
        localIdentityPub _: Data,
        now: Date = Date(),
    ) -> ChatGroup? {
        guard case let .create(name, initialMembers) = op.kind else { return nil }
        guard op.epoch == 0 else { return nil }
        guard op.parentDigest == GroupOp.zeroParentDigest else { return nil }
        guard op.groupId.count == GroupOp.groupIdSize else { return nil }
        guard initialMembers.count <= ChatGroup.maxMembers else { return nil }
        // Operator must be in the initial member list. Their declared
        // role is overridden to .admin so a malformed Create that
        // tries to bootstrap with a non-admin operator can't brick
        // the group with no admins.
        guard initialMembers.contains(where: { $0.peerId == op.operatorIdentity }) else {
            return nil
        }
        // Members can't appear twice in the initial list.
        let unique = Set(initialMembers.map { $0.peerId })
        guard unique.count == initialMembers.count else { return nil }

        let members = initialMembers.map { spec -> GroupMember in
            GroupMember(
                peerId: spec.peerId,
                displayName: spec.displayName,
                role: spec.peerId == op.operatorIdentity ? .admin : spec.role,
                joinedAtEpoch: 0,
                status: .pendingSKDM,
                // Every initial member was introduced by the creator —
                // including the creator themselves (self-introduced).
                addedBy: op.operatorIdentity,
            )
        }

        let opDigest = Blake3.hash(signedBytes)
        // The operator picks this value; hold it to the local clock so it can never be stored out of range.
        let createdAt = ForeignTime.date(milliseconds: op.timestampMillis, now: now)
        return ChatGroup(
            id: op.groupId,
            displayName: name,
            members: members,
            createdAt: createdAt,
            currentEpoch: 0,
            lastOpDigest: opDigest,
            pendingOps: [],
            log: [],
            lastSeenAt: nil,
            lastMessageAt: nil,
            myCurrentDistributionId: nil,
            memberDistributionIds: [:],
            sentSinceRotation: 0,
            lastRotatedAt: createdAt,
            mySkdmRecipients: [],
            recentOpDigests: [String(0): opDigest],
            // Receive-side bootstrap: the user must accept the
            // invitation before we enrol our chain or render
            // messages. The host (`createGroup`) flips this back to
            // false because the creator has already implicitly
            // accepted by initiating.
            pendingInvitation: true,
            pq: op.version == GroupOp.opVersionPQ,
        )
    }
}
