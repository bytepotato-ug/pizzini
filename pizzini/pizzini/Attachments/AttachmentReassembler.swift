import CryptoKit
import Foundation

/// Receiver-side state machine for chunked file transfers.
///
/// Each (peer, attachmentId) pair gets one `Pending` entry; chunks
/// arrive in arbitrary order and we buffer them on disk under
/// `attachments/incoming/{aid}/chunk-{idx}.bin`. When the last expected
/// chunk lands, we concatenate into the final filename and hand the
/// URL back through `Result.complete`.
///
/// Disk-backed (not RAM-backed) for two reasons:
///   1. iOS suspending the app mid-receive shouldn't drop bytes the
///      relay is going to wash off its 24h queue.
///   2. Memory bound: a 64 MB attachment held in RAM during the whole
///      transfer meaningfully impacts memory pressure on older devices.
///      Only the last step joins the pieces in memory, once, to seal the
///      finished file in a single pass.
///
/// Every file written here is sealed (`SealedFile`): the pieces and the
/// finished attachment never exist as plaintext on disk.
///
/// Adversarial bound: a malicious sender shipping `chunk_count = 1024`
/// followed by 1 chunk would otherwise pin the partial directory until
/// the user reset the app. `Pending.expiresAt` is set on first-chunk
/// arrival to `now + Self.partialTTL`; `staleEntries(now:)` flags
/// expired entries for cleanup.
@MainActor
final class AttachmentReassembler {
    /// Outcome of feeding a single chunk into the reassembler.
    enum FeedResult {
        /// Chunk accepted; not yet complete. `received` is the count
        /// across this attachment so far, `expected` is `chunk_count`.
        case progress(received: Int, expected: Int)
        /// All chunks present. Bytes assembled at `url`; the chat row
        /// can be inserted with this metadata.
        case complete(Completion)
        /// Chunk dropped — duplicate, claimed-vs-actual mismatch, or
        /// a hostile size assertion. Receiver should NOT advance UI;
        /// the inner-envelope ratchet step has already happened.
        case rejected(Reason)
    }

    enum Reason: Error, Equatable {
        case sizeMismatch     // sum-of-chunk-bytes != total_size
        case attachmentIdMismatch
        case duplicateChunk
        case oversizedChunk
        /// A cap refused the chunk.
        case writeFailed
        /// The phone could not write, seal or assemble the file.
        case storageFailed
    }

    struct Completion: Sendable {
        let attachmentId: Data
        let url: URL
        let sanitizedFilename: String
        let mime: String
        let totalSize: UInt64
        let tier: AttachmentTier
    }

    /// One per (peer, attachmentId). Persistent state lives on disk —
    /// this in-memory map exists for fast "have I already reassembled
    /// this?" lookups and for the staleness pass.
    private struct Pending {
        let attachmentId: Data
        let peer: Data
        let totalSize: UInt64
        let chunkCount: UInt32
        let claimedFilename: String
        let claimedMime: String
        var receivedIndices: Set<UInt32>
        var firstSeenAt: Date
        var expiresAt: Date
        /// PZ-L7: running total of chunk bytes written to disk for this
        /// in-flight attachment. Summed across `pending` to enforce the
        /// global disk budget. Defaulted so the existing memberwise
        /// init call site needn't pass it.
        var bytesWritten: UInt64 = 0
    }

    /// 24h cap on a partial reassembly. Matches the relay's max
    /// pending-frame TTL — anything that hasn't drained from the relay
    /// in 24h won't arrive after.
    static let partialTTL: TimeInterval = 24 * 60 * 60

    /// Per-peer cap on simultaneous in-flight attachments. A paired
    /// peer that opens N distinct attachmentIds and ships one chunk
    /// each could otherwise pin N directory inodes + chunk files on
    /// disk for 24 hours. The multi-select picker is hard-capped at
    /// 1 attachment per send (AttachmentPicker), so legitimate use
    /// never approaches this number; 32 is generous and bounds the
    /// damage to ~32 × 64 MiB worst-case per peer.
    static let perPeerPendingCap: Int = 32

    /// PZ-L7: global ceiling on total in-flight (partial-reassembly)
    /// bytes across ALL peers. `perPeerPendingCap` above bounds one
    /// peer's attachment COUNT; without a global byte budget, N distinct
    /// paired peers each sitting just under that count cap could still
    /// sum to arbitrary disk. 256 MiB is 4× the 64 MiB worst-case single
    /// attachment — generous for legitimate concurrent receives (the
    /// picker ships one attachment per send), tight enough to bound a
    /// multi-peer flood. The 24h reaper and completion/discard free it.
    nonisolated static let globalInFlightByteBudget: UInt64 = 256 * 1024 * 1024

    /// PZ-L7: would writing `incoming` more bytes push total in-flight
    /// reassembly bytes past `budget`? Overflow-safe — never forms
    /// `inFlight + incoming` (which could wrap on attacker-influenced
    /// sizes). Pure + `nonisolated` so the boundary is unit-tested
    /// directly off the main actor.
    nonisolated static func wouldExceedDiskBudget(
        inFlight: UInt64, incoming: UInt64, budget: UInt64
    ) -> Bool {
        inFlight >= budget || incoming > budget - inFlight
    }

    /// Receive-side memoisation of completed transfers, keyed on
    /// `peer + attachmentId` (matching `pending`, not on attachmentId
    /// alone — F-ATT-05) and valued by completion time so stale entries
    /// can be reaped. Defends against the same-attachmentId-replay
    /// attack where a sender re-ships chunks under the same
    /// `attachmentId` after the receiver removed the pending entry on
    /// completion — without this guard the second transfer would
    /// truncate-overwrite the existing assembled file, swapping the
    /// bytes behind a chat row the user already accepted.
    private var completedAttachmentIds: [Data: Date] = [:]

    /// Part of every on-disk directory name, so the 1:1 and the group
    /// reassembler never share a directory even for the same sender.
    private let namespace: Data

    /// Global in-flight byte budget of this instance. Production always uses
    /// `globalInFlightByteBudget`; a smaller one lets the shared golden vectors
    /// (`AttachmentGoldenVectorTests`) walk the budget boundary without writing
    /// 256 MiB to disk.
    private let inFlightByteBudget: UInt64

    init(namespace: Data = Data(), inFlightByteBudget: UInt64 = AttachmentReassembler.globalInFlightByteBudget) {
        self.namespace = namespace
        self.inFlightByteBudget = inFlightByteBudget
    }

    /// On-disk directory of one (peer, attachment id). The wire id is
    /// chosen by the sender, so the directory is namespaced by the
    /// authenticated peer: two senders (two members of one group) that
    /// reuse an id get separate directories and cannot overwrite or erase
    /// each other's file.
    private func directory(peer: Data, attachmentId: Data) throws -> URL {
        try AttachmentSandbox.inboundDirectory(forAttachmentId: attachmentId, owner: namespace + peer)
    }

    /// Map key: `peer + attachmentId` (49 bytes for a libsignal IdentityKey).
    /// Don't key on attachmentId alone: a malicious paired peer A could
    /// otherwise try to confuse a separate peer B's reassembly by
    /// sending a chunk with the same attachment id (defeated by the
    /// peer-prefix; even ignoring sealed-sender's contact gate, the
    /// reassembler tables are partitioned per peer).
    private var pending: [Data: Pending] = [:]

    /// Feed one decoded `FileChunkEnvelope` from `peer`. Returns the
    /// outcome — caller observes `.complete` to insert a chat row.
    ///
    /// `now` is injectable so the shared golden vectors can walk the 24 h
    /// boundaries; every caller outside the tests uses the default.
    @discardableResult
    func feed(envelope: FileChunkEnvelope, fromPeer peer: Data, now: Date = Date()) -> FeedResult {
        let key = peer + envelope.attachmentId

        // Reap completed-transfer memoisation older than the partial
        // TTL so the map can't grow unbounded over a long-lived session
        // (F-ATT-05). Cheap: the map is small and this only runs on an
        // inbound chunk.
        completedAttachmentIds = completedAttachmentIds.filter {
            now.timeIntervalSince($0.value) < Self.partialTTL
        }

        // **Replay defense.** If we've previously
        // completed this (peer, attachmentId), reject every subsequent
        // chunk — the sender can't legitimately re-open the same id, and
        // accepting the chunk would truncate-overwrite the existing
        // assembled file on disk that an already-inserted chat row
        // points at. Bytes "behind" a row the user already accepted
        // would silently change.
        if completedAttachmentIds[key] != nil {
            return .rejected(.duplicateChunk)
        }

        // First-chunk-of-attachment: set up the disk dir + record.
        // A chunk that opens a transfer and is then rejected must not leave the
        // transfer behind: an empty entry would hold one of the peer's
        // `perPeerPendingCap` slots for 24 h without a single stored byte
        // (found while porting this to the shared Rust core; before, only a
        // rejected chunk of an already open transfer left the state unchanged).
        var openedNow = false
        func reject(_ reason: Reason) -> FeedResult {
            if openedNow {
                pending.removeValue(forKey: key)
                if let dir = try? directory(peer: peer, attachmentId: envelope.attachmentId) {
                    try? FileManager.default.removeItem(at: dir)
                }
            }
            return .rejected(reason)
        }

        if pending[key] == nil {
            // **Per-peer in-flight cap.** Refuse to accept
            // a new attachmentId for this peer if they're already at
            // the cap. The reaper's 24h TTL will free slots; until
            // then a malicious sender can't pin unbounded disk by
            // opening millions of distinct one-chunk attachments.
            let inFlightForPeer = pending.values.filter { $0.peer == peer }.count
            if inFlightForPeer >= Self.perPeerPendingCap {
                return .rejected(.writeFailed)
            }
            let entry = Pending(
                attachmentId: envelope.attachmentId,
                peer: peer,
                totalSize: envelope.totalSize,
                chunkCount: envelope.chunkCount,
                claimedFilename: envelope.filename,
                claimedMime: envelope.mime,
                receivedIndices: [],
                firstSeenAt: now,
                expiresAt: now.addingTimeInterval(Self.partialTTL),
            )
            pending[key] = entry
            openedNow = true
            // Ensure the dir exists.
            _ = try? directory(peer: peer, attachmentId: envelope.attachmentId)
        }

        guard var entry = pending[key] else {
            return .rejected(.attachmentIdMismatch)
        }
        // Per-attachment immutables: a sender can't change their mind
        // about total_size / chunk_count / filename mid-transfer.
        // Treat any divergence as hostile and drop.
        guard
            entry.totalSize == envelope.totalSize,
            entry.chunkCount == envelope.chunkCount,
            entry.claimedFilename == envelope.filename,
            entry.claimedMime == envelope.mime
        else {
            return .rejected(.attachmentIdMismatch)
        }
        if envelope.chunkIndex >= envelope.chunkCount {
            return reject(.attachmentIdMismatch)
        }
        if entry.receivedIndices.contains(envelope.chunkIndex) {
            // Dup at the reassembler layer. libsignal's seal_receive
            // already filtered ratchet-level dup; this triggers if the
            // sender re-encrypted the same chunk (e.g. their outbox
            // retried after we processed both). Safe to drop.
            return .rejected(.duplicateChunk)
        }

        // Defensive: the codec already capped chunk size, but check
        // again — a chunk that claims to fit but actually overruns
        // total_size when summed with prior chunks should bail before
        // we write garbage to disk.
        if UInt64(envelope.chunkBytes.count) > envelope.totalSize {
            return reject(.oversizedChunk)
        }

        // **Global disk budget (PZ-L7).** The per-peer cap above bounds
        // one peer; this bounds the SUM across all peers, so a swarm of
        // distinct paired identities each just under their per-peer cap
        // can't collectively pin arbitrary disk. Checked at write time
        // (not just new-attachment admission) so an existing transfer
        // can't grow the total past budget either. Fail closed; the
        // reaper / completion / discard free the bytes.
        let inFlightBytes = pending.values.reduce(UInt64(0)) { $0 + $1.bytesWritten }
        if Self.wouldExceedDiskBudget(
            inFlight: inFlightBytes,
            incoming: UInt64(envelope.chunkBytes.count),
            budget: inFlightByteBudget,
        ) {
            return reject(.writeFailed)
        }

        // Persist this chunk to its index file.
        guard let chunkURL = chunkFileURL(
            peer: peer, attachmentId: envelope.attachmentId, index: envelope.chunkIndex
        ) else {
            return reject(.storageFailed)
        }
        // Chunks wait on disk for up to a day, so they are sealed like the
        // finished file: a copy of the container holds no readable part of
        // a half received attachment.
        do {
            try SealedFile.write(envelope.chunkBytes, to: chunkURL)
        } catch {
            return reject(.storageFailed)
        }

        entry.receivedIndices.insert(envelope.chunkIndex)
        entry.bytesWritten += UInt64(envelope.chunkBytes.count)
        pending[key] = entry

        if entry.receivedIndices.count == Int(entry.chunkCount) {
            // All chunks present — assemble.
            switch finalize(entry) {
            case .success(let completion):
                pending.removeValue(forKey: key)
                // Mark this (peer, attachmentId) as completed so a
                // subsequent re-send under the same id is rejected.
                // Reaped past `partialTTL` on a later feed; on a duress
                // wipe `AttachmentSandbox.eraseEverything()` clears the
                // on-disk files and a fresh ChatStore drops the map with
                // the rest of in-memory state.
                completedAttachmentIds[key] = now
                return .complete(completion)
            case .failure(let reason):
                // Cleanup partial state on a finalisation failure so
                // a re-send from the peer (rare, but a relay queue
                // re-drain could re-send) doesn't compound the issue.
                pending.removeValue(forKey: key)
                if let dir = try? directory(peer: entry.peer, attachmentId: entry.attachmentId) {
                    try? FileManager.default.removeItem(at: dir)
                }
                return .rejected(reason)
            }
        }
        return .progress(
            received: entry.receivedIndices.count,
            expected: Int(entry.chunkCount),
        )
    }

    /// Walk pending entries and return the attachment ids whose
    /// `expiresAt < now`. Caller is expected to call `discard(...)`
    /// on each. Pure read — no state mutation here so the caller can
    /// log / surface system messages before we wipe disk state.
    func staleEntries(now: Date) -> [(peer: Data, attachmentId: Data, claimedFilename: String)] {
        pending.values.compactMap {
            $0.expiresAt < now
                ? (peer: $0.peer, attachmentId: $0.attachmentId, claimedFilename: $0.claimedFilename)
                : nil
        }
    }

    /// True while a transfer of this (peer, attachment id) is in flight.
    func isOpen(peer: Data, attachmentId: Data) -> Bool {
        pending[peer + attachmentId] != nil
    }

    /// Drop all in-memory + on-disk state for a (peer, attachment).
    func discard(peer: Data, attachmentId: Data) {
        let key = peer + attachmentId
        pending.removeValue(forKey: key)
        if let dir = try? directory(peer: peer, attachmentId: attachmentId) {
            try? FileManager.default.removeItem(at: dir)
        }
    }

    // MARK: - Internals

    private func finalize(_ entry: Pending) -> Result<Completion, Reason> {
        let dir: URL
        do {
            dir = try directory(peer: entry.peer, attachmentId: entry.attachmentId)
        } catch {
            return .failure(.storageFailed)
        }

        // Re-sanitize the filename on the receive side: the sender's
        // claim is informational (sealed envelopes hide the filename
        // from the relay; only the sender wrote it). Re-running the
        // sanitiser here makes the receive path idempotent and defends
        // against a paired-peer threat model where the sender may
        // intentionally have skipped the sender-side sanitize.
        let safeName = FilenameSanitizer.sanitize(entry.claimedFilename)
        let tier = AttachmentTierClassifier.tier(forFilename: safeName)

        // Concatenate chunk-{i}.bin → {safeName}, byte-counted to
        // verify total_size.
        let outURL = dir.appending(path: safeName, directoryHint: .notDirectory)
        // Defense in depth on top of FilenameSanitizer: assert outURL
        // resolves inside `dir`. The sanitizer now refuses `.` / `..`
        // explicitly, but a future iOS version's URL standardization
        // could still produce surprising results — bail before we
        // create the file rather than after.
        do {
            try AttachmentSandbox.assertContained(url: outURL, in: dir)
        } catch {
            return .failure(.storageFailed)
        }
        // The pieces are opened and joined in memory (at most 64 MiB, the
        // codec's bound) and the result is sealed with one call, so no
        // plaintext file exists at any point.
        var assembled = Data()
        assembled.reserveCapacity(Int(min(entry.totalSize, UInt64(SealedFile.maxPlainBytes))))
        let key: SymmetricKey
        let root: URL
        do {
            key = try AttachmentVault.shared.key()
            root = try AttachmentSandbox.root()
        } catch {
            return .failure(.storageFailed)
        }
        for i in 0..<entry.chunkCount {
            guard let cu = chunkFileURL(peer: entry.peer, attachmentId: entry.attachmentId, index: i) else {
                return .failure(.storageFailed)
            }
            do {
                assembled.append(try SealedFile.read(url: cu, root: root, key: key))
            } catch {
                return .failure(.storageFailed)
            }
        }
        if UInt64(assembled.count) != entry.totalSize {
            // Sender lied about total_size or a chunk got truncated
            // somehow. Don't surface a corrupt file to the user.
            return .failure(.sizeMismatch)
        }
        do {
            try SealedFile.write(assembled, to: outURL, root: root, key: key)
        } catch {
            return .failure(.storageFailed)
        }

        // Wipe the per-chunk staging files now that they're all
        // concatenated. The assembled file stays.
        for i in 0..<entry.chunkCount {
            if let cu = chunkFileURL(peer: entry.peer, attachmentId: entry.attachmentId, index: i) {
                try? FileManager.default.removeItem(at: cu)
            }
        }

        return .success(Completion(
            attachmentId: entry.attachmentId,
            url: outURL,
            sanitizedFilename: safeName,
            mime: entry.claimedMime,
            totalSize: entry.totalSize,
            tier: tier,
        ))
    }

    private func chunkFileURL(peer: Data, attachmentId: Data, index: UInt32) -> URL? {
        guard let dir = try? directory(peer: peer, attachmentId: attachmentId)
        else { return nil }
        let url = dir.appending(
            path: String(format: "chunk-%05u.bin", index),
            directoryHint: .notDirectory,
        )
        // Belt-and-suspenders containment, matching `writeAssembledFile`:
        // attachmentId is validated to 16 bytes and the index is a fixed
        // `%05u`, so neither can produce `..`/separators today — but
        // assert the staging path can't escape the per-attachment dir
        // before any attacker-supplied chunk bytes are written, so a
        // future relaxation of either can't open a traversal (F-ATT-03).
        guard (try? AttachmentSandbox.assertContained(url: url, in: dir)) != nil else {
            return nil
        }
        return url
    }
}
