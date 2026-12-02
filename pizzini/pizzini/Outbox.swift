import Foundation

/// Sender-side outbox: every sealed SEND lands here at submit time so we
/// can retry on relay reconnect, surface ⏳ / ✓ / ✓✓ / ✗ in the UI, and
/// give up cleanly when the per-message TTL elapses without an ACK.
///
/// Persisted as JSON in a Keychain slot (`outbox`). Outbox state survives
/// crash / kill / reboot; not duress (clears with `Storage.resetEverything`).
/// SQLCipher migration is the obvious follow-up — outbox JSON in Keychain
/// hits the slot's size ceiling around the low thousands of unacked
/// entries, which is fine for a typical day but not multi-week
/// offline.
struct OutboxEntry: Codable, Sendable {
    let messageId: Data         // 16 bytes
    let recipientPeerId: Data
    let sealedCiphertext: Data
    /// The 52-byte v2 hash-chain base token minted for the original
    /// SEND. Fanout replaces its chain ID with a relay-scoped chain ID
    /// immediately before write. **F-505**: scrubbed to empty once
    /// `relayedAt != nil` — the relay has accepted the bytes, and
    /// storing the token onward only widens the post-extraction
    /// replay surface against the per-(recipient, chain_id) state.
    /// Retries that fire BEFORE `relayedAt` is set re-derive a fresh
    /// token from the chain at retry time; retries AFTER are blocked
    /// by F-501's relayedAt-aware cap.
    var token: Data
    let ttl: TimeInterval
    let sentAt: Date
    var retries: Int
    var deliveredAt: Date?      // set when ACK received → flips ✓ to ✓✓
    var failedAt: Date?         // set when TTL expires without ACK → ✗
    /// Set when the underlying NWConnection.send completion fires
    /// without error — this is the "delivered to relay" tier (✓).
    /// `deliveredAt == nil && relayedAt != nil` is the visible
    /// "single tick" state.
    var relayedAt: Date?

    // MARK: - Phase 2 chunked-attachment grouping
    /// 16-byte attachment id when this entry is a single chunk of a
    /// chunked attachment send. Nil for plain chat / ack / token-refill
    /// / read-receipt entries. Multiple OutboxEntries share the same
    /// `attachmentId`; the UI rolls up per-attachment status across
    /// chunks via `OutboxStore.attachmentStatus(forId:)`.
    var attachmentId: Data?
    /// 0-based chunk index in the attachment. Nil when `attachmentId`
    /// is nil. Encoded with `encodeIfPresent` so non-attachment entries
    /// don't grow the JSON.
    var chunkIndex: UInt32?
    /// Total chunk count for this attachment. Nil when attachmentId is
    /// nil. Captured per-entry rather than referenced from a single
    /// shared record so a future SQLCipher migration can drop the
    /// JSON-blob OutboxStore without losing the grouping math.
    var chunkCount: UInt32?

    // MARK: - Phase 7 group fan-out grouping
    /// 16-byte stable id of the LOGICAL group message this pairwise
    /// send is one leg of. A group send to N members produces N
    /// OutboxEntries (one per recipient) sharing the same
    /// `groupMessageId`; a group attachment send produces N × chunkCount
    /// entries sharing the same `groupMessageId` AND `attachmentId`.
    /// The chat-row indicator rolls up via
    /// `OutboxStore.groupMessageStatus(forId:)`. Nil for 1:1 entries
    /// and for non-chat housekeeping entries.
    var groupMessageId: Data?
    /// `Date` the recipient emitted a 0x04 readReceipt covering this
    /// pairwise send. The aggregate "group message read by all" eye-
    /// glyph fires when every entry under the same `groupMessageId`
    /// has `readAt != nil`. F-405 read-receipts-symmetry rule from 1:1
    /// applies — we only honour an incoming readReceipt if the local
    /// user's `readReceiptsEnabled` toggle is ON for that contact.
    var readAt: Date?

    // MARK: - Linked devices (docs/PROTOCOL.md 11.9)
    /// Device of `recipientPeerId` the primary envelope (`sealedCiphertext`)
    /// is for; nil is device 1 (every entry written before linked devices).
    var recipientDevice: UInt8?
    /// The same message sealed for the recipient's OTHER devices, one envelope
    /// each (own ratchet, own delivery token). Retries re-send them with the
    /// primary. Nil when the recipient has a single device.
    var companions: [OutboxCompanion]?

    private enum CodingKeys: String, CodingKey {
        case messageId, recipientPeerId, sealedCiphertext, token, ttl, sentAt
        case retries, deliveredAt, failedAt, relayedAt
        case attachmentId, chunkIndex, chunkCount
        case groupMessageId, readAt
        case recipientDevice, companions
    }

    init(
        messageId: Data,
        recipientPeerId: Data,
        sealedCiphertext: Data,
        token: Data,
        ttl: TimeInterval,
        sentAt: Date,
        retries: Int,
        deliveredAt: Date?,
        failedAt: Date?,
        relayedAt: Date?,
        attachmentId: Data? = nil,
        chunkIndex: UInt32? = nil,
        chunkCount: UInt32? = nil,
        groupMessageId: Data? = nil,
        readAt: Date? = nil,
        recipientDevice: UInt8? = nil,
        companions: [OutboxCompanion]? = nil
    ) {
        self.messageId = messageId
        self.recipientPeerId = recipientPeerId
        self.sealedCiphertext = sealedCiphertext
        self.token = token
        self.ttl = ttl
        self.sentAt = sentAt
        self.retries = retries
        self.deliveredAt = deliveredAt
        self.failedAt = failedAt
        self.relayedAt = relayedAt
        self.attachmentId = attachmentId
        self.chunkIndex = chunkIndex
        self.chunkCount = chunkCount
        self.groupMessageId = groupMessageId
        self.readAt = readAt
        self.recipientDevice = recipientDevice
        self.companions = companions
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.messageId = try c.decode(Data.self, forKey: .messageId)
        self.recipientPeerId = try c.decode(Data.self, forKey: .recipientPeerId)
        self.sealedCiphertext = try c.decode(Data.self, forKey: .sealedCiphertext)
        self.token = try c.decode(Data.self, forKey: .token)
        self.ttl = try c.decode(TimeInterval.self, forKey: .ttl)
        self.sentAt = try c.decode(Date.self, forKey: .sentAt)
        self.retries = try c.decode(Int.self, forKey: .retries)
        self.deliveredAt = try c.decodeIfPresent(Date.self, forKey: .deliveredAt)
        self.failedAt = try c.decodeIfPresent(Date.self, forKey: .failedAt)
        self.relayedAt = try c.decodeIfPresent(Date.self, forKey: .relayedAt)
        self.attachmentId = try c.decodeIfPresent(Data.self, forKey: .attachmentId)
        self.chunkIndex = try c.decodeIfPresent(UInt32.self, forKey: .chunkIndex)
        self.chunkCount = try c.decodeIfPresent(UInt32.self, forKey: .chunkCount)
        self.groupMessageId = try c.decodeIfPresent(Data.self, forKey: .groupMessageId)
        self.readAt = try c.decodeIfPresent(Date.self, forKey: .readAt)
        self.recipientDevice = try c.decodeIfPresent(UInt8.self, forKey: .recipientDevice)
        self.companions = try c.decodeIfPresent([OutboxCompanion].self, forKey: .companions)
    }
}

/// One more device's copy of an outbox message (see `OutboxEntry.companions`).
struct OutboxCompanion: Codable, Equatable, Sendable {
    let device: UInt8
    let sealedCiphertext: Data
    /// Base delivery token minted from THAT device's chain; scrubbed with the
    /// primary's once the entry is relayed (F-505).
    var token: Data

    /// Compact binary form for the `outbox.companions` column:
    /// `u8 n || n x (u8 device || u32 sealed_len || sealed || u16 token_len || token)`.
    nonisolated static func encodeList(_ list: [OutboxCompanion]?) -> Data? {
        guard let list, !list.isEmpty else { return nil }
        var d = Data([UInt8(list.count)])
        for c in list {
            d.append(c.device)
            d.append(contentsOf: withUnsafeBytes(of: UInt32(c.sealedCiphertext.count).bigEndian) { Array($0) })
            d.append(c.sealedCiphertext)
            d.append(contentsOf: withUnsafeBytes(of: UInt16(c.token.count).bigEndian) { Array($0) })
            d.append(c.token)
        }
        return d
    }

    /// Strict inverse; a malformed value decodes to nil (the entry then has no
    /// companions: the primary envelope is still sent, nothing crashes).
    nonisolated static func decodeList(_ data: Data?) -> [OutboxCompanion]? {
        guard let data, let n = data.first, n >= 1, n <= 4 else { return nil }
        let b = [UInt8](data)
        var pos = 1
        var out: [OutboxCompanion] = []
        for _ in 0..<Int(n) {
            guard pos + 5 <= b.count else { return nil }
            let device = b[pos]; pos += 1
            let sl = b[pos..<(pos + 4)].reduce(0) { ($0 << 8) | Int($1) }; pos += 4
            guard pos + sl + 2 <= b.count else { return nil }
            let sealed = Data(b[pos..<(pos + sl)]); pos += sl
            let tl = (Int(b[pos]) << 8) | Int(b[pos + 1]); pos += 2
            guard pos + tl <= b.count else { return nil }
            let token = Data(b[pos..<(pos + tl)]); pos += tl
            out.append(OutboxCompanion(device: device, sealedCiphertext: sealed, token: token))
        }
        return pos == b.count ? out : nil
    }
}

extension OutboxEntry {
    enum Status: Sendable, Equatable {
        case pending     // ⏳ — in retry queue, not yet through NWConnection
        case relayed     // ✓  — relay accepted the bytes
        case delivered   // ✓✓ — peer ACKed
        case failed      // ✗  — TTL expired without ACK
    }

    var status: Status {
        if deliveredAt != nil { return .delivered }
        if failedAt != nil { return .failed }
        if relayedAt != nil { return .relayed }
        return .pending
    }

    /// True iff the retry timer should attempt to re-send this entry.
    /// - Terminal states (`deliveredAt`/`failedAt`) → no retry.
    /// - `relayedAt != nil` (a relay has accepted the bytes) → no
    ///   retry, ever. The message is in that relay's offline queue
    ///   under its own TTL and WILL reach the recipient on their next
    ///   connect; re-sending cannot make an offline recipient online.
    ///   A retry would only mint fresh single-use delivery tokens
    ///   (chain drain), queue duplicate frames, and fire duplicate
    ///   "New message" pushes at the recipient. The entry resolves to
    ///   ✓✓ on the peer ACK or ✗ at `ttl`. This also fully closes
    ///   F-501's "drop every ACK to burn the sender's tokens" attack:
    ///   zero post-relay token burn.
    /// - `relayedAt == nil` (the send never reached a relay —
    ///   transient outage / disconnect): retry up to `maxRetries` on
    ///   the `max(30, retries*60)` baseline. Each retry re-derives a
    ///   fresh token; this is the only path that legitimately
    ///   re-sends.
    func shouldRetry(now: Date) -> Bool {
        guard deliveredAt == nil, failedAt == nil else { return false }
        // A relayed entry is never retried — see the doc comment.
        guard relayedAt == nil else { return false }
        guard retries < OutboxEntry.maxRetries else { return false }
        let elapsed = now.timeIntervalSince(sentAt)
        let baseline = max(30.0, TimeInterval(retries) * 60.0)
        return elapsed > baseline
    }

    /// A re-send of this entry just happened. `reachedRelay` is whether at least one
    /// relay took the bytes. Counts the retry and, if a relay took them, flips the entry
    /// to `relayed` for good: the first time bytes left a socket is kept, the token
    /// blobs are scrubbed (F-505), and `shouldRetry` stays false from then on.
    ///
    /// The automatic retry walk used to do only `retries += 1`, so an entry whose retry
    /// DID reach a relay stayed `pending` and was sent again up to ten times, each time
    /// with a fresh single-use token and one more queued duplicate at the recipient.
    /// The manual retry (`userRetry`) already flipped it; found while writing the
    /// shared Rust core's outbox against these rules (2026-12-02).
    mutating func recordRetry(reachedRelay: Bool, now: Date) {
        retries += 1
        guard reachedRelay else { return }
        if relayedAt == nil { relayedAt = now }
        token = Data()
        companions = companions?.map { var c = $0; c.token = Data(); return c }
    }

    /// True iff `now` is past `sentAt + ttl` and we still have no ACK.
    /// Caller stamps `failedAt` when this fires so the UI flips to ✗.
    func hasExpired(now: Date) -> Bool {
        guard deliveredAt == nil, failedAt == nil else { return false }
        return now.timeIntervalSince(sentAt) > ttl
    }

    /// Cap on retries while the relay has not yet accepted the
    /// original send (transient relay disconnect / queueing). Once a
    /// relay HAS accepted the bytes `shouldRetry` stops outright, so
    /// there is no separate post-relay cap — there are no post-relay
    /// retries.
    static let maxRetries: Int = 10

    /// How long a `pending` outbox entry sits without bytes leaving
    /// the socket before the UI marks it user-retryable. Below this
    /// the spinner is enough signal; above it the user has been
    /// staring at an hourglass long enough to suspect we're stuck,
    /// and a tappable "Retry" affordance starts being more help than
    /// noise. Matches the 60s baseline the auto-retry walker uses
    /// for its first re-broadcast attempt.
    static let userRetryThreshold: TimeInterval = 60
}

/// UI-facing rollup of every condition that drives the chat-row
/// status glyph and any inline affordance (a Retry button on a
/// stuck row, a Try Again button on an expired row, a progress
/// bar on an in-flight attachment). The six cases below are the
/// *complete* set of states any outbound row can be in — if you
/// find yourself wanting a 7th, audit whether one of these
/// already covers it before adding.
///
/// Pinned in `ChatRowStatusTests` against the canonical
/// transition table.
enum ChatRowStatus: Equatable, Sendable {
    /// Submitted to the outbox but bytes have NOT yet left the
    /// socket. `retryable == true` once the entry has been sitting
    /// past `OutboxEntry.userRetryThreshold` so the row can show
    /// a tappable "Retry" affordance rather than an indefinite
    /// hourglass.
    case pending(retryable: Bool)
    /// Bytes left the socket (relay accepted the SEND) but no
    /// peer ACK has arrived. The first observable "we are doing
    /// something" state after pending.
    case sending
    /// Peer returned at least one ACK covering this messageId.
    /// `✓` glyph.
    case delivered
    /// Peer returned a read receipt covering this messageId AND
    /// the local user honours receipts for this contact (so the
    /// eye glyph is permitted to render). `✓✓` / eye glyph.
    case read
    /// `sentAt + ttl` elapsed without a peer ACK. Terminal until
    /// the user taps "Try Again" — which re-queues the message
    /// under the current TTL clock.
    case expired
    /// Retries exhausted with no relay ever accepting the bytes
    /// (network/encrypt/persist failures). Terminal — no Try
    /// Again path because no relay was ever reached.
    case failed
}

/// Inputs to `rowStatus` — three orthogonal slices of the outbox
/// row's state, deliberately split so the pure function has no
/// hidden Date / I/O dependency.
struct ChatRowStatusInputs: Equatable, Sendable {
    /// Coarse outbox tier — derived from `OutboxEntry.status` or
    /// from the chunked-attachment rollup.
    enum Outbox: Equatable, Sendable {
        /// No bytes on the wire yet, `pendingFor` is the elapsed
        /// time since the entry was submitted to the outbox.
        case pending(pendingFor: TimeInterval, retriesExhausted: Bool)
        /// Bytes left the socket; relay accepted the SEND. No
        /// peer ACK yet.
        case relayed
        /// Peer ACK received covering this messageId.
        case delivered
        /// Underlying `OutboxEntry.failedAt` is set — encrypt or
        /// session-persist failed before the bytes could be
        /// safely broadcast.
        case failed
    }
    enum Ack: Equatable, Sendable {
        case unread
        case read
    }
    enum Ttl: Equatable, Sendable {
        case active
        case expired
    }

    var outbox: Outbox
    var ack: Ack
    var ttl: Ttl
}

/// Pure mapping from `(outboxState, ackState, ttlState)` to the
/// glyph + affordance the chat row should render. Lives next to
/// `OutboxEntry` rather than in `ChatView` so unit tests can pin
/// the table without bringing SwiftUI in.
///
/// Precedence (top wins on every conflict):
///   1. `outbox == .delivered` AND `ack == .read` → `.read`
///   2. `outbox == .delivered`                    → `.delivered`
///   3. `outbox == .failed`                       → `.failed`
///   4. `ttl == .expired`                         → `.expired`
///   5. `outbox == .relayed`                      → `.sending`
///   6. `outbox == .pending`                      → `.pending(retryable: …)`
///
/// Notes on the ordering:
///   - Delivered/read wins over expired: if the peer already
///     ACKed and we later notice the TTL passed, the message
///     LANDED. The row stays at ✓/eye, never flips to ✗.
///   - Failed wins over expired: a hard encrypt/persist failure
///     is more actionable to the user than the TTL clock running
///     out behind it.
///   - Expired wins over pending/sending: once the TTL is past,
///     the message will not be accepted by the recipient even if
///     a late ACK arrives. Surface "Try Again" rather than a
///     hopeful spinner.
func rowStatus(inputs: ChatRowStatusInputs) -> ChatRowStatus {
    if inputs.outbox == .delivered {
        return inputs.ack == .read ? .read : .delivered
    }
    if inputs.outbox == .failed {
        return .failed
    }
    if inputs.ttl == .expired {
        return .expired
    }
    if inputs.outbox == .relayed {
        return .sending
    }
    if case .pending(let pendingFor, let retriesExhausted) = inputs.outbox {
        if retriesExhausted {
            return .failed
        }
        let retryable = pendingFor >= OutboxEntry.userRetryThreshold
        return .pending(retryable: retryable)
    }
    // Unreachable — the enum is exhausted above; the explicit
    // return keeps the compiler happy without adding a default
    // branch that would swallow a future enum addition silently.
    return .pending(retryable: false)
}

/// Send progress (0.0 → 1.0) for a chunked attachment. Total of
/// zero collapses to zero — the divide-by-zero / empty-chunks-array
/// edge is the only branch the caller can't structurally rule out
/// (the UI gates on `total > 0` before showing the bar, but the
/// pure function defends in depth).
///
/// `chunksAcked` here means "chunks whose bytes left ≥1 socket"
/// — i.e. chunks at `.relayed` or further. The progress bar
/// tracks bytes-leaving-the-device, not peer ACKs, because the
/// user is staring at the UI during upload and the relay-handoff
/// tier is the latency-sensitive one (peer ACKs depend on the
/// recipient being online, which is out of the sender's hands).
func attachmentProgressPercent(chunksAcked: Int, totalChunks: Int) -> Double {
    guard totalChunks > 0 else { return 0 }
    let clampedAcked = max(0, min(chunksAcked, totalChunks))
    return Double(clampedAcked) / Double(totalChunks)
}

extension ChatRowStatusInputs {
    /// Build the inputs row from a concrete `OutboxEntry` + the
    /// current wall clock + an optional peer-read flag.
    static func from(
        entry: OutboxEntry,
        now: Date,
        peerHasRead: Bool,
    ) -> ChatRowStatusInputs {
        let outbox: Outbox
        if entry.deliveredAt != nil {
            outbox = .delivered
        } else if entry.failedAt != nil {
            outbox = .failed
        } else if entry.relayedAt != nil {
            outbox = .relayed
        } else {
            outbox = .pending(
                pendingFor: now.timeIntervalSince(entry.sentAt),
                retriesExhausted: entry.retries >= OutboxEntry.maxRetries,
            )
        }
        let ack: Ack = peerHasRead ? .read : .unread
        let ttl: Ttl = entry.hasExpired(now: now) ? .expired : .active
        return ChatRowStatusInputs(outbox: outbox, ack: ack, ttl: ttl)
    }
}

/// Codable container so we can persist the whole outbox in one
/// Keychain blob. Keyed on messageId for O(1) ACK lookups.
struct OutboxStore: Codable, Sendable {
    var entries: [Data: OutboxEntry] = [:]

    static let empty = OutboxStore()

    /// Sorted-newest-first list. Used for retry walks (oldest first
    /// would risk burning tokens on stale entries when the relay just
    /// came back, which is the opposite of what the user wants).
    var byNewest: [OutboxEntry] {
        entries.values.sorted { $0.sentAt > $1.sentAt }
    }

    /// All currently-retryable entries, oldest first so the retry path
    /// processes them in submission order.
    func retryableEntries(now: Date) -> [OutboxEntry] {
        entries.values
            .filter { $0.shouldRetry(now: now) }
            .sorted { $0.sentAt < $1.sentAt }
    }

    /// Per-attachment chunk counters used by the UI progress bar
    /// (U4). All four counts move over the lifetime of a send:
    ///   - `total`     == chunks.count on the originating SEND
    ///   - `relayed`   == chunks whose bytes left ≥1 socket
    ///   - `delivered` == chunks the peer ACKed
    ///   - `pending`   == chunks where neither has happened yet
    /// `failed` chunks count toward `total` but neither `relayed`
    /// nor `delivered` — they collapse the progress bar to red
    /// via the `.failed` branch of `rowStatus`.
    func attachmentChunkCounts(forId attachmentId: Data) -> (
        total: Int, pending: Int, relayed: Int, delivered: Int, failed: Int
    ) {
        let chunks = entries.values.filter { $0.attachmentId == attachmentId }
        var pending = 0, relayed = 0, delivered = 0, failed = 0
        for c in chunks {
            if c.deliveredAt != nil { delivered += 1 }
            else if c.failedAt != nil { failed += 1 }
            else if c.relayedAt != nil { relayed += 1 }
            else { pending += 1 }
        }
        // `chunkCount` on any chunk is authoritative for total — it
        // captures the originating SEND's planned chunk count even
        // after GC has removed some entries. Fall back to the
        // observed count when no chunk reports it (legacy entries).
        let claimed = chunks.first?.chunkCount.map { Int($0) } ?? chunks.count
        return (total: claimed, pending: pending, relayed: relayed,
                delivered: delivered, failed: failed)
    }

    /// Roll up `ChatRowStatusInputs` across every chunk of a chunked
    /// attachment. Mirrors the worst-wins precedence of
    /// `attachmentStatus(forId:)` but emits the structured inputs
    /// the UI's `rowStatus` consumes — so a single hung chunk
    /// surfaces as a retryable pending row even when its 7 siblings
    /// already relayed (S2 — per-chunk granularity).
    ///
    /// `pendingFor` returned in the rollup is the OLDEST pending
    /// chunk's wait time: a 50MB attachment with one stuck chunk
    /// should expose Retry the same instant a 1MB plain message
    /// would. Any chunk with `failedAt` set short-circuits to
    /// `.failed`. A chunk with `deliveredAt == nil` and `relayedAt
    /// != nil` rolls up as `.relayed`. All chunks delivered =>
    /// `.delivered`.
    func attachmentInputs(
        forId attachmentId: Data,
        now: Date,
        peerHasRead: Bool,
    ) -> ChatRowStatusInputs? {
        let chunks = entries.values.filter { $0.attachmentId == attachmentId }
        guard !chunks.isEmpty else { return nil }
        if chunks.contains(where: { $0.failedAt != nil }) {
            return ChatRowStatusInputs(outbox: .failed, ack: .unread, ttl: .active)
        }
        if let oldestPending = chunks
            .filter({ $0.deliveredAt == nil && $0.relayedAt == nil && $0.failedAt == nil })
            .min(by: { $0.sentAt < $1.sentAt }) {
            let pendingFor = now.timeIntervalSince(oldestPending.sentAt)
            let retriesExhausted = oldestPending.retries >= OutboxEntry.maxRetries
            let ttl: ChatRowStatusInputs.Ttl =
                oldestPending.hasExpired(now: now) ? .expired : .active
            return ChatRowStatusInputs(
                outbox: .pending(pendingFor: pendingFor, retriesExhausted: retriesExhausted),
                ack: .unread,
                ttl: ttl,
            )
        }
        if chunks.contains(where: { $0.deliveredAt == nil }) {
            // At least one chunk left the socket but no peer ACK yet.
            return ChatRowStatusInputs(outbox: .relayed, ack: .unread, ttl: .active)
        }
        let ack: ChatRowStatusInputs.Ack = peerHasRead ? .read : .unread
        return ChatRowStatusInputs(outbox: .delivered, ack: ack, ttl: .active)
    }

    /// Roll up status across every chunk that belongs to a chunked
    /// attachment. Used by the chat row to drive ⏳/✓/✓✓/✗ for the
    /// attachment as a whole rather than its individual chunks (the
    /// user just sees "the photo"; the chunk count is plumbing).
    /// Status precedence (worst-wins):
    ///   `failed` > `pending` > `relayed` > `delivered`
    /// — that matches how the user reads the row: any failure ✗ wins,
    /// otherwise the slowest tier across chunks. An attachment with
    /// no entries (already GC'd post-delivery) returns nil; the row
    /// falls back to "no status" which is fine post-completion.
    func attachmentStatus(forId attachmentId: Data) -> OutboxEntry.Status? {
        let chunks = entries.values.filter { $0.attachmentId == attachmentId }
        guard !chunks.isEmpty else { return nil }
        if chunks.contains(where: { $0.status == .failed }) { return .failed }
        if chunks.contains(where: { $0.status == .pending }) { return .pending }
        if chunks.contains(where: { $0.status == .relayed }) { return .relayed }
        return .delivered
    }

    /// Roll up status across every pairwise leg of a group fan-out.
    /// A group message to N members produces N entries (text) or
    /// N × chunkCount entries (attachment); the chat row needs ONE
    /// indicator. Same worst-wins precedence as
    /// `attachmentStatus(forId:)`: any failure ✗ wins, otherwise the
    /// slowest tier across the legs. A group message with no entries
    /// (post-GC) returns nil; the row falls back to "no status".
    func groupMessageStatus(forId groupMessageId: Data) -> OutboxEntry.Status? {
        let legs = entries.values.filter { $0.groupMessageId == groupMessageId }
        guard !legs.isEmpty else { return nil }
        if legs.contains(where: { $0.status == .failed }) { return .failed }
        if legs.contains(where: { $0.status == .pending }) { return .pending }
        if legs.contains(where: { $0.status == .relayed }) { return .relayed }
        return .delivered
    }

    /// True iff every pairwise leg of the named group message has
    /// `readAt != nil`. The eye glyph in `GroupChatBubble` lights when
    /// status == .delivered AND this returns true. Returns false (NOT
    /// nil) when no entries exist — post-GC, we don't surface a stale
    /// "all read" claim from a row whose backing receipts have aged
    /// out. F-405-style honesty: only assert "read by everyone" when
    /// we have explicit per-recipient confirmation in hand.
    func groupMessageReadByAll(forId groupMessageId: Data) -> Bool {
        let legs = entries.values.filter { $0.groupMessageId == groupMessageId }
        guard !legs.isEmpty else { return false }
        return legs.allSatisfy { $0.readAt != nil }
    }

    /// Cutoff date for a read receipt covering up to `highest`
    /// messageId. PREFERS the `.me` log row's `timestamp` over the
    /// outbox entry's `sentAt` — the log timestamp is created
    /// strictly after the outbox `sentAt` (sentAt is captured before
    /// `encryptSealed`; the log row is built post-relay-handoff), so
    /// using `sentAt` as the cutoff would silently skip the row the
    /// receipt explicitly cites (regression that showed as "eye
    /// only lights on the previous message when a new one is sent").
    /// Falls back to the outbox entry's `sentAt` only when the log
    /// row has already been GC'd. Returns `nil` when neither source
    /// has the messageId — the receipt is too late.
    static func readReceiptCutoff(
        highest: Data,
        log: [PersistedMessage],
        outbox: OutboxStore,
    ) -> Date? {
        if let row = log.last(where: { $0.side == .me && $0.messageId == highest }) {
            return row.timestamp
        }
        if let entry = outbox.entries[highest] {
            return entry.sentAt
        }
        return nil
    }
}
