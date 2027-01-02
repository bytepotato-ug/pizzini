import Foundation
import PizziniCryptoCore

/// Session replacement guard, host side (docs/PROTOCOL.md 11.8, "Session replacement").
///
/// The rule itself lives in the crypto core (`SessionReplacement.decide`, applied by `Session.decryptSealed` to every
/// PreKey message): a PreKey message that would replace a session the peer has acknowledged is refused unless we served
/// the bundle it uses, the user accepted it, or there is no acknowledged session. A refused frame is neither decrypted
/// nor lost: this file is what the app does with it. Keep it, tell the user once in a while, replay it after the user
/// accepted. `client-core/src/replacement.rs` is the port; the vectors in
/// `client-core/tests/vectors/client_replacement.json` pin both.
nonisolated enum SessionReplacementPolicy {
    /// At most one "new secure session" row per contact device in this interval, so a peer cannot flood the chat.
    static let noticeInterval: TimeInterval = 10 * 60
    /// Held frames are kept this long (the user may need a while to compare the safety number).
    static let holdLifetime: TimeInterval = 24 * 60 * 60
    /// Frames kept per contact device; a peer retransmits, the newest ones matter.
    static let perDeviceCapacity = 8
    /// Frames kept in total.
    static let capacity = 32

    /// `lastNotice` is when the previous row for this contact device was shown.
    static func mayShowNotice(lastNotice: Date?, now: Date) -> Bool {
        guard let last = lastNotice else { return true }
        return now.timeIntervalSince(last) >= noticeInterval
    }

    /// The system row shown when a new session is held.
    static func heldRowText() -> String {
        String(
            localized: "This contact started a new secure session. Their new messages are on hold and your current session stays in place. Check the safety number with them, then accept or ignore the new session.",
            comment: "System line shown in a one-to-one chat when the contact's app started a new secure session that this app did not ask for and is holding back. It tells the user that new messages from the contact wait, that the old session still works, and what to do next"
        )
    }

    static func acceptedRowText() -> String {
        String(
            localized: "You accepted the new secure session with this contact.",
            comment: "System line shown in a one-to-one chat after the user accepted a new secure session that had been on hold"
        )
    }

    static func ignoredRowText() -> String {
        String(
            localized: "You ignored the new secure session. The current session stays in place.",
            comment: "System line shown in a one-to-one chat after the user chose to ignore a new secure session that had been on hold"
        )
    }
}

/// Frames the guard refused, per contact device, in memory only. A peer whose session is not acknowledged keeps
/// resending, so a frame lost with the process comes again; the notice is rate limited so the repeat does not nag.
nonisolated struct HeldSessionReplacements {
    struct Frame {
        let sealed: Data
        let isAckFrame: Bool
        let chainSeed: Bool
        let heldSince: Date
        let client: RelayClient?
    }

    private struct Entry {
        let identity: Data
        let device: UInt8
        let frame: Frame
    }

    private var entries: [Entry] = []
    private var notices: [(identity: Data, device: UInt8, at: Date)] = []

    private mutating func prune(now: Date) {
        entries.removeAll { now.timeIntervalSince($0.frame.heldSince) >= SessionReplacementPolicy.holdLifetime }
        notices.removeAll { now.timeIntervalSince($0.at) >= SessionReplacementPolicy.holdLifetime }
    }

    /// Keep a refused frame (one copy of each). Returns true when the user should be told now.
    mutating func hold(identity: Data, device: UInt8, frame: Frame, now: Date) -> Bool {
        prune(now: now)
        if !entries.contains(where: { $0.identity == identity && $0.device == device && $0.frame.sealed == frame.sealed }) {
            let mine = entries.indices.filter { entries[$0].identity == identity && entries[$0].device == device }
            if mine.count >= SessionReplacementPolicy.perDeviceCapacity, let oldest = mine.first {
                entries.remove(at: oldest)
            }
            if entries.count >= SessionReplacementPolicy.capacity {
                entries.removeFirst()
            }
            entries.append(Entry(identity: identity, device: device, frame: frame))
        }
        let last = notices.first { $0.identity == identity && $0.device == device }?.at
        guard SessionReplacementPolicy.mayShowNotice(lastNotice: last, now: now) else { return false }
        notices.removeAll { $0.identity == identity && $0.device == device }
        notices.append((identity, device, now))
        return true
    }

    /// The held frames of one contact device, oldest first. They stay held.
    mutating func frames(identity: Data, device: UInt8, now: Date) -> [Frame] {
        prune(now: now)
        return entries.filter { $0.identity == identity && $0.device == device }.map(\.frame)
    }

    /// Strike the frames that were processed.
    mutating func remove(identity: Data, device: UInt8, sealed: Set<Data>) {
        entries.removeAll { $0.identity == identity && $0.device == device && sealed.contains($0.frame.sealed) }
    }

    /// Contact devices with at least one held frame, oldest first.
    mutating func devices(now: Date) -> [(identity: Data, device: UInt8)] {
        prune(now: now)
        var out: [(identity: Data, device: UInt8)] = []
        for e in entries where !out.contains(where: { $0.identity == e.identity && $0.device == e.device }) {
            out.append((e.identity, e.device))
        }
        return out
    }

    /// The persisted form kept in the core's snapshot (`Session.setHeldReplacements`), the same bytes as
    /// `HeldReplacements::encode` in the Rust client core: `u8 1 || u32 n || n x (u16 id_len || id || u8 device ||
    /// u8 flags(bit 0 chain seed) || u64 held_since_ms || u32 len || sealed)`. A frame over `maxPersistedFrame` stays in
    /// memory only, and the blob stops at `maxPersistedBlob`. The rate limit of the notices is not persisted.
    static let maxPersistedFrame = 32 * 1024
    static let maxPersistedBlob = 500 * 1024

    func encode() -> Data {
        var body = Data()
        var n: UInt32 = 0
        func be<T: FixedWidthInteger>(_ v: T) -> Data { withUnsafeBytes(of: v.bigEndian) { Data($0) } }
        for e in entries {
            let f = e.frame
            if f.sealed.count > Self.maxPersistedFrame || body.count + f.sealed.count + e.identity.count + 32 > Self.maxPersistedBlob { continue }
            body.append(be(UInt16(e.identity.count)))
            body.append(e.identity)
            body.append(e.device)
            body.append(f.chainSeed ? 1 : 0)
            body.append(be(UInt64(max(0, (f.heldSince.timeIntervalSince1970 * 1000).rounded()))))
            body.append(be(UInt32(f.sealed.count)))
            body.append(f.sealed)
            n += 1
        }
        guard n > 0 else { return Data() }
        return Data([1]) + be(n) + body
    }

    /// Inverse of `encode`; anything malformed gives an empty buffer.
    init(decoding bytes: Data) {
        guard !bytes.isEmpty else { return }
        let b = [UInt8](bytes)
        var pos = 0
        func take(_ n: Int) -> ArraySlice<UInt8>? {
            guard n >= 0, pos + n <= b.count else { return nil }
            defer { pos += n }
            return b[pos..<(pos + n)]
        }
        func num(_ n: Int) -> Int? { take(n).map { $0.reduce(0) { ($0 << 8) | Int($1) } } }
        var out: [Entry] = []
        guard take(1)?.first == 1, let count = num(4) else { return }
        for _ in 0..<min(count, SessionReplacementPolicy.capacity) {
            guard let idLen = num(2), let id = take(idLen), let device = take(1)?.first, let flags = take(1)?.first,
                  let at = take(8).map({ $0.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) } }),
                  let len = num(4), let sealed = take(len) else { return }
            out.append(Entry(
                identity: Data(id), device: device,
                frame: Frame(sealed: Data(sealed), isAckFrame: false, chainSeed: flags & 1 == 1,
                             heldSince: Date(timeIntervalSince1970: TimeInterval(at) / 1000), client: nil)
            ))
        }
        entries = out
    }

    init() {}

    func hasHeld(for identity: Data) -> Bool {
        entries.contains { $0.identity == identity }
    }

    /// Take the frames of one device, oldest first (accepted: replay them; ignored: drop them).
    mutating func take(identity: Data, device: UInt8, now: Date) -> [Frame] {
        prune(now: now)
        let taken = entries.filter { $0.identity == identity && $0.device == device }.map(\.frame)
        entries.removeAll { $0.identity == identity && $0.device == device }
        notices.removeAll { $0.identity == identity && $0.device == device }
        return taken
    }

    /// Forget everything about a contact (deleted or blocked).
    mutating func forget(identity: Data) {
        entries.removeAll { $0.identity == identity }
        notices.removeAll { $0.identity == identity }
    }
}
