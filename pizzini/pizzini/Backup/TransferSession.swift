import Foundation

/// The conversation of a device transfer on top of `TransferSecureChannel`
/// (docs/PROTOCOL.md 21.3). Both halves are plain async functions with the
/// platform pieces (the user's confirmations, the import, the wipe) injected, so
/// the order of events is tested end to end against an in-memory channel.
///
/// ```
/// new phone                            old phone
///   Noise handshake                     Noise handshake
///   both show the check number; the user confirms on both
///   READY            ------------------>
///                    <------------------ BEGIN(count, length, kind)
///                    <------------------ CHUNK(i, bytes) ... in order
///                    <------------------ END(sha256 of the stream)
///   verify every chunk's position, the length and the hash,
///   write the snapshot in one transaction, commit
///   CONFIRMED(hash)  ------------------>
///                                         compare the hash, then wipe this phone
/// ```
/// If anything fails on the new phone it answers REJECTED (or just closes) and
/// the old phone keeps all its data: the wipe only ever follows CONFIRMED.
nonisolated enum TransferSession {
    static let maximumChunks: UInt32 = UInt32(SnapshotRules.maximumTotalLength / UInt64(BackupHeader.chunkSize)) + 1

    enum RejectReason: UInt8 {
        case invalidStream = 1
        case hashMismatch = 2
        case importFailed = 3
        case notEmpty = 4
        case newerThanApp = 5
        case notEnoughSpace = 6
    }

    // MARK: Old phone

    /// Send the snapshot and wait for the new phone's confirmation. Returns once
    /// the new phone confirmed the verified, committed snapshot; the caller then
    /// wipes. Throws (and the caller must NOT wipe) on every other outcome.
    ///
    /// `beforeEnd` runs right before the END frame (it gets the stream's hash), the last point at which the
    /// new phone can still not have committed. After it, every failure that is
    /// not an explicit answer of the new phone is `TransferError.outcomeUnknown`:
    /// the caller must then treat the new phone as possibly holding the identity.
    static func send(
        plan: SnapshotPlan,
        over channel: TransferSecureChannel,
        userConfirmed: () async throws -> Void,
        beforeEnd: (Data) async throws -> Void = { _ in },
        progress: @escaping (Double) -> Void,
    ) async throws {
        // 1. The new phone's user confirmed the check numbers.
        let first = try await channel.receive()
        switch first {
        case .ready: break
        case .abort: throw TransferError.cancelled
        default: throw TransferError.unexpectedFrame(first.encode().first ?? 0)
        }
        // 2. Ours did too.
        try await userConfirmed()

        // 3. The stream.
        try await channel.send(.begin(chunkCount: plan.chunkCount, totalLength: plan.totalLength, kind: plan.kind.rawValue))
        var index: UInt32 = 0
        let hash = try await plan.produce { chunk in
            try await channel.send(.chunk(index: index, data: chunk))
            index += 1
            progress(Double(index) / Double(max(plan.chunkCount, 1)))
        }
        guard index == plan.chunkCount else { throw TransferError.countMismatch }
        try await beforeEnd(hash)
        let answer: TransferFrame
        do {
            try await channel.send(.end(hash: hash))
            // 4. The new phone's answer.
            answer = try await channel.receive()
        } catch {
            // END may have arrived whole: the new phone may have committed.
            throw TransferError.outcomeUnknown
        }
        switch answer {
        case .confirmed(let echoed):
            guard echoed == hash else { throw TransferError.hashMismatch }
        case .rejected(let reason): throw TransferError.peerRejected(reason)
        case .abort: throw TransferError.cancelled
        default: throw TransferError.unexpectedFrame(answer.encode().first ?? 0)
        }
    }

    // MARK: Late confirmation

    /// Old phone, after `outcomeUnknown`: a fresh connection (a new handshake with
    /// the same QR material) over which the new phone can still say CONFIRMED.
    /// Sends `.confirmed(expected)` as the question "did you commit this
    /// snapshot?"; the new phone answers with the same frame only if the hash
    /// is the one it committed. Returns normally only on that answer.
    static func askForLateConfirmation(over channel: TransferSecureChannel, expectedHash: Data) async throws {
        try await channel.send(.confirmed(hash: expectedHash))
        switch try await channel.receive() {
        case .confirmed(let echoed) where echoed == expectedHash: return
        case .confirmed: throw TransferError.hashMismatch
        case .rejected(let reason): throw TransferError.peerRejected(reason)
        case .abort: throw TransferError.cancelled
        default: throw TransferError.unexpectedFrame(0)
        }
    }

    /// New phone, committed but unconfirmed: answer the old phone's question on a
    /// fresh connection. Only a question carrying the hash of the committed
    /// snapshot is answered; anything else just ends the connection.
    static func answerLateConfirmation(over channel: TransferSecureChannel, committedHash: Data) async throws {
        guard case .confirmed(let asked) = try await channel.receive(), asked == committedHash else {
            throw TransferError.hashMismatch
        }
        try await channel.send(.confirmed(hash: committedHash))
    }

    // MARK: New phone

    /// Receive, verify and import. `apply` runs the import (verified summary in,
    /// everything committed or nothing); it is only called after every chunk and
    /// the total hash checked out. The confirmation is sent after `apply` returned.
    static func receive(
        over channel: TransferSecureChannel,
        spool: EncryptedChunkSpool,
        progress: @escaping (Double) -> Void,
        importing: @escaping () -> Void,
        availableSpace: () -> UInt64? = { SnapshotImporter.volumeAvailableBytes(at: FileManager.default.temporaryDirectory) },
        expectedKind: SnapshotKind? = nil,
        apply: @MainActor (SnapshotChunkSource, SnapshotSummary) throws -> Void,
    ) async throws {
        var committed = false
        do {
            try await channel.send(.ready)
            guard case .begin(let count, let total, let kindRaw) = try await channel.receive() else {
                throw TransferError.unexpectedFrame(0)
            }
            guard count >= 1, count <= maximumChunks, total >= 1, total <= SnapshotRules.maximumTotalLength,
                  UInt64(count) == (total + UInt64(BackupHeader.chunkSize) - 1) / UInt64(BackupHeader.chunkSize),
                  let announcedKind = SnapshotKind(rawValue: kindRaw), expectedKind == nil || announcedKind == expectedKind
            else { throw TransferError.malformedFrame }
            // Refuse before the first byte is stored if the phone cannot hold it.
            if let free = availableSpace(), free < SnapshotImporter.requiredSpace(forSnapshotOf: total) {
                try? await channel.send(.rejected(reason: RejectReason.notEnoughSpace.rawValue))
                throw SnapshotError.notEnoughSpace
            }

            var expected: UInt32 = 0
            var received: UInt64 = 0
            while expected < count {
                let frame = try await channel.receive()
                guard case .chunk(let index, let data) = frame else {
                    if case .abort = frame { throw TransferError.cancelled }
                    throw TransferError.unexpectedFrame(frame.encode().first ?? 0)
                }
                guard index == expected else { throw TransferError.chunkOutOfOrder }
                let isLast = index == count - 1
                guard data.count == BackupHeader.chunkSize || isLast else { throw TransferError.malformedFrame }
                try spool.append(data)
                received += UInt64(data.count)
                expected += 1
                progress(Double(expected) / Double(count))
            }
            guard received == total else { throw TransferError.countMismatch }
            guard case .end(let announced) = try await channel.receive() else { throw TransferError.unexpectedFrame(0) }

            importing()
            let summary: SnapshotSummary
            do { summary = try SnapshotImporter.verify(spool) } catch { throw TransferError.hashMismatch }
            guard summary.hash == announced, summary.totalLength == total, summary.chunkCount == Int(count) else {
                throw TransferError.hashMismatch
            }
            // The kind in BEGIN decided how the stream was accepted; the signed stream header must say the same, or the import
            // would treat a link as a move (or the other way round).
            guard summary.kind == announcedKind else { throw TransferError.malformedFrame }
            do {
                try await apply(spool, summary)
            } catch let error as SnapshotError {
                let reason: RejectReason
                switch error {
                case .notEmptyInstall: reason = .notEmpty
                case .newerThanApp: reason = .newerThanApp
                case .notEnoughSpace: reason = .notEnoughSpace
                case .hashMismatch, .malformed, .notASnapshot: reason = .invalidStream
                default: reason = .importFailed
                }
                try? await channel.send(.rejected(reason: reason.rawValue))
                throw error
            }
            committed = true
            do {
                try await channel.send(.confirmed(hash: summary.hash))
            } catch {
                // Committed, but the old phone was not told. Not a failure the
                // caller may retry: the identity is on this phone now.
                spool.destroy()
                throw TransferError.confirmationNotSent
            }
        } catch {
            if !committed, !(error is SnapshotError) { try? await channel.send(.abort) }
            spool.destroy()
            throw error
        }
        spool.destroy()
    }
}
