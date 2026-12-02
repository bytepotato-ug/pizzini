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
    }

    // MARK: Old phone

    /// Send the snapshot and wait for the new phone's confirmation. Returns once
    /// the new phone confirmed the verified, committed snapshot; the caller then
    /// wipes. Throws (and the caller must NOT wipe) on every other outcome.
    static func send(
        plan: SnapshotPlan,
        over channel: TransferSecureChannel,
        userConfirmed: () async throws -> Void,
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
        try await channel.send(.end(hash: hash))

        // 4. The new phone's answer.
        let answer = try await channel.receive()
        switch answer {
        case .confirmed(let echoed):
            guard echoed == hash else { throw TransferError.hashMismatch }
        case .rejected(let reason): throw TransferError.peerRejected(reason)
        case .abort: throw TransferError.cancelled
        default: throw TransferError.unexpectedFrame(answer.encode().first ?? 0)
        }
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
        apply: @MainActor (SnapshotChunkSource, SnapshotSummary) throws -> Void,
    ) async throws {
        do {
            try await channel.send(.ready)
            guard case .begin(let count, let total, let kindRaw) = try await channel.receive() else {
                throw TransferError.unexpectedFrame(0)
            }
            guard count >= 1, count <= maximumChunks, total >= 1, total <= SnapshotRules.maximumTotalLength,
                  UInt64(count) == (total + UInt64(BackupHeader.chunkSize) - 1) / UInt64(BackupHeader.chunkSize),
                  SnapshotKind(rawValue: kindRaw) != nil
            else { throw TransferError.malformedFrame }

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
            do {
                try await apply(spool, summary)
            } catch let error as SnapshotError {
                let reason: RejectReason
                switch error {
                case .notEmptyInstall: reason = .notEmpty
                case .newerThanApp: reason = .newerThanApp
                case .hashMismatch, .malformed, .notASnapshot: reason = .invalidStream
                default: reason = .importFailed
                }
                try? await channel.send(.rejected(reason: reason.rawValue))
                throw error
            }
            try await channel.send(.confirmed(hash: summary.hash))
        } catch {
            if !(error is SnapshotError) { try? await channel.send(.abort) }
            spool.destroy()
            throw error
        }
        spool.destroy()
    }
}
