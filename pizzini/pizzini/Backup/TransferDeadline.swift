import Foundation

/// A deadline that actually ends a connection. The transports wait on
/// continuations that a cancelled task does not wake, so a timeout built from a
/// task group would only fire once the silent peer finally sends or hangs up;
/// closing the transport is what makes a pending `receive` throw.
nonisolated enum TransferDeadline {
    /// Closes `transport` after `seconds` unless the returned task is cancelled first.
    static func watchdog(after seconds: TimeInterval, closing transport: any TransferTransport) -> Task<Void, Never> {
        Task {
            try? await Task.sleep(nanoseconds: UInt64(max(seconds, 0) * 1_000_000_000))
            if !Task.isCancelled { transport.close() }
        }
    }
}
