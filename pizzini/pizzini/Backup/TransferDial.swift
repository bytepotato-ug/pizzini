import Foundation

/// The old phone's way to the new phone: find the service, connect and finish the handshake, trying again with another
/// advertised candidate when the first one fails. The service name is the only thing a local-network peer must know,
/// so more than one result can match it (a stale record, a renamed duplicate, or someone registering the name).
nonisolated enum TransferDial {
    /// Attempts per transfer, each with its own connection and handshake.
    static let maximumAttempts = 3
    /// Pause between two attempts, so a service that is just coming up is not hammered.
    static let pause: TimeInterval = 0.5

    /// Whether a failed attempt is worth another one. Never after the user cancelled, and the check number only exists
    /// after a successful handshake, so nothing here runs once the user has seen it.
    static func isRetryable(_ error: Error) -> Bool {
        if error is CancellationError { return false }
        guard let t = error as? TransferError else { return false }
        switch t {
        case .timedOut, .connectionClosed, .handshakeFailed, .frameAuthenticationFailed, .malformedFrame,
             .unexpectedFrame, .notOnLocalNetwork:
            return true
        default:
            return false
        }
    }

    /// Run `operation` up to `maximumAttempts` times, stopping at the first success or the first error that is not retryable.
    static func retrying<T>(
        maximumAttempts: Int = TransferDial.maximumAttempts, pause: TimeInterval = TransferDial.pause,
        _ operation: (_ attempt: Int) async throws -> T,
    ) async throws -> T {
        var attempt = 1
        while true {
            do {
                return try await operation(attempt)
            } catch {
                guard attempt < maximumAttempts, isRetryable(error), !Task.isCancelled else { throw error }
                try await Task.sleep(nanoseconds: UInt64(pause * 1_000_000_000))
                attempt += 1
            }
        }
    }

    /// Connect and complete the handshake as the initiator. Returns the open transport and the secured channel.
    static func dial(
        _ payload: TransferQRPayload, connectTimeout: TimeInterval = 45, handshakeTimeout: TimeInterval = 20,
        maximumAttempts: Int = TransferDial.maximumAttempts,
    ) async throws -> (transport: NWTransferTransport, channel: TransferSecureChannel) {
        let tried = TransferNetwork.UsedCandidates()
        return try await retrying(maximumAttempts: maximumAttempts) { _ in
            let transport = try await TransferNetwork.connect(serviceName: payload.serviceName, timeout: connectTimeout, tried: tried)
            do {
                let channel = try await TransferReceiveFlow.withTimeout(handshakeTimeout) {
                    try await TransferSecureChannel.initiate(
                        over: transport, responderStatic: payload.publicKey, code: payload.code, serviceName: payload.serviceName,
                    )
                }
                return (transport, channel)
            } catch {
                transport.close()
                throw error
            }
        }
    }
}
