import Foundation
import Network

/// The main device's side of linking a new device: the same encrypted
/// local-network channel and check number as a device transfer, but this device
/// stays online and keeps the identity; nothing is erased.
///
/// ```
/// new device                      main device
///   QR (key, code, service)  ---> scanned after Face ID / passcode
///   Noise handshake, both show the check number, both users confirm
///   READY         ----------------->
///                 <----------------- BEGIN(kind = linkedDevice) .. CHUNK .. END
///   verify, import, CONFIRMED ----->
///                                     publish the new device list
/// ```
/// If anything fails before CONFIRMED nothing is published: the account is
/// unchanged and the new device wipes its copy.
@MainActor
@Observable
final class LinkSendFlow {
    enum Phase: Equatable {
        case idle
        case connecting
        case checking(number: String)
        case sending(progress: Double)
        case waitingForNewDevice
        case finished
        case failed(TransferFailure)
    }

    private(set) var phase: Phase = .idle
    private var decision = Decision()
    private var task: Task<Void, Never>?
    private var channel: TransferSecureChannel?

    /// `name` is what the list of devices shows; `historyDays` the text history to copy (nil: none).
    func start(scanned payload: TransferQRPayload, name: String, historyDays: Int?) {
        guard phase == .idle || isFailed else { return }
        decision = Decision()
        phase = .connecting
        task = Task { [weak self] in
            guard let self else { return }
            await self.run(payload, name: name, historyDays: historyDays)
        }
    }

    private var isFailed: Bool { if case .failed = phase { return true } else { return false } }

    private func run(_ payload: TransferQRPayload, name: String, historyDays: Int?) async {
        var transport: NWTransferTransport?
        let store = ChatStore.shared
        do {
            let t = try await TransferNetwork.connect(serviceName: payload.serviceName)
            transport = t
            let channel = try await TransferReceiveFlow.withTimeout(20) {
                try await TransferSecureChannel.initiate(
                    over: t, responderStatic: payload.publicKey, code: payload.code, serviceName: payload.serviceName,
                )
            }
            self.channel = channel
            phase = .checking(number: channel.checkNumber)
            guard let db = SQLiteStorage.shared else { throw SnapshotError.storage("not bootstrapped") }
            guard await decision.wait() else {
                try? await channel.send(.abort)
                throw TransferError.cancelled
            }
            // Built only after both people confirmed the number.
            guard let devicePub = payload.devicePublic,
                  let provisioning = store.prepareLinking(name: name, devicePub: devicePub, historyDays: historyDays) else {
                try? await channel.send(.abort)
                throw TransferError.cancelled
            }
            let plan = try SnapshotExporter.plan(db: db.db, kind: .linkedDevice, attachmentsRoot: nil, provisioning: provisioning)
            try await TransferSession.send(
                plan: plan, over: channel,
                userConfirmed: { },
                progress: { p in Task { @MainActor in self.phase = p >= 1 ? .waitingForNewDevice : .sending(progress: p) } },
            )
            // The new device confirmed the verified, committed provisioning.
            channel.close()
            guard store.completeLinking(provisioning) else { throw TransferError.cancelled }
            phase = .finished
        } catch {
            transport?.close()
            // Not confirmed (including an unknown outcome): nothing is published.
            // A new device that did import erases itself when it cannot confirm.
            fail(TransferFailure.from(error))
        }
        task = nil
    }

    func confirmCheckNumber() { decision.decide(true) }

    func rejectCheckNumber() {
        decision.decide(false)
        fail(.numbersDiffer)
    }

    func cancel() {
        if case .finished = phase { return }
        decision.decide(false)
        task?.cancel()
        channel?.close()
        phase = .idle
    }

    private func fail(_ failure: TransferFailure) {
        channel?.close()
        if case .finished = phase { return }
        if case .failed(.numbersDiffer) = phase { return }
        phase = .failed(failure)
    }
}
