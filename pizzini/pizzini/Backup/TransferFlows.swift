import CryptoKit
import Foundation
import Network
import Observation

/// Why a transfer ended without success, in terms the screen can explain.
enum TransferFailure: Equatable {
    case notFound            // old phone: the new phone's service was not found in time
    case cancelled
    case numbersDiffer
    case connectionLost
    case rejectedByNewPhone  // old phone: the new phone could not import; nothing was erased
    case notEmpty            // new phone: it already has data
    case newerThanApp
    case notOnLocalNetwork
    case other

    var message: String {
        switch self {
        case .notFound:
            String(localized: "Couldn't find the new phone. Keep both phones unlocked, close together and on the same Wi-Fi, then try again.", comment: "Error on the old phone during a device transfer: the new phone was not found on the local network")
        case .cancelled:
            String(localized: "The transfer was cancelled. Nothing was erased.", comment: "Message during a device transfer: the transfer was cancelled")
        case .numbersDiffer:
            String(localized: "The numbers did not match, so the transfer was stopped. Nothing was erased.", comment: "Message during a device transfer: the user said the check numbers on the two phones differ")
        case .connectionLost:
            String(localized: "The connection was lost before the transfer finished. Nothing was erased on the old phone. Try again.", comment: "Error during a device transfer: the connection to the other phone dropped")
        case .rejectedByNewPhone:
            String(localized: "The new phone could not take over the data. Nothing was erased on this phone.", comment: "Error on the old phone during a device transfer: the new phone reported that it could not import the data")
        case .notEmpty:
            String(localized: "Pizzini already has data on this phone. Transfer needs a fresh install.", comment: "Error on the new phone during a device transfer: the app is not empty")
        case .newerThanApp:
            String(localized: "The other phone has a newer version of Pizzini. Update this phone and try again.", comment: "Error on the new phone during a device transfer: the data comes from a newer app version")
        case .notOnLocalNetwork:
            String(localized: "The other phone is not on your local network. A transfer only works directly between two phones close to each other.", comment: "Error during a device transfer: the peer is not a local network device")
        case .other:
            String(localized: "The transfer failed. Nothing was erased on the old phone. Try again.", comment: "Generic error during a device transfer")
        }
    }

    static func from(_ error: Error) -> TransferFailure {
        if let t = error as? TransferError {
            switch t {
            case .cancelled: return .cancelled
            case .timedOut: return .notFound
            case .connectionClosed: return .connectionLost
            case .peerRejected: return .rejectedByNewPhone
            case .notOnLocalNetwork: return .notOnLocalNetwork
            default: return .other
            }
        }
        if let s = error as? SnapshotError {
            switch s {
            case .notEmptyInstall: return .notEmpty
            case .newerThanApp: return .newerThanApp
            default: return .other
            }
        }
        return .other
    }
}

/// A one-shot user decision that can be made before or after someone waits for it.
private final class Decision: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Bool?
    private var waiter: CheckedContinuation<Bool, Never>?

    func decide(_ v: Bool) {
        lock.lock()
        if value == nil { value = v }
        let w = waiter; waiter = nil
        let result = value!
        lock.unlock()
        w?.resume(returning: result)
    }

    func wait() async -> Bool {
        await withCheckedContinuation { cont in
            lock.lock()
            if let v = value { lock.unlock(); cont.resume(returning: v) } else { waiter = cont; lock.unlock() }
        }
    }
}

// MARK: - New phone

/// The new phone's side of a transfer. The Bonjour listener exists only between
/// `start()` and the end of the flow (`stop()` / completion / failure).
@MainActor
@Observable
final class TransferReceiveFlow {
    enum Phase: Equatable {
        case idle
        case waiting
        case checking(number: String)
        case receiving(progress: Double)
        case importing
        case finished
        case failed(TransferFailure)
    }

    private(set) var phase: Phase = .idle
    private(set) var qrText: String?

    private var listener: TransferNetwork.Listener?
    private var task: Task<Void, Never>?
    private var decision = Decision()
    private var channel: TransferSecureChannel?

    func start() {
        guard phase == .idle || isFailed else { return }
        decision = Decision()
        let (payload, key) = TransferQRPayload.make()
        qrText = payload.encoded()
        phase = .waiting
        do {
            let l = try TransferNetwork.Listener(serviceName: payload.serviceName) { [weak self] connection in
                Task { @MainActor in self?.accept(connection, payload: payload, key: key) }
            }
            listener = l
            l.start { [weak self] state in
                if case .failed = state { Task { @MainActor in self?.fail(.other) } }
            }
        } catch {
            fail(.other)
        }
    }

    private var isFailed: Bool { if case .failed = phase { return true } else { return false } }

    private func accept(_ connection: NWConnection, payload: TransferQRPayload, key: Curve25519.KeyAgreement.PrivateKey) {
        // One transfer at a time: while a connection is being handled, others are refused.
        guard task == nil, phase == .waiting else { connection.cancel(); return }
        task = Task { [weak self] in
            guard let self else { return }
            await self.run(connection, payload: payload, key: key)
        }
    }

    private func run(_ connection: NWConnection, payload: TransferQRPayload, key: Curve25519.KeyAgreement.PrivateKey) async {
        let transport = NWTransferTransport(connection: connection)
        do {
            try await transport.start(timeout: 20)
            let channel = try await Self.withTimeout(20) {
                try await TransferSecureChannel.respond(
                    over: transport, staticKey: key, code: payload.code, serviceName: payload.serviceName,
                )
            }
            self.channel = channel
            // Handshake done: nobody else may connect any more.
            listener?.stop(); listener = nil
            phase = .checking(number: channel.checkNumber)
            guard await decision.wait() else {
                try? await channel.send(.abort)
                throw TransferError.cancelled
            }
            let spool = try EncryptedChunkSpool()
            try await TransferSession.receive(
                over: channel, spool: spool,
                progress: { p in Task { @MainActor in self.phase = .receiving(progress: p) } },
                importing: { Task { @MainActor in self.phase = .importing } },
                apply: { source, summary in
                    guard let store = SQLiteStorage.shared else { throw SnapshotError.storage("not bootstrapped") }
                    let root = try AttachmentSandbox.root()
                    try SnapshotImporter.apply(
                        source, verified: summary, db: store.db,
                        attachmentsRoot: root, stagingParent: root.deletingLastPathComponent(),
                    )
                    ChatStore.shared.adoptImportedSnapshot(kind: .transfer)
                    BackupManager.shared.reload()
                },
            )
            channel.close()
            phase = .finished
        } catch {
            transport.close()
            if phase != .finished { fail(TransferFailure.from(error)) }
        }
        task = nil
    }

    /// "The numbers match."
    func confirmCheckNumber() { decision.decide(true) }

    /// "The numbers are different."
    func rejectCheckNumber() {
        decision.decide(false)
        fail(.numbersDiffer)
    }

    func cancel() {
        decision.decide(false)
        task?.cancel()
        channel?.close()
        stop()
        if phase != .finished { phase = .idle }
    }

    /// Stop listening and drop the connection. Safe to call repeatedly.
    func stop() {
        listener?.stop(); listener = nil
    }

    private func fail(_ failure: TransferFailure) {
        stop()
        channel?.close()
        qrText = nil
        phase = .failed(failure)
    }

    static func withTimeout<T: Sendable>(_ seconds: TimeInterval, _ body: @escaping @Sendable () async throws -> T) async throws -> T {
        try await withThrowingTaskGroup(of: T.self) { group in
            group.addTask { try await body() }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
                throw TransferError.timedOut
            }
            let first = try await group.next()!
            group.cancelAll()
            return first
        }
    }
}

// MARK: - Old phone

/// The old phone's side. It erases itself (`ChatStore.duressWipe`, the same
/// cryptographic erasure as the duress passcode) only after the new phone
/// confirmed the complete, verified snapshot.
@MainActor
@Observable
final class TransferSendFlow {
    enum Phase: Equatable {
        case idle
        case connecting
        case checking(number: String)
        case sending(progress: Double)
        case waitingForNewPhone
        case erasing
        case finished
        case failed(TransferFailure)
    }

    private(set) var phase: Phase = .idle
    private var decision = Decision()
    private var task: Task<Void, Never>?
    private var channel: TransferSecureChannel?

    func start(scanned payload: TransferQRPayload) {
        guard phase == .idle || isFailed else { return }
        decision = Decision()
        phase = .connecting
        task = Task { [weak self] in
            guard let self else { return }
            await self.run(payload)
        }
    }

    private var isFailed: Bool { if case .failed = phase { return true } else { return false } }

    private func run(_ payload: TransferQRPayload) async {
        var transport: NWTransferTransport?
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

            guard let store = SQLiteStorage.shared else { throw SnapshotError.storage("not bootstrapped") }
            let decision = self.decision
            // Read the database once the user has agreed, not before.
            guard await decision.wait() else {
                try? await channel.send(.abort)
                throw TransferError.cancelled
            }
            let root = try? AttachmentSandbox.root()
            let plan = try SnapshotExporter.plan(db: store.db, kind: .transfer, attachmentsRoot: root)
            try await TransferSession.send(
                plan: plan, over: channel,
                userConfirmed: { },
                progress: { p in Task { @MainActor in self.phase = p >= 1 ? .waitingForNewPhone : .sending(progress: p) } },
            )
            // The new phone confirmed the verified, committed snapshot. Only now.
            phase = .erasing
            channel.close()
            ChatStore.shared.duressWipe()
            BackupManager.shared.reload()
            phase = .finished
        } catch {
            transport?.close()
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
        decision.decide(false)
        task?.cancel()
        channel?.close()
        if phase != .finished && phase != .erasing { phase = .idle }
    }

    private func fail(_ failure: TransferFailure) {
        channel?.close()
        if phase == .erasing || phase == .finished { return }
        phase = .failed(failure)
    }
}
