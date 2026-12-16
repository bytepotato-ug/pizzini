import CryptoKit
import Foundation
import Network
import Observation
import PizziniCryptoCore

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
    case notEnoughSpace
    case tooManyAttempts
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
        case .notEnoughSpace:
            String(localized: "This phone does not have enough free storage for your Pizzini data. Free up space and try again.", comment: "Error on the new phone during a device transfer: not enough free storage")
        case .tooManyAttempts:
            String(localized: "Several connection attempts to this phone failed. Someone on your network may be interfering. Move to a place you trust and start again.", comment: "Error on the new phone during a device transfer after too many failed connection attempts")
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
            case .notEnoughSpace: return .notEnoughSpace
            case .tooManyAttempts: return .tooManyAttempts
            default: return .other
            }
        }
        if let s = error as? SnapshotError {
            switch s {
            case .notEmptyInstall: return .notEmpty
            case .newerThanApp: return .newerThanApp
            case .notEnoughSpace: return .notEnoughSpace
            default: return .other
            }
        }
        return .other
    }
}

/// A one-shot user decision that can be made before or after someone waits for it.
final class Decision: @unchecked Sendable {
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

/// Counts failed connection attempts on the new phone's listener. A failed
/// handshake drops only that connection. A source (`TransferSource`) that failed
/// `sourceLimit` times is shut out for the rest of the transfer: its further
/// connections are closed unanswered. After `limit` failures of all sources
/// together the listener stops and the user is told someone may be interfering.
nonisolated struct FailedAttemptCounter: Equatable {
    static let defaultLimit = 30
    static let defaultSourceLimit = 3
    let limit: Int
    let sourceLimit: Int
    private(set) var failures = 0
    private var perSource: [String: Int] = [:]

    init(limit: Int = FailedAttemptCounter.defaultLimit, sourceLimit: Int = FailedAttemptCounter.defaultSourceLimit) {
        self.limit = limit
        self.sourceLimit = sourceLimit
    }

    /// Record a failure of `source` (nil: the platform cannot tell, it counts only toward the total); true when the total
    /// limit is reached and the listener must stop.
    mutating func recordFailure(source: String? = nil) -> Bool {
        failures += 1
        if let source { perSource[source, default: 0] += 1 }
        return failures >= limit
    }

    /// True when `source` used up its failures.
    func isBlocked(source: String?) -> Bool {
        guard let source, let n = perSource[source] else { return false }
        return n >= sourceLimit
    }
}

/// What the old phone needs to ask the new phone once more, after a relaunch:
/// the QR material of the transfer and the hash of the snapshot it sent. The
/// code is the transfer's pre-shared key and only works against a listener the
/// new phone keeps for 10 minutes, so it is kept ONLY in the Keychain
/// (`ThisDeviceOnly`, unlocked phone only on iOS), expires after those 10 minutes, and is erased when the
/// outcome is settled and by the wipe.
nonisolated enum TransferResumeStore {
    static let account = "transfer-resume"
    static let lifetime: TimeInterval = 10 * 60

    struct Material: Equatable {
        var payload: TransferQRPayload
        var snapshotHash: Data
        var expiresAt: Date
    }

    static func encode(_ m: Material) -> Data {
        var d = Data([1])
        d.appendBE(UInt64(m.expiresAt.timeIntervalSince1970))
        d.append(m.snapshotHash)
        d.append(m.payload.publicKey)
        d.append(m.payload.code)
        d.append(Data(m.payload.serviceName.utf8))
        return d
    }

    static func decode(_ d: Data, now: Date = Date()) -> Material? {
        guard d.count > 1 + 8 + 96, d[d.startIndex] == 1 else { return nil }
        var r = ByteReader(d.dropFirst())
        guard let exp = try? r.u64(), let hash = try? r.take(32), let pub = try? r.take(32), let code = try? r.take(32),
              let name = String(data: (try? r.take(r.remaining)) ?? Data(), encoding: .utf8) else { return nil }
        let expiresAt = Date(timeIntervalSince1970: Double(exp))
        guard expiresAt > now else { return nil }
        return Material(payload: TransferQRPayload(publicKey: pub, code: code, serviceName: name), snapshotHash: hash, expiresAt: expiresAt)
    }

    @discardableResult
    static func save(payload: TransferQRPayload, snapshotHash: Data, now: Date = Date()) -> Bool {
        Keychain.write(encode(Material(payload: payload, snapshotHash: snapshotHash, expiresAt: now.addingTimeInterval(lifetime))), account: account, accessibility: .foregroundOnly)
    }

    static func load(now: Date = Date()) -> Material? {
        guard let d = Keychain.lookup(account: account).data else { return nil }
        guard let m = decode(d, now: now) else { erase(); return nil }
        return m
    }

    @discardableResult
    static func erase() -> Bool { Keychain.delete(account: account) }
}

// MARK: - New phone

/// The new phone's side of a transfer. The Bonjour listener exists only between
/// `start()` and the end of the flow (`stop()` / completion / failure), plus a
/// short window after a commit whose confirmation could not be sent.
///
/// While the flow runs the phone stays OFF the relays (`ChatStore.holdRelays(.transferIn)`).
/// It connects, under the imported identity, only after CONFIRMED was sent, or
/// after the user said the old phone is erased.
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
        /// The snapshot is committed and this phone holds the identity, but the
        /// old phone was not told. It must be erased; this phone stays offline.
        case committedUnconfirmed
        case failed(TransferFailure)
    }

    /// How long the new phone keeps listening for the old phone's late
    /// confirmation check after a commit it could not confirm.
    static let lateConfirmationWindow: TimeInterval = 10 * 60
    nonisolated static let handshakeTimeout: TimeInterval = 10
    /// A shown QR code is worth this long: a photo of it is useless afterwards. Renewed (new key, code and service name) while
    /// the phone waits; never after a commit, where the old material answers the late question.
    nonisolated static let qrLifetime: TimeInterval = 300
    /// The real old phone sends its first handshake message right after connecting; a peer that stays silent only holds a place.
    nonisolated static let firstByteTimeout: TimeInterval = 3
    /// Handshakes that may run at once. The first to succeed wins, the others are closed.
    nonisolated static let maximumHandshakes = 3

    /// The outside world of the flow, replaceable in tests (clock, listener, relay hold).
    struct Environment {
        var now: () -> Date = { Date() }
        var qrLifetime = TransferReceiveFlow.qrLifetime
        var handshakeTimeout = TransferReceiveFlow.handshakeTimeout
        var firstByteTimeout = TransferReceiveFlow.firstByteTimeout
        var lateWindow = TransferReceiveFlow.lateConfirmationWindow
        var maximumHandshakes = TransferReceiveFlow.maximumHandshakes
        var makeListener: (String, @escaping @Sendable (NWConnection) -> Void) throws -> any TransferNetwork.Listening = { name, onConnection in
            try TransferNetwork.Listener(serviceName: name, onConnection: onConnection)
        }
        var holdRelays: () -> Void = { ChatStore.shared.holdRelays(.transferIn) }
        var releaseRelays: () -> Void = { ChatStore.shared.releaseRelays(.transferIn) }
    }

    private(set) var phase: Phase = .idle
    private(set) var qrText: String?
    /// `.transfer` (this phone replaces the old one) or `.linkedDevice` (this
    /// phone becomes one more device of the account, the primary stays).
    var kind: SnapshotKind = .transfer

    @ObservationIgnored private let env: Environment
    private var listener: (any TransferNetwork.Listening)?
    /// Handshakes that run now, with the id each got on arrival.
    private var inFlight: [(id: Int, transport: any TransferTransport)] = []
    /// How many handshakes run right now.
    var handshakesRunning: Int { inFlight.count }
    private var nextConnection = 0
    private var connectionTasks: [Int: Task<Void, Never>] = [:]
    private var decision = Decision()
    private var channel: TransferSecureChannel?
    private(set) var attempts = FailedAttemptCounter()
    private var material: (payload: TransferQRPayload, key: Curve25519.KeyAgreement.PrivateKey)?
    private var qrIssuedAt: Date?
    private var qrTimer: Task<Void, Never>?
    private var committedHash: Data?
    private var lateWindowTask: Task<Void, Never>?
    /// A late question is being answered (only one may settle the outcome).
    private var lateAnswering = false

    init(environment: Environment = Environment()) { env = environment }

    func start() {
        guard phase == .idle || isFailed else { return }
        decision = Decision()
        attempts = FailedAttemptCounter()
        committedHash = nil
        lateAnswering = false
        material = nil
        // The fresh install's own throw-away identity must not stay online
        // while the imported one is about to replace it.
        env.holdRelays()
        makeMaterial()
        phase = .waiting
        startListener()
        if phase == .waiting { scheduleQRTimer(after: env.qrLifetime) }
    }

    /// Fresh QR material: new key, code and service name.
    private func makeMaterial() {
        var (payload, key) = TransferQRPayload.make()
        // A phone that is about to be linked shows its own device key in the QR
        // code; the main device lists exactly that key for it.
        if kind == .linkedDevice { payload.devicePublic = material?.payload.devicePublic ?? (try? ChatStore.shared.session?.devicePublic()) }
        material = (payload, key)
        qrText = payload.encoded()
        qrIssuedAt = env.now()
    }

    private func startListener() {
        guard let material else { return }
        do {
            let l = try env.makeListener(material.payload.serviceName) { [weak self] connection in
                Task { @MainActor in self?.accept(connection) }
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

    // MARK: QR lifetime

    private func scheduleQRTimer(after delay: TimeInterval) {
        qrTimer?.cancel()
        qrTimer = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(max(delay, 0) * 1_000_000_000))
            guard !Task.isCancelled else { return }
            self?.qrTimerFired()
        }
    }

    private func qrTimerFired() {
        guard phase == .waiting, let issued = qrIssuedAt else { return }
        let remaining = env.qrLifetime - env.now().timeIntervalSince(issued)
        if remaining > 0 { scheduleQRTimer(after: remaining) } else { renewQRIfDue() }
    }

    /// Replace the QR material once the shown code is older than its lifetime. Only while the phone waits (after a commit the old
    /// material answers the late question; with a peer already found there is nothing to renew) and only while no handshake runs:
    /// a handshake that is under way is not cut off, the renewal follows when the last one ends.
    func renewQRIfDue() {
        guard phase == .waiting, inFlight.isEmpty, let issued = qrIssuedAt,
              env.now().timeIntervalSince(issued) >= env.qrLifetime else { return }
        listener?.stop(); listener = nil
        makeMaterial()
        startListener()
        if phase == .waiting { scheduleQRTimer(after: env.qrLifetime) }
    }

    // MARK: Connections

    private func accept(_ connection: NWConnection) {
        admit(NWTransferTransport(connection: connection))
    }

    /// A connection arrived on the listener. Up to `maximumHandshakes` handshakes run at once; the first one that succeeds wins
    /// and the others are closed. A source that failed too often, and every connection beyond the free places, is closed
    /// unanswered.
    func admit(_ transport: any TransferTransport) {
        let open = phase == .waiting || phase == .committedUnconfirmed
        guard open, !attempts.isBlocked(source: transport.sourceLabel), inFlight.count < env.maximumHandshakes else {
            transport.close()
            return
        }
        nextConnection += 1
        let id = nextConnection
        inFlight.append((id, transport))
        let late = phase == .committedUnconfirmed
        connectionTasks[id] = Task { [weak self] in
            if late { await self?.runLate(transport, id: id) } else { await self?.run(transport, id: id) }
            self?.connectionTasks[id] = nil
        }
    }

    /// Hang up every connection that is still shaking hands.
    private func closeHandshakes() {
        let open = inFlight
        inFlight = []
        for (_, t) in open { t.close() }
    }

    /// Handshake with a hard timeout (the transport is closed when it runs out, so a silent peer cannot hold the place) and a
    /// shorter one for the first bytes. A failure here is one bad connection, not the end of the transfer: only that connection
    /// is dropped.
    private func handshake(_ transport: any TransferTransport) async -> TransferSecureChannel? {
        guard let material else { return nil }
        let overall = TransferDeadline.watchdog(after: env.handshakeTimeout, closing: transport)
        defer { overall.cancel() }
        do {
            try await transport.prepare(timeout: env.handshakeTimeout)
            return try await TransferSecureChannel.respond(
                over: transport, staticKey: material.key, code: material.payload.code, serviceName: material.payload.serviceName,
                firstByteTimeout: env.firstByteTimeout,
            )
        } catch {
            transport.close()
            return nil
        }
    }

    /// A handshake that did not succeed: count it against its source and the total, keep listening, but stop after too many.
    private func handshakeFailed(id: Int, source: String?) {
        inFlight.removeAll { $0.id == id }
        // Connections closed because another one won, or because the flow ended, are not an attack.
        guard phase == .waiting || phase == .committedUnconfirmed else { return }
        if attempts.recordFailure(source: source) {
            // After a commit this phone holds the identity and must keep telling the user so: too many attempts only closes the
            // window for the late question, it never turns the screen into a failure.
            if phase == .committedUnconfirmed { stop() } else { fail(.tooManyAttempts) }
        } else {
            renewQRIfDue()
        }
    }

    private func run(_ transport: any TransferTransport, id: Int) async {
        guard let channel = await handshake(transport) else { handshakeFailed(id: id, source: transport.sourceLabel); return }
        // The first handshake to get here wins. Checking and setting the phase happen without a suspension point in between, so two
        // that finish together cannot both win.
        inFlight.removeAll { $0.id == id }
        guard phase == .waiting else { channel.close(); return }
        self.channel = channel
        phase = .checking(number: channel.checkNumber)
        // Handshake done: nobody else may connect any more.
        closeHandshakes()
        listener?.stop(); listener = nil
        qrTimer?.cancel(); qrTimer = nil
        do {
            guard await decision.wait() else {
                try? await channel.send(.abort)
                throw TransferError.cancelled
            }
            let spool = try EncryptedChunkSpool()
            try await TransferSession.receive(
                over: channel, spool: spool,
                progress: { p in Task { @MainActor in self.phase = .receiving(progress: p) } },
                importing: { Task { @MainActor in self.phase = .importing } },
                expectedKind: kind,
                apply: { source, summary in
                    guard let store = SQLiteStorage.shared else { throw SnapshotError.storage("not bootstrapped") }
                    let root = try AttachmentSandbox.root()
                    // The doubt marker goes in BEFORE the import writes anything and comes out again when the import rolled
                    // back, so a process that dies in between restarts held off the relays instead of online with an
                    // identity the old phone may be erasing.
                    try TransferCommit.run(
                        kind: self.kind,
                        mark: { ChatStore.shared.markTransferInDoubt(.newPhone) },
                        unmark: { ChatStore.shared.clearTransferInDoubtMarker() },
                        importSnapshot: {
                            try SnapshotImporter.apply(
                                source, verified: summary, db: store.db,
                                attachmentsRoot: root, stagingParent: root.deletingLastPathComponent(),
                            )
                        },
                    )
                    // Committed. From here this phone holds the identity and stays off the relays.
                    self.committedHash = summary.hash
                    ChatStore.shared.adoptImportedSnapshot(kind: self.kind)
                    BackupManager.shared.reload()
                },
            )
            // CONFIRMED was sent: the old phone is erasing itself. Only now go online.
            channel.close()
            ChatStore.shared.releaseRelays(.inDoubt, reconnect: false)
            env.releaseRelays()
            phase = .finished
        } catch TransferError.confirmationNotSent {
            channel.close()
            if kind == .linkedDevice { abandonUnconfirmedLink() } else { enterCommittedUnconfirmed() }
        } catch {
            channel.close()
            if committedHash != nil {
                // The import committed and something after it threw: the same state.
                if kind == .linkedDevice { abandonUnconfirmedLink() } else { enterCommittedUnconfirmed() }
            } else {
                fail(TransferFailure.from(error))
            }
        }
    }

    /// Linking only: the data was imported but the main device was not told, so
    /// it will not publish this device. This device never went online; it erases
    /// its copy and the user starts again.
    private func abandonUnconfirmedLink() {
        stop()
        committedHash = nil
        ChatStore.shared.duressWipe()
        BackupManager.shared.reload()
        qrText = nil
        phase = .failed(.connectionLost)
        env.releaseRelays()
    }

    // MARK: Committed, old phone not told

    func enterCommittedUnconfirmed() {
        stop()
        qrText = nil
        phase = .committedUnconfirmed
        attempts = FailedAttemptCounter()
        lateAnswering = false
        // Offer the old phone a way to learn the outcome: the same service, the
        // same keys, for a short window.
        startListener()
        lateWindowTask?.cancel()
        let window = env.lateWindow
        lateWindowTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(window * 1_000_000_000))
            guard !Task.isCancelled else { return }
            self?.stop()
        }
    }

    /// A connection while committed-unconfirmed: answer the old phone's question.
    private func runLate(_ transport: any TransferTransport, id: Int) async {
        let hash = committedHash
        let channel = await handshake(transport)
        guard let channel, let hash else {
            channel?.close()
            handshakeFailed(id: id, source: transport.sourceLabel)
            return
        }
        // One question settles the outcome; a second old phone that got through meanwhile is sent away.
        inFlight.removeAll { $0.id == id }
        guard phase == .committedUnconfirmed, !lateAnswering else { channel.close(); return }
        lateAnswering = true
        do {
            try await TransferSession.answerLateConfirmation(over: channel, committedHash: hash)
            channel.close()
            // The old phone heard it: it erases itself. Go online.
            stop()
            lateWindowTask?.cancel()
            ChatStore.shared.releaseRelays(.inDoubt, reconnect: false)
            env.releaseRelays()
            phase = .finished
        } catch {
            channel.close()
            lateAnswering = false
            if attempts.recordFailure(source: transport.sourceLabel) { stop() }
        }
    }

    /// "I erased the old phone." The user took the other copy of the identity
    /// out of play; this phone goes online.
    func oldPhoneIsErased() {
        stop()
        lateWindowTask?.cancel()
        ChatStore.shared.releaseRelays(.inDoubt, reconnect: false)
        env.releaseRelays()
        phase = .finished
    }

    /// "Start over": erase the copy on this phone (it was never online) and
    /// return to a fresh install.
    func eraseThisPhone() {
        stop()
        lateWindowTask?.cancel()
        ChatStore.shared.duressWipe()
        BackupManager.shared.reload()
        phase = .idle
    }

    /// "The numbers match."
    func confirmCheckNumber() { decision.decide(true) }

    /// "The numbers are different."
    func rejectCheckNumber() {
        decision.decide(false)
        fail(.numbersDiffer)
    }

    func cancel() {
        guard phase != .committedUnconfirmed else { return }   // nothing to cancel: it is done
        decision.decide(false)
        for t in connectionTasks.values { t.cancel() }
        channel?.close()
        stop()
        if phase != .finished {
            phase = .idle
            env.releaseRelays()
        }
    }

    /// Stop listening, stop renewing the QR code and hang up every handshake that is still running. Safe to call repeatedly.
    func stop() {
        listener?.stop(); listener = nil
        qrTimer?.cancel(); qrTimer = nil
        closeHandshakes()
    }

    private func fail(_ failure: TransferFailure) {
        // The user's "different" is the real reason, not the cancellation that follows it (the old phone's flow has the same guard).
        if case .failed(.numbersDiffer) = phase { return }
        stop()
        channel?.close()
        qrText = nil
        phase = .failed(failure)
        // Nothing was committed (a commit goes through `enterCommittedUnconfirmed`):
        // the fresh install may be online again.
        if committedHash == nil { env.releaseRelays() }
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
/// confirmed the complete, verified snapshot, and after a short grace period
/// with a cancel button.
///
/// The phone goes fully OFFLINE (`ChatStore.holdRelays(.transferOut)`: relays
/// torn down, session parked so nothing can encrypt) BEFORE the snapshot is
/// read, so no message can advance a ratchet after the snapshot was taken. It
/// comes back only if the transfer demonstrably did not happen.
@MainActor
@Observable
final class TransferSendFlow {
    enum Phase: Equatable {
        case idle
        case connecting
        case checking(number: String)
        case sending(progress: Double)
        case waitingForNewPhone
        /// CONFIRMED arrived; this phone erases itself when the countdown ends.
        case grace(secondsLeft: Int)
        case erasing
        case finished
        /// Everything was sent but the new phone's answer never arrived. The new
        /// phone may hold the identity now; this phone stays offline.
        case mayHaveCompleted(checking: Bool)
        /// The user stopped the erase after the new phone had everything.
        case handedOver
        case failed(TransferFailure)
    }

    static let graceSeconds = 10
    static let lateCheckInterval: TimeInterval = 20
    static let lateCheckWindow: TimeInterval = 10 * 60

    private(set) var phase: Phase = .idle
    private var decision = Decision()
    private var task: Task<Void, Never>?
    private var graceTask: Task<Void, Never>?
    private var lateTask: Task<Void, Never>?
    private var channel: TransferSecureChannel?
    private var payload: TransferQRPayload?
    private var sentHash: Data?
    private var frozen = false

    /// The token proves the device owner confirmed a moment ago; without a
    /// fresh one nothing starts. Returns false then (and when already running).
    @discardableResult
    func start(scanned payload: TransferQRPayload, token: PresenceToken) -> Bool {
        guard phase == .idle || isFailed else { return false }
        guard token.redeem() else { return false }
        decision = Decision()
        self.payload = payload
        sentHash = nil
        phase = .connecting
        task = Task { [weak self] in
            guard let self else { return }
            await self.run(payload)
        }
        return true
    }

    private var isFailed: Bool { if case .failed = phase { return true } else { return false } }

    private func run(_ payload: TransferQRPayload) async {
        var transport: NWTransferTransport?
        let store = ChatStore.shared
        do {
            let (t, channel) = try await TransferDial.dial(payload)
            transport = t
            self.channel = channel
            phase = .checking(number: channel.checkNumber)

            guard let db = SQLiteStorage.shared else { throw SnapshotError.storage("not bootstrapped") }
            let decision = self.decision
            // Nothing is read, and nothing is taken offline, before the user has agreed.
            guard await decision.wait() else {
                try? await channel.send(.abort)
                throw TransferError.cancelled
            }
            // Fully offline BEFORE the snapshot is planned: from here no message is
            // handled, acknowledged or sent, so the snapshot is this identity's last state.
            store.holdRelays(.transferOut)
            frozen = true
            let root = try? AttachmentSandbox.root()
            let plan = try SnapshotExporter.plan(db: db.db, kind: .transfer, attachmentsRoot: root)
            try await TransferSession.send(
                plan: plan, over: channel,
                userConfirmed: { },
                beforeEnd: { hash in
                    // The last point before the new phone can commit: remember durably
                    // that this phone no longer knows who holds the identity.
                    self.sentHash = hash
                    TransferResumeStore.save(payload: payload, snapshotHash: hash)
                    store.markTransferInDoubt(.oldPhone)
                },
                progress: { p in Task { @MainActor in self.phase = p >= 1 ? .waitingForNewPhone : .sending(progress: p) } },
            )
            // The new phone confirmed the verified, committed snapshot.
            channel.close()
            startGrace()
        } catch TransferError.outcomeUnknown {
            transport?.close()
            enterMayHaveCompleted()
        } catch {
            transport?.close()
            if frozen { store.resumeAfterFailedTransfer(); frozen = false }
            fail(TransferFailure.from(error))
        }
        task = nil
    }

    // MARK: After CONFIRMED

    private func startGrace() {
        phase = .grace(secondsLeft: Self.graceSeconds)
        graceTask?.cancel()
        graceTask = Task { [weak self] in
            for left in stride(from: Self.graceSeconds, to: 0, by: -1) {
                await MainActor.run { if case .grace = self?.phase { self?.phase = .grace(secondsLeft: left) } }
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                if Task.isCancelled { return }
            }
            await MainActor.run { self?.eraseNow() }
        }
    }

    /// Erase this phone now (the end of the grace period, or "Erase now").
    func eraseNow() {
        switch phase {
        case .grace, .mayHaveCompleted, .handedOver: break
        default: return
        }
        graceTask?.cancel()
        lateTask?.cancel()
        phase = .erasing
        ChatStore.shared.duressWipe()
        BackupManager.shared.reload()
        phase = .finished
    }

    /// "Stop": the user does not recognise the other device. The data was already
    /// handed over, so this phone stays offline and the user chooses what to do.
    func stopAfterHandover() {
        guard case .grace = phase else { return }
        graceTask?.cancel()
        phase = .handedOver
    }

    /// After `handedOver`: the user keeps this phone but gives up the identity
    /// that was handed over (a new identity, no contacts).
    func resetIdentityAndKeepPhone() {
        guard phase == .handedOver else { return }
        let store = ChatStore.shared
        store.releaseRelays(.inDoubt, reconnect: false)
        store.releaseRelays(.transferOut, reconnect: false)
        frozen = false
        store.resetIdentity()
        phase = .idle
    }

    // MARK: Outcome unknown

    private func enterMayHaveCompleted() {
        channel?.close()
        phase = .mayHaveCompleted(checking: false)
        lateTask?.cancel()
        lateTask = Task { [weak self] in
            let deadline = Date().addingTimeInterval(Self.lateCheckWindow)
            while !Task.isCancelled, Date() < deadline {
                try? await Task.sleep(nanoseconds: UInt64(Self.lateCheckInterval * 1_000_000_000))
                if Task.isCancelled { return }
                await self?.checkOnce()
            }
        }
    }

    /// "Check again": a fresh connection to the new phone (same QR material) to
    /// ask whether it committed. Only a CONFIRMED carrying our own snapshot hash counts.
    func checkAgain() {
        Task { await checkOnce() }
    }

    private func checkOnce() async {
        guard case .mayHaveCompleted(false) = phase, let payload, let hash = sentHash else { return }
        phase = .mayHaveCompleted(checking: true)
        if await Self.askNewPhone(payload: payload, hash: hash) {
            // The new phone committed and now knows it was heard. Erase.
            phase = .grace(secondsLeft: 0)
            eraseNow()
        } else if case .mayHaveCompleted = phase {
            phase = .mayHaveCompleted(checking: false)
        }
    }

    /// One fresh connection (a new handshake with the same QR material) that
    /// asks the new phone whether it committed this snapshot. True only on a
    /// CONFIRMED carrying our own hash. Also used after a relaunch.
    static func askNewPhone(payload: TransferQRPayload, hash: Data) async -> Bool {
        var transport: NWTransferTransport?
        do {
            let (t, ch) = try await TransferDial.dial(payload, connectTimeout: 15, handshakeTimeout: 15)
            transport = t
            try await TransferSession.askForLateConfirmation(over: ch, expectedHash: hash)
            ch.close()
            return true
        } catch {
            transport?.close()
            return false
        }
    }

    /// "The transfer did not work on the new phone": the user looked, the new
    /// phone shows an error or an empty app. This phone comes back online.
    func transferDidNotHappen() {
        guard case .mayHaveCompleted = phase else { return }
        lateTask?.cancel()
        ChatStore.shared.resumeAfterFailedTransfer()
        frozen = false
        phase = .idle
    }

    // MARK: User decisions

    func confirmCheckNumber() { decision.decide(true) }

    func rejectCheckNumber() {
        decision.decide(false)
        fail(.numbersDiffer)
    }

    func cancel() {
        switch phase {
        case .grace, .erasing, .finished, .mayHaveCompleted, .handedOver: return
        default: break
        }
        decision.decide(false)
        task?.cancel()
        channel?.close()
        if frozen { ChatStore.shared.resumeAfterFailedTransfer(); frozen = false }
        phase = .idle
    }

    private func fail(_ failure: TransferFailure) {
        channel?.close()
        switch phase {
        case .erasing, .finished, .grace, .mayHaveCompleted, .handedOver: return
        case .failed(.numbersDiffer): return   // the user's "different" is the real reason, not the abort that follows
        default: break
        }
        phase = .failed(failure)
    }
}
