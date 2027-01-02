import Foundation
import PizziniCryptoCore
import PizziniDB

/// One frame of the pass that brings a relay in line with the register of issued chains.
nonisolated enum ChainReannounceFrame: Equatable, Sendable {
    case register(IssuedChain)
    case deregister(IssuedChain, RelayWire.DeregisterChainMode)

    /// Active rows are registered, superseded rows retired and revoked rows removed, oldest first. A relay that lost
    /// its state or missed an earlier withdrawal ends up matching the register.
    static func frames(for rows: [IssuedChain]) -> [ChainReannounceFrame] {
        rows.map { row in
            switch row.state {
            case .active: .register(row)
            case .superseded: .deregister(row, .retire)
            case .revoked: .deregister(row, .remove)
            }
        }
    }
}

/// Replays the register of issued chains to a relay each time it connects. A relay that restarted without its chain
/// state, or came back from an older backup, otherwise rejects every token of a chain it no longer knows, and nothing
/// on the wire would ever tell it again. A connection storm cannot turn this into a flood: a relay that was served less
/// than `cooldown` ago is served when the cooldown is over (if the connection still stands), never skipped, and the
/// frames go out at most `framesPerSecond` per second.
@MainActor
final class ChainReannouncer {
    static let cooldown: TimeInterval = 5 * 60
    static let framesPerSecond = 64

    /// Seams for tests: the clock, the pause between bursts, and the rows to send.
    var now: () -> Date = { Date() }
    var pause: (TimeInterval) async -> Void = { seconds in
        try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
    }
    var rows: () -> [IssuedChain] = {
        guard let storage = SQLiteStorage.shared else { return [] }
        do {
            try storage.purgeIssuedChains(now: IssuedChainRules.milliseconds(Date()))
            return try storage.loadIssuedChains()
        } catch {
            pzLog("[pizzini] chain register could not be read for re-announcing: \(error)")
            return []
        }
    }

    /// Whether a pass may still use a relay's connection. It follows the outbound rule (`TransparencyLog.outboundAllowed`):
    /// a withdrawn build stops it, a merely unknown build only warns. `.notEvaluated` stays allowed here, unlike for
    /// message traffic: the verdict only arrives after the pass would start, a pass that waited for it would be lost on a
    /// fresh start, and the frames carry no message content.
    nonisolated static func connectionStands(
        state: RelayClient.State, isListed: Bool, verdict: ChatStore.RelayAttestationVerdict,
    ) -> Bool {
        isListed && state == .connected
            && (verdict == .notEvaluated || TransparencyLog.outboundAllowed(verdict: verdict, isBundled: false))
    }

    /// Start of the last pass per relay (kept in memory only: it limits connection storms, nothing more).
    private var lastPass: [String: Date] = [:]
    private var pending: [String: Task<Void, Never>] = [:]
    /// Relays that were already served on their current connection.
    private var served: Set<String> = []

    /// `relay` is connected. `stillConnected` is asked again just before the pass starts and between bursts, `send`
    /// puts one frame on that relay's connection. Returns the task of the pass (nil when this connection was already
    /// handled), so a test can wait for it.
    @discardableResult
    func connected(
        relay: String,
        stillConnected: @escaping @MainActor () -> Bool,
        send: @escaping @MainActor (ChainReannounceFrame) -> Void,
    ) -> Task<Void, Never>? {
        guard !served.contains(relay) else { return nil }
        served.insert(relay)
        let wait = lastPass[relay].map { max(0, Self.cooldown - now().timeIntervalSince($0)) } ?? 0
        let task = Task { @MainActor [weak self] in
            if wait > 0 { await self?.pause(wait) }
            guard let self, !Task.isCancelled, stillConnected() else { return }
            self.lastPass[relay] = self.now()
            let frames = ChainReannounceFrame.frames(for: self.rows())
            var sent = 0
            for frame in frames {
                if sent > 0, sent % Self.framesPerSecond == 0 {
                    await self.pause(1)
                    guard !Task.isCancelled, stillConnected() else { return }
                }
                send(frame)
                sent += 1
            }
        }
        pending[relay] = task
        return task
    }

    /// The connection of `relay` ended: a pass that has not finished is dropped, the next connection starts over.
    func disconnected(relay: String) {
        pending.removeValue(forKey: relay)?.cancel()
        served.remove(relay)
    }

    /// Every connection ended at once (the relay fleet is torn down).
    func disconnectedAll() {
        for task in pending.values { task.cancel() }
        pending.removeAll()
        served.removeAll()
    }
}

extension ChatStore {
    /// Re-announce the register to `client`, a relay that just connected.
    func reannounceChains(to client: RelayClient, host: String) {
        chainReannouncer.connected(
            relay: host,
            stillConnected: { [weak self, weak client] in
                guard let self, let client else { return false }
                // Not `readyRelays`: a bundled relay is only ready after its attestation verdict, which arrives
                // after the pass would start, and the pass is not retried on this connection.
                guard let index = self.relays.firstIndex(where: { $0 === client }),
                      index < self.relayDescriptors.count else { return false }
                return ChainReannouncer.connectionStands(
                    state: client.state, isListed: true,
                    verdict: self.attestationVerdict(forHost: self.relayDescriptors[index].host),
                )
            },
            send: { [weak client] frame in
                // The relay-scoped id needs the namespace the relay announced; without it nothing can be derived.
                guard let client, !client.deliveryTokenNamespace.isEmpty else { return }
                switch frame {
                case let .register(row):
                    client.sendRegisterChain(
                        chainID: HashChainToken.relayScopedChainID(
                            baseChainID: row.baseChainID, relayNamespace: client.deliveryTokenNamespace,
                        ),
                        root: row.root, length: row.length, version: row.stepVersion,
                    )
                case let .deregister(row, mode):
                    client.sendDeregisterChain(
                        chainID: HashChainToken.relayScopedChainID(
                            baseChainID: row.baseChainID, relayNamespace: client.deliveryTokenNamespace,
                        ),
                        mode: mode,
                    )
                }
            },
        )
    }
}
