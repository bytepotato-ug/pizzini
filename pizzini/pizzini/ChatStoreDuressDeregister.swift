import Foundation
import PizziniCryptoCore

/// Releases the push registration at every connected relay before the emergency wipe cuts the connections. A relay that
/// still holds the registration would keep sending wake-ups for an identity that no longer exists, and a wake-up that
/// shows "New message" on a wiped phone is a tell. The wait is bounded: the wipe must not be held back by a relay that
/// does not answer.
nonisolated enum DuressDeregister {
    /// Longest the wipe waits for the relays, in seconds. It lies inside the fixed unlock latency ceiling the caller pads to.
    static let timeout: TimeInterval = 1.0

    /// Runs all `operations` in parallel and returns when every one has finished or `timeout` seconds have passed,
    /// whichever comes first. An operation that never finishes is abandoned, not awaited. Returns how many reported
    /// success before the return.
    @MainActor
    static func run(timeout: TimeInterval, operations: [() async -> Bool]) async -> Int {
        guard !operations.isEmpty else { return 0 }
        return await withCheckedContinuation { continuation in
            let gate = Gate(total: operations.count, continuation: continuation)
            for operation in operations {
                Task { gate.report(await operation()) }
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + max(0, timeout)) { gate.expire() }
        }
    }

    private final class Gate: @unchecked Sendable {
        private let lock = NSLock()
        private var remaining: Int
        private var succeeded = 0
        private var continuation: CheckedContinuation<Int, Never>?

        init(total: Int, continuation: CheckedContinuation<Int, Never>) {
            remaining = total
            self.continuation = continuation
        }

        func report(_ ok: Bool) {
            lock.lock()
            if ok { succeeded += 1 }
            remaining -= 1
            let done = remaining == 0
            lock.unlock()
            if done { finish() }
        }

        func expire() { finish() }

        private func finish() {
            lock.lock()
            let pending = continuation
            continuation = nil
            let count = succeeded
            lock.unlock()
            pending?.resume(returning: count)
        }
    }
}

extension ChatStore {
    /// Emergency wipe that first tells every connected relay to forget the push token (best effort, at most
    /// `DuressDeregister.timeout`), then runs the synchronous wipe, which cuts the connections and erases everything.
    /// A phone that was offline, or a frame that never reached the relay, leaves the registration standing until the
    /// relay's own expiry; nothing is sent after the wipe.
    ///
    /// `deregister` and `wipe` are seams for tests; the defaults are the real relays and `duressWipe()`.
    func duressWipeAsync(
        timeout: TimeInterval = DuressDeregister.timeout,
        deregister: [() async -> Bool]? = nil,
        wipe: (() -> Void)? = nil,
    ) async {
        let operations = deregister ?? relays.map { relay in { await relay.deregisterPushAndWait(timeout: timeout) } }
        _ = await DuressDeregister.run(timeout: timeout, operations: operations)
        (wipe ?? { self.duressWipe() })()
    }
}
