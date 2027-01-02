import Foundation
import Testing
@testable import pizzini

@Suite("Device transfer: doubt marker around the import and retries of the old phone")
struct TransferCommitTests {
    private struct Boom: Error {}

    @MainActor
    private final class Calls {
        var log: [String] = []
    }

    @Test("a move sets the marker before the import and keeps it when the import succeeds")
    @MainActor
    func markerBeforeImport() throws {
        let c = Calls()
        try TransferCommit.run(
            kind: .transfer,
            mark: { c.log.append("mark") }, unmark: { c.log.append("unmark") },
            importSnapshot: { c.log.append("import") },
        )
        #expect(c.log == ["mark", "import"])
    }

    @Test("a failed import takes the marker back and passes the error on")
    @MainActor
    func markerWithdrawnOnFailure() {
        let c = Calls()
        #expect(throws: Boom.self) {
            try TransferCommit.run(
                kind: .transfer,
                mark: { c.log.append("mark") }, unmark: { c.log.append("unmark") },
                importSnapshot: { c.log.append("import"); throw Boom() },
            )
        }
        #expect(c.log == ["mark", "import", "unmark"])
    }

    @Test("linking a device never sets a marker")
    @MainActor
    func linkHasNoMarker() throws {
        let c = Calls()
        try TransferCommit.run(
            kind: .linkedDevice,
            mark: { c.log.append("mark") }, unmark: { c.log.append("unmark") },
            importSnapshot: { c.log.append("import") },
        )
        #expect(c.log == ["import"])
        #expect(throws: Boom.self) {
            try TransferCommit.run(
                kind: .linkedDevice,
                mark: { c.log.append("mark") }, unmark: { c.log.append("unmark") },
                importSnapshot: { throw Boom() },
            )
        }
        #expect(c.log == ["import"])
    }

    @Test("the real marker is set and withdrawn in the store's defaults")
    @MainActor
    func realMarker() {
        let store = ChatStore.shared
        let before = UserDefaults.standard.string(forKey: ChatStore.transferInDoubtDefaultsKey)
        defer {
            if let before { UserDefaults.standard.set(before, forKey: ChatStore.transferInDoubtDefaultsKey) }
        }
        store.markTransferInDoubt(.newPhone)
        #expect(store.transferDoubtRole == .newPhone)
        #expect(store.transferInDoubt)
        store.clearTransferInDoubtMarker()
        #expect(store.transferDoubtRole == nil)
        #expect(!store.transferInDoubt)
    }

    // MARK: candidates

    private let name = "pizzini-abc"

    @Test("the exact name wins over renamed duplicates")
    func exactFirst() {
        let names = ["\(name) (2)", name]
        #expect(TransferNetwork.pickCandidate(names: names, serviceName: name, tried: [], exactGraceOver: false) == name)
    }

    @Test("a renamed duplicate waits for the head start of the exact name")
    func duplicateWaits() {
        let names = ["\(name) (2)"]
        #expect(TransferNetwork.pickCandidate(names: names, serviceName: name, tried: [], exactGraceOver: false) == nil)
        #expect(TransferNetwork.pickCandidate(names: names, serviceName: name, tried: [], exactGraceOver: true) == "\(name) (2)")
    }

    @Test("after the exact name was tried the next attempt takes an untried duplicate at once")
    func nextUntried() {
        let names = [name, "\(name) (3)", "\(name) (2)"]
        #expect(TransferNetwork.pickCandidate(names: names, serviceName: name, tried: [name], exactGraceOver: false) == "\(name) (2)")
        #expect(
            TransferNetwork.pickCandidate(names: names, serviceName: name, tried: [name, "\(name) (2)"], exactGraceOver: false)
                == "\(name) (3)",
        )
    }

    @Test("when everything was tried a lone service is tried again, but only after the head start")
    func everythingTried() {
        #expect(TransferNetwork.pickCandidate(names: [name], serviceName: name, tried: [name], exactGraceOver: false) == nil)
        #expect(TransferNetwork.pickCandidate(names: [name], serviceName: name, tried: [name], exactGraceOver: true) == name)
    }

    @Test("only the system's \"(n)\" form counts as a duplicate")
    func duplicateForm() {
        #expect(TransferNetwork.isRenamedDuplicate("\(name) (12)", of: name))
        #expect(!TransferNetwork.isRenamedDuplicate("\(name) ()", of: name))
        #expect(!TransferNetwork.isRenamedDuplicate("\(name) (x)", of: name))
        #expect(!TransferNetwork.isRenamedDuplicate("\(name)2 (2)", of: name))
        #expect(!TransferNetwork.isRenamedDuplicate("other (2)", of: name))
    }

    // MARK: retries

    private final class Counter: @unchecked Sendable {
        var value = 0
    }

    @Test("a failing candidate is retried up to three times in all, then the last error stands")
    func threeAttempts() async {
        let n = Counter()
        await #expect(throws: TransferError.handshakeFailed) {
            try await TransferDial.retrying(pause: 0) { _ in
                n.value += 1
                throw TransferError.handshakeFailed
            } as Int
        }
        #expect(n.value == 3)
    }

    @Test("a later attempt that works ends the retries")
    func laterAttemptWins() async throws {
        let n = Counter()
        let result: Int = try await TransferDial.retrying(pause: 0) { attempt in
            n.value += 1
            if attempt < 2 { throw TransferError.timedOut }
            return attempt
        }
        #expect(result == 2)
        #expect(n.value == 2)
    }

    @Test("the user's cancellation and a rejection by the new phone are not retried")
    func notRetried() async {
        for error in [TransferError.cancelled, .peerRejected(1), .tooManyAttempts] {
            let n = Counter()
            await #expect(throws: error) {
                try await TransferDial.retrying(pause: 0) { _ in
                    n.value += 1
                    throw error
                } as Int
            }
            #expect(n.value == 1)
        }
    }
}
