import Foundation

/// The new phone's commit step of a device transfer, in the one order that is safe.
nonisolated enum TransferCommit {
    /// For a move (`.transfer`) the doubt marker is set BEFORE the import writes anything and taken back when the import
    /// throws (it rolls back), so there is no point at which the data is on this phone without the marker. A link
    /// (`.linkedDevice`) has no marker. A throw from `importSnapshot` is passed on unchanged.
    @MainActor
    static func run(kind: SnapshotKind, mark: () -> Void, unmark: () -> Void, importSnapshot: () throws -> Void) throws {
        let marks = kind == .transfer
        if marks { mark() }
        do {
            try importSnapshot()
        } catch {
            if marks { unmark() }
            throw error
        }
    }
}
