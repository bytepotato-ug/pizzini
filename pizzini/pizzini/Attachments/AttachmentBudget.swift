import Foundation

/// How much disk received files may hold. A sender who ships file after file
/// pushes out only their own older ones, and many senders together stay under
/// one total. An evicted file leaves its chat row behind, like one that aged
/// out.
enum AttachmentBudget {
    nonisolated static let perSender: UInt64 = 256 * 1024 * 1024
    nonisolated static let total: UInt64 = 1024 * 1024 * 1024

    struct Item {
        let sender: Data
        let size: UInt64
        let date: Date
        /// Relative to the attachment sandbox.
        let path: String
    }

    /// The files to delete: per sender the oldest until the sender is within
    /// `perSender`, then the oldest of whoever holds most until the sum is
    /// within `total`. A sender's only file is never evicted for its own size.
    static func evictions(
        _ items: [Item], perSender: UInt64 = perSender, total: UInt64 = total
    ) -> [String] {
        var held = Dictionary(grouping: items, by: \.sender)
            .mapValues { $0.sorted { $0.date < $1.date } }
        var sums = held.mapValues { $0.reduce(UInt64(0)) { $0 + $1.size } }
        var gone: [String] = []

        func evictOldest(of sender: Data) {
            guard let oldest = held[sender]?.first else { return }
            held[sender]?.removeFirst()
            sums[sender]? -= oldest.size
            gone.append(oldest.path)
        }

        for sender in held.keys {
            while sums[sender, default: 0] > perSender, held[sender, default: []].count > 1 {
                evictOldest(of: sender)
            }
        }
        while sums.values.reduce(0, +) > total,
              let largest = sums.max(by: { $0.value < $1.value }), !held[largest.key, default: []].isEmpty {
            evictOldest(of: largest.key)
        }
        return gone
    }
}
