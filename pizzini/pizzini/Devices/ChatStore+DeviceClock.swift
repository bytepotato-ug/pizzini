import Foundation

extension ChatStore {
    /// The `addedAt` of a device row, taken from the signed list of our own
    /// devices. The list carries an arbitrary u64 of seconds, so a compromised
    /// primary could send a value far beyond any real date. A device cannot
    /// have been added in the future, hence the clamp to now; the stored row
    /// then always converts and binds without overflow.
    static func ownDeviceAddedAt(_ seconds: UInt64) -> Date {
        min(Date(timeIntervalSince1970: TimeInterval(seconds)), Date())
    }
}
