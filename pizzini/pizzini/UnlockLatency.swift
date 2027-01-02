import Foundation

/// How long the lock screen holds after a passcode entry before it
/// drops, so that the real and the duress passcode cannot be told apart
/// with a stopwatch. Both branches wait for the same ceiling, measured
/// from the moment the result arrived.
enum UnlockLatency {
    /// Floor of the ceiling in seconds. Comfortably above a normal
    /// duress wipe on current devices.
    static let minimumCeiling: TimeInterval = 3.0

    /// The check is two Argon2id runs; the wipe is two more plus file
    /// operations and key generation. Three times the check leaves the
    /// rest roughly the same time again. This factor is derived, not
    /// measured on a device: if a measured wipe is longer than
    /// `checkFactor * check`, raise it.
    static let checkFactor: Double = 3.0

    /// Added to the longest wipe seen in this process, so the next wipe
    /// of similar length still fits under the ceiling.
    static let wipeMargin: TimeInterval = 0.5

    /// Longest wipe duration seen in this process plus `wipeMargin`.
    /// Memory only: a stored value would itself be a trace of a wipe.
    @MainActor private(set) static var wipeFloor: TimeInterval = 0

    static func ceiling(checkDuration: TimeInterval, wipeFloor: TimeInterval) -> TimeInterval {
        max(minimumCeiling, checkFactor * max(0, checkDuration), wipeFloor)
    }

    /// Time still to wait given the time already spent; never negative.
    static func remaining(ceiling: TimeInterval, elapsed: TimeInterval) -> TimeInterval {
        max(0, ceiling - elapsed)
    }

    @MainActor static func recordWipe(duration: TimeInterval) {
        wipeFloor = max(wipeFloor, duration + wipeMargin)
    }

    @MainActor static func resetWipeFloorForTesting() {
        wipeFloor = 0
    }
}
