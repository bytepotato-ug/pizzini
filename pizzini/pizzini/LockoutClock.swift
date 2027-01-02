import Foundation

/// The clocks the passcode lockout reads. A wait measured on the wall
/// clock can be shortened by winding the device clock forward, so the
/// lockout stamps the monotonic clock together with the boot session it
/// belongs to (see `PasscodeLockoutPolicy`).
enum LockoutClock {
    /// Monotonic seconds. `CLOCK_MONOTONIC_RAW` keeps counting while the
    /// device sleeps (a phone sleeps with the lock screen up for most of
    /// a wait) and is unaffected by wall-clock changes.
    static func monotonicSeconds() -> Double {
        Double(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1_000_000_000.0
    }

    /// Identifier of the current boot session, from `kern.bootsessionuuid`.
    /// Empty when it cannot be read: an empty id on both sides of a
    /// comparison falls back to the monotonic values alone (a counter
    /// stamped in an earlier boot then shows a smaller reading and is not
    /// trusted).
    static func bootSessionId() -> String {
        var size = 0
        guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 1 else { return "" }
        var buffer = [CChar](repeating: 0, count: size)
        guard sysctlbyname("kern.bootsessionuuid", &buffer, &size, nil, 0) == 0 else { return "" }
        return String(cString: buffer)
    }

    static func reading() -> LockoutClockReading {
        LockoutClockReading(mono: monotonicSeconds(), bootId: bootSessionId(), wall: Date())
    }
}
