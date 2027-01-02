import Foundation

/// Turns a timestamp chosen by a peer into a `Date` that is safe to keep and to bind.
///
/// A peer picks these integers freely (a signed group header carries a u64 of milliseconds),
/// so a value far beyond any real date must not reach a `Date` unchanged: the stored row
/// would then sit beyond what a column conversion can represent. The value is held to
/// `[0, now]` of the local clock, the same bounds the shared client core applies, because a
/// group cannot have been created in the future of the clock that receives it.
nonisolated enum ForeignTime {
    /// `milliseconds` of a peer, clamped to `[0, now]`. A NaN clock yields the epoch.
    static func date(milliseconds: UInt64, now: Date = Date()) -> Date {
        clamped(seconds: Double(milliseconds) / 1000, now: now)
    }

    /// `seconds` of a peer, clamped to `[0, now]`. A NaN clock yields the epoch.
    static func date(seconds: UInt64, now: Date = Date()) -> Date {
        clamped(seconds: Double(seconds), now: now)
    }

    private static func clamped(seconds: Double, now: Date) -> Date {
        let ceiling = now.timeIntervalSince1970
        guard !ceiling.isNaN else { return Date(timeIntervalSince1970: 0) }
        return Date(timeIntervalSince1970: max(0, min(seconds, max(ceiling, 0))))
    }
}
