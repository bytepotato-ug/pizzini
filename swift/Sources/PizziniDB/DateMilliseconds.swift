import Foundation

extension Date {
    /// Unix-epoch milliseconds as an `Int64` that never traps. A `Date` can
    /// carry any `Double`, including values derived from peer-controlled
    /// integers (NaN, infinities, magnitudes beyond `Int64`), and `Int64(_:)`
    /// on such a value aborts the process. NaN maps to 0, everything else
    /// saturates at the `Int64` bounds.
    public func epochMillisecondsClamped(
        _ rule: FloatingPointRoundingRule = .toNearestOrAwayFromZero
    ) -> Int64 {
        let ms = (timeIntervalSince1970 * 1000).rounded(rule)
        if ms.isNaN { return 0 }
        // 2^63 is exactly representable; Int64.max itself is not, so the
        // upper test must be inclusive of 2^63 to stay out of the trap range.
        if ms >= 9_223_372_036_854_775_808.0 { return Int64.max }
        if ms <= -9_223_372_036_854_775_808.0 { return Int64.min }
        return Int64(ms)
    }
}
