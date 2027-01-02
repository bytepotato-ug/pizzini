//! Times that a peer chose, brought onto the receiver's own clock before anything stores or shows them.
//!
//! A signed group operation, a group snapshot or a device list carries a timestamp that the signer picked freely, up to
//! `u64::MAX`. Nothing in the signature says it is sane, and a value in the far future or beyond what a signed 64 bit
//! millisecond column can hold would travel into the store and the UI. The receiver therefore clamps it to
//! `[0, now]` on its own clock, the same rule `action_time` applies to message actions. Every platform implements this
//! same rule; the vectors in `tests/vectors/clamp_foreign_time.json` pin it.

/// A foreign timestamp in epoch milliseconds as seconds on the local clock, clamped to `[0, now]`.
///
/// The conversion `u64 -> f64` never produces NaN or infinity, and `now` below zero (a broken clock) yields 0 rather than
/// a negative time.
pub fn foreign_millis_to_secs(millis: u64, now: f64) -> f64 {
    clamp(millis as f64 / 1000.0, now)
}

/// A foreign timestamp in epoch seconds, clamped to `[0, now]` like [`foreign_millis_to_secs`].
pub fn foreign_secs_to_secs(secs: u64, now: f64) -> f64 {
    clamp(secs as f64, now)
}

fn clamp(secs: f64, now: f64) -> f64 {
    // `f64::max` returns the other operand for NaN, so a NaN clock also ends at the floor of 0.
    secs.min(now.max(0.0)).max(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: f64 = 1_700_000_000.5;

    #[test]
    fn hostile_millis_end_at_now() {
        for ms in [u64::MAX, 1 << 63, (1 << 63) - 1, 9_223_372_036_854_775_000, 4_000_000_000_000_000, 2_000_000_000_000] {
            assert_eq!(foreign_millis_to_secs(ms, NOW), NOW, "{ms}");
        }
    }

    #[test]
    fn past_and_zero_pass_through() {
        assert_eq!(foreign_millis_to_secs(0, NOW), 0.0);
        assert_eq!(foreign_millis_to_secs(1_500_000_000_250, NOW), 1_500_000_000.25);
        assert_eq!(foreign_millis_to_secs(1_700_000_000_500, NOW), NOW);
    }

    #[test]
    fn secs_variant() {
        assert_eq!(foreign_secs_to_secs(u64::MAX, NOW), NOW);
        assert_eq!(foreign_secs_to_secs(1 << 63, NOW), NOW);
        assert_eq!(foreign_secs_to_secs(0, NOW), 0.0);
        assert_eq!(foreign_secs_to_secs(1_600_000_000, NOW), 1_600_000_000.0);
    }

    #[test]
    fn broken_clock_never_gives_a_negative_or_nan_time() {
        assert_eq!(foreign_millis_to_secs(5_000, -10.0), 0.0);
        assert_eq!(foreign_millis_to_secs(5_000, f64::NAN), 0.0);
        assert_eq!(foreign_secs_to_secs(u64::MAX, f64::NEG_INFINITY), 0.0);
    }
}
