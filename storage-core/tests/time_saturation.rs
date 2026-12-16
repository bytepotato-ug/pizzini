//! A time that reaches the store as a huge or odd `f64` saturates in the `i64` millisecond column and never traps, so the
//! Rust store and the Swift one (which clamps before binding) agree that no peer chosen value can end the process.
//! Receivers clamp foreign times to their own clock earlier (`pizzini_client_core::clock_clamp`); this is the backstop.

use pizzini_storage::repo::{ms, secs};

#[test]
fn ms_saturates_instead_of_trapping() {
    assert_eq!(ms(f64::MAX), i64::MAX);
    assert_eq!(ms(f64::INFINITY), i64::MAX);
    assert_eq!(ms(9.3e15), i64::MAX);
    assert_eq!(ms(-f64::MAX), i64::MIN);
    assert_eq!(ms(f64::NAN), 0);
    assert_eq!(ms(0.0), 0);
    assert_eq!(ms(1_700_000_000.5), 1_700_000_000_500);
}

#[test]
fn secs_of_the_extremes_is_finite() {
    assert!(secs(i64::MAX).is_finite() && secs(i64::MIN).is_finite());
    assert_eq!(secs(1_500), 1.5);
}
