//! Offering the own device list again after a removal.
//!
//! A notice about a removed device reaches a contact or a sibling on a best effort basis: the relay keeps it for 7 days, and
//! a peer that was offline longer never sees it. So after a removal the main device gives every peer that shows up the current
//! list again, for a bounded time and at a bounded rate. The state is a deadline (persisted) and the time of the last offer
//! (memory only, one more offer after a restart is harmless).

/// How long after a removal the list is offered again: well beyond the 7 days a relay holds a notice, so a holiday or an empty
/// battery does not leave a removed device on a contact's list.
pub const REMOVAL_WINDOW_SECS: f64 = 30.0 * 86_400.0;

/// The least time between two offers to the same peer: one small envelope per peer and 6 hours, and only when the peer itself
/// sent something.
pub const MIN_REPEAT_SECS: f64 = 6.0 * 3600.0;

/// True when the list is to be offered to a peer now: the window after a removal is open and the last offer to this peer is at
/// least [`MIN_REPEAT_SECS`] ago (or there was none).
pub fn repeat_due(removal_until: Option<f64>, last_offer: Option<f64>, now: f64) -> bool {
    let Some(until) = removal_until else { return false };
    now < until && last_offer.is_none_or(|t| now - t >= MIN_REPEAT_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeats_only_inside_the_window_and_at_the_rate() {
        let until = Some(1_000_000.0 + REMOVAL_WINDOW_SECS);
        assert!(!repeat_due(None, None, 5.0));
        assert!(repeat_due(until, None, 1_000_000.0));
        assert!(!repeat_due(until, Some(1_000_000.0), 1_000_000.0 + MIN_REPEAT_SECS - 1.0));
        assert!(repeat_due(until, Some(1_000_000.0), 1_000_000.0 + MIN_REPEAT_SECS));
        assert!(!repeat_due(until, None, 1_000_000.0 + REMOVAL_WINDOW_SECS));
        assert!(!repeat_due(until, Some(0.0), 1_000_000.0 + REMOVAL_WINDOW_SECS + 1.0));
    }
}
