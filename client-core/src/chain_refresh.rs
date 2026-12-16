//! How often a contact may make us mint a fresh delivery chain for it by asking for a refresh.
//!
//! Every served refresh registers a new chain on every relay and ships a seed, and an old chain is never released, so a
//! contact that could ask every few minutes would fill the register slots of its peer. The rule is per contact:
//! a request is served when the last serve is at least [`MIN_GAP_SECS`] ago and fewer than [`MAX_SERVES`] serves fall into
//! the last [`WINDOW_SECS`]; anything else is dropped without an answer. It runs on the clock of the owner only. A serve
//! time in the future (the clock was set back) counts as "just now", so turning the clock back never allows more serves.

/// Least time between two refresh serves to one contact (6 h).
pub const MIN_GAP_SECS: f64 = 6.0 * 60.0 * 60.0;
/// The rolling window the count is taken over (30 days).
pub const WINDOW_SECS: f64 = 30.0 * 24.0 * 60.0 * 60.0;
/// Most refresh serves to one contact inside [`WINDOW_SECS`].
pub const MAX_SERVES: usize = 8;

/// May a refresh request arriving at `now` be served, given the times of the earlier serves to this contact?
pub fn admits(history: &[f64], now: f64) -> bool {
    let mut in_window = 0usize;
    for &t in history {
        // `min` also turns a NaN into `now`: an unreadable entry blocks for one gap instead of being trusted.
        let t = t.min(now);
        if now - t < MIN_GAP_SECS {
            return false;
        }
        if t > now - WINDOW_SECS {
            in_window += 1;
        }
    }
    in_window < MAX_SERVES
}

/// Note a serve at `now`: entries that left the window are dropped, at most [`MAX_SERVES`] of the newest stay.
pub fn record(history: &mut Vec<f64>, now: f64) {
    history.push(now);
    history.retain(|&t| t > now - WINDOW_SECS);
    history.sort_by(f64::total_cmp);
    let excess = history.len().saturating_sub(MAX_SERVES);
    history.drain(..excess);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(times: &[f64]) -> Vec<bool> {
        let mut h = Vec::new();
        times
            .iter()
            .map(|&t| {
                let ok = admits(&h, t);
                if ok {
                    record(&mut h, t);
                }
                ok
            })
            .collect()
    }

    #[test]
    fn the_shared_vector() {
        let t = [
            0.0, 10_000.0, 21_600.0, 30_000.0, 43_200.0, 50_000.0, 64_800.0, 86_400.0, 108_000.0,
            129_600.0, 151_200.0, 172_800.0,
        ];
        assert_eq!(
            run(&t),
            [true, false, true, false, true, false, true, true, true, true, true, false]
        );
    }

    #[test]
    fn the_window_rolls() {
        let mut h = Vec::new();
        for i in 0..8 {
            record(&mut h, f64::from(i) * MIN_GAP_SECS);
        }
        assert!(!admits(&h, 8.0 * MIN_GAP_SECS));
        // A serve at 0 has left the window by the time 2_592_001 s have passed.
        let mut one = vec![0.0];
        assert!(admits(&one, WINDOW_SECS));
        record(&mut one, WINDOW_SECS + 1.0);
        assert_eq!(one, [WINDOW_SECS + 1.0]);
        assert!(admits(&[0.0], 2_592_001.0));
    }

    #[test]
    fn the_eighth_serve_leaves_the_window_first() {
        let mut h: Vec<f64> = (0..8).map(|i| f64::from(i) * MIN_GAP_SECS).collect();
        // Only serves newer than now minus the window count: the one at t = 0 is out from WINDOW_SECS on.
        assert!(!admits(&h, WINDOW_SECS - 1.0));
        assert!(admits(&h, WINDOW_SECS));
        assert!(admits(&h, WINDOW_SECS + 1.0));
        record(&mut h, WINDOW_SECS + 1.0);
        assert_eq!(h.len(), 8);
        assert_eq!(h[0], MIN_GAP_SECS);
    }

    #[test]
    fn a_clock_set_back_allows_nothing_more() {
        let mut h = Vec::new();
        record(&mut h, 1_000_000.0);
        // The clock now reads earlier than the serve: a future entry counts as "just now".
        assert!(!admits(&h, 500_000.0));
        assert!(!admits(&h, 1_000_000.0 + MIN_GAP_SECS - 1.0));
        assert!(admits(&h, 1_000_000.0 + MIN_GAP_SECS));
        // A full history stays full after the clock moved back by a year.
        let full: Vec<f64> = (0..8).map(|i| 5_000_000.0 + f64::from(i)).collect();
        assert!(!admits(&full, 5_000_000.0 - 31_536_000.0));
        assert!(!admits(&[f64::NAN], 100.0));
    }

    #[test]
    fn record_keeps_the_newest_eight() {
        let mut h = Vec::new();
        for i in 0..20 {
            record(&mut h, f64::from(i) * 1000.0);
        }
        assert_eq!(h.len(), MAX_SERVES);
        assert_eq!(h[7], 19_000.0);
    }
}
