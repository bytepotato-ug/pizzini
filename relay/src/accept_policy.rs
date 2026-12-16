//! What a listener does when `accept()` fails.
//!
//! A failed accept says something about the host or about one half-open
//! connection, never about the relay's own state. Ending the process for it
//! drops every live connection, so the listeners keep going. A connection that
//! was reset before it was accepted is gone and the next one can be taken at
//! once. Anything else (descriptors or memory run out, the network stack is out
//! of buffers) will fail again at once, so the loop pauses, with a pause that
//! doubles while the failure lasts, and the complaint in the log is rationed so
//! a long failure does not fill the journal.
//!
//! Everything here is a pure function of the error and an injected time, so it
//! is tested without waiting.

use std::io::ErrorKind;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// First pause after a failure that is not over yet.
const FIRST_PAUSE: Duration = Duration::from_millis(100);
/// The pause never grows past this.
const LONGEST_PAUSE: Duration = Duration::from_secs(1);
/// At most one log line per this long.
const LOG_EVERY: Duration = Duration::from_secs(10);

/// Failed accepts since the process started, over all listeners.
static ACCEPT_ERRORS: AtomicU64 = AtomicU64::new(0);

/// Failed accepts so far (shown in the log line, which is rationed).
pub fn accept_errors() -> u64 {
    ACCEPT_ERRORS.load(Ordering::Relaxed)
}

/// Whether the failure belongs to one connection that is already gone, so the
/// next accept will not fail for the same reason.
fn is_per_connection(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
            | ErrorKind::TimedOut
    )
}

/// State of one accept loop.
pub struct AcceptBackoff {
    pause: Duration,
    last_log: Option<Instant>,
}

/// What the loop does after a failed accept.
pub struct AcceptAction {
    /// How long to wait before the next accept (zero: none).
    pub pause: Duration,
    /// Whether to write the complaint to the log now.
    pub log: bool,
}

impl AcceptBackoff {
    pub fn new() -> Self {
        AcceptBackoff { pause: FIRST_PAUSE, last_log: None }
    }

    /// A connection was accepted: the next failure starts with the short pause.
    pub fn on_success(&mut self) {
        self.pause = FIRST_PAUSE;
    }

    /// An accept failed at `now`.
    pub fn on_error(&mut self, e: &std::io::Error, now: Instant) -> AcceptAction {
        ACCEPT_ERRORS.fetch_add(1, Ordering::Relaxed);
        let pause = if is_per_connection(e) {
            Duration::ZERO
        } else {
            let p = self.pause;
            self.pause = (self.pause * 2).min(LONGEST_PAUSE);
            p
        };
        let log = self.last_log.map_or(true, |t| now.duration_since(t) >= LOG_EVERY);
        if log {
            self.last_log = Some(now);
        }
        AcceptAction { pause, log }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn emfile() -> std::io::Error {
        std::io::Error::from_raw_os_error(24)
    }

    #[test]
    fn a_connection_that_went_away_costs_no_pause() {
        let mut b = AcceptBackoff::new();
        let now = Instant::now();
        for kind in [
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::Interrupted,
            ErrorKind::WouldBlock,
            ErrorKind::TimedOut,
        ] {
            let a = b.on_error(&std::io::Error::from(kind), now);
            assert_eq!(a.pause, Duration::ZERO, "{kind:?}");
        }
    }

    #[test]
    fn running_out_of_descriptors_backs_off_up_to_a_second() {
        let mut b = AcceptBackoff::new();
        let now = Instant::now();
        let ms: Vec<u128> = (0..6).map(|_| b.on_error(&emfile(), now).pause.as_millis()).collect();
        assert_eq!(ms, [100, 200, 400, 800, 1000, 1000]);
    }

    #[test]
    fn a_success_resets_the_pause() {
        let mut b = AcceptBackoff::new();
        let now = Instant::now();
        for _ in 0..4 {
            b.on_error(&emfile(), now);
        }
        b.on_success();
        assert_eq!(b.on_error(&emfile(), now).pause, Duration::from_millis(100));
    }

    #[test]
    fn a_quick_connection_error_does_not_reset_the_pause() {
        let mut b = AcceptBackoff::new();
        let now = Instant::now();
        b.on_error(&emfile(), now);
        b.on_error(&std::io::Error::from(ErrorKind::ConnectionAborted), now);
        assert_eq!(b.on_error(&emfile(), now).pause, Duration::from_millis(200));
    }

    #[test]
    fn the_log_is_rationed() {
        let mut b = AcceptBackoff::new();
        let t0 = Instant::now();
        assert!(b.on_error(&emfile(), t0).log);
        assert!(!b.on_error(&emfile(), t0 + Duration::from_secs(9)).log);
        assert!(b.on_error(&emfile(), t0 + Duration::from_secs(10)).log);
        assert!(!b.on_error(&emfile(), t0 + Duration::from_secs(11)).log);
    }

    #[test]
    fn failures_are_counted() {
        let before = accept_errors();
        AcceptBackoff::new().on_error(&emfile(), Instant::now());
        assert!(accept_errors() > before);
    }
}
