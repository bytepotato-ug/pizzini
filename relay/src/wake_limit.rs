//! Budget of wake-ups per push target.
//!
//! A push target (an APNs token or a UnifiedPush URL) is a secret that
//! the relay cannot tie to one owner: it accepts the registration of any
//! identity that names it. Whoever knows a target can therefore register it
//! under accounts of their own and trigger wake-ups for it with offline
//! traffic to those accounts. The coalescing per recipient does not help
//! then, because every registering account is a different recipient. This
//! module caps what one target can be woken for, however many identities
//! point at it.
//!
//! A UnifiedPush URL is keyed by host and path only: the query is dropped
//! and the path is folded (see `canonical_up_target`), because anyone who
//! knows an endpoint can otherwise register `...?a=1` or `...//topic` and get
//! a budget per spelling.
//!
//! The budget is a fixed window that opens with the first wake-up of a
//! target. The caller passes the clock so tests can steer it. The key is a
//! truncated hash, so the table does not hold a second copy of the token.
//! The counters live in memory only: a restart opens fresh windows, which at
//! worst allows one extra window of wake-ups.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Wake-ups one target may receive per window. A device has at most one
/// wake-up in flight and each starts after a random delay of up to 25 s, so
/// an honest device sees about 5 a minute at the most; 10 only cuts the
/// repeated registration of one target.
pub const WAKES_PER_WINDOW: u8 = 10;
/// Length of the window.
pub const WINDOW: Duration = Duration::from_secs(60);
/// Targets tracked at once. When the table is full of live windows a new
/// target is let through unrecorded (fail open, like the per host limit of
/// UnifiedPush): refusing it would let a crowd of registrations silence
/// honest devices, which is worse than letting this limit lapse.
pub const MAX_TARGETS: usize = 16384;

const KEY_DOMAIN: &[u8] = b"pizzini.relay.wake-target.v1";

type TargetKey = [u8; 16];

/// Table key of a target: `kind` is the REGISTER_PUSH kind byte and `value`
/// the token bytes or the URL bytes.
fn target_key(kind: u8, value: &[u8]) -> TargetKey {
    let mut hasher = blake3::Hasher::new();
    hasher.update(KEY_DOMAIN);
    hasher.update(&[kind]);
    hasher.update(value);
    let mut key = [0u8; 16];
    key.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    key
}

/// Identity of a UnifiedPush endpoint for budgeting: scheme, host, port and
/// a folded path, with the query dropped. The path is folded segment by
/// segment: escapes of unreserved characters are decoded (`%5F` is `_`),
/// other escapes get upper-case hex, `;` parameters are cut off and empty
/// segments (`//`, trailing `/`) vanish, because a distributor may map all
/// of those spellings to one topic. Falls back to the raw bytes if the URL
/// does not parse (the registration path has validated it already, so that
/// is only a safety net).
pub fn canonical_up_target(url: &str) -> Vec<u8> {
    match reqwest::Url::parse(url) {
        Ok(mut u) => {
            u.set_query(None);
            u.set_fragment(None);
            let folded: Vec<String> = u
                .path()
                .split('/')
                .map(fold_segment)
                .filter(|s| !s.is_empty())
                .collect();
            u.set_path(&format!("/{}", folded.join("/")));
            u.as_str().trim_end_matches('/').as_bytes().to_vec()
        }
        Err(_) => url.as_bytes().to_vec(),
    }
}

fn fold_segment(seg: &str) -> String {
    let seg = seg.split(';').next().unwrap_or("");
    let b = seg.as_bytes();
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                let c = h * 16 + l;
                if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~') {
                    out.push(c as char);
                } else {
                    out.push_str(&format!("%{c:02X}"));
                }
                i += 3;
                continue;
            }
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

#[derive(Debug)]
struct Window {
    opened: Instant,
    used: u8,
}

#[derive(Debug)]
pub struct WakeLimit {
    windows: HashMap<TargetKey, Window>,
    max_targets: usize,
    /// Last time expired windows were swept, so a full table costs one pass
    /// per window and not one per new target.
    last_sweep: Option<Instant>,
}

impl WakeLimit {
    pub fn new() -> Self {
        Self::with_capacity(MAX_TARGETS)
    }

    pub fn with_capacity(max_targets: usize) -> Self {
        Self { windows: HashMap::new(), max_targets, last_sweep: None }
    }

    /// Counts one wake-up for the target at `now` and says whether it may go
    /// out. A refused wake-up is not counted.
    pub fn allow(&mut self, kind: u8, value: &[u8], now: Instant) -> bool {
        let key = target_key(kind, value);
        if let Some(w) = self.windows.get_mut(&key) {
            if now.saturating_duration_since(w.opened) >= WINDOW {
                *w = Window { opened: now, used: 1 };
                return true;
            }
            if w.used >= WAKES_PER_WINDOW {
                return false;
            }
            w.used += 1;
            return true;
        }
        if self.windows.len() >= self.max_targets {
            let due = self.last_sweep.map_or(true, |t| now.saturating_duration_since(t) >= WINDOW);
            if due {
                self.last_sweep = Some(now);
                self.windows.retain(|_, w| now.saturating_duration_since(w.opened) < WINDOW);
            }
            if self.windows.len() >= self.max_targets {
                return true;
            }
        }
        self.windows.insert(key, Window { opened: now, used: 1 });
        true
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.windows.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const APNS: u8 = 1;
    const UP: u8 = 3;

    #[test]
    fn target_budget_caps_wakeups_per_token() {
        let t0 = Instant::now();
        let mut l = WakeLimit::new();
        for i in 0..WAKES_PER_WINDOW {
            assert!(l.allow(APNS, b"token-a", t0 + Duration::from_secs(i as u64)), "wake-up {i} within budget");
        }
        assert!(!l.allow(APNS, b"token-a", t0 + Duration::from_secs(20)), "the 11th wake-up is skipped");
        assert!(!l.allow(APNS, b"token-a", t0 + Duration::from_secs(59)), "still inside the window");
        assert!(l.allow(APNS, b"token-b", t0 + Duration::from_secs(20)), "another token is untouched");
        assert!(l.allow(UP, b"token-a", t0 + Duration::from_secs(20)), "the kind is part of the key");
        assert!(l.allow(APNS, b"token-a", t0 + WINDOW), "a fresh window opens after 60 s");
    }

    #[test]
    fn a_refused_wakeup_is_not_counted_and_the_window_does_not_slide() {
        let t0 = Instant::now();
        let mut l = WakeLimit::new();
        for _ in 0..WAKES_PER_WINDOW {
            assert!(l.allow(UP, b"https://x.example/a", t0));
        }
        for s in 1..59 {
            assert!(!l.allow(UP, b"https://x.example/a", t0 + Duration::from_secs(s)));
        }
        // Refusals did not push the end of the window out.
        assert!(l.allow(UP, b"https://x.example/a", t0 + WINDOW));
    }

    #[test]
    fn a_full_table_drops_expired_windows_then_lets_new_targets_through() {
        let t0 = Instant::now();
        let mut l = WakeLimit::with_capacity(4);
        for i in 0..4u8 {
            assert!(l.allow(APNS, &[i], t0));
        }
        assert_eq!(l.len(), 4);
        // All windows alive: the new target passes without being recorded.
        assert!(l.allow(APNS, &[9], t0 + Duration::from_secs(1)));
        assert_eq!(l.len(), 4);
        for _ in 0..20 {
            assert!(l.allow(APNS, &[9], t0 + Duration::from_secs(1)), "unrecorded, so never capped");
        }
        // After the windows ran out the table makes room and records it.
        assert!(l.allow(APNS, &[9], t0 + WINDOW + Duration::from_secs(2)));
        assert_eq!(l.len(), 1);
        // Once recorded, the target is capped like any other (one used above).
        for _ in 1..WAKES_PER_WINDOW {
            assert!(l.allow(APNS, &[9], t0 + WINDOW + Duration::from_secs(3)));
        }
        assert!(!l.allow(APNS, &[9], t0 + WINDOW + Duration::from_secs(30)));
    }

    #[test]
    fn url_variants_of_one_endpoint_share_one_budget() {
        let a = canonical_up_target("https://ntfy.example/up_topic123");
        for v in [
            "https://ntfy.example/up_topic123?a=1",
            "https://ntfy.example/up_topic123?a=2&b=3",
            "https://ntfy.example/up_topic123/",
            "https://ntfy.example/up_topic123/?x",
            "https://NTFY.example:443/up_topic123",
            "https://ntfy.example/up%5Ftopic123",
            "https://ntfy.example/up_topic12%33",
            "https://ntfy.example//up_topic123",
            "https://ntfy.example/up_topic123//",
            "https://ntfy.example/up_topic123;x=1",
            "https://ntfy.example/./up_topic123",
            "https://ntfy.example/a/../up_topic123",
        ] {
            assert_eq!(canonical_up_target(v), a, "{v}");
        }
        assert_ne!(canonical_up_target("https://ntfy.example/up_other"), a);
        // A reserved character stays encoded, so it is not folded into a separator.
        assert_ne!(canonical_up_target("https://ntfy.example/up%2Ftopic123"), a);
        let t0 = Instant::now();
        let mut l = WakeLimit::new();
        for i in 0..WAKES_PER_WINDOW {
            assert!(l.allow(UP, &canonical_up_target(&format!("https://ntfy.example/up_topic123?n={i}")), t0));
        }
        assert!(!l.allow(UP, &canonical_up_target("https://ntfy.example/up_topic123?n=99"), t0));
    }

    #[test]
    fn the_key_is_a_truncated_hash_without_the_token() {
        let k = target_key(APNS, b"secret-token-bytes");
        assert_eq!(k.len(), 16);
        assert!(!k.windows(6).any(|w| w == b"secret"));
        assert_ne!(target_key(APNS, b"x"), target_key(UP, b"x"));
    }
}
