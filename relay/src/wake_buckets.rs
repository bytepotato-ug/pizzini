//! Time limits for offline wake-ups per chain and per recipient.
//!
//! A delivery token authorises its holder to queue frames for a recipient
//! and so to wake the recipient's device. Coalescing keeps one wake-up in
//! flight at a time, but over time nothing bounded how often a holder could
//! wake the device again, which let a contact that had been blocked keep
//! ringing it. Two token buckets close that:
//!
//!  * one per (recipient, chain): a single contact, or a single chain a
//!    contact forced into existence, can wake a device 10 times in a burst
//!    and then once every 120 s;
//!  * one per recipient: whatever the number of chains, the device is woken
//!    40 times in a burst and then once every 30 s.
//!
//! Both are taken together or not at all, so a refusal by one never spends
//! the other. The buckets count in whole milliseconds of credit, so refills
//! are exact and need no floating point. The caller passes the clock so tests
//! can steer it. Everything lives in memory: a restart opens full buckets,
//! which at worst allows one extra burst.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Burst of wake-ups one chain may cause.
pub const CHAIN_BURST: u64 = 10;
/// One wake-up is earned back this often per chain (30 an hour).
pub const CHAIN_REFILL: Duration = Duration::from_secs(120);
/// Burst of wake-ups one recipient may receive.
pub const RECIPIENT_BURST: u64 = 40;
/// One wake-up is earned back this often per recipient (120 an hour).
pub const RECIPIENT_REFILL: Duration = Duration::from_secs(30);
/// Entries kept per table. A full chain table lets the per-recipient bucket
/// alone decide; a full recipient table lets a new recipient through
/// unrecorded (fail open, like the per target budget): refusing it would let
/// a crowd of registrations silence honest devices.
pub const MAX_ENTRIES: usize = 100_000;
/// An entry unused for this long has earned its whole burst back, so dropping
/// it loses nothing.
const IDLE_DROP: Duration = Duration::from_secs(2 * 60 * 60);
/// How often a use of the table sweeps idle entries.
const SWEEP_EVERY: Duration = Duration::from_secs(60 * 60);

type ChainId = [u8; 16];

/// What a request for one wake-up came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Take {
    Granted,
    /// The bucket of the chain is empty.
    ChainEmpty,
    /// The bucket of the recipient is empty.
    RecipientEmpty,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    /// Credit in milliseconds; one wake-up costs the refill interval.
    credit_ms: u64,
    last: Instant,
}

impl Bucket {
    fn full(burst: u64, interval: Duration, now: Instant) -> Self {
        Bucket { credit_ms: burst * interval.as_millis() as u64, last: now }
    }

    fn refill(&mut self, burst: u64, interval: Duration, now: Instant) {
        let cap = burst * interval.as_millis() as u64;
        let earned = now.saturating_duration_since(self.last).as_millis() as u64;
        self.credit_ms = self.credit_ms.saturating_add(earned).min(cap);
        self.last = self.last.max(now);
    }

    /// How long until one wake-up is available.
    fn wait(&self, interval: Duration) -> Duration {
        Duration::from_millis((interval.as_millis() as u64).saturating_sub(self.credit_ms))
    }
}

#[derive(Debug)]
pub struct WakeBuckets {
    chains: HashMap<(Vec<u8>, ChainId), Bucket>,
    recipients: HashMap<Vec<u8>, Bucket>,
    chain_burst: u64,
    chain_refill: Duration,
    recipient_burst: u64,
    recipient_refill: Duration,
    max_entries: usize,
    last_sweep: Option<Instant>,
}

impl WakeBuckets {
    pub fn new() -> Self {
        Self::with_params(CHAIN_BURST, CHAIN_REFILL, RECIPIENT_BURST, RECIPIENT_REFILL, MAX_ENTRIES)
    }

    pub fn with_params(
        chain_burst: u64,
        chain_refill: Duration,
        recipient_burst: u64,
        recipient_refill: Duration,
        max_entries: usize,
    ) -> Self {
        Self {
            chains: HashMap::new(),
            recipients: HashMap::new(),
            chain_burst,
            chain_refill,
            recipient_burst,
            recipient_refill,
            max_entries,
            last_sweep: None,
        }
    }

    /// Asks for one wake-up of `recipient` caused by a token of `chain`.
    /// Takes one unit from each bucket or none.
    pub fn take(&mut self, recipient: &[u8], chain: &ChainId, now: Instant) -> Take {
        self.sweep_if_due(now);
        let (cb, cr, rb, rr) = (self.chain_burst, self.chain_refill, self.recipient_burst, self.recipient_refill);
        let chain_key = (recipient.to_vec(), *chain);
        let track_recipient = self.recipients.contains_key(recipient) || self.recipients.len() < self.max_entries;
        let track_chain = self.chains.contains_key(&chain_key) || self.chains.len() < self.max_entries;

        let mut rec = self.recipients.get(recipient).copied().unwrap_or_else(|| Bucket::full(rb, rr, now));
        rec.refill(rb, rr, now);
        let mut chn = self.chains.get(&chain_key).copied().unwrap_or_else(|| Bucket::full(cb, cr, now));
        chn.refill(cb, cr, now);

        // A table that is full of live entries leaves that bucket out.
        let rec_cost = rr.as_millis() as u64;
        let chn_cost = cr.as_millis() as u64;
        if track_recipient && rec.credit_ms < rec_cost {
            self.recipients.insert(recipient.to_vec(), rec);
            return Take::RecipientEmpty;
        }
        if track_chain && chn.credit_ms < chn_cost {
            if track_recipient {
                self.recipients.insert(recipient.to_vec(), rec);
            }
            self.chains.insert(chain_key, chn);
            return Take::ChainEmpty;
        }
        if track_recipient {
            rec.credit_ms -= rec_cost;
            self.recipients.insert(recipient.to_vec(), rec);
        }
        if track_chain {
            chn.credit_ms -= chn_cost;
            self.chains.insert(chain_key, chn);
        }
        Take::Granted
    }

    /// How long until `take` would grant a wake-up for this pair, at most
    /// `cap`.
    pub fn wait_for(&self, recipient: &[u8], chain: &ChainId, now: Instant, cap: Duration) -> Duration {
        let mut wait = Duration::ZERO;
        if let Some(b) = self.recipients.get(recipient) {
            let mut b = *b;
            b.refill(self.recipient_burst, self.recipient_refill, now);
            wait = wait.max(b.wait(self.recipient_refill));
        }
        if let Some(b) = self.chains.get(&(recipient.to_vec(), *chain)) {
            let mut b = *b;
            b.refill(self.chain_burst, self.chain_refill, now);
            wait = wait.max(b.wait(self.chain_refill));
        }
        wait.min(cap)
    }

    fn sweep_if_due(&mut self, now: Instant) {
        if self.last_sweep.map_or(false, |t| now.saturating_duration_since(t) < SWEEP_EVERY) {
            return;
        }
        self.sweep(now);
    }

    /// Drops the entries nobody has used for two hours.
    pub fn sweep(&mut self, now: Instant) {
        self.last_sweep = Some(now);
        self.chains.retain(|_, b| now.saturating_duration_since(b.last) < IDLE_DROP);
        self.recipients.retain(|_, b| now.saturating_duration_since(b.last) < IDLE_DROP);
    }

    #[cfg(test)]
    pub fn lens(&self) -> (usize, usize) {
        (self.chains.len(), self.recipients.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: &[u8] = b"recipient-1";
    const C1: ChainId = [1; 16];
    const C2: ChainId = [2; 16];

    #[test]
    fn a_chain_gets_ten_then_one_per_120_seconds() {
        let mut b = WakeBuckets::new();
        let t0 = Instant::now();
        for i in 0..10 {
            assert_eq!(b.take(R, &C1, t0), Take::Granted, "unit {i}");
        }
        assert_eq!(b.take(R, &C1, t0), Take::ChainEmpty);
        assert_eq!(b.take(R, &C1, t0 + Duration::from_secs(119)), Take::ChainEmpty);
        assert_eq!(b.take(R, &C1, t0 + Duration::from_secs(120)), Take::Granted);
        assert_eq!(b.take(R, &C1, t0 + Duration::from_secs(120)), Take::ChainEmpty);
        // Long idle never earns more than the burst.
        let later = t0 + Duration::from_secs(10_000);
        for _ in 0..10 {
            assert_eq!(b.take(R, &C1, later), Take::Granted);
        }
        assert_eq!(b.take(R, &C1, later), Take::ChainEmpty);
    }

    #[test]
    fn another_chain_of_the_same_recipient_is_not_held_up_by_the_first() {
        let mut b = WakeBuckets::new();
        let t0 = Instant::now();
        for _ in 0..10 {
            assert_eq!(b.take(R, &C1, t0), Take::Granted);
        }
        assert_eq!(b.take(R, &C1, t0), Take::ChainEmpty);
        assert_eq!(b.take(R, &C2, t0), Take::Granted);
        assert_eq!(b.take(b"recipient-2", &C1, t0), Take::Granted, "the same chain id at another recipient");
    }

    #[test]
    fn a_recipient_gets_forty_whatever_the_chains_then_one_per_30_seconds() {
        let mut b = WakeBuckets::new();
        let t0 = Instant::now();
        for n in 0..40u8 {
            assert_eq!(b.take(R, &[n; 16], t0), Take::Granted, "unit {n}");
        }
        assert_eq!(b.take(R, &[200; 16], t0), Take::RecipientEmpty);
        assert_eq!(b.take(R, &[200; 16], t0 + Duration::from_secs(29)), Take::RecipientEmpty);
        assert_eq!(b.take(R, &[200; 16], t0 + Duration::from_secs(30)), Take::Granted);
        assert_eq!(b.take(R, &[201; 16], t0 + Duration::from_secs(30)), Take::RecipientEmpty);
    }

    #[test]
    fn a_refusal_spends_nothing_of_the_other_bucket() {
        let mut b = WakeBuckets::new();
        let t0 = Instant::now();
        for _ in 0..10 {
            assert_eq!(b.take(R, &C1, t0), Take::Granted);
        }
        // 30 refused requests on the empty chain must leave 30 units to others.
        for _ in 0..30 {
            assert_eq!(b.take(R, &C1, t0), Take::ChainEmpty);
        }
        for n in 0..30u8 {
            assert_eq!(b.take(R, &[100 + n; 16], t0), Take::Granted, "unit {n}");
        }
        assert_eq!(b.take(R, &[150; 16], t0), Take::RecipientEmpty);
    }

    #[test]
    fn wait_for_names_the_slower_bucket_and_is_capped() {
        let mut b = WakeBuckets::new();
        let t0 = Instant::now();
        assert_eq!(b.wait_for(R, &C1, t0, Duration::from_secs(120)), Duration::ZERO);
        for _ in 0..10 {
            b.take(R, &C1, t0);
        }
        assert_eq!(b.wait_for(R, &C1, t0, Duration::from_secs(120)), Duration::from_secs(120));
        assert_eq!(b.wait_for(R, &C1, t0 + Duration::from_secs(100), Duration::from_secs(120)), Duration::from_secs(20));
        assert_eq!(b.wait_for(R, &C1, t0, Duration::from_secs(5)), Duration::from_secs(5));
        assert_eq!(b.wait_for(R, &C2, t0, Duration::from_secs(120)), Duration::ZERO);
    }

    #[test]
    fn idle_entries_are_swept_after_two_hours_and_only_those() {
        let mut b = WakeBuckets::new();
        let t0 = Instant::now();
        b.take(b"old", &C1, t0);
        b.take(b"young", &C1, t0 + Duration::from_secs(3600));
        b.sweep(t0 + Duration::from_secs(2 * 3600 + 1));
        assert_eq!(b.lens(), (1, 1));
        assert_eq!(b.take(b"old", &C1, t0 + Duration::from_secs(2 * 3600 + 1)), Take::Granted);
    }

    #[test]
    fn a_full_chain_table_leaves_the_decision_to_the_recipient_bucket() {
        let mut b = WakeBuckets::with_params(10, CHAIN_REFILL, 40, RECIPIENT_REFILL, 3);
        let t0 = Instant::now();
        for n in 0..3u8 {
            assert_eq!(b.take(R, &[n; 16], t0), Take::Granted);
        }
        // Chains 0..3 fill the chain table; a fourth is not tracked, so its
        // wake-ups are bounded by the recipient bucket (40, 3 used).
        let mut granted = 0;
        for _ in 0..60 {
            if b.take(R, &[9; 16], t0) == Take::Granted {
                granted += 1;
            }
        }
        assert_eq!(granted, 37);
        assert_eq!(b.lens().0, 3);
    }

    #[test]
    fn a_full_recipient_table_lets_a_new_recipient_through() {
        let mut b = WakeBuckets::with_params(10, CHAIN_REFILL, 40, RECIPIENT_REFILL, 2);
        let t0 = Instant::now();
        b.take(b"a", &C1, t0);
        b.take(b"b", &C1, t0);
        for _ in 0..50 {
            assert_eq!(b.take(b"c", &C2, t0), Take::Granted);
        }
        assert_eq!(b.lens().1, 2);
    }
}
