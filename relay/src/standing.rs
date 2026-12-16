//! How long the relay has known an identity: its standing.
//!
//! An identity costs nothing to make, so the relay cannot tell an honest
//! account from one of ten thousand made up in a minute. What it can tell is
//! how long it has been seen. An identity that said HELLO on four different UTC
//! days is `Established`; every other is `New`. Under pressure the shared
//! tables and pools give way to the established first, and a crowd of new
//! identities can only crowd out other new ones. A new honest account gets
//! the service it needs when the relay is not under attack, and a best effort
//! while it is.
//!
//! Days are counted on the relay's own clock, never from a time the client
//! put into its HELLO, and a clock that runs backwards changes nothing.
//! Everything here is a pure function of the stored record and an injected
//! time, so it is tested without waiting.

/// Distinct UTC days an identity must have been seen on to be established.
pub const ESTABLISHED_DAYS: u16 = 4;

const SECS_PER_DAY: u64 = 24 * 60 * 60;

/// Records each identity table (device keys, post-quantum pins) may hold. A peer
/// needs valid signatures to get a record, and a record is a few hundred bytes at
/// most, so memory and disk stay under 40 MB. At the limit a new peer still gets
/// its record: the table gives up one batch of older ones (see `pick_victims`).
pub const MAX_PEERS: usize = 50_000;

/// The table limit in force: `MAX_PEERS`, or less when the environment asks
/// for less (tests and small hosts; it can never raise the limit).
pub fn max_peers_from_env() -> usize {
    crate::out_queue::env_at_most("PIZZINI_RELAY_MAX_PEERS", MAX_PEERS as u64) as usize
}

/// How many records a full table gives up at once: one hundredth of the limit,
/// at least one. A batch keeps the selection, which looks at every record,
/// off the path of each new identity.
pub fn eviction_batch(max: usize) -> usize {
    (max / 100).max(1)
}

/// The `n` candidates to give up first: the lowest rank (a class, then the
/// time of the last HELLO, oldest first). `n` is cut to what there is.
pub fn pick_victims<K: Clone>(mut candidates: Vec<((u8, u64), &K)>, n: usize) -> Vec<K> {
    let n = n.min(candidates.len());
    if n == 0 {
        return Vec::new();
    }
    if n < candidates.len() {
        candidates.select_nth_unstable_by_key(n - 1, |(rank, _)| *rank);
    }
    candidates[..n].iter().map(|(_, k)| (*k).clone()).collect()
}

/// How full a table is, in whole percent of its limit.
pub fn fill_percent(len: usize, max: usize) -> usize {
    len.saturating_mul(100) / max.max(1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    New,
    Established,
}

impl Tier {
    pub fn is_new(self) -> bool {
        self == Tier::New
    }
}

/// The days one identity has been seen on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// Unix time of the first sighting (0: never seen).
    pub first: u64,
    /// UTC day number of the last counted sighting.
    pub last_day: u32,
    /// How many distinct days were counted.
    pub days: u16,
}

impl Seen {
    /// A record from before standing was kept. Every identity the relay
    /// holds at that point comes from the internal test groups, so they all
    /// start established; the new fields are additive, a relay that does not
    /// know them ignores them.
    pub fn legacy(last_seen: u64) -> Seen {
        Seen { first: last_seen, last_day: (last_seen / SECS_PER_DAY) as u32, days: ESTABLISHED_DAYS }
    }

    /// Count a sighting at `now`. A day counts once; a time on or before the
    /// last counted day (a clock set back) changes nothing.
    pub fn touch(&mut self, now: u64) {
        let day = (now / SECS_PER_DAY) as u32;
        if self.days == 0 {
            *self = Seen { first: now, last_day: day, days: 1 };
        } else if day > self.last_day {
            self.days = self.days.saturating_add(1);
            self.last_day = day;
        }
    }

    pub fn tier(&self) -> Tier {
        if self.days >= ESTABLISHED_DAYS {
            Tier::Established
        } else {
            Tier::New
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_distinct_days_make_an_identity_established() {
        let mut s = Seen::default();
        let mut tiers = Vec::new();
        let mut days = Vec::new();
        for now in [100u64, 200, 86_500, 259_300, 345_700] {
            s.touch(now);
            days.push(s.days);
            tiers.push(s.tier());
        }
        assert_eq!(days, [1, 1, 2, 3, 4]);
        assert_eq!(tiers, [Tier::New, Tier::New, Tier::New, Tier::New, Tier::Established]);
    }

    #[test]
    fn a_clock_set_back_changes_nothing() {
        let mut s = Seen::default();
        s.touch(345_700);
        let before = s;
        s.touch(50);
        s.touch(345_000);
        assert_eq!(s, before);
    }

    #[test]
    fn many_sightings_on_one_day_count_once() {
        let mut s = Seen::default();
        for i in 0..1000 {
            s.touch(10_000 + i);
        }
        assert_eq!(s.days, 1);
        assert!(s.tier().is_new());
    }

    #[test]
    fn the_day_count_does_not_overflow() {
        let mut s = Seen { first: 1, last_day: 1, days: u16::MAX };
        s.touch(10 * SECS_PER_DAY);
        assert_eq!(s.days, u16::MAX);
        assert_eq!(s.tier(), Tier::Established);
    }

    #[test]
    fn the_victims_are_the_lowest_ranks_and_a_batch_is_at_least_one() {
        assert_eq!(eviction_batch(50_000), 500);
        assert_eq!(eviction_batch(100), 1);
        assert_eq!(eviction_batch(5), 1);
        let keys: Vec<u8> = (0..10).collect();
        let cands: Vec<((u8, u64), &u8)> = keys.iter().map(|k| (((*k % 2), 100 - u64::from(*k)), k)).collect();
        let mut v = pick_victims(cands.clone(), 3);
        v.sort();
        // Class 0 holds 0, 2, 4, 6, 8; the oldest of those (smallest time) are 8, 6, 4.
        assert_eq!(v, vec![4, 6, 8]);
        assert_eq!(pick_victims(cands.clone(), 99).len(), 10);
        assert!(pick_victims(cands, 0).is_empty());
        assert_eq!(fill_percent(40_000, 50_000), 80);
    }

    #[test]
    fn a_record_from_before_standing_was_kept_is_established() {
        let s = Seen::legacy(1_000_000);
        assert_eq!(s.tier(), Tier::Established);
        assert_eq!(s.days, ESTABLISHED_DAYS);
        // The same day does not add one, the next does.
        let mut t = s;
        t.touch(1_000_001);
        assert_eq!(t.days, ESTABLISHED_DAYS);
        t.touch(1_000_000 + SECS_PER_DAY);
        assert_eq!(t.days, ESTABLISHED_DAYS + 1);
    }
}
