//! The stamp rules of `accountSync` (`ChatStore+SiblingSync.swift` `handleAccountSync`, PROTOCOL 11.9).
//!
//! Replacing changes (a contact's name, a block, the default) are last writer wins by the sending device's clock, per
//! object. A stamp from the future is clamped to five minutes ahead of this clock: a stolen device that is still listed
//! cannot pin an object to a stamp no later change could beat, nor empty a chat "up to" a time that has not come. The
//! stamp is stored only after the change was validated and applied.

use std::collections::HashMap;

use crate::envelope::{AccountChange, AccountSync, ContactState};

/// A change stamp is trusted at most this far ahead of this device's clock.
pub const MAX_STAMP_SKEW_MILLIS: u64 = 5 * 60 * 1000;
/// Longest message timer we accept from a sibling: the relay keeps a message at most 7 days.
pub const MAX_SYNCED_TTL: u32 = 7 * 86_400;
/// A synced block of an identity that is not a contact is applied only while the list has fewer entries.
pub const MAX_SYNCED_BLOCKS: usize = 100;

/// What to do with an incoming `accountSync` before looking at the change itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StampPlan {
    /// An older or equal change for this object was applied already (an equal stamp is the same change again).
    Stale,
    /// Apply it. `clamped_millis` is the stamp to use (and to store after a successful apply under `key`).
    Apply { clamped_millis: u64, key: Option<String> },
}

pub fn clamp_stamp(stamp_millis: u64, now_millis: u64) -> u64 {
    stamp_millis.min(now_millis.saturating_add(MAX_STAMP_SKEW_MILLIS))
}

/// The decision of `handleAccountSync` that precedes the apply: clamp the stamp, then last writer wins.
pub fn plan_stamp(sync: &AccountSync, now_millis: u64, held: impl Fn(&str) -> Option<u64>) -> StampPlan {
    let clamped = clamp_stamp(sync.stamp_millis, now_millis);
    let key = sync.last_writer_key();
    if let Some(k) = &key {
        if held(k).is_some_and(|h| h >= clamped) {
            return StampPlan::Stale;
        }
    }
    StampPlan::Apply { clamped_millis: clamped, key }
}

/// The per object stamps (`Storage.syncStamp`, the `sync_stamps` rows).
#[derive(Clone, Debug, Default)]
pub struct StampTable {
    map: HashMap<String, u64>,
}

impl StampTable {
    pub fn get(&self, key: &str) -> Option<u64> {
        self.map.get(key).copied()
    }
    pub fn set(&mut self, key: &str, stamp: u64) {
        self.map.insert(key.to_string(), stamp);
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    pub fn entries(&self) -> impl Iterator<Item = (&String, &u64)> {
        self.map.iter()
    }
    pub fn load(&mut self, rows: impl IntoIterator<Item = (String, u64)>) {
        self.map.extend(rows);
    }
}

/// A synced block of an identity is applied only for a contact we hold, or while the block list is small: a device
/// that is not what it seems cannot fill the list and the stamp table with identities nobody knows. `blocked_count` is
/// every blocked identity: blocked contacts plus blocked identities that are no contact (the same count on every platform).
pub fn block_change_allowed(identity: &[u8], own_identity: &[u8], is_contact: bool, already_blocked: bool, blocked_count: usize) -> bool {
    identity != own_identity && (is_contact || already_blocked || blocked_count < MAX_SYNCED_BLOCKS)
}

/// A contact change is applied only with a timer in `1..=7 days` and for a contact we hold (`applyContactChange`).
pub fn contact_change_valid(s: &ContactState, is_contact: bool) -> bool {
    s.ttl_seconds >= 1 && s.ttl_seconds <= MAX_SYNCED_TTL && is_contact
}

/// "Last seen" after `chatCleared` at `cutoff_secs`: never moves past now, also when no mark is held yet, because a stamp may
/// lead by a few minutes (`clearChatFromSibling`).
pub fn last_seen_after_clear(held: Option<f64>, cutoff_secs: f64, now_secs: f64) -> f64 {
    held.unwrap_or(f64::NEG_INFINITY).max(cutoff_secs.min(now_secs))
}

/// What kind of a decision the apply produced for the golden vectors: the change type byte.
pub fn change_type(c: &AccountChange) -> u8 {
    c.type_byte()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sync(stamp: u64, change: AccountChange) -> AccountSync {
        AccountSync { stamp_millis: stamp, change }
    }

    #[test]
    fn stamps_clamp_and_last_writer_wins() {
        let now = 1_000_000_000u64;
        let block = AccountChange::BlockChanged { identity: vec![5; 33], blocked: true };
        let s = sync(now + 3_600_000, block.clone());
        let p = plan_stamp(&s, now, |_| None);
        assert_eq!(p, StampPlan::Apply { clamped_millis: now + MAX_STAMP_SKEW_MILLIS, key: s.last_writer_key() });
        // The clamped stamp is what is held afterwards: the same far future change is stale, a later real one is not.
        let held = now + MAX_STAMP_SKEW_MILLIS;
        assert_eq!(plan_stamp(&s, now, |_| Some(held)), StampPlan::Stale);
        let later = sync(now + MAX_STAMP_SKEW_MILLIS + 1, block);
        assert_eq!(plan_stamp(&later, now, |_| Some(held)), StampPlan::Stale, "clamped to the same value");
        let ok_time = now + 10 * 60_000;
        assert!(matches!(plan_stamp(&later, ok_time, |_| Some(held)), StampPlan::Apply { .. }));
        // Changes that are applied once have no key and are never stale by stamp.
        let once = sync(1, AccountChange::ChatCleared { scope: vec![5; 33] });
        assert_eq!(plan_stamp(&once, now, |_| Some(u64::MAX)), StampPlan::Apply { clamped_millis: 1, key: None });
    }

    #[test]
    fn guards() {
        assert!(!block_change_allowed(&[1; 33], &[1; 33], true, false, 0));
        assert!(block_change_allowed(&[2; 33], &[1; 33], true, false, 500));
        assert!(!block_change_allowed(&[2; 33], &[1; 33], false, false, 100));
        assert!(block_change_allowed(&[2; 33], &[1; 33], false, true, 100));
        assert!(block_change_allowed(&[2; 33], &[1; 33], false, false, 99));
        let mut c = ContactState { identity: vec![2; 33], verified_at_millis: 0, muted_at_millis: 0, ttl_seconds: 0, receipts_mode: 0, name: String::new() };
        assert!(!contact_change_valid(&c, true));
        c.ttl_seconds = MAX_SYNCED_TTL + 1;
        assert!(!contact_change_valid(&c, true));
        c.ttl_seconds = MAX_SYNCED_TTL;
        assert!(contact_change_valid(&c, true) && !contact_change_valid(&c, false));
        assert_eq!(last_seen_after_clear(None, 100.0, 50.0), 50.0);
        assert_eq!(last_seen_after_clear(Some(10.0), 100.0, 50.0), 50.0);
    }
}
