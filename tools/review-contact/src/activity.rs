//! When each conversation was last used, to forget idle ones (docs/REVIEW-CONTACT.md 6). The only thing kept besides the
//! keys and sessions: an identity (or group id) and three numbers, no content.

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// First time the scope was seen (unix seconds).
    pub since: u64,
    /// Last time a message came from it.
    pub last: u64,
    /// True once it sent a message (a contact that only paired is not "talking").
    pub talked: bool,
}

#[derive(Debug, Default, Clone)]
pub struct Activity {
    map: HashMap<Vec<u8>, Seen>,
    dirty: bool,
}

/// How long each kind of scope may stay (seconds).
#[derive(Debug, Clone, Copy)]
pub struct Retention {
    /// A contact whose session never came up.
    pub unestablished: u64,
    /// A contact that paired and never wrote.
    pub silent: u64,
    /// A contact that wrote, and a group.
    pub talked: u64,
}

impl Default for Retention {
    fn default() -> Self {
        Self { unestablished: 3600, silent: 24 * 3600, talked: 14 * 24 * 3600 }
    }
}

impl Activity {
    pub fn new() -> Self {
        Self::default()
    }

    /// Note the scope; `talked` marks a message from it.
    pub fn touch(&mut self, scope: &[u8], now: u64, talked: bool) {
        let e = self.map.entry(scope.to_vec()).or_insert(Seen { since: now, last: now, talked: false });
        e.last = now;
        e.talked |= talked;
        self.dirty = true;
    }

    /// The entry of a scope, created as "seen now" when this install never saw it (a restart after an older state).
    pub fn get_or_start(&mut self, scope: &[u8], now: u64) -> Seen {
        if let Some(s) = self.map.get(scope) {
            return *s;
        }
        let s = Seen { since: now, last: now, talked: false };
        self.map.insert(scope.to_vec(), s);
        self.dirty = true;
        s
    }

    pub fn forget(&mut self, scope: &[u8]) {
        if self.map.remove(scope).is_some() {
            self.dirty = true;
        }
    }

    /// Drop every entry whose scope is not in `keep` (the contact table and the groups).
    pub fn retain_only(&mut self, keep: &std::collections::HashSet<Vec<u8>>) {
        let before = self.map.len();
        self.map.retain(|k, _| keep.contains(k));
        if self.map.len() != before {
            self.dirty = true;
        }
    }

    pub fn take_dirty(&mut self) -> bool {
        std::mem::replace(&mut self.dirty, false)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Is the scope past what [`Retention`] allows?
    pub fn expired(&mut self, scope: &[u8], is_contact: bool, session_up: bool, now: u64, r: &Retention) -> bool {
        let s = self.get_or_start(scope, now);
        let idle = now.saturating_sub(s.last);
        let age = now.saturating_sub(s.since);
        if is_contact && !session_up {
            return age > r.unestablished;
        }
        if s.talked {
            idle > r.talked
        } else {
            idle > if is_contact { r.silent } else { r.talked }
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![1u8];
        let mut keys: Vec<&Vec<u8>> = self.map.keys().collect();
        keys.sort();
        for k in keys {
            let s = self.map[k];
            out.push(k.len() as u8);
            out.extend_from_slice(k);
            out.extend_from_slice(&s.since.to_be_bytes());
            out.extend_from_slice(&s.last.to_be_bytes());
            out.push(u8::from(s.talked));
        }
        out
    }

    /// A damaged or unknown blob gives an empty table: everything is then "seen now", which only delays forgetting.
    pub fn decode(b: &[u8]) -> Self {
        let mut a = Activity::new();
        if b.first() != Some(&1) {
            return a;
        }
        let mut i = 1;
        while i < b.len() {
            let n = usize::from(b[i]);
            let end = i + 1 + n + 17;
            if end > b.len() {
                return Activity::new();
            }
            let key = b[i + 1..i + 1 + n].to_vec();
            let o = i + 1 + n;
            let since = u64::from_be_bytes(b[o..o + 8].try_into().unwrap());
            let last = u64::from_be_bytes(b[o + 8..o + 16].try_into().unwrap());
            a.map.insert(key, Seen { since, last, talked: b[o + 16] != 0 });
            i = end;
        }
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_damage() {
        let mut a = Activity::new();
        a.touch(&[5; 33], 100, true);
        a.touch(&[7; 16], 200, false);
        let b = Activity::decode(&a.encode());
        assert_eq!(b.len(), 2);
        assert_eq!(b.map[&vec![5u8; 33]], Seen { since: 100, last: 100, talked: true });
        let mut cut = a.encode();
        cut.truncate(cut.len() - 3);
        assert!(Activity::decode(&cut).is_empty(), "a damaged blob is dropped, not half read");
        assert!(Activity::decode(&[]).is_empty());
    }

    #[test]
    fn retention_rules() {
        let r = Retention::default();
        let mut a = Activity::new();
        let c = [5u8; 33];
        a.touch(&c, 0, false);
        assert!(!a.expired(&c, true, true, 3600, &r), "a silent contact stays a day");
        assert!(a.expired(&c, true, true, 24 * 3600 + 1, &r));
        assert!(a.expired(&c, true, false, 3601, &r), "a contact without a session goes after an hour");
        a.touch(&c, 10, true);
        assert!(!a.expired(&c, true, true, 13 * 24 * 3600, &r));
        assert!(a.expired(&c, true, true, 15 * 24 * 3600, &r));
        let unknown = [9u8; 33];
        assert!(!a.expired(&unknown, true, true, 10_000_000, &r), "never seen counts as seen now");
    }
}
