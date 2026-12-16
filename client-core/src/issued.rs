//! The register of the delivery chains this device issued to its contacts.
//!
//! Whoever mints a chain registers its anchor at the relays and ships the seed to the contact. Without a memory of that,
//! nothing can be replaced, withdrawn or announced again after a relay lost its state. The register keeps one row per chain
//! (never the seed, the root is all a relay needs) and the state it is in:
//!
//! * [`ChainState::Active`]: the chain the contact uses now; announced to every relay it connects to.
//! * [`ChainState::Superseded`]: replaced by a newer one. It stays valid for a grace period so tokens already in flight
//!   still pass, at most [`MAX_SUPERSEDED`] rows per (contact, device); the oldest beyond that are revoked, so a contact
//!   that forces a new chain over and over cannot make us hold an unbounded number of valid chains.
//! * [`ChainState::Revoked`]: the contact was blocked or removed (or the chain was pushed out); withdrawn at every relay on
//!   every connection until the row ages out.
//!
//! Everything here is a pure function over the list with the clock passed in, so the rules are testable without a relay.
//! Times are milliseconds since the epoch, as stored. The register is kept in `StateView::issued`, handed out whole on
//! every commit like the contacts, and it is deliberately not part of a backup or a device transfer: a restored copy is
//! older than the relay state and would announce chains that were replaced or revoked since.

/// The 16 byte identifier of a chain (the relay derives its own per relay identifier from it).
pub type ChainId = [u8; 16];

/// A superseded row is kept this long (7 days), then dropped.
pub const SUPERSEDED_TTL_MS: i64 = 7 * 24 * 3600 * 1000;
/// A revoked row is kept this long (90 days, the idle time after which a relay forgets a chain anyway), then dropped.
pub const REVOKED_TTL_MS: i64 = 90 * 24 * 3600 * 1000;
/// Most superseded rows per (contact, device).
pub const MAX_SUPERSEDED: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainState {
    Active = 0,
    Superseded = 1,
    Revoked = 2,
}

impl ChainState {
    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn from_code(code: i64) -> Option<ChainState> {
        match code {
            0 => Some(ChainState::Active),
            1 => Some(ChainState::Superseded),
            2 => Some(ChainState::Revoked),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedChain {
    pub base_chain_id: ChainId,
    /// The contact (33 byte identity) the seed was given to, and its device.
    pub owner_identity: Vec<u8>,
    pub owner_device: u8,
    pub root: [u8; 32],
    pub length: u32,
    pub step_version: u8,
    pub state: ChainState,
    pub issued_at: i64,
    pub changed_at: i64,
}

impl IssuedChain {
    /// A fresh active row.
    pub fn new(
        base_chain_id: ChainId,
        owner_identity: Vec<u8>,
        owner_device: u8,
        root: [u8; 32],
        length: u32,
        step_version: u8,
        now_ms: i64,
    ) -> Self {
        Self {
            base_chain_id,
            owner_identity,
            owner_device,
            root,
            length,
            step_version,
            state: ChainState::Active,
            issued_at: now_ms,
            changed_at: now_ms,
        }
    }
}

/// What [`supersede`] did, so the caller can tell the relays: `superseded` leave with the grace period (mode 1), `revoked`
/// leave at once (mode 0).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Replaced {
    pub superseded: Vec<ChainId>,
    pub revoked: Vec<ChainId>,
}

/// The list in the order it is stored and compared: by chain id.
pub fn normalize(rows: &mut [IssuedChain]) {
    rows.sort_by(|a, b| a.base_chain_id.cmp(&b.base_chain_id));
}

/// Record a chain that was just minted (state active), before anything is sent. A row with the same id is replaced.
pub fn issue(rows: &mut Vec<IssuedChain>, chain: IssuedChain) {
    rows.retain(|r| r.base_chain_id != chain.base_chain_id);
    rows.push(chain);
}

/// The seed did not reach the contact: the row never counted, drop it. `true` when it existed.
pub fn discard(rows: &mut Vec<IssuedChain>, id: &ChainId) -> bool {
    let before = rows.len();
    rows.retain(|r| &r.base_chain_id != id);
    rows.len() != before
}

/// The seed of `keep` reached the contact: every other active row of this contact and device becomes superseded, and
/// beyond [`MAX_SUPERSEDED`] superseded rows the oldest (by `changed_at`, then `issued_at`) are revoked.
pub fn supersede(rows: &mut [IssuedChain], owner_identity: &[u8], owner_device: u8, keep: &ChainId, now_ms: i64) -> Replaced {
    let mut out = Replaced::default();
    let same = |r: &IssuedChain| r.owner_identity == owner_identity && r.owner_device == owner_device;
    for r in rows.iter_mut().filter(|r| same(r) && r.state == ChainState::Active && &r.base_chain_id != keep) {
        r.state = ChainState::Superseded;
        r.changed_at = now_ms;
        out.superseded.push(r.base_chain_id);
    }
    let mut old: Vec<usize> = (0..rows.len()).filter(|&i| same(&rows[i]) && rows[i].state == ChainState::Superseded).collect();
    if old.len() > MAX_SUPERSEDED {
        old.sort_by_key(|&i| (rows[i].changed_at, rows[i].issued_at, rows[i].base_chain_id));
        for &i in &old[..old.len() - MAX_SUPERSEDED] {
            rows[i].state = ChainState::Revoked;
            rows[i].changed_at = now_ms;
            let id = rows[i].base_chain_id;
            out.superseded.retain(|s| s != &id);
            out.revoked.push(id);
        }
    }
    out
}

fn revoke_where(rows: &mut [IssuedChain], now_ms: i64, hit: impl Fn(&IssuedChain) -> bool) -> Vec<ChainId> {
    let mut out = Vec::new();
    for r in rows.iter_mut().filter(|r| hit(r) && r.state != ChainState::Revoked) {
        r.state = ChainState::Revoked;
        r.changed_at = now_ms;
        out.push(r.base_chain_id);
    }
    out
}

/// A contact was blocked or removed: every row of it (all devices, all states) is revoked. Rows that already were revoked
/// keep their time, so the 90 days are not started again. Returns the rows that changed.
pub fn revoke_contact(rows: &mut [IssuedChain], owner_identity: &[u8], now_ms: i64) -> Vec<ChainId> {
    revoke_where(rows, now_ms, |r| r.owner_identity == owner_identity)
}

/// One device of a contact (or of the own account) was removed: every row of that device is revoked.
pub fn revoke_device(rows: &mut [IssuedChain], owner_identity: &[u8], owner_device: u8, now_ms: i64) -> Vec<ChainId> {
    revoke_where(rows, now_ms, |r| r.owner_identity == owner_identity && r.owner_device == owner_device)
}

/// Drop rows past their time: superseded after [`SUPERSEDED_TTL_MS`], revoked after [`REVOKED_TTL_MS`]. A `changed_at` in
/// the future (the clock was set back) does not expire. Active rows never expire. Returns how many were dropped.
pub fn sweep(rows: &mut Vec<IssuedChain>, now_ms: i64) -> usize {
    let before = rows.len();
    rows.retain(|r| {
        let age = now_ms.saturating_sub(r.changed_at);
        match r.state {
            ChainState::Active => true,
            ChainState::Superseded => age < SUPERSEDED_TTL_MS,
            ChainState::Revoked => age < REVOKED_TTL_MS,
        }
    });
    before - rows.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 24 * 3600 * 1000;

    fn id(n: u8) -> ChainId {
        [n; 16]
    }

    fn who(n: u8) -> Vec<u8> {
        let mut v = vec![0x05];
        v.extend_from_slice(&[n; 32]);
        v
    }

    fn row(n: u8, owner: u8, device: u8, at: i64) -> IssuedChain {
        IssuedChain::new(id(n), who(owner), device, [n; 32], 16384, 1, at)
    }

    fn state_of(rows: &[IssuedChain], n: u8) -> ChainState {
        rows.iter().find(|r| r.base_chain_id == id(n)).unwrap().state
    }

    #[test]
    fn issuing_adds_an_active_row_and_replacing_the_same_id_keeps_one() {
        let mut rows = Vec::new();
        issue(&mut rows, row(1, 1, 1, 10));
        issue(&mut rows, row(1, 1, 1, 20));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].issued_at, 20);
        assert_eq!(rows[0].state, ChainState::Active);
    }

    #[test]
    fn a_failed_delivery_drops_the_row() {
        let mut rows = vec![row(1, 1, 1, 10), row(2, 1, 1, 11)];
        assert!(discard(&mut rows, &id(2)));
        assert!(!discard(&mut rows, &id(2)));
        assert_eq!(rows.len(), 1);
    }

    #[test]
    fn a_new_chain_supersedes_only_the_active_rows_of_the_same_contact_and_device() {
        let mut rows = vec![row(1, 1, 1, 10), row(2, 1, 2, 10), row(3, 2, 1, 10), row(4, 1, 1, 20)];
        let r = supersede(&mut rows, &who(1), 1, &id(4), 30);
        assert_eq!(r, Replaced { superseded: vec![id(1)], revoked: vec![] });
        assert_eq!(state_of(&rows, 1), ChainState::Superseded);
        assert_eq!(rows[0].changed_at, 30);
        assert_eq!(state_of(&rows, 2), ChainState::Active, "another device of the contact");
        assert_eq!(state_of(&rows, 3), ChainState::Active, "another contact");
        assert_eq!(state_of(&rows, 4), ChainState::Active, "the new chain itself");
    }

    #[test]
    fn at_most_three_superseded_rows_per_contact_and_device_the_oldest_are_revoked() {
        let mut rows = Vec::new();
        let mut now = 100;
        for n in 1..=3u8 {
            issue(&mut rows, row(n, 1, 1, now));
            supersede(&mut rows, &who(1), 1, &id(n), now);
            now += 10;
        }
        // Three issued: 1 and 2 superseded, 3 active. A fourth makes 3 superseded: three superseded, nothing revoked yet.
        issue(&mut rows, row(4, 1, 1, now));
        let r = supersede(&mut rows, &who(1), 1, &id(4), now);
        assert_eq!(r, Replaced { superseded: vec![id(3)], revoked: vec![] });
        assert_eq!(rows.iter().filter(|r| r.state == ChainState::Superseded).count(), 3);
        // The fifth pushes the oldest superseded one (1) out.
        now += 10;
        issue(&mut rows, row(5, 1, 1, now));
        let r = supersede(&mut rows, &who(1), 1, &id(5), now);
        assert_eq!(r, Replaced { superseded: vec![id(4)], revoked: vec![id(1)] });
        assert_eq!(state_of(&rows, 1), ChainState::Revoked);
        assert_eq!(rows.iter().filter(|r| r.state == ChainState::Superseded).count(), 3);
        assert_eq!(rows.iter().filter(|r| r.state == ChainState::Active).count(), 1);
        // Another device of the same contact has its own budget.
        issue(&mut rows, row(9, 1, 2, now));
        issue(&mut rows, row(10, 1, 2, now));
        let r = supersede(&mut rows, &who(1), 2, &id(10), now);
        assert_eq!(r.revoked, Vec::<ChainId>::new());
    }

    #[test]
    fn a_row_that_is_superseded_and_revoked_in_one_call_is_reported_once() {
        // Corrupt input: five active rows of one pair. All are superseded, the two oldest go on to revoked.
        let mut rows: Vec<IssuedChain> = (1..=6u8).map(|n| row(n, 1, 1, i64::from(n))).collect();
        let r = supersede(&mut rows, &who(1), 1, &id(6), 50);
        assert_eq!(r.revoked.len(), 2);
        assert_eq!(r.superseded.len(), 3);
        assert!(r.revoked.iter().all(|x| !r.superseded.contains(x)));
        assert_eq!(rows.iter().filter(|r| r.state == ChainState::Revoked).count(), 2);
        assert_eq!(rows.iter().filter(|r| r.state == ChainState::Superseded).count(), 3);
    }

    #[test]
    fn revoking_a_contact_revokes_every_state_and_device_and_keeps_old_revocation_times() {
        let mut rows = vec![row(1, 1, 1, 10), row(2, 1, 2, 10), row(3, 2, 1, 10), row(4, 1, 1, 10)];
        supersede(&mut rows, &who(1), 1, &id(4), 20);
        rows[1].state = ChainState::Revoked;
        rows[1].changed_at = 5;
        let mut changed = revoke_contact(&mut rows, &who(1), 99);
        changed.sort();
        assert_eq!(changed, vec![id(1), id(4)], "the already revoked row is not reported");
        assert!(rows.iter().filter(|r| r.owner_identity == who(1)).all(|r| r.state == ChainState::Revoked));
        assert_eq!(rows[1].changed_at, 5, "90 days are not started again");
        assert_eq!(state_of(&rows, 3), ChainState::Active);
    }

    #[test]
    fn revoking_a_device_leaves_the_other_devices() {
        let mut rows = vec![row(1, 1, 1, 10), row(2, 1, 2, 10)];
        assert_eq!(revoke_device(&mut rows, &who(1), 2, 7), vec![id(2)]);
        assert_eq!(state_of(&rows, 1), ChainState::Active);
        assert_eq!(state_of(&rows, 2), ChainState::Revoked);
    }

    #[test]
    fn superseded_rows_go_after_seven_days_and_revoked_rows_after_ninety() {
        let t0 = 1_000 * DAY;
        let mut rows = vec![row(1, 1, 1, t0), row(2, 1, 1, t0), row(3, 1, 1, t0), row(4, 1, 1, t0)];
        rows[1].state = ChainState::Superseded;
        rows[2].state = ChainState::Revoked;
        rows[3].state = ChainState::Revoked;
        rows[3].changed_at = t0 + 10 * DAY;
        // One millisecond short of the periods: nothing goes.
        assert_eq!(sweep(&mut rows, t0 + 7 * DAY - 1), 0);
        // Exactly 7 days: the superseded row goes.
        assert_eq!(sweep(&mut rows, t0 + 7 * DAY), 1);
        assert!(rows.iter().all(|r| r.base_chain_id != id(2)));
        assert_eq!(sweep(&mut rows, t0 + 90 * DAY - 1), 0);
        // Exactly 90 days after the first revocation.
        assert_eq!(sweep(&mut rows, t0 + 90 * DAY), 1);
        assert!(rows.iter().all(|r| r.base_chain_id != id(3)));
        assert_eq!(rows.len(), 2, "the active row and the later revoked one stay");
        assert_eq!(sweep(&mut rows, t0 + 10_000 * DAY), 1, "a revoked row goes in the end");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, ChainState::Active, "an active row never expires");
    }

    #[test]
    fn a_change_time_in_the_future_does_not_expire() {
        let mut rows = vec![row(1, 1, 1, 0)];
        rows[0].state = ChainState::Revoked;
        rows[0].changed_at = i64::MAX;
        assert_eq!(sweep(&mut rows, 5), 0);
    }

    #[test]
    fn states_round_trip_through_their_codes() {
        for s in [ChainState::Active, ChainState::Superseded, ChainState::Revoked] {
            assert_eq!(ChainState::from_code(i64::from(s.code())), Some(s));
        }
        assert_eq!(ChainState::from_code(3), None);
        assert_eq!(ChainState::from_code(-1), None);
    }
}
