//! Which connections the relay holds, and who gives way when it is full.
//!
//! A connection used to take one permit from a shared semaphore for its whole
//! life, and the accept loop waited for a permit when none was left. Identities
//! cost nothing to make, so a single client could hold every permit with
//! connections that say HELLO and then send a small frame now and then, and
//! every honest client was locked out until the attacker let go. Waiting is
//! the wrong answer to a full relay: a full relay now makes room.
//!
//! There are two pools:
//!
//! * **unbound**: connections that have not finished their HELLO. They hold a
//!   socket and nothing else and have `HELLO_READ_TIMEOUT` to finish. When the
//!   pool is full the oldest of them is closed for the newcomer, so an honest
//!   handshake (a few seconds) is only crowded out by a flood of new
//!   connections faster than the pool turns over.
//! * **bound**: connections whose HELLO has been verified. There is at most one
//!   per `(peer id, device id)`: a newer HELLO ends the older connection.
//!   Identities that are `New` (see `standing`) may hold at most three quarters
//!   of the pool, the last quarter is for established ones. A full pool gives up
//!   its quietest new connection first, then, for an established newcomer, its
//!   quietest established one. "Quiet" counts frames that mean something (not
//!   cover traffic, not status requests): cover traffic keeps a connection
//!   alive but does not protect it.
//!
//! The accept loop never blocks on any of this, so a signal reaches it however
//! full the relay is.
//!
//! The registry also hands out the read budget for large frames (see
//! `ReadBudget`): a frame above `LARGE_FRAME` is only read when the shared
//! budget has room, so a crowd of slow senders of large frames cannot make the
//! relay hold hundreds of megabytes of half-read frames.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use crate::out_queue::env_at_most;
use crate::standing::Tier;

/// Connections that have not finished their HELLO.
pub const UNBOUND_MAX: usize = 1024;
/// Silence after which a bound connection is closed. Both clients send cover
/// traffic after 30 s of silence, checked every 15 s, so the longest gap an
/// honest client leaves is 45 s; 300 s is more than six of those and short
/// enough that a connection that was abandoned does not hold a place for half
/// an hour.
pub const FRAME_IDLE: Duration = Duration::from_secs(300);
/// Time for the rest of a frame once its first byte has arrived: 272 KiB in 60 s
/// is 4.5 KB/s, below any usable mobile link.
pub const FRAME_BODY: Duration = Duration::from_secs(60);
/// Frames up to this size are read without drawing on the read budget.
pub const LARGE_FRAME: usize = 16 * 1024;
/// Bytes of large frames all connections may be reading or handling at once.
pub const READ_BUDGET_BYTES: usize = 96 * 1024 * 1024;
/// How long a large frame waits for room in the read budget before its
/// connection is closed.
const BUDGET_WAIT: Duration = Duration::from_secs(2);
/// One unit of the read budget.
const BUDGET_UNIT: usize = 1024;

/// The limits of the connection pools. The environment can only lower them
/// (tests and tuning); a larger value is ignored. The size of the bound pool
/// itself is `PIZZINI_RELAY_MAX_CONNS`, read by `main`.
#[derive(Clone, Copy, Debug)]
pub struct ConnLimits {
    pub bound_max: usize,
    /// Most bound connections of identities that are `New`.
    pub new_max: usize,
    pub unbound_max: usize,
    pub idle: Duration,
    pub body: Duration,
    pub read_budget_bytes: usize,
}

impl ConnLimits {
    pub fn new(bound_max: usize) -> Self {
        let bound_max = bound_max.max(1);
        Self {
            bound_max,
            new_max: (bound_max - bound_max / 4).max(1),
            unbound_max: UNBOUND_MAX,
            idle: FRAME_IDLE,
            body: FRAME_BODY,
            read_budget_bytes: READ_BUDGET_BYTES,
        }
    }

    pub fn from_env(bound_max: usize) -> Self {
        let mut l = Self::new(bound_max);
        l.unbound_max = env_at_most("PIZZINI_RELAY_MAX_UNBOUND", UNBOUND_MAX as u64) as usize;
        l.idle = Duration::from_secs(env_at_most("PIZZINI_RELAY_IDLE_SECS", FRAME_IDLE.as_secs()));
        l.body = Duration::from_secs(env_at_most("PIZZINI_RELAY_BODY_SECS", FRAME_BODY.as_secs()));
        l.read_budget_bytes = env_at_most("PIZZINI_RELAY_READ_BUDGET_BYTES", READ_BUDGET_BYTES as u64) as usize;
        l
    }
}

/// What the registry did under pressure since the relay started. Counted, never
/// attributed.
#[derive(Default)]
pub struct ConnStats {
    /// Warning fields: they only count pressure on the shared pools.
    pub evicted_unbound: AtomicU64,
    pub evicted_new: AtomicU64,
    pub evicted_established: AtomicU64,
    pub refused: AtomicU64,
    /// Connections ended because their outbound backlog stayed above half of
    /// its limit.
    pub out_congested_kills: AtomicU64,
    /// Information fields: they may be non-zero on a quiet relay.
    pub route_replaced: AtomicU64,
    pub idle_closed: AtomicU64,
    pub seeds_dropped: AtomicU64,
    /// REGISTER_PUSH frames past a connection's budget.
    pub register_push_dropped: AtomicU64,
    /// HELLOs whose proof of possession failed.
    pub hello_refused_proof: AtomicU64,
    /// HELLOs refused by the post-quantum pin.
    pub hello_refused_pin: AtomicU64,
    /// HELLOs refused by device authentication.
    pub hello_refused_device: AtomicU64,
    /// v3 or v4 HELLOs refused because v5 is required.
    pub hello_refused_v5: AtomicU64,
    /// Streams refused before or at the HELLO for another reason.
    pub hello_refused_other: AtomicU64,
    /// Connections that sent nothing within the HELLO time limit.
    pub first_byte_timeouts: AtomicU64,
    /// Connections that began but did not finish the HELLO in time.
    pub hello_timeouts: AtomicU64,
    /// Connections closed without a byte (probes do this).
    pub closed_before_first_byte: AtomicU64,
    /// Admitted connections that ended with an error.
    pub connection_errors: AtomicU64,
    /// Frames dropped because they could not be read.
    pub malformed_frames: AtomicU64,
    /// Frames naming a sender other than the connection.
    pub spoofed_from: AtomicU64,
    /// Bundle requests without a valid proof.
    pub hashcash_invalid: AtomicU64,
    /// Bundle requests with a version 1 proof while that is refused.
    pub hashcash_v1_refused: AtomicU64,
    /// Bundle requests admitted with a version 1 proof.
    pub hashcash_v1_accepted: AtomicU64,
    /// Bundle requests past an hourly limit.
    pub hourly_limited: AtomicU64,
    /// Chain registrations that contradict a registered chain.
    pub register_conflict: AtomicU64,
    /// Chain registrations with an unusable length, device or version.
    pub register_refused: AtomicU64,
}

/// What the stores and the accept loop did under pressure, gathered for the
/// report line next to the connection counters. All are totals since the start.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StoreCounts {
    pub push_ok: u64,
    pub push_removed: u64,
    pub push_failed: u64,
    pub push_auth_rejected: u64,
    pub journal_damaged_bytes: u64,
    pub persist_failures: u64,
    /// Offline pool: frames given up for room, frames turned away (warning
    /// fields) and frames given up because their own queue was full (not a
    /// sign of pressure on the relay).
    pub pool_evicted: u64,
    pub pool_refused: u64,
    pub queue_evicted: u64,
    /// Delivery chains given up for room in the register.
    pub chains_evicted: u64,
    /// Post-quantum pins and device-auth records given up for room.
    pub pins_evicted: u64,
    pub auth_evicted: u64,
    /// Push registrations given up for room or turned away.
    pub push_evicted: u64,
    pub push_refused: u64,
    /// Failed accepts.
    pub accept_errors: u64,
}

impl ConnStats {
    /// The counters as one report line, warning fields first. A warning field
    /// counts pressure on a global limit and stays at zero on a relay that is
    /// not under attack; the fields after `| info:` may be non-zero in normal
    /// use (a phone that reconnects, a recipient that was offline for long).
    pub fn line(&self, stores: &StoreCounts) -> String {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        format!(
            "conn_evicted_unbound={} conn_evicted_new={} conn_evicted_established={} conn_refused={} pool_evicted={} pool_refused={} chains_evicted={} pins_evicted={} auth_evicted={} push_evicted={} push_refused={} accept_errors={} out_congested_kills={} journal_damaged_bytes={} persist_failures={} push_auth_rejected={} | info: route_replaced={} idle_closed={} seeds_dropped={} queue_evicted={} register_push_dropped={} push_ok={} push_removed={} push_failed={} hello_refused_proof={} hello_refused_pin={} hello_refused_device={} hello_refused_v5={} hello_refused_other={} first_byte_timeouts={} hello_timeouts={} closed_before_first_byte={} connection_errors={} malformed_frames={} spoofed_from={} hashcash_invalid={} hashcash_v1_refused={} hashcash_v1_accepted={} hourly_limited={} register_conflict={} register_refused={}",
            g(&self.evicted_unbound),
            g(&self.evicted_new),
            g(&self.evicted_established),
            g(&self.refused),
            stores.pool_evicted,
            stores.pool_refused,
            stores.chains_evicted,
            stores.pins_evicted,
            stores.auth_evicted,
            stores.push_evicted,
            stores.push_refused,
            stores.accept_errors,
            g(&self.out_congested_kills),
            stores.journal_damaged_bytes,
            stores.persist_failures,
            stores.push_auth_rejected,
            g(&self.route_replaced),
            g(&self.idle_closed),
            g(&self.seeds_dropped),
            stores.queue_evicted,
            g(&self.register_push_dropped),
            stores.push_ok,
            stores.push_removed,
            stores.push_failed,
            g(&self.hello_refused_proof),
            g(&self.hello_refused_pin),
            g(&self.hello_refused_device),
            g(&self.hello_refused_v5),
            g(&self.hello_refused_other),
            g(&self.first_byte_timeouts),
            g(&self.hello_timeouts),
            g(&self.closed_before_first_byte),
            g(&self.connection_errors),
            g(&self.malformed_frames),
            g(&self.spoofed_from),
            g(&self.hashcash_invalid),
            g(&self.hashcash_v1_refused),
            g(&self.hashcash_v1_accepted),
            g(&self.hourly_limited),
            g(&self.register_conflict),
            g(&self.register_refused),
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The connection was closed to make room before it finished its HELLO.
    Evicted,
    /// The pool is full of connections that outrank this one.
    Full,
}

struct Bound {
    kill: Arc<Notify>,
    tier: Tier,
    since: Instant,
    last_real: Arc<AtomicU64>,
    key: Vec<u8>,
}

#[derive(Default)]
struct Inner {
    /// Ascending id is ascending age.
    unbound: BTreeMap<u64, Arc<Notify>>,
    bound: HashMap<u64, Bound>,
    by_key: HashMap<Vec<u8>, u64>,
    new_count: usize,
    next_id: u64,
}

impl Inner {
    /// The bound connection that has had no real frame for the longest time,
    /// among those of `tier`; among equals the oldest.
    fn quietest(&self, tier: Tier) -> Option<u64> {
        self.bound
            .iter()
            .filter(|(_, b)| b.tier == tier)
            .min_by_key(|(id, b)| (b.last_real.load(Ordering::Relaxed), b.since, **id))
            .map(|(id, _)| *id)
    }

    fn remove_bound(&mut self, id: u64) -> Option<Bound> {
        let b = self.bound.remove(&id)?;
        if b.tier == Tier::New {
            self.new_count -= 1;
        }
        if self.by_key.get(&b.key) == Some(&id) {
            self.by_key.remove(&b.key);
        }
        Some(b)
    }
}

pub struct ConnRegistry {
    inner: Mutex<Inner>,
    limits: ConnLimits,
    pub stats: ConnStats,
    started: Instant,
    budget: ReadBudget,
}

impl ConnRegistry {
    pub fn new(limits: ConnLimits) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Inner::default()),
            budget: ReadBudget::new(limits.read_budget_bytes, BUDGET_WAIT),
            limits,
            stats: ConnStats::default(),
            started: Instant::now(),
        })
    }

    pub fn limits(&self) -> &ConnLimits {
        &self.limits
    }

    pub fn budget(&self) -> &ReadBudget {
        &self.budget
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Register a connection that has just been accepted. If the unbound pool
    /// is full its oldest connection is told to close. The returned guard
    /// removes the connection from the registry however it ends.
    pub fn admit_unbound(self: &Arc<Self>) -> (ConnGuard, Arc<Notify>) {
        let kill = Arc::new(Notify::new());
        let mut g = self.lock();
        if g.unbound.len() >= self.limits.unbound_max {
            if let Some((_, old)) = g.unbound.pop_first() {
                old.notify_one();
                self.stats.evicted_unbound.fetch_add(1, Ordering::Relaxed);
            }
        }
        g.next_id += 1;
        let id = g.next_id;
        g.unbound.insert(id, kill.clone());
        (ConnGuard { reg: self.clone(), id }, kill)
    }

    /// Move a connection whose HELLO has been verified into the bound pool,
    /// under the `(peer id, device id)` key it spoke for. Another connection
    /// under the same key is ended, and a full pool gives up its quietest
    /// connection of lower or equal standing, see the module comment.
    pub fn bind(&self, guard: &ConnGuard, key: Vec<u8>, tier: Tier, kill: Arc<Notify>) -> Result<Activity, Refused> {
        let mut g = self.lock();
        if g.unbound.remove(&guard.id).is_none() {
            return Err(Refused::Evicted);
        }
        if let Some(old) = g.by_key.get(&key).copied() {
            if let Some(b) = g.remove_bound(old) {
                b.kill.notify_one();
                self.stats.route_replaced.fetch_add(1, Ordering::Relaxed);
            }
        }
        let at_new_limit = tier == Tier::New && g.new_count >= self.limits.new_max;
        if at_new_limit || g.bound.len() >= self.limits.bound_max {
            // A new identity at its own limit only displaces another new one.
            // Otherwise a full pool gives up a new connection first and an
            // established newcomer may then displace an established one.
            let victim = if at_new_limit {
                g.quietest(Tier::New)
            } else {
                g.quietest(Tier::New).or_else(|| if tier == Tier::Established { g.quietest(Tier::Established) } else { None })
            };
            let Some(v) = victim else {
                self.stats.refused.fetch_add(1, Ordering::Relaxed);
                return Err(Refused::Full);
            };
            if let Some(b) = g.remove_bound(v) {
                b.kill.notify_one();
                let counter = if b.tier == Tier::New { &self.stats.evicted_new } else { &self.stats.evicted_established };
                counter.fetch_add(1, Ordering::Relaxed);
            }
        }
        let last_real = Arc::new(AtomicU64::new(self.started.elapsed().as_secs()));
        if tier == Tier::New {
            g.new_count += 1;
        }
        g.by_key.insert(key.clone(), guard.id);
        g.bound.insert(
            guard.id,
            Bound { kill, tier, since: Instant::now(), last_real: last_real.clone(), key },
        );
        Ok(Activity { last_real, started: self.started })
    }

    /// `(unbound, bound, bound of new identities)`.
    #[cfg(test)]
    pub fn counts(&self) -> (usize, usize, usize) {
        let g = self.lock();
        (g.unbound.len(), g.bound.len(), g.new_count)
    }
}

/// Keeps one connection in the registry. Dropping it takes the connection out
/// of whichever pool it is in.
pub struct ConnGuard {
    reg: Arc<ConnRegistry>,
    id: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut g = self.reg.lock();
        g.unbound.remove(&self.id);
        g.remove_bound(self.id);
    }
}

/// When a bound connection last did something that counts for staying in the
/// pool.
#[derive(Clone)]
pub struct Activity {
    last_real: Arc<AtomicU64>,
    started: Instant,
}

impl Activity {
    /// A frame that means something arrived (anything but cover traffic and
    /// status requests).
    pub fn real(&self) {
        self.last_real.store(self.started.elapsed().as_secs(), Ordering::Relaxed);
    }
}

/// Room for the large frames being read or handled at any time. A frame above
/// `LARGE_FRAME` holds one unit per KiB from the moment its body is about to be
/// read until its handling is over. Connections of new identities may hold a
/// quarter of it, so a crowd of them cannot make an honest large frame wait.
pub struct ReadBudget {
    all: Arc<Semaphore>,
    new: Arc<Semaphore>,
    wait: Duration,
}

/// Returned to the budget when dropped.
#[derive(Debug)]
pub struct BudgetGuard {
    _all: OwnedSemaphorePermit,
    _new: Option<OwnedSemaphorePermit>,
}

impl ReadBudget {
    pub(crate) fn new(bytes: usize, wait: Duration) -> Self {
        let units = (bytes / BUDGET_UNIT).max(1);
        Self { all: Arc::new(Semaphore::new(units)), new: Arc::new(Semaphore::new((units / 4).max(1))), wait }
    }

    /// Room for a frame of `len` bytes, waiting at most two seconds; `None` if
    /// there is none and the connection should be closed.
    pub async fn acquire(&self, len: usize, new: bool) -> Option<BudgetGuard> {
        self.acquire_within(len, new, self.wait).await
    }

    async fn acquire_within(&self, len: usize, new: bool, wait: Duration) -> Option<BudgetGuard> {
        let units = u32::try_from(len.div_ceil(BUDGET_UNIT)).ok()?;
        tokio::time::timeout(wait, async {
            let n = if new { Some(self.new.clone().acquire_many_owned(units).await.ok()?) } else { None };
            let a = self.all.clone().acquire_many_owned(units).await.ok()?;
            Some(BudgetGuard { _all: a, _new: n })
        })
        .await
        .ok()
        .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The report line keeps its field order: warning fields before the bar,
    /// information fields after it, one `name=value` per field.
    #[test]
    fn the_report_line_lists_warning_fields_before_the_bar() {
        let reg = small();
        reg.stats.evicted_new.store(2, Ordering::Relaxed);
        reg.stats.out_congested_kills.store(3, Ordering::Relaxed);
        reg.stats.idle_closed.store(4, Ordering::Relaxed);
        let stores = StoreCounts { pool_evicted: 5, chains_evicted: 6, accept_errors: 7, queue_evicted: 8, push_ok: 9, push_auth_rejected: 10, ..Default::default() };
        let line = reg.stats.line(&stores);
        let (warn, info) = line.split_once(" | info: ").expect("the bar");
        for field in ["conn_evicted_new=2", "pool_evicted=5", "chains_evicted=6", "accept_errors=7", "out_congested_kills=3", "conn_refused=0", "journal_damaged_bytes=0", "persist_failures=0", "push_auth_rejected=10", "pins_evicted=0", "push_evicted=0"] {
            assert!(warn.split(' ').any(|f| f == field), "{field} in {warn}");
        }
        for field in ["idle_closed=4", "queue_evicted=8", "push_ok=9", "push_removed=0", "push_failed=0", "route_replaced=0", "seeds_dropped=0", "hello_refused_v5=0", "connection_errors=0", "register_refused=0"] {
            assert!(info.split(' ').any(|f| f == field), "{field} in {info}");
        }
        assert!(!warn.contains("idle_closed") && !warn.contains("queue_evicted"));
    }

    /// `bound_max` 8, `new_max` 6, `unbound_max` 4.
    fn small() -> Arc<ConnRegistry> {
        let mut l = ConnLimits::new(8);
        l.unbound_max = 4;
        assert_eq!(l.new_max, 6);
        ConnRegistry::new(l)
    }

    struct Conn {
        guard: ConnGuard,
        kill: Arc<Notify>,
        act: Activity,
    }

    fn bind(reg: &Arc<ConnRegistry>, key: u8, tier: Tier) -> Result<Conn, Refused> {
        let (guard, kill) = reg.admit_unbound();
        let act = reg.bind(&guard, vec![key], tier, kill.clone())?;
        Ok(Conn { guard, kill, act })
    }

    /// True if a kill notification is waiting (it is consumed).
    fn killed(c: &Conn) -> bool {
        is_ready(c.kill.notified())
    }

    /// Poll a future once; true if it is already ready.
    fn is_ready<F: std::future::Future>(f: F) -> bool {
        let mut f = std::pin::pin!(f);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        f.as_mut().poll(&mut cx).is_ready()
    }

    #[test]
    fn a_new_connection_over_the_share_of_new_ones_drops_the_quietest_new_one() {
        let reg = small();
        let conns: Vec<Conn> = (0..6).map(|i| bind(&reg, i, Tier::New).unwrap()).collect();
        let _est: Vec<Conn> = (10..12).map(|i| bind(&reg, i, Tier::Established).unwrap()).collect();
        assert_eq!(reg.counts(), (0, 8, 6));
        // All start in the same second, so the oldest is the quietest.
        let _newcomer = bind(&reg, 20, Tier::New).unwrap();
        assert!(killed(&conns[0]));
        assert!(!killed(&conns[1]));
        assert_eq!(reg.counts(), (0, 8, 6));
        assert_eq!(reg.stats.evicted_new.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn an_established_newcomer_takes_the_place_of_a_new_one() {
        let reg = small();
        let conns: Vec<Conn> = (0..6).map(|i| bind(&reg, i, Tier::New).unwrap()).collect();
        let _est: Vec<Conn> = (10..12).map(|i| bind(&reg, i, Tier::Established).unwrap()).collect();
        let _newcomer = bind(&reg, 30, Tier::Established).unwrap();
        assert!(killed(&conns[0]));
        assert_eq!(reg.counts(), (0, 8, 5));
        assert_eq!(reg.stats.evicted_new.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn nobody_new_can_take_a_place_from_an_established_connection() {
        let reg = small();
        let est: Vec<Conn> = (0..8).map(|i| bind(&reg, i, Tier::Established).unwrap()).collect();
        assert_eq!(bind(&reg, 50, Tier::New).err(), Some(Refused::Full));
        assert!(est.iter().all(|c| !killed(c)));
        // An established newcomer replaces the quietest established one.
        est[0].act.real();
        let _n = bind(&reg, 51, Tier::Established).unwrap();
        assert_eq!(reg.counts().1, 8);
        assert_eq!(reg.stats.evicted_established.load(Ordering::Relaxed), 1);
        assert_eq!(reg.stats.refused.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn the_oldest_unbound_connection_is_told_to_close() {
        let reg = small();
        let held: Vec<(ConnGuard, Arc<Notify>)> = (0..4).map(|_| reg.admit_unbound()).collect();
        let (_g5, _k5) = reg.admit_unbound();
        assert!(is_ready(held[0].1.notified()));
        assert!(!is_ready(held[1].1.notified()));
        // The one that was closed cannot bind any more.
        let r = reg.bind(&held[0].0, vec![1], Tier::New, held[0].1.clone());
        assert_eq!(r.err(), Some(Refused::Evicted));
        assert_eq!(reg.counts().0, 4);
    }

    #[test]
    fn a_second_connection_for_one_key_ends_the_first() {
        let reg = small();
        let a = bind(&reg, 7, Tier::New).unwrap();
        let b = bind(&reg, 7, Tier::New).unwrap();
        assert!(killed(&a));
        assert!(!killed(&b));
        assert_eq!(reg.counts(), (0, 1, 1));
        // The older connection ending later does not take the newer one's key away.
        drop(a.guard);
        assert_eq!(reg.counts(), (0, 1, 1));
        let c = bind(&reg, 7, Tier::New).unwrap();
        assert!(killed(&b));
        assert_eq!(reg.counts(), (0, 1, 1));
        drop(b);
        drop(c);
        assert_eq!(reg.counts(), (0, 0, 0));
    }

    #[test]
    fn real_frames_protect_a_connection_cover_traffic_does_not() {
        let reg = small();
        let conns: Vec<Conn> = (0..6).map(|i| bind(&reg, i, Tier::New).unwrap()).collect();
        // Fake the passing of time by making the first connection look as if it
        // had been active more recently than the others.
        conns[0].act.last_real.store(100, Ordering::Relaxed);
        for c in &conns[1..] {
            c.act.last_real.store(50, Ordering::Relaxed);
        }
        let _n = bind(&reg, 40, Tier::New).unwrap();
        assert!(!killed(&conns[0]));
        assert!(killed(&conns[1]));
    }

    #[test]
    fn dropping_the_guard_frees_the_place_however_the_connection_ends() {
        let reg = small();
        let c = bind(&reg, 1, Tier::Established).unwrap();
        let (u, _k) = reg.admit_unbound();
        assert_eq!(reg.counts(), (1, 1, 0));
        drop(c);
        drop(u);
        assert_eq!(reg.counts(), (0, 0, 0));
    }

    #[tokio::test]
    async fn the_read_budget_is_shared_and_new_identities_have_a_quarter() {
        let b = ReadBudget::new(400 * 1024, BUDGET_WAIT);
        let wait = Duration::from_millis(50);
        let a = b.acquire_within(100 * 1024, true, wait).await.expect("a quarter is 100 units");
        // A second new frame does not fit into the quarter, an established one does.
        assert!(b.acquire_within(1024, true, wait).await.is_none());
        let e = b.acquire_within(250 * 1024, false, wait).await.expect("established frames use the rest");
        assert!(b.acquire_within(100 * 1024, false, wait).await.is_none());
        drop(a);
        let _again = b.acquire_within(40 * 1024, false, wait).await.expect("room again after a frame is done");
        drop(e);
    }
}
