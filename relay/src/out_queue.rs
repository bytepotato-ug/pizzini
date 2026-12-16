//! Bounded outbound queue of one connection.
//!
//! Every frame the relay sends to a connected client goes through one of
//! these queues and is written by one writer task per connection. The queue
//! used to be an unbounded channel: a peer that stopped reading (or read very
//! slowly) blocked the writer on a full socket while the relay kept filling
//! the channel, so a single connection could grow the process without limit.
//!
//! The queue is now bounded three ways:
//!   * per connection, in frames (channel capacity) and in bytes,
//!   * across all connections, in bytes, with a smaller share for connections
//!     of identities that are not yet established (`neu`), so a crowd of
//!     fresh, non-reading identities cannot use up the budget that honest
//!     recipients need for online delivery,
//!   * in time: one frame must be written within `write_stall`, otherwise the
//!     connection is ended.
//!
//! A frame that does not fit is handed back to the caller, which puts it into
//! the offline queue (it is never lost here). Frames that were already queued
//! when the connection ends are collected by `take_unwritten` and put back
//! into the offline queue by the connection task. A refused delivery marks the
//! connection `congested`: from then on every new frame for it takes the
//! offline queue as well, until the pump (`main.rs`) has emptied that queue
//! again. That keeps the order of frames intact, because a later, smaller frame
//! can never overtake an earlier one that was refused.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, Notify};

use crate::devices;
use crate::standing::Tier;

/// Bytes one connection may have queued for writing.
pub const OUT_QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// Frames one connection may have queued for writing.
pub const OUT_QUEUE_FRAMES: usize = 256;
/// Bytes all connections together may have queued for writing.
pub const OUT_GLOBAL_BYTES: usize = 96 * 1024 * 1024;
/// How long one frame may take to be written before the connection is ended:
/// 272 KiB at 2.3 KB/s.
pub const WRITE_STALL: Duration = Duration::from_secs(120);
/// A connection whose own backlog stays above half of its limit for this long
/// is ended. While the shared budget is nearly used up the bar is lower, see
/// `OutHandle::over_limit`.
pub const OVERLOAD_WINDOW: Duration = Duration::from_secs(60);
/// How often the pump and the overload guard look at a connection.
pub const TICK: Duration = Duration::from_secs(2);

/// The limits of the outbound queues. The environment can only lower them
/// (tests and tuning); a larger value is ignored.
#[derive(Clone, Copy, Debug)]
pub struct OutLimits {
    pub conn_bytes: usize,
    pub frames: usize,
    pub global_bytes: usize,
    /// Share of `global_bytes` that connections of new identities may use.
    pub global_neu_bytes: usize,
    pub write_stall: Duration,
}

impl OutLimits {
    pub fn new(conn_bytes: usize, frames: usize, global_bytes: usize, write_stall: Duration) -> Self {
        Self { conn_bytes, frames, global_bytes, global_neu_bytes: global_bytes / 4, write_stall }
    }

    pub fn from_env() -> Self {
        let conn = env_at_most("PIZZINI_RELAY_OUT_QUEUE_BYTES", OUT_QUEUE_BYTES as u64) as usize;
        let global = env_at_most("PIZZINI_RELAY_OUT_GLOBAL_BYTES", OUT_GLOBAL_BYTES as u64) as usize;
        let stall = env_at_most("PIZZINI_RELAY_WRITE_STALL_SECS", WRITE_STALL.as_secs());
        Self::new(conn, OUT_QUEUE_FRAMES, global, Duration::from_secs(stall))
    }
}

/// `name` from the environment if it parses to a positive number, never more
/// than `max`; otherwise `max`.
pub(crate) fn env_at_most(name: &str, max: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .map(|v| v.min(max))
        .unwrap_or(max)
}

/// The budget all connections share, and the source of new queues.
pub struct OutPool {
    limits: OutLimits,
    all: AtomicUsize,
    neu: AtomicUsize,
}

impl OutPool {
    pub fn new(limits: OutLimits) -> Arc<Self> {
        Arc::new(Self { limits, all: AtomicUsize::new(0), neu: AtomicUsize::new(0) })
    }

    pub fn limits(&self) -> &OutLimits {
        &self.limits
    }

    /// Bytes currently held by all queues.
    #[cfg(test)]
    pub fn queued_bytes(&self) -> usize {
        self.all.load(Ordering::SeqCst)
    }

    /// A queue for one connection speaking `version`. `neu` marks a connection
    /// of an identity that is not yet established: it counts against the
    /// smaller shared share as well.
    pub fn channel(self: &Arc<Self>, neu: bool, version: u8) -> (OutHandle, OutReceiver) {
        let (tx, rx) = mpsc::channel(self.limits.frames);
        let shared = Arc::new(Shared {
            bytes: AtomicUsize::new(0),
            congested: AtomicBool::new(false),
            wake: Notify::new(),
            unwritten: std::sync::Mutex::new(None),
            settled: Notify::new(),
        });
        let handle = OutHandle { tx, shared: shared.clone(), pool: self.clone(), neu };
        let receiver = OutReceiver { rx, shared, pool: self.clone(), neu, version, inflight: None };
        (handle, receiver)
    }

    /// More than three quarters of the shared budget is in use.
    fn under_pressure(&self) -> bool {
        self.all.load(Ordering::SeqCst) > self.limits.global_bytes / 4 * 3
    }

    fn reserve(&self, len: usize, neu: bool) -> bool {
        let before = self.all.fetch_add(len, Ordering::SeqCst);
        if before + len > self.limits.global_bytes {
            self.all.fetch_sub(len, Ordering::SeqCst);
            return false;
        }
        if neu {
            let before = self.neu.fetch_add(len, Ordering::SeqCst);
            if before + len > self.limits.global_neu_bytes {
                self.neu.fetch_sub(len, Ordering::SeqCst);
                self.all.fetch_sub(len, Ordering::SeqCst);
                return false;
            }
        }
        true
    }

    fn release(&self, len: usize, neu: bool) {
        self.all.fetch_sub(len, Ordering::SeqCst);
        if neu {
            self.neu.fetch_sub(len, Ordering::SeqCst);
        }
    }
}

struct Shared {
    /// Bytes queued for this connection and not yet written.
    bytes: AtomicUsize,
    /// A delivery was refused and the offline queue has not been emptied since.
    congested: AtomicBool,
    /// Wakes the pump of this connection.
    wake: Notify,
    /// Canonical frames the writer did not get to write, set once when the
    /// receiver is dropped (`None` until then).
    unwritten: std::sync::Mutex<Option<Vec<Vec<u8>>>>,
    /// Signals that `unwritten` has been set.
    settled: Notify,
}

/// What travels through the queue.
pub enum Out {
    /// A frame in the canonical (version 4) layout, rendered for the
    /// connection's version by the writer. It stays canonical until then so
    /// it can be put back into the offline queue unchanged.
    Frame(Vec<u8>),
    /// A payload that is written as it is (the status response).
    Raw(Vec<u8>),
}

impl Out {
    fn len(&self) -> usize {
        match self {
            Out::Frame(b) | Out::Raw(b) => b.len(),
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        match self {
            Out::Frame(b) | Out::Raw(b) => b,
        }
    }
}

/// The sending side, kept in the route table and by the connection task.
#[derive(Clone)]
pub struct OutHandle {
    tx: mpsc::Sender<Out>,
    shared: Arc<Shared>,
    pool: Arc<OutPool>,
    neu: bool,
}

impl OutHandle {
    /// The standing the connection was opened with.
    pub fn tier(&self) -> Tier {
        if self.neu {
            Tier::New
        } else {
            Tier::Established
        }
    }

    /// Queue a canonical frame unless the connection is congested. On refusal
    /// (no room, congested or closed) the frame comes back unchanged so the
    /// caller can put it into the offline queue.
    pub fn try_deliver(&self, canonical: Vec<u8>) -> Result<(), Vec<u8>> {
        if self.is_congested() {
            return Err(canonical);
        }
        self.force_deliver(canonical)
    }

    /// Like `try_deliver` but ignores the `congested` flag. Only the pump uses
    /// it, to hand over the offline queue in order.
    pub fn force_deliver(&self, canonical: Vec<u8>) -> Result<(), Vec<u8>> {
        match self.push(Out::Frame(canonical), true) {
            Ok(()) => Ok(()),
            Err(out) => Err(out.into_bytes()),
        }
    }

    /// Queue a payload that is not a routed frame. A refusal is not an error
    /// and does not mark the connection congested.
    pub fn try_raw(&self, payload: Vec<u8>) -> bool {
        self.push(Out::Raw(payload), false).is_ok()
    }

    fn push(&self, out: Out, mark_congested: bool) -> Result<(), Out> {
        let len = out.len();
        let conn_before = self.shared.bytes.fetch_add(len, Ordering::SeqCst);
        if conn_before + len > self.pool.limits.conn_bytes || !self.pool.reserve(len, self.neu) {
            self.shared.bytes.fetch_sub(len, Ordering::SeqCst);
            if mark_congested {
                self.shared.congested.store(true, Ordering::SeqCst);
            }
            return Err(out);
        }
        match self.tx.try_send(out) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(out)) => {
                self.give_back(len);
                if mark_congested {
                    self.shared.congested.store(true, Ordering::SeqCst);
                }
                Err(out)
            }
            Err(mpsc::error::TrySendError::Closed(out)) => {
                self.give_back(len);
                Err(out)
            }
        }
    }

    fn give_back(&self, len: usize) {
        self.shared.bytes.fetch_sub(len, Ordering::SeqCst);
        self.pool.release(len, self.neu);
    }

    /// The writer has gone: nothing sent here will ever be written.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    pub fn is_congested(&self) -> bool {
        self.shared.congested.load(Ordering::SeqCst)
    }

    /// Bytes queued for this connection and not yet written.
    pub fn queued_bytes(&self) -> usize {
        self.shared.bytes.load(Ordering::SeqCst)
    }

    /// The connection's own backlog is high enough to count as overload: more
    /// than half of its limit, or, while the shared budget is nearly used up,
    /// more than an eighth. A crowd of connections that each stay just below
    /// half of the limit and read a trickle could otherwise hold the whole
    /// shared budget for as long as they like; with the budget scarce, a
    /// backlog that does not shrink is what ends a connection.
    pub fn over_limit(&self) -> bool {
        let queued = self.queued_bytes();
        let limit = self.pool.limits.conn_bytes;
        queued > limit / 2 || (queued > limit / 8 && self.pool.under_pressure())
    }

    /// The canonical frames this connection had queued but never wrote, in
    /// order, once its writer is gone. Call after the writer was ended or
    /// aborted. Gives the frames out once; waits a few seconds at most.
    pub async fn take_unwritten(&self) -> Vec<Vec<u8>> {
        let wait = async {
            loop {
                if let Some(frames) = self.shared.unwritten.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    return frames;
                }
                self.shared.settled.notified().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), wait).await.unwrap_or_default()
    }

    /// Ask the pump to hand over the offline queue now.
    pub fn wake(&self) {
        self.shared.wake.notify_one();
    }

    /// Resolves when `wake` was called (a call before the wait is remembered).
    pub async fn woken(&self) {
        self.shared.wake.notified().await;
    }

    /// The offline queue of this connection is empty and the backlog has
    /// dropped: deliveries go straight to the connection again.
    pub fn clear_congested(&self) {
        self.shared.congested.store(false, Ordering::SeqCst);
    }

    /// Both handles belong to the same connection.
    pub fn same(&self, other: &OutHandle) -> bool {
        Arc::ptr_eq(&self.shared, &other.shared)
    }
}

/// The receiving side, owned by the writer task.
pub struct OutReceiver {
    rx: mpsc::Receiver<Out>,
    shared: Arc<Shared>,
    pool: Arc<OutPool>,
    neu: bool,
    version: u8,
    /// The item being written. It stays here until the write finished, so a
    /// frame that was cut off by an error, the stall limit or an abort is not
    /// lost: `Drop` hands it back with the rest.
    inflight: Option<Out>,
}

impl OutReceiver {
    /// A written (or discarded) item no longer counts against the budgets.
    fn release(&self, len: usize) {
        self.shared.bytes.fetch_sub(len, Ordering::SeqCst);
        self.pool.release(len, self.neu);
    }

    /// Write queued frames until the queue closes, a write fails or one frame
    /// takes longer than the stall limit.
    pub async fn run(mut self, writer: &mut (impl AsyncWriteExt + Unpin)) -> io::Result<()> {
        let stall = self.pool.limits.write_stall;
        let half = self.pool.limits.conn_bytes / 2;
        while let Some(out) = self.rx.recv().await {
            let payload = match &out {
                Out::Frame(canonical) => devices::render_for_version(canonical, self.version),
                Out::Raw(payload) => Some(payload.clone()),
            };
            self.inflight = Some(out);
            let written = match payload {
                // Not an addressed frame shape: cannot happen for the types the
                // relay forwards, and queueing it again would loop, so drop it.
                None => Ok(Ok(())),
                Some(p) => tokio::time::timeout(stall, crate::write_frame(writer, &p)).await,
            };
            match written {
                Ok(Ok(())) => {
                    if let Some(done) = self.inflight.take() {
                        self.release(done.len());
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "write stalled")),
            }
            // Room again: let the pump hand over what was refused meanwhile.
            if self.shared.congested.load(Ordering::SeqCst) && self.shared.bytes.load(Ordering::SeqCst) <= half {
                self.shared.wake.notify_one();
            }
        }
        Ok(())
    }
}

impl Drop for OutReceiver {
    /// Frames that were queued but never written no longer count against the
    /// shared budget once the connection is gone. The routed ones are kept for
    /// `OutHandle::take_unwritten`, so the connection task can put them back
    /// into the offline queue instead of losing them.
    fn drop(&mut self) {
        self.rx.close();
        let mut frames = Vec::new();
        let mut keep = |this: &Self, out: Out| {
            this.release(out.len());
            if let Out::Frame(canonical) = out {
                frames.push(canonical);
            }
        };
        if let Some(out) = self.inflight.take() {
            keep(self, out);
        }
        while let Ok(out) = self.rx.try_recv() {
            keep(self, out);
        }
        *self.shared.unwritten.lock().unwrap_or_else(|e| e.into_inner()) = Some(frames);
        self.shared.settled.notify_one();
    }
}

/// Decides when a connection has been overloaded for too long: its own
/// backlog stayed above half of its limit for the whole window. Overload that
/// comes from the shared budget alone (own backlog small) never counts.
pub struct OverloadClock {
    since: Option<Instant>,
    window: Duration,
}

impl OverloadClock {
    pub fn new(window: Duration) -> Self {
        Self { since: None, window }
    }

    /// Record an observation; true once the connection should be ended.
    pub fn observe(&mut self, now: Instant, over: bool) -> bool {
        if !over {
            self.since = None;
            return false;
        }
        let since = *self.since.get_or_insert(now);
        now.duration_since(since) >= self.window
    }
}

/// Resolves when the connection's own backlog has been over the limit
/// (`OutHandle::over_limit`) for `OVERLOAD_WINDOW`.
pub async fn overload_guard(out: &OutHandle) {
    let mut clock = OverloadClock::new(OVERLOAD_WINDOW);
    loop {
        tokio::time::sleep(TICK).await;
        if clock.observe(Instant::now(), out.over_limit()) {
            return;
        }
    }
}

/// Token bucket for STATUS_REQUEST: clients ask once per connection, so a
/// burst of a few dozen and one more every second is generous. It keeps a
/// flood of requests from an unreading peer to a trickle; the byte budget of
/// the connection is what bounds memory.
pub struct StatusLimiter {
    tokens: f64,
    last: Instant,
}

impl StatusLimiter {
    const BURST: f64 = 32.0;
    const REFILL_PER_SEC: f64 = 1.0;

    pub fn new(now: Instant) -> Self {
        Self { tokens: Self::BURST, last: now }
    }

    pub fn allow(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * Self::REFILL_PER_SEC).min(Self::BURST);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// The hints a connection gets about its own chain frames (CHAIN_NOTICE). A
/// hint only helps an honest client that reads it, so it must cost the relay
/// nothing when the client does not: the bytes go through the same bounded
/// queue as every other frame for the connection, a bucket limits the pace
/// (a burst, then a slow refill) and a total for the life of the connection
/// ends them for good, silently and without closing it. Bounded this way a
/// client that never reads, or one that sends nothing but frames that earn a
/// hint, cannot grow the memory of its connection by more than
/// `LIFETIME` small frames.
pub struct ChainNotices<'a> {
    out: &'a OutHandle,
    tokens: f64,
    last: Instant,
    sent: u32,
}

impl<'a> ChainNotices<'a> {
    pub const BURST: f64 = 32.0;
    pub const REFILL_PER_SEC: f64 = 2.0;
    pub const LIFETIME: u32 = 4096;

    pub fn new(out: &'a OutHandle, now: Instant) -> Self {
        Self { out, tokens: Self::BURST, last: now, sent: 0 }
    }

    /// Send the hint `reason` about `chain_id` unless the connection has used
    /// up its bucket or its total, or its queue has no room. True if it was
    /// queued.
    pub fn try_notice(&mut self, reason: u8, chain_id: &[u8; 16]) -> bool {
        self.try_notice_at(reason, chain_id, Instant::now())
    }

    /// `try_notice` with the clock given, for tests.
    pub fn try_notice_at(&mut self, reason: u8, chain_id: &[u8; 16], now: Instant) -> bool {
        if self.sent >= Self::LIFETIME {
            return false;
        }
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * Self::REFILL_PER_SEC).min(Self::BURST);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        let mut payload = Vec::with_capacity(2 + chain_id.len());
        payload.push(crate::FRAME_TYPE_CHAIN_NOTICE);
        payload.push(reason);
        payload.extend_from_slice(chain_id);
        if !self.out.try_raw(payload) {
            return false;
        }
        self.sent += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: usize = 1024 * 1024;

    fn pool(conn: usize, global: usize) -> Arc<OutPool> {
        OutPool::new(OutLimits::new(conn, OUT_QUEUE_FRAMES, global, Duration::from_secs(5)))
    }

    /// A canonical version 4 frame of `len` bytes that renders unchanged.
    fn frame(len: usize) -> Vec<u8> {
        vec![0u8; len]
    }

    #[test]
    fn a_connection_holds_at_most_its_byte_limit() {
        let pool = pool(4 * MIB, 96 * MIB);
        let (out, _rx) = pool.channel(false, 4);
        for _ in 0..4 {
            assert!(out.try_deliver(frame(MIB)).is_ok());
        }
        // The fifth frame comes back unchanged, and the connection is marked.
        assert_eq!(out.try_deliver(frame(MIB)).unwrap_err().len(), MIB);
        assert!(out.is_congested());
        assert_eq!(out.queued_bytes(), 4 * MIB);
        assert_eq!(pool.queued_bytes(), 4 * MIB);
    }

    #[test]
    fn a_congested_connection_refuses_even_what_would_fit() {
        let pool = pool(4 * MIB, 96 * MIB);
        let (out, _rx) = pool.channel(false, 4);
        for _ in 0..4 {
            out.try_deliver(frame(MIB)).unwrap();
        }
        assert!(out.try_deliver(frame(MIB)).is_err());
        // Order: nothing may overtake the frame that was refused, so even a
        // tiny frame goes to the offline queue until the pump clears the mark.
        assert!(out.try_deliver(frame(10)).is_err());
        // The pump itself still hands over in order.
        assert!(out.force_deliver(frame(10)).is_err(), "no room left");
        out.clear_congested();
        assert!(out.try_deliver(frame(10)).is_err(), "still no room");
        assert!(out.is_congested());
    }

    #[tokio::test]
    async fn the_writer_frees_room_and_wakes_the_pump() {
        let pool = pool(4 * MIB, 96 * MIB);
        let (out, rx) = pool.channel(false, 4);
        for _ in 0..4 {
            out.try_deliver(frame(MIB)).unwrap();
        }
        assert!(out.try_deliver(frame(MIB)).is_err());
        let (mut w, mut r) = tokio::io::duplex(64 * MIB);
        let task = tokio::spawn(async move { rx.run(&mut w).await });
        // The pump is woken once the backlog is at or below half.
        tokio::time::timeout(Duration::from_secs(5), out.woken()).await.expect("pump woken");
        assert!(out.queued_bytes() <= 2 * MIB);
        // The mark stays until the pump has emptied the offline queue.
        assert!(out.is_congested());
        out.clear_congested();
        assert!(out.try_deliver(frame(MIB)).is_ok());
        // Everything written arrives intact and in order, length-prefixed.
        use tokio::io::AsyncReadExt;
        let mut got = 0usize;
        let mut head = [0u8; 4];
        while got < 5 {
            r.read_exact(&mut head).await.unwrap();
            let n = u32::from_be_bytes(head) as usize;
            let mut body = vec![0u8; n];
            r.read_exact(&mut body).await.unwrap();
            got += 1;
        }
        drop(out);
        task.abort();
    }

    #[test]
    fn the_shared_budget_is_split_between_connections() {
        let pool = pool(4 * MIB, 6 * MIB);
        let (a, _ra) = pool.channel(false, 4);
        let (b, _rb) = pool.channel(false, 4);
        for _ in 0..4 {
            a.try_deliver(frame(MIB)).unwrap();
        }
        for _ in 0..2 {
            b.try_deliver(frame(MIB)).unwrap();
        }
        assert!(b.try_deliver(frame(MIB)).is_err(), "the shared budget is used up");
        assert_eq!(pool.queued_bytes(), 6 * MIB);
    }

    #[test]
    fn new_identities_cannot_use_up_the_shared_budget() {
        // 24 MiB of 96 MiB for new identities: 26 connections of new
        // identities with 4 MiB each hold at most 24 MiB together.
        let pool = pool(4 * MIB, 96 * MIB);
        let mut keep = Vec::new();
        let mut held = 0usize;
        for _ in 0..26 {
            let (out, rx) = pool.channel(true, 4);
            while out.force_deliver(frame(MIB)).is_ok() {
                held += MIB;
            }
            keep.push((out, rx));
        }
        assert_eq!(held, 24 * MIB);
        assert_eq!(pool.queued_bytes(), 24 * MIB);
        // An established connection is not affected.
        let (honest, _rx) = pool.channel(false, 4);
        assert!(honest.try_deliver(frame(MIB)).is_ok());
        for _ in 0..3 {
            assert!(honest.try_deliver(frame(MIB)).is_ok());
        }
        assert_eq!(pool.queued_bytes(), 28 * MIB);
    }

    #[test]
    fn a_closed_queue_hands_the_frame_back_and_counts_nothing() {
        let pool = pool(4 * MIB, 96 * MIB);
        let (out, rx) = pool.channel(false, 4);
        drop(rx);
        assert!(out.is_closed());
        assert_eq!(out.try_deliver(frame(100)).unwrap_err().len(), 100);
        assert_eq!(out.queued_bytes(), 0);
        assert_eq!(pool.queued_bytes(), 0);
        assert!(!out.is_congested(), "a gone connection is not congested");
    }

    #[test]
    fn dropping_the_receiver_gives_queued_bytes_back() {
        let pool = pool(4 * MIB, 96 * MIB);
        let (out, rx) = pool.channel(true, 4);
        out.try_deliver(frame(MIB)).unwrap();
        out.try_deliver(frame(MIB)).unwrap();
        assert_eq!(pool.queued_bytes(), 2 * MIB);
        drop(rx);
        assert_eq!(pool.queued_bytes(), 0);
        assert_eq!(pool.neu.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_frame_count_is_bounded_too() {
        let pool = OutPool::new(OutLimits::new(64 * MIB, 8, 96 * MIB, Duration::from_secs(5)));
        let (out, _rx) = pool.channel(false, 4);
        for _ in 0..8 {
            out.try_deliver(frame(1)).unwrap();
        }
        assert!(out.try_deliver(frame(1)).is_err());
        assert_eq!(pool.queued_bytes(), 8);
    }

    #[test]
    fn a_refused_status_payload_does_not_mark_the_connection() {
        let pool = pool(100, 96 * MIB);
        let (out, _rx) = pool.channel(false, 4);
        assert!(out.try_raw(vec![0u8; 80]));
        assert!(!out.try_raw(vec![0u8; 80]));
        assert!(!out.is_congested());
    }

    #[tokio::test]
    async fn a_frame_is_rendered_for_the_connection_version() {
        use tokio::io::AsyncReadExt;
        // A v4 SEND (type 2) for device 1 renders to the shorter v3 layout.
        let mut v3 = vec![2u8];
        v3.extend_from_slice(&33u16.to_be_bytes());
        v3.extend_from_slice(&[7u8; 33]);
        v3.extend_from_slice(&600u32.to_be_bytes());
        v3.extend_from_slice(&52u16.to_be_bytes());
        v3.extend_from_slice(&[9u8; 52]);
        v3.extend_from_slice(b"sealed");
        let canonical = devices::v3_to_canonical(&v3, 1).unwrap();
        for (version, expected) in [(3u8, v3.clone()), (4u8, canonical.clone())] {
            let pool = pool(4 * MIB, 96 * MIB);
            let (out, rx) = pool.channel(false, version);
            out.try_deliver(canonical.clone()).unwrap();
            drop(out);
            let (mut w, mut r) = tokio::io::duplex(64 * 1024);
            rx.run(&mut w).await.unwrap();
            let mut head = [0u8; 4];
            r.read_exact(&mut head).await.unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(head) as usize];
            r.read_exact(&mut body).await.unwrap();
            assert_eq!(body, expected);
            assert_eq!(pool.queued_bytes(), 0);
        }
    }

    #[tokio::test]
    async fn a_reader_that_never_reads_ends_the_writer_after_the_stall_limit() {
        let pool = OutPool::new(OutLimits::new(4 * MIB, OUT_QUEUE_FRAMES, 96 * MIB, Duration::from_millis(300)));
        let (out, rx) = pool.channel(false, 4);
        // A 1 KiB pipe nobody reads: the first frame can never be written.
        let (mut w, _r) = tokio::io::duplex(1024);
        out.try_deliver(frame(64 * 1024)).unwrap();
        out.try_deliver(frame(64 * 1024)).unwrap();
        let err = rx.run(&mut w).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        // The unwritten rest was given back.
        assert_eq!(pool.queued_bytes(), 0);
        assert!(out.is_closed());
    }

    #[test]
    fn overload_counts_only_an_unbroken_stretch_of_own_backlog() {
        let t0 = Instant::now();
        let mut clock = OverloadClock::new(Duration::from_secs(60));
        assert!(!clock.observe(t0, true));
        assert!(!clock.observe(t0 + Duration::from_secs(59), true));
        // A dip below half starts the count again.
        assert!(!clock.observe(t0 + Duration::from_secs(60), false));
        assert!(!clock.observe(t0 + Duration::from_secs(61), true));
        assert!(!clock.observe(t0 + Duration::from_secs(120), true));
        assert!(clock.observe(t0 + Duration::from_secs(121), true));
    }

    #[test]
    fn chain_notices_have_a_burst_a_refill_and_a_total_for_the_connection() {
        let pool = pool(4 * MIB, 96 * MIB);
        let (out, mut rx) = pool.channel(false, 4);
        let t0 = Instant::now();
        let mut notices = ChainNotices::new(&out, t0);
        let id = [7u8; 16];
        // The burst goes through and arrives as `type reason chain_id`.
        for _ in 0..32 {
            assert!(notices.try_notice_at(17, &id, t0));
        }
        let Some(Out::Raw(first)) = rx.rx.try_recv().ok() else { panic!("a raw frame is queued") };
        assert_eq!(first[0], 16);
        assert_eq!(first[1], 17);
        assert_eq!(&first[2..], &id);
        assert_eq!(first.len(), 18);
        // Past the burst nothing goes out until the bucket has refilled: two a second.
        assert!(!notices.try_notice_at(17, &id, t0));
        assert!(!notices.try_notice_at(17, &id, t0 + Duration::from_millis(400)));
        assert!(notices.try_notice_at(17, &id, t0 + Duration::from_millis(500)));
        assert!(!notices.try_notice_at(17, &id, t0 + Duration::from_millis(500)));
        // A client that is slow enough to stay under the bucket still ends at the total.
        let mut now = t0 + Duration::from_secs(1);
        let mut sent = 33u32;
        for _ in 0..10_000 {
            now += Duration::from_secs(1);
            while rx.rx.try_recv().is_ok() {}
            if notices.try_notice_at(18, &id, now) {
                sent += 1;
            }
        }
        assert_eq!(sent, ChainNotices::LIFETIME);
        // Even after a long pause: no more, and no panic.
        assert!(!notices.try_notice_at(18, &id, now + Duration::from_secs(86_400)));
    }

    #[test]
    fn a_chain_notice_for_a_closed_connection_is_dropped_and_not_counted() {
        let pool = pool(4 * MIB, 96 * MIB);
        let (out, mut rx) = pool.channel(false, 4);
        let t0 = Instant::now();
        let mut notices = ChainNotices::new(&out, t0);
        let id = [1u8; 16];
        // The client reads nothing: the notices pile up in the bounded queue.
        let mut queued = 0usize;
        for i in 0..64 {
            // A second apart, so that the bucket never runs dry.
            if notices.try_notice_at(19, &id, t0 + Duration::from_secs(i)) {
                queued += 1;
            }
        }
        assert_eq!(queued, 64, "256 frames of room are not yet exhausted by 64");
        while rx.rx.try_recv().is_ok() {}
        // A closed connection refuses without counting.
        drop(rx);
        assert!(!notices.try_notice_at(19, &id, t0 + Duration::from_secs(1000)));
        assert_eq!(notices.sent, 64);
    }

    #[test]
    fn status_requests_are_limited_to_a_small_burst_and_a_slow_refill() {
        let t0 = Instant::now();
        let mut limiter = StatusLimiter::new(t0);
        for _ in 0..32 {
            assert!(limiter.allow(t0));
        }
        assert!(!limiter.allow(t0));
        assert!(!limiter.allow(t0 + Duration::from_millis(900)));
        assert!(limiter.allow(t0 + Duration::from_secs(1)));
        assert!(!limiter.allow(t0 + Duration::from_secs(1)));
    }

    #[test]
    fn a_scarce_shared_budget_lowers_the_overload_bar() {
        // 4 MiB per connection, 8 MiB shared: pressure starts above 6 MiB.
        let pool = pool(4 * MIB, 8 * MIB);
        let (a, _ra) = pool.channel(false, 4);
        a.try_deliver(frame(MIB)).unwrap();
        assert!(!a.over_limit(), "1 MiB is below half of the limit and the budget is free");
        let mut hogs = Vec::new();
        for _ in 0..4 {
            let (h, rx) = pool.channel(false, 4);
            assert!(h.try_deliver(frame(MIB + MIB / 2)).is_ok());
            hogs.push((h, rx));
        }
        assert!(pool.under_pressure());
        assert!(hogs.iter().all(|(h, _)| h.over_limit()), "each holds more than an eighth");
        // A small backlog of an honest connection stays below the bar.
        let (honest, _rhonest) = pool.channel(false, 4);
        honest.try_deliver(frame(100 * 1024)).unwrap();
        assert!(!honest.over_limit());
        // Without pressure the same backlog is fine.
        drop(hogs);
        assert!(!a.over_limit());
    }

    #[tokio::test]
    async fn frames_cut_off_by_the_stall_limit_come_back_in_order() {
        let pool = OutPool::new(OutLimits::new(4 * MIB, OUT_QUEUE_FRAMES, 96 * MIB, Duration::from_millis(200)));
        let (out, rx) = pool.channel(false, 4);
        let (mut w, _r) = tokio::io::duplex(1024);
        for i in 1..=3u8 {
            out.try_deliver(vec![i; 64 * 1024]).unwrap();
        }
        let task = tokio::spawn(async move { rx.run(&mut w).await });
        assert!(task.await.unwrap().is_err());
        let back = out.take_unwritten().await;
        assert_eq!(back.iter().map(|f| f[0]).collect::<Vec<_>>(), vec![1, 2, 3], "the cut-off frame comes first");
        assert_eq!(pool.queued_bytes(), 0);
        assert!(out.take_unwritten().await.is_empty(), "handed out once");
    }

    #[tokio::test]
    async fn an_aborted_writer_still_returns_what_it_held() {
        let pool = pool(4 * MIB, 96 * MIB);
        let (out, rx) = pool.channel(false, 4);
        let (mut w, _r) = tokio::io::duplex(1024);
        out.try_deliver(vec![1u8; 64 * 1024]).unwrap();
        out.try_deliver(vec![2u8; 64 * 1024]).unwrap();
        out.try_raw(vec![9u8; 10]);
        let task = tokio::spawn(async move { rx.run(&mut w).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        task.abort();
        let back = out.take_unwritten().await;
        assert_eq!(back.iter().map(|f| f[0]).collect::<Vec<_>>(), vec![1, 2], "raw payloads are not routed frames");
        assert_eq!(pool.queued_bytes(), 0);
        assert_eq!(out.queued_bytes(), 0);
    }
}
