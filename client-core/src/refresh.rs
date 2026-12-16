//! Session refresh (PROTOCOL 11.8): the rate limits, the receiver rule, the used bundle guard and the state
//! machine that ties them together. Ports of `pizzini/pizzini/SessionRefresh.swift` and
//! `pizzini/pizzini/ChatStore+SessionRefresh.swift`, and of the bundle response gate in
//! `ChatStore.swift:5667-5760`. Times are unix seconds as `f64`, the way a Swift `Date` is a `Double`.

use std::collections::HashMap;

use sha2::{Digest, Sha256};

/// SessionRefresh.swift:15-27.
pub mod policy {
    /// Minimum spacing between two attempts for the same contact.
    pub const MINIMUM_INTERVAL: f64 = 10.0 * 60.0;
    /// Window of the daily cap.
    pub const DAY_WINDOW: f64 = 24.0 * 60.0 * 60.0;
    /// Attempts allowed per contact inside `DAY_WINDOW`.
    pub const MAXIMUM_PER_DAY: usize = 3;
    /// How long a started refresh waits for the peer's bundle; the attempt stays counted.
    pub const BUNDLE_WAIT_LIMIT: f64 = 5.0 * 60.0;
    /// At most one "session renewed" row per contact in this interval for refreshes that come from the peer.
    pub const INCOMING_ROW_INTERVAL: f64 = 10.0 * 60.0;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    /// The last attempt is less than `MINIMUM_INTERVAL` ago.
    TooSoon,
    /// `MAXIMUM_PER_DAY` attempts already inside `DAY_WINDOW`.
    DailyLimit,
}

/// SessionRefresh.swift:35-40 (`SessionRefreshPolicy.decide`).
pub fn decide(previous_attempts: &[f64], now: f64) -> Decision {
    let recent: Vec<f64> = previous_attempts.iter().copied().filter(|t| now - t < policy::DAY_WINDOW).collect();
    if recent.len() >= policy::MAXIMUM_PER_DAY {
        return Decision::DailyLimit;
    }
    if let Some(last) = recent.iter().copied().fold(None, |m: Option<f64>, t| Some(m.map_or(t, |x| x.max(t)))) {
        if now - last < policy::MINIMUM_INTERVAL {
            return Decision::TooSoon;
        }
    }
    Decision::Allow
}

/// SessionRefresh.swift:44-47 (`mayShowIncomingRow`).
pub fn may_show_incoming_row(previous_rows: &[f64], now: f64) -> bool {
    match previous_rows.iter().copied().fold(None, |m: Option<f64>, t| Some(m.map_or(t, |x| x.max(t)))) {
        None => true,
        Some(last) => now - last >= policy::INCOMING_ROW_INTERVAL,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverOutcome {
    /// A PreKey message with an empty body: libsignal replaced the session.
    SessionRenewed,
    Ignored,
}

/// SessionRefresh.swift:63-66.
pub fn receiver_outcome(empty_body: bool, was_prekey: bool) -> ReceiverOutcome {
    if was_prekey && empty_body {
        ReceiverOutcome::SessionRenewed
    } else {
        ReceiverOutcome::Ignored
    }
}

/// Remembers which bundles already started a session with a peer: the first 16 bytes of SHA-256, the last 8
/// per peer (SessionRefresh.swift:80-122). BUNDLE_RESPONSE has no request id, so this is what stops a relay
/// from replaying an old authentic bundle into a pending refresh.
#[derive(Debug, Default, Clone)]
pub struct BundleReplayGuard {
    used: HashMap<Vec<u8>, Vec<[u8; 16]>>,
}

impl BundleReplayGuard {
    pub const PER_PEER_LIMIT: usize = 8;

    fn digest(bundle: &[u8]) -> [u8; 16] {
        let d = Sha256::digest(bundle);
        d[..16].try_into().expect("16 of 32")
    }
    pub fn was_used(&self, bundle: &[u8], peer: &[u8]) -> bool {
        self.used.get(peer).is_some_and(|l| l.contains(&Self::digest(bundle)))
    }
    pub fn mark_used(&mut self, bundle: &[u8], peer: &[u8]) {
        let d = Self::digest(bundle);
        let list = self.used.entry(peer.to_vec()).or_default();
        if list.contains(&d) {
            return;
        }
        list.push(d);
        if list.len() > Self::PER_PEER_LIMIT {
            let drop = list.len() - Self::PER_PEER_LIMIT;
            list.drain(..drop);
        }
    }
    /// For persistence: `(peer, digests)`.
    pub fn export(&self) -> Vec<(Vec<u8>, Vec<[u8; 16]>)> {
        self.used.iter().map(|(p, l)| (p.clone(), l.clone())).collect()
    }
    pub fn import(entries: Vec<(Vec<u8>, Vec<[u8; 16]>)>) -> Self {
        Self { used: entries.into_iter().collect() }
    }
}

/// A refresh we started and wait on the peer's bundle for (ChatStore+SessionRefresh.swift:4-10).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pending {
    pub started_at: f64,
    /// After a restore or a transfer the peer also needs a fresh chain, shipped right after the refresh message.
    pub reship_chain: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    Started,
    AlreadyPending,
    NotEligible,
    RateLimited(Decision),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    Initiated,
    RowShown,
}

/// What to do with a BUNDLE_RESPONSE (ChatStore.swift:5667-5760, in order).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BundleDecision {
    /// A pending refresh is waiting and this bundle was already used for the peer: drop it, the refresh stays pending (:5706-5711).
    DropReplayed,
    /// Take the bundle and run `initiate_session`; `refresh` is the consumed pending refresh, if any (:5712, 5731).
    Process { refresh: Option<Pending> },
    /// Idempotency gate: a session is established and no refresh is pending (:5713-5729). Nothing in the bundle takes part in
    /// this decision, in particular not the unsigned delivery-token verify key.
    SkipAlreadyEstablished,
}

/// The persisted part of the refresh: the attempt log and the used bundle digests; the pending map lives in memory
/// like `pendingSessionRefresh` in Swift.
#[derive(Debug, Default, Clone)]
pub struct SessionRefresher {
    pending: HashMap<Vec<u8>, Pending>,
    log: Vec<(Vec<u8>, LogKind, f64)>,
    pub guard: BundleReplayGuard,
}

impl SessionRefresher {
    pub fn new() -> Self {
        Self::default()
    }

    fn times(&self, peer: &[u8], kind: LogKind, since: f64) -> Vec<f64> {
        self.log.iter().filter(|(p, k, at)| p == peer && *k == kind && *at >= since).map(|(_, _, at)| *at).collect()
    }

    /// `startSessionRefresh` (ChatStore+SessionRefresh.swift:38-72). `eligible` is "contact exists, not blocked, session
    /// store open". On `Started` the caller sends BUNDLE_REQUEST with hashcash. The attempt is recorded BEFORE anything
    /// is sent, so a relaunch loop cannot bypass the budget.
    pub fn start(&mut self, peer: &[u8], reship_chain: bool, now: f64, eligible: bool) -> Start {
        if !eligible {
            return Start::NotEligible;
        }
        if let Some(p) = self.pending.get(peer) {
            if now - p.started_at < policy::BUNDLE_WAIT_LIMIT {
                return Start::AlreadyPending;
            }
        }
        let attempts = self.times(peer, LogKind::Initiated, now - policy::DAY_WINDOW);
        let decision = decide(&attempts, now);
        if decision != Decision::Allow {
            return Start::RateLimited(decision);
        }
        self.log.push((peer.to_vec(), LogKind::Initiated, now));
        self.pending.insert(peer.to_vec(), Pending { started_at: now, reship_chain });
        Start::Started
    }

    /// A refresh the user asked for by pairing again in person (PROTOCOL 11.10): not held back by the budget, and it takes the
    /// place of a pending one. The attempt is still recorded.
    pub fn start_forced(&mut self, peer: &[u8], reship_chain: bool, now: f64, eligible: bool) -> Start {
        if !eligible {
            return Start::NotEligible;
        }
        self.pending.remove(peer);
        self.log.push((peer.to_vec(), LogKind::Initiated, now));
        self.pending.insert(peer.to_vec(), Pending { started_at: now, reship_chain });
        Start::Started
    }

    /// `consumePendingSessionRefresh` (:75-79): removed in every case, returned only while fresh.
    pub fn consume_pending(&mut self, peer: &[u8], now: f64) -> Option<Pending> {
        let p = self.pending.remove(peer)?;
        (now - p.started_at < policy::BUNDLE_WAIT_LIMIT).then_some(p)
    }

    pub fn has_pending(&self, peer: &[u8]) -> bool {
        self.pending.contains_key(peer)
    }

    /// The gate of `didReceiveBundleFrom` (ChatStore.swift:5706-5731). `session_established` is the contact's state; the
    /// caller then runs `initiate_session` and `after_session_initiated`. An unsolicited bundle for a contact with a
    /// session is always skipped: the only unsigned bundle field a relay could vary to get past this gate, the
    /// delivery-token verify key, is no part of the decision.
    pub fn on_bundle(&mut self, peer: &[u8], bundle: &[u8], session_established: bool, now: f64) -> BundleDecision {
        if self.pending.contains_key(peer) && self.guard.was_used(bundle, peer) {
            return BundleDecision::DropReplayed;
        }
        let mut refresh = self.consume_pending(peer, now);
        if refresh.is_none() && session_established {
            return BundleDecision::SkipAlreadyEstablished;
        }
        // A refresh whose bundle never came (the contact's 6 hour bundle cooldown swallowed the request, typical for a restore
        // right after pairing) is finished by the next bundle of that contact, as long as there is still no session and the
        // attempt is less than a day old. Without this the contact would get a session on our side only and never learn
        // that its own session is gone. The replay guard applies as for a pending refresh.
        if refresh.is_none() && !session_established && !self.times(peer, LogKind::Initiated, now - policy::DAY_WINDOW).is_empty() {
            if self.guard.was_used(bundle, peer) {
                return BundleDecision::DropReplayed;
            }
            refresh = Some(Pending { started_at: now, reship_chain: true });
        }
        BundleDecision::Process { refresh }
    }

    /// After `initiate_session` succeeded (:5733).
    pub fn after_session_initiated(&mut self, peer: &[u8], bundle: &[u8]) {
        self.guard.mark_used(bundle, peer);
    }

    /// Receiver rule for an incoming `sessionRefresh` (`handleSessionRefreshEnvelope`, :112-131): whether the system row
    /// may be shown now. The caller marks the contact's session established whenever the outcome is `SessionRenewed`.
    pub fn on_incoming(&mut self, peer: &[u8], empty_body: bool, was_prekey: bool, now: f64) -> (ReceiverOutcome, bool) {
        let outcome = receiver_outcome(empty_body, was_prekey);
        if outcome != ReceiverOutcome::SessionRenewed {
            return (outcome, false);
        }
        let rows = self.times(peer, LogKind::RowShown, now - policy::INCOMING_ROW_INTERVAL);
        if !may_show_incoming_row(&rows, now) {
            return (outcome, false);
        }
        self.log.push((peer.to_vec(), LogKind::RowShown, now));
        (outcome, true)
    }

    /// Rows older than two days go (SQLiteStorage.swift `recordSessionRefreshLog`, :502-503); a log row is kept at
    /// millisecond precision there, which does not change any decision here.
    pub fn prune(&mut self, now: f64) {
        self.log.retain(|(_, _, at)| now - at <= 2.0 * policy::DAY_WINDOW);
    }

    pub fn export_log(&self) -> Vec<(Vec<u8>, LogKind, f64)> {
        self.log.clone()
    }
    pub fn import_log(&mut self, log: Vec<(Vec<u8>, LogKind, f64)>) {
        self.log = log;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_is_ten_minutes_and_three_a_day() {
        let mut r = SessionRefresher::new();
        let p = [1u8; 33];
        assert_eq!(r.start(&p, false, 1000.0, true), Start::Started);
        assert_eq!(r.start(&p, false, 1100.0, true), Start::AlreadyPending);
        assert!(r.consume_pending(&p, 1200.0).is_some());
        assert_eq!(r.start(&p, false, 1300.0, true), Start::RateLimited(Decision::TooSoon));
        assert_eq!(r.start(&p, false, 1700.0, true), Start::Started);
        r.consume_pending(&p, 1800.0);
        assert_eq!(r.start(&p, false, 2400.0, true), Start::Started);
        r.consume_pending(&p, 2500.0);
        assert_eq!(r.start(&p, false, 3100.0, true), Start::RateLimited(Decision::DailyLimit));
        assert_eq!(r.start(&p, false, 1000.0 + 86400.0 + 1.0, true), Start::Started);
    }

    #[test]
    fn replayed_bundle_is_dropped_while_pending() {
        let mut r = SessionRefresher::new();
        let p = [2u8; 33];
        r.after_session_initiated(&p, b"old bundle");
        r.start(&p, true, 10.0, true);
        assert_eq!(r.on_bundle(&p, b"old bundle", true, 20.0), BundleDecision::DropReplayed);
        assert!(r.has_pending(&p));
        assert_eq!(r.on_bundle(&p, b"new bundle", true, 30.0), BundleDecision::Process { refresh: Some(Pending { started_at: 10.0, reship_chain: true }) });
        assert_eq!(r.on_bundle(&p, b"new bundle", true, 40.0), BundleDecision::SkipAlreadyEstablished);
    }

    #[test]
    fn the_bundle_gate_follows_pending_session_and_request() {
        let p = [3u8; 33];
        // Open refresh, bundle not used yet: processed with the refresh.
        let mut r = SessionRefresher::new();
        r.start(&p, false, 10.0, true);
        assert!(matches!(r.on_bundle(&p, b"b", true, 20.0), BundleDecision::Process { refresh: Some(_) }));
        // No refresh and a session: skipped, whatever the bytes of the bundle are.
        for bytes in [&b"b"[..], &b"b2"[..], &b"anything else"[..]] {
            assert_eq!(r.on_bundle(&p, bytes, true, 30.0), BundleDecision::SkipAlreadyEstablished);
        }
        // No refresh, no session, an own request within a day: processed as the end of that request, once.
        let mut r = SessionRefresher::new();
        r.start(&p, false, 10.0, true);
        r.consume_pending(&p, 11.0);
        assert_eq!(
            r.on_bundle(&p, b"b", false, 100.0),
            BundleDecision::Process { refresh: Some(Pending { started_at: 100.0, reship_chain: true }) }
        );
        r.after_session_initiated(&p, b"b");
        assert_eq!(r.on_bundle(&p, b"b", false, 110.0), BundleDecision::DropReplayed);
        // No refresh, no session, no request: a first contact.
        let mut r = SessionRefresher::new();
        assert_eq!(r.on_bundle(&p, b"b", false, 100.0), BundleDecision::Process { refresh: None });
    }
}
