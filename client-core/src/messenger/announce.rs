//! Announcing the issued chains again on every connection, and what to do with a relay's hint that a chain is unknown.
//!
//! A relay that lost its state, or was restored from an older copy, has forgotten chains this device registered long ago.
//! Nothing tells this device so, so on every connection it says again what it issued (the relay treats a repeat as
//! `AlreadyRegistered` and writes nothing down): the active chains are registered, the superseded ones are told to run out and
//! the revoked ones are withdrawn.
//!
//! Two limits keep that from becoming a load of its own. A pass sends at most [`ANNOUNCE_FRAMES_PER_SECOND`] frames a second.
//! And a relay that connects again within [`ANNOUNCE_COOLDOWN`] of the last pass is not skipped but served once that time is
//! over, if the connection still stands then: a relay that restarts with an empty state drops every client at once, and a
//! client that had announced shortly before must not wait for the next random disconnect to fix it.

use super::*;
use crate::issued::{ChainState, IssuedChain};

/// Minimum time between two passes at one relay, in seconds.
pub const ANNOUNCE_COOLDOWN: f64 = 5.0 * 60.0;
/// Frames a pass sends before it pauses for a second.
pub const ANNOUNCE_FRAMES_PER_SECOND: usize = 64;

/// What the pump has to do after a relay connected.
#[derive(Debug, PartialEq)]
pub(super) enum Decision {
    /// Announce now, for the connection of this generation.
    Run(u64),
    /// The last pass was too recent: announce at this time (seconds, on the messenger's clock) if the connection stands.
    Defer(f64),
}

#[derive(Default)]
struct RelayPass {
    /// Bumped on every connect and every disconnect, so a pass that belongs to an earlier connection can tell and stops.
    generation: u64,
    last_pass: Option<f64>,
    deferred_until: Option<f64>,
}

/// Per relay: the time of the last pass and the pending deferred one. Memory only.
#[derive(Default)]
pub(super) struct Announcer {
    relays: HashMap<String, RelayPass>,
}

impl Announcer {
    /// The relay connected.
    pub(super) fn connected(&mut self, relay: &str, now: f64) -> Decision {
        let r = self.relays.entry(relay.to_string()).or_default();
        r.generation += 1;
        r.deferred_until = None;
        // The pass itself records its time once it really starts (`begin_pass`): a pass that finds the connection gone
        // already must not use up the cooldown of the next one.
        if let Some(last) = r.last_pass {
            if now - last < ANNOUNCE_COOLDOWN {
                // A clock that was set back must not park the pass for longer than the cooldown itself.
                let due = (last + ANNOUNCE_COOLDOWN).min(now + ANNOUNCE_COOLDOWN);
                r.deferred_until = Some(due);
                return Decision::Defer(due);
            }
        }
        Decision::Run(r.generation)
    }

    /// A pass is about to send for the connection of `generation`. `false` when that connection is already over (nothing is
    /// recorded then); otherwise the time of the pass is noted for the cooldown.
    /// The next connection of `relay` is served at once, whatever the cooldown says.
    pub(super) fn forget_cooldown(&mut self, relay: &str) {
        if let Some(r) = self.relays.get_mut(relay) {
            r.last_pass = None;
        }
    }

    pub(super) fn begin_pass(&mut self, relay: &str, generation: u64, now: f64) -> bool {
        match self.relays.get_mut(relay) {
            Some(r) if r.generation == generation => {
                r.last_pass = Some(now);
                true
            }
            _ => false,
        }
    }

    /// The connection ended: a pending deferred pass is dropped and a running one stops at its next frame.
    pub(super) fn disconnected(&mut self, relay: &str) {
        if let Some(r) = self.relays.get_mut(relay) {
            r.generation += 1;
            r.deferred_until = None;
        }
    }

    /// The deferred passes whose time has come, as (relay, generation). Each is handed out once.
    pub(super) fn take_due(&mut self, now: f64) -> Vec<(String, u64)> {
        let mut due = Vec::new();
        for (relay, r) in self.relays.iter_mut() {
            if r.deferred_until.is_some_and(|t| now >= t) {
                r.deferred_until = None;
                due.push((relay.clone(), r.generation));
            }
        }
        due.sort();
        due
    }

    fn is_current(&self, relay: &str, generation: u64) -> bool {
        self.relays.get(relay).is_some_and(|r| r.generation == generation)
    }
}

/// The order of a pass: what must work first (active chains), then the withdrawals.
fn pass_order(rows: &[IssuedChain]) -> Vec<[u8; 16]> {
    let mut rows: Vec<&IssuedChain> = rows.iter().collect();
    rows.sort_by_key(|r| (r.state.code(), r.base_chain_id));
    rows.into_iter().map(|r| r.base_chain_id).collect()
}

impl Messenger {
    /// A relay connected: announce what this device issued, now or after the cooldown.
    pub(super) fn chain_link_up(&self, relay: &str) {
        let now = self.now();
        let decision = self.st().announcer.connected(relay, now);
        match decision {
            Decision::Run(generation) => self.spawn_pass(relay.to_string(), generation),
            Decision::Defer(due) => {
                self.diag(format!("chain announcement at {relay} deferred by {:.0} s", (due - now).max(0.0)));
                // The tick picks it up on a messenger without one running, and on the injected clock of a test; this wake-up
                // is for the real clock.
                let m = self.clone();
                let wait = Duration::from_secs_f64((due - now).max(0.0));
                tokio::spawn(async move {
                    tokio::time::sleep(wait).await;
                    m.announce_due().await;
                });
            }
        }
    }

    /// A relay disconnected: a pending announcement for that connection is dropped.
    /// Block or unblock sending over one relay (the host does this for a build the operator withdrew). Everything but the
    /// status request is held back. Lifting the block announces the chains again: a pass that ran while blocked reached
    /// nothing. False when there is no such relay. Needs a tokio runtime.
    pub fn set_outbound_blocked(&self, relay: &str, blocked: bool) -> bool {
        let Some(link) = self.0.client.link(relay) else { return false };
        let was = link.is_outbound_blocked();
        link.set_outbound_blocked(blocked);
        if was && !blocked {
            self.st().announcer.forget_cooldown(relay);
            if link.state() == LinkState::Connected {
                self.chain_link_up(relay);
            }
        }
        true
    }

    pub(super) fn chain_link_down(&self, relay: &str) {
        self.st().announcer.disconnected(relay);
    }

    /// Start the deferred passes whose time has come.
    pub(super) async fn announce_due(&self) {
        let now = self.now();
        let due = self.st().announcer.take_due(now);
        for (relay, generation) in due {
            self.spawn_pass(relay, generation);
        }
    }

    /// The pass runs on its own task: it pauses between batches, and the event pump must not wait for that.
    fn spawn_pass(&self, relay: String, generation: u64) {
        let m = self.clone();
        tokio::spawn(async move { m.announce_pass(&relay, generation).await });
    }

    /// One pass at one relay. Every row is read again just before its frame goes out, so a chain that was revoked while the
    /// pass was pausing is not announced as active.
    async fn announce_pass(&self, relay: &str, generation: u64) {
        let Some(link) = self.0.client.links().into_iter().find(|l| l.descriptor().host == relay) else { return };
        let namespace = link.delivery_token_namespace();
        let now = self.now();
        if link.state() != LinkState::Connected || !self.st().announcer.begin_pass(relay, generation, now) {
            return;
        }
        let now_ms = (now * 1000.0).round() as i64;
        let ids = {
            let mut rows = self.st().issued.clone();
            crate::issued::sweep(&mut rows, now_ms);
            pass_order(&rows)
        };
        let mut sent = 0usize;
        for id in ids {
            if sent == ANNOUNCE_FRAMES_PER_SECOND {
                tokio::time::sleep(Duration::from_secs(1)).await;
                sent = 0;
            }
            if !self.st().announcer.is_current(relay, generation) || link.state() != LinkState::Connected {
                return;
            }
            let Some(row) = self.st().issued.iter().find(|r| r.base_chain_id == id).cloned() else { continue };
            let Ok(scoped) = token::relay_scoped_chain_id(&row.base_chain_id, &namespace) else { continue };
            let outcome = match row.state {
                ChainState::Active => link.register_chain(scoped, row.root, row.length, row.step_version).await,
                ChainState::Superseded => link.deregister_chain(scoped, 1).await,
                ChainState::Revoked => link.deregister_chain(scoped, 0).await,
            };
            sent += 1;
            if outcome != RelayOutcome::Ack {
                self.diag(format!("chain announcement at {relay} stopped: {outcome:?}"));
                return;
            }
        }
    }

    /// A hint from `relay` about a chain id it was given. The relay rations these and may drop them, so a hint is never a
    /// promise and never the only way to learn the same thing; here it is acted on in one case: the relay does not know the
    /// chain we currently send to a contact (or to one of its devices) with, either never or no longer (reason 1) or because
    /// the value did not lead to it (reason 3). Then the chain's owner is asked for a new one through the same path as when a
    /// chain runs out, with its cooldown of an hour. The chain we hold stays stored and in use until the new one arrives:
    /// other relays may still know it, and a single relay must not be able to make us drop a working chain.
    pub(super) async fn on_chain_notice(&self, relay: &str, reason: u8, chain_id: [u8; 16]) {
        self.diag(format!("relay chain notice, reason {reason}"));
        if reason != 1 && reason != 3 {
            return;
        }
        let Some(link) = self.0.client.links().into_iter().find(|l| l.descriptor().host == relay) else { return };
        let namespace = link.delivery_token_namespace();
        let ours = |c: &Chain| token::relay_scoped_chain_id(&c.chain_id, &namespace).is_ok_and(|id| id == chain_id);
        let (contacts, devices) = {
            let st = self.st();
            let contacts: Vec<Vec<u8>> = st.contacts.values().filter(|c| !c.blocked && c.outbound_chain.as_ref().is_some_and(ours)).map(|c| c.identity.clone()).collect();
            let mut devices: Vec<(Vec<u8>, u8)> = st
                .dev
                .dir
                .channels
                .iter()
                .filter(|((identity, device), ch)| !(*device == 1 && st.contacts.contains_key(identity)) && ch.outbound_chain.as_ref().is_some_and(ours))
                .map(|((identity, device), _)| (identity.clone(), *device))
                .collect();
            devices.sort();
            (contacts, devices)
        };
        if contacts.is_empty() && devices.is_empty() {
            // The hint names a chain we no longer send with (replaced since), or one we never had.
            return;
        }
        for peer in contacts {
            self.recover_chain_after_exhaustion(&peer).await;
        }
        for (identity, device) in devices {
            self.recover_device_chain(&identity, device).await;
        }
    }

    /// The device path of the same recovery: one bundle request per device and hour. The claim is made before the send, as in
    /// `ensure_device_channel`, and given back when no relay took the request.
    async fn recover_device_chain(&self, identity: &[u8], device: u8) {
        let now = self.now();
        let key = (identity.to_vec(), device);
        {
            let mut st = self.st();
            if st.dev.bundle_requested_at.get(&key).is_some_and(|t| now - t < CHAIN_ROTATION_REQUEST_COOLDOWN) {
                return;
            }
            st.dev.bundle_requested_at.insert(key.clone(), now);
        }
        let taken = match self.0.client.fanout_request_bundle(identity, device).await {
            Ok(r) => r.outcomes.iter().any(|(_, o)| *o == RelayOutcome::Ack),
            Err(_) => false,
        };
        if !taken {
            self.st().dev.bundle_requested_at.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_connection_announces_at_once() {
        let mut a = Announcer::default();
        assert_eq!(a.connected("r", 1000.0), Decision::Run(1));
        assert!(a.begin_pass("r", 1, 1000.0));
    }

    #[test]
    fn a_connection_within_the_cooldown_is_deferred_not_skipped() {
        let mut a = Announcer::default();
        let Decision::Run(g) = a.connected("r", 1000.0) else { panic!() };
        assert!(a.begin_pass("r", g, 1000.0));
        a.disconnected("r");
        assert_eq!(a.connected("r", 1100.0), Decision::Defer(1300.0));
        assert!(a.take_due(1299.0).is_empty(), "not before the cooldown is over");
        let due = a.take_due(1300.0);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0, "r");
        assert!(a.take_due(1400.0).is_empty(), "handed out once");
        // The pass that ran counts: the next connection waits from there.
        assert!(a.begin_pass("r", due[0].1, 1300.0));
        a.disconnected("r");
        assert_eq!(a.connected("r", 1400.0), Decision::Defer(1600.0));
    }

    #[test]
    fn a_pass_that_finds_its_connection_gone_does_not_use_up_the_cooldown() {
        let mut a = Announcer::default();
        let Decision::Run(g) = a.connected("r", 1000.0) else { panic!() };
        a.disconnected("r");
        assert!(!a.begin_pass("r", g, 1000.0));
        assert!(matches!(a.connected("r", 1010.0), Decision::Run(_)), "nothing was announced, so nothing waits");
    }

    #[test]
    fn a_disconnect_before_the_time_drops_the_deferred_pass() {
        let mut a = Announcer::default();
        let Decision::Run(g) = a.connected("r", 1000.0) else { panic!() };
        a.begin_pass("r", g, 1000.0);
        a.disconnected("r");
        a.connected("r", 1100.0);
        a.disconnected("r");
        assert!(a.take_due(5000.0).is_empty());
    }

    #[test]
    fn a_pass_of_an_earlier_connection_is_not_current() {
        let mut a = Announcer::default();
        let Decision::Run(first) = a.connected("r", 1000.0) else { panic!() };
        assert!(a.is_current("r", first));
        a.disconnected("r");
        assert!(!a.is_current("r", first));
        let Decision::Run(second) = a.connected("r", 2000.0) else { panic!() };
        assert!(!a.is_current("r", first), "a quick reconnect does not revive the old pass");
        assert!(a.is_current("r", second));
    }

    #[test]
    fn relays_are_independent() {
        let mut a = Announcer::default();
        let Decision::Run(g) = a.connected("a", 1000.0) else { panic!() };
        a.begin_pass("a", g, 1000.0);
        assert!(matches!(a.connected("b", 1010.0), Decision::Run(_)));
    }

    #[test]
    fn a_clock_set_back_does_not_park_the_pass_for_long() {
        let mut a = Announcer::default();
        let Decision::Run(g) = a.connected("r", 100_000.0) else { panic!() };
        a.begin_pass("r", g, 100_000.0);
        a.disconnected("r");
        assert_eq!(a.connected("r", 50_000.0), Decision::Defer(50_300.0));
    }

    #[test]
    fn a_pass_sends_the_active_chains_first() {
        let row = |n: u8, state: ChainState| {
            let mut r = IssuedChain::new([n; 16], vec![0x05; 33], 1, [n; 32], 16384, 1, 0);
            r.state = state;
            r
        };
        let rows = vec![row(1, ChainState::Revoked), row(2, ChainState::Superseded), row(3, ChainState::Active), row(0, ChainState::Active)];
        assert_eq!(pass_order(&rows), vec![[0; 16], [3; 16], [2; 16], [1; 16]]);
    }
}
