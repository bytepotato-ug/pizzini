//! Issuing a delivery chain: the order of the steps and what the relays are told when a chain is replaced or never arrives.
//!
//! The order is the point. The register row is written before anything touches a network, so a crash can never leave a
//! chain registered at a relay that this device has no record of. Only after the seed went out do the older chains of the
//! same contact device step down, because until then the contact still holds, and uses, the old one.

use super::*;
use crate::issued::{ChainId, ChainState};

impl Messenger {
    /// The id of `base` as each relay knows it (PROTOCOL 8.4), keyed by relay host.
    fn scoped_chain_ids(&self, base: &ChainId) -> HashMap<String, [u8; 16]> {
        let mut ids = HashMap::new();
        for l in self.0.client.links() {
            if let Ok(id) = token::relay_scoped_chain_id(base, &l.delivery_token_namespace()) {
                ids.insert(l.descriptor().host.clone(), id);
            }
        }
        ids
    }

    /// Steps 1 and 2 of issuing: note the fresh chain in the register and save it, then announce it at every relay.
    /// `false` leaves nothing behind (no row, nothing at a relay that this device could not take back), and the caller
    /// stops.
    pub(super) async fn begin_issue(&self, chain: &token::Chain, peer: &[u8], device: u8) -> bool {
        self.issued_record(chain, peer, device);
        if !self.flush_state() {
            self.issued_discard(&chain.chain_id);
            self.diag("chain issue ABORTED: the register row could not be saved, nothing sent");
            return false;
        }
        let ids = self.scoped_chain_ids(&chain.chain_id);
        let reg = self.0.client.fanout_register_chain(&ids, chain.root, chain.length, chain.version).await;
        if reg.verdict != SendVerdict::Delivered {
            self.diag(format!("chain registration reached no relay ({:?}), seed not shipped", reg.verdict));
            self.abandon_issue(&chain.chain_id).await;
            return false;
        }
        true
    }

    /// The seed did not go out: the contact never learns this chain. Forget the row and take the chain back from the relays
    /// (best effort; a relay that missed it forgets it after its idle time anyway). The chain before it stays the active one.
    pub(super) async fn abandon_issue(&self, chain_id: &ChainId) {
        self.issued_discard(chain_id);
        self.changed();
        self.withdraw_chain(chain_id, 0).await;
    }

    /// The seed went out. Every other active chain of this contact device steps down and is announced as running out
    /// (mode 1); beyond three of those the oldest are revoked and withdrawn at once (mode 0).
    pub(super) async fn finish_issue(&self, chain_id: &ChainId, peer: &[u8], device: u8) {
        let replaced = self.issued_supersede(peer, device, chain_id);
        self.changed();
        for id in &replaced.superseded {
            self.withdraw_chain(id, 1).await;
        }
        for id in &replaced.revoked {
            self.withdraw_chain(id, 0).await;
        }
    }

    /// Chains of a contact or device that was blocked or removed are already marked revoked in the register. Tell every
    /// connected relay now (mode 0), at most [`announce::ANNOUNCE_FRAMES_PER_SECOND`] frames a second. A relay that is not
    /// connected, or a call from outside a runtime, loses nothing: the revoked rows are withdrawn again on every connection
    /// until they age out, which is also the only thing that ends a chain at the relay, since the relay never expires one
    /// that is in use.
    pub(super) fn withdraw_revoked(&self, ids: Vec<ChainId>) {
        if ids.is_empty() {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        let m = self.clone();
        rt.spawn(async move {
            for (n, id) in ids.iter().enumerate() {
                if n > 0 && n % announce::ANNOUNCE_FRAMES_PER_SECOND == 0 {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                m.withdraw_chain(id, 0).await;
            }
        });
    }

    /// `peer` was unblocked: every device of it is owed a new chain. Served at once when a relay is connected, otherwise
    /// by a later [`Messenger::tick`].
    pub(super) fn owe_chains(&self, peer: &[u8]) {
        {
            let mut st = self.st();
            for device in st.dev.dir.devices_of(peer) {
                st.chains_owed.insert((peer.to_vec(), device));
            }
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        let m = self.clone();
        rt.spawn(async move { m.serve_owed_chains().await });
    }

    /// The (contact, device) pairs that need a new chain: those noted by an unblock, and those whose rows in the register
    /// are revoked with no active one beside them. Only contacts that are not blocked and devices with a session.
    fn owed_chains(&self) -> Vec<(Vec<u8>, u8)> {
        let st = self.st();
        let mut owed: HashSet<(Vec<u8>, u8)> = st.chains_owed.clone();
        let active = |p: &[u8], d: u8| {
            st.issued.iter().any(|r| r.state == ChainState::Active && r.owner_identity == p && r.owner_device == d)
        };
        for r in st.issued.iter().filter(|r| r.state == ChainState::Revoked) {
            if !active(&r.owner_identity, r.owner_device) {
                owed.insert((r.owner_identity.clone(), r.owner_device));
            }
        }
        let mut owed: Vec<_> = owed
            .into_iter()
            .filter(|(p, d)| {
                st.contacts.get(p).is_some_and(|c| {
                    !c.blocked
                        && st.dev.dir.devices_of(p).contains(d)
                        && if *d == 1 { c.session_established } else { st.dev.dir.channel(p, *d).session_established }
                })
            })
            .collect();
        owed.sort();
        owed
    }

    /// Serve what [`Messenger::owed_chains`] names. One pass at a time, so that two passes never replace each other's chain.
    pub(super) async fn serve_owed_chains(&self) {
        let _pass = self.0.owed_pass.lock().await;
        for (peer, device) in self.owed_chains() {
            if !self.connected() {
                return;
            }
            let served = if device == 1 {
                self.serve_chain_gated(&peer, None).await
            } else {
                self.serve_device_chain(&peer, device).await
            };
            if !served {
                continue;
            }
            let now = self.now();
            let blocked_meanwhile = {
                let mut st = self.st();
                st.chains_owed.remove(&(peer.clone(), device));
                let contact = st.contacts.get_mut(&peer);
                contact.is_some_and(|c| {
                    if device == 1 {
                        c.last_chain_served_at.get_or_insert(now);
                    }
                    c.blocked
                })
            };
            if blocked_meanwhile {
                let revoked = self.issued_revoke_contact(&peer);
                self.withdraw_revoked(revoked);
            }
            self.changed();
        }
    }

    /// DEREGISTER_CHAIN for `base` at every relay with that relay's own id for it.
    async fn withdraw_chain(&self, base: &ChainId, mode: u8) {
        let ids = self.scoped_chain_ids(base);
        let _ = self.0.client.fanout_deregister_chain(&ids, mode).await;
    }
}
