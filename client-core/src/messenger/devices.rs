//! Linked devices on the messenger (docs/DEVICES-AND-BACKUP.md section 3, docs/PROTOCOL.md 7.13 and 11.9): the device lists
//! of contacts and of our own account, one channel (session, delivery token chain, serve times) per remote device, the
//! per device bundle and chain exchange, sending to every device of a contact and to our own other devices, and the
//! time driven upkeep (own list, half linked devices, backlog).
//!
//! This is the host half of `ChatStore+Devices.swift`, `ChatStore+DeviceKeys.swift`, `ChatStore+DeviceRelay.swift` and
//! `ChatStore+Linking.swift`; the rules it applies are in [`crate::devices`] and are replayed against Swift output. What
//! a sibling sent (`sentTranscript`, `readSync`, `accountSync`) is received in `siblings.rs`.

use std::collections::{BTreeSet, HashMap, HashSet};

use pizzini_crypto_core::{peer_ref, PqListError, SealReceived};
use pizzini_device_list::{ListBody, ListEntry};

use super::*;
use crate::devices::directory::{DeviceDirectory, OwnDevice, RestoreReport, StoredList};
use crate::devices::list::{self, CoreAnswer, DecideInput, Decision, Reason};
use crate::devices::list_offer;
use crate::devices::rules::{self, backlog_ttl, channel_policy, link_pending, relay_wire, restore_publish, GatedFrame, GatedFrameBuffer};
use crate::devices::sync::StampTable;
use crate::envelope::SentTranscript;

/// How long a redial waits for the relays to confirm that they handled what the old connections carried.
const REDIAL_BARRIER_LIMIT: Duration = Duration::from_secs(5);

/// Why a device erases itself (the host acts on [`MessengerEvent::DeviceRemovedSelf`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovedReason {
    /// The newest own list from device 1 no longer names this device with its key.
    ListNoLongerNamesDevice,
    /// A linked device that heard nothing from device 1 within 15 minutes of its import.
    LinkNeverConfirmed,
}

/// Everything the messenger keeps about linked devices that is not in [`DeviceDirectory`] itself.
#[derive(Default)]
pub(crate) struct DeviceRuntime {
    pub dir: DeviceDirectory,
    pub stamps: StampTable,
    /// Last envelope that proved a sibling alive (a proof by its listed key).
    pub sibling_last_heard: HashMap<u8, f64>,
    /// Main device: devices linked and not yet heard from, by publish time.
    pub link_watch: HashMap<u8, f64>,
    pub link_watch_retried: HashMap<u8, f64>,
    /// Linked device: set at the import, cleared when device 1 proved itself.
    pub link_pending_since: Option<f64>,
    /// Restored primary: when the restore happened (see `restore_publish`).
    pub primary_restore_wait: Option<f64>,
    /// Restored primary: the devices of the backup's list (2 to 5) that proved themselves alive since the restore. Only these
    /// stay on the list the fallback publication signs. Survives a restart inside the wait.
    pub restore_proven: BTreeSet<u8>,
    /// What the fallback publication kept and dropped, shown until the user dismisses it.
    pub restore_report: Option<RestoreReport>,
    pub gated: GatedFrameBuffer,
    pub retry_gated: bool,
    pub relay_wire: HashMap<String, relay_wire::Knowledge>,
    pub bundle_requested_at: HashMap<(Vec<u8>, u8), f64>,
    pub wanted_since: HashMap<(Vec<u8>, u8), f64>,
    /// Counter of our own list we last sent to a contact (device 1 only).
    pub own_list_sent_to: HashMap<Vec<u8>, u32>,
    /// Main device: until when the current list is offered again after it removed a device (a contact or sibling that was away
    /// longer than the relay holds a notice would otherwise keep the removed device on its list). Survives a restart.
    pub own_list_removal_until: Option<f64>,
    /// When the list was last offered to a contact / to a sibling (memory only: after a restart one more offer is made).
    pub own_list_offered_at: HashMap<Vec<u8>, f64>,
    pub sibling_list_offered_at: HashMap<u8, f64>,
    pub removed_self: bool,
    /// The host asked for the own list (`ensure_own_device_list`): from then on the upkeep keeps it. A host that never asks
    /// (a build without linked devices) never gets a list published on its behalf.
    pub manage_list: bool,
    pub used_bundles: HashSet<[u8; 32]>,
    /// "Last seen" marks moved by a sibling's read sync.
    pub last_seen: HashMap<Vec<u8>, f64>,
    /// Identities blocked through `accountSync` that are not contacts (bounded by `MAX_SYNCED_BLOCKS`).
    pub blocked_unknown: HashSet<Vec<u8>>,
    pub reassembler: Reassembler<MemoryChunkStore>,
    /// The device a received envelope came from, for the handlers that shared the device 1 path.
    pub rx_device: u8,
}

impl DeviceRuntime {
    pub(crate) fn new() -> Self {
        Self { rx_device: 1, ..Self::default() }
    }

    /// The restore wait is over (a newer own list was adopted, the list is signed, or the fallback published): what the wait
    /// gathered goes, and so do the watches it started, so a sibling that is merely switched off is not taken for an unanswered
    /// link 20 minutes later.
    pub(crate) fn end_restore_wait(&mut self) {
        if self.primary_restore_wait.take().is_some() {
            self.link_watch.clear();
            self.link_watch_retried.clear();
        }
        self.restore_proven.clear();
    }

    /// The directory and the bookkeeping that must survive a restart.
    pub(crate) fn view(&self) -> crate::devices::directory::DeviceStateView {
        let mut lists: Vec<(Vec<u8>, u32, Vec<u8>)> = self.dir.lists.iter().map(|(i, l)| (i.clone(), l.body().counter, l.wire.clone())).collect();
        lists.sort_by(|a, b| a.0.cmp(&b.0));
        let mut channels: Vec<(Vec<u8>, u8, crate::devices::Channel)> = self.dir.channels.iter().map(|((i, d), c)| (i.clone(), *d, c.clone())).collect();
        channels.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
        let mut stamps: Vec<(String, u64)> = self.stamps.entries().map(|(k, v)| (k.clone(), *v)).collect();
        stamps.sort();
        let mut blocked_unknown: Vec<Vec<u8>> = self.blocked_unknown.iter().cloned().collect();
        blocked_unknown.sort();
        crate::devices::directory::DeviceStateView {
            lists,
            own_devices: self.dir.own_devices.clone(),
            channels,
            backlog: self.dir.backlog_items().to_vec(),
            link_pending_since: self.link_pending_since,
            primary_restore_wait: self.primary_restore_wait,
            primary_restore_proven: self.restore_proven.iter().copied().collect(),
            restore_report: self.restore_report.clone(),
            own_list_removal_until: self.own_list_removal_until,
            stamps,
            blocked_unknown,
        }
    }
}

/// The device a bundle was made for (`Session.bundleDevice`): bytes 5 to 9 of the strict bundle, big endian.
pub fn bundle_device(bundle: &[u8]) -> Option<u8> {
    let b = bundle.get(5..9)?;
    u8::try_from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])).ok()
}

fn short(b: &[u8]) -> String {
    b.iter().take(4).map(|x| format!("{x:02x}")).collect()
}

impl Messenger {
    // ───── persistence ────────────────────────────────────────────────────────────────────────────

    /// What a store kept (after a start): lists, own device rows, channels, backlog, timers and stamps. Nothing is sent. A list
    /// that does not verify any more is ignored (the identity falls back to the list the libsignal store holds, or to one
    /// device). Call after the contacts were imported.
    pub fn import_device_state(&self, v: crate::devices::directory::DeviceStateView) {
        let mut st = self.st();
        for (identity, _, wire) in v.lists {
            if pizzini_device_list::verify_signed(&identity, &wire, 5).is_err() {
                continue;
            }
            if let Some(l) = StoredList::from_wire(&wire) {
                st.dev.dir.lists.insert(identity, l);
            }
        }
        let local = self.with_store(|s| s.local_device()).unwrap_or(1);
        let mut rows = v.own_devices;
        for r in rows.iter_mut() {
            r.is_local = r.id == local;
        }
        st.dev.dir.own_devices = rows;
        for (identity, device, ch) in v.channels {
            st.dev.dir.channels.insert((identity, device), ch);
        }
        st.dev.dir.load_backlog(v.backlog);
        st.dev.link_pending_since = v.link_pending_since;
        st.dev.primary_restore_wait = v.primary_restore_wait;
        st.dev.restore_proven = v.primary_restore_proven.into_iter().filter(|d| (2..=5).contains(d)).collect();
        st.dev.restore_report = v.restore_report;
        st.dev.own_list_removal_until = v.own_list_removal_until;
        st.dev.stamps.load(v.stamps);
        let known: HashSet<&Vec<u8>> = st.contacts.keys().collect();
        let strangers: HashSet<Vec<u8>> = v.blocked_unknown.into_iter().filter(|i| i.len() == 33 && !known.contains(i)).collect();
        st.dev.blocked_unknown = strangers;
        drop(st);
        self.rebuild_lists_from_store();
        self.apply_hello_version();
        self.watch_restore_candidates();
    }

    /// The libsignal store keeps every list it accepted; a directory that does not hold one yet takes it from there.
    pub fn rebuild_lists_from_store(&self) {
        let mut identities = vec![self.0.own.clone()];
        identities.extend(self.contacts().into_iter().map(|c| c.identity));
        for id in identities {
            if self.st().dev.dir.lists.contains_key(&id) {
                continue;
            }
            let wire = self.with_store(|s| s.peer_list(&id).map(|l| l.wire.clone())).flatten();
            if let Some(stored) = wire.and_then(|w| StoredList::from_wire(&w)) {
                self.st().dev.dir.lists.insert(id, stored);
            }
        }
    }

    // ───── reading the directory ───────────────────────────────────────────────────────────────

    pub(crate) fn with_store<R>(&self, f: impl FnOnce(&mut DeviceStore) -> R) -> Option<R> {
        self.0.store.lock().ok().map(|mut s| f(&mut s))
    }

    /// The account identity (33 bytes), the same on every device.
    pub fn own_identity(&self) -> Vec<u8> {
        self.0.own.clone()
    }

    /// This install's device id (1 is the primary).
    pub fn local_device(&self) -> u8 {
        self.with_store(|s| s.local_device()).unwrap_or(1)
    }

    /// The devices a message to `identity` goes to (device 1 without a list).
    pub fn devices_of(&self, identity: &[u8]) -> Vec<u8> {
        self.st().dev.dir.devices_of(identity)
    }

    /// Our other devices.
    pub fn siblings(&self) -> Vec<u8> {
        let local = self.local_device();
        list::sibling_devices(self.st().dev.dir.list(&self.0.own), local)
    }

    /// The rows of the device list screen: our devices with their names.
    pub fn own_devices(&self) -> Vec<OwnDevice> {
        self.st().dev.dir.own_devices.clone()
    }

    /// The newest signed list held for `identity` (a contact or ourselves), exactly as accepted.
    pub fn device_list_wire(&self, identity: &[u8]) -> Option<Vec<u8>> {
        self.st().dev.dir.lists.get(identity).map(|l| l.wire.clone())
    }

    pub fn is_removed_from_account(&self) -> bool {
        self.st().dev.removed_self
    }

    /// Rename one of our devices in the list.
    pub fn rename_own_device(&self, id: u8, name: &str) -> bool {
        let mut st = self.st();
        let ok = st.dev.dir.own_devices.iter_mut().find(|d| d.id == id).map(|d| d.name = name.trim().chars().take(64).collect()).is_some();
        drop(st);
        if ok {
            self.changed();
        }
        ok
    }

    /// True once a device other than 1 exists anywhere we talk, or this install is not device 1: the signal to speak relay
    /// protocol 4 (`needsRelayProtocolV4`). A primary that ever linked a device keeps speaking version 4 after removing them
    /// all: the relay has pinned its device key and refuses version 3 for the account.
    pub fn needs_relay_protocol_v4(&self) -> bool {
        let local = self.local_device();
        if local != 1 {
            return true;
        }
        if self.with_store(|s| (2..=5u8).any(|d| s.device_id_ever_assigned(d))).unwrap_or(false) {
            return true;
        }
        self.st().dev.dir.lists.values().any(|l| l.body().entries.iter().any(|e| e.id != 1))
    }

    /// The HELLO version for the next connection to `host` (`helloVersion(forHost:)`).
    pub fn hello_version_for(&self, host: &str) -> u8 {
        if self.local_device() != 1 {
            return 4;
        }
        let k = self.st().dev.relay_wire.get(host).copied().unwrap_or_default();
        match relay_wire::next_mode(self.needs_relay_protocol_v4(), &k, self.now()) {
            relay_wire::Mode::V4 => 4,
            relay_wire::Mode::V3 => 3,
        }
    }

    /// Set the client's HELLO version from what is known about every relay (one version for all links: version 4 as soon as
    /// one relay needs or knows it). Called whenever the directory or the knowledge changed.
    pub(crate) fn apply_hello_version(&self) {
        let hosts: Vec<String> = self.0.client.links().iter().map(|l| l.descriptor().host.clone()).collect();
        let v = if hosts.is_empty() { self.hello_version_for("") } else { hosts.iter().map(|h| self.hello_version_for(h)).max().unwrap_or(3) };
        self.0.client.set_hello_version(v);
    }

    /// Record what a connection taught about a relay's protocol version (7.13.10).
    pub(crate) fn note_relay_protocol(&self, host: &str, o: relay_wire::Observation) {
        let now = self.now();
        let mut st = self.st();
        let before = st.dev.relay_wire.get(host).copied().unwrap_or_default();
        let after = relay_wire::update(&before, o, now);
        st.dev.relay_wire.insert(host.to_string(), after);
        drop(st);
        self.apply_hello_version();
    }

    /// STATUS answer on a connection: the relay's protocol version.
    pub(crate) fn note_status_protocol(&self, host: &str, protocol_version: u8) {
        let wire = self.0.client.links().iter().find(|l| l.descriptor().host == host).and_then(|l| l.wire_version());
        match (wire, protocol_version) {
            (Some(4), 4) => self.note_relay_protocol(host, relay_wire::Observation::V4StatusAnswered),
            (Some(3), 3) => self.note_relay_protocol(host, relay_wire::Observation::V3StatusAnswered),
            _ => {}
        }
    }

    // ───── channels and delivery tokens ──────────────────────────────────────────────────────────

    pub(crate) fn channel_ready(&self, identity: &[u8], device: u8) -> bool {
        let st = self.st();
        if device == 1 {
            if let Some(c) = st.contacts.get(identity) {
                return c.session_established && c.outbound_chain.is_some();
            }
        }
        st.dev.dir.channel(identity, device).ready()
    }

    /// One delivery token for a frame to (identity, device); device 1 of a contact is the legacy chain in `Contact`.
    pub(crate) fn mint_for(&self, identity: &[u8], device: u8) -> Option<Token> {
        if device == 1 && self.contact(identity).is_some() {
            return self.mint(identity);
        }
        let mut st = self.st();
        let ch = st.dev.dir.channels.get_mut(&(identity.to_vec(), device))?;
        let t = token::next_token(ch.outbound_chain.as_mut()?)?;
        self.0.ship.minted(&(identity.to_vec(), device), t.index);
        drop(st);
        self.changed();
        Some(t)
    }

    pub(crate) fn rollback_for(&self, identity: &[u8], device: u8, minted: u32) {
        if device == 1 && self.contact(identity).is_some() {
            self.rollback(identity, minted);
            return;
        }
        self.0.ship.released(&(identity.to_vec(), device), minted);
        if let Some(chain) = self.st().dev.dir.channels.get_mut(&(identity.to_vec(), device)).and_then(|c| c.outbound_chain.as_mut()) {
            token::rollback(chain, minted);
        }
    }

    /// Send `plaintext` (kind byte first) to ONE device of an identity (a contact's or our own), now if the channel to it is
    /// ready, else from the backlog when it is (`sendToDevice`). A frame no relay took goes to the backlog too. True when a
    /// relay took it.
    pub(crate) async fn send_to_device(&self, identity: &[u8], device: u8, plaintext: &[u8], message_id: MessageId, ttl: u32, allow_backlog: bool) -> bool {
        if self.is_removed_from_account() {
            return false;
        }
        let now = self.now();
        let tok = if self.channel_ready(identity, device) { self.mint_for(identity, device) } else { None };
        let Some(tok) = tok else {
            if allow_backlog {
                self.st().dev.dir.append_backlog(identity, device, message_id, plaintext.to_vec(), ttl, now);
            }
            self.ensure_device_channel(identity, device).await;
            return false;
        };
        let sealed = match self.with_store(|s| s.seal_send(&peer_ref(identity, device), &message_id, plaintext)) {
            Some(Ok(s)) => s,
            _ => {
                self.rollback_for(identity, device, tok.index);
                if allow_backlog {
                    self.st().dev.dir.append_backlog(identity, device, message_id, plaintext.to_vec(), ttl, now);
                }
                return false;
            }
        };
        if !self.persist() {
            self.rollback_for(identity, device, tok.index);
            return false;
        }
        let r = self.ship_send(identity, device, &sealed, ttl, &tok).await;
        let ok = r.outcomes.iter().any(|(_, o)| *o == RelayOutcome::Ack);
        if !ok {
            self.rollback_for(identity, device, tok.index);
            if allow_backlog {
                self.st().dev.dir.append_backlog(identity, device, message_id, plaintext.to_vec(), ttl, now);
            }
        }
        self.changed();
        ok
    }

    /// A copy of a file chunk for another device: now when the channel is ready, else (or when no relay took it) kept in the
    /// backlog under a budget of its own ([`backlog_ttl::CHUNK_ITEMS_PER_DEVICE`], [`backlog_ttl::CHUNK_BYTES_PER_DEVICE`]).
    /// A catch up of up to 1024 chunks does not fit the backlog, so a chunk over the budget is dropped and the reassembler
    /// discards the half file; a small file or voice note arrives after the device came back. True when a relay took it now.
    pub(crate) async fn send_chunk_to_device(&self, identity: &[u8], device: u8, plaintext: &[u8], message_id: MessageId) -> bool {
        if self.send_to_device(identity, device, plaintext, message_id, backlog_ttl::CHUNK, false).await {
            return true;
        }
        if self.is_removed_from_account() {
            return false;
        }
        let now = self.now();
        let mut st = self.st();
        let (items, bytes) = st
            .dev
            .dir
            .backlog_for(identity, device)
            .iter()
            .filter(|b| b.ttl == backlog_ttl::CHUNK)
            .fold((0usize, 0usize), |a, b| (a.0 + 1, a.1 + b.inner.len()));
        if items < backlog_ttl::CHUNK_ITEMS_PER_DEVICE && bytes + plaintext.len() <= backlog_ttl::CHUNK_BYTES_PER_DEVICE {
            st.dev.dir.append_backlog(identity, device, message_id, plaintext.to_vec(), backlog_ttl::CHUNK, now);
        }
        false
    }

    /// Make sure a bundle exchange with (identity, device) is under way: at most one request per 10 minutes per device, and
    /// none for a device that never answered within a week (a phantom entry, L9).
    pub(crate) async fn ensure_device_channel(&self, identity: &[u8], device: u8) {
        if self.channel_ready(identity, device) {
            return;
        }
        // Device 1 of a contact has the legacy path (bundle request, chain serve, session refresh); a second, uncoordinated
        // request from here would only use up the contact's 6 hour allowance and break the refresh.
        if device == 1 && self.contact(identity).is_some() {
            return;
        }
        let now = self.now();
        let key = (identity.to_vec(), device);
        {
            let mut st = self.st();
            let wanted = *st.dev.wanted_since.entry(key.clone()).or_insert(now);
            if channel_policy::should_give_up(wanted, now) {
                st.dev.dir.clear_backlog(identity, device);
                return;
            }
            if st.dev.bundle_requested_at.get(&key).is_some_and(|t| now - t < channel_policy::BUNDLE_REQUEST_INTERVAL) {
                return;
            }
            // Claimed BEFORE the send: the pump (a list arrived) and the tick (maintenance) run concurrently, and both used to
            // pass the check above while the first request was still on its way. Every duplicate counts against the relay's
            // cap of 8 bundle requests per recipient device and hour, which a group of five devices reaches with the doubled
            // requests alone. A request no relay took gives the claim back.
            st.dev.bundle_requested_at.insert(key.clone(), now);
        }
        let taken = match self.0.client.fanout_request_bundle(identity, device).await {
            Ok(r) => {
                self.diag(format!("device BUNDLE_REQUEST to {}/{}: {:?}", short(identity), device, r.verdict));
                // Only a request a relay took counts as asked: a connection that cannot address the device yet (version 3)
                // is asked again at the next tick.
                r.outcomes.iter().any(|(_, o)| *o == RelayOutcome::Ack)
            }
            Err(e) => {
                self.diag(format!("device BUNDLE_REQUEST not sent: {e:?}"));
                false
            }
        };
        if !taken {
            self.st().dev.bundle_requested_at.remove(&key);
        }
    }

    /// The first time a device other than 1 appears, relays dialled with version 3 must be dialled again with version 4 (a
    /// version 3 connection cannot address a second device) (`reconnectIfProtocolChanged`).
    pub(crate) fn reconnect_if_protocol_changed(&self) -> bool {
        if !self.needs_relay_protocol_v4() || !self.0.client.links().iter().any(|l| l.wire_version() == Some(3)) {
            return false;
        }
        self.apply_hello_version();
        self.rebuild_relay_connections();
        true
    }

    /// Dial every relay again. The HELLO of each new connection carries our newest own list, which is how a relay learns that a
    /// device was removed and stops serving it.
    fn rebuild_relay_connections(&self) {
        let m = self.clone();
        m.0.redials.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        tokio::spawn(async move {
            // What is still on its way through the old connections must be handled first: a notice to a removed device that the
            // relay reads after the new HELLO can never be delivered.
            let wanted = m.0.client.is_wanted();
            m.0.client.wait_until_handled(REDIAL_BARRIER_LIMIT).await;
            if wanted && !m.0.client.is_wanted() {
                // The host disconnected meanwhile.
                m.0.redials.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                return;
            }
            m.0.client.disconnect();
            tokio::time::sleep(Duration::from_millis(150)).await;
            m.0.client.connect();
            // Sends wait for this (`connected_after_redial`), at most 10 seconds: a dead network must still give its error.
            for _ in 0..200 {
                if m.connected() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            m.0.redials.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        });
    }

    fn is_sibling_or_listed(&self, peer: &[u8], device: u8) -> bool {
        if peer == self.0.own.as_slice() {
            return self.siblings().contains(&device);
        }
        let known = self.contact(peer).is_some_and(|c| !c.blocked);
        known && self.devices_of(peer).contains(&device)
    }

    /// A device addressed BUNDLE_REQUEST (version 4: a device other than 1 asks, or one of our own devices). Serve our bundle
    /// and our chain, and ask for theirs if we have no session yet. The asker must be a device of the list we hold for it.
    pub(crate) async fn handle_device_bundle_request(&self, from: &[u8], device: u8) {
        self.diag(format!("device BUNDLE_REQUEST received from {}/{}", short(from), device));
        if !self.is_sibling_or_listed(from, device) {
            self.diag(format!("device BUNDLE_REQUEST from {}/{} ignored: not a listed device here (yet)", short(from), device));
            return;
        }
        let now = self.now();
        let ch = self.st().dev.dir.channel(from, device);
        if ch.last_bundle_served_at.is_some_and(|t| now - t < CHAIN_SERVE_COOLDOWN) {
            self.diag("device BUNDLE_REQUEST rate limited (6 h per device)");
            return;
        }
        let bundle = match self.with_store(|s| s.publish_bundle_for(&peer_ref(from, device))) {
            Some(Ok(b)) => b,
            _ => {
                self.diag("device BUNDLE_REQUEST: could not make a bundle");
                return;
            }
        };
        if !self.persist() {
            self.diag("device BUNDLE_RESPONSE ABORTED: could not save the new pre-keys");
            return;
        }
        let _ = self.0.client.fanout_send_bundle(from, device, &bundle).await;
        self.st().dev.dir.mutate_channel(from, device, |c| c.last_bundle_served_at = Some(now));
        self.changed();
        self.maybe_serve_pending_device_chain(from, device).await;
        if !self.st().dev.dir.channel(from, device).session_established {
            if let Ok(r) = self.0.client.fanout_request_bundle(from, device).await {
                self.diag(format!("device BUNDLE_REQUEST back: {:?}", r.verdict));
            }
        }
    }

    /// A device addressed BUNDLE_RESPONSE: start the session with that device (`handleDeviceBundle`).
    pub(crate) async fn handle_device_bundle(&self, from: &[u8], device: u8, bundle: &[u8]) {
        self.diag(format!("device BUNDLE_RESPONSE received from {}/{}", short(from), device));
        if !self.is_sibling_or_listed(from, device) {
            self.diag(format!("device BUNDLE_RESPONSE from {}/{} ignored: not a listed device here (yet)", short(from), device));
            return;
        }
        // The bundle must be the bundle OF the device that sent it.
        if bundle_device(bundle) != Some(device) {
            self.diag("device BUNDLE_RESPONSE names another device, dropped");
            return;
        }
        let digest = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(from);
            h.update(bundle);
            let d: [u8; 32] = h.finalize().into();
            d
        };
        if !self.st().dev.used_bundles.insert(digest) {
            self.diag("device BUNDLE_RESPONSE already used, dropped");
            return;
        }
        let init = self.with_store(|s| s.initiate_session(&peer_ref(from, device), bundle));
        match init {
            Some(Ok(())) => {}
            other => {
                self.diag(format!("initiateSession with a device failed: {:?}", other.map(|r| r.err().map(|e| e.to_string()))));
                return;
            }
        }
        if !self.persist() {
            return;
        }
        self.st().dev.dir.mutate_channel(from, device, |c| c.session_established = true);
        self.changed();
        self.maybe_serve_pending_device_chain(from, device).await;
        self.flush_device_backlog(from, device).await;
    }

    async fn maybe_serve_pending_device_chain(&self, peer: &[u8], device: u8) {
        let ch = self.st().dev.dir.channel(peer, device);
        if ch.session_established && ch.last_bundle_served_at.is_some() && ch.last_chain_served_at.is_none() {
            self.serve_device_chain(peer, device).await;
        }
    }

    /// Serve (or finish serving) our delivery token chain to (peer, device) (`serveDeviceChain`).
    pub(crate) async fn serve_device_chain(&self, peer: &[u8], device: u8) -> bool {
        if !self.st().dev.dir.channel(peer, device).session_established {
            return false;
        }
        let now = self.now();
        let Ok(chain) = token::mint_chain(self.0.cfg.chain_length) else { return false };
        if !self.begin_issue(&chain, peer, device).await {
            return false;
        }
        let mut inner = vec![InnerKind::ChainSeedDelivery.byte()];
        inner.extend_from_slice(&token::encode_chain(&chain));
        let sealed = match self.with_store(|s| s.seal_send(&peer_ref(peer, device), &rand_bytes(), &inner)) {
            Some(Ok(s)) => s,
            _ => {
                self.abandon_issue(&chain.chain_id).await;
                return false;
            }
        };
        if !self.persist() {
            self.abandon_issue(&chain.chain_id).await;
            return false;
        }
        let r = self.0.client.fanout_chain_seed(peer, device, &sealed).await;
        if r.verdict != SendVerdict::Delivered {
            self.abandon_issue(&chain.chain_id).await;
            return false;
        }
        self.finish_issue(&chain.chain_id, peer, device).await;
        self.st().dev.dir.mutate_channel(peer, device, |c| c.last_chain_served_at = Some(now));
        self.changed();
        true
    }

    /// A chain seed arrived from (peer, device other than 1, or one of our own devices) (`installDeviceChain`).
    pub(crate) async fn install_device_chain(&self, peer: &[u8], device: u8, chain: Chain) {
        self.st().dev.dir.mutate_channel(peer, device, |c| c.outbound_chain = Some(chain));
        self.changed();
        self.emit(MessengerEvent::DeviceChannelReady { peer: peer.to_vec(), device }).await;
        self.flush_device_backlog(peer, device).await;
        if peer != self.0.own.as_slice() && self.contact(peer).is_some() {
            self.drain_pending_sends(peer).await;
        }
    }

    /// A ratchet failure on a device other than 1 (or on one of our own devices): drop that device's session and set the
    /// channel up again (rate limited like a bundle request) (`resetDeviceChannel`).
    pub(crate) async fn reset_device_channel(&self, identity: &[u8], device: u8) {
        let _ = self.with_store(|s| s.forget_peer(&peer_ref(identity, device)));
        let _ = self.persist();
        self.st().dev.dir.mutate_channel(identity, device, |c| {
            c.session_established = false;
            c.outbound_chain = None;
            c.last_chain_served_at = None;
        });
        self.ensure_device_channel(identity, device).await;
    }

    /// Send the copies a device was owed once its channel is ready (`flushDeviceBacklog`).
    pub(crate) async fn flush_device_backlog(&self, identity: &[u8], device: u8) {
        if !self.channel_ready(identity, device) {
            return;
        }
        let now = self.now();
        self.st().dev.dir.prune_backlog(now);
        let items = self.st().dev.dir.backlog_for(identity, device);
        for item in items {
            let Some(tok) = self.mint_for(identity, device) else { return };
            let sealed = match self.with_store(|s| s.seal_send(&peer_ref(identity, device), &item.message_id, &item.inner)) {
                Some(Ok(s)) => s,
                _ => {
                    self.rollback_for(identity, device, tok.index);
                    return;
                }
            };
            if !self.persist() {
                self.rollback_for(identity, device, tok.index);
                return;
            }
            let r = self.ship_send(identity, device, &sealed, item.ttl, &tok).await;
            if !r.outcomes.iter().any(|(_, o)| *o == RelayOutcome::Ack) {
                self.rollback_for(identity, device, tok.index);
                return;
            }
            self.st().dev.dir.delete_backlog(item.id);
        }
        self.changed();
    }

    // ───── device lists ───────────────────────────────────────────────────────────────────────────────

    /// A `deviceList` envelope arrived from `owner` (a contact or ourselves) through `sender_device`. The store verified the
    /// sealed sender identity and device, including the receive gate, before this runs (`handleDeviceListEnvelope`).
    pub(crate) async fn handle_device_list_envelope(&self, payload: &[u8], owner: &[u8], sender_device: u8) {
        let is_own = owner == self.0.own.as_slice();
        if !is_own && self.contact(owner).is_none() {
            return;
        }
        let Some(stored) = StoredList::from_wire(payload) else {
            self.diag(format!("deviceList MALFORMED from {}", short(owner)));
            return;
        };
        let local = self.local_device();
        let Some(own_key) = self.with_store(|s| s.device_public_bytes()) else { return };
        let (has_list, current) = {
            let st = self.st();
            (st.dev.dir.lists.contains_key(owner), st.dev.dir.devices_of(owner))
        };
        let now_secs = self.now() as u64;
        let incoming_key = stored.device_pub(local).map(<[u8]>::to_vec);
        let input = DecideInput {
            owner,
            sender_device,
            has_list,
            current_devices: &current,
            own_identity: &self.0.own,
            own_device: local,
            own_device_key: &own_key,
            incoming_key_for_own_device: incoming_key.as_deref(),
        };
        let decision = list::decide(&input, || {
            let r = self.with_store(|s| s.apply_device_list(owner, payload, now_secs));
            match r {
                Some(r) => CoreAnswer::from_result(&r),
                None => CoreAnswer::Invalid,
            }
        });
        match decision {
            Decision::Accept => self.apply_accepted_list(owner, stored).await,
            Decision::RemovedFromAccount => {
                self.diag("own device list no longer names this device; removing this device");
                self.self_erase(RemovedReason::ListNoLongerNamesDevice).await;
            }
            Decision::PrimaryKeyNotListed => {
                self.diag("newer own list adopted; it does not name this primary's key, publishing it");
                self.apply_accepted_list(owner, stored).await;
                self.ensure_own_device_list().await;
            }
            Decision::IgnoreStale => {
                self.diag(format!("deviceList stale from {}; ignored", short(owner)));
                self.sync_list_from_core(owner).await;
            }
            Decision::Reject(reason) => {
                self.diag(format!("deviceList REJECTED ({}) from {}", reason.name(), short(owner)));
                if reason == Reason::ListKeyChanged && !is_own {
                    self.append_system(owner, "This contact sent a device list that does not match the one this chat trusts. It was ignored.".into());
                }
            }
        }
    }

    /// A `pqDeviceList` envelope (inner kind 0x18, PROTOCOL 11.12): a device list with its post-quantum attestation. The core
    /// verifies the attestation and holds it; the classical list inside then goes through the ordinary list handling, which
    /// adopts it only because the attestation is there.
    pub(crate) async fn handle_pq_device_list_envelope(&self, object: &[u8], owner: &[u8], sender_device: u8) {
        let is_own = owner == self.0.own.as_slice();
        if !is_own && self.contact(owner).is_none() {
            return;
        }
        let now = self.now() as u64;
        match self.with_store(|s| s.stage_pq_device_list(owner, object, now)) {
            Some(Ok(wire)) => {
                self.handle_device_list_envelope(&wire, owner, sender_device).await;
                // The attestation itself may have been committed (same list, new Q_dev set), or pinned with the list.
                let _ = self.persist();
                self.changed();
            }
            Some(Err(PqListError::NeedsCertificate)) => self.diag(format!("pqDeviceList from {} waits for its certificate", short(owner))),
            Some(Err(e)) => self.diag(format!("pqDeviceList from {} refused: {e:?}", short(owner))),
            None => {}
        }
    }

    /// An attestation that arrived before the certificate of its owner: try again now.
    pub(crate) async fn retry_pending_pq_list(&self, owner: &[u8], sender_device: u8) {
        if let Some(Some(object)) = self.with_store(|s| s.take_pending_pq_list(owner)) {
            self.handle_pq_device_list_envelope(&object, owner, sender_device).await;
        }
    }

    /// An envelope can carry the sender's newest list; the core adopts it before checking the proof. Apply what the core holds
    /// when it is newer than what the directory holds (`syncDeviceListFromCore`).
    pub(crate) async fn sync_list_from_core(&self, owner: &[u8]) {
        let is_own = owner == self.0.own.as_slice();
        let Some(Some((counter, wire))) = self.with_store(|s| s.peer_list(owner).map(|l| (l.counter, l.wire.clone()))) else { return };
        if self.st().dev.dir.lists.get(owner).is_some_and(|l| l.body().counter >= counter) {
            return;
        }
        let Some(stored) = StoredList::from_wire(&wire) else { return };
        if stored.body().counter != counter || pizzini_device_list::verify_signed(owner, &wire, 5).is_err() {
            return;
        }
        let local = self.local_device();
        if is_own {
            let mine = self.with_store(|s| s.device_public_bytes()).unwrap_or_default();
            if stored.device_pub(local) != Some(mine.as_slice()) {
                // Device 1 is never erased by a list: it signs them. Any other device that is no longer named was removed.
                if local == 1 {
                    self.diag("newer own device list does not name this primary's key; adopting and republishing");
                    self.apply_accepted_list(owner, stored).await;
                    self.ensure_own_device_list().await;
                    return;
                }
                self.diag("own device list no longer names this device; removing this device");
                self.self_erase(RemovedReason::ListNoLongerNamesDevice).await;
                return;
            }
        } else if self.contact(owner).is_none() {
            return;
        }
        self.apply_accepted_list(owner, stored).await;
    }

    pub(crate) async fn sync_all_lists_from_core(&self) {
        let own = self.0.own.clone();
        self.sync_list_from_core(&own).await;
        for c in self.contacts() {
            self.sync_list_from_core(&c.identity).await;
        }
    }

    /// The directory follows an accepted list: forget what the removed devices had, set channels up to the added ones
    /// (`applyAcceptedDeviceList`).
    pub(crate) async fn apply_accepted_list(&self, owner: &[u8], stored: StoredList) {
        let is_own = owner == self.0.own.as_slice();
        let local = self.local_device();
        let before = self.st().dev.dir.list(owner).map(|b| b.entries.clone());
        let tr = list::transition(before.as_deref(), stored.body());
        let after_ids = stored.ids();
        {
            let mut st = self.st();
            st.dev.dir.lists.insert(owner.to_vec(), stored.clone());
            if is_own {
                let mut rows = std::mem::take(&mut st.dev.dir.own_devices);
                rows.retain(|r| after_ids.contains(&r.id));
                for e in &stored.body().entries {
                    if !rows.iter().any(|r| r.id == e.id) {
                        rows.push(OwnDevice { id: e.id, name: default_device_name(e.id), added_at: crate::clock_clamp::foreign_secs_to_secs(e.added_at, self.now()), is_local: e.id == local });
                    }
                }
                for r in rows.iter_mut() {
                    r.is_local = r.id == local;
                }
                rows.sort_by_key(|r| r.id);
                st.dev.dir.own_devices = rows;
                if local == 1 {
                    st.dev.end_restore_wait();
                }
            }
        }
        if is_own && local == 1 {
            if let Some(max) = after_ids.iter().max() {
                // Ids are handed out lowest first and never again, so every id up to the highest one in the newest list has
                // been assigned: a restored primary must not reuse one its backup did not know.
                let _ = self.with_store(|s| s.raise_assigned_watermark(*max));
            }
        }
        let mut revoked = Vec::new();
        for d in &tr.removed {
            let _ = self.with_store(|s| s.forget_peer(&peer_ref(owner, *d)));
            let mut st = self.st();
            st.dev.dir.drop_channel(owner, *d);
            st.dev.dir.clear_backlog(owner, *d);
            st.dev.bundle_requested_at.remove(&(owner.to_vec(), *d));
            drop(st);
            revoked.extend(self.issued_revoke_device(owner, *d));
            let mut st = self.st();
            // The device's sender key chain in every group goes with it (13.9).
            if let Some(p) = groups::pid(owner) {
                for g in st.groups.iter_mut().filter(|g| g.device_distribution_ids.get(&p).is_some_and(|m| m.contains_key(d))) {
                    g.forget_device_chain(&p, *d);
                }
            }
        }
        let _ = self.persist();
        self.withdraw_revoked(revoked);
        for d in &tr.added {
            self.st().dev.wanted_since.remove(&(owner.to_vec(), *d));
        }
        for d in tr.added.iter().copied().filter(|d| !(is_own && *d == local)) {
            self.ensure_device_channel(owner, d).await;
        }
        if !tr.added.is_empty() || !tr.removed.is_empty() {
            self.emit(MessengerEvent::DeviceListChanged { owner: owner.to_vec(), added: tr.added.clone(), removed: tr.removed.clone() }).await;
            if is_own {
                for c in self.contacts() {
                    self.append_system(&c.identity, "Your linked devices changed.".into());
                }
            } else if self.contact(owner).is_some() {
                if !tr.added.is_empty() {
                    self.append_system(owner, "Your contact added a device.".into());
                }
                if !tr.removed.is_empty() {
                    self.append_system(owner, "Your contact removed a device.".into());
                }
            }
        }
        self.changed();
        self.apply_hello_version();
        self.reconnect_if_protocol_changed();
        self.st().dev.retry_gated = true;
    }

    /// This device was removed from the account: the host erases it (the same cryptographic erasure as the duress wipe, for
    /// this device only). The messenger stops sending.
    pub(crate) async fn self_erase(&self, reason: RemovedReason) {
        self.st().dev.removed_self = true;
        self.st().dev.link_pending_since = None;
        self.emit(MessengerEvent::DeviceRemovedSelf { reason }).await;
    }

    // ───── our own list (device 1) ──────────────────────────────────────────────────────────────────

    /// Device 1: make sure the account has a list that names this device with its CURRENT key. The first list is published
    /// before any device is linked, so contacts pin the list key early; after a restore or a transfer this device has a new
    /// key and republishes at once (counter from the clock) (`ensureOwnDeviceList`).
    pub async fn ensure_own_device_list(&self) {
        if self.local_device() != 1 {
            return;
        }
        self.st().dev.manage_list = true;
        // The post-quantum identity (PROTOCOL 11.11) is made here too, and only here: loading a store never makes one.
        if self.with_store(|s| s.generate_pq_identity()).unwrap_or(false) {
            self.diag("post-quantum identity made on this primary");
            let _ = self.persist();
        }
        // ... and the post-quantum list key (PROTOCOL 11.12), likewise only here.
        if self.with_store(|s| s.generate_pq_list_key()).unwrap_or(false) {
            self.diag("post-quantum list key made on this primary");
            let _ = self.persist();
        }
        if !self.with_store(|s| s.holds_list_key()).unwrap_or(false) {
            // Loading a store never makes a key by itself; this is the one place that does.
            if self.with_store(|s| s.generate_list_key()).unwrap_or(false) {
                self.diag("list key made on this primary");
                let _ = self.persist();
                if self.st().dev.primary_restore_wait.is_some() {
                    for c in self.contacts() {
                        self.append_system(&c.identity, "Your device list key was renewed after restoring an older backup. Contacts who saved your old key ignore your device lists until you add each other again with a new QR code. Messages still arrive.".into());
                    }
                }
            }
        }
        let listed = self.st().dev.dir.lists.contains_key(&self.0.own) && self.with_store(|s| s.own_device_key_listed()).unwrap_or(false);
        if listed {
            self.st().dev.end_restore_wait();
            // A device registered its post-quantum key, or the attestation was never made: sign the list again and attest it.
            if self.with_store(|s| s.own_pq_attestation_stale()).unwrap_or(false) && self.publish_own_device_list(None, &BTreeSet::new(), None).await {
                self.diag("own device list published again with its post-quantum attestation");
            }
            return;
        }
        if !self.with_store(|s| s.holds_list_key()).unwrap_or(false) {
            self.diag("no list key on this primary; cannot publish a device list");
            return;
        }
        // Restored from a backup that knew linked devices: wait for the newest own list from them instead of overwriting it
        // with the backup's old copy.
        let knew_linked = self.with_store(|s| (2..=5u8).any(|d| s.device_id_ever_assigned(d))).unwrap_or(false);
        let waiting = self.st().dev.primary_restore_wait;
        if !restore_publish::publish_now(waiting, knew_linked, self.now()) {
            self.diag("restored primary waits for the newest own device list from its devices");
            return;
        }
        // The list of a backup can be older than a removal: it may still name a device the user took out afterwards, and a list
        // signed from it would bring that device back with a counter above everything the contacts hold. After a restore only
        // device 1 and the devices that proved themselves alive during the wait go into the list.
        self.rebuild_lists_from_store();
        let (backup_ids, proven) = {
            let st = self.st();
            (st.dev.dir.devices_of(&self.0.own), st.dev.restore_proven.clone())
        };
        let restoring = waiting.is_some();
        let removing: BTreeSet<u8> = if restoring {
            let keep = restore_publish::entries_to_keep(&backup_ids, &proven);
            backup_ids.iter().copied().filter(|d| !keep.contains(d)).collect()
        } else {
            BTreeSet::new()
        };
        // The report is stored before the publication starts, so an app that stops in the middle of it still shows the notice
        // after the restart (the wait is still set then, and the next run recomputes the same report).
        let named_others = backup_ids.iter().any(|d| *d != 1);
        let had_report = self.st().dev.restore_report.clone();
        if restoring && named_others {
            let kept: Vec<u8> = backup_ids.iter().copied().filter(|d| *d != 1 && !removing.contains(d)).collect();
            self.st().dev.restore_report = Some(RestoreReport { kept, dropped: removing.iter().copied().collect() });
            let _ = self.persist();
        }
        if !self.publish_own_device_list(None, &removing, None).await {
            self.st().dev.restore_report = had_report;
            let _ = self.persist();
        } else {
            self.st().dev.end_restore_wait();
            let _ = self.persist();
            self.changed();
            self.diag("own device list published");
        }
    }

    /// What the fallback publication after the last restore did (`None` when none ran, or after the user dismissed it).
    pub fn restore_report(&self) -> Option<RestoreReport> {
        self.st().dev.restore_report.clone()
    }

    /// The user has read the restore notice.
    pub fn dismiss_restore_report(&self) {
        if self.st().dev.restore_report.take().is_some() {
            let _ = self.persist();
            self.changed();
        }
    }

    /// Restored primary inside the wait: every device the backup's list names, and that has not shown a sign of life yet, is
    /// watched like a device that was just linked (the list and the channel set-up are repeated every minute), so a sibling
    /// that is merely idle gets the chance to prove itself before the fallback publication drops it.
    fn watch_restore_candidates(&self) {
        if self.local_device() != 1 {
            return;
        }
        self.rebuild_lists_from_store();
        let todo: Vec<u8> = {
            let st = self.st();
            if st.dev.primary_restore_wait.is_none() {
                return;
            }
            st.dev.dir.devices_of(&self.0.own).into_iter().filter(|d| *d != 1 && !st.dev.restore_proven.contains(d)).collect()
        };
        for d in todo {
            self.watch_linked_device(d);
        }
    }

    /// The entries and the signed bytes of our next list, nothing published (`prepareLinking`'s first half).
    fn sign_next_own_list(&self, adding: Option<(u8, &[u8])>, removing: &BTreeSet<u8>) -> Option<Vec<u8>> {
        let my_key = self.with_store(|s| s.device_public_bytes())?;
        let now = self.now() as u64;
        let current = self.st().dev.dir.list(&self.0.own).map(|b| b.entries.clone());
        let mut entries = list::own_list_entries(current.as_deref(), removing, &my_key, now);
        if let Some((id, key)) = adding {
            if entries.iter().any(|e| e.id == id || e.device_pub == key) || entries.len() >= usize::from(list::MAX_DEVICES) {
                return None;
            }
            entries.push(ListEntry { id, added_at: now, device_pub: key.to_vec() });
        }
        entries.sort_by_key(|e| e.id);
        let tuples: Vec<(u8, u64, Vec<u8>)> = entries.iter().map(|e| (e.id, e.added_at, e.device_pub.clone())).collect();
        self.with_store(|s| {
            let counter = s.next_list_counter(now);
            s.sign_device_list(counter, &tuples).ok()
        })
        .flatten()
    }

    /// Publish a new list (device 1 only): `adding` a device with `name` and the public key it showed, and/or `removing`
    /// devices. Signs it (identity key and list key), adopts it, tells every contact and every device of ours (old and new, so
    /// a removed device learns it was removed), and drops the session, channel and backlog of every removed device
    /// (`publishOwnDeviceList`).
    pub async fn publish_own_device_list(&self, adding: Option<(u8, String, Vec<u8>)>, removing: &BTreeSet<u8>, pre_signed: Option<Vec<u8>>) -> bool {
        if self.local_device() != 1 || self.is_removed_from_account() {
            return false;
        }
        let own = self.0.own.clone();
        let Some(my_key) = self.with_store(|s| s.device_public_bytes()) else { return false };
        let now = self.now() as u64;
        let current = self.st().dev.dir.list(&own).map(|b| b.entries.clone());
        let mut entries = list::own_list_entries(current.as_deref(), removing, &my_key, now);
        if let Some((id, _, key)) = &adding {
            if entries.iter().any(|e| e.id == *id) || entries.len() >= usize::from(list::MAX_DEVICES) {
                return false;
            }
            entries.push(ListEntry { id: *id, added_at: now, device_pub: key.clone() });
        }
        entries.sort_by_key(|e| e.id);
        let wire = match pre_signed {
            Some(pre) => {
                // A list signed earlier (the one the new device already holds) is published byte for byte, but only if it
                // still names exactly what we add.
                let Some(p) = StoredList::from_wire(&pre) else { return false };
                if !list::pre_signed_matches(p.body(), &entries) {
                    return false;
                }
                pre
            }
            None => match self.sign_next_own_list(adding.as_ref().map(|(i, _, k)| (*i, k.as_slice())), removing) {
                Some(w) => w,
                None => return false,
            },
        };
        // The core is the judge of the counter, the signatures and the pinned key.
        let applied = self.with_store(|s| s.apply_device_list(&own, &wire, now));
        if !matches!(applied, Some(Ok(_))) {
            self.diag("own list not adopted");
            return false;
        }
        let Some(stored) = StoredList::from_wire(&wire) else { return false };
        // The attestation of this very list (PROTOCOL 11.12); `None` without a post-quantum list key (an old store).
        let pq_object = self.with_store(|s| s.sign_pq_attestation(&wire)).flatten();
        let old_ids: BTreeSet<u8> = self.st().dev.dir.devices_of(&own).into_iter().collect();
        {
            let mut st = self.st();
            st.dev.dir.lists.insert(own.clone(), stored.clone());
            if let Some((id, _, _)) = &adding {
                let id = *id;
                drop(st);
                let _ = self.with_store(|s| s.mark_device_assigned(id));
                st = self.st();
            }
            let mut rows = std::mem::take(&mut st.dev.dir.own_devices);
            if rows.is_empty() {
                rows.push(OwnDevice { id: 1, name: "This device".into(), added_at: crate::clock_clamp::foreign_secs_to_secs(entries.first().map_or(now, |e| e.added_at), now as f64), is_local: true });
            }
            let keep = stored.ids();
            rows.retain(|r| keep.contains(&r.id));
            if let Some((id, name, _)) = &adding {
                rows.push(OwnDevice { id: *id, name: name.clone(), added_at: now as f64, is_local: false });
            }
            rows.sort_by_key(|r| r.id);
            st.dev.dir.own_devices = rows;
        }
        // Contacts first (device keys shown), then our own devices.
        for c in self.contacts().into_iter().filter(|c| !c.blocked) {
            self.send_device_list_to_contact(&wire, &c.identity).await;
            self.offer_pq_list_to(&c.identity).await;
        }
        let mut plain = vec![InnerKind::DeviceList.byte()];
        plain.extend_from_slice(&wire);
        let targets: BTreeSet<u8> = old_ids.union(&stored.ids().into_iter().collect()).copied().filter(|d| *d != 1).collect();
        for d in targets.iter().copied() {
            self.send_to_device(&own, d, &plain, rand_bytes(), backlog_ttl::LIST_PUBLISH, true).await;
        }
        if let Some(object) = &pq_object {
            // A linked device pins the attestation of the account like a contact does, so a classical list alone no longer moves it:
            // the device that was removed gets the attested list too, it is how it learns that it must erase itself.
            let mut pq_plain = vec![InnerKind::PqDeviceList.byte()];
            pq_plain.extend_from_slice(object);
            for d in targets.iter().copied() {
                self.send_to_device(&own, d, &pq_plain, rand_bytes(), backlog_ttl::LIST_PUBLISH, true).await;
            }
        }
        let mut revoked = Vec::new();
        for d in removing.iter().copied().filter(|d| *d != 1) {
            revoked.extend(self.issued_revoke_device(&own, d));
            // The notice above is encrypted by now. Drop what we hold for the removed device: its session, its channel row,
            // its backlog. Its id is never reused.
            let _ = self.with_store(|s| s.forget_peer(&peer_ref(&own, d)));
            let mut st = self.st();
            st.dev.dir.drop_channel(&own, d);
            st.dev.dir.clear_backlog(&own, d);
            st.dev.bundle_requested_at.remove(&(own.clone(), d));
            st.dev.wanted_since.remove(&(own.clone(), d));
            st.dev.sibling_last_heard.remove(&d);
            st.dev.link_watch.remove(&d);
        }
        if stored.body().entries.len() > 1 || !removing.is_empty() || adding.is_some() {
            for c in self.contacts() {
                self.append_system(&c.identity, "Your linked devices changed.".into());
            }
        }
        if !removing.is_empty() {
            self.st().dev.own_list_removal_until = Some(now as f64 + list_offer::REMOVAL_WINDOW_SECS);
        }
        let _ = self.persist();
        self.changed();
        self.withdraw_revoked(revoked);
        self.apply_hello_version();
        let redialled = self.reconnect_if_protocol_changed();
        if !removing.is_empty() && !redialled {
            // The list is stored by now, so the new connections announce it: the relays cut the removed device off at once
            // instead of whenever a connection happens to be rebuilt.
            self.rebuild_relay_connections();
        }
        let added: Vec<u8> = adding.iter().map(|(i, _, _)| *i).collect();
        let removed: Vec<u8> = removing.iter().copied().collect();
        self.emit(MessengerEvent::DeviceListChanged { owner: own, added, removed }).await;
        true
    }

    /// Remove one of our other devices (device 1 only).
    pub async fn remove_linked_device(&self, id: u8) -> bool {
        if id == 1 {
            return false;
        }
        self.publish_own_device_list(None, &BTreeSet::from([id]), None).await
    }

    /// "Remove all other devices".
    pub async fn remove_all_other_devices(&self) -> bool {
        let others: BTreeSet<u8> = self.st().dev.dir.devices_of(&self.0.own).into_iter().filter(|d| *d != 1).collect();
        if others.is_empty() {
            return false;
        }
        self.publish_own_device_list(None, &others, None).await
    }

    /// Send our current signed list to a contact (every device of it): only to a contact that has shown it understands
    /// device keys (an older app would show an unknown message type), once per change (`sendDeviceList`).
    pub(crate) async fn send_device_list_to_contact(&self, wire: &[u8], contact: &[u8]) {
        let supported = self.with_store(|s| s.peer_understands_device_keys(contact)).unwrap_or(false);
        if !supported {
            self.diag(format!("deviceList for {} not sent: contact has not shown device-key support", short(contact)));
            return;
        }
        let Some(counter) = StoredList::from_wire(wire).map(|l| l.body().counter) else { return };
        let now = self.now();
        {
            let mut st = self.st();
            st.dev.own_list_sent_to.insert(contact.to_vec(), counter);
            st.dev.own_list_offered_at.insert(contact.to_vec(), now);
        }
        let mut inner = vec![InnerKind::DeviceList.byte()];
        inner.extend_from_slice(wire);
        for d in self.devices_of(contact) {
            self.send_to_device(contact, d, &inner, rand_bytes(), backlog_ttl::LIST_PUBLISH, true).await;
        }
    }

    /// The contact just showed it understands device keys: give it our list (once per change).
    pub(crate) async fn offer_own_list_to(&self, contact: &[u8]) {
        if self.local_device() != 1 {
            return;
        }
        let (wire, counter) = {
            let st = self.st();
            let Some(l) = st.dev.dir.lists.get(&self.0.own) else { return };
            (l.wire.clone(), l.body().counter)
        };
        if self.st().dev.own_list_sent_to.get(contact) == Some(&counter) {
            // Already sent once. While the list that removed a device is young, send it again now and then: the first copy may
            // have expired at the relay before the contact came back.
            let now = self.now();
            let due = {
                let st = self.st();
                list_offer::repeat_due(st.dev.own_list_removal_until, st.dev.own_list_offered_at.get(contact).copied(), now)
            };
            if !due {
                return;
            }
            self.diag(format!("own device list offered again to {}", short(contact)));
            // The attestation is sent once per counter too: let it go out again with the list.
            let _ = self.with_store(|s| s.forget_pq_list_object_sent(contact));
            self.send_device_list_to_contact(&wire, contact).await;
            self.offer_pq_list_to(contact).await;
            return;
        }
        self.send_device_list_to_contact(&wire, contact).await;
    }

    /// The contact announced a post-quantum identity: send it our certificate once, inside the session (PROTOCOL 11.11). It
    /// pins it on first use (or checks it against the fingerprint of the card it scanned). Device 1 only.
    pub(crate) async fn offer_pq_identity_to(&self, contact: &[u8]) {
        if self.local_device() != 1 {
            return;
        }
        let Some(cert) = self.with_store(|s| s.pq_certificate_for_delivery(contact)).flatten() else { return };
        let _ = self.persist();
        let mut inner = vec![InnerKind::PqIdentity.byte()];
        inner.extend_from_slice(&cert);
        for d in self.devices_of(contact) {
            self.send_to_device(contact, d, &inner, rand_bytes(), backlog_ttl::LIST_PUBLISH, true).await;
        }
    }

    /// Send `contact` the attestation of our device list (inner kind 0x18), once per list counter, only if it announced support
    /// (an older app would show an unknown message type). Device 1 only. The certificate goes first when it is due.
    pub(crate) async fn offer_pq_list_to(&self, contact: &[u8]) {
        if self.local_device() != 1 {
            return;
        }
        let Some(object) = self.with_store(|s| s.pq_list_object_for_delivery(contact)).flatten() else { return };
        let _ = self.persist();
        let mut inner = vec![InnerKind::PqDeviceList.byte()];
        inner.extend_from_slice(&object);
        let mut sent = false;
        for d in self.devices_of(contact) {
            sent |= self.send_to_device(contact, d, &inner, rand_bytes(), backlog_ttl::LIST_PUBLISH, true).await;
        }
        if !sent {
            // No chain yet (nothing could be sent or kept): offer it again with the next envelope or chain.
            let _ = self.with_store(|s| s.forget_pq_list_object_sent(contact));
        }
    }

    // ───── what the host calls on a schedule ─────────────────────────────────────────────────────────────

    /// Everything above that is driven by time (`startDeviceMaintenance` loop): the half linked device, the link watch of the
    /// main device, our own list, owed copies. Called by `tick`.
    pub(crate) async fn device_maintenance(&self) {
        if self.is_removed_from_account() {
            return;
        }
        let now = self.now();
        let local = self.local_device();
        if local != 1 && link_pending::should_wipe(self.st().dev.link_pending_since, now) {
            self.diag("linked device never heard from device 1; erasing this device");
            self.self_erase(RemovedReason::LinkNeverConfirmed).await;
            return;
        }
        if local == 1 {
            self.check_link_watch().await;
            if self.st().dev.manage_list {
                self.ensure_own_device_list().await;
            }
        }
        // A channel to a listed device that is not ready yet is asked for again (rate limited, and only a request a relay
        // took counts).
        let own = self.0.own.clone();
        let mut wanted: Vec<(Vec<u8>, u8)> = Vec::new();
        for d in self.siblings() {
            wanted.push((own.clone(), d));
        }
        for c in self.contacts().into_iter().filter(|c| !c.blocked) {
            for d in self.devices_of(&c.identity).into_iter().filter(|d| *d != 1) {
                wanted.push((c.identity.clone(), d));
            }
        }
        for (identity, d) in wanted {
            if !self.channel_ready(&identity, d) {
                self.ensure_device_channel(&identity, d).await;
            }
        }
        // Owed copies for every ready channel.
        let keys: Vec<(Vec<u8>, u8)> = {
            let st = self.st();
            st.dev.dir.backlog_items().iter().map(|b| (b.peer.clone(), b.device)).collect::<BTreeSet<_>>().into_iter().collect()
        };
        for (peer, d) in keys {
            if self.channel_ready(&peer, d) {
                self.flush_device_backlog(&peer, d).await;
            } else {
                self.ensure_device_channel(&peer, d).await;
            }
        }
        self.st().dev.dir.prune_backlog(now);
    }

    /// Main device: watch a device that was just linked until it answers (`watchLinkedDevice`).
    pub fn watch_linked_device(&self, id: u8) {
        let now = self.now();
        self.st().dev.link_watch.insert(id, now);
    }

    async fn check_link_watch(&self) {
        let now = self.now();
        let watch: Vec<(u8, f64)> = self.st().dev.link_watch.iter().map(|(k, v)| (*k, *v)).collect();
        let own = self.0.own.clone();
        for (id, published_at) in watch {
            let (heard, retried) = {
                let st = self.st();
                (st.dev.sibling_last_heard.get(&id).copied(), st.dev.link_watch_retried.get(&id).copied())
            };
            match link_pending::primary_action(published_at, heard, retried, now) {
                link_pending::PrimaryAction::Wait => {
                    if heard.is_some_and(|h| h >= published_at) {
                        let mut st = self.st();
                        st.dev.link_watch.remove(&id);
                        st.dev.link_watch_retried.remove(&id);
                    }
                }
                link_pending::PrimaryAction::Retry => {
                    self.st().dev.link_watch_retried.insert(id, now);
                    if let Some(wire) = self.device_list_wire(&own) {
                        let mut plain = vec![InnerKind::DeviceList.byte()];
                        plain.extend_from_slice(&wire);
                        self.send_to_device(&own, id, &plain, rand_bytes(), backlog_ttl::LIST_NUDGE, true).await;
                    }
                    self.ensure_device_channel(&own, id).await;
                }
                link_pending::PrimaryAction::RemoveUnanswered => {
                    self.diag(format!("linked device {id} never answered; removing it"));
                    {
                        let mut st = self.st();
                        st.dev.link_watch.remove(&id);
                        st.dev.link_watch_retried.remove(&id);
                    }
                    self.remove_linked_device(id).await;
                }
            }
        }
    }

    /// An envelope from device `device` of our own account proved that device alive (a proof by its listed key). On a linked
    /// device that confirms the link when it is device 1 and our key is listed (`confirmLinkedIfPending`).
    pub(crate) async fn note_sibling_alive(&self, device: u8) {
        let now = self.now();
        let local = self.local_device();
        let (confirm, newly_proven) = {
            let mut st = self.st();
            st.dev.sibling_last_heard.insert(device, now);
            // A restored primary counts a sibling of the backup's list as proven from its first sign of life on.
            let proves = local == 1
                && device != 1
                && st.dev.primary_restore_wait.is_some()
                && st.dev.dir.devices_of(&self.0.own).contains(&device)
                && st.dev.restore_proven.insert(device);
            (device == 1 && st.dev.link_pending_since.is_some(), proves)
        };
        if newly_proven {
            let _ = self.persist();
        }
        if confirm && self.with_store(|s| s.own_device_key_listed()).unwrap_or(false) {
            self.st().dev.link_pending_since = None;
            self.diag("link confirmed by device 1");
        }
        self.offer_own_list_to_sibling(device).await;
    }

    /// After a removal the main device gives a sibling that shows up the current list again, at most once per 6 hours and device
    /// and only while the window of `publish_own_device_list` is open: a sibling that was away longer than the relay holds a
    /// notice would otherwise keep the removed device. A device that is not on the list gets nothing.
    async fn offer_own_list_to_sibling(&self, device: u8) {
        if self.local_device() != 1 || device == 1 {
            return;
        }
        let now = self.now();
        let own = self.0.own.clone();
        let wire = {
            let st = self.st();
            if !list_offer::repeat_due(st.dev.own_list_removal_until, st.dev.sibling_list_offered_at.get(&device).copied(), now) {
                return;
            }
            let Some(l) = st.dev.dir.lists.get(&own) else { return };
            if !l.ids().contains(&device) {
                return;
            }
            l.wire.clone()
        };
        self.st().dev.sibling_list_offered_at.insert(device, now);
        self.diag(format!("own device list offered again to device {device}"));
        let mut plain = vec![InnerKind::DeviceList.byte()];
        plain.extend_from_slice(&wire);
        self.send_to_device(&own, device, &plain, rand_bytes(), backlog_ttl::LIST_PUBLISH, true).await;
        if let Some(object) = self.with_store(|s| s.own_pq_attestation()).flatten() {
            let mut pq_plain = vec![InnerKind::PqDeviceList.byte()];
            pq_plain.extend_from_slice(&object);
            self.send_to_device(&own, device, &pq_plain, rand_bytes(), backlog_ttl::LIST_PUBLISH, true).await;
        }
    }

    /// A device was just linked from a provisioning: it must hear from device 1 within 15 minutes or erase itself.
    pub fn begin_link_pending(&self) {
        let now = self.now();
        self.st().dev.link_pending_since = Some(now);
    }

    pub fn link_pending_since(&self) -> Option<f64> {
        self.st().dev.link_pending_since
    }

    /// Restored primary: wait for the newest own list before publishing (`Storage.setPrimaryRestoreWait`).
    pub fn set_primary_restore_wait(&self, since: Option<f64>) {
        let mut st = self.st();
        st.dev.primary_restore_wait = since;
        // Whatever an earlier wait gathered says nothing about this backup.
        st.dev.restore_proven.clear();
    }

    /// What the host does right after an import (a restore, a transfer, a provisioning), as the rules say.
    pub async fn after_import(&self, kind: crate::devices::restore::ImportKind) {
        let a = crate::devices::restore::after_import(kind);
        let now = self.now();
        if a.wait_for_own_list {
            self.set_primary_restore_wait(Some(now));
        }
        if a.wait_for_own_list {
            self.watch_restore_candidates();
        }
        if a.link_pending {
            self.begin_link_pending();
        }
        if a.invalidate_group_chains {
            self.invalidate_restored_chains();
        }
        self.apply_hello_version();
        if a.ensure_own_list {
            self.ensure_own_device_list().await;
        }
    }

    // ───── frames the gate refused (L11) ──────────────────────────────────────────────────────────────────────

    /// The gate refused an envelope from a known contact (not in the list, or no valid proof by the listed key). The core may
    /// just have adopted a list the envelope carried; either way hold the bytes for the list that may still be on its way.
    pub(crate) async fn hold_gated_frame(&self, sealed: &[u8], chain_seed: bool) {
        self.sync_all_lists_from_core().await;
        let sender = self.with_store(|s| s.peek_sealed_sender(sealed)).flatten();
        let now = self.now();
        let mut st = self.st();
        st.dev.gated.hold(GatedFrame { sealed: sealed.to_vec(), is_ack_frame: false, chain_seed, held_since: now, sender }, now);
        let n = st.dev.gated.frames().len();
        drop(st);
        self.diag(format!("envelope held for a device list ({n} held)"));
    }

    /// Frames refused only because a list was not known yet are tried again (called by the pump after an event).
    pub(crate) async fn retry_gated_frames(&self) {
        for _ in 0..4 {
            if !std::mem::take(&mut self.st().dev.retry_gated) {
                return;
            }
            let now = self.now();
            let frames = self.st().dev.gated.take_all(now);
            if frames.is_empty() {
                return;
            }
            for f in frames {
                if f.chain_seed {
                    self.handle_chain_seed_frame(&f.sealed).await;
                } else {
                    self.handle_sealed(&f.sealed).await;
                }
            }
        }
    }

    // ───── what a send does for the other devices ──────────────────────────────────────────────────────────────

    /// After a 1:1 message left for device 1 of `peer`: the same inner message for the contact's other devices (companions,
    /// from the backlog when a channel is not ready) and a `sentTranscript` for our own other devices (`sealCompanions`,
    /// `sendTranscripts`). A file chunk is not kept for a device without a ready channel (a catch-up of up to 1024 chunks
    /// would not fit the backlog) (`allowBacklog: false`).
    pub(crate) async fn after_one_to_one_send(&self, peer: &[u8], id: MessageId, inner: &[u8], sent_at: f64, ttl: u32) {
        let kind = inner.first().copied();
        let chunk = kind == Some(InnerKind::FileChunk.byte());
        for d in self.devices_of(peer).into_iter().filter(|d| *d != 1) {
            if chunk {
                self.send_chunk_to_device(peer, d, inner, id).await;
            } else {
                self.send_to_device(peer, d, inner, id, ttl, true).await;
            }
        }
        self.send_transcripts(peer, id, sent_at, inner, !chunk).await;
    }

    /// `sentTranscript` to every other device of our own account. `recipient` is a contact's identity (33 bytes) or a group id
    /// (16 bytes).
    pub(crate) async fn send_transcripts(&self, recipient: &[u8], message_id: MessageId, sent_at: f64, inner: &[u8], backlog: bool) {
        let siblings = self.siblings();
        let Some(kind) = inner.first() else { return };
        if siblings.is_empty() || !SentTranscript::ALLOWED_INNER_KINDS.contains(kind) {
            return;
        }
        let t = SentTranscript { message_id, sent_at_millis: (sent_at * 1000.0).max(0.0) as u64, recipient: recipient.to_vec(), inner: inner.to_vec() };
        let mut plain = vec![InnerKind::SentTranscript.byte()];
        plain.extend_from_slice(&t.encode());
        let own = self.0.own.clone();
        for d in siblings {
            if backlog {
                self.send_to_device(&own, d, &plain, rand_bytes(), backlog_ttl::TRANSCRIPT, true).await;
            } else {
                self.send_chunk_to_device(&own, d, &plain, rand_bytes()).await;
            }
        }
    }

    /// Tell our other devices which conversation we have read up to (`sendReadSync`). `scope` is a contact identity or a group
    /// id; `up_to` the newest message id read (zeros when unknown).
    pub async fn send_read_sync(&self, scope: &[u8], up_to: Option<[u8; 16]>) {
        let siblings = self.siblings();
        if siblings.is_empty() {
            return;
        }
        let rs = crate::envelope::ReadSync { scope: scope.to_vec(), up_to_message_id: up_to.unwrap_or([0u8; 16]), read_at_millis: (self.now() * 1000.0) as u64 };
        let mut plain = vec![InnerKind::ReadSync.byte()];
        plain.extend_from_slice(&rs.encode());
        let own = self.0.own.clone();
        for d in siblings {
            self.send_to_device(&own, d, &plain, rand_bytes(), backlog_ttl::READ_SYNC, true).await;
        }
    }

    /// Tell our other devices about a change (`sendAccountSync`). Replacing changes keep their stamp here too, so an older
    /// change arriving from another device cannot undo this one.
    pub async fn send_account_sync(&self, change: crate::envelope::AccountChange) {
        let siblings = self.siblings();
        if siblings.is_empty() {
            return;
        }
        let stamp = (self.now() * 1000.0).max(0.0) as u64;
        let sync = crate::envelope::AccountSync { stamp_millis: stamp, change };
        if let Some(key) = sync.last_writer_key() {
            self.st().dev.stamps.set(&key, stamp);
        }
        let mut plain = vec![InnerKind::AccountSync.byte()];
        plain.extend_from_slice(&sync.encode());
        let own = self.0.own.clone();
        for d in siblings {
            self.send_to_device(&own, d, &plain, rand_bytes(), backlog_ttl::ACCOUNT_SYNC, true).await;
        }
    }

    // ───── linking (docs/DEVICES-AND-BACKUP.md "Linking flow") ────────────────────────────────────────────────────

    /// Main device: build what a new device receives. Nothing is published and nothing changes until `complete_linking`. The
    /// new device's own libsignal store holds the account identity and its device id and the lists we know, no session of this
    /// device and no list key (`prepareLinking`).
    pub fn prepare_linking(&self, name: &str, device_pub: &[u8]) -> Option<PreparedLinking> {
        if self.local_device() != 1 || device_pub.len() != 33 {
            return None;
        }
        let own = self.0.own.clone();
        let in_use = self.devices_of(&own);
        let new_id = self.with_store(|s| s.next_free_device_id(&in_use))??;
        let signed = self.sign_next_own_list(Some((new_id, device_pub)), &BTreeSet::new())?;
        pizzini_device_list::verify_signed(&own, &signed, 5).ok()?;
        let (blob, lists) = {
            let mut s = self.0.store.lock().ok()?;
            let mut fresh = DeviceStore::from_identity(&s.identity_keypair_bytes()).ok()?;
            fresh.set_local_device(new_id).ok()?;
            for c in self.st().contacts.values() {
                fresh.register_peer(&c.identity);
            }
            let mut held = Vec::new();
            for (identity, l) in self.st().dev.dir.lists.iter().filter(|(i, _)| i.as_slice() != own.as_slice()) {
                let _ = fresh.apply_device_list(identity, &l.wire, self.now() as u64);
                held.push((identity.clone(), l.wire.clone()));
            }
            fresh.register_peer(&own);
            // The pair root and the contacts' contributions (PROTOCOL 11.10): the new device's first sessions with each
            // contact must carry the initiation tag.
            s.ensure_pair_root_for_sharing();
            s.share_pair_state_with(&mut fresh);
            // The new device pins the attestation of our account (PROTOCOL 11.12) and takes its own list only with one.
            if let Some(object) = s.pq_attestation_for_provisioning(&signed) {
                fresh.stage_pq_device_list(&own, &object, self.now() as u64).ok()?;
            }
            fresh.apply_device_list(&own, &signed, self.now() as u64).ok()?;
            let _ = &mut s;
            (fresh.serialize_export().ok()?, held)
        };
        let mut rows: Vec<OwnDevice> = self.own_devices();
        if rows.is_empty() {
            rows.push(OwnDevice { id: 1, name: "This device".into(), added_at: self.now(), is_local: true });
        }
        rows.push(OwnDevice { id: new_id, name: name.to_string(), added_at: self.now(), is_local: false });
        Some(PreparedLinking { device_store_blob: blob, new_device_id: new_id, new_device_pub: device_pub.to_vec(), new_list: signed, contact_lists: lists, own_devices: rows })
    }

    /// The new device confirmed it holds everything: publish the list that names it, byte for byte (`completeLinking`).
    pub async fn complete_linking(&self, p: &PreparedLinking) -> bool {
        let name = p.own_devices.iter().find(|d| d.id == p.new_device_id).map(|d| d.name.clone()).unwrap_or_else(|| default_device_name(p.new_device_id));
        let ok = self.publish_own_device_list(Some((p.new_device_id, name, p.new_device_pub.clone())), &BTreeSet::new(), Some(p.new_list.clone())).await;
        if ok {
            self.diag(format!("linked device {} published", p.new_device_id));
            // Keep repeating the list and the channel set-up until the new device answers.
            self.watch_linked_device(p.new_device_id);
        }
        ok
    }

    /// New device, after the import: a session with device 1 of every contact (and the contact's other devices) and with our
    /// other devices (`establishSessionsAfterLinking`, `establishSiblingSessionsAfterLinking`).
    pub async fn establish_sessions_after_linking(&self) {
        let own = self.0.own.clone();
        for c in self.contacts() {
            self.request_bundle(&c.identity).await;
            for d in self.devices_of(&c.identity).into_iter().filter(|d| *d != 1) {
                self.ensure_device_channel(&c.identity, d).await;
            }
        }
        for d in self.siblings() {
            self.ensure_device_channel(&own, d).await;
        }
    }

    /// New device: after the provisioning import, give the messenger the lists the provisioning held (the store knows them,
    /// the directory follows) and the rows of our devices.
    pub async fn adopt_imported_lists(&self, own_devices: Vec<OwnDevice>) {
        let local = self.local_device();
        let mut rows = own_devices;
        for r in rows.iter_mut() {
            r.is_local = r.id == local;
        }
        self.st().dev.dir.own_devices = rows;
        let own = self.0.own.clone();
        let mut identities = vec![own];
        identities.extend(self.contacts().into_iter().map(|c| c.identity));
        for id in identities {
            let wire = self.with_store(|s| s.peer_list(&id).map(|l| l.wire.clone())).flatten();
            if let Some(stored) = wire.and_then(|w| StoredList::from_wire(&w)) {
                self.st().dev.dir.lists.insert(id, stored);
            }
        }
        self.apply_hello_version();
        self.changed();
    }
}

/// What the main device builds for a new device (`LinkProvisioning`): the new device's libsignal store (exported), the id,
/// the already signed list the main device publishes once the new device confirmed, the contact lists and our devices.
#[derive(Debug, Clone)]
pub struct PreparedLinking {
    pub device_store_blob: Vec<u8>,
    pub new_device_id: u8,
    pub new_device_pub: Vec<u8>,
    pub new_list: Vec<u8>,
    pub contact_lists: Vec<(Vec<u8>, Vec<u8>)>,
    pub own_devices: Vec<OwnDevice>,
}

pub fn default_device_name(id: u8) -> String {
    format!("Device {id}")
}

#[allow(dead_code)]
fn _unused(_: &SealReceived, _: &ListBody, _: &rules::GatedFrameBuffer) {}
