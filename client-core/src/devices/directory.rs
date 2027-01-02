//! Everything this install knows about linked devices, in memory (`DeviceDirectory.swift`, persisted in the iOS
//! tables `device_lists`, `linked_devices`, `device_peers`, `device_backlog`, schema v6).
//!
//! An account that never linked a device has an empty directory: no own list, no contact lists, local device 1.
//! Every query then answers "one device, device 1", which keeps single device accounts byte for byte on the old
//! behavior.

use std::collections::HashMap;

use pizzini_device_list::{decode_signed, ListBody, SignedList};

use super::list::{recipient_devices, sibling_devices, MAX_DEVICES};
use crate::token::Chain;

/// One of our own devices (`DeviceDirectory.OwnDevice`).
#[derive(Clone, Debug, PartialEq)]
pub struct OwnDevice {
    pub id: u8,
    pub name: String,
    /// Unix seconds.
    pub added_at: f64,
    pub is_local: bool,
}

/// Channel state toward one remote (identity, device), the per device counterpart of the fields `Contact` holds for
/// device 1 (`DeviceDirectory.Channel`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Channel {
    pub session_established: bool,
    pub outbound_chain: Option<Chain>,
    pub last_chain_served_at: Option<f64>,
    pub last_bundle_served_at: Option<f64>,
}

impl Channel {
    /// True once we can encrypt to the device AND present a token for it (`deviceChannelReady`).
    pub fn ready(&self) -> bool {
        self.session_established && self.outbound_chain.is_some()
    }
}

/// A verified signed list as stored: the strict decoding of what was accepted.
#[derive(Clone, Debug)]
pub struct StoredList {
    pub signed: SignedList,
    /// The exact wire bytes (re-attached to envelopes, handed to the storage layer).
    pub wire: Vec<u8>,
}

impl StoredList {
    /// Decode `wire` strictly; `None` when it is not a well formed list (signatures are NOT checked here, a caller that
    /// received it from the network has `DeviceStore::apply_device_list` check them).
    pub fn from_wire(wire: &[u8]) -> Option<Self> {
        let signed = decode_signed(wire, MAX_DEVICES).ok()?;
        Some(Self { signed, wire: wire.to_vec() })
    }
    pub fn body(&self) -> &ListBody {
        &self.signed.body
    }
    pub fn ids(&self) -> Vec<u8> {
        self.signed.body.entries.iter().map(|e| e.id).collect()
    }
    pub fn device_pub(&self, id: u8) -> Option<&[u8]> {
        self.signed.body.entries.iter().find(|e| e.id == id).map(|e| e.device_pub.as_slice())
    }
}

/// A copy a device is owed (`SQLiteStorage.BacklogItem`).
#[derive(Clone, Debug, PartialEq)]
pub struct BacklogItem {
    pub id: i64,
    pub peer: Vec<u8>,
    pub device: u8,
    pub message_id: [u8; 16],
    pub inner: Vec<u8>,
    pub ttl: u32,
    pub created_at: f64,
}

/// At most this many envelopes are kept for one device (phantom device limit, `maximumBacklogPerDevice`).
pub const MAX_BACKLOG_PER_DEVICE: usize = 100;
/// Backlog older than this is dropped (the longest a relay would have held it).
pub const BACKLOG_MAX_AGE_SECS: f64 = 7.0 * 86_400.0;

#[derive(Clone, Debug, Default)]
pub struct DeviceDirectory {
    /// Newest verified list per identity (contacts and ourselves).
    pub lists: HashMap<Vec<u8>, StoredList>,
    pub own_devices: Vec<OwnDevice>,
    pub channels: HashMap<(Vec<u8>, u8), Channel>,
    backlog: Vec<BacklogItem>,
    next_backlog_id: i64,
}

impl DeviceDirectory {
    pub fn local_device(&self) -> u8 {
        self.own_devices.iter().find(|d| d.is_local).map_or(1, |d| d.id)
    }

    pub fn list(&self, identity: &[u8]) -> Option<&ListBody> {
        self.lists.get(identity).map(StoredList::body)
    }

    /// Devices a message to `identity` is addressed to (device 1 without a list).
    pub fn devices_of(&self, identity: &[u8]) -> Vec<u8> {
        recipient_devices(self.list(identity))
    }

    /// Our other devices.
    pub fn siblings(&self, own_identity: &[u8]) -> Vec<u8> {
        sibling_devices(self.list(own_identity), self.local_device())
    }

    /// True once any device other than 1 exists for us or for a contact, or this install is not device 1: the signal to
    /// speak relay protocol 4 (`needsProtocolV4`).
    pub fn needs_protocol_v4(&self) -> bool {
        self.local_device() != 1 || self.lists.values().any(|l| l.signed.body.entries.iter().any(|e| e.id != 1))
    }

    pub fn channel(&self, identity: &[u8], device: u8) -> Channel {
        self.channels.get(&(identity.to_vec(), device)).cloned().unwrap_or_default()
    }

    pub fn mutate_channel(&mut self, identity: &[u8], device: u8, f: impl FnOnce(&mut Channel)) {
        f(self.channels.entry((identity.to_vec(), device)).or_default());
    }

    pub fn drop_channel(&mut self, identity: &[u8], device: u8) {
        self.channels.remove(&(identity.to_vec(), device));
    }

    /// Everything kept for an identity (a removed contact, `deleteDeviceState`).
    pub fn delete_identity(&mut self, identity: &[u8]) {
        self.lists.remove(identity);
        self.channels.retain(|(i, _), _| i.as_slice() != identity);
        self.backlog.retain(|b| b.peer.as_slice() != identity);
    }

    // ───── backlog ────────────────────────────────────────────────────────────────────────────────

    /// `appendBacklog`: a device that never answers must not make us keep copies without end, so the newest
    /// [`MAX_BACKLOG_PER_DEVICE`] stay.
    pub fn append_backlog(&mut self, peer: &[u8], device: u8, message_id: [u8; 16], inner: Vec<u8>, ttl: u32, now: f64) {
        self.next_backlog_id += 1;
        self.backlog.push(BacklogItem { id: self.next_backlog_id, peer: peer.to_vec(), device, message_id, inner, ttl, created_at: now });
        let mine: Vec<i64> = self.backlog.iter().filter(|b| b.peer == peer && b.device == device).map(|b| b.id).collect();
        if mine.len() > MAX_BACKLOG_PER_DEVICE {
            let cut = mine.len() - MAX_BACKLOG_PER_DEVICE;
            let drop: Vec<i64> = mine.into_iter().take(cut).collect();
            self.backlog.retain(|b| !drop.contains(&b.id));
        }
    }

    pub fn backlog_for(&self, peer: &[u8], device: u8) -> Vec<BacklogItem> {
        self.backlog.iter().filter(|b| b.peer == peer && b.device == device).cloned().collect()
    }

    pub fn backlog_len(&self) -> usize {
        self.backlog.len()
    }

    pub fn delete_backlog(&mut self, id: i64) {
        self.backlog.retain(|b| b.id != id);
    }

    /// Drop everything older than 7 days.
    pub fn prune_backlog(&mut self, now: f64) {
        self.backlog.retain(|b| now - b.created_at <= BACKLOG_MAX_AGE_SECS);
    }

    /// Everything a removed device (or removed contact) leaves behind.
    pub fn clear_backlog(&mut self, peer: &[u8], device: u8) {
        self.backlog.retain(|b| !(b.peer == peer && b.device == device));
    }

    /// For a storage layer: the backlog as it is.
    pub fn backlog_items(&self) -> &[BacklogItem] {
        &self.backlog
    }

    /// Load what a storage layer kept; ids are kept, the next id follows the highest.
    pub fn load_backlog(&mut self, items: Vec<BacklogItem>) {
        self.next_backlog_id = items.iter().map(|b| b.id).max().unwrap_or(0).max(self.next_backlog_id);
        self.backlog = items;
    }
}

/// Which devices of the backup's list a restored primary took over (`kept`, devices 2 to 5 that proved themselves alive) and which
/// it dropped (`dropped`) when it published its list without waiting longer for a sibling's newer one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreReport {
    pub kept: Vec<u8>,
    pub dropped: Vec<u8>,
}

/// Everything of the directory (and the bookkeeping that must survive a restart) in one value, for a storage layer
/// (`StateView.devices`): the tables `device_lists`, `linked_devices`, `device_peers`, `device_backlog` and the `meta` rows
/// of the iOS schema v6. Small (at most 5 devices per account, 100 backlog items per device), so it is handed out whole.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DeviceStateView {
    /// `(identity, counter, signed list)`.
    pub lists: Vec<(Vec<u8>, u32, Vec<u8>)>,
    pub own_devices: Vec<OwnDevice>,
    pub channels: Vec<(Vec<u8>, u8, Channel)>,
    pub backlog: Vec<BacklogItem>,
    pub link_pending_since: Option<f64>,
    pub primary_restore_wait: Option<f64>,
    /// Restored primary: the devices (2 to 5) of the backup's list that proved themselves alive since the restore.
    pub primary_restore_proven: Vec<u8>,
    /// What the fallback publication after a restore did, until the user dismisses the notice.
    pub restore_report: Option<RestoreReport>,
    /// Main device: until when the own list is offered again after a removal.
    pub own_list_removal_until: Option<f64>,
    /// `accountSync` stamps per object.
    pub stamps: Vec<(String, u64)>,
    /// Identities blocked through `accountSync` that are no contact, sorted. Stored as the rows of `blocked_identities` that
    /// belong to no contact.
    pub blocked_unknown: Vec<Vec<u8>>,
}

impl DeviceStateView {
    /// True when there is nothing a single device account would not have: no list of ours or a contact's naming a second
    /// device, no own device row, no channel, no backlog, no bookkeeping. Such a view is not written at all.
    pub fn is_trivial(&self) -> bool {
        self.channels.is_empty()
            && self.backlog.is_empty()
            && self.own_devices.is_empty()
            && self.link_pending_since.is_none()
            && self.primary_restore_wait.is_none()
            && self.primary_restore_proven.is_empty()
            && self.restore_report.is_none()
            && self.own_list_removal_until.is_none()
            && self.stamps.is_empty()
            && self.blocked_unknown.is_empty()
            && self.lists.iter().all(|(_, _, w)| StoredList::from_wire(w).is_some_and(|l| l.body().entries.len() == 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_directory_is_device_one() {
        let d = DeviceDirectory::default();
        assert_eq!(d.local_device(), 1);
        assert_eq!(d.devices_of(&[5; 33]), vec![1]);
        assert!(d.siblings(&[5; 33]).is_empty());
        assert!(!d.needs_protocol_v4());
    }

    #[test]
    fn backlog_keeps_the_newest_hundred_per_device() {
        let mut d = DeviceDirectory::default();
        for i in 0..130u32 {
            d.append_backlog(&[1; 33], 2, [i as u8; 16], vec![i as u8], 60, 10.0);
        }
        d.append_backlog(&[1; 33], 3, [0; 16], vec![9], 60, 10.0);
        let b = d.backlog_for(&[1; 33], 2);
        assert_eq!(b.len(), MAX_BACKLOG_PER_DEVICE);
        assert_eq!(b[0].inner, vec![30]);
        assert_eq!(d.backlog_for(&[1; 33], 3).len(), 1);
        d.prune_backlog(10.0 + BACKLOG_MAX_AGE_SECS + 1.0);
        assert_eq!(d.backlog_len(), 0);
    }
}
