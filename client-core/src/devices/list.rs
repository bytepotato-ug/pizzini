//! Receiver rules of a device list and the fan-out plan (`DeviceList.swift` `DeviceListPolicy`,
//! `DeviceMessages.swift` `DeviceFanout`, `ChatStore+Devices.swift` `applyAcceptedDeviceList` and `ownListEntries`).
//!
//! Everything here is pure: what the crypto core answers is injected, so the rules replay against Swift without keys.

use std::collections::{BTreeSet, HashMap};

use pizzini_device_list::{ListBody, ListEntry, ListError};

/// Most devices of one account (`Session.maxDevices`).
pub const MAX_DEVICES: u8 = 5;

/// Devices a message to a contact is encrypted for: the devices of the newest list we hold for it; with no list,
/// device 1 (a contact on an app that predates linked devices has exactly one). `DeviceFanout.recipientDevices`.
pub fn recipient_devices(contact_list: Option<&ListBody>) -> Vec<u8> {
    contact_list.map_or_else(|| vec![1], |l| l.entries.iter().map(|e| e.id).collect())
}

/// Our other devices, which get a `sentTranscript`, a `readSync` or an `accountSync`. `DeviceFanout.siblingDevices`.
pub fn sibling_devices(own_list: Option<&ListBody>, own_device: u8) -> Vec<u8> {
    recipient_devices(own_list).into_iter().filter(|d| *d != own_device).collect()
}

/// Group sender-key distribution goes to every device of every member (members other than us), plus our own other
/// devices so that they can read what we send from this device. `DeviceFanout.groupDistributionTargets`.
pub fn group_distribution_targets(
    members: &[Vec<u8>],
    lists: &HashMap<Vec<u8>, ListBody>,
    own_identity: &[u8],
    own_list: Option<&ListBody>,
    own_device: u8,
) -> Vec<(Vec<u8>, u8)> {
    let mut out = Vec::new();
    for m in members.iter().filter(|m| m.as_slice() != own_identity) {
        for d in recipient_devices(lists.get(m)) {
            out.push((m.clone(), d));
        }
    }
    for d in sibling_devices(own_list, own_device) {
        out.push((own_identity.to_vec(), d));
    }
    out
}

/// What the crypto core (`DeviceStore::apply_device_list`) answered. `DeviceListPolicy.CoreAnswer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreAnswer {
    Applied,
    Stale,
    ListKeyMismatch,
    BadSignature,
    CounterTooFar,
    Invalid,
}

impl CoreAnswer {
    pub fn from_result<T>(r: &Result<T, ListError>) -> Self {
        match r {
            Ok(_) => CoreAnswer::Applied,
            Err(ListError::Stale) => CoreAnswer::Stale,
            Err(ListError::ListKeyMismatch) => CoreAnswer::ListKeyMismatch,
            Err(ListError::BadIdentitySignature) | Err(ListError::BadListSignature) => CoreAnswer::BadSignature,
            Err(ListError::CounterTooFar) => CoreAnswer::CounterTooFar,
            Err(_) => CoreAnswer::Invalid,
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "applied" => Self::Applied,
            "stale" => Self::Stale,
            "listKeyMismatch" => Self::ListKeyMismatch,
            "badSignature" => Self::BadSignature,
            "counterTooFar" => Self::CounterTooFar,
            "invalid" => Self::Invalid,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    BadSignature,
    /// Only device 1 (the primary) publishes a list, for any account.
    NotFromPrimary,
    /// The envelope carrying the list came from a device the sender's newest list does not name.
    SenderDeviceNotListed,
    /// Signed under a list key other than the one pinned for the account.
    ListKeyChanged,
    /// Counter more than two days ahead of our clock.
    CounterTooFar,
    Malformed,
}

impl Reason {
    /// The word the Swift `Reason` has as raw value (recorded in the golden vectors).
    pub fn name(self) -> &'static str {
        match self {
            Reason::BadSignature => "badSignature",
            Reason::NotFromPrimary => "notFromPrimary",
            Reason::SenderDeviceNotListed => "senderDeviceNotListed",
            Reason::ListKeyChanged => "listKeyChanged",
            Reason::CounterTooFar => "counterTooFar",
            Reason::Malformed => "malformed",
        }
    }
}

/// What a receiver does with a device list that arrived in a `deviceList` envelope (`DeviceListPolicy.Decision`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Newer than what we hold, valid, under the pinned list key: store it (the crypto core already follows it).
    Accept,
    /// Valid but not newer (replay or reordering): ignore silently.
    IgnoreStale,
    /// Our own list from device 1 that no longer names this device with this device's key: the device was removed
    /// and the host erases it (`MessengerEvent::DeviceRemovedSelf`).
    RemovedFromAccount,
    /// Our own newer list, adopted by the primary, does not name the primary's current key (a restored primary has
    /// a new one): the primary is never removed by a list, it publishes its key into the newest list.
    PrimaryKeyNotListed,
    Reject(Reason),
}

impl Decision {
    pub fn name(self) -> String {
        match self {
            Decision::Accept => "accept".into(),
            Decision::IgnoreStale => "ignoreStale".into(),
            Decision::RemovedFromAccount => "removedFromAccount".into(),
            Decision::PrimaryKeyNotListed => "primaryKeyNotListed".into(),
            Decision::Reject(r) => format!("reject:{}", r.name()),
        }
    }
}

/// Inputs of [`decide`] that describe this install and the envelope.
pub struct DecideInput<'a> {
    /// The verified sealed sender identity of the envelope (a list does not name its owner on the wire).
    pub owner: &'a [u8],
    pub sender_device: u8,
    pub has_list: bool,
    pub current_devices: &'a [u8],
    pub own_identity: &'a [u8],
    pub own_device: u8,
    pub own_device_key: &'a [u8],
    /// The device key the incoming list names for `own_device`, if any.
    pub incoming_key_for_own_device: Option<&'a [u8]>,
}

/// `DeviceListPolicy.decide`. `core` asks the crypto core to verify and adopt the list; it is called only once every
/// host rule passed, because it changes the core's state.
pub fn decide(i: &DecideInput<'_>, core: impl FnOnce() -> CoreAnswer) -> Decision {
    // The envelope's sender is the owner by construction. The device must be one the owner's current list names
    // (a contact without a list is device 1).
    if !(i.current_devices.contains(&i.sender_device) || (!i.has_list && i.sender_device == 1)) {
        return Decision::Reject(Reason::SenderDeviceNotListed);
    }
    let is_own_account = i.owner == i.own_identity;
    // Only device 1 publishes lists. The one exception: the primary of the account itself learns the newest own list
    // from a linked device (a restored primary, whose backup is behind). The list is signed by the list key only the
    // primary holds, so who forwards it does not matter.
    if i.sender_device != 1 && !(is_own_account && i.own_device == 1) {
        return Decision::Reject(Reason::NotFromPrimary);
    }
    match core() {
        CoreAnswer::Applied => {}
        CoreAnswer::Stale => return Decision::IgnoreStale,
        CoreAnswer::ListKeyMismatch => return Decision::Reject(Reason::ListKeyChanged),
        CoreAnswer::BadSignature => return Decision::Reject(Reason::BadSignature),
        CoreAnswer::CounterTooFar => return Decision::Reject(Reason::CounterTooFar),
        CoreAnswer::Invalid => return Decision::Reject(Reason::Malformed),
    }
    if is_own_account && i.incoming_key_for_own_device != Some(i.own_device_key) {
        return if i.own_device == 1 { Decision::PrimaryKeyNotListed } else { Decision::RemovedFromAccount };
    }
    Decision::Accept
}

/// The difference between the list we held and the one just accepted (`applyAcceptedDeviceList`).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Transition {
    /// Devices whose session, channel and chains go (removed, or rekeyed which counts as remove plus add).
    pub removed: Vec<u8>,
    /// Devices a channel is set up to (added, or rekeyed).
    pub added: Vec<u8>,
    /// Ids that stay but carry a different key now (never device 1).
    pub rekeyed: Vec<u8>,
}

/// A device id that stays but whose key changed is a different device: treated as the old one removed and a new one
/// added. Device 1 is left alone: it changes its key when it is restored or transferred, and that is repaired by the
/// session refresh, not by forgetting the contact's primary. Without a list before, the identity was device 1 only.
pub fn transition(before: Option<&[ListEntry]>, after: &ListBody) -> Transition {
    let before_ids: BTreeSet<u8> = match before {
        Some(b) => b.iter().map(|e| e.id).collect(),
        None => BTreeSet::from([1]),
    };
    let after_ids: BTreeSet<u8> = after.entries.iter().map(|e| e.id).collect();
    let mut rekeyed = BTreeSet::new();
    if let Some(b) = before {
        for e in b {
            if e.id == 1 || !after_ids.contains(&e.id) {
                continue;
            }
            if after.entries.iter().find(|n| n.id == e.id).is_some_and(|n| n.device_pub != e.device_pub) {
                rekeyed.insert(e.id);
            }
        }
    }
    let removed: BTreeSet<u8> = before_ids.difference(&after_ids).copied().chain(rekeyed.iter().copied()).collect();
    let added: BTreeSet<u8> = after_ids.difference(&before_ids).copied().chain(rekeyed.iter().copied()).collect();
    Transition { removed: removed.into_iter().collect(), added: added.into_iter().collect(), rekeyed: rekeyed.into_iter().collect() }
}

/// The entries of our next list: what the current list names, with device 1 always carrying THIS device's current key
/// (a restored or transferred primary has a new one), minus `removing` (device 1 is never removed). `ownListEntries`.
pub fn own_list_entries(current: Option<&[ListEntry]>, removing: &BTreeSet<u8>, device_key: &[u8], now_secs: u64) -> Vec<ListEntry> {
    let default = [ListEntry { id: 1, added_at: now_secs, device_pub: device_key.to_vec() }];
    let cur = current.unwrap_or(&default);
    cur.iter()
        .filter(|e| !removing.contains(&e.id) || e.id == 1)
        .map(|e| if e.id == 1 { ListEntry { id: 1, added_at: e.added_at, device_pub: device_key.to_vec() } } else { e.clone() })
        .collect()
}

/// A pre-signed list (the one a new device already holds) is published byte for byte, but only if it still names
/// exactly what we add (`publishOwnDeviceList(preSigned:)`).
pub fn pre_signed_matches(pre: &ListBody, entries: &[ListEntry]) -> bool {
    pre.entries.len() == entries.len() && pre.entries.iter().zip(entries).all(|(a, b)| a.id == b.id && a.device_pub == b.device_pub)
}
