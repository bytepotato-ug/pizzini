//! Linked devices (docs/ANDROID.md 3.x stage 4, docs/DEVICES-AND-BACKUP.md section 3, docs/PROTOCOL.md 7.13, 11.9,
//! 13.9 and 21.5): everything an account with more than one device needs on top of the one device messenger.
//!
//! The Swift implementation in `pizzini/pizzini/Devices/` is the specification. What lives here is the part that
//! does not depend on a running relay and is therefore replayed against Swift output (`tests/devices_vectors.rs`):
//!
//! * [`list`]: the receiver rules of a signed device list (`DeviceListPolicy`), the fan-out plan, the list
//!   transitions (removed, added, rekeyed) and the entries of our next own list.
//! * [`directory`]: the in memory directory (lists, own devices, per device channels, the backlog).
//! * [`rules`]: the time driven rules (half-linked timers, restore wait, channel give-up, the held-envelope
//!   buffer, the relay protocol marker of 7.13.10, transcript plausibility).
//! * [`sync`]: the stamp rules of `accountSync` (last writer wins, clamp, validated apply before the stamp is stored).
//! * [`restore`]: the restore decision for a backup that predates device keys.
//! * [`linking`]: the byte protocol and the state machine of linking a new device over the transfer channel.
//!
//! The messenger side (sending to every device, the per device bundle and chain exchange, the receive paths for
//! sibling envelopes) is `messenger/devices.rs`.

pub mod directory;
pub mod linking;
pub mod list;
pub mod list_offer;
pub mod restore;
pub mod rules;
pub mod sync;

pub use directory::{BacklogItem, Channel, DeviceDirectory, OwnDevice, StoredList};
pub use list::{CoreAnswer, Decision, Reason, Transition};
