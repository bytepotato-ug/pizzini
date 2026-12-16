//! Linked devices for the Kotlin side (docs/ANDROID.md stage 4): the device directory, our own list, removal, linking, the
//! sync messages between our own devices and the restore decision, over the shared client core (`pizzini_client_core::devices`,
//! `messenger/devices.rs`). The messenger object itself is in `messaging.rs`; this adds methods to it.
//!
//! What events the host hears is in `MessengerEventRecord` (`DeviceListChanged`, `DeviceRemovedSelf`, `DeviceChannelReady`,
//! `ReadSynced`, `AccountSynced`).

use std::collections::BTreeSet;

use pizzini_client_core::devices::restore::{self, ImportKind, RestoreChoice, RestoreDecision};
use pizzini_client_core::devices::OwnDevice;
use pizzini_client_core::envelope::AccountChange;
use pizzini_client_core::messenger::PreparedLinking;

use crate::messaging::PizziniMessenger;
use crate::PizziniError;

/// One of our own devices, a row of the list of linked devices.
#[derive(Debug, Clone, uniffi::Record)]
pub struct OwnDeviceRecord {
    pub id: u8,
    pub name: String,
    /// Unix milliseconds.
    pub added_at_ms: u64,
    pub is_local: bool,
}

impl From<OwnDevice> for OwnDeviceRecord {
    fn from(d: OwnDevice) -> Self {
        Self { id: d.id, name: d.name, added_at_ms: (d.added_at * 1000.0).max(0.0) as u64, is_local: d.is_local }
    }
}

impl From<OwnDeviceRecord> for OwnDevice {
    fn from(d: OwnDeviceRecord) -> Self {
        Self { id: d.id, name: d.name, added_at: d.added_at_ms as f64 / 1000.0, is_local: d.is_local }
    }
}

/// What a restored main device did with the devices its backup named (`restore_report`): `kept` are the devices (2 to 5) that
/// proved themselves alive and stay on the list, `dropped` are the ones left off it. Show it until `dismiss_restore_report`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RestoreReportRecord {
    pub kept: Vec<u8>,
    pub dropped: Vec<u8>,
}

/// What the main device builds for a new device (`prepare_linking`). Hand the same record back to `complete_linking` after the
/// new device confirmed.
#[derive(Debug, Clone, uniffi::Record)]
pub struct LinkingRecord {
    /// The new device's own libsignal store (exported: without a device key), for the provisioning snapshot.
    pub device_store_blob: Vec<u8>,
    pub new_device_id: u8,
    pub new_device_public: Vec<u8>,
    /// The already signed list that names the new device; published byte for byte by `complete_linking`.
    pub new_list: Vec<u8>,
    /// Our devices including the new one (not local), for the new device's `adopt_imported_lists`.
    pub own_devices: Vec<OwnDeviceRecord>,
}

impl From<PreparedLinking> for LinkingRecord {
    fn from(p: PreparedLinking) -> Self {
        Self {
            device_store_blob: p.device_store_blob,
            new_device_id: p.new_device_id,
            new_device_public: p.new_device_pub,
            new_list: p.new_list,
            own_devices: p.own_devices.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<LinkingRecord> for PreparedLinking {
    fn from(r: LinkingRecord) -> Self {
        Self {
            device_store_blob: r.device_store_blob,
            new_device_id: r.new_device_id,
            new_device_pub: r.new_device_public,
            new_list: r.new_list,
            contact_lists: Vec::new(),
            own_devices: r.own_devices.into_iter().map(Into::into).collect(),
        }
    }
}

/// A fresh device key pair: the public half goes into the link QR code, the private half stays on this device.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DeviceKeyPairRecord {
    pub public: Vec<u8>,
    pub private: Vec<u8>,
}

/// A new device makes its own key before it shows the link QR code (`LinkReceiveFlow`).
#[uniffi::export]
pub fn new_device_key_pair() -> Result<DeviceKeyPairRecord, PizziniError> {
    let s = pizzini_crypto_core::DeviceStore::fresh()?;
    Ok(DeviceKeyPairRecord { public: s.device_public_bytes(), private: s.device_private_bytes() })
}

/// The restore decision for the libsignal store blob of a backup (docs/DEVICES-AND-BACKUP.md "Second security review" 2):
/// `"proceed"`, `"needs_choice"` (stop before writing anything, offer `newer_backup`, `new_identity`, `restore_anyway`), or
/// `"declined:<choice>"`. `accepted` is the user's choice (`""` when none yet).
#[uniffi::export]
pub fn restore_assess(device_store_blob: Vec<u8>, accepted: String) -> Result<String, PizziniError> {
    let choice = match accepted.as_str() {
        "" => None,
        "newer_backup" => Some(RestoreChoice::NewerBackup),
        "new_identity" => Some(RestoreChoice::NewIdentity),
        "restore_anyway" => Some(RestoreChoice::RestoreAnyway),
        _ => return Err(PizziniError::InvalidArgument { reason: "unknown restore choice".into() }),
    };
    let name = |c: RestoreChoice| match c {
        RestoreChoice::NewerBackup => "newer_backup",
        RestoreChoice::NewIdentity => "new_identity",
        RestoreChoice::RestoreAnyway => "restore_anyway",
    };
    Ok(match restore::assess_backup(&device_store_blob, choice) {
        RestoreDecision::Proceed => "proceed".to_string(),
        RestoreDecision::NeedsChoice { .. } => "needs_choice".to_string(),
        RestoreDecision::Declined(c) => format!("declined:{}", name(c)),
    })
}

fn import_kind(kind: &str) -> Result<ImportKind, PizziniError> {
    match kind {
        "backup" => Ok(ImportKind::Backup),
        "transfer" => Ok(ImportKind::Transfer),
        "linked_device" => Ok(ImportKind::LinkedDevice),
        _ => Err(PizziniError::InvalidArgument { reason: "unknown import kind".into() }),
    }
}

#[uniffi::export]
impl PizziniMessenger {
    /// This install's device id (1 is the primary).
    pub fn local_device(&self) -> u8 {
        self.messenger.local_device()
    }

    /// The devices a message to `identity` goes to (`[1]` without a list).
    pub fn devices_of(&self, identity: Vec<u8>) -> Vec<u8> {
        self.messenger.devices_of(&identity)
    }

    /// Our other devices.
    pub fn sibling_devices(&self) -> Vec<u8> {
        self.messenger.siblings()
    }

    /// The rows of the list of linked devices.
    pub fn own_devices(&self) -> Vec<OwnDeviceRecord> {
        self.messenger.own_devices().into_iter().map(Into::into).collect()
    }

    pub fn rename_own_device(&self, id: u8, name: String) -> bool {
        self.messenger.rename_own_device(id, &name)
    }

    /// The newest signed device list held for `identity` (a contact, or our own), exactly as accepted.
    pub fn device_list_wire(&self, identity: Vec<u8>) -> Option<Vec<u8>> {
        self.messenger.device_list_wire(&identity)
    }

    /// True after the list of device 1 stopped naming this device: the host erases it (`DeviceRemovedSelf`).
    pub fn is_removed_from_account(&self) -> bool {
        self.messenger.is_removed_from_account()
    }

    /// True once relay protocol 4 is needed (a second device exists anywhere, or this is not device 1).
    pub fn needs_relay_protocol_v4(&self) -> bool {
        self.messenger.needs_relay_protocol_v4()
    }

    /// Device 1: publish the first list, or republish it after a restore (`ensureOwnDeviceList`).
    pub async fn ensure_own_device_list(&self) {
        let m = self.messenger.clone();
        let _ = self.handle.spawn(async move { m.ensure_own_device_list().await }).await;
    }

    /// Device 1: remove one of our other devices.
    pub async fn remove_linked_device(&self, id: u8) -> bool {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.remove_linked_device(id).await }).await.unwrap_or(false)
    }

    pub async fn remove_all_other_devices(&self) -> bool {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.remove_all_other_devices().await }).await.unwrap_or(false)
    }

    /// Main device: build the provisioning for a new device named `name` that showed `device_public` in its QR code.
    pub fn prepare_linking(&self, name: String, device_public: Vec<u8>) -> Option<LinkingRecord> {
        self.messenger.prepare_linking(&name, &device_public).map(Into::into)
    }

    /// Main device: the new device confirmed, publish the list that names it.
    pub async fn complete_linking(&self, record: LinkingRecord) -> bool {
        let m = self.messenger.clone();
        let p: PreparedLinking = record.into();
        self.handle.spawn(async move { m.complete_linking(&p).await }).await.unwrap_or(false)
    }

    /// New device, after the import: the rows of our devices, the lists the provisioning held.
    pub async fn adopt_imported_lists(&self, own_devices: Vec<OwnDeviceRecord>) {
        let m = self.messenger.clone();
        let rows: Vec<OwnDevice> = own_devices.into_iter().map(Into::into).collect();
        let _ = self.handle.spawn(async move { m.adopt_imported_lists(rows).await }).await;
    }

    /// New device: ask for a session with every contact device and our other devices.
    pub async fn establish_sessions_after_linking(&self) {
        let m = self.messenger.clone();
        let _ = self.handle.spawn(async move { m.establish_sessions_after_linking().await }).await;
    }

    /// New device: it must hear from device 1 within 15 minutes or it reports `DeviceRemovedSelf`.
    pub fn begin_link_pending(&self) {
        self.messenger.begin_link_pending();
    }

    /// Unix seconds, or `None` when the link was confirmed (or this is not a linked device).
    pub fn link_pending_since(&self) -> Option<f64> {
        self.messenger.link_pending_since()
    }

    /// Set after a restored main device published its list without waiting longer for its other devices; `None` otherwise.
    pub fn restore_report(&self) -> Option<RestoreReportRecord> {
        self.messenger.restore_report().map(|r| RestoreReportRecord { kept: r.kept, dropped: r.dropped })
    }

    /// The user has read the restore notice.
    pub fn dismiss_restore_report(&self) {
        self.messenger.dismiss_restore_report();
    }

    /// What to do after an import: `"backup"`, `"transfer"` or `"linked_device"`.
    pub async fn after_import(&self, kind: String) -> Result<(), PizziniError> {
        let k = import_kind(&kind)?;
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.after_import(k).await }).await.map_err(|_| PizziniError::Internal)
    }

    /// Tell our other devices which chat we have read up to (`up_to` is the newest message id, or empty).
    pub async fn send_read_sync(&self, scope: Vec<u8>, up_to: Vec<u8>) {
        let m = self.messenger.clone();
        let up_to: Option<[u8; 16]> = <[u8; 16]>::try_from(up_to.as_slice()).ok();
        let _ = self.handle.spawn(async move { m.send_read_sync(&scope, up_to).await }).await;
    }

    /// The "last seen" mark a sibling's read sync moved, unix seconds.
    pub fn last_seen(&self, scope: Vec<u8>) -> Option<f64> {
        self.messenger.last_seen(&scope)
    }

    /// Tell our other devices that `identity` was blocked or unblocked on this device.
    pub async fn sync_block_changed(&self, identity: Vec<u8>, blocked: bool) {
        let m = self.messenger.clone();
        let _ = self.handle.spawn(async move { m.send_account_sync(AccountChange::BlockChanged { identity, blocked }).await }).await;
    }

    /// Tell our other devices that the chat with `scope` was emptied.
    pub async fn sync_chat_cleared(&self, scope: Vec<u8>) {
        let m = self.messenger.clone();
        let _ = self.handle.spawn(async move { m.send_account_sync(AccountChange::ChatCleared { scope }).await }).await;
    }

    /// Delete a contact here and on our other devices.
    pub async fn delete_contact(&self, identity: Vec<u8>) -> bool {
        let m = self.messenger.clone();
        self.handle.spawn(async move { m.delete_contact(&identity).await }).await.unwrap_or(false)
    }
}

#[allow(dead_code)]
fn _keep(_: BTreeSet<u8>) {}
