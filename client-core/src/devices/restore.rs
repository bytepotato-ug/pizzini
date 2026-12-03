//! Restoring a backup or a transfer snapshot on a primary and linked devices (docs/DEVICES-AND-BACKUP.md "Second security
//! review" 2 and 7, PROTOCOL 21): what the host must decide BEFORE it writes anything, and what it does right after.
//!
//! A backup that predates device keys carries no list key. Loading a store never makes one (a silent new key would lock
//! the account out of every contact that pinned the old one), so the restore stops before anything is written and hands
//! the host a decision with the three choices of `SnapshotError.listKeyWouldBeRenewed`.

use pizzini_crypto_core::DeviceStore;

/// What the user can choose when a backup predates device keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreChoice {
    /// Look for a newer backup (nothing is restored).
    NewerBackup,
    /// Start a new identity (nothing is restored; the safety number changes).
    NewIdentity,
    /// Restore anyway: a new list key is made and every chat says what that means to contacts that pinned the old one.
    RestoreAnyway,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreDecision {
    /// The backup has a list key (or none is needed): write it.
    Proceed,
    /// Stop before writing; ask the user. The host calls again with `accepted: Some(RestoreChoice::RestoreAnyway)` only
    /// after the user chose that.
    NeedsChoice { options: [RestoreChoice; 3] },
    /// The user chose not to restore this backup.
    Declined(RestoreChoice),
}

pub const CHOICES: [RestoreChoice; 3] = [RestoreChoice::NewerBackup, RestoreChoice::NewIdentity, RestoreChoice::RestoreAnyway];

/// Judge a restored libsignal store blob (`Snapshot.apply`, `deviceStoreLacksListKey`).
pub fn assess_backup(device_store_blob: &[u8], accepted: Option<RestoreChoice>) -> RestoreDecision {
    if !DeviceStore::blob_lacks_list_key(device_store_blob) {
        return RestoreDecision::Proceed;
    }
    match accepted {
        Some(RestoreChoice::RestoreAnyway) => RestoreDecision::Proceed,
        Some(other) => RestoreDecision::Declined(other),
        None => RestoreDecision::NeedsChoice { options: CHOICES },
    }
}

/// Which kind of import just happened (`ChatStore.reloadAfterImport(kind:)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportKind {
    /// A backup restored on a primary: waits for the newest own list from its linked devices before it publishes.
    Backup,
    /// A device transfer from another phone: the primary publishes at once (counter from the clock).
    Transfer,
    /// A provisioning snapshot: a linked device that must hear from device 1 within 15 minutes or erase itself.
    LinkedDevice,
}

/// What the host does after an import, as plain data (the messenger executes it: `Messenger::after_import`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AfterImport {
    /// Set `primary_restore_wait_since` to now.
    pub wait_for_own_list: bool,
    /// Start the half linked timer.
    pub link_pending: bool,
    /// Forget the own group chain of every group and make a new one (PROTOCOL 21.4). True for a restored backup (its chain is
    /// older than the members' copies of it: reusing it would reuse keys they consumed) and for a provisioning snapshot (the
    /// main device's chain is not ours). FALSE for a device transfer: the old phone goes offline before the snapshot is read,
    /// is not brought back online unless the transfer failed before END, and erases itself after CONFIRMED, so the chain the
    /// snapshot holds is the last one anybody used and only the new phone continues it.
    pub invalidate_group_chains: bool,
    /// Ask for the list at once (`ensure_own_device_list`).
    pub ensure_own_list: bool,
}

pub fn after_import(kind: ImportKind) -> AfterImport {
    AfterImport {
        wait_for_own_list: kind == ImportKind::Backup,
        link_pending: kind == ImportKind::LinkedDevice,
        invalidate_group_chains: kind != ImportKind::Transfer,
        ensure_own_list: kind != ImportKind::LinkedDevice,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_store_blob_has_a_list_key_and_proceeds() {
        let mut s = DeviceStore::fresh().unwrap();
        assert!(s.holds_list_key(), "a fresh primary makes its list key with the account");
        let blob = s.serialize().unwrap();
        assert_eq!(assess_backup(&blob, None), RestoreDecision::Proceed);
    }

    #[test]
    fn a_blob_without_a_list_key_stops_and_offers_three_choices() {
        // Only the version byte decides: a blob older than version 5 never had a list key.
        let blob = vec![4u8, 0, 0, 0];
        assert!(DeviceStore::blob_lacks_list_key(&blob));
        assert_eq!(assess_backup(&blob, None), RestoreDecision::NeedsChoice { options: CHOICES });
        assert_eq!(assess_backup(&blob, Some(RestoreChoice::NewerBackup)), RestoreDecision::Declined(RestoreChoice::NewerBackup));
        assert_eq!(assess_backup(&blob, Some(RestoreChoice::NewIdentity)), RestoreDecision::Declined(RestoreChoice::NewIdentity));
        assert_eq!(assess_backup(&blob, Some(RestoreChoice::RestoreAnyway)), RestoreDecision::Proceed);
    }

    #[test]
    fn what_each_import_does() {
        assert!(after_import(ImportKind::Backup).wait_for_own_list);
        assert!(!after_import(ImportKind::Transfer).wait_for_own_list);
        let l = after_import(ImportKind::LinkedDevice);
        assert!(l.link_pending && !l.ensure_own_list);
        // The group chains: a backup and a provisioning invalidate them, a transfer continues them (PROTOCOL 21.4).
        assert!(after_import(ImportKind::Backup).invalidate_group_chains);
        assert!(after_import(ImportKind::LinkedDevice).invalidate_group_chains);
        assert!(!after_import(ImportKind::Transfer).invalidate_group_chains);
    }
}
