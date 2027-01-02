//! What happens after an import (PROTOCOL 21.4 and 11.8, `ChatStore.adoptImportedSnapshot`, `invalidateRestoredSessions`,
//! `performPostImportTasksIfNeeded`).
//!
//! 1. A restored backup NEVER uses its sessions: [`drop_restored_sessions`] rewrites the libsignal store blob so every contact
//!    is a known peer without a session. `pizzini-storage` applies it together with the table updates
//!    (`Store::invalidate_restored_sessions`) before anything connects.
//! 2. The follow up work towards the contacts ([`PostImportTask`]) runs once a relay is ready, one contact every
//!    [`POST_IMPORT_PACING`] so a restore with many contacts does not start many hashcash computations at once:
//!    [`run_post_import_task`] with a [`Messenger`].

use std::time::Duration;

use pizzini_crypto_core::DeviceStore;

use super::error::SnapshotError;
use crate::messenger::Messenger;

/// Spacing between the contacts of a post import round.
pub const POST_IMPORT_PACING: Duration = Duration::from_secs(2);

/// What still has to happen towards the contacts after an import. The platform records it durably (Swift: the standard
/// defaults key `pizzini.postImportTask`) and clears it once [`run_post_import_task`] returned `true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostImportTask {
    /// Ship a fresh delivery token chain to every contact (the chain cursors are not in the snapshot).
    Transfer,
    /// Start a session refresh towards every contact (the backup's sessions are gone); it also ships a fresh chain.
    Restore,
}

impl PostImportTask {
    /// The text the Swift app stores.
    pub fn as_str(self) -> &'static str {
        match self {
            PostImportTask::Transfer => "transfer",
            PostImportTask::Restore => "restore",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "transfer" => Some(PostImportTask::Transfer),
            "restore" => Some(PostImportTask::Restore),
            _ => None,
        }
    }
}

/// Drop every libsignal session of `blob` (a persisted `DeviceStore`) and register each of `peers` again, so they stay known
/// peers that need a new PreKey session; the sessions to the own other devices go as well. Returns the new blob. The identity
/// key pair, the pre keys and everything that is not a session of a peer stay.
pub fn drop_restored_sessions(blob: &[u8], peers: &[Vec<u8>]) -> Result<Vec<u8>, SnapshotError> {
    let mut store = DeviceStore::from_serialized(blob).map_err(|_| SnapshotError::Storage("device store".into()))?;
    for peer in peers {
        store.invalidate_restored_peer(peer);
    }
    // The sessions to the own other devices are as old as the backup as well.
    let own = store.identity_public_bytes();
    store.invalidate_restored_peer(&own);
    store.serialize().map_err(|_| SnapshotError::Storage("device store".into()))
}

/// Carry out the post import task for every contact that is not blocked, [`POST_IMPORT_PACING`] apart (`pacing` lets a test
/// shorten it). Returns `true` when the last contact was handled and the platform may clear its record; `false` when a relay
/// went away (`relay_ready` returned false), the task then stays recorded and the next connect resumes it.
pub async fn run_post_import_task(
    messenger: &Messenger,
    task: PostImportTask,
    pacing: Duration,
    mut relay_ready: impl FnMut() -> bool,
) -> bool {
    let peers: Vec<Vec<u8>> = messenger.contacts().iter().map(|c| c.identity.clone()).collect();
    for peer in peers {
        if !relay_ready() {
            return false;
        }
        let blocked = messenger.contact(&peer).map_or(true, |c| c.blocked);
        if blocked {
            continue;
        }
        match task {
            PostImportTask::Transfer => {
                messenger.reship_delivery_chain(&peer).await;
            }
            PostImportTask::Restore => {
                messenger.start_session_refresh(&peer, true).await;
            }
        }
        tokio::time::sleep(pacing).await;
    }
    true
}
