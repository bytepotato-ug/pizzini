//! The two platforms of a transfer, backed by real `pizzini_storage::Store`s, with a log of what the flows asked them to do.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pizzini_client_core::backup::error::{SnapshotError, TransferError};
use pizzini_client_core::backup::snapshot::{
    ApplyOptions, AttachmentSource, FsAttachmentSink, FsAttachmentSource, SnapshotKind, SnapshotPlan, SnapshotSummary,
};
use pizzini_client_core::backup::spool::ChunkSource;
use pizzini_client_core::backup::transfer::flows::{NewPhase, NewPhonePlatform, OldPhase, OldPhonePlatform};
use pizzini_client_core::backup::transfer::{BoxFut, TransferQrPayload, Transport};
use pizzini_storage::Store;

pub type Log = Arc<Mutex<Vec<String>>>;

pub fn new_log() -> Log {
    Arc::new(Mutex::new(Vec::new()))
}

pub fn position(log: &Log, what: &str) -> Option<usize> {
    log.lock().unwrap().iter().position(|l| l == what)
}

pub fn count(log: &Log, what: &str) -> usize {
    log.lock().unwrap().iter().filter(|l| *l == what).count()
}

pub fn contains(log: &Log, what: &str) -> bool {
    position(log, what).is_some()
}

/// The old phone. `connect` hands out the transports the test queued.
pub struct OldPlatform {
    pub store: Arc<Store>,
    pub files: Arc<dyn AttachmentSource>,
    pub transports: Mutex<VecDeque<Arc<dyn Transport>>>,
    pub log: Log,
    /// Runs inside `go_offline` (the real app tears its relays down here).
    pub on_offline: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    pub on_wipe: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    pub wiped: AtomicBool,
    pub offline: AtomicBool,
    pub phases: Mutex<Vec<OldPhase>>,
    pub fail_plan: AtomicBool,
}

impl OldPlatform {
    pub fn new(store: Arc<Store>, files_root: PathBuf, log: Log) -> Arc<OldPlatform> {
        Arc::new(OldPlatform {
            store,
            files: Arc::new(FsAttachmentSource::new(files_root)),
            transports: Mutex::new(VecDeque::new()),
            log,
            on_offline: Mutex::new(None),
            on_wipe: Mutex::new(None),
            wiped: AtomicBool::new(false),
            offline: AtomicBool::new(false),
            phases: Mutex::new(Vec::new()),
            fail_plan: AtomicBool::new(false),
        })
    }
    pub fn queue(&self, t: Arc<dyn Transport>) {
        self.transports.lock().unwrap().push_back(t);
    }
}

impl OldPhonePlatform for OldPlatform {
    fn connect<'a>(&'a self, _service: &'a str, _timeout: Duration) -> BoxFut<'a, Result<Arc<dyn Transport>, TransferError>> {
        Box::pin(async move {
            self.log.lock().unwrap().push("old:connect".into());
            self.transports.lock().unwrap().pop_front().ok_or(TransferError::TimedOut)
        })
    }
    fn go_offline(&self) {
        self.log.lock().unwrap().push("old:go_offline".into());
        self.offline.store(true, Ordering::SeqCst);
        if let Some(f) = self.on_offline.lock().unwrap().as_ref() {
            f();
        }
    }
    fn plan_snapshot(&self) -> Result<(SnapshotPlan, Arc<dyn AttachmentSource>), SnapshotError> {
        self.log.lock().unwrap().push("old:plan_snapshot".into());
        assert!(self.offline.load(Ordering::SeqCst), "the snapshot must be read only after the phone went offline");
        if self.fail_plan.load(Ordering::SeqCst) {
            return Err(SnapshotError::Storage("planned failure".into()));
        }
        let plan = self.store.export_snapshot_plan(&*self.files, SnapshotKind::Transfer, 1_700_000_000_000, None)?;
        Ok((plan, self.files.clone()))
    }
    fn mark_in_doubt(&self, _payload: &TransferQrPayload, _hash: &[u8; 32]) {
        self.log.lock().unwrap().push("old:mark_in_doubt".into());
    }
    fn resume_after_failed_transfer(&self) {
        self.log.lock().unwrap().push("old:resume".into());
        self.offline.store(false, Ordering::SeqCst);
    }
    fn wipe(&self) {
        self.log.lock().unwrap().push("old:wipe".into());
        self.wiped.store(true, Ordering::SeqCst);
        if let Some(f) = self.on_wipe.lock().unwrap().as_ref() {
            f();
        }
    }
    fn reset_identity_and_keep_phone(&self) {
        self.log.lock().unwrap().push("old:reset_identity".into());
    }
    fn phase_changed(&self, phase: &OldPhase) {
        self.phases.lock().unwrap().push(phase.clone());
    }
}

/// The new phone: a fresh store and an attachment directory.
pub struct NewPlatform {
    pub store: Arc<Store>,
    pub root: PathBuf,
    pub staging: PathBuf,
    pub spool_dir: PathBuf,
    pub log: Log,
    pub apply_error: Mutex<Option<SnapshotError>>,
    pub space: Mutex<Option<u64>>,
    pub listening: AtomicBool,
    pub listen_starts: AtomicUsize,
    pub phases: Mutex<Vec<NewPhase>>,
    pub committed_hash: Mutex<Option<[u8; 32]>>,
}

impl NewPlatform {
    pub fn new(store: Arc<Store>, dir: &std::path::Path, log: Log) -> Arc<NewPlatform> {
        let root = dir.join("new-attachments");
        let staging = dir.join("new-staging");
        let spool_dir = dir.join("new-spool");
        for d in [&root, &staging, &spool_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        Arc::new(NewPlatform {
            store,
            root,
            staging,
            spool_dir,
            log,
            apply_error: Mutex::new(None),
            space: Mutex::new(None),
            listening: AtomicBool::new(false),
            listen_starts: AtomicUsize::new(0),
            phases: Mutex::new(Vec::new()),
            committed_hash: Mutex::new(None),
        })
    }
}

impl NewPhonePlatform for NewPlatform {
    fn hold_relays(&self) {
        self.log.lock().unwrap().push("new:hold_relays".into());
    }
    fn release_relays_after_failure(&self) {
        self.log.lock().unwrap().push("new:release_relays".into());
    }
    fn go_online(&self) {
        self.log.lock().unwrap().push("new:go_online".into());
    }
    fn start_listening(&self, _service: &str) -> Result<(), TransferError> {
        self.log.lock().unwrap().push("new:listen".into());
        self.listening.store(true, Ordering::SeqCst);
        self.listen_starts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn stop_listening(&self) {
        if self.listening.swap(false, Ordering::SeqCst) {
            self.log.lock().unwrap().push("new:stop_listening".into());
        }
    }
    fn spool_dir(&self) -> PathBuf {
        self.spool_dir.clone()
    }
    fn available_space(&self) -> Option<u64> {
        *self.space.lock().unwrap()
    }
    fn apply(&self, source: &dyn ChunkSource, summary: &SnapshotSummary) -> Result<(), SnapshotError> {
        self.log.lock().unwrap().push("new:apply".into());
        if let Some(e) = self.apply_error.lock().unwrap().clone() {
            return Err(e);
        }
        let mut sink = FsAttachmentSink::new(&self.root, &self.staging);
        self.store.import_snapshot(source, summary, &mut sink, ApplyOptions { now_ms: 1_700_000_100_000, accept_new_list_key: false })?;
        Ok(())
    }
    fn committing(&self, _kind: SnapshotKind) {
        self.log.lock().unwrap().push("new:committing".into());
    }
    fn commit_failed(&self) {
        self.log.lock().unwrap().push("new:commit_failed".into());
    }
    fn committed(&self, _kind: SnapshotKind, hash: &[u8; 32]) {
        self.log.lock().unwrap().push("new:committed".into());
        *self.committed_hash.lock().unwrap() = Some(*hash);
    }
    fn erase_this_phone(&self) {
        self.log.lock().unwrap().push("new:erase".into());
    }
    fn abandon_unconfirmed_link(&self) {
        self.log.lock().unwrap().push("new:abandon_link".into());
    }
    fn phase_changed(&self, phase: &NewPhase) {
        self.phases.lock().unwrap().push(phase.clone());
    }
}

/// Poll until `f` is true (or fail after `secs`).
pub async fn eventually(secs: u64, what: &str, mut f: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(std::time::Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
