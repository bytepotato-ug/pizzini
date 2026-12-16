//! Device transfer against a noisy local network and a hostile stream: the QR code expires, handshakes share a few places, a
//! source that keeps failing is shut out, silent connections cost a failure, the old phone tries again, the new phone marks the
//! transfer in doubt before it imports, and the snapshot kind of the stream must be the announced one.

mod backup_common;

use std::sync::Arc;
use std::time::Duration;

use backup_common::platforms::*;
use backup_common::*;
use pizzini_client_core::backup::error::{SnapshotError, TransferError};
use pizzini_client_core::backup::snapshot::{NoAttachments, SnapshotKind, SnapshotSummary};
use pizzini_client_core::backup::spool::{ChunkSource, EncryptedChunkSpool};
use pizzini_client_core::backup::transfer::flows::{NewPhase, NewPhoneFlow, OldPhase, OldPhoneFlow, TransferFailure, TransferTiming};
use pizzini_client_core::backup::transfer::session::{self, NoSendHooks, ReceiveHooks};
use pizzini_client_core::backup::transfer::{memory_pair, BoxFut, SecureChannel, TransferFrame, TransferQrPayload, Transport};
use pizzini_storage::Store;

/// A transport that reports the address it "came from".
struct Labeled {
    inner: Arc<dyn Transport>,
    label: String,
}

impl Transport for Labeled {
    fn send<'a>(&'a self, data: &'a [u8]) -> BoxFut<'a, Result<(), TransferError>> {
        self.inner.send(data)
    }
    fn receive_exact<'a>(&'a self, count: usize) -> BoxFut<'a, Result<Vec<u8>, TransferError>> {
        self.inner.receive_exact(count)
    }
    fn close(&self) {
        self.inner.close()
    }
    fn remote_label(&self) -> Option<String> {
        Some(self.label.clone())
    }
}

fn fast() -> TransferTiming {
    TransferTiming {
        handshake_timeout_new: Duration::from_secs(5),
        handshake_timeout_old: Duration::from_secs(5),
        connect_timeout: Duration::from_secs(1),
        grace_seconds: 3,
        grace_tick: Duration::from_millis(30),
        late_check_interval: Duration::from_secs(60),
        late_check_window: Duration::from_secs(120),
        late_ask_timeout: Duration::from_secs(2),
        late_window_new: Duration::from_millis(500),
        ..TransferTiming::default()
    }
}

struct NewSide {
    _dir: tempfile::TempDir,
    log: Log,
    platform: Arc<NewPlatform>,
    flow: NewPhoneFlow,
}

fn new_side(kind: SnapshotKind, timing: TransferTiming) -> NewSide {
    let dir = tempfile::tempdir().unwrap();
    let log = new_log();
    let store = Arc::new(open_store(dir.path(), "new", 0x22));
    let platform = NewPlatform::new(store, dir.path(), log.clone());
    let flow = NewPhoneFlow::new(platform.clone(), timing);
    flow.start(kind, None);
    NewSide { _dir: dir, log, platform, flow }
}

impl NewSide {
    fn payload(&self) -> TransferQrPayload {
        TransferQrPayload::parse(&self.flow.qr_text().unwrap()).unwrap()
    }
    /// Hand a connection from `label` to the flow on its own task; returns the peer end and the task.
    fn connect_from(&self, label: &str) -> (Arc<dyn Transport>, tokio::task::JoinHandle<()>) {
        let (peer, ours) = memory_pair();
        let t: Arc<dyn Transport> = Arc::new(Labeled { inner: ours, label: label.to_string() });
        let flow = self.flow.clone();
        (peer, tokio::spawn(async move { flow.handle_connection(t).await }))
    }
    async fn handshake_from(&self, label: &str) -> (Result<SecureChannel, TransferError>, tokio::task::JoinHandle<()>) {
        let p = self.payload();
        let (peer, task) = self.connect_from(label);
        (SecureChannel::initiate(peer, &p.public_key, &p.code, &p.service_name, None).await, task)
    }
}

async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

// ---- The QR code expires ---------------------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn the_qr_code_is_renewed_after_exactly_its_lifetime() {
    let s = new_side(SnapshotKind::Transfer, fast());
    let first = s.payload();
    assert_eq!(s.platform.listen_starts.load(std::sync::atomic::Ordering::SeqCst), 1);
    // Let the timer task start its sleep at the start of the clock.
    settle().await;

    tokio::time::advance(Duration::from_secs(299)).await;
    settle().await;
    assert_eq!(s.payload(), first, "one second before the end the code is still the same");
    assert_eq!(s.platform.listen_starts.load(std::sync::atomic::Ordering::SeqCst), 1);

    // The timer wheel rounds a deadline up to the next millisecond, so the clock goes a little past the 300th second.
    tokio::time::advance(Duration::from_millis(1002)).await;
    settle().await;
    let second = s.payload();
    assert_ne!(second.service_name, first.service_name, "a new service name");
    assert_ne!(second.code, first.code, "a new code");
    assert_ne!(second.public_key, first.public_key, "a new key");
    assert_eq!(s.platform.listen_starts.load(std::sync::atomic::Ordering::SeqCst), 2, "a new listener was started");
    assert!(contains(&s.log, "new:stop_listening"), "the old listener was stopped");
    assert_eq!(s.flow.phase(), NewPhase::Waiting);
    // The new code has its own lifetime.
    tokio::time::advance(Duration::from_secs(301)).await;
    settle().await;
    assert_ne!(s.payload(), second);
    assert_eq!(s.platform.listen_starts.load(std::sync::atomic::Ordering::SeqCst), 3);
}

#[tokio::test(start_paused = true)]
async fn a_running_handshake_holds_the_renewal_back_until_it_ends() {
    let mut t = fast();
    // The silent connection must outlive the code, or its own timeout would end it first.
    t.first_byte_timeout = Duration::from_secs(1000);
    t.handshake_timeout_new = Duration::from_secs(1000);
    let s = new_side(SnapshotKind::Transfer, t);
    let first = s.payload();
    // A connection that has not said anything yet: its handshake is running.
    let (peer, task) = s.connect_from("10.0.0.9");
    settle().await;
    tokio::time::advance(Duration::from_secs(302)).await;
    settle().await;
    assert_eq!(s.payload(), first, "no renewal under a running handshake");
    peer.close();
    let _ = task.await;
    settle().await;
    assert_ne!(s.payload(), first, "renewed as soon as the handshake ended");
    assert_eq!(s.flow.phase(), NewPhase::Waiting);
}

#[tokio::test(start_paused = true)]
async fn a_phone_that_is_checking_the_number_never_gets_a_new_code() {
    let s = new_side(SnapshotKind::Transfer, fast());
    let (ch, _task) = s.handshake_from("10.0.0.9").await;
    let _ch = ch.unwrap();
    settle().await;
    assert!(matches!(s.flow.phase(), NewPhase::Checking { .. }));
    let first = s.payload();
    tokio::time::advance(Duration::from_secs(900)).await;
    settle().await;
    assert_eq!(s.payload(), first);
    assert!(matches!(s.flow.phase(), NewPhase::Checking { .. }));
}

// ---- Failed handshakes are counted per source ---------------------------------------------------------------------------------

#[tokio::test]
async fn a_source_that_failed_three_times_is_shut_out_and_others_still_get_in() {
    let s = new_side(SnapshotKind::Transfer, fast());
    for _ in 0..3 {
        let (peer, task) = s.connect_from("10.0.0.7");
        peer.send(&[0u8; 60]).await.unwrap();
        task.await.unwrap();
        assert_eq!(s.flow.phase(), NewPhase::Waiting);
    }
    // The fourth connection of that address is closed without an answer, even with the right code.
    let (late, task) = s.handshake_from("10.0.0.7").await;
    assert!(late.is_err(), "the shut out source gets no handshake");
    task.await.unwrap();
    assert_eq!(s.flow.phase(), NewPhase::Waiting, "and it ends nothing for anybody else");
    // Another address of the same network is not affected.
    let (ok, _task) = s.handshake_from("10.0.0.8").await;
    assert!(ok.is_ok());
    settle().await;
    assert!(matches!(s.flow.phase(), NewPhase::Checking { .. }));
}

#[tokio::test]
async fn thirty_failures_of_different_sources_end_the_transfer() {
    let s = new_side(SnapshotKind::Transfer, fast());
    for i in 0..30 {
        assert_eq!(s.flow.phase(), NewPhase::Waiting, "failure {i} is not the last");
        let (peer, task) = s.connect_from(&format!("10.0.1.{i}"));
        peer.send(&[0u8; 60]).await.unwrap();
        task.await.unwrap();
    }
    assert_eq!(s.flow.phase(), NewPhase::Failed(TransferFailure::TooManyAttempts));
    assert!(contains(&s.log, "new:release_relays"));
}

#[tokio::test]
async fn a_connection_that_sends_nothing_is_a_failed_handshake_after_the_first_byte_deadline() {
    let mut t = fast();
    t.first_byte_timeout = Duration::from_millis(150);
    t.total_failure_limit = 1;
    let s = new_side(SnapshotKind::Transfer, t);
    let started = std::time::Instant::now();
    let (peer, task) = s.connect_from("10.0.0.5");
    tokio::time::timeout(Duration::from_secs(3), task).await.expect("the silent connection is dropped long before the 5 s handshake limit").unwrap();
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(peer.receive_exact(1).await.is_err(), "the flow hung up");
    assert_eq!(s.flow.phase(), NewPhase::Failed(TransferFailure::TooManyAttempts), "and it counted as a failure");
}

// ---- Handshake places --------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn three_handshakes_run_together_and_the_first_to_succeed_wins() {
    let s = new_side(SnapshotKind::Transfer, fast());
    let p = s.payload();
    let mut initiators = Vec::new();
    for i in 0..3 {
        let (peer, _task) = s.connect_from(&format!("10.0.2.{i}"));
        let p = p.clone();
        initiators.push(tokio::spawn(async move { SecureChannel::initiate(peer, &p.public_key, &p.code, &p.service_name, None).await }));
    }
    let mut channels = Vec::new();
    for h in initiators {
        if let Ok(c) = h.await.unwrap() {
            channels.push(c);
        }
    }
    settle().await;
    assert!(matches!(s.flow.phase(), NewPhase::Checking { .. }), "one of them won");
    // Exactly one connection is alive: the others were closed by the flow.
    let mut alive = 0;
    for c in &channels {
        if tokio::time::timeout(Duration::from_millis(300), c.receive()).await.is_err() {
            alive += 1;
        }
    }
    assert_eq!(alive, 1, "one winner, every other handshake closed");
}

#[tokio::test]
async fn only_three_handshakes_get_a_place_at_the_same_time() {
    let s = new_side(SnapshotKind::Transfer, fast());
    let silent: Vec<_> = (0..3).map(|i| s.connect_from(&format!("10.0.3.{i}"))).collect();
    settle().await;
    let (fourth, task) = s.handshake_from("10.0.3.9").await;
    assert!(fourth.is_err(), "a fourth connection is closed unanswered while three places are taken");
    task.await.unwrap();
    assert_eq!(s.flow.phase(), NewPhase::Waiting);
    // A place frees up when a silent connection leaves.
    silent[0].0.close();
    let _ = &silent[0].1;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (again, _task) = s.handshake_from("10.0.3.9").await;
    assert!(again.is_ok());
}

// ---- The kind of the stream --------------------------------------------------------------------------------------------------

fn fixed_sql() -> Vec<String> {
    let doc: serde_json::Value = serde_json::from_str(include_str!("vectors/backup_core.json")).unwrap();
    let v = doc["vectors"].as_array().unwrap().iter().find(|v| v["name"] == "snapshot_export_kind_1").unwrap();
    v["in"]["setup_sql"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect()
}

fn old_store(dir: &std::path::Path) -> Arc<Store> {
    let store = Arc::new(open_store(dir, "old", 0x11));
    for q in fixed_sql() {
        exec(&store, &q);
    }
    store
}

struct CountingHooks {
    applied: usize,
}

impl ReceiveHooks for CountingHooks {
    fn apply<'a>(&'a mut self, _source: &'a dyn ChunkSource, _summary: &'a SnapshotSummary) -> BoxFut<'a, Result<(), SnapshotError>> {
        self.applied += 1;
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn a_stream_of_another_kind_than_announced_is_refused_before_the_import() {
    let dir = tempfile::tempdir().unwrap();
    let store = old_store(dir.path());
    // The stream itself says "linked device" (kind 3) ...
    let plan = store.export_snapshot_plan(&NoAttachments, SnapshotKind::LinkedDevice, 1_700_000_000_000, None).unwrap();
    let pair = fixed_channels(None).await;
    let (old, new) = (pair.old.clone(), pair.new.clone());
    let sender = tokio::spawn(async move {
        assert!(matches!(old.receive().await.unwrap(), TransferFrame::Ready));
        // ... while BEGIN announces a transfer (kind 1), the kind the receiver expects.
        old.send(&TransferFrame::Begin { chunk_count: plan.chunk_count(), total_length: plan.total_length(), kind: SnapshotKind::Transfer.raw() })
            .await
            .unwrap();
        let mut producer = plan.producer(Arc::new(NoAttachments));
        let mut index = 0;
        while let Some(data) = producer.next_chunk().unwrap() {
            old.send(&TransferFrame::Chunk { index, data }).await.unwrap();
            index += 1;
        }
        old.send(&TransferFrame::End { hash: producer.hash().unwrap() }).await.unwrap();
        old.receive().await
    });
    let spool_dir = tempfile::tempdir().unwrap();
    let spool = EncryptedChunkSpool::new(spool_dir.path()).unwrap();
    let mut hooks = CountingHooks { applied: 0 };
    let got = session::receive(&new, &spool, &mut hooks, Some(SnapshotKind::Transfer)).await;
    assert_eq!(got, Err(TransferError::MalformedFrame));
    assert_eq!(hooks.applied, 0, "nothing was imported");
    assert!(matches!(sender.await.unwrap(), Ok(TransferFrame::Abort)), "the sender is told");
}

// ---- The marker of a transfer in doubt ----------------------------------------------------------------------------------------

/// Run a whole stream from an old store into the new side through a real handshake, without the user interface.
async fn push_snapshot(s: &NewSide, old_dir: &std::path::Path) -> Result<[u8; 32], TransferError> {
    let store = old_store(old_dir);
    let plan = store.export_snapshot_plan(&NoAttachments, SnapshotKind::Transfer, 1_700_000_000_000, None).unwrap();
    let (channel, _task) = s.handshake_from("10.0.4.1").await;
    let channel = channel.unwrap();
    for _ in 0..500 {
        if matches!(s.flow.phase(), NewPhase::Checking { .. }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    s.flow.confirm_check_number();
    session::send(&plan, Arc::new(NoAttachments), &channel, &mut NoSendHooks).await
}

#[tokio::test]
async fn the_marker_is_set_before_the_import_and_kept_only_when_it_succeeded() {
    let old_dir = tempfile::tempdir().unwrap();
    let s = new_side(SnapshotKind::Transfer, fast());
    push_snapshot(&s, old_dir.path()).await.expect("the transfer works");
    let entries: Vec<String> = s.log.lock().unwrap().iter().filter(|l| ["new:committing", "new:apply", "new:committed", "new:commit_failed"].contains(&l.as_str())).cloned().collect();
    assert_eq!(entries, ["new:committing", "new:apply", "new:committed"]);

    let old_dir = tempfile::tempdir().unwrap();
    let s = new_side(SnapshotKind::Transfer, fast());
    *s.platform.apply_error.lock().unwrap() = Some(SnapshotError::Storage("planned failure".into()));
    assert!(matches!(push_snapshot(&s, old_dir.path()).await, Err(TransferError::PeerRejected(_))));
    let entries: Vec<String> = s.log.lock().unwrap().iter().filter(|l| ["new:committing", "new:apply", "new:committed", "new:commit_failed"].contains(&l.as_str())).cloned().collect();
    assert_eq!(entries, ["new:committing", "new:apply", "new:commit_failed"], "a failed import takes the marker back and never says committed");
}

// ---- The old phone tries again ---------------------------------------------------------------------------------------------

struct OldSide {
    _dir: tempfile::TempDir,
    log: Log,
    platform: Arc<OldPlatform>,
    flow: OldPhoneFlow,
}

fn old_side(timing: TransferTiming) -> OldSide {
    let dir = tempfile::tempdir().unwrap();
    let log = new_log();
    let store = old_store(dir.path());
    let platform = OldPlatform::new(store, attachment_root(dir.path(), 300), log.clone());
    let flow = OldPhoneFlow::new(platform.clone(), timing);
    OldSide { _dir: dir, log, platform, flow }
}

/// A candidate that never answers: the peer end is gone.
fn dead_candidate() -> Arc<dyn Transport> {
    let (a, b) = memory_pair();
    b.close();
    a
}

#[tokio::test]
async fn the_old_phone_tries_up_to_three_times_and_the_third_candidate_can_be_the_right_one() {
    let n = new_side(SnapshotKind::Transfer, fast());
    let o = old_side(fast());
    o.platform.queue(dead_candidate());
    o.platform.queue(dead_candidate());
    let (to_new, ours) = memory_pair();
    o.platform.queue(to_new);
    let flow = n.flow.clone();
    let t: Arc<dyn Transport> = ours;
    tokio::spawn(async move { flow.handle_connection(t).await });
    o.flow.start(n.payload());
    eventually(10, "the check number on the old phone", || matches!(o.flow.phase(), OldPhase::Checking { .. })).await;
    assert_eq!(count(&o.log, "old:connect"), 3);
}

#[tokio::test]
async fn the_old_phone_gives_up_after_three_attempts() {
    let n = new_side(SnapshotKind::Transfer, fast());
    let o = old_side(fast());
    for _ in 0..4 {
        o.platform.queue(dead_candidate());
    }
    o.flow.start(n.payload());
    eventually(10, "the failure", || matches!(o.flow.phase(), OldPhase::Failed(_))).await;
    assert_eq!(count(&o.log, "old:connect"), 3, "exactly three attempts, not four");
    assert!(!contains(&o.log, "old:go_offline"), "nothing was taken offline");
}

#[tokio::test]
async fn a_cancelled_old_phone_does_not_try_again() {
    let n = new_side(SnapshotKind::Transfer, fast());
    let o = old_side(fast());
    for _ in 0..3 {
        o.platform.queue(dead_candidate());
    }
    o.flow.start(n.payload());
    eventually(5, "the first attempt", || count(&o.log, "old:connect") >= 1).await;
    o.flow.cancel();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(count(&o.log, "old:connect"), 1, "the user's cancel is final");
    assert_eq!(o.flow.phase(), OldPhase::Idle);
}
