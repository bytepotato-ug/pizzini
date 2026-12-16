//! The state machines of a transfer (PROTOCOL 21.3) with the platform behind fakes and two real SQLCipher stores: the old phone
//! goes offline BEFORE the snapshot is read, the new phone goes online only after CONFIRMED was sent, the old phone wipes only
//! after a CONFIRMED with its own hash, an unknown outcome keeps the old phone offline and a late confirmation settles it.

mod backup_common;

use std::sync::Arc;
use std::time::Duration;

use backup_common::platforms::*;
use backup_common::*;
use pizzini_client_core::backup::error::SnapshotError;
use pizzini_client_core::backup::snapshot::SnapshotKind;
use pizzini_client_core::backup::spool::{ChunkSource, EncryptedChunkSpool};
use pizzini_client_core::backup::transfer::flows::{NewPhase, NewPhoneFlow, OldPhase, OldPhoneFlow, TransferFailure, TransferTiming};
use pizzini_client_core::backup::transfer::{memory_pair, TransferQrPayload, Transport};
use pizzini_storage::Store;

fn fixed_sql() -> Vec<String> {
    let doc: serde_json::Value = serde_json::from_str(include_str!("vectors/backup_core.json")).unwrap();
    let v = doc["vectors"].as_array().unwrap().iter().find(|v| v["name"] == "snapshot_export_kind_1").unwrap();
    v["in"]["setup_sql"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect()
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

struct Rig {
    _dir: tempfile::TempDir,
    log: Log,
    old: Arc<OldPlatform>,
    new: Arc<NewPlatform>,
    old_flow: OldPhoneFlow,
    new_flow: NewPhoneFlow,
    payload: TransferQrPayload,
    new_t: Arc<Tap>,
    old_store: Arc<Store>,
    new_store: Arc<Store>,
}

fn rig(kind: SnapshotKind, timing: TransferTiming) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let log = new_log();
    let old_store = Arc::new(open_store(dir.path(), "old", 0x11));
    for q in fixed_sql() {
        exec(&old_store, &q);
    }
    let old_root = attachment_root(dir.path(), 300);
    let new_store = Arc::new(open_store(dir.path(), "new", 0x22));
    let old = OldPlatform::new(old_store.clone(), old_root, log.clone());
    let new = NewPlatform::new(new_store.clone(), dir.path(), log.clone());
    let old_flow = OldPhoneFlow::new(old.clone(), timing);
    let new_flow = NewPhoneFlow::new(new.clone(), timing);
    new_flow.start(kind, if kind == SnapshotKind::LinkedDevice { Some([7u8; 33]) } else { None });
    let payload = TransferQrPayload::parse(&new_flow.qr_text().unwrap()).unwrap();
    let (a, b) = memory_pair();
    let new_t = Tap::new(b);
    old.queue(a);
    Rig { _dir: dir, log, old, new, old_flow, new_flow, payload, new_t, old_store, new_store }
}

impl Rig {
    /// The listener hands the connection to the flow; the old phone starts. Returns once both show the same check number.
    async fn connect(&self) -> String {
        let nf = self.new_flow.clone();
        let t: Arc<dyn Transport> = self.new_t.clone();
        tokio::spawn(async move { nf.handle_connection(t).await });
        self.old_flow.start(self.payload.clone());
        let mut numbers = (None, None);
        eventually(10, "both phones show the check number", || {
            if let OldPhase::Checking { number } = self.old_flow.phase() {
                numbers.0 = Some(number);
            }
            if let NewPhase::Checking { number } = self.new_flow.phase() {
                numbers.1 = Some(number);
            }
            numbers.0.is_some() && numbers.1.is_some()
        })
        .await;
        assert_eq!(numbers.0, numbers.1, "the same six digits on both phones");
        numbers.0.unwrap()
    }
    fn confirm_both(&self) {
        self.new_flow.confirm_check_number();
        self.old_flow.confirm_check_number();
    }
    async fn old_reaches(&self, what: &str, f: impl Fn(&OldPhase) -> bool) {
        eventually(10, what, || f(&self.old_flow.phase())).await;
    }
    async fn new_reaches(&self, what: &str, f: impl Fn(&NewPhase) -> bool) {
        eventually(10, what, || f(&self.new_flow.phase())).await;
    }
    fn index(&self, what: &str) -> usize {
        position(&self.log, what).unwrap_or_else(|| panic!("{what} never happened: {:?}", self.log.lock().unwrap()))
    }
}

fn count_rows(store: &Store, table: &str) -> i64 {
    store.with_db(|db| Ok(db.conn().query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?)).unwrap()
}

#[tokio::test]
async fn a_transfer_moves_the_account_and_erases_the_old_phone_last() {
    let r = rig(SnapshotKind::Transfer, fast());
    r.connect().await;
    r.confirm_both();
    r.old_reaches("the erase", |p| *p == OldPhase::Finished).await;
    r.new_reaches("online", |p| *p == NewPhase::Finished).await;

    // The order of PROTOCOL 21.3: offline first, then the snapshot, then the flag, then the import, then online, then the wipe.
    let order = ["old:connect", "old:go_offline", "old:plan_snapshot", "old:mark_in_doubt", "new:apply", "new:committed", "new:go_online", "old:wipe"];
    let at: Vec<usize> = order.iter().map(|o| r.index(o)).collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]), "wrong order: {:?}", r.log.lock().unwrap());
    // The countdown ran before the wipe.
    let phases = r.old.phases.lock().unwrap().clone();
    let grace: Vec<u32> = phases.iter().filter_map(|p| if let OldPhase::Grace { seconds_left } = p { Some(*seconds_left) } else { None }).collect();
    assert_eq!(grace.first(), Some(&3), "the countdown starts at the configured length");
    assert!(grace.windows(2).all(|w| w[0] >= w[1]));
    // The new phone has the account: rows and the attachment file.
    assert_eq!(count_rows(&r.new_store, "contacts"), count_rows(&r.old_store, "contacts"));
    assert_eq!(count_rows(&r.new_store, "messages"), 4);
    assert_eq!(files_of(&r.new.root)["incoming/abc123/photo.jpg"], hexs(&sha(&pattern(300))));
    // The delivery token chains are not copied.
    let chains: i64 = r.new_store.with_db(|db| Ok(db.conn().query_row("SELECT COUNT(*) FROM contacts WHERE outbound_token_chain IS NOT NULL", [], |r| r.get(0))?)).unwrap();
    assert_eq!(chains, 0);
    assert!(!contains(&r.log, "old:resume"));
    // The listener stopped after the handshake.
    assert!(!r.new.listening.load(std::sync::atomic::Ordering::SeqCst));
}

#[tokio::test]
async fn the_new_phone_goes_online_only_after_confirmed_was_sent() {
    let r = rig(SnapshotKind::Transfer, fast());
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // The new phone's sends: 0 handshake reply, 1 READY, 2 CONFIRMED. `go_online` runs in the platform; count what was sent then.
    let (nt, s2, log) = (r.new_t.clone(), seen.clone(), r.log.clone());
    let watcher = tokio::spawn(async move {
        loop {
            if contains(&log, "new:go_online") {
                s2.store(nt.sent_count(), std::sync::atomic::Ordering::SeqCst);
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    });
    r.connect().await;
    r.confirm_both();
    r.new_reaches("online", |p| *p == NewPhase::Finished).await;
    watcher.await.unwrap();
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 3, "the handshake reply, READY and CONFIRMED were sent before the phone went online");
}

#[tokio::test]
async fn a_rejection_leaves_the_old_phone_intact_and_back_online() {
    let r = rig(SnapshotKind::Transfer, fast());
    *r.new.apply_error.lock().unwrap() = Some(SnapshotError::NotEmptyInstall);
    r.connect().await;
    r.confirm_both();
    r.old_reaches("failure", |p| matches!(p, OldPhase::Failed(_))).await;
    assert_eq!(r.old_flow.phase(), OldPhase::Failed(TransferFailure::RejectedByNewPhone));
    r.new_reaches("failure", |p| matches!(p, NewPhase::Failed(_))).await;
    assert_eq!(r.new_flow.phase(), NewPhase::Failed(TransferFailure::NotEmpty));
    assert!(contains(&r.log, "old:go_offline") && contains(&r.log, "old:resume"), "offline for the transfer, back online after the refusal");
    assert!(!contains(&r.log, "old:wipe") && !r.old.wiped.load(std::sync::atomic::Ordering::SeqCst));
    assert!(contains(&r.log, "new:release_relays") && !contains(&r.log, "new:go_online"));
    assert_eq!(count_rows(&r.old_store, "messages"), 4, "nothing was erased");
}

#[tokio::test]
async fn too_little_space_is_refused_before_anything_is_stored() {
    let r = rig(SnapshotKind::Transfer, fast());
    *r.new.space.lock().unwrap() = Some(0);
    r.connect().await;
    r.confirm_both();
    r.old_reaches("failure", |p| matches!(p, OldPhase::Failed(_))).await;
    assert_eq!(r.old_flow.phase(), OldPhase::Failed(TransferFailure::RejectedByNewPhone));
    r.new_reaches("failure", |p| matches!(p, NewPhase::Failed(_))).await;
    assert_eq!(r.new_flow.phase(), NewPhase::Failed(TransferFailure::NotEnoughSpace));
    assert!(!contains(&r.log, "new:apply"));
    assert!(std::fs::read_dir(&r.new.spool_dir).unwrap().next().is_none(), "no spool file is left");
}

#[tokio::test]
async fn numbers_that_differ_stop_the_transfer_before_the_old_phone_goes_offline() {
    let r = rig(SnapshotKind::Transfer, fast());
    r.connect().await;
    r.old_flow.reject_check_number();
    assert_eq!(r.old_flow.phase(), OldPhase::Failed(TransferFailure::NumbersDiffer));
    // The new phone's user has not said anything yet; when they do, the line is dead and nothing is read.
    r.new_flow.confirm_check_number();
    r.new_reaches("failure", |p| matches!(p, NewPhase::Failed(_))).await;
    assert!(!contains(&r.log, "old:go_offline"), "nothing is read and nothing goes offline before the user agreed");
    assert!(!contains(&r.log, "new:apply"));
}

/// The user's "different" must win over the abort it causes, whichever thread gets there first (a possible man in the middle must
/// never show as a plain "cancelled"). Many rounds on several threads, on both phones, phase read after everything settled.
#[tokio::test]
async fn the_numbers_differ_verdict_survives_the_abort_that_follows_it() {
    for round in 0..60 {
        let r = rig(SnapshotKind::Transfer, fast());
        r.connect().await;
        if round % 2 == 0 {
            r.old_flow.reject_check_number();
        } else {
            r.new_flow.reject_check_number();
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        if round % 2 == 0 {
            assert_eq!(r.old_flow.phase(), OldPhase::Failed(TransferFailure::NumbersDiffer), "round {round}");
        } else {
            assert_eq!(r.new_flow.phase(), NewPhase::Failed(TransferFailure::NumbersDiffer), "round {round}");
        }
    }
}

#[tokio::test]
async fn the_new_phones_no_after_the_old_phone_agreed_puts_the_old_phone_back_online() {
    let r = rig(SnapshotKind::Transfer, fast());
    r.connect().await;
    r.new_flow.reject_check_number();
    r.old_flow.confirm_check_number();
    r.old_reaches("failure", |p| matches!(p, OldPhase::Failed(_))).await;
    assert!(contains(&r.log, "old:resume"), "it went offline for a moment and came back");
    assert!(!contains(&r.log, "old:wipe"));
    assert_eq!(r.new_flow.phase(), NewPhase::Failed(TransferFailure::NumbersDiffer));
}

#[tokio::test]
async fn cancel_before_the_numbers_were_confirmed_keeps_everything() {
    let r = rig(SnapshotKind::Transfer, fast());
    r.connect().await;
    r.old_flow.cancel();
    assert_eq!(r.old_flow.phase(), OldPhase::Idle);
    r.new_flow.cancel();
    assert_eq!(r.new_flow.phase(), NewPhase::Idle);
    assert!(!contains(&r.log, "old:go_offline") && !contains(&r.log, "new:apply"));
    assert!(contains(&r.log, "new:release_relays"));
}

#[tokio::test]
async fn a_service_that_is_not_found_is_a_failure_that_changes_nothing() {
    let r = rig(SnapshotKind::Transfer, fast());
    r.old.transports.lock().unwrap().clear();
    r.old_flow.run(r.payload.clone()).await;
    assert_eq!(r.old_flow.phase(), OldPhase::Failed(TransferFailure::NotFound));
    assert!(!contains(&r.log, "old:go_offline") && !contains(&r.log, "old:resume"));
}

#[tokio::test]
async fn a_snapshot_that_cannot_be_read_brings_the_old_phone_back() {
    let r = rig(SnapshotKind::Transfer, fast());
    r.old.fail_plan.store(true, std::sync::atomic::Ordering::SeqCst);
    r.connect().await;
    r.confirm_both();
    r.old_reaches("failure", |p| matches!(p, OldPhase::Failed(_))).await;
    assert!(contains(&r.log, "old:resume") && !contains(&r.log, "old:mark_in_doubt"));
    r.new_reaches("failure", |p| matches!(p, NewPhase::Failed(_))).await;
    assert_eq!(r.new_flow.phase(), NewPhase::Failed(TransferFailure::ConnectionLost));
}

/// CONFIRMED is lost: the new phone committed, the old phone cannot know.
async fn unconfirmed(r: &Rig) {
    // The new phone's sends: 0 handshake reply, 1 READY, 2 CONFIRMED.
    r.new_t.fail_sends_from(Some(2));
    r.connect().await;
    r.confirm_both();
    r.old_reaches("outcome unknown", |p| matches!(p, OldPhase::MayHaveCompleted { .. })).await;
    r.new_reaches("committed but unconfirmed", |p| *p == NewPhase::CommittedUnconfirmed).await;
}

#[tokio::test]
async fn an_unknown_outcome_keeps_both_phones_offline() {
    let r = rig(SnapshotKind::Transfer, fast());
    unconfirmed(&r).await;
    assert!(contains(&r.log, "old:mark_in_doubt"));
    assert!(!contains(&r.log, "old:wipe") && !contains(&r.log, "old:resume"), "the old phone neither erases nor goes online");
    assert!(!contains(&r.log, "new:go_online"), "the new phone stays off the relays too");
    assert!(r.new.listening.load(std::sync::atomic::Ordering::SeqCst), "it listens again for the late question");
    assert_eq!(r.new.listen_starts.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_late_confirmation_settles_it_both_ways() {
    let r = rig(SnapshotKind::Transfer, fast());
    unconfirmed(&r).await;
    // A fresh connection with the same QR material.
    let (a, b) = memory_pair();
    r.old.queue(a);
    let nf = r.new_flow.clone();
    tokio::spawn(async move { nf.handle_connection(b).await });
    r.old_flow.check_again().await;
    r.old_reaches("the erase", |p| *p == OldPhase::Finished).await;
    r.new_reaches("online", |p| *p == NewPhase::Finished).await;
    assert!(contains(&r.log, "old:wipe") && contains(&r.log, "new:go_online"));
    assert!(r.index("new:go_online") > r.index("new:committed"));
}

#[tokio::test]
async fn a_late_question_with_nobody_listening_changes_nothing() {
    let r = rig(SnapshotKind::Transfer, fast());
    unconfirmed(&r).await;
    // Nothing queued: the old phone cannot reach the new one.
    r.old_flow.check_again().await;
    assert!(matches!(r.old_flow.phase(), OldPhase::MayHaveCompleted { checking: false }));
    assert!(!contains(&r.log, "old:wipe"));
}

#[tokio::test]
async fn the_user_can_say_the_transfer_did_not_happen_or_that_the_old_phone_is_erased() {
    let r = rig(SnapshotKind::Transfer, fast());
    unconfirmed(&r).await;
    r.old_flow.transfer_did_not_happen();
    assert_eq!(r.old_flow.phase(), OldPhase::Idle);
    assert!(contains(&r.log, "old:resume"));
    r.new_flow.old_phone_is_erased();
    assert_eq!(r.new_flow.phase(), NewPhase::Finished);
    assert!(contains(&r.log, "new:go_online"));
    assert!(!r.new.listening.load(std::sync::atomic::Ordering::SeqCst));
}

#[tokio::test]
async fn the_user_can_erase_the_unconfirmed_copy_and_start_over() {
    let r = rig(SnapshotKind::Transfer, fast());
    unconfirmed(&r).await;
    r.new_flow.erase_this_phone();
    assert_eq!(r.new_flow.phase(), NewPhase::Idle);
    assert!(contains(&r.log, "new:erase") && !contains(&r.log, "new:go_online"));
    // And the old phone, told by the user, erases itself.
    r.old_flow.erase_now();
    assert!(contains(&r.log, "old:wipe"));
}

#[tokio::test]
async fn the_late_window_of_the_new_phone_ends() {
    let r = rig(SnapshotKind::Transfer, fast());
    unconfirmed(&r).await;
    eventually(5, "the listener to stop", || !r.new.listening.load(std::sync::atomic::Ordering::SeqCst)).await;
    assert_eq!(r.new_flow.phase(), NewPhase::CommittedUnconfirmed, "still committed, still offline");
    assert!(!contains(&r.log, "new:go_online"));
}

#[tokio::test]
async fn stopping_the_countdown_hands_the_data_over_without_erasing() {
    let mut t = fast();
    t.grace_tick = Duration::from_millis(400);
    let r = rig(SnapshotKind::Transfer, t);
    r.connect().await;
    r.confirm_both();
    r.old_reaches("countdown", |p| matches!(p, OldPhase::Grace { .. })).await;
    r.old_flow.stop_after_handover();
    assert_eq!(r.old_flow.phase(), OldPhase::HandedOver);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(r.old_flow.phase(), OldPhase::HandedOver, "the countdown is over: nothing happens");
    assert!(!contains(&r.log, "old:wipe"));
    r.old_flow.reset_identity_and_keep_phone();
    assert!(contains(&r.log, "old:reset_identity"));
    assert_eq!(r.old_flow.phase(), OldPhase::Idle);
}

#[tokio::test]
async fn erase_now_ends_the_countdown() {
    let mut t = fast();
    t.grace_tick = Duration::from_secs(30);
    let r = rig(SnapshotKind::Transfer, t);
    r.connect().await;
    r.confirm_both();
    r.old_reaches("countdown", |p| matches!(p, OldPhase::Grace { .. })).await;
    r.old_flow.erase_now();
    assert_eq!(r.old_flow.phase(), OldPhase::Finished);
    assert_eq!(count(&r.log, "old:wipe"), 1);
}

#[tokio::test]
async fn too_many_failed_handshakes_stop_the_listener_and_a_good_one_still_works_before_that() {
    let r = rig(SnapshotKind::Transfer, fast());
    for _ in 0..3 {
        let (bad_old, bad_new) = memory_pair();
        let nf = r.new_flow.clone();
        let h = tokio::spawn(async move { nf.handle_connection(bad_new).await });
        bad_old.send(&[0u8; 60]).await.unwrap();
        h.await.unwrap();
        assert_eq!(r.new_flow.phase(), NewPhase::Waiting, "a bad connection ends only itself");
    }
    // The real old phone still gets through.
    r.connect().await;
    r.confirm_both();
    r.old_reaches("the erase", |p| *p == OldPhase::Finished).await;

    // A second rig: thirty bad connections from sources the platform cannot tell apart end the flow.
    let r2 = rig(SnapshotKind::Transfer, fast());
    for _ in 0..30 {
        let (bad_old, bad_new) = memory_pair();
        let nf = r2.new_flow.clone();
        let h = tokio::spawn(async move { nf.handle_connection(bad_new).await });
        bad_old.send(&[0u8; 60]).await.unwrap();
        h.await.unwrap();
    }
    assert_eq!(r2.new_flow.phase(), NewPhase::Failed(TransferFailure::TooManyAttempts));
    assert!(!r2.new.listening.load(std::sync::atomic::Ordering::SeqCst));
    assert!(contains(&r2.log, "new:release_relays"));
}

#[tokio::test]
async fn a_second_connection_is_refused_while_one_is_being_handled() {
    let r = rig(SnapshotKind::Transfer, fast());
    r.connect().await;
    let (a, b) = memory_pair();
    let nf = r.new_flow.clone();
    nf.handle_connection(b.clone()).await;
    // `b` was closed by the flow: the peer sees it.
    assert!(a.receive_exact(1).await.is_err());
}

#[tokio::test]
async fn a_linking_expects_kind_3_and_refuses_a_transfer_snapshot() {
    let r = rig(SnapshotKind::LinkedDevice, fast());
    assert_eq!(r.payload.device_public, Some([7u8; 33]), "the QR code of a linking carries the device key");
    r.connect().await;
    r.confirm_both();
    r.old_reaches("failure", |p| matches!(p, OldPhase::Failed(_))).await;
    assert_eq!(r.old_flow.phase(), OldPhase::Failed(TransferFailure::Cancelled), "the new device answered ABORT");
    r.new_reaches("failure", |p| matches!(p, NewPhase::Failed(_))).await;
    assert!(!contains(&r.log, "new:apply"));
}

#[tokio::test]
async fn a_linked_device_that_cannot_confirm_erases_its_copy() {
    // The old phone side of a linking would send kind 3; here the transfer flow sends kind 1, so make the new flow a transfer one
    // but drive the abandon path by losing CONFIRMED on a LinkedDevice flow fed with a kind 3 stream.
    let r = rig(SnapshotKind::LinkedDevice, fast());
    // A kind 3 plan from the old store.
    let plan = r.old_store.export_snapshot_plan(&*r.old.files, SnapshotKind::LinkedDevice, 1_700_000_000_000, None).unwrap();
    let (a, b) = memory_pair();
    let old_t = Tap::new(a);
    let new_t = Tap::new(b);
    new_t.fail_sends_from(Some(2));
    let nf = r.new_flow.clone();
    let t: Arc<dyn Transport> = new_t.clone();
    tokio::spawn(async move { nf.handle_connection(t).await });
    use pizzini_client_core::backup::transfer::session::{self, NoSendHooks};
    use pizzini_client_core::backup::transfer::SecureChannel;
    let ch = SecureChannel::initiate(old_t, &r.payload.public_key, &r.payload.code, &r.payload.service_name, None).await.unwrap();
    r.new_reaches("checking", |p| matches!(p, NewPhase::Checking { .. })).await;
    r.new_flow.confirm_check_number();
    let sent = session::send(&plan, r.old.files.clone(), &ch, &mut NoSendHooks).await;
    assert_eq!(sent, Err(pizzini_client_core::backup::error::TransferError::OutcomeUnknown));
    r.new_reaches("failure", |p| matches!(p, NewPhase::Failed(_))).await;
    assert!(contains(&r.log, "new:apply") && contains(&r.log, "new:committed"));
    assert!(contains(&r.log, "new:abandon_link"), "a half linked device erases its copy");
    assert!(!contains(&r.log, "new:go_online"));
    assert!(contains(&r.log, "new:release_relays") && !r.new.listening.load(std::sync::atomic::Ordering::SeqCst));
}

#[test]
fn the_spool_holds_no_plaintext_and_vanishes() {
    let dir = tempfile::tempdir().unwrap();
    let spool = EncryptedChunkSpool::new(dir.path()).unwrap();
    let secret = b"a very recognizable plaintext marker, 0123456789".repeat(100);
    spool.append(&secret).unwrap();
    spool.append(&secret[..10]).unwrap();
    let on_disk = std::fs::read(spool.path()).unwrap();
    assert!(!on_disk.windows(20).any(|w| secret.windows(20).any(|s| s == w)), "the spool is sealed");
    let mut it = spool.make_iterator().unwrap();
    assert_eq!(it.next_chunk().unwrap().unwrap(), secret);
    assert_eq!(it.next_chunk().unwrap().unwrap(), &secret[..10]);
    assert!(it.next_chunk().unwrap().is_none());
    // A second pass starts from the beginning.
    assert_eq!(spool.make_iterator().unwrap().next_chunk().unwrap().unwrap(), secret);
    // A damaged byte is caught.
    let path = spool.path().to_path_buf();
    let mut damaged = on_disk.clone();
    damaged[10] ^= 1;
    std::fs::write(&path, damaged).unwrap();
    assert!(spool.make_iterator().unwrap().next_chunk().is_err());
    spool.destroy();
    assert!(!path.exists());
    assert!(spool.append(b"x").is_err(), "a destroyed spool takes nothing");
}
