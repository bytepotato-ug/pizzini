//! Backup and phone to phone transfer end to end (docs/ANDROID.md stage 4, PROTOCOL 21): real relay processes, real messengers on
//! real SQLCipher stores, the real backup file and the real transfer flows over an in memory transport.
//!
//! * A backup of a conversation is written and read back with the recovery key, restored into a fresh store, every restored
//!   session is dropped, the session refresh runs towards the contact and the conversation works again both ways.
//! * A transfer moves a live account to another phone: the old phone goes offline first, a message that arrives meanwhile waits
//!   at the relays for the new phone, the new phone continues with the same ratchet, the old phone erases itself last.
//!
//! The harness (peer, pairing, send and settle) is the one of `storage_e2e.rs`.

#![allow(dead_code)]

mod common;

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{fast_timing, Relay};
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::envelope::Inner;
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{Clock, Messenger, MessengerConfig, MessengerError, MessengerEvent, Persister, SendOutcome, StoreSigner};
use pizzini_client_core::outbox::Status;
use pizzini_crypto_core::DeviceStore;
use tokio::sync::mpsc;

/// Relay hosts are distinct names here (the fanout keys by host); both map to loopback ports.
struct MapConnector(HashMap<String, u16>);

impl Connector for MapConnector {
    fn connect<'a>(&'a self, relay: &'a RelayDescriptor) -> ConnectFuture<'a> {
        Box::pin(async move {
            let port = self.0.get(&relay.host).copied().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unknown test relay"))?;
            let s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
            s.set_nodelay(true)?;
            Ok(Box::new(s) as BoxStream)
        })
    }
}

#[derive(Default)]
struct Snap {
    saved: Mutex<u32>,
    fail: AtomicBool,
}

impl Persister for Snap {
    fn persist(&self, snapshot: &[u8]) -> bool {
        if self.fail.load(Ordering::SeqCst) {
            return false;
        }
        assert!(!snapshot.is_empty());
        *self.saved.lock().unwrap() += 1;
        true
    }
}

struct Peer {
    m: Messenger,
    rx: mpsc::Receiver<MessengerEvent>,
    store: Arc<Mutex<DeviceStore>>,
    client: Arc<Client>,
    snap: Arc<Snap>,
    clock: Arc<AtomicU64>,
    id: Vec<u8>,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn make_peer(relays: &[(String, u16)], store: DeviceStore, tick: Option<Duration>) -> Peer {
    make_peer_with(relays, store, tick, None)
}

fn make_peer_with(relays: &[(String, u16)], store: DeviceStore, tick: Option<Duration>, sink: Option<Arc<dyn pizzini_client_core::state::StateSink>>) -> Peer {
    let store = Arc::new(Mutex::new(store));
    let (id, vk) = {
        let s = store.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap())
    };
    let map: HashMap<String, u16> = relays.iter().cloned().collect();
    let (client, events) = Client::new(ClientConfig {
        peer_id: id.clone(),
        verify_key: vk,
        device_id: 1,
        hello_version: 3,
        signer: Arc::new(StoreSigner::new(store.clone())),
        relays: relays.iter().map(|(h, p)| RelayDescriptor::new(h, h, *p)).collect(),
        connector: Arc::new(MapConnector(map)),
        timing: fast_timing(),
        event_capacity: 64,
    })
    .expect("client config");
    let client = Arc::new(client);
    client.connect();
    let snap = Arc::new(Snap::default());
    let clock = Arc::new(AtomicU64::new(now_secs()));
    let c2 = clock.clone();
    let clk: Clock = Arc::new(move || c2.load(Ordering::SeqCst) as f64);
    let cfg = MessengerConfig { clock: clk, tick_interval: tick, decoy_delay: (Duration::from_millis(50), Duration::from_millis(80)), ..MessengerConfig::default() };
    let (m, rx) = Messenger::start(client.clone(), events, store.clone(), snap.clone(), cfg).expect("messenger");
    if let Some(s) = sink {
        m.set_sink(s);
    }
    Peer { m, rx, store, client, snap, clock, id }
}

impl Peer {
    async fn connected(&mut self) {
        let t = Instant::now() + Duration::from_secs(20);
        while self.client.connected_links().len() < self.client.links().len() {
            assert!(Instant::now() < t, "relays did not connect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Connected only means the HELLO is written. A STATUS answer proves each relay registered the route
        // (common/mod.rs, connect_and_wait); without it a bundle request sent in that window is dropped.
        let n = self.client.links().len();
        for link in self.client.links() {
            link.request_status().await;
        }
        let mut answered = std::collections::HashSet::new();
        while answered.len() < n {
            let relay = self.wait(20, "relay status", |e| match e {
                MessengerEvent::RelayStatus { relay, .. } => Some(relay.clone()),
                _ => None,
            }).await;
            answered.insert(relay);
        }
    }

    /// Wait for an event `pick` accepts; everything before it is dropped.
    async fn wait<T>(&mut self, secs: u64, what: &str, mut pick: impl FnMut(&MessengerEvent) -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let ev = tokio::time::timeout(left, self.rx.recv()).await.unwrap_or_else(|_| panic!("timed out waiting for {what}")).expect("event channel closed");
            if let Some(t) = pick(&ev) {
                return t;
            }
        }
    }

    /// True when no event satisfying `pick` arrives within `ms`.
    async fn none_within(&mut self, ms: u64, mut pick: impl FnMut(&MessengerEvent) -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_millis(ms);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, self.rx.recv()).await {
                Err(_) | Ok(None) => return true,
                Ok(Some(ev)) if pick(&ev) => return false,
                Ok(Some(_)) => {}
            }
        }
    }

    async fn expect_text(&mut self, from: &[u8], text: &str) -> (u64, [u8; 16]) {
        let from = from.to_vec();
        let text = text.to_string();
        self.wait(30, "a text message", move |e| match e {
            MessengerEvent::Received { receipt, from: f, message_id, inner: Inner::Chat { text: t, .. }, needs_ack: true, .. } if *f == from && *t == text => {
                Some((*receipt, *message_id))
            }
            _ => None,
        })
        .await
    }
}

fn two_relays() -> (Relay, Relay, Vec<(String, u16)>) {
    let r1 = Relay::start();
    let r2 = Relay::start();
    let list = vec![("relay-a.test".to_string(), r1.port), ("relay-b.test".to_string(), r2.port)];
    (r1, r2, list)
}

/// Both sides added each other, sessions and chains are in place.
async fn pair(a: &mut Peer, b: &mut Peer) {
    a.connected().await;
    b.connected().await;
    // B registers A first, so A's bundle request finds a contact on the other side (PROTOCOL 4.3). B's own request
    // reaches A before A knows B: A answers with a decoy, B drops it.
    b.m.add_contact(&a.id).await.unwrap();
    a.m.add_contact(&b.id).await.unwrap();
    let (aid, bid) = (a.id.clone(), b.id.clone());
    a.wait(60, "A: chain from B", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == bid).then_some(())).await;
    b.wait(60, "B: chain from A", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == aid).then_some(())).await;
    assert!(a.m.contact(&b.id).unwrap().session_established);
    assert!(b.m.contact(&a.id).unwrap().session_established);
}

async fn send_and_settle(from: &mut Peer, to: &mut Peer, text: &str) {
    let out = from.m.send_text(&to.id, text).await.expect("send");
    let id = match out {
        SendOutcome::Sent { message_id, relayed } => {
            assert!(relayed, "a relay took the frame");
            message_id
        }
        SendOutcome::Queued => {
            // A chain was still missing: the text goes out when it arrives.
            let (fid, tid) = (from.id.clone(), to.id.clone());
            let _ = tid;
            from.wait(30, "queued send", move |e| match e {
                MessengerEvent::QueuedSent { peer, outcome: Ok(SendOutcome::Sent { message_id, .. }) } if *peer != fid => Some(*message_id),
                _ => None,
            })
            .await
        }
    };
    let (receipt, got_id) = to.expect_text(&from.id, text).await;
    assert_eq!(got_id, id, "the receiver acknowledges the id the sender chose");
    // Nothing is acknowledged before the host confirms it persisted the message.
    assert!(from.none_within(300, |e| matches!(e, MessengerEvent::Delivered { .. })).await, "no ACK before confirm");
    assert_eq!(from.m.status(&id), Some(Status::Relayed));
    to.m.confirm_received(receipt).await.expect("confirm");
    let tid = to.id.clone();
    from.wait(30, "ACK", move |e| matches!(e, MessengerEvent::Delivered { peer, message_id } if *peer == tid && *message_id == id).then_some(())).await;
    assert_eq!(from.m.status(&id), Some(Status::Delivered));
    // The second relay delivered the same sealed bytes too: libsignal says duplicate, so no second message and no second ACK.
    assert!(to.none_within(700, |e| matches!(e, MessengerEvent::Received { .. })).await, "duplicate must not surface");
    assert!(from.none_within(300, |e| matches!(e, MessengerEvent::Delivered { .. })).await, "no second ACK");
    assert_eq!(to.m.unconfirmed_receipts(), 0);
}



// =====================================================================================================================
// The tests
// =====================================================================================================================

mod backup_common;

use backup_common::platforms::{eventually, new_log, NewPlatform, OldPlatform};
use pizzini_client_core::backup::file::{random_set_salt, BackupFileReader, BackupFileWriter, SetKey, MINIMUM_PARAMS};
use pizzini_client_core::backup::recovery::RecoveryKey;
use pizzini_client_core::backup::restore::{drop_restored_sessions, run_post_import_task, PostImportTask};
use pizzini_client_core::backup::snapshot::{
    self, ApplyOptions, AttachmentSource, FsAttachmentSink, FsAttachmentSource, SnapshotKind,
};
use pizzini_client_core::backup::transfer::flows::{NewPhase, NewPhoneFlow, OldPhase, OldPhoneFlow, TransferTiming};
use pizzini_client_core::backup::transfer::{memory_pair, TransferQrPayload, Transport};
use pizzini_storage::Store;

const KEY_A: [u8; 32] = [7u8; 32];
const KEY_NEW: [u8; 32] = [9u8; 32];

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

/// A phone on a store: the messenger loads everything the store has.
fn phone_on(relays: &[(String, u16)], store: &Arc<Store>) -> Peer {
    let loaded = store.load_all().unwrap();
    let snapshot = loaded.device_store.clone().expect("the store holds the ratchet snapshot");
    let p = make_peer_with(relays, DeviceStore::from_serialized(&snapshot).unwrap(), None, Some(store.clone()));
    loaded.apply_to(&p.m).unwrap();
    p
}

/// A and B paired and talked a moment ago; A wrote a backup, lost the phone and restored the backup on a fresh one. Returns
/// the restored phone, B, the store of the restored phone (it must outlive the phone) and the conversation as it was.
async fn backup_and_restore(relays: &[(String, u16)], dir: &std::path::Path) -> (Peer, Peer, Arc<Store>, Vec<pizzini_client_core::actions::Row>) {
    let store_a = Arc::new(Store::open(&dir.join("a.db"), &KEY_A).unwrap());
    store_a.load_all().unwrap();
    let mut a = make_peer_with(relays, DeviceStore::fresh().unwrap(), None, Some(store_a.clone()));
    let mut b = make_peer(relays, DeviceStore::fresh().unwrap(), None);
    pair(&mut a, &mut b).await;
    send_and_settle(&mut a, &mut b, "hello bob").await;
    send_and_settle(&mut b, &mut a, "hello alice").await;
    assert!(a.m.flush_state());
    let rows_before = a.m.rows(&b.id);
    let contact_before = a.m.contact(&b.id).unwrap();
    assert_eq!(rows_before.len(), 2);

    // ── write the backup: recovery key, set key, file ──
    let recovery = RecoveryKey::generate();
    let set_salt = random_set_salt();
    let params = MINIMUM_PARAMS;
    let set_key = SetKey::derive(&recovery, &set_salt, params).unwrap();
    let files_root = dir.join("attachments");
    std::fs::create_dir_all(&files_root).unwrap();
    let files: Arc<dyn AttachmentSource> = Arc::new(FsAttachmentSource::new(&files_root));
    let plan = store_a.export_snapshot_plan(&*files, SnapshotKind::Backup, now_ms(), None).unwrap();
    let mut writer = BackupFileWriter::new(Vec::new(), &set_key, set_salt, params, plan.total_length(), now_ms(), None).unwrap();
    let mut producer = plan.producer(files.clone());
    while let Some(chunk) = producer.next_chunk().unwrap() {
        writer.write_chunk(&chunk).unwrap();
    }
    let file = writer.finish().unwrap();
    assert!(file.starts_with(b"PIZZBKUP"));

    // The phone is lost: the first phone stops for good.
    a.client.disconnect();
    drop(a);
    drop(store_a);

    // ── a fresh phone: read with the typed key, verify, import, drop the sessions ──
    let typed = RecoveryKey::parse(&recovery.display_string().to_lowercase().replace(' ', "-")).expect("the key as a person types it");
    let mut reader = BackupFileReader::from_bytes(file.clone()).unwrap();
    reader.open_with_recovery_key(&typed).unwrap();
    let summary = snapshot::verify(&reader).unwrap();
    assert_eq!(summary.kind, SnapshotKind::Backup);
    let store_new = Arc::new(Store::open(&dir.join("new.db"), &KEY_NEW).unwrap());
    let mut sink = FsAttachmentSink::new(dir.join("new-attachments"), dir.join("staging"));
    std::fs::create_dir_all(dir.join("staging")).unwrap();
    store_new.import_snapshot(&reader, &summary, &mut sink, ApplyOptions { now_ms: now_ms() as i64, accept_new_list_key: false }).unwrap();
    store_new.invalidate_restored_sessions().unwrap();

    // The wrong key is refused at chunk 0, before anything is written.
    let mut wrong = BackupFileReader::from_bytes(file).unwrap();
    wrong.open_with_recovery_key(&RecoveryKey::generate()).unwrap();
    assert!(snapshot::verify(&wrong).is_err());

    let a2 = phone_on(relays, &store_new);
    assert_eq!(a2.id, a_identity(&contact_before, &b), "the identity came with the backup");
    let restored = a2.m.contact(&b.id).unwrap();
    assert!(!restored.session_established, "a restored session is never used");
    assert!(restored.outbound_chain.is_none(), "the chain cursor is not part of a snapshot");
    assert_eq!(a2.m.rows(&b.id), rows_before, "the conversation came back");

    (a2, b, store_new, rows_before)
}

#[tokio::test]
async fn a_backup_restores_a_working_account_and_the_refresh_makes_it_talk_again() {
    let (_r1, _r2, relays) = two_relays();
    let dir = tempfile::tempdir().unwrap();
    let (mut a2, mut b, _store_new, _rows_before) = backup_and_restore(&relays, dir.path()).await;

    // ── the refresh ──
    // B served a bundle and a chain to A a moment ago: its cooldowns (6 h per requester) would hide the refresh.
    b.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    a2.connected().await;
    let done = run_post_import_task(&a2.m, PostImportTask::Restore, Duration::from_millis(10), || true).await;
    assert!(done);
    let (aid, bid) = (a2.id.clone(), b.id.clone());
    b.wait(60, "B: session renewed by the restored peer", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, show_row: true } if *peer == aid).then_some(())).await;
    a2.wait(60, "A: session renewed", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, .. } if *peer == bid).then_some(())).await;
    // The backup holds no delivery token chain (21.1): the restored phone has nothing to send with until B serves a fresh one, which
    // B does with the bundle the first queued text asks for. So the restored phone talks first, and its ACKs work afterwards.
    // B's answer to the refresh's bundle request came with a chain sealed with the old session, which the restored phone cannot
    // read; once the refresh renewed B's session, B served a fresh chain under the new one (PROTOCOL 11.8, "Chain served during
    // a refresh"), so no second wait is needed.
    send_and_settle(&mut a2, &mut b, "good to be back").await;
    send_and_settle(&mut b, &mut a2, "welcome back").await;
    assert!(a2.m.contact(&b.id).unwrap().session_established);
}

/// The restore right after pairing (a new phone set up the same day, and what a test on two devices sees): B served A a bundle
/// and a chain moments before, so B's 6 hour cooldowns hold back its answer to the refresh. A asks again (the host does that every
/// ten minutes while a contact has no session). Once B's cooldown is over, that answer finishes the refresh on both sides, and B
/// serves a chain under the new session, so the conversation works in both directions without a second wait (PROTOCOL 11.8).
#[tokio::test]
async fn a_restore_inside_the_contacts_cooldown_finishes_once_the_cooldown_is_over() {
    let (_r1, _r2, relays) = two_relays();
    let dir = tempfile::tempdir().unwrap();
    let (mut a2, mut b, _store_new, _rows_before) = backup_and_restore(&relays, dir.path()).await;

    a2.connected().await;
    assert!(run_post_import_task(&a2.m, PostImportTask::Restore, Duration::from_millis(10), || true).await);
    // B is inside its cooldown: no bundle comes, A stays without a session and cannot send.
    let bid = b.id.clone();
    assert!(
        a2.none_within(2000, move |e| matches!(e, MessengerEvent::SessionEstablished { peer } | MessengerEvent::SessionRenewed { peer, .. } if *peer == bid))
            .await,
        "inside B's cooldown no bundle comes"
    );
    assert!(!a2.m.contact(&b.id).unwrap().session_established);
    assert!(matches!(a2.m.send_text(&b.id, "anyone there?").await, Err(MessengerError::NotEstablished)));

    // Seven hours later B's cooldown is over, and A asks again the way the host does (the same call as adding the contact).
    b.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    a2.m.add_contact(&b.id).await.unwrap();
    let (aid, bid) = (a2.id.clone(), b.id.clone());
    b.wait(60, "B: session renewed by the restored peer", move |e| matches!(e, MessengerEvent::SessionRenewed { peer, show_row: true } if *peer == aid).then_some(())).await;
    assert!(a2.m.contact(&b.id).unwrap().session_established);
    let _ = bid;

    // No second wait: B served its chain again under the new session.
    send_and_settle(&mut a2, &mut b, "good to be back").await;
    send_and_settle(&mut b, &mut a2, "welcome back").await;
}

/// The identity of the restored phone is the identity that wrote the backup: the contact B had for A still names it.
fn a_identity(_contact_of_a: &pizzini_client_core::messenger::Contact, b: &Peer) -> Vec<u8> {
    b.m.contacts()[0].identity.clone()
}

#[test]
fn restored_sessions_are_dropped_in_the_store_blob_but_the_peers_stay_known() {
    let mut a = DeviceStore::fresh().unwrap();
    let mut b = DeviceStore::fresh().unwrap();
    let (aid, bid) = (a.identity_public_bytes(), b.identity_public_bytes());
    a.register_peer(&bid);
    b.register_peer(&aid);
    let bundle = b.publish_bundle().unwrap();
    a.initiate_session(&bid, &bundle).unwrap();
    let blob = a.serialize().unwrap();
    let dropped = drop_restored_sessions(&blob, std::slice::from_ref(&bid)).unwrap();
    let mut after = DeviceStore::from_serialized(&dropped).unwrap();
    assert!(after.identity_public_bytes() == aid, "the identity stays");
    assert!(after.seal_send(&bid, &[1u8; 16], b"x").is_err(), "a dropped session cannot encrypt");
    assert!(DeviceStore::from_serialized(&blob).unwrap().seal_send(&bid, &[1u8; 16], b"x").is_ok(), "the restored one could");
}

// ---------------------------------------------------------------------------------------------------------------------
// A live transfer
// ---------------------------------------------------------------------------------------------------------------------

fn transfer_timing() -> TransferTiming {
    TransferTiming {
        handshake_timeout_new: Duration::from_secs(5),
        handshake_timeout_old: Duration::from_secs(5),
        connect_timeout: Duration::from_secs(1),
        grace_seconds: 2,
        grace_tick: Duration::from_millis(30),
        late_check_interval: Duration::from_secs(60),
        late_check_window: Duration::from_secs(120),
        late_ask_timeout: Duration::from_secs(2),
        late_window_new: Duration::from_secs(5),
        ..TransferTiming::default()
    }
}

#[tokio::test]
async fn a_live_account_moves_to_a_new_phone() {
    let (_r1, _r2, relays) = two_relays();
    let dir = tempfile::tempdir().unwrap();
    let old_path = dir.path().join("old.db");
    let store_old = Arc::new(Store::open(&old_path, &KEY_A).unwrap());
    store_old.load_all().unwrap();
    let mut a = make_peer_with(&relays, DeviceStore::fresh().unwrap(), None, Some(store_old.clone()));
    let mut b = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    pair(&mut a, &mut b).await;
    send_and_settle(&mut a, &mut b, "before the move").await;
    send_and_settle(&mut b, &mut a, "yes").await;
    assert!(a.m.flush_state());
    let rows_before = a.m.rows(&b.id);

    // The two platforms. The old phone tears its relays down when it goes offline and commits what it has.
    let log = new_log();
    let attachments = dir.path().join("old-attachments");
    std::fs::create_dir_all(&attachments).unwrap();
    let old = OldPlatform::new(store_old.clone(), attachments, log.clone());
    let a_client = a.client.clone();
    let a_m = a.m.clone();
    *old.on_offline.lock().unwrap() = Some(Box::new(move || {
        a_client.disconnect();
        assert!(a_m.flush_state(), "everything the old phone has is committed before the snapshot is read");
    }));
    let store_new = Arc::new(Store::open(&dir.path().join("new.db"), &KEY_NEW).unwrap());
    let new = NewPlatform::new(store_new.clone(), dir.path(), log.clone());
    let timing = transfer_timing();
    let old_flow = OldPhoneFlow::new(old.clone(), timing);
    let new_flow = NewPhoneFlow::new(new.clone(), timing);
    new_flow.start(SnapshotKind::Transfer, None);
    let payload = TransferQrPayload::parse(&new_flow.qr_text().unwrap()).unwrap();
    let (x, y) = memory_pair();
    old.queue(x);
    let nf = new_flow.clone();
    tokio::spawn(async move { nf.handle_connection(y as Arc<dyn Transport>).await });
    old_flow.start(payload);
    eventually(10, "the check numbers", || matches!(old_flow.phase(), OldPhase::Checking { .. }) && matches!(new_flow.phase(), NewPhase::Checking { .. })).await;
    let (OldPhase::Checking { number: n1 }, NewPhase::Checking { number: n2 }) = (old_flow.phase(), new_flow.phase()) else { unreachable!() };
    assert_eq!(n1, n2);
    new_flow.confirm_check_number();
    old_flow.confirm_check_number();

    // While the old phone is offline B writes: the message waits at the relays for the new phone.
    eventually(10, "the old phone offline", || old.offline.load(Ordering::SeqCst)).await;
    let SendOutcome::Sent { .. } = b.m.send_text(&a.id, "while you move").await.unwrap() else { panic!("queued") };

    eventually(20, "the transfer to finish", || new_flow.phase() == NewPhase::Finished && old_flow.phase() == OldPhase::Finished).await;
    assert!(old.wiped.load(Ordering::SeqCst));
    drop(a);

    // The new phone: the same identity, the same ratchet, the rows of the conversation.
    drop(store_old);
    let mut a2 = phone_on(&relays, &store_new);
    assert_eq!(a2.m.rows(&b.id), rows_before, "the conversation moved");
    assert!(a2.m.contact(&b.id).unwrap().session_established, "a transfer keeps the sessions: the old phone stopped before the snapshot");
    // The queued message reaches the new phone as soon as it is connected.
    let (receipt, _) = a2.expect_text(&b.id, "while you move").await;
    a2.m.confirm_received(receipt).await.unwrap();
    // The chain cursors were not copied: the new phone ships a fresh chain and asks for one.
    b.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    assert!(run_post_import_task(&a2.m, PostImportTask::Transfer, Duration::from_millis(10), || true).await);
    // No chain came with the snapshot, so the first text of the new phone is queued behind the chain B serves; its ACKs follow.
    send_and_settle(&mut a2, &mut b, "hello from the new phone").await;
    send_and_settle(&mut b, &mut a2, "and back").await;
}

// ---------------------------------------------------------------------------------------------------------------------
// The file Swift reads
// ---------------------------------------------------------------------------------------------------------------------

fn rust_fixtures() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rust")
}

const FIXTURE_NOW_MS: i64 = 1_700_000_100_000;

/// Import a backup file into a fresh store and dump it the way the Swift test dumps its own import.
fn import_and_dump(file: Vec<u8>, recovery: &RecoveryKey) -> serde_json::Value {
    let dir = tempfile::tempdir().unwrap();
    let mut reader = BackupFileReader::from_bytes(file).unwrap();
    reader.open_with_recovery_key(recovery).unwrap();
    let summary = snapshot::verify(&reader).unwrap();
    let store = Store::open(&dir.path().join("fixture.db"), &KEY_NEW).unwrap();
    std::fs::create_dir_all(dir.path().join("staging")).unwrap();
    let mut sink = FsAttachmentSink::new(dir.path().join("attachments"), dir.path().join("staging"));
    // The rows as the file holds them, like the Swift importer writes them: the sessions are dropped by the step after the
    // import, which the Swift test of this fixture does not run, so the plain target (no dropping in its commit) is used.
    store
        .with_db(|db| {
            let mut target = pizzini_storage::snapshot::DbSnapshotTarget::new(db);
            Ok(snapshot::apply(&reader, &summary, &mut target, &mut sink, ApplyOptions { now_ms: FIXTURE_NOW_MS, accept_new_list_key: false }))
        })
        .unwrap()
        .unwrap();
    backup_common::dump(&store)
}

/// Writes the backup file the Swift test `BackupRustFixtureTests` restores: a real conversation of a Rust messenger on a real
/// store, written with a fixed recovery key and fixed salts. Run by hand when the data or the format changes:
/// `cargo test -p pizzini-client-core --test backup_e2e -- --ignored write_rust_backup_fixture_for_swift`.
#[tokio::test]
#[ignore = "writes tests/fixtures/rust/backup.*; run on purpose"]
async fn write_rust_backup_fixture_for_swift() {
    let (_r1, _r2, relays) = two_relays();
    let dir = tempfile::tempdir().unwrap();
    let store_a = Arc::new(Store::open(&dir.path().join("a.db"), &KEY_A).unwrap());
    store_a.load_all().unwrap();
    let mut a = make_peer_with(&relays, DeviceStore::fresh().unwrap(), None, Some(store_a.clone()));
    let mut b = make_peer(&relays, DeviceStore::fresh().unwrap(), None);
    pair(&mut a, &mut b).await;
    send_and_settle(&mut a, &mut b, "written by the Rust core").await;
    send_and_settle(&mut b, &mut a, "read by the Swift app").await;
    assert!(a.m.flush_state());

    let recovery = RecoveryKey::from_bytes((1..=16).collect::<Vec<u8>>().try_into().unwrap());
    let set_salt: [u8; 32] = (32..64).collect::<Vec<u8>>().try_into().unwrap();
    let file_salt: [u8; 32] = (64..96).collect::<Vec<u8>>().try_into().unwrap();
    let set_key = SetKey::derive(&recovery, &set_salt, MINIMUM_PARAMS).unwrap();
    let files_root = dir.path().join("attachments");
    std::fs::create_dir_all(&files_root).unwrap();
    let files: Arc<dyn AttachmentSource> = Arc::new(FsAttachmentSource::new(&files_root));
    let plan = store_a.export_snapshot_plan(&*files, SnapshotKind::Backup, 1_700_000_000_000, None).unwrap();
    let mut writer = BackupFileWriter::new(Vec::new(), &set_key, set_salt, MINIMUM_PARAMS, plan.total_length(), 1_700_000_000_000, Some(file_salt)).unwrap();
    let mut producer = plan.producer(files);
    while let Some(c) = producer.next_chunk().unwrap() {
        writer.write_chunk(&c).unwrap();
    }
    let file = writer.finish().unwrap();
    let out = rust_fixtures();
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("backup.pzbk"), &file).unwrap();
    std::fs::write(out.join("backup.recovery-key.txt"), recovery.display_string() + "\n").unwrap();
    let dumped = import_and_dump(file, &recovery);
    std::fs::write(out.join("backup.expected-import.json"), serde_json::to_string_pretty(&dumped).unwrap() + "\n").unwrap();
}

#[test]
fn the_committed_rust_backup_fixture_still_restores_to_what_was_recorded() {
    let dir = rust_fixtures();
    let file = std::fs::read(dir.join("backup.pzbk")).expect("tests/fixtures/rust/backup.pzbk (write_rust_backup_fixture_for_swift)");
    let recovery = RecoveryKey::parse(&std::fs::read_to_string(dir.join("backup.recovery-key.txt")).unwrap()).unwrap();
    let expected: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("backup.expected-import.json")).unwrap()).unwrap();
    assert_eq!(import_and_dump(file, &recovery), expected);
}
