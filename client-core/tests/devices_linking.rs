//! Linking a new device over the transfer channel (stage 4): the main device's `LinkSendFlow` against a new device that receives
//! the kind 3 snapshot, both over an in memory pipe and on real SQLCipher stores. No relay: nothing here needs the network, the
//! publish of the new list happens against an offline client (the list is held in the main device's directory and the store).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use pizzini_client_core::backup::error::SnapshotError;
use pizzini_client_core::backup::snapshot::{ApplyOptions, AttachmentSource, NoAttachmentSink, NoAttachments, SnapshotKind, SnapshotPlan, SnapshotSummary};
use pizzini_client_core::backup::spool::{ChunkSource, EncryptedChunkSpool};
use pizzini_client_core::backup::transfer::session::{self, ReceiveHooks};
use pizzini_client_core::backup::transfer::{memory_pair, BoxFut, SecureChannel, TransferFailure, TransferQrPayload, TransferTiming, Transport};
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::LoopbackConnector;
use pizzini_client_core::devices::linking::{adopt_linked_store, new_device_keys, LinkPhase, LinkPlatform, LinkProvisioning, LinkSendFlow};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{Messenger, MessengerConfig, Persister, PreparedLinking, StoreSigner};
use pizzini_crypto_core::DeviceStore;
use pizzini_storage::Store;

struct NoSnap;
impl Persister for NoSnap {
    fn persist(&self, _snapshot: &[u8]) -> bool {
        true
    }
}

struct Main {
    m: Messenger,
    store: Arc<Store>,
    own: Vec<u8>,
    _dir: tempfile::TempDir,
}

async fn main_device() -> Main {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&dir.path().join("main.db"), &[7u8; 32]).unwrap());
    let dev = Arc::new(Mutex::new(DeviceStore::fresh().unwrap()));
    let (own, vk) = {
        let s = dev.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap())
    };
    let (client, events) = Client::new(ClientConfig {
        peer_id: own.clone(),
        verify_key: vk,
        device_id: 1,
        hello_version: 3,
        signer: Arc::new(StoreSigner::new(dev.clone())),
        relays: vec![RelayDescriptor::new("offline", "127.0.0.1", 9)],
        connector: Arc::new(LoopbackConnector),
        timing: common_timing(),
        event_capacity: 64,
    })
    .unwrap();
    // The client is never connected: this device is offline, which is all linking needs on the main device's side of the test.
    let cfg = MessengerConfig { tick_interval: None, ..MessengerConfig::default() };
    let (m, _rx) = Messenger::start(Arc::new(client), events, dev, Arc::new(NoSnap), cfg).unwrap();
    m.set_sink(store.clone());
    // One contact, one list: what a provisioning has to carry.
    let contact = DeviceStore::fresh().unwrap().identity_public_bytes();
    m.restore_contact(&contact).unwrap();
    m.ensure_own_device_list().await;
    assert!(m.flush_state());
    Main { m, store, own, _dir: dir }
}

fn common_timing() -> pizzini_client_core::client::Timing {
    pizzini_client_core::client::Timing {
        cover_interval: Duration::from_millis(300),
        dial_budget: Duration::from_secs(1),
        dial_retries: 0,
        dial_retry_delay: Duration::from_millis(50),
        backoff_floor: Duration::from_millis(100),
        backoff_ceiling: Duration::from_millis(400),
        send_timeout: Duration::from_secs(2),
    }
}

struct Platform {
    main: Arc<Main>,
    transport: Mutex<Option<Arc<dyn Transport>>>,
    prepared: Mutex<Option<PreparedLinking>>,
}

impl LinkPlatform for Platform {
    fn connect<'a>(&'a self, _service_name: &'a str, _timeout: Duration) -> BoxFut<'a, Result<Arc<dyn Transport>, pizzini_client_core::backup::error::TransferError>> {
        Box::pin(async move { Ok(self.transport.lock().unwrap().take().expect("one connection")) })
    }
    fn prepare(&self, name: &str, device_public: &[u8]) -> Option<PreparedLinking> {
        let p = self.main.m.prepare_linking(name, device_public)?;
        *self.prepared.lock().unwrap() = Some(p.clone());
        Some(p)
    }
    fn plan(&self, provisioning: &LinkProvisioning) -> Result<(SnapshotPlan, Arc<dyn AttachmentSource>), SnapshotError> {
        let plan = self.main.store.export_snapshot_plan(&NoAttachments, SnapshotKind::LinkedDevice, 1_800_000_000_000, Some(provisioning))?;
        Ok((plan, Arc::new(NoAttachments)))
    }
    fn complete<'a>(&'a self, prepared: &'a PreparedLinking) -> BoxFut<'a, bool> {
        Box::pin(async move { self.main.m.complete_linking(prepared).await })
    }
    fn own_identity(&self) -> Vec<u8> {
        self.main.own.clone()
    }
}

struct Apply<'a> {
    store: &'a Store,
}

impl ReceiveHooks for Apply<'_> {
    fn apply<'b>(&'b mut self, source: &'b dyn ChunkSource, summary: &'b SnapshotSummary) -> BoxFut<'b, Result<(), SnapshotError>> {
        Box::pin(async move {
            let mut sink = NoAttachmentSink;
            self.store.import_snapshot(source, summary, &mut sink, ApplyOptions { now_ms: 1_800_000_000_000, accept_new_list_key: false })?;
            Ok(())
        })
    }
}

fn timing() -> TransferTiming {
    TransferTiming { connect_timeout: Duration::from_secs(5), handshake_timeout_old: Duration::from_secs(5), ..TransferTiming::default() }
}

#[tokio::test]
async fn a_new_device_is_linked_and_the_list_is_published_after_it_confirmed() {
    let main = Arc::new(main_device().await);
    assert_eq!(main.m.devices_of(&main.own), vec![1]);
    // The new device: its own key, the QR code with it, the channel as responder.
    let (device_public, device_private) = new_device_keys();
    let (mut payload, static_private) = TransferQrPayload::make();
    payload.device_public = Some(device_public);
    let (to_new, to_main) = memory_pair();
    let new_dir = tempfile::tempdir().unwrap();
    let new_store = Arc::new(Store::open(&new_dir.path().join("new.db"), &[9u8; 32]).unwrap());
    let (ns, code, service) = (new_store.clone(), payload.code, payload.service_name.clone());
    let spool_dir = new_dir.path().to_path_buf();
    let new_task = tokio::spawn(async move {
        let channel = SecureChannel::respond(to_main, &static_private, &code, &service, None).await.expect("respond");
        let number = channel.check_number().to_string();
        let spool = EncryptedChunkSpool::new(&spool_dir).unwrap();
        // Both people confirmed the number: READY goes out first in `receive`.
        let mut hooks = Apply { store: &ns };
        session::receive(&channel, &spool, &mut hooks, Some(SnapshotKind::LinkedDevice)).await.expect("receive");
        number
    });

    let platform = Arc::new(Platform { main: main.clone(), transport: Mutex::new(Some(to_new as Arc<dyn Transport>)), prepared: Mutex::new(None) });
    let flow = LinkSendFlow::new(platform.clone(), timing());
    let handle = flow.start(payload, "Tablet".into(), None);
    // The check number appears on the main device; both people compare it (the new side's number is read after the task ends).
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let number = loop {
        if let LinkPhase::Checking { number } = flow.phase() {
            break number;
        }
        assert!(std::time::Instant::now() < deadline, "no check number: {:?}", flow.phase());
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(number.len(), 6);
    // Nothing was published and the main device is unchanged until the new device confirmed.
    assert_eq!(main.m.devices_of(&main.own), vec![1]);
    flow.confirm_check_number();
    tokio::time::timeout(Duration::from_secs(60), handle).await.expect("the flow ends").unwrap();
    assert_eq!(flow.phase(), LinkPhase::Finished);
    assert_eq!(new_task.await.unwrap(), number, "both devices showed the same number");

    // The main device published exactly the list it signed before linking.
    let prepared = platform.prepared.lock().unwrap().clone().unwrap();
    assert_eq!(main.m.device_list_wire(&main.own).unwrap(), prepared.new_list);
    assert_eq!(main.m.devices_of(&main.own), vec![1, 2]);
    assert_eq!(main.m.own_devices().len(), 2);

    // The new device holds a NEW libsignal store: device 2, the lists, no list key, no session; with its own device key put in.
    let loaded = new_store.load_all().unwrap();
    let blob = loaded.device_store.expect("the provisioned store");
    let s = adopt_linked_store(&blob, &device_private).unwrap();
    assert_eq!(s.local_device(), 2);
    assert_eq!(s.device_public_bytes(), device_public.to_vec());
    assert!(!s.holds_list_key());
    let own_list = s.peer_list(&main.own).expect("the list that names the new device");
    assert_eq!(own_list.wire, prepared.new_list);
    assert_eq!(own_list.devices.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![1, 2]);
    assert!(s.own_device_key_listed(), "the list names this device with the key it made");
    // The contact came along without a session, the rows of our devices with the new one local, nothing the main device still owes.
    assert_eq!(loaded.contacts.len(), 1);
    assert!(!loaded.contacts[0].session_established);
    assert!(loaded.outbox.is_empty());
    let rows = loaded.devices.own_devices.clone();
    assert_eq!(rows.iter().map(|r| (r.id, r.is_local)).collect::<Vec<_>>(), vec![(1, false), (2, true)]);
    assert!(loaded.devices.channels.is_empty() && loaded.devices.backlog.is_empty());
    // The directory of the main device is persisted as well, and a restart finds it again.
    assert!(main.m.flush_state());
    let again = main.store.load_all().unwrap();
    assert_eq!(again.devices.own_devices.len(), 2);
    assert!(again.devices.lists.iter().any(|(i, _, w)| *i == main.own && *w == prepared.new_list));
}

#[tokio::test]
async fn nothing_is_published_when_the_numbers_differ_or_the_user_cancels() {
    let main = Arc::new(main_device().await);
    let (device_public, _) = new_device_keys();
    let (mut payload, static_private) = TransferQrPayload::make();
    payload.device_public = Some(device_public);
    let (to_new, to_main) = memory_pair();
    let (code, service) = (payload.code, payload.service_name.clone());
    let new_task = tokio::spawn(async move {
        let channel = SecureChannel::respond(to_main, &static_private, &code, &service, None).await.expect("respond");
        // The main device's answer: an ABORT instead of a snapshot.
        channel.receive().await
    });
    let platform = Arc::new(Platform { main: main.clone(), transport: Mutex::new(Some(to_new as Arc<dyn Transport>)), prepared: Mutex::new(None) });
    let flow = LinkSendFlow::new(platform, timing());
    let handle = flow.start(payload, "Tablet".into(), None);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !matches!(flow.phase(), LinkPhase::Checking { .. }) {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    flow.reject_check_number();
    let _ = tokio::time::timeout(Duration::from_secs(20), handle).await;
    assert_eq!(flow.phase(), LinkPhase::Failed(TransferFailure::NumbersDiffer));
    let _ = new_task.await;
    assert_eq!(main.m.devices_of(&main.own), vec![1], "nothing was published");
}
