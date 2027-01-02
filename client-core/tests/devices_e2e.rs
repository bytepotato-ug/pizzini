//! Linked devices end to end (stage 4): one account with two devices, a contact with one, a real relay process.
//!
//! The account B has device 1 (B1, the primary) and device 2 (B2, linked through `prepare_linking` and `complete_linking`,
//! the same steps the iOS app takes). A is a plain contact. The tests run: the list reaching the contact, a message from A
//! reaching both devices, a message from either device of B showing on the other as a sent transcript, read sync, account
//! sync, the removal of B2 (it erases itself, A stops encrypting to it), and the half-linked timer.
//!
//! Timing sensitive: run it in a loop (the report counts runs).

mod common;

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{fast_timing, Relay};
use pizzini_client_core::actions::{RowKind, Side};
use pizzini_client_core::client::{Client, ClientConfig, LinkState};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::envelope::{AccountChange, Inner};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{Clock, Messenger, MessengerConfig, MessengerEvent, Persister, RemovedReason, SendOutcome, StoreSigner};
use pizzini_crypto_core::DeviceStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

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

struct Snap;

impl Persister for Snap {
    fn persist(&self, snapshot: &[u8]) -> bool {
        assert!(!snapshot.is_empty());
        true
    }
}

/// Every event of a peer, kept until a test takes it (a match is removed, the rest stays).
struct Events {
    log: Arc<Mutex<Vec<MessengerEvent>>>,
}

impl Events {
    fn new(name: &'static str, mut rx: mpsc::Receiver<MessengerEvent>) -> Self {
        let log = Arc::new(Mutex::new(Vec::new()));
        let l2 = log.clone();
        let verbose = std::env::var("PZ_DIAG").is_ok();
        tokio::spawn(async move {
            while let Some(e) = rx.recv().await {
                if verbose && !matches!(e, MessengerEvent::StateChanged) {
                    eprintln!("[{name}] {e:?}");
                }
                l2.lock().unwrap().push(e);
            }
        });
        Events { log }
    }

    async fn wait<T>(&self, secs: u64, what: &str, mut pick: impl FnMut(&MessengerEvent) -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            {
                let mut g = self.log.lock().unwrap();
                if let Some((i, t)) = g.iter().enumerate().find_map(|(i, e)| pick(e).map(|t| (i, t))) {
                    g.remove(i);
                    return t;
                }
            }
            if Instant::now() > deadline {
                let g = self.log.lock().unwrap();
                let diag: Vec<String> = g.iter().filter_map(|e| if let MessengerEvent::Diag(d) = e { Some(d.clone()) } else { None }).rev().take(25).collect();
                panic!("timed out waiting for {what}; last diag lines: {diag:#?}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// True when nothing `pick` accepts arrives within `ms`.
    async fn none_within(&self, ms: u64, mut pick: impl FnMut(&MessengerEvent) -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_millis(ms);
        loop {
            if self.log.lock().unwrap().iter().any(&mut pick) {
                return false;
            }
            if Instant::now() > deadline {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

struct Peer {
    name: &'static str,
    m: Messenger,
    ev: Events,
    store: Arc<Mutex<DeviceStore>>,
    client: Arc<Client>,
    clock: Arc<AtomicU64>,
    id: Vec<u8>,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn make_peer(name: &'static str, relays: &[(String, u16)], store: DeviceStore, tick: Option<Duration>) -> Peer {
    make_peer_dialing(name, relays, relays, store, tick)
}

/// A peer that knows the relays as `relays` and reaches them on the ports of `dial`.
fn make_peer_dialing(name: &'static str, relays: &[(String, u16)], dial: &[(String, u16)], store: DeviceStore, tick: Option<Duration>) -> Peer {
    let store = Arc::new(Mutex::new(store));
    let (id, vk, device) = {
        let s = store.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap(), s.local_device())
    };
    let map: HashMap<String, u16> = dial.iter().cloned().collect();
    let (client, events) = Client::new(ClientConfig {
        peer_id: id.clone(),
        verify_key: vk,
        device_id: device,
        hello_version: if device == 1 { 3 } else { 4 },
        signer: Arc::new(StoreSigner::new(store.clone())),
        relays: relays.iter().map(|(h, p)| RelayDescriptor::new(h, h, *p)).collect(),
        connector: Arc::new(MapConnector(map)),
        timing: fast_timing(),
        event_capacity: 64,
    })
    .expect("client config");
    let client = Arc::new(client);
    client.connect();
    let clock = Arc::new(AtomicU64::new(now_secs()));
    let c2 = clock.clone();
    let clk: Clock = Arc::new(move || c2.load(Ordering::SeqCst) as f64);
    let cfg = MessengerConfig { clock: clk, tick_interval: tick, decoy_delay: (Duration::from_millis(50), Duration::from_millis(80)), ..MessengerConfig::default() };
    let (m, rx) = Messenger::start(client.clone(), events, store.clone(), Arc::new(Snap), cfg).expect("messenger");
    Peer { name, m, ev: Events::new(name, rx), store, client, clock, id }
}

impl Peer {
    async fn connected(&self) {
        let t = Instant::now() + Duration::from_secs(20);
        while self.client.connected_links().len() < self.client.links().len() {
            assert!(Instant::now() < t, "{}: relays did not connect", self.name);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // A STATUS answer proves each relay registered the route (see common/mod.rs).
        let n = self.client.links().len();
        for link in self.client.links() {
            link.request_status().await;
        }
        let mut answered = std::collections::HashSet::new();
        while answered.len() < n {
            let relay = self
                .ev
                .wait(20, "relay status", |e| match e {
                    MessengerEvent::RelayStatus { relay, .. } => Some(relay.clone()),
                    _ => None,
                })
                .await;
            answered.insert(relay);
        }
    }

    async fn expect_text(&self, from: &[u8], text: &str) -> (u64, [u8; 16]) {
        let from = from.to_vec();
        let text = text.to_string();
        self.ev
            .wait(30, &format!("{}: a text message {text:?}", self.name), move |e| match e {
                MessengerEvent::Received { receipt, from: f, message_id, inner: Inner::Chat { text: t, .. }, needs_ack: true, .. } if *f == from && *t == text => {
                    Some((*receipt, *message_id))
                }
                _ => None,
            })
            .await
    }
}

fn text_rows(m: &Messenger, scope: &[u8], side: Side) -> Vec<String> {
    m.rows(scope).into_iter().filter(|r| r.side == side && r.kind == RowKind::Text).map(|r| r.text).collect()
}

async fn eventually(secs: u64, what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// A and B1 added each other, sessions and chains are in place.
async fn pair(a: &Peer, b: &Peer) {
    a.connected().await;
    b.connected().await;
    // Both publish their first list before anything else: the list rides inside the padding of the first envelopes, which is
    // what tells the other side that device keys are understood.
    a.m.ensure_own_device_list().await;
    b.m.ensure_own_device_list().await;
    b.m.add_contact(&a.id).await.unwrap();
    a.m.add_contact(&b.id).await.unwrap();
    let (aid, bid) = (a.id.clone(), b.id.clone());
    a.ev.wait(60, "A: chain from B", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == bid).then_some(())).await;
    b.ev.wait(60, "B: chain from A", |e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == aid).then_some(())).await;
    assert!(a.m.contact(&b.id).unwrap().session_established);
    assert!(b.m.contact(&a.id).unwrap().session_established);
    // A short message carries the sender's one device list inside its padding (an envelope under 36 bytes of plaintext has
    // room for it): that is how a contact learns that device keys are understood (`peer_understands_device_keys`).
    for (from, to, text) in [(a, b, "hi"), (b, a, "hi back")] {
        from.m.send_text(&to.id, text).await.unwrap();
        let (r, _) = to.expect_text(&from.id, text).await;
        to.m.confirm_received(r).await.unwrap();
    }
    eventually(30, "both sides hold the other's list", || a.m.device_list_wire(&b.id).is_some() && b.m.device_list_wire(&a.id).is_some()).await;
}

/// What the app does: the new device makes its own key, the main device prepares and, after the import, completes.
async fn link_second_device(b1: &Peer, relays: &[(String, u16)], contacts: &[&Peer]) -> Peer {
    let (dev_pub, dev_priv) = {
        let tmp = DeviceStore::fresh().unwrap();
        (tmp.device_public_bytes(), tmp.device_private_bytes())
    };
    let prep = b1.m.prepare_linking("Tablet", &dev_pub).expect("prepare linking");
    assert_eq!(prep.new_device_id, 2);
    let mut store2 = DeviceStore::from_serialized(&prep.device_store_blob).unwrap();
    assert_eq!(store2.local_device(), 2);
    store2.set_device_private(&dev_priv).unwrap();
    let b2 = make_peer("B2", relays, store2, Some(Duration::from_millis(700)));
    for c in contacts {
        let kept = pizzini_client_core::messenger::Contact {
            identity: c.id.clone(),
            blocked: false,
            session_established: false,
            outbound_chain: None,
            peer_verify_key: None,
            last_bundle_served_at: None,
            last_chain_served_at: None,
            ttl_seconds: 86_400,
            display_name: String::new(),
            read_receipts: Default::default(),
        };
        b2.m.import_contact(kept).unwrap();
    }
    b2.m.adopt_imported_lists(prep.own_devices.clone()).await;
    b2.m.begin_link_pending();
    b2.connected().await;
    assert!(b1.m.complete_linking(&prep).await, "the list naming the new device is published");
    b2
}

fn one_relay() -> (Relay, Vec<(String, u16)>) {
    let r = Relay::start();
    let list = vec![("relay-a.test".to_string(), r.port)];
    (r, list)
}

/// A TCP forwarder in front of a relay. After `hold_open_connections`, what the connections open at that moment send reaches
/// the relay late, while connections opened afterwards are forwarded at once: a relay that reads a new connection before it has
/// read what the old one still carried, as a busy relay or a slow network path does.
struct SlowOldPath {
    port: u16,
    opened: Arc<AtomicU64>,
    held_below: Arc<AtomicU64>,
}

impl SlowOldPath {
    async fn start(relay_port: u16) -> Self {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let opened = Arc::new(AtomicU64::new(0));
        let held_below = Arc::new(AtomicU64::new(0));
        let (count, held) = (opened.clone(), held_below.clone());
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let n = count.fetch_add(1, Ordering::SeqCst);
                let relay = tokio::net::TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
                client.set_nodelay(true).unwrap();
                relay.set_nodelay(true).unwrap();
                let (mut from_client, mut to_client) = client.into_split();
                let (mut from_relay, mut to_relay) = relay.into_split();
                tokio::spawn(async move { tokio::io::copy(&mut from_relay, &mut to_client).await });
                let held = held.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    while let Ok(len @ 1..) = from_client.read(&mut buf).await {
                        if n < held.load(Ordering::SeqCst) {
                            tokio::time::sleep(Duration::from_millis(1500)).await;
                        }
                        if to_relay.write_all(&buf[..len]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Self { port, opened, held_below }
    }

    fn hold_open_connections(&self) {
        self.held_below.store(self.opened.load(Ordering::SeqCst), Ordering::SeqCst);
    }
}

/// The main device tells the removed device first and reconnects afterwards; the new connection makes the relay cut the removed
/// device off for good, so it must not overtake the notice.
#[tokio::test]
async fn the_removal_notice_is_not_overtaken_by_the_reconnect_that_cuts_the_device_off() {
    let (r, relays) = one_relay();
    let path = SlowOldPath::start(r.port).await;
    let main_path = vec![(relays[0].0.clone(), path.port)];
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b1 = make_peer_dialing("B1", &relays, &main_path, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    pair(&a, &b1).await;
    let b2 = link_second_device(&b1, &relays, &[&a]).await;
    eventually(60, "B2 confirms the link", || b2.m.link_pending_since().is_none()).await;
    eventually(60, "B1 has a channel to B2", || b1.m.siblings() == vec![2] && b1.client.connected_links().len() == 1).await;
    // Let the linking traffic settle, so that only the removal travels over the held connection.
    tokio::time::sleep(Duration::from_secs(2)).await;

    path.hold_open_connections();
    assert!(b1.m.remove_linked_device(2).await);
    b2.ev.wait(20, "the removed device learns it", |e| matches!(e, MessengerEvent::DeviceRemovedSelf { .. }).then_some(())).await;
    assert!(b2.m.is_removed_from_account());
}

#[tokio::test]
async fn two_devices_fan_out_transcripts_sync_and_removal() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b1 = make_peer("B1", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    pair(&a, &b1).await;

    let b2 = link_second_device(&b1, &relays, &[&a]).await;
    assert_eq!(b1.m.devices_of(&b1.id), vec![1, 2]);
    assert_eq!(b1.m.siblings(), vec![2]);
    assert_eq!(b2.m.siblings(), vec![1]);

    // The list reaches A, and A and B2 build a channel in both directions.
    eventually(60, "A learns B's list", || a.m.devices_of(&b1.id) == vec![1, 2]).await;
    let bid = b1.id.clone();
    a.ev.wait(60, "A: channel to B2", |e| matches!(e, MessengerEvent::DeviceChannelReady { peer, device: 2 } if *peer == bid).then_some(())).await;
    // B2 confirmed by device 1: the half linked timer is off.
    eventually(60, "B2 confirms the link", || b2.m.link_pending_since().is_none()).await;

    // 1. A writes: both devices of B receive it, each acknowledges.
    let out = a.m.send_text(&b1.id, "hello both").await.unwrap();
    let id = match out {
        SendOutcome::Sent { message_id, .. } => message_id,
        SendOutcome::Queued => panic!("a chain exists"),
    };
    let (r1, id1) = b1.expect_text(&a.id, "hello both").await;
    let (r2, id2) = b2.expect_text(&a.id, "hello both").await;
    assert_eq!((id1, id2), (id, id), "every device receives the message under the sender's id");
    b1.m.confirm_received(r1).await.unwrap();
    b2.m.confirm_received(r2).await.unwrap();
    let bid = b1.id.clone();
    a.ev.wait(30, "ACK", move |e| matches!(e, MessengerEvent::Delivered { peer, message_id } if *peer == bid && *message_id == id).then_some(())).await;

    // 2. B1 writes: A receives it, B2 shows it as a message this account sent.
    b1.m.send_text(&a.id, "from b1").await.unwrap();
    let (ra, _) = a.expect_text(&b1.id, "from b1").await;
    a.m.confirm_received(ra).await.unwrap();
    eventually(30, "B2 shows B1's message", || text_rows(&b2.m, &a.id, Side::Me).contains(&"from b1".to_string())).await;

    // 3. B2 writes: A receives it from B (the ACK goes back to B2), B1 shows the transcript.
    b2.m.send_text(&a.id, "from b2").await.unwrap();
    let (ra, mid) = a.expect_text(&b1.id, "from b2").await;
    a.m.confirm_received(ra).await.unwrap();
    let aid = a.id.clone();
    b2.ev.wait(30, "B2: ACK from A", move |e| matches!(e, MessengerEvent::Delivered { peer, message_id } if *peer == aid && *message_id == mid).then_some(())).await;
    eventually(30, "B1 shows B2's message", || text_rows(&b1.m, &a.id, Side::Me).contains(&"from b2".to_string())).await;

    // 4. Read sync: B1 reads the chat with A, B2 moves its mark.
    b1.m.mark_read(&a.id).await;
    let aid = a.id.clone();
    b2.ev.wait(30, "B2: read sync", move |e| matches!(e, MessengerEvent::ReadSynced { scope, .. } if *scope == aid).then_some(())).await;
    assert!(b2.m.last_seen(&a.id).is_some());

    // 5. Account sync: a block on B1 reaches B2, an older stamp does not undo it.
    b1.m.send_account_sync(AccountChange::BlockChanged { identity: a.id.clone(), blocked: true }).await;
    b2.ev.wait(30, "B2: account sync", |e| matches!(e, MessengerEvent::AccountSynced { change: AccountChange::BlockChanged { blocked: true, .. } }).then_some(())).await;
    assert!(b2.m.contact(&a.id).unwrap().blocked);
    b1.clock.fetch_sub(3600, Ordering::SeqCst);
    b1.m.send_account_sync(AccountChange::BlockChanged { identity: a.id.clone(), blocked: false }).await;
    assert!(b2.ev.none_within(1500, |e| matches!(e, MessengerEvent::AccountSynced { .. })).await, "an older stamp is not applied");
    assert!(b2.m.contact(&a.id).unwrap().blocked);
    // The test clock counts whole seconds: one more, or the stamp equals the first block's and counts as the same change.
    b1.clock.fetch_add(3601, Ordering::SeqCst);
    b1.m.send_account_sync(AccountChange::BlockChanged { identity: a.id.clone(), blocked: false }).await;
    b2.ev.wait(30, "B2: unblock", |e| matches!(e, MessengerEvent::AccountSynced { change: AccountChange::BlockChanged { blocked: false, .. } }).then_some(())).await;

    // 5b. A file: B1 sends it to A, A completes it, B2 shows it as a file this account sent (one transcript per chunk).
    let body = b"hello from a linked account".to_vec();
    b1.m.send_file(&a.id, "note.txt", Some("text/plain"), &body, None).await.unwrap();
    let bid = b1.id.clone();
    let got = a.ev.wait(30, "A: the file", move |e| match e {
        MessengerEvent::AttachmentComplete { scope, completion, .. } if *scope == bid => Some(completion.data.clone()),
        _ => None,
    })
    .await;
    assert_eq!(got, body);
    let aid = a.id.clone();
    let sib = b2.ev.wait(30, "B2: the file transcript", move |e| match e {
        MessengerEvent::AttachmentComplete { scope, from, completion, .. } if *scope == aid => Some((from.clone(), completion.data.clone())),
        _ => None,
    })
    .await;
    assert_eq!(sib.1, body);
    assert_eq!(sib.0, b1.id, "shown as sent by this account");
    assert!(b2.m.rows(&a.id).iter().any(|r| r.side == Side::Me && r.kind == RowKind::Attachment));

    // 6. Removal: B1 removes B2. B2 erases itself, A stops encrypting to it.
    assert!(b1.m.remove_linked_device(2).await);
    let reason = b2.ev.wait(30, "B2: removed", |e| match e {
        MessengerEvent::DeviceRemovedSelf { reason } => Some(*reason),
        _ => None,
    })
    .await;
    assert_eq!(reason, RemovedReason::ListNoLongerNamesDevice);
    assert!(b2.m.is_removed_from_account());
    eventually(60, "A learns the removal", || a.m.devices_of(&b1.id) == vec![1]).await;
    let (before, _) = (text_rows(&b2.m, &a.id, Side::Peer).len(), ());
    a.m.send_text(&b1.id, "only b1 now").await.unwrap();
    let (r, _) = b1.expect_text(&a.id, "only b1 now").await;
    b1.m.confirm_received(r).await.unwrap();
    assert!(b2.ev.none_within(1500, |e| matches!(e, MessengerEvent::Received { inner: Inner::Chat { text, .. }, .. } if text == "only b1 now")).await, "the removed device gets nothing");
    assert_eq!(text_rows(&b2.m, &a.id, Side::Peer).len(), before);
    assert_eq!(b1.m.devices_of(&b1.id), vec![1]);
    assert_eq!(b1.m.own_devices().len(), 1);
}

#[tokio::test]
async fn a_linked_device_that_never_hears_from_device_one_erases_itself() {
    let (_r, relays) = one_relay();
    let b1 = make_peer("B1", &relays, DeviceStore::fresh().unwrap(), None);
    b1.connected().await;
    b1.m.ensure_own_device_list().await;
    let (dev_pub, dev_priv) = {
        let tmp = DeviceStore::fresh().unwrap();
        (tmp.device_public_bytes(), tmp.device_private_bytes())
    };
    let prep = b1.m.prepare_linking("Tablet", &dev_pub).unwrap();
    let mut store2 = DeviceStore::from_serialized(&prep.device_store_blob).unwrap();
    store2.set_device_private(&dev_priv).unwrap();
    // Imported, but the main device never publishes: nothing is heard.
    let b2 = make_peer("B2", &relays, store2, None);
    b2.m.begin_link_pending();
    b2.m.tick().await;
    assert!(!b2.m.is_removed_from_account(), "the 15 minutes have not passed");
    b2.clock.fetch_add(15 * 60 + 1, Ordering::SeqCst);
    b2.m.tick().await;
    let reason = b2.ev.wait(5, "B2: erase", |e| match e {
        MessengerEvent::DeviceRemovedSelf { reason } => Some(*reason),
        _ => None,
    })
    .await;
    assert_eq!(reason, RemovedReason::LinkNeverConfirmed);
    let _: BTreeSet<u8> = BTreeSet::new();
}

#[tokio::test]
async fn a_restored_primary_is_accepted_by_its_contacts() {
    // B1 is restored on a new phone: the backup has the list key and the sessions are dropped, but the device key is new. The
    // contact pinned the old list; the restored primary publishes its new key into a newer list under the same list key and
    // attaches it to its first envelopes, which is how the contact accepts the new key without a second channel.
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b1 = make_peer("B1", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    pair(&a, &b1).await;
    let old_device_key = b1.store.lock().unwrap().device_public_bytes();
    let backup = b1.store.lock().unwrap().serialize_export().unwrap();
    let backup = pizzini_client_core::backup::restore::drop_restored_sessions(&backup, std::slice::from_ref(&a.id)).unwrap();
    b1.client.disconnect();
    let restored = DeviceStore::from_serialized(&backup).unwrap();
    assert!(restored.holds_list_key(), "the backup carries the list key");
    assert_ne!(restored.device_public_bytes(), old_device_key, "a restored device has a new device key");
    let b1r = make_peer("B1r", &relays, restored, Some(Duration::from_millis(700)));
    let kept = pizzini_client_core::messenger::Contact {
        identity: a.id.clone(),
        blocked: false,
        session_established: false,
        outbound_chain: None,
        peer_verify_key: None,
        last_bundle_served_at: None,
        last_chain_served_at: None,
        ttl_seconds: 86_400,
        display_name: String::new(),
        read_receipts: Default::default(),
    };
    b1r.m.import_contact(kept).unwrap();
    // A's 6 hour cooldown for bundle requests of that requester (PROTOCOL 7.6) would hide the refresh. Its stamp is taken
    // from A's own clock, and any request of the restored device that reaches A before the clock moved is dropped by it (the
    // restored device can send several after it connects: the refresh, and the reverse request after it served A's bundle).
    // Whether one of them beats the clock jump depends on scheduling and was seen once on a loaded CI runner, so the jump comes
    // before the restored device connects, not after.
    a.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    b1r.connected().await;
    b1r.m.after_import(pizzini_client_core::devices::restore::ImportKind::Backup).await;
    // The restored list names the new key (counter above what the contacts hold).
    assert!(b1r.m.device_list_wire(&b1r.id).is_some());
    let bid = b1.id.clone();
    // `after_import` may already have started the refresh for a restore (proactive refresh); either way it runs. If the single
    // request is lost anyway (relay hiccup), the refresh stays pending for 5 minutes (refresh.rs BUNDLE_WAIT_LIMIT) and is then
    // started again: that is what the app does, so the test does the same instead of waiting 60 s on a request that is gone.
    let mut accepted = false;
    for _attempt in 0..3 {
        let start = b1r.m.start_session_refresh(&a.id, true).await;
        // A frame of A that was still on its way when B1 went offline reaches the restored device, which has no session for it
        // and starts the refresh on its own (ratchet failure). The explicit start then finds it pending or already counted
        // against the minimum interval. The refresh runs in each of these cases, and the loop below waits for its result.
        assert!(
            matches!(
                start,
                pizzini_client_core::refresh::Start::Started
                    | pizzini_client_core::refresh::Start::AlreadyPending
                    | pizzini_client_core::refresh::Start::RateLimited(pizzini_client_core::refresh::Decision::TooSoon)
            ),
            "{start:?}"
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline && !accepted {
            {
                let mut g = a.ev.log.lock().unwrap();
                if let Some(i) = g.iter().position(|e| matches!(e, MessengerEvent::SessionRenewed { peer, show_row: true } if *peer == bid)) {
                    g.remove(i);
                    accepted = true;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if accepted {
            break;
        }
        b1r.clock.fetch_add(301, Ordering::SeqCst);
        a.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    }
    if !accepted {
        let g = a.ev.log.lock().unwrap();
        let diag: Vec<String> = g.iter().filter_map(|e| if let MessengerEvent::Diag(d) = e { Some(d.clone()) } else { None }).rev().take(25).collect();
        panic!("A: the restored primary is not accepted after 3 attempts; last diag lines: {diag:#?}");
    }
    let counter_at_a = a.m.device_list_wire(&b1.id).map(|w| pizzini_device_list::decode_signed(&w, 5).unwrap().body.counter);
    assert!(counter_at_a.is_some());
    // The chain A served during the refresh was sealed with the old session, which the restored device cannot read (PROTOCOL 11.8,
    // "Chain served during a refresh"): the next bundle request, 6 hours later, brings a readable one. The text waits for it
    // (`Queued`); if A already served a readable chain after the refresh (it depends on which of the restored device's requests
    // A saw first) the text goes out at once (`Sent`). Either way it must arrive.
    a.clock.fetch_add(7 * 3600, Ordering::SeqCst);
    let outcome = b1r.m.send_text(&a.id, "welcome back").await.unwrap();
    assert!(matches!(outcome, SendOutcome::Queued | SendOutcome::Sent { .. }), "{outcome:?}");
    let (r, _) = a.expect_text(&b1.id, "welcome back").await;
    a.m.confirm_received(r).await.unwrap();
    // And the other way round.
    a.m.send_text(&b1.id, "after the restore").await.unwrap();
    let (r, _) = b1r.expect_text(&a.id, "after the restore").await;
    b1r.m.confirm_received(r).await.unwrap();
}

/// Link another device to `b1` the way the app does, without contacts; `expect_id` is the id the main device must hand out.
async fn link_device(b1: &Peer, relays: &[(String, u16)], name: &'static str, expect_id: u8) -> Peer {
    let (dev_pub, dev_priv) = {
        let tmp = DeviceStore::fresh().unwrap();
        (tmp.device_public_bytes(), tmp.device_private_bytes())
    };
    let prep = b1.m.prepare_linking(name, &dev_pub).expect("prepare linking");
    assert_eq!(prep.new_device_id, expect_id);
    let mut store = DeviceStore::from_serialized(&prep.device_store_blob).unwrap();
    store.set_device_private(&dev_priv).unwrap();
    let dev = make_peer(name, relays, store, Some(Duration::from_millis(700)));
    dev.m.adopt_imported_lists(prep.own_devices.clone()).await;
    dev.m.begin_link_pending();
    dev.connected().await;
    assert!(b1.m.complete_linking(&prep).await, "the list naming the new device is published");
    dev
}

/// Keeps the newest device state a messenger committed (what a storage layer would hold across a restart).
#[derive(Default)]
struct DeviceSink(Mutex<Option<pizzini_client_core::devices::directory::DeviceStateView>>);

impl pizzini_client_core::state::StateSink for DeviceSink {
    fn commit(&self, _snapshot: Option<&[u8]>, view: &pizzini_client_core::state::StateView) -> bool {
        let mut g = self.0.lock().unwrap();
        // A view without a devices part means "nothing to write" for a trivial account: that is a change too.
        if view.devices.is_some() || g.is_some() {
            *g = Some(view.devices.clone().unwrap_or_default());
        }
        true
    }
}

/// B1 with the devices 2 and 3 linked and both heard from. Returns B1, B2, B3 and the backup of B1's store taken while it
/// still lists both.
async fn account_with_two_linked_devices(relays: &[(String, u16)]) -> (Peer, Peer, Peer, Vec<u8>) {
    let b1 = make_peer("B1", relays, DeviceStore::fresh().unwrap(), None);
    b1.connected().await;
    b1.m.ensure_own_device_list().await;
    let b2 = link_device(&b1, relays, "B2", 2).await;
    eventually(60, "B2 confirms the link", || b2.m.link_pending_since().is_none()).await;
    let b3 = link_device(&b1, relays, "B3", 3).await;
    eventually(60, "B3 confirms the link", || b3.m.link_pending_since().is_none()).await;
    assert_eq!(b1.m.devices_of(&b1.id), vec![1, 2, 3]);
    assert!(b1.m.restore_report().is_none(), "no restore, no notice: the list of a main device that was not restored is never filtered");
    let backup = b1.store.lock().unwrap().serialize_export().unwrap();
    (b1, b2, b3, backup)
}

/// The restored primary on a new phone: the backup's store (with a new device key, which is why the relay does not let it in
/// before it has published a list naming the new key), the restore wait started.
async fn restore_primary(relays: &[(String, u16)], backup: &[u8], sink: &Arc<DeviceSink>) -> Peer {
    let restored = DeviceStore::from_serialized(backup).unwrap();
    let b1r = make_peer("B1r", relays, restored, None);
    b1r.m.set_sink(sink.clone());
    b1r.m.rebuild_lists_from_store();
    b1r.m.after_import(pizzini_client_core::devices::restore::ImportKind::Backup).await;
    b1r
}

#[tokio::test]
async fn a_restored_primary_without_a_living_sibling_drops_the_devices_it_cannot_prove() {
    // The backup was taken while B2 and B3 were linked, B3 was removed afterwards, and no sibling answers: the list the backup
    // holds still names B3, and the restored primary must not sign it back into the account.
    let (_r, relays) = one_relay();
    let (b1, b2, b3, backup) = account_with_two_linked_devices(&relays).await;
    assert!(b1.m.remove_linked_device(3).await);
    b1.client.disconnect();
    b2.client.disconnect();
    b3.client.disconnect();
    let sink = Arc::new(DeviceSink::default());
    let b1r = restore_primary(&relays, &backup, &sink).await;
    assert_eq!(b1r.m.devices_of(&b1r.id), vec![1, 2, 3], "inside the wait nothing is published, the backup's list still stands");
    assert!(b1r.m.restore_report().is_none());
    b1r.clock.fetch_add(301, Ordering::SeqCst);
    b1r.m.ensure_own_device_list().await;
    assert_eq!(b1r.m.devices_of(&b1r.id), vec![1], "only device 1 is named: nothing proved the others alive");
    let report = b1r.m.restore_report().expect("the user is told what was dropped");
    assert!(report.kept.is_empty());
    assert_eq!(report.dropped, vec![2, 3]);
    // The ids stay burnt: the next device gets 4.
    let (next_pub, _) = {
        let tmp = DeviceStore::fresh().unwrap();
        (tmp.device_public_bytes(), tmp.device_private_bytes())
    };
    assert_eq!(b1r.m.prepare_linking("Phone", &next_pub).unwrap().new_device_id, 4);
    // The notice is kept with the state until the user closes it.
    assert!(sink.0.lock().unwrap().as_ref().is_some_and(|v| v.restore_report.is_some()));
    b1r.m.dismiss_restore_report();
    assert!(b1r.m.restore_report().is_none());
    assert!(sink.0.lock().unwrap().as_ref().is_none_or(|v| v.restore_report.is_none()));
}

#[tokio::test]
async fn a_sign_of_life_in_the_wait_is_kept_across_a_restart_and_keeps_the_device() {
    // B2 shows itself while the main device waits for the newest list; the state is saved, the app restarts from the backup's
    // store, and the list that is published after the wait still names B2 but not B3 (removed after the backup, silent).
    let (_r, relays) = one_relay();
    let (b1, b2, b3, backup) = account_with_two_linked_devices(&relays).await;
    assert!(b1.m.remove_linked_device(3).await);
    b3.client.disconnect();
    // The removal made B1 dial its relays again; its sign of life can only come in once it is back.
    tokio::time::sleep(Duration::from_millis(500)).await;
    b1.connected().await;
    eventually(30, "B2 learns the removal", || b2.m.siblings() == vec![1]).await;
    let sink = Arc::new(DeviceSink::default());
    b1.m.set_sink(sink.clone());
    // Stand in for the wait of a restored primary on a main device that is online. The relay does not let a restored primary
    // (new device key, list at the relay names the old one) in before it has published, so no sibling can reach it inside the
    // wait on a real restore: this test covers the bookkeeping, not the route.
    let wait = b1.clock.load(Ordering::SeqCst) as f64;
    b1.m.set_primary_restore_wait(Some(wait));
    b2.m.send_account_sync(AccountChange::BlockChanged { identity: vec![5; 33], blocked: true }).await;
    eventually(30, "the sign of life of B2 is saved", || sink.0.lock().unwrap().as_ref().is_some_and(|v| v.primary_restore_proven == vec![2])).await;
    let mut saved = sink.0.lock().unwrap().clone().unwrap();
    assert_eq!(saved.primary_restore_wait, Some(wait));
    // A device that is not in the list, or a sign that comes when no restore waits, proves nothing: B3 is gone, and after the
    // wait ends nothing is gathered.
    assert!(!saved.primary_restore_proven.contains(&3));
    // The restart: the backup's list, the saved wait and proof.
    b1.client.disconnect();
    b2.client.disconnect();
    saved.lists.clear();
    saved.own_devices.clear();
    let b1r = make_peer("B1r", &relays, DeviceStore::from_serialized(&backup).unwrap(), None);
    b1r.m.rebuild_lists_from_store();
    b1r.m.import_device_state(saved);
    assert_eq!(b1r.m.devices_of(&b1r.id), vec![1, 2, 3]);
    b1r.clock.store(wait as u64 + 301, Ordering::SeqCst);
    b1r.m.ensure_own_device_list().await;
    assert_eq!(b1r.m.devices_of(&b1r.id), vec![1, 2], "B2 proved itself before the restart, B3 did not");
    let report = b1r.m.restore_report().expect("report");
    assert_eq!((report.kept, report.dropped), (vec![2], vec![3]));
}

#[tokio::test]
async fn the_main_device_removes_a_linked_device_that_never_answered() {
    // The new device is provisioned and published but never starts: after 20 minutes the main device takes it out of the list
    // again (it has erased itself by then), and its id is never handed out again.
    let (_r, relays) = one_relay();
    let b1 = make_peer("B1", &relays, DeviceStore::fresh().unwrap(), None);
    b1.connected().await;
    b1.m.ensure_own_device_list().await;
    let (dev_pub, _priv) = {
        let tmp = DeviceStore::fresh().unwrap();
        (tmp.device_public_bytes(), tmp.device_private_bytes())
    };
    let prep = b1.m.prepare_linking("Tablet", &dev_pub).unwrap();
    assert!(b1.m.complete_linking(&prep).await);
    assert_eq!(b1.m.devices_of(&b1.id), vec![1, 2]);
    // A minute later the main device repeats the list and the channel set-up; nothing is removed yet.
    b1.clock.fetch_add(61, Ordering::SeqCst);
    b1.m.tick().await;
    assert_eq!(b1.m.devices_of(&b1.id), vec![1, 2]);
    b1.clock.fetch_add(20 * 60, Ordering::SeqCst);
    b1.m.tick().await;
    assert_eq!(b1.m.devices_of(&b1.id), vec![1], "the device that never answered is removed");
    // The id 2 is burnt: the next device gets 3.
    let (next_pub, _) = {
        let tmp = DeviceStore::fresh().unwrap();
        (tmp.device_public_bytes(), tmp.device_private_bytes())
    };
    let again = b1.m.prepare_linking("Phone", &next_pub).unwrap();
    assert_eq!(again.new_device_id, 3);
}

#[tokio::test]
async fn removing_a_device_revokes_the_chains_issued_to_it_on_both_sides() {
    use pizzini_client_core::issued::{ChainState, IssuedChain};

    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b1 = make_peer("B1", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    pair(&a, &b1).await;
    let b2 = link_second_device(&b1, &relays, &[&a]).await;
    eventually(60, "A learns B's list", || a.m.devices_of(&b1.id) == vec![1, 2]).await;
    drop(b2);
    // Learning about the second device makes A and B1 dial their relay again with protocol 4 (`reconnect_if_protocol_changed`).
    // A frame the relay is just writing to a connection being closed is gone (PROTOCOL 9.4). This test is about the revoked
    // chains, so the removal goes out on settled links.
    eventually(60, "both links run protocol 4", || {
        [&a, &b1].iter().all(|p| p.client.links().iter().all(|l| l.state() == LinkState::Connected && l.wire_version().is_some_and(|v| v >= 4)))
    })
    .await;

    // A chain for each device of B at A, and for each sibling device at B1 (device 1 itself never gets one of its own).
    let row = |n: u8, who: &[u8], device: u8| IssuedChain::new([n; 16], who.to_vec(), device, [n; 32], 16384, 1, 0);
    a.m.import_issued(vec![row(1, &b1.id, 1), row(2, &b1.id, 2)]);
    b1.m.import_issued(vec![row(3, &b1.id, 2), row(4, &a.id, 1)]);
    let state = |m: &Messenger, n: u8| m.issued_chains().into_iter().find(|r| r.base_chain_id == [n; 16]).unwrap().state;

    assert!(b1.m.remove_linked_device(2).await);
    assert_eq!(state(&b1.m, 3), ChainState::Revoked, "the chain issued to the removed sibling is withdrawn");
    assert_eq!(state(&b1.m, 4), ChainState::Active, "a contact's chain is not touched by a device removal");
    eventually(60, "A learns the removal", || a.m.devices_of(&b1.id) == vec![1]).await;
    assert_eq!(state(&a.m, 2), ChainState::Revoked, "the chain issued to the contact's removed device is withdrawn");
    assert_eq!(state(&a.m, 1), ChainState::Active, "the contact's other device keeps its chain");
}

/// Which chains A holds for B after each commit: `(device 1, device 2)`.
#[derive(Default)]
struct ChainHistory(Mutex<Vec<(Option<[u8; 16]>, Option<[u8; 16]>)>>);

struct ChainSink {
    peer: Vec<u8>,
    history: Arc<ChainHistory>,
}

impl pizzini_client_core::state::StateSink for ChainSink {
    fn commit(&self, _snapshot: Option<&[u8]>, view: &pizzini_client_core::state::StateView) -> bool {
        // A view names only what changed: what it leaves out is as it was.
        let mut history = self.history.0.lock().unwrap();
        let (mut one, mut two) = history.last().copied().unwrap_or_default();
        if let Some(c) = view.contacts.iter().find(|c| c.identity == self.peer) {
            one = c.outbound_chain.as_ref().map(|c| c.chain_id);
        }
        if let Some(d) = &view.devices {
            two = d.channels.iter().find(|(i, d, _)| *i == self.peer && *d == 2).and_then(|(_, _, c)| c.outbound_chain.as_ref()).map(|c| c.chain_id);
        }
        history.push((one, two));
        true
    }
}

/// An inner envelope of `from` to `to`, on the SEND pipe or on the chain seed frame.
async fn inject(from: &Peer, to: &Peer, inner: &[u8], seed_frame: bool) {
    if seed_frame {
        let id: [u8; 16] = pizzini_client_core::token::mint_chain(1).unwrap().chain_id;
        let sealed = from.store.lock().unwrap().seal_send(&to.id, &id, inner).unwrap();
        from.client.fanout_chain_seed(&to.id, 1, &sealed).await;
    } else {
        from.m.send_raw_inner_for_test(&to.id, inner).await.unwrap();
    }
}

#[tokio::test]
async fn a_contacts_envelope_only_changes_the_channel_of_the_device_that_sent_it() {
    use pizzini_client_core::envelope::InnerKind;
    use pizzini_client_core::token::{encode_chain, mint_chain};

    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), None);
    let b1 = make_peer("B1", &relays, DeviceStore::fresh().unwrap(), None);
    pair(&a, &b1).await;
    let b2 = link_second_device(&b1, &relays, &[&a]).await;
    eventually(60, "B2 confirms the link", || b2.m.link_pending_since().is_none()).await;
    let bid = b1.id.clone();
    a.ev.wait(60, "A: channel to B2", |e| matches!(e, MessengerEvent::DeviceChannelReady { peer, device: 2 } if *peer == bid).then_some(())).await;
    tokio::time::sleep(Duration::from_secs(1)).await;

    let history = Arc::new(ChainHistory::default());
    a.m.set_sink(Arc::new(ChainSink { peer: b1.id.clone(), history: history.clone() }));
    let latest = || {
        a.m.flush_state();
        // The chain of device 1 is read from the messenger itself, the one of device 2 from what it saves.
        let two = history.0.lock().unwrap().last().and_then(|(_, two)| *two);
        (a.m.contact(&b1.id).unwrap().outbound_chain.map(|c| c.chain_id), two)
    };

    for seed_frame in [false, true] {
        let seed = |chain: &pizzini_client_core::token::Chain| [&[InnerKind::ChainSeedDelivery.byte()][..], &encode_chain(chain)].concat();
        let first = a.m.contact(&b1.id).unwrap().outbound_chain.unwrap().chain_id;
        let from_two = mint_chain(16).unwrap();
        inject(&b2, &a, &seed(&from_two), seed_frame).await;
        eventually(30, "the chain of device 2 is replaced", || latest().1 == Some(from_two.chain_id)).await;
        assert_eq!(latest().0, Some(first), "the chain of device 1 stays");

        let from_one = mint_chain(16).unwrap();
        inject(&b1, &a, &seed(&from_one), seed_frame).await;
        eventually(30, "the chain of device 1 is replaced", || latest().0 == Some(from_one.chain_id)).await;
        assert_eq!(latest().1, Some(from_two.chain_id), "the chain of device 2 stays");

        a.ev.log.lock().unwrap().clear();
        inject(&b2, &a, &[InnerKind::SessionRefresh.byte()], seed_frame).await;
        let refused = if seed_frame { "chain-seed-frame REJECTED" } else { "sessionRefresh from a device other than 1 ignored" };
        a.ev.wait(30, "the refresh of device 2 is ignored", |e| matches!(e, MessengerEvent::Diag(d) if d.starts_with(refused)).then_some(())).await;
        assert!(a.ev.none_within(500, |e| matches!(e, MessengerEvent::SessionRenewed { .. })).await);
        assert_eq!(latest(), (Some(from_one.chain_id), Some(from_two.chain_id)));
    }

    // A chain refresh request of device 2 (SEND pipe only, the seed frame carries no requests) resets that channel alone.
    let before = history.0.lock().unwrap().len();
    let one = latest().0;
    inject(&b2, &a, &[InnerKind::ChainRefreshRequest.byte()], false).await;
    eventually(30, "the channel to device 2 is reset", || {
        a.m.flush_state();
        history.0.lock().unwrap()[before..].iter().any(|(_, two)| two.is_none())
    })
    .await;
    assert_eq!(latest().0, one, "the chain of device 1 stays");
}

#[tokio::test]
async fn a_contact_added_on_one_device_reaches_the_other_once() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b1 = make_peer("B1", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    pair(&a, &b1).await;
    let b2 = link_second_device(&b1, &relays, &[&a]).await;
    eventually(60, "B2 confirms the link", || b2.m.link_pending_since().is_none()).await;

    let added = |e: &MessengerEvent| matches!(e, MessengerEvent::AccountSynced { change: AccountChange::ContactAdded { .. } });
    for (from, to, name, in_person, source) in [(&b1, &b2, "Carol", true, 0), (&b2, &b1, "Dan", false, 1)] {
        let other = DeviceStore::fresh().unwrap().identity_public_bytes();
        from.m.add_named_contact(&other, name, None, None, in_person).await.unwrap();
        let (identity, got_source, got_name, at) = to
            .ev
            .wait(60, "the other device learns the contact", |e| match e {
                MessengerEvent::AccountSynced { change: AccountChange::ContactAdded { identity, source, name, added_at_millis, .. } } => {
                    Some((identity.clone(), *source, name.clone(), *added_at_millis))
                }
                _ => None,
            })
            .await;
        assert_eq!((identity, got_source, got_name.as_str()), (other.clone(), source, name));
        assert!(at > 0);
        assert_eq!(to.m.contact(&other).expect("the contact exists there").display_name, name);
        assert!(from.ev.none_within(1_500, added).await, "the device that took the contact over does not send it back");

        // Adding it again is a retry of the bundle request, not news for the other device.
        from.m.add_named_contact(&other, "renamed", None, None, in_person).await.unwrap();
        assert!(to.ev.none_within(1_500, added).await);
    }
}
