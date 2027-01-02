//! The chain head of group messages end to end, through the real relay binary (PROTOCOL 13.6): a text or action without a
//! head is dropped, the head does not reach the transcripts of the sender's own other devices, one disagreeing message
//! raises no warning, the second one raises exactly one, and a hostile admin who hands two members different operations for
//! the same epoch (played through the loopback only test hook) is noticed once those members write to each other.
//!
//! Timing sensitive: run it in a loop (the report counts runs).

#![allow(dead_code)]

mod common;

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{fast_timing, Relay};
use pizzini_client_core::actions::{RowKind, Side};
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::envelope::Inner;
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::envelope::join_group_body;
use pizzini_client_core::group::{GroupOp, GroupOpKind, GroupRole};
use pizzini_client_core::messenger::{Clock, Messenger, MessengerConfig, MessengerEvent, Persister, StoreSigner};
use pizzini_crypto_core::DeviceStore;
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
    let store = Arc::new(Mutex::new(store));
    let (id, vk, device) = {
        let s = store.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap(), s.local_device())
    };
    let map: HashMap<String, u16> = relays.iter().cloned().collect();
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
    let cfg = MessengerConfig { clock: clk, tick_interval: tick, group_fanout_jitter_cap: Duration::ZERO, decoy_delay: (Duration::from_millis(50), Duration::from_millis(80)), ..MessengerConfig::default() };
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
async fn link_second_device(b1: &Peer, name: &'static str, relays: &[(String, u16)], contacts: &[&Peer]) -> Peer {
    let (dev_pub, dev_priv) = {
        let tmp = DeviceStore::fresh().unwrap();
        (tmp.device_public_bytes(), tmp.device_private_bytes())
    };
    let prep = b1.m.prepare_linking("Tablet", &dev_pub).expect("prepare linking");
    assert_eq!(prep.new_device_id, 2);
    let mut store2 = DeviceStore::from_serialized(&prep.device_store_blob).unwrap();
    assert_eq!(store2.local_device(), 2);
    store2.set_device_private(&dev_priv).unwrap();
    let b2 = make_peer(name, relays, store2, Some(Duration::from_millis(700)));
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

fn pid(p: &Peer) -> [u8; 33] {
    <[u8; 33]>::try_from(p.id.as_slice()).unwrap()
}

/// Every shown text row of a group log: ours (a transcript from a sibling counts) and the members'.
fn group_texts(p: &Peer, gid: &[u8]) -> Vec<String> {
    p.m.rows(gid).into_iter().filter(|r| r.kind == RowKind::Text && r.deleted_at.is_none()).map(|r| r.text).collect()
}

fn has(p: &Peer, gid: &[u8], text: &str) -> bool {
    group_texts(p, gid).iter().any(|t| t == text)
}

/// This device holds the chain of `member`'s `device`.
fn holds_chain(p: &Peer, gid: &[u8], member: &Peer, device: u8) -> bool {
    p.m.group(gid).is_some_and(|g| g.current_dist_id(&pid(member), device).is_some())
}

/// Like `eventually`, with a description of the state in the failure message.
async fn eventually_dump(secs: u64, what: &str, mut cond: impl FnMut() -> bool, dump: impl Fn() -> String) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}:{}", dump());
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Which device holds which chain (and whether it has joined), for the failure message of a timeout.
fn chain_matrix(devices: &[&Peer], gid: &[u8], members: &[(&Peer, u8)]) -> String {
    let mut out = String::new();
    for p in devices {
        let held: Vec<String> = members.iter().map(|(m, d)| format!("{}.{}={}", m.name, d, holds_chain(p, gid, m, *d))).collect();
        let g = p.m.group(gid);
        out.push_str(&format!(
            "\n  {}: pending={:?} own_chain={:?} {}",
            p.name,
            g.as_ref().map(|g| g.pending_invitation),
            g.as_ref().map(|g| g.my_current_distribution_id.is_some()),
            held.join(" ")
        ));
    }
    out
}

async fn all_have(devices: &[&Peer], gid: &[u8], text: &str) {
    for p in devices {
        let what = format!("{} shows {text:?}", p.name);
        eventually(45, &what, || has(p, gid, text)).await;
    }
}


// ───── the tests ─────

fn state_of(p: &Peer, gid: &[u8]) -> Option<(u64, [u8; 32], String)> {
    p.m.group(gid).map(|g| (g.current_epoch, g.last_op_digest, g.display_name))
}

/// Every device holds the same chain: epoch, last digest and name.
fn converged(devices: &[&Peer], gid: &[u8]) -> Option<(u64, [u8; 32], String)> {
    let first = state_of(devices[0], gid)?;
    devices.iter().all(|p| state_of(p, gid).as_ref() == Some(&first)).then_some(first)
}

async fn settle_on_one_chain(devices: &[&Peer], gid: &[u8], what: &str) -> (u64, [u8; 32], String) {
    eventually_dump(
        60,
        what,
        || converged(devices, gid).is_some(),
        || devices.iter().map(|p| format!("\n  {}: {:?}", p.name, state_of(p, gid))).collect::<String>(),
    )
    .await;
    // Nothing moves afterwards: a late op of the losing branch would show here.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    converged(devices, gid).unwrap_or_else(|| panic!("{what}: the chains came apart again:{}", devices.iter().map(|p| format!("\n  {}: {:?}", p.name, state_of(p, gid))).collect::<String>()))
}

/// A (one device), B (B1 and B2), C (one device) share a group in which A and B are admins.
async fn trio_with_two_admins(relays: &[(String, u16)]) -> (Peer, Peer, Peer, Peer, [u8; 16]) {
    let tick = Some(Duration::from_millis(700));
    let a = make_peer("A", relays, DeviceStore::fresh().unwrap(), tick);
    let b1 = make_peer("B1", relays, DeviceStore::fresh().unwrap(), tick);
    let c = make_peer("C", relays, DeviceStore::fresh().unwrap(), tick);
    pair(&a, &b1).await;
    pair(&a, &c).await;
    pair(&b1, &c).await;
    let b2 = link_second_device(&b1, "B2", relays, &[&a, &c]).await;
    eventually(60, "A and C learn B's list", || a.m.devices_of(&b1.id) == vec![1, 2] && c.m.devices_of(&b1.id) == vec![1, 2]).await;
    eventually(60, "B2 confirms the link", || b2.m.link_pending_since().is_none()).await;
    let gid = a.m.create_group("Admins", &[b1.id.clone(), c.id.clone()]).await.expect("create");
    for p in [&b1, &b2, &c] {
        let what = format!("{} holds the invitation", p.name);
        eventually(60, &what, || p.m.group(&gid).is_some_and(|g| g.pending_invitation)).await;
    }
    b1.m.accept_group_invitation(&gid).await.expect("B1 accepts");
    c.m.accept_group_invitation(&gid).await.expect("C accepts");
    eventually_dump(
        90,
        "every device holds every other account's chains",
        || {
            holds_chain(&a, &gid, &b1, 1)
                && holds_chain(&a, &gid, &b2, 2)
                && holds_chain(&a, &gid, &c, 1)
                && [&b1, &b2].iter().all(|p| holds_chain(p, &gid, &a, 1) && holds_chain(p, &gid, &c, 1))
                && holds_chain(&c, &gid, &a, 1)
                && holds_chain(&c, &gid, &b1, 1)
                && holds_chain(&c, &gid, &b2, 2)
        },
        || chain_matrix(&[&a, &b1, &b2, &c], &gid, &[(&a, 1), (&b1, 1), (&b2, 2), (&c, 1)]),
    )
    .await;
    a.m.promote_to_admin(&gid, &b1.id).await.expect("promote B");
    eventually(60, "everyone knows B is an admin", || {
        [&a, &b1, &b2, &c].iter().all(|p| p.m.group(&gid).is_some_and(|g| g.role_of(&pid(&b1)) == Some(GroupRole::Admin)))
    })
    .await;
    (a, b1, b2, c, gid)
}

const WARNING: &str = "Group integrity warning: ";

fn warnings(p: &Peer, gid: &[u8]) -> usize {
    p.m.rows(gid).into_iter().filter(|r| r.kind == RowKind::System && r.text.starts_with(WARNING)).count()
}

async fn three_members(relays: &[(String, u16)]) -> (Peer, Peer, Peer, [u8; 16]) {
    let tick = Some(Duration::from_millis(700));
    let a = make_peer("A", relays, DeviceStore::fresh().unwrap(), tick);
    let b = make_peer("B", relays, DeviceStore::fresh().unwrap(), tick);
    let c = make_peer("C", relays, DeviceStore::fresh().unwrap(), tick);
    pair(&a, &b).await;
    pair(&a, &c).await;
    pair(&b, &c).await;
    let gid = a.m.create_group("Heads", &[b.id.clone(), c.id.clone()]).await.expect("create");
    for p in [&b, &c] {
        let what = format!("{} holds the invitation", p.name);
        eventually(60, &what, || p.m.group(&gid).is_some_and(|g| g.pending_invitation)).await;
        p.m.accept_group_invitation(&gid).await.expect("accepts");
    }
    eventually_dump(
        90,
        "every member holds every other member's chain",
        || {
            holds_chain(&a, &gid, &b, 1) && holds_chain(&a, &gid, &c, 1) && holds_chain(&b, &gid, &a, 1) && holds_chain(&b, &gid, &c, 1) && holds_chain(&c, &gid, &a, 1) && holds_chain(&c, &gid, &b, 1)
        },
        || chain_matrix(&[&a, &b, &c], &gid, &[(&a, 1), (&b, 1), (&c, 1)]),
    )
    .await;
    (a, b, c, gid)
}

fn rename_inner(signer: &StoreSigner, signer_id: [u8; 33], g: &pizzini_client_core::group::ChatGroup, gid: [u8; 16], name: &str, ts: u64) -> Vec<u8> {
    let version = if g.pq { pizzini_client_core::group::OP_VERSION_PQ } else { pizzini_client_core::group::OP_VERSION };
    let op = GroupOp::sign_versioned(signer, version, gid, g.current_epoch + 1, g.last_op_digest, signer_id, ts, g.member_set_root(), GroupOpKind::Rename { new_name: name.into() }).unwrap();
    let mut v = vec![0x08u8];
    v.extend_from_slice(&op.encoded().unwrap());
    v
}

/// A group text that was encrypted without a chain head is not shown; the next one with a head is, and members that agree
/// never see a warning.
#[tokio::test]
async fn a_group_text_without_a_chain_head_is_dropped() {
    let (_r, relays) = one_relay();
    let (a, b, c, gid) = three_members(&relays).await;
    // B's own chain, but a plaintext the way the previous build sent it.
    let dist = b.m.group(&gid).unwrap().my_current_distribution_id.unwrap();
    let ct = b.store.lock().unwrap().group_encrypt(dist, b"no head").unwrap();
    let mut inner = vec![0x06u8];
    inner.extend_from_slice(&join_group_body(&gid, &ct));
    b.m.send_raw_inner_for_test(&c.id, &inner).await.expect("B sends it raw");
    b.m.send_group_text(&gid, "with head", None).await.expect("B sends");
    eventually(60, "C shows the text with a head", || has(&c, &gid, "with head")).await;
    assert!(!has(&c, &gid, "no head"), "the headless text must not be shown");
    assert!(group_texts(&c, &gid).iter().all(|t| !t.contains("non-utf8")));
    assert_eq!(warnings(&c, &gid), 0);
    assert_eq!(warnings(&a, &gid), 0);
}

/// The head is inside the sender key ciphertext only: a second device of the sender shows the plain text.
#[tokio::test]
async fn the_chain_head_is_not_in_the_transcript_for_the_senders_other_devices() {
    let (_r, relays) = one_relay();
    let (a, b1, b2, c, gid) = trio_with_two_admins(&relays).await;
    b1.m.send_group_text(&gid, "from B1", None).await.expect("B1 sends");
    a.m.send_group_text(&gid, "from A", None).await.expect("A sends");
    eventually(60, "everyone shows both texts", || [&a, &b1, &b2, &c].iter().all(|p| has(p, &gid, "from B1") && has(p, &gid, "from A"))).await;
    for p in [&a, &b1, &b2, &c] {
        let texts = group_texts(p, &gid);
        assert!(texts.iter().all(|t| !t.contains("non-utf8") && !t.contains('\u{FF}')), "{}: {texts:?}", p.name);
        assert_eq!(warnings(p, &gid), 0, "{}", p.name);
    }
}

/// An admin signs two different renames for the same epoch and gives one to B and the other to C. Each applies its own and
/// both chains are valid. When B writes to C the first text raises nothing and the second raises one warning, a third none.
#[tokio::test]
async fn a_split_by_an_admin_is_noticed_when_the_members_write_to_each_other() {
    let (_r, relays) = one_relay();
    let (a, b, c, gid) = three_members(&relays).await;
    // Agreeing members: no warning.
    b.m.send_group_text(&gid, "before the split", None).await.expect("B sends");
    eventually(60, "C shows the first text", || has(&c, &gid, "before the split")).await;
    assert_eq!(warnings(&c, &gid), 0);

    let g = b.m.group(&gid).unwrap();
    let signer_a = StoreSigner::new(a.store.clone());
    let left = rename_inner(&signer_a, pid(&a), &g, gid, "left", 2_000);
    let right = rename_inner(&signer_a, pid(&a), &g, gid, "right", 2_001);
    a.m.send_raw_inner_for_test(&b.id, &left).await.expect("to B");
    a.m.send_raw_inner_for_test(&c.id, &right).await.expect("to C");
    eventually_dump(30, "each applies its own branch", || state_of(&b, &gid).is_some_and(|s| s.2 == "left") && state_of(&c, &gid).is_some_and(|s| s.2 == "right"), || format!("{:?} {:?}", state_of(&b, &gid), state_of(&c, &gid))).await;

    b.m.send_group_text(&gid, "split one", None).await.expect("B sends");
    eventually(60, "C shows the first text of the split", || has(&c, &gid, "split one")).await;
    assert_eq!(warnings(&c, &gid), 0, "one disagreeing message is normal");
    b.m.send_group_text(&gid, "split two", None).await.expect("B sends");
    eventually(60, "C shows the second text of the split", || has(&c, &gid, "split two")).await;
    assert_eq!(warnings(&c, &gid), 1, "the second disagreeing message raises the warning");
    b.m.send_group_text(&gid, "split three", None).await.expect("B sends");
    eventually(60, "C shows the third text of the split", || has(&c, &gid, "split three")).await;
    assert_eq!(warnings(&c, &gid), 1, "once per record");
    // A did not take part in the split chains and sees no warning of its own: it is on neither branch yet.
    assert_eq!(warnings(&b, &gid), 0);
}

/// A group text with NUL and a stack of marks split by invisible characters is stored cleaned on the receiving side.
#[tokio::test]
async fn a_group_text_is_cleaned_on_receipt() {
    let (_r, relays) = one_relay();
    let (_a, b, c, gid) = three_members(&relays).await;
    let mut hostile = String::from("clean\0");
    for _ in 0..50 {
        hostile.push_str("e\u{301}\u{302}\u{303}\u{200B}\u{304}\u{305}\u{306}\u{3164}\u{307}");
    }
    b.m.send_group_text(&gid, &hostile, None).await.expect("B sends");
    b.m.send_group_text(&gid, "after", None).await.expect("B sends");
    eventually(60, "C shows the later text", || has(&c, &gid, "after")).await;
    let shown = group_texts(&c, &gid).into_iter().find(|t| t.starts_with("clean")).expect("the hostile text is shown");
    assert!(!shown.contains('\0'));
    let marks = shown.chars().filter(|c| ('\u{300}'..='\u{36F}').contains(c)).count();
    assert!(marks <= 50 * 3, "marks bounded, got {marks}");
}
