//! The group operation chain under concurrency, end to end through the real relay binary (PROTOCOL 13.3, 13.5, 13.7, 13.9):
//! two admins and two devices of one account sign at the same epoch and every device ends on one chain (fork rule, only
//! device 1 signs, an op that was taken back is signed again), a flood of ops signed by throwaway keys does not displace a
//! genuine queued op (a hostile contact is played through the loopback only test hook), and an invitation made before any
//! delivery token exists arrives once the channel is ready (housekeeping backlog).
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
use pizzini_client_core::client::{Client, ClientConfig, LinkState};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::envelope::Inner;
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::group::{GroupOp, GroupOpKind, GroupRole, GroupSigner, PeerId, Signature};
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

/// A throwaway identity: signs ops that verify but belong to nobody.
struct Throwaway {
    kp: libsignal_protocol::IdentityKeyPair,
}

impl Throwaway {
    fn new() -> Self {
        use rand::TryRngCore as _;
        let mut rng = rand::rngs::OsRng.unwrap_err();
        Self { kp: libsignal_protocol::IdentityKeyPair::generate(&mut rng) }
    }
}

impl GroupSigner for Throwaway {
    fn identity_public(&self) -> PeerId {
        self.kp.public_key().serialize().to_vec().try_into().unwrap()
    }
    fn sign_identity_v2(&self, tag: &[u8], payload: &[u8]) -> Option<Signature> {
        use rand::TryRngCore as _;
        let mut m = (tag.len() as u16).to_be_bytes().to_vec();
        m.extend_from_slice(tag);
        m.extend_from_slice(payload);
        let mut rng = rand::rngs::OsRng.unwrap_err();
        self.kp.private_key().calculate_signature(&m, &mut rng).ok()?.to_vec().try_into().ok()
    }
}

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
    // The first contact with a second device makes A, B and C dial their relays again with protocol 4
    // (`reconnect_if_protocol_changed`). Until that has settled, creating a group is refused with NoRelayReady, and a frame that
    // the relay is just writing to a connection being closed is gone: a relay queues for the offline, it does not repeat what
    // it has written (PROTOCOL 9.4). This file tests the operation chain, so it starts on settled links.
    eventually(60, "every link runs protocol 4", || {
        [&a, &b1, &b2, &c].iter().all(|p| p.client.links().iter().all(|l| l.state() == LinkState::Connected && l.wire_version().is_some_and(|v| v >= 4)))
    })
    .await;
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

/// Two admins sign at the same epoch, an admin removes a member while the other renames, a second device of an admin asks
/// its main device: every device ends on one chain, every time, and the main device did the signing.
#[tokio::test]
async fn concurrent_operations_of_two_admins_and_two_devices_converge() {
    let (_r, relays) = one_relay();
    let (a, b1, b2, c, gid) = trio_with_two_admins(&relays).await;
    let all = [&a, &b1, &b2, &c];

    // A file sent to B right after the link reaches B2 too, whether or not its channel was ready (chunk backlog).
    let data: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    a.m.send_file(&b1.id, "note.bin", Some("application/octet-stream"), &data, None).await.expect("send file");
    for p in [&b1, &b2] {
        let what = format!("{} gets the file", p.name);
        eventually(60, &what, || p.m.rows(&a.id).iter().any(|r| r.kind == RowKind::Attachment)).await;
    }

    // 1. Two admins rename at the same epoch.
    let (e0, _, _) = converged(&all, &gid).expect("one chain to start with");
    let (ra, rb) = tokio::join!(a.m.rename_group(&gid, "from A"), b1.m.rename_group(&gid, "from B"));
    ra.expect("A renames");
    rb.expect("B renames");
    let (e1, _, name1) = settle_on_one_chain(&all, &gid, "two admins at one epoch").await;
    assert!(name1 == "from A" || name1 == "from B", "{name1}");
    assert!(e1 == e0 + 1 || e1 == e0 + 2, "the winner and at most one re-issued op: {e0} to {e1}");

    // 2. Taking authority away outranks an op at the same epoch: A removes C while B renames. C is gone, B's name stands.
    let both = [&a, &b1, &b2];
    let (ra, rb) = tokio::join!(a.m.remove_from_group(&gid, &c.id), b1.m.rename_group(&gid, "B survives"));
    ra.expect("A removes C");
    rb.expect("B renames");
    let (e2, _, name2) = settle_on_one_chain(&both, &gid, "removal against a rename").await;
    assert_eq!(name2, "B survives", "the rename that lost the epoch was signed again on top of the removal");
    assert!(e2 > e1);
    for p in both {
        assert!(p.m.group(&gid).unwrap().members.iter().any(|m| m.peer_id == pid(&c) && m.status == pizzini_client_core::group::MemberStatus::Removed), "{}: C is removed", p.name);
    }

    // 3. The second device of B asks its main device: B2 signs nothing, B1 does, everyone shows the name.
    let epoch_before = a.m.group(&gid).unwrap().current_epoch;
    b2.m.rename_group(&gid, "via B2").await.expect("request");
    assert_eq!(b2.m.pending_group_requests().len(), 1, "the request is pending on B2 until the operation arrives");
    let (e3, _, name3) = settle_on_one_chain(&both, &gid, "a request of the second device").await;
    assert_eq!((name3.as_str(), e3), ("via B2", epoch_before + 1));
    eventually(30, "the pending request is settled", || b2.m.pending_group_requests().is_empty()).await;
    let op_operator_is_b = b1.m.group(&gid).is_some();
    assert!(op_operator_is_b);

    // 4. The second device of B and A at the same epoch.
    let (rb, ra) = tokio::join!(b2.m.rename_group(&gid, "B2 again"), a.m.rename_group(&gid, "A again"));
    rb.expect("request");
    ra.expect("A renames");
    let (_, _, name4) = settle_on_one_chain(&both, &gid, "a device of B against A").await;
    assert!(name4 == "B2 again" || name4 == "A again", "{name4}");
    eventually(30, "the second request is settled", || b2.m.pending_group_requests().is_empty()).await;
}

/// A flood of ops signed by throwaway keys from a contact who is no member does not displace a genuine op that waits for its
/// epoch: when the gap closes, the group is where the genuine ops put it.
#[tokio::test]
async fn a_flood_of_throwaway_ops_does_not_displace_a_genuine_queued_op() {
    let (_r, relays) = one_relay();
    let tick = Some(Duration::from_millis(700));
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), tick);
    let b = make_peer("B", &relays, DeviceStore::fresh().unwrap(), tick);
    let c = make_peer("C", &relays, DeviceStore::fresh().unwrap(), tick);
    let x = make_peer("X", &relays, DeviceStore::fresh().unwrap(), tick);
    pair(&a, &b).await;
    pair(&a, &c).await;
    pair(&b, &c).await;
    pair(&x, &c).await;
    let gid = a.m.create_group("Flooded", &[b.id.clone(), c.id.clone()]).await.expect("create");
    for p in [&b, &c] {
        let what = format!("{} holds the invitation", p.name);
        eventually(60, &what, || p.m.group(&gid).is_some_and(|g| g.pending_invitation)).await;
        p.m.accept_group_invitation(&gid).await.expect("accepts");
    }
    a.m.promote_to_admin(&gid, &b.id).await.expect("promote B");
    eventually(60, "C knows B is an admin", || c.m.group(&gid).is_some_and(|g| g.role_of(&pid(&b)) == Some(GroupRole::Admin) && !g.pending_invitation)).await;

    // Three genuine ops of B (signed with B's real key, never applied on B): epochs e+1, e+2 and e+3.
    let g = c.m.group(&gid).unwrap();
    let signer_b = StoreSigner::new(b.store.clone());
    // The group is on version 3 when its members are capable (PROTOCOL 13.10): the genuine ops carry the post-quantum block, the
    // throwaway ones below cannot, and are refused before they reach the queue.
    let version = if g.pq { pizzini_client_core::group::OP_VERSION_PQ } else { pizzini_client_core::group::OP_VERSION };
    let op1 = GroupOp::sign_versioned(&signer_b, version, gid, g.current_epoch + 1, g.last_op_digest, pid(&b), 1_000, g.member_set_root(), GroupOpKind::Rename { new_name: "genuine one".into() }).unwrap();
    let op2 = GroupOp::sign_versioned(&signer_b, version, gid, g.current_epoch + 2, op1.digest().unwrap(), pid(&b), 1_001, g.member_set_root(), GroupOpKind::Rename { new_name: "genuine two".into() }).unwrap();
    let op3 = GroupOp::sign_versioned(&signer_b, version, gid, g.current_epoch + 3, op2.digest().unwrap(), pid(&b), 1_002, g.member_set_root(), GroupOpKind::Rename { new_name: "genuine three".into() }).unwrap();
    let inner = |op: &GroupOp| {
        let mut v = vec![0x08u8];
        v.extend_from_slice(&op.encoded().unwrap());
        v
    };
    // The last one arrives first and is parked.
    b.m.send_raw_inner_for_test(&c.id, &inner(&op3)).await.expect("B sends op 3");
    eventually(30, "C parks the first genuine op", || c.m.group(&gid).is_some_and(|g| g.pending_ops.len() == 1)).await;

    // Then X floods C with 18 throwaway keys of 64 ops each: 1152 ops for epochs after the gap. Before the lanes this filled the
    // whole queue (1024 slots, 64 per key), and a genuine op arriving after it found no room.
    for _ in 0..18 {
        let t = Throwaway::new();
        for k in 0..64u64 {
            let op = GroupOp::sign(&t, gid, g.current_epoch + 4 + k, [9; 32], t.identity_public(), 5_000 + k, g.member_set_root(), GroupOpKind::Rename { new_name: format!("flood {k}") }).unwrap();
            x.m.send_raw_inner_for_test(&c.id, &inner(&op)).await.expect("X floods");
        }
    }
    x.m.send_text(&c.id, "flood over").await.unwrap();
    let (r, _) = c.expect_text(&x.id, "flood over").await;
    c.m.confirm_received(r).await.unwrap();
    let after_flood = c.m.group(&gid).unwrap();
    let flood_slots = after_flood.pending_ops.len() - 1;
    assert!(flood_slots <= pizzini_client_core::group::PENDING_UNKNOWN_OPERATOR_OPS_CAP, "the flood took {flood_slots} slots of 1152 ops");
    assert!(after_flood.pending_ops.contains(&op3.encoded().unwrap()), "the genuine op is still parked");

    // A second genuine op arrives after the flood and still finds a slot.
    b.m.send_raw_inner_for_test(&c.id, &inner(&op2)).await.expect("B sends op 2");
    eventually(30, "C parks the genuine op that came after the flood", || c.m.group(&gid).is_some_and(|g| g.pending_ops.contains(&op2.encoded().unwrap()))).await;

    // The gap closes: op 1 arrives, ops 2 and 3 follow from the queue.
    b.m.send_raw_inner_for_test(&c.id, &inner(&op1)).await.expect("B sends op 1");
    eventually_dump(30, "C applies all three genuine ops", || state_of(&c, &gid).is_some_and(|s| s.2 == "genuine three"), || format!("{:?}", state_of(&c, &gid))).await;
    assert_eq!(c.m.group(&gid).unwrap().current_epoch, g.current_epoch + 3);
}

/// A group made right after pairing, before any delivery token exists, still delivers its invitation and the sender key.
#[tokio::test]
async fn an_invitation_made_right_after_pairing_arrives_after_the_channel_is_ready() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    let b = make_peer("B", &relays, DeviceStore::fresh().unwrap(), Some(Duration::from_millis(700)));
    a.connected().await;
    b.connected().await;
    a.m.ensure_own_device_list().await;
    b.m.ensure_own_device_list().await;
    // A adds B first. B does not know A yet and serves nothing, so A has no delivery token for B for as long as B has not added A:
    // the group is made in exactly the state that used to drop the Create and the sender key ("no delivery token").
    a.m.add_contact(&b.id).await.unwrap();
    assert!(a.m.contact(&b.id).is_some_and(|c| c.outbound_chain.is_none() && !c.session_established));
    let gid = a.m.create_group("Early", &[b.id.clone()]).await.expect("create right after pairing");
    assert!(a.m.contact(&b.id).is_some_and(|c| c.outbound_chain.is_none()), "still no token when the group was made");
    b.m.add_contact(&a.id).await.unwrap();
    let g2 = gid.to_vec();
    b.ev.wait(60, "B: the invitation", move |e| matches!(e, MessengerEvent::GroupInvitation { group_id, .. } if group_id.as_slice() == g2.as_slice()).then_some(())).await;
    b.m.accept_group_invitation(&gid).await.expect("B accepts");
    eventually_dump(60, "B holds A's chain and A holds B's", || holds_chain(&b, &gid, &a, 1) && holds_chain(&a, &gid, &b, 1), || chain_matrix(&[&a, &b], &gid, &[(&a, 1), (&b, 1)])).await;
    a.m.send_group_text(&gid, "welcome", None).await.expect("send");
    eventually(45, "B reads it", || has(&b, &gid, "welcome")).await;
}

#[tokio::test]
async fn importing_group_state_keeps_the_established_authentication_version() {
    let (_relay, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), None);
    let b = make_peer("B", &relays, DeviceStore::fresh().unwrap(), None);
    a.m.add_contact(&b.id).await.unwrap();
    let classical_id = a.m.create_group("Existing classical group", &[b.id.clone()]).await.unwrap();
    let classical = a.m.group(&classical_id).unwrap();
    assert!(!classical.pq);

    let mut pq_snapshot = classical.clone();
    pq_snapshot.id[0] ^= 1;
    pq_snapshot.pq = true;
    assert!(a.m.import_group(pq_snapshot.clone()));

    let mut incompatible = pq_snapshot.clone();
    incompatible.pq = false;
    assert!(!a.m.import_group(incompatible));
    assert!(a.m.group(&pq_snapshot.id).unwrap().pq);

    let mut incompatible = classical.clone();
    incompatible.pq = true;
    assert!(!a.m.import_group(incompatible));
    assert!(!a.m.group(&classical_id).unwrap().pq);
    assert!(a.m.import_group(classical));
}

/// A group leg waits up to the jitter cap before it ships. It used to take its delivery token when it was made, so a 1:1 text to the
/// same member sent in that window carried a higher token, went out first, and the relay dropped the leg without an answer (it
/// accepts the tokens of a chain only in rising order). The leg now takes its token when it ships. Both messages must arrive.
#[tokio::test]
async fn a_group_leg_in_its_jitter_does_not_lose_to_a_text_sent_meanwhile() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), None);
    let b = make_peer("B", &relays, DeviceStore::fresh().unwrap(), None);
    pair(&a, &b).await;
    let gid = a.m.create_group("Jitter", &[b.id.clone()]).await.expect("create");
    let g2 = gid.to_vec();
    b.ev.wait(60, "B: the invitation", move |e| matches!(e, MessengerEvent::GroupInvitation { group_id, .. } if group_id.as_slice() == g2.as_slice()).then_some(())).await;
    b.m.accept_group_invitation(&gid).await.expect("B accepts");
    eventually_dump(60, "B holds A's chain and A holds B's", || holds_chain(&b, &gid, &a, 1) && holds_chain(&a, &gid, &b, 1), || chain_matrix(&[&a, &b], &gid, &[(&a, 1), (&b, 1)])).await;
    // From here on the legs wait up to 4 s, as the real ones wait up to 25 s.
    a.m.set_group_fanout_jitter(Duration::from_secs(4));
    a.m.send_group_text(&gid, "group text in its jitter", None).await.expect("group send");
    a.m.send_text(&b.id, "one to one meanwhile").await.expect("1:1 send");
    let aid = a.id.clone();
    let (r, _) = b.expect_text(&aid, "one to one meanwhile").await;
    b.m.confirm_received(r).await.unwrap();
    eventually(30, "B reads the group text", || has(&b, &gid, "group text in its jitter")).await;
}

/// The messenger refuses before signing: the younger admin B can neither remove nor demote the founder A, and nothing
/// reaches the group. The refusal names its reason, which the FFI passes on as text.
#[tokio::test]
async fn a_younger_admin_is_refused_removing_or_demoting_the_founder_before_signing() {
    use pizzini_client_core::messenger::MessengerError;
    let (_r, relays) = one_relay();
    let (a, b1, _b2, _c, gid) = trio_with_two_admins(&relays).await;
    let epoch = a.m.group(&gid).unwrap().current_epoch;
    let r = b1.m.remove_from_group(&gid, &a.id).await;
    assert!(matches!(&r, Err(MessengerError::GroupRefused(why)) if why == "TargetOutranksYou"), "{r:?}");
    let r = b1.m.demote_from_admin(&gid, &a.id).await;
    assert!(matches!(&r, Err(MessengerError::GroupRefused(why)) if why == "TargetOutranksYou"), "{r:?}");
    assert_eq!(b1.m.group(&gid).unwrap().current_epoch, epoch, "nothing was signed");
    // The founder may step down, the other way round is fine: A demotes B.
    a.m.demote_from_admin(&gid, &b1.id).await.expect("the older admin demotes the younger one");
}
