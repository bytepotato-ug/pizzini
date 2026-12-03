//! Group traffic of linked devices end to end (stage 4, PROTOCOL 13.9), through the real relay binary.
//!
//! Three accounts: A with one device, B with two (B1, B2) and C with two (C1, C2). A creates a group with B and C; the
//! invitation reaches every device of B and C, the decision on one device is mirrored to the other, and every device makes
//! a sender key chain of its own. Every device reads every member's messages, a sibling shows its account's own messages as
//! transcripts, group read sync and edits cross between siblings, a group operation made on a second device is mirrored to
//! the first, a second device rotates its chain without a signed operation, removing a device and removing a member cut the
//! removed side off.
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

#[tokio::test]
async fn group_of_three_accounts_with_two_linked_devices() {
    let (_r, relays) = one_relay();
    let t0 = Instant::now();
    let tick = Some(Duration::from_millis(700));
    let a = make_peer("A", &relays, DeviceStore::fresh().unwrap(), tick);
    let b1 = make_peer("B1", &relays, DeviceStore::fresh().unwrap(), tick);
    let c1 = make_peer("C1", &relays, DeviceStore::fresh().unwrap(), tick);
    pair(&a, &b1).await;
    pair(&a, &c1).await;
    pair(&b1, &c1).await;
    for (p, n) in [(&a, "Alice"), (&b1, "Bob"), (&c1, "Carol")] {
        for q in [&a, &b1, &c1] {
            if q.id != p.id {
                q.m.set_display_name(&p.id, n);
            }
        }
    }

    // B links a tablet. Its list reaches A and C1 before C links one, so C2's provisioning snapshot already names B2.
    eprintln!("[timing] paired at {:?}", t0.elapsed());
    let b2 = link_second_device(&b1, "B2", &relays, &[&a, &c1]).await;
    eventually(60, "A and C1 learn B's list", || a.m.devices_of(&b1.id) == vec![1, 2] && c1.m.devices_of(&b1.id) == vec![1, 2]).await;
    eventually(60, "B2 confirms the link", || b2.m.link_pending_since().is_none()).await;
    eprintln!("[timing] b2 linked at {:?}", t0.elapsed());
    let c2 = link_second_device(&c1, "C2", &relays, &[&a, &b1]).await;
    eventually(60, "everyone learns C's list", || {
        a.m.devices_of(&c1.id) == vec![1, 2] && b1.m.devices_of(&c1.id) == vec![1, 2] && b2.m.devices_of(&c1.id) == vec![1, 2]
    })
    .await;
    eventually(60, "C2 confirms the link and holds B's list", || c2.m.link_pending_since().is_none() && c2.m.devices_of(&b1.id) == vec![1, 2]).await;

    eprintln!("[timing] step 348 at {:?}", t0.elapsed());
    // 1. A creates the group. The invitation reaches every device of B and C.
    let gid = a.m.create_group("Trio", &[b1.id.clone(), c1.id.clone()]).await.expect("create");
    for p in [&b1, &b2, &c1, &c2] {
        let what = format!("{} holds the invitation", p.name);
        eventually(60, &what, || p.m.group(&gid).is_some_and(|g| g.pending_invitation)).await;
    }

    eprintln!("[timing] step 355 at {:?}", t0.elapsed());
    // 2. B accepts on B1 and C accepts on C2: the decision is mirrored, and each device makes a chain of its own.
    b1.m.accept_group_invitation(&gid).await.expect("B1 accepts");
    c2.m.accept_group_invitation(&gid).await.expect("C2 accepts");
    eventually(60, "B2 and C1 join through the mirrored decision", || {
        b2.m.group(&gid).is_some_and(|g| !g.pending_invitation && g.my_current_distribution_id.is_some())
            && c1.m.group(&gid).is_some_and(|g| !g.pending_invitation && g.my_current_distribution_id.is_some())
    })
    .await;
    // Every device holds the chain of every device of the OTHER accounts (a sibling needs none: it reads transcripts).
    eventually_dump(90, "every device holds every other account's device chains", || {
        holds_chain(&a, &gid, &b1, 1)
            && holds_chain(&a, &gid, &b2, 2)
            && holds_chain(&a, &gid, &c1, 1)
            && holds_chain(&a, &gid, &c2, 2)
            && [&b1, &b2].iter().all(|p| holds_chain(p, &gid, &a, 1) && holds_chain(p, &gid, &c1, 1) && holds_chain(p, &gid, &c2, 2))
            && [&c1, &c2].iter().all(|p| holds_chain(p, &gid, &a, 1) && holds_chain(p, &gid, &b1, 1) && holds_chain(p, &gid, &b2, 2))
    }, || chain_matrix(&[&a, &b1, &b2, &c1, &c2], &gid, &[(&a, 1), (&b1, 1), (&b2, 2), (&c1, 1), (&c2, 2)]))
    .await;
    let everyone = [&a, &b1, &b2, &c1, &c2];

    eprintln!("[timing] step 375 at {:?}", t0.elapsed());
    // 3. Every device sends, every device reads (a sibling reads it as its account's own message).
    for (p, text) in [(&a, "from a"), (&b1, "from b1"), (&b2, "from b2"), (&c1, "from c1"), (&c2, "from c2")] {
        p.m.send_group_text(&gid, text, None).await.unwrap_or_else(|e| panic!("{} sends: {e:?}", p.name));
        all_have(&everyone, &gid, text).await;
    }
    assert!(b1.m.rows(&gid).iter().any(|r| r.text == "from b2" && r.side == Side::Me), "B1 shows B2's message as sent by this account");
    assert!(a.m.rows(&gid).iter().any(|r| r.text == "from b2" && r.side == Side::Peer));

    eprintln!("[timing] step 383 at {:?}", t0.elapsed());
    // 4. An edit and a reaction made on B2 reach everyone, a sibling included.
    let row = b2.m.rows(&gid).into_iter().find(|r| r.text == "from b2" && r.side == Side::Me).unwrap().id;
    b2.m.send_edit(&gid, &row, "from b2, edited").await.expect("edit");
    all_have(&everyone, &gid, "from b2, edited").await;
    let b2_row_of_a = b2.m.rows(&gid).into_iter().find(|r| r.text == "from a").unwrap().id;
    b2.m.send_reaction(&gid, &b2_row_of_a, Some("👍")).await.expect("react");
    eventually(45, "the reaction reaches A and B1", || {
        a.m.rows(&gid).iter().any(|r| r.text == "from a" && r.reactions.len() == 1) && b1.m.rows(&gid).iter().any(|r| r.text == "from a" && r.reactions.len() == 1)
    })
    .await;

    eprintln!("[timing] step 394 at {:?}", t0.elapsed());
    // 5. Group read sync: B1 reads the group, B2 moves its mark.
    b1.m.mark_group_read(&gid).await;
    let g2 = gid.to_vec();
    b2.ev.wait(30, "B2: group read sync", move |e| matches!(e, MessengerEvent::ReadSynced { scope, .. } if *scope == g2).then_some(())).await;
    assert!(b2.m.last_seen(&gid).is_some());

    eprintln!("[timing] step 400 at {:?}", t0.elapsed());
    // 6. A group operation made on B2 is mirrored to B1 and reaches everyone. B becomes an admin first.
    a.m.promote_to_admin(&gid, &b1.id).await.expect("promote");
    eventually(45, "B1 and B2 know that B is an admin", || {
        [&b1, &b2].iter().all(|p| p.m.group(&gid).is_some_and(|g| g.role_of(&pid(&b1)) == Some(pizzini_client_core::group::GroupRole::Admin)))
    })
    .await;
    b2.m.rename_group(&gid, "Trio renamed on B2").await.expect("rename on the second device");
    eventually(45, "every device shows the new name", || everyone.iter().all(|p| p.m.group(&gid).is_some_and(|g| g.display_name == "Trio renamed on B2"))).await;
    let epochs: Vec<u64> = everyone.iter().map(|p| p.m.group(&gid).unwrap().current_epoch).collect();
    assert!(epochs.windows(2).all(|w| w[0] == w[1]), "one operation chain, no fork: {epochs:?}");

    eprintln!("[timing] step 411 at {:?}", t0.elapsed());
    // 7. B2 rotates its chain without an operation: the epoch does not move, every other account takes the new id, and the
    //    chain of B1 stays.
    let epoch_before = a.m.group(&gid).unwrap().current_epoch;
    let old_b2 = a.m.group(&gid).unwrap().current_dist_id(&pid(&b2), 2).unwrap();
    let b1_chain = a.m.group(&gid).unwrap().current_dist_id(&pid(&b1), 1).unwrap();
    b2.m.rotate_group_chain(&gid).await;
    eventually(45, "A, C1 and C2 hold B2's new chain", || {
        [&a, &c1, &c2].iter().all(|p| p.m.group(&gid).unwrap().current_dist_id(&pid(&b2), 2).is_some_and(|d| d != old_b2))
    })
    .await;
    assert_eq!(a.m.group(&gid).unwrap().current_epoch, epoch_before, "a device other than 1 signs no operation");
    assert_eq!(a.m.group(&gid).unwrap().current_dist_id(&pid(&b1), 1), Some(b1_chain), "B2's chain did not replace B1's");
    b2.m.send_group_text(&gid, "after the rotation on b2", None).await.unwrap();
    all_have(&everyone, &gid, "after the rotation on b2").await;

    eprintln!("[timing] step 426 at {:?}", t0.elapsed());
    // 8. Removing a device: B1 removes B2. B2 erases itself, the others forget its chain and B1 still reaches everyone.
    assert!(b1.m.remove_linked_device(2).await);
    b2.ev.wait(30, "B2: removed", |e| matches!(e, MessengerEvent::DeviceRemovedSelf { .. }).then_some(())).await;
    eventually(60, "A, C1 and C2 learn the removal and forget the chain", || {
        [&a, &c1, &c2].iter().all(|p| p.m.devices_of(&b1.id) == vec![1] && !holds_chain(p, &gid, &b2, 2))
    })
    .await;
    let before = group_texts(&b2, &gid).len();
    a.m.send_group_text(&gid, "after b2 left", None).await.unwrap();
    all_have(&[&a, &b1, &c1, &c2], &gid, "after b2 left").await;
    assert!(!has(&b2, &gid, "after b2 left"), "the removed device reads nothing");
    assert_eq!(group_texts(&b2, &gid).len(), before);
    b1.m.send_group_text(&gid, "b1 alone", None).await.unwrap();
    all_have(&[&a, &b1, &c1, &c2], &gid, "b1 alone").await;

    eprintln!("[timing] step 441 at {:?}", t0.elapsed());
    // 9. Removing a member rotates every remaining chain: neither device of C reads what follows.
    a.m.remove_from_group(&gid, &c1.id).await.expect("remove C");
    eventually(60, "B1 applied the removal", || b1.m.group(&gid).is_some_and(|g| g.active_count() == 2)).await;
    eventually(60, "A and B1 rotated and exchanged chains", || {
        let ga = a.m.group(&gid).unwrap();
        let gb = b1.m.group(&gid).unwrap();
        ga.my_skdm_recipients.len() == 1 && gb.my_skdm_recipients.len() == 1 && holds_chain(&b1, &gid, &a, 1) && holds_chain(&a, &gid, &b1, 1)
    })
    .await;
    a.m.send_group_text(&gid, "secret after removal", None).await.unwrap();
    all_have(&[&a, &b1], &gid, "secret after removal").await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(!has(&c1, &gid, "secret after removal") && !has(&c2, &gid, "secret after removal"), "no device of the removed member reads");
}
