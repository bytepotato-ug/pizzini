//! Stage 2 through real relay processes: a three member group with a membership change, every message action in a
//! group and 1:1, and attachments (1:1 and group). Two relays, as in `messenger_e2e.rs`, so every frame arrives twice.
//!
//! Each peer's events are drained by a collector task that confirms every receipt (the host role), so the test waits on
//! the state the messenger exposes (rows, groups) after the relay barrier of `connected()`.

mod common;

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{fast_timing, Relay};
use pizzini_client_core::actions::{Outcome, RowKind};
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{Clock, Messenger, MessengerConfig, MessengerEvent, Persister, StoreSigner};
use pizzini_crypto_core::DeviceStore;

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
        !snapshot.is_empty()
    }
}

type Events = Arc<Mutex<Vec<MessengerEvent>>>;

struct Peer {
    m: Messenger,
    client: Arc<Client>,
    id: Vec<u8>,
    events: Events,
    clock: Arc<AtomicU64>,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

async fn make_peer(relays: &[(String, u16)], name: &str) -> Peer {
    let store = Arc::new(Mutex::new(DeviceStore::fresh().unwrap()));
    let (id, vk) = {
        let s = store.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap())
    };
    let map: HashMap<String, u16> = relays.iter().cloned().collect();
    let (client, ev_in) = Client::new(ClientConfig {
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
    let clock = Arc::new(AtomicU64::new(now_secs()));
    let c2 = clock.clone();
    let clk: Clock = Arc::new(move || c2.load(Ordering::SeqCst) as f64);
    let cfg = MessengerConfig {
        clock: clk,
        tick_interval: None,
        decoy_delay: (Duration::from_millis(50), Duration::from_millis(80)),
        group_fanout_jitter_cap: Duration::ZERO,
        event_capacity: 4096,
        ..MessengerConfig::default()
    };
    let (m, mut rx) = Messenger::start(client.clone(), ev_in, store, Arc::new(Snap), cfg).expect("messenger");
    let events: Events = Arc::new(Mutex::new(Vec::new()));
    let (m2, e2) = (m.clone(), events.clone());
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            if let MessengerEvent::Received { receipt, needs_ack: true, .. } = &ev {
                let _ = m2.confirm_received(*receipt).await;
            }
            e2.lock().unwrap().push(ev);
        }
    });
    let p = Peer { m, client, id, events, clock };
    let _ = name;
    p.barrier().await;
    p
}

impl Peer {
    async fn barrier(&self) {
        let t = Instant::now() + Duration::from_secs(30);
        while self.client.connected_links().len() < self.client.links().len() {
            assert!(Instant::now() < t, "relays did not connect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // A STATUS answer proves the relay registered the route (common/mod.rs connect_and_wait).
        let n = self.client.links().len();
        for link in self.client.links() {
            link.request_status().await;
        }
        let mut answered = std::collections::HashSet::new();
        while answered.len() < n {
            assert!(Instant::now() < t, "no relay status");
            for e in self.events.lock().unwrap().iter() {
                if let MessengerEvent::RelayStatus { relay, .. } = e {
                    answered.insert(relay.clone());
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn count(&self, pick: impl Fn(&MessengerEvent) -> bool) -> usize {
        self.events.lock().unwrap().iter().filter(|e| pick(e)).count()
    }
}

async fn until(secs: u64, what: &str, mut cond: impl FnMut() -> bool) {
    let t = Instant::now() + Duration::from_secs(secs);
    while !cond() {
        assert!(Instant::now() < t, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn pair(a: &Peer, b: &Peer) {
    b.m.add_contact(&a.id).await.unwrap();
    a.m.add_contact(&b.id).await.unwrap();
    let (aid, bid) = (a.id.clone(), b.id.clone());
    until(90, "chains installed", || {
        a.m.contact(&bid).is_some_and(|c| c.session_established && c.outbound_chain.is_some()) && b.m.contact(&aid).is_some_and(|c| c.session_established && c.outbound_chain.is_some())
    })
    .await;
}

fn two_relays() -> (Relay, Relay, Vec<(String, u16)>) {
    let r1 = Relay::start();
    let r2 = Relay::start();
    let list = vec![("relay-a.test".to_string(), r1.port), ("relay-b.test".to_string(), r2.port)];
    (r1, r2, list)
}

async fn trio() -> (Relay, Relay, Peer, Peer, Peer) {
    let (r1, r2, relays) = two_relays();
    let a = make_peer(&relays, "a").await;
    let b = make_peer(&relays, "b").await;
    let c = make_peer(&relays, "c").await;
    for (x, y) in [(&a, &b), (&a, &c), (&b, &c)] {
        pair(x, y).await;
    }
    for (p, n) in [(&a, "Alice"), (&b, "Bob"), (&c, "Carol")] {
        for q in [&a, &b, &c] {
            if q.id != p.id {
                q.m.set_display_name(&p.id, n);
            }
        }
    }
    (r1, r2, a, b, c)
}

fn text_rows(p: &Peer, scope: &[u8]) -> Vec<String> {
    p.m.rows(scope).into_iter().filter(|r| r.kind == RowKind::Text && r.deleted_at.is_none()).map(|r| r.text).collect()
}

fn has_text(p: &Peer, scope: &[u8], t: &str) -> bool {
    text_rows(p, scope).iter().any(|x| x == t)
}

#[tokio::test]
async fn three_member_group_membership_change_and_actions() {
    let (_r1, _r2, a, b, c) = trio().await;

    // A creates the group with B only; C is invited afterwards (a membership change).
    let gid = a.m.create_group("  Pizza club ", std::slice::from_ref(&b.id)).await.expect("create");
    until(30, "B sees the invitation", || b.m.group(&gid).is_some_and(|g| g.pending_invitation)).await;
    assert_eq!(b.m.group(&gid).unwrap().display_name, "Pizza club");
    b.m.accept_group_invitation(&gid).await.expect("accept");
    until(30, "keys exchanged A and B", || {
        let ga = a.m.group(&gid).unwrap();
        let gb = b.m.group(&gid).unwrap();
        ga.member_distribution_ids.contains_key(<&[u8; 33]>::try_from(b.id.as_slice()).unwrap())
            && gb.member_distribution_ids.contains_key(<&[u8; 33]>::try_from(a.id.as_slice()).unwrap())
    })
    .await;
    a.m.send_group_text(&gid, "hello group", None).await.expect("send");
    until(30, "B reads it", || has_text(&b, &gid, "hello group")).await;
    b.m.send_group_text(&gid, "hi alice", None).await.expect("send");
    until(30, "A reads it", || has_text(&a, &gid, "hi alice")).await;

    // Invite C: bootstrap, op, chains.
    a.m.invite_to_group(&gid, &c.id).await.expect("invite");
    until(30, "C sees the invitation", || c.m.group(&gid).is_some_and(|g| g.pending_invitation)).await;
    assert_eq!(c.m.group(&gid).unwrap().active_count(), 3);
    // Nothing from before C joined is shown, and a pending group renders nothing.
    c.m.accept_group_invitation(&gid).await.expect("accept");
    until(60, "everyone holds everyone's chain", || {
        [&a, &b, &c].iter().all(|p| {
            let g = p.m.group(&gid).unwrap();
            [&a, &b, &c].iter().all(|q| q.id == p.id || g.current_dist_id(&<[u8; 33]>::try_from(q.id.as_slice()).unwrap(), 1).is_some())
        })
    })
    .await;
    c.m.send_group_text(&gid, "carol here", None).await.expect("send");
    until(30, "A and B read Carol", || has_text(&a, &gid, "carol here") && has_text(&b, &gid, "carol here")).await;
    assert!(!has_text(&c, &gid, "hello group"), "no backlog before joining");

    // Reply, edit, reaction, delete for everyone, all in the group.
    let sent = b.m.send_group_text(&gid, "original", None).await.unwrap();
    until(30, "A and C read original", || has_text(&a, &gid, "original") && has_text(&c, &gid, "original")).await;
    let a_row = a.m.rows(&gid).into_iter().find(|r| r.text == "original").unwrap();
    assert_eq!(a_row.ref_id.as_deref(), Some(&sent.reference_id[..]), "sender and receiver compute the same group_ref");
    a.m.send_reply(&gid, sent.reference_id, "a reply").await.expect("reply");
    until(30, "B reads the reply", || b.m.rows(&gid).iter().any(|r| r.text == "a reply" && r.reply_to.as_deref() == Some(&sent.reference_id[..]))).await;
    let b_row = b.m.rows(&gid).into_iter().find(|r| r.text == "original" && r.side == pizzini_client_core::actions::Side::Me).unwrap().id;
    b.m.send_edit(&gid, &b_row, "edited").await.expect("edit");
    until(30, "edit arrives", || has_text(&a, &gid, "edited") && has_text(&c, &gid, "edited")).await;
    a.m.send_reaction(&gid, &a.m.rows(&gid).into_iter().find(|r| r.text == "edited").unwrap().id, Some("👍")).await.expect("react");
    until(30, "reaction arrives at C", || c.m.rows(&gid).iter().any(|r| r.text == "edited" && r.reactions.len() == 1)).await;
    // A is not the author: edit and delete are refused locally.
    assert!(a.m.send_edit(&gid, &a.m.rows(&gid).into_iter().find(|r| r.text == "edited").unwrap().id, "forged").await.is_err());
    b.m.send_delete(&gid, &b_row).await.expect("delete");
    until(30, "tombstones", || {
        [&a, &c].iter().all(|p| p.m.rows(&gid).iter().any(|r| r.deleted_at.is_some() && r.text.is_empty()))
    })
    .await;
    assert!(a.count(|e| matches!(e, MessengerEvent::ActionApplied { result, .. } if result.outcome == Outcome::Applied)) >= 3);

    // Removing C rotates every remaining chain: C reads nothing after that.
    a.m.remove_from_group(&gid, &c.id).await.expect("remove");
    until(30, "B applied the removal", || b.m.group(&gid).is_some_and(|g| g.active_count() == 2)).await;
    until(30, "new chains", || {
        let g = b.m.group(&gid).unwrap();
        g.my_current_distribution_id.is_some() && a.m.group(&gid).unwrap().my_skdm_recipients.len() == 1
    })
    .await;
    a.m.send_group_text(&gid, "secret after removal", None).await.expect("send");
    until(30, "B reads", || has_text(&b, &gid, "secret after removal")).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(!has_text(&c, &gid, "secret after removal"), "the removed member must not read");
    // Rename by an admin, refused for a plain member.
    a.m.rename_group(&gid, "Renamed").await.expect("rename");
    until(30, "B sees the new name", || b.m.group(&gid).is_some_and(|g| g.display_name == "Renamed")).await;
    assert!(b.m.rename_group(&gid, "Nope").await.is_err());
}

#[tokio::test]
async fn one_to_one_actions_and_attachments_round_trip() {
    let (_r1, _r2, relays) = two_relays();
    let a = make_peer(&relays, "a").await;
    let b = make_peer(&relays, "b").await;
    pair(&a, &b).await;

    a.m.send_text(&b.id, "first").await.unwrap();
    until(30, "B reads", || has_text(&b, &a.id, "first")).await;
    let a_row = a.m.rows(&b.id).into_iter().find(|r| r.text == "first").unwrap().id;
    a.m.send_edit(&b.id, &a_row, "first, edited").await.expect("edit");
    until(30, "edit", || has_text(&b, &a.id, "first, edited")).await;
    let b_row = b.m.rows(&a.id).into_iter().find(|r| r.text == "first, edited").unwrap();
    b.m.send_reaction(&a.id, &b_row.id, Some("❤️")).await.expect("react");
    until(30, "reaction", || a.m.rows(&b.id).iter().any(|r| r.id == a_row && r.reactions.len() == 1)).await;
    let reference: [u8; 16] = pizzini_client_core::actions::reference_id(&b_row).unwrap().try_into().unwrap();
    b.m.send_reply(&a.id, reference, "replying").await.expect("reply");
    until(30, "reply", || a.m.rows(&b.id).iter().any(|r| r.text == "replying" && r.reply_to.is_some())).await;
    a.m.send_delete(&b.id, &a_row).await.expect("delete");
    until(30, "delete", || b.m.rows(&a.id).iter().any(|r| r.deleted_at.is_some())).await;
    // A message of the peer that was deleted is final: a late edit changes nothing.
    assert!(a.m.send_edit(&b.id, &a_row, "late").await.is_err());

    // Attachment: 3 chunks, one path per chunk, then the finished file.
    let data: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    let sent = a.m.send_file(&b.id, "../evil/notes.txt", Some("text/plain"), &data, Some("see")).await.expect("send file");
    assert_eq!(sent.chunks, 3);
    assert_eq!(sent.sanitized_filename, "evilnotes.txt");
    until(60, "B has the file", || b.count(|e| matches!(e, MessengerEvent::AttachmentComplete { .. })) == 1).await;
    let done = b
        .events
        .lock()
        .unwrap()
        .iter()
        .find_map(|e| match e {
            MessengerEvent::AttachmentComplete { completion, row_id, .. } => Some((completion.clone(), row_id.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(done.0.data, data);
    assert_eq!(done.0.sanitized_filename, "evilnotes.txt");
    assert!(done.1.is_some());
    // A type that runs when tapped is refused at send.
    assert!(a.m.send_file(&b.id, "x.mobileconfig", None, b"x", None).await.is_err());
    let _ = a.clock.load(Ordering::SeqCst);
}

#[tokio::test]
async fn group_attachment_round_trip() {
    let (_r1, _r2, a, b, c) = trio().await;
    let gid = a.m.create_group("Files", &[b.id.clone(), c.id.clone()]).await.expect("create");
    until(30, "invitations", || b.m.group(&gid).is_some() && c.m.group(&gid).is_some()).await;
    b.m.accept_group_invitation(&gid).await.unwrap();
    c.m.accept_group_invitation(&gid).await.unwrap();
    until(60, "chains", || {
        [&a, &b, &c].iter().all(|p| {
            let g = p.m.group(&gid).unwrap();
            [&a, &b, &c].iter().all(|q| q.id == p.id || g.current_dist_id(&<[u8; 33]>::try_from(q.id.as_slice()).unwrap(), 1).is_some())
        })
    })
    .await;
    let data: Vec<u8> = (0..70_000u32).map(|i| (i % 249) as u8).collect();
    a.m.send_file(&gid, "photo.png", Some("image/png"), &data, None).await.expect("send");
    until(60, "B and C have the file", || b.count(|e| matches!(e, MessengerEvent::AttachmentComplete { .. })) == 1 && c.count(|e| matches!(e, MessengerEvent::AttachmentComplete { .. })) == 1).await;
    for p in [&b, &c] {
        let got = p.events.lock().unwrap().iter().find_map(|e| match e {
            MessengerEvent::AttachmentComplete { completion, from, .. } => Some((completion.data.clone(), from.clone())),
            _ => None,
        });
        let (bytes, from) = got.unwrap();
        assert_eq!(bytes, data);
        assert_eq!(from, a.id);
        assert!(p.m.rows(&gid).iter().any(|r| r.kind == RowKind::Attachment && r.sender_peer_id.as_deref() == Some(&a.id[..])));
    }
}
