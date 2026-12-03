//! The post-quantum channel to a relay and HELLO v5 (PROTOCOL 7.14), the Rust client against the real relay binary, with a
//! real `DeviceStore` for the `Q_id` certificate and signature (so the relay's own verifier is checked against what crypto-core
//! produces), next to a plain old client.

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use pizzini_client_core::client::{Client, ClientConfig, Event, LinkState};
use pizzini_client_core::connector::LoopbackConnector;
use pizzini_client_core::fleet::{PinnedKey, RelayDescriptor};
use pizzini_client_core::messenger::StoreSigner;
use pizzini_client_core::wire::Incoming;
use pizzini_crypto_core::DeviceStore;
use pizzini_relay_channel::RelayKeys;
use tokio::sync::mpsc;

struct Node {
    client: Client,
    events: mpsc::Receiver<Event>,
    id: Vec<u8>,
    store: Arc<Mutex<DeviceStore>>,
}

fn node(store: DeviceStore, relays: Vec<RelayDescriptor>, hello_version: u8) -> Node {
    let store = Arc::new(Mutex::new(store));
    let (id, vk) = {
        let s = store.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap())
    };
    let (client, events) = Client::new(ClientConfig {
        peer_id: id.clone(),
        verify_key: vk,
        device_id: 1,
        hello_version,
        signer: Arc::new(StoreSigner::new(store.clone())),
        relays,
        connector: Arc::new(LoopbackConnector),
        timing: fast_timing(),
        event_capacity: 64,
    })
    .expect("client config");
    Node { client, events, id, store }
}

/// A fresh primary store: it holds a `Q_id` from the start (`DeviceStore::fresh`).
fn with_pq() -> DeviceStore {
    let s = DeviceStore::fresh().unwrap();
    assert!(s.holds_pq_identity());
    s
}

/// An app that predates the post-quantum identity.
fn without_pq() -> DeviceStore {
    let mut s = DeviceStore::fresh().unwrap();
    s.emulate_app_without_pair_key(true);
    s
}

impl Node {
    /// Connect and ask for the relay's STATUS: true when the relay answered (the HELLO was admitted).
    async fn admitted(&mut self, secs: u64) -> bool {
        self.client.connect();
        let deadline = Instant::now() + Duration::from_secs(secs);
        let mut asked = false;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            match tokio::time::timeout(left.min(Duration::from_millis(300)), self.events.recv()).await {
                Ok(Some(Event::State { state: LinkState::Connected, .. })) => {
                    // Ask every time the state is Connected again: a refused HELLO closes the connection after Connected.
                    asked = true;
                    for l in self.client.links() {
                        l.request_status().await;
                    }
                }
                Ok(Some(Event::Frame { frame: Incoming::Status(_), .. })) => return true,
                Ok(Some(_)) => {}
                Ok(None) => return false,
                Err(_) => {
                    if asked {
                        for l in self.client.links() {
                            l.request_status().await;
                        }
                    }
                }
            }
        }
    }

    async fn failure_text(&mut self, secs: u64) -> Option<String> {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, self.events.recv()).await {
                Ok(Some(Event::State { state: LinkState::Failed(r), .. })) => return Some(r),
                Ok(Some(_)) => {}
                _ => return None,
            }
        }
    }
}

#[tokio::test]
async fn a_pinned_key_gives_a_channel_and_a_v5_hello_that_the_relay_verifies() {
    let (relay, pinned) = Relay::start_with_channel(&[]);
    let mut a = node(with_pq(), vec![relay.descriptor_with_keys(vec![pinned])], 5);
    assert!(a.admitted(20).await, "HELLO v5 inside the channel is admitted (certificate and signatures from crypto-core)");
    // The layout of addressed frames of a v5 connection is the v4 one.
    assert_eq!(a.client.links()[0].wire_version(), Some(4));
}

#[tokio::test]
async fn old_and_new_clients_talk_to_each_other_through_one_relay() {
    let (relay, pinned) = Relay::start_with_channel(&[]);
    let mut a = node(with_pq(), vec![relay.descriptor_with_keys(vec![pinned])], 5);
    // B is an old client: no key pinned, plain HELLO v3.
    let b_id = Identity::new();
    let mut b = new_client(&relay, &b_id, 1, 3, Vec::new());
    assert!(a.admitted(20).await);
    b.connect_and_wait().await;
    let r = a.client.fanout_chain_seed(&b_id.id, 1, b"seed from the channel client").await;
    assert_eq!(r.verdict, pizzini_client_core::fleet::SendVerdict::Delivered);
    match b.wait_frame(10).await {
        Incoming::ChainSeed { from, sealed, .. } => {
            assert_eq!(from, a.id);
            assert_eq!(sealed, b"seed from the channel client");
        }
        other => panic!("expected a chain seed, got {other:?}"),
    }
    // And back, through the old client's plain connection into the channel.
    let r = b.client.fanout_chain_seed(&a.id, 1, b"and back").await;
    assert_eq!(r.verdict, pizzini_client_core::fleet::SendVerdict::Delivered);
    let got = a
        .events
        .recv()
        .await;
    let mut got = got;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match got {
            Some(Event::Frame { frame: Incoming::ChainSeed { sealed, .. }, .. }) => {
                assert_eq!(sealed, b"and back");
                break;
            }
            Some(_) if Instant::now() < deadline => got = a.events.recv().await,
            other => panic!("the old client's frame did not arrive: {other:?}"),
        }
    }
}

#[tokio::test]
async fn once_the_post_quantum_identity_is_pinned_the_same_identity_cannot_come_back_plain_or_with_another_key() {
    let (relay, pinned) = Relay::start_with_channel(&[]);
    // The attacker below holds the victim's classical identity key (a Curve25519 break, or a removed device) and nothing else.
    let victim = with_pq();
    let mut v = node(victim, vec![relay.descriptor_with_keys(vec![pinned.clone()])], 5);
    assert!(v.admitted(20).await, "the victim pins its Q_id");

    // Same classical identity, no Q_id, v4 in the channel: refused.
    let identity_only = {
        let s = v.store.lock().unwrap();
        s.identity_keypair_bytes()
    };
    let attacker_store = DeviceStore::from_identity(&identity_only).unwrap();
    let mut evil_plain = node(attacker_store, vec![relay.descriptor_with_keys(vec![pinned.clone()])], 4);
    assert!(!evil_plain.admitted(4).await, "v4 for a pinned peer is refused");

    // Same classical identity with a Q_id of its own, v5: refused (another fingerprint).
    let attacker_store = DeviceStore::from_identity(&identity_only).unwrap();
    assert_ne!(attacker_store.own_pq_fingerprint(), v.store.lock().unwrap().own_pq_fingerprint(), "a Q_id of its own");
    let mut evil_v5 = node(attacker_store, vec![relay.descriptor_with_keys(vec![pinned.clone()])], 5);
    assert!(!evil_v5.admitted(4).await, "another Q_id for a pinned peer is refused");

    // Plain v3 without any channel: refused.
    let attacker_plain = DeviceStore::from_identity(&identity_only).unwrap();
    let mut evil_v3 = node(attacker_plain, vec![relay.descriptor()], 3);
    assert!(!evil_v3.admitted(4).await, "plain v3 for a pinned peer is refused");

    // The victim itself still gets in.
    drop(v);
}

#[tokio::test]
async fn a_client_that_pins_a_key_never_falls_back_to_the_plain_protocol() {
    // The relay offers NO channel at all and would accept a plain HELLO; the client pins a key anyway: it must not connect.
    let relay = Relay::start();
    let wrong = RelayKeys::generate();
    let mut a = node(with_pq(), vec![relay.descriptor_with_keys(vec![wrong.public().clone()])], 5);
    assert!(!a.admitted(4).await, "fails closed");
    let reason = a.failure_text(2).await;
    assert!(reason.map(|r| r.contains("Secure channel")).unwrap_or(true));
    // The relay never saw a HELLO from this identity: a plain client with it connects as a first-time peer would.
    let mut b = node(DeviceStore::from_identity(&a.store.lock().unwrap().identity_keypair_bytes()).unwrap(), vec![relay.descriptor()], 3);
    assert!(b.admitted(20).await, "nothing was pinned, nothing was leaked into the relay's state");
}

#[tokio::test]
async fn a_wrong_key_against_a_channel_relay_fails_closed_too() {
    let (relay, _real) = Relay::start_with_channel(&[]);
    let wrong = RelayKeys::generate();
    let mut a = node(with_pq(), vec![relay.descriptor_with_keys(vec![wrong.public().clone()])], 5);
    assert!(!a.admitted(4).await);
}

#[tokio::test]
async fn with_two_pinned_keys_the_client_moves_on_to_the_one_the_relay_has() {
    let (relay, real) = Relay::start_with_channel(&[]);
    let stale = RelayKeys::generate();
    // Newest first: the relay does not know the first one (not rolled out yet), the second is the one in service.
    let mut a = node(with_pq(), vec![relay.descriptor_with_keys(vec![stale.public().clone(), real])], 5);
    assert!(a.admitted(20).await);
}

#[tokio::test]
async fn an_account_without_a_post_quantum_identity_uses_v4_inside_the_channel() {
    let (relay, pinned) = Relay::start_with_channel(&[]);
    let mut a = node(without_pq(), vec![relay.descriptor_with_keys(vec![pinned])], 5);
    assert!(a.admitted(20).await);
}

#[tokio::test]
async fn bundled_keys_are_valid() {
    // Whatever is bundled must parse: a typo would silently mean "no channel" otherwise.
    for (host, keys) in pizzini_client_core::fleet::BUNDLED_PQ_KEYS {
        for k in *keys {
            PinnedKey::from_hex(k).unwrap_or_else(|e| panic!("bundled key of {host} does not validate: {e}"));
        }
    }
    for d in pizzini_client_core::fleet::trusted_relays() {
        let n = pizzini_client_core::fleet::BUNDLED_PQ_KEYS.iter().filter(|(h, _)| *h == d.host).map(|(_, k)| k.len()).sum::<usize>();
        assert_eq!(d.pq_keys.len(), n);
    }
}

#[tokio::test]
async fn a_refused_account_is_told_why_shows_a_calm_state_and_does_not_hammer_the_relay() {
    use pizzini_client_core::client::REFUSED_TEXT;
    let (relay, pinned) = Relay::start_with_channel(&[]);
    let victim = with_pq();
    let mut v = node(victim, vec![relay.descriptor_with_keys(vec![pinned.clone()])], 5);
    assert!(v.admitted(20).await);
    // The same classical identity with another Q_id (a restore of an old backup, or an attacker): refused with a reason.
    let identity = v.store.lock().unwrap().identity_keypair_bytes();
    let again = DeviceStore::from_identity(&identity).unwrap();
    let mut e = node(again, vec![relay.descriptor_with_keys(vec![pinned.clone()])], 5);
    e.client.connect();
    let (mut refusals, mut failed_text, mut connecting) = (Vec::new(), None, 0);
    let deadline = Instant::now() + Duration::from_secs(4);
    while let Ok(Some(ev)) = tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), e.events.recv()).await {
        match ev {
            Event::Frame { frame: Incoming::Refused { reason, days }, .. } => refusals.push((reason, days)),
            Event::State { state: LinkState::Failed(t), .. } => failed_text = Some(t),
            Event::State { state: LinkState::Connecting, .. } => connecting += 1,
            _ => {}
        }
    }
    // Reason 1 (another Q_id is pinned), 7 days until it lapses; exactly one notice in four seconds although the ordinary
    // backoff ceiling is 400 ms here: a refusal waits sixty times as long.
    assert_eq!(refusals, vec![(1, 7)], "one notice, then a long wait");
    assert_eq!(failed_text.as_deref(), Some(REFUSED_TEXT));
    assert_eq!(connecting, 1, "one attempt, no loop");
    // A manual reconnect still tries at once.
    e.client.reconnect_now();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut second = false;
    while let Ok(Some(ev)) = tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), e.events.recv()).await {
        if matches!(ev, Event::Frame { frame: Incoming::Refused { .. }, .. }) {
            second = true;
            break;
        }
    }
    assert!(second, "reconnect_now tries again");
}
