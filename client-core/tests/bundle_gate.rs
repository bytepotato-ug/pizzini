//! An unsolicited BUNDLE_RESPONSE for a contact with a session changes nothing, whatever the unsigned delivery-token
//! verify key of the bundle says. A relay that varies that field must not get the session replaced or the chain to the
//! contact dropped. Against a relay stand-in that only sends the frame it is told to.

mod common;

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::fast_timing;
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{Clock, Contact, Messenger, MessengerConfig, Persister, StoreSigner};
use pizzini_client_core::token::mint_chain;
use pizzini_client_core::wire::{encode_framed, Frame, FromAddressed};
use pizzini_crypto_core::DeviceStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpListener;

struct Local(u16);

impl Connector for Local {
    fn connect<'a>(&'a self, _relay: &'a RelayDescriptor) -> ConnectFuture<'a> {
        Box::pin(async move {
            let s = tokio::net::TcpStream::connect(("127.0.0.1", self.0)).await.map_err(|e| io::Error::new(e.kind(), "stand-in"))?;
            s.set_nodelay(true)?;
            Ok(Box::new(s) as BoxStream)
        })
    }
}

struct Save;

impl Persister for Save {
    fn persist(&self, snapshot: &[u8]) -> bool {
        !snapshot.is_empty()
    }
}

/// Accepts one connection at a time, reads and drops what the client writes, and writes what `send` is given.
struct Relay {
    port: u16,
    wr: Arc<tokio::sync::Mutex<Option<OwnedWriteHalf>>>,
}

async fn relay() -> Relay {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let wr: Arc<tokio::sync::Mutex<Option<OwnedWriteHalf>>> = Arc::default();
    let keep = wr.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else { return };
            let (mut rd, w) = s.into_split();
            *keep.lock().await = Some(w);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while matches!(rd.read(&mut buf).await, Ok(n) if n > 0) {}
            });
        }
    });
    Relay { port, wr }
}

impl Relay {
    async fn send(&self, frame: Vec<u8>) {
        let mut g = self.wr.lock().await;
        g.as_mut().expect("client connected").write_all(&frame).await.unwrap();
    }
}

struct Rig {
    m: Messenger,
    store: Arc<Mutex<DeviceStore>>,
    relay: Relay,
    peer: DeviceStore,
    peer_id: Vec<u8>,
    own_id: Vec<u8>,
}

async fn rig(established: bool) -> Rig {
    let relay = relay().await;
    let store = Arc::new(Mutex::new(DeviceStore::fresh().unwrap()));
    let (own_id, vk) = {
        let s = store.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap())
    };
    let (client, events) = Client::new(ClientConfig {
        peer_id: own_id.clone(),
        verify_key: vk,
        device_id: 1,
        hello_version: 3,
        signer: Arc::new(StoreSigner::new(store.clone())),
        relays: vec![RelayDescriptor::new("r.test", "r.test", relay.port)],
        connector: Arc::new(Local(relay.port)),
        timing: fast_timing(),
        event_capacity: 64,
    })
    .expect("client config");
    let client = Arc::new(client);
    client.connect();
    let clock = Arc::new(AtomicU64::new(1_800_000_000));
    let clk: Clock = Arc::new(move || clock.load(Ordering::SeqCst) as f64);
    let cfg = MessengerConfig { clock: clk, tick_interval: None, decoy_delay: (Duration::from_secs(60), Duration::from_secs(61)), ..MessengerConfig::default() };
    let (m, _rx) = Messenger::start(client.clone(), events, store.clone(), Arc::new(Save), cfg).expect("messenger");

    let mut peer = DeviceStore::fresh().unwrap();
    let peer_id = peer.identity_public_bytes();
    let real_vk = peer.delivery_token_verify_key_bytes().unwrap();
    if established {
        let bundle = peer.publish_bundle_for(&own_id).unwrap();
        store.lock().unwrap().initiate_session(&peer_id, &bundle).unwrap();
    }
    m.import_contact(Contact {
        identity: peer_id.clone(),
        blocked: false,
        session_established: established,
        outbound_chain: established.then(|| mint_chain(16384).unwrap()),
        peer_verify_key: established.then_some(real_vk),
        last_bundle_served_at: None,
        last_chain_served_at: None,
        ttl_seconds: 86_400,
        display_name: String::new(),
        read_receipts: Default::default(),
    })
    .unwrap();
    let t = Instant::now() + Duration::from_secs(20);
    while client.connected_links().is_empty() {
        assert!(Instant::now() < t, "the stand-in did not connect");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    Rig { m, store, relay, peer, peer_id, own_id }
}

impl Rig {
    async fn deliver(&self, bundle: Vec<u8>) {
        let fa = FromAddressed { to: self.own_id.clone(), to_device: 1, from: self.peer_id.clone(), from_device: 1, rest: bundle };
        self.relay.send(encode_framed(&Frame::BundleResponse(fa).encode(3).unwrap()).unwrap()).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
    }
}

#[tokio::test]
async fn an_unsolicited_bundle_with_another_verify_key_leaves_the_session_and_the_chain_alone() {
    let mut r = rig(true).await;
    let before_contact = r.m.contact(&r.peer_id).unwrap();
    let before_store = r.store.lock().unwrap().serialize().unwrap();

    // A real bundle of the contact with the last byte of the unsigned verify key changed.
    let mut tampered = r.peer.publish_bundle_for(&r.own_id).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    r.deliver(tampered).await;

    let after = r.m.contact(&r.peer_id).unwrap();
    assert!(after.outbound_chain.is_some(), "the chain to the contact stays");
    assert_eq!(after.outbound_chain, before_contact.outbound_chain);
    assert_eq!(after.peer_verify_key, before_contact.peer_verify_key, "the stored key is not replaced by the unsigned one");
    assert_eq!(r.store.lock().unwrap().serialize().unwrap(), before_store, "no session was replaced");
}

#[tokio::test]
async fn an_unsolicited_bundle_for_a_contact_without_a_stored_key_leaves_the_session_alone_too() {
    let mut r = rig(true).await;
    // An older contact: a session, but no verify key on file.
    let mut c = r.m.contact(&r.peer_id).unwrap();
    c.peer_verify_key = None;
    r.m.import_contact(c).unwrap();
    let before_store = r.store.lock().unwrap().serialize().unwrap();
    let bundle = r.peer.publish_bundle_for(&r.own_id).unwrap();
    r.deliver(bundle).await;
    assert!(r.m.contact(&r.peer_id).unwrap().outbound_chain.is_some());
    assert_eq!(r.store.lock().unwrap().serialize().unwrap(), before_store, "no session was replaced");
}

#[tokio::test]
async fn the_same_frame_starts_a_session_when_there_is_none() {
    // Control: the stand-in does deliver the frame, and a contact without a session takes the bundle.
    let mut r = rig(false).await;
    let bundle = r.peer.publish_bundle_for(&r.own_id).unwrap();
    r.deliver(bundle).await;
    assert!(r.m.contact(&r.peer_id).unwrap().session_established, "a first contact takes the bundle");
}
