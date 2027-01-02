//! Blocking one relay for outgoing traffic: a fanout still reaches the recipient through the other relay, the blocked
//! relay is neither written to nor disconnected, its status answers keep arriving, and lifting the block restores sending.

mod common;

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use common::*;
use pizzini_client_core::client::{Client, ClientConfig, Event, LinkState};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::fleet::{RelayDescriptor, RelayOutcome, SendVerdict};
use pizzini_client_core::wire::Incoming;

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

fn two_relay_client(identity: &Arc<Identity>, ports: &[(&str, u16)]) -> TestClient {
    let (client, events) = Client::new(ClientConfig {
        peer_id: identity.id.clone(),
        verify_key: identity.verify_key(),
        device_id: 1,
        hello_version: 4,
        signer: Arc::new(TestSigner { identity: identity.clone(), device: 1, list: Vec::new() }),
        relays: ports.iter().map(|(h, p)| RelayDescriptor::new(h, h, *p)).collect(),
        connector: Arc::new(MapConnector(ports.iter().map(|(h, p)| (h.to_string(), *p)).collect())),
        timing: fast_timing(),
        event_capacity: 64,
    })
    .expect("client config");
    TestClient { client, events, identity: identity.clone() }
}

/// Register `chain` on the relay of `client` named `host` and wait until the relay has processed it.
async fn register_on(client: &mut TestClient, host: &str, chain: &Chain) {
    let l = client.client.link(host).expect("link").clone();
    assert_eq!(l.register_chain(chain.id, chain.root(), chain.length, 0).await, RelayOutcome::Ack);
    assert_eq!(l.request_status().await, RelayOutcome::Ack);
    client.wait_for(10, |e| matches!(e, Event::Frame { relay, frame: Incoming::Status(_) } if relay == host).then_some(())).await;
}

fn tokens(chain: &Chain, i: u32, hosts: &[&str]) -> HashMap<String, Vec<u8>> {
    hosts.iter().map(|h| (h.to_string(), chain.token(i))).collect()
}

#[tokio::test]
async fn a_blocked_relay_carries_nothing_out_but_stays_connected_and_the_other_relay_delivers() {
    let (ra, rb) = (Relay::start(), Relay::start());
    let ports = [("relay-a.test", ra.port), ("relay-b.test", rb.port)];
    let (alice_id, bob_id) = (Identity::new(), Identity::new());
    let mut alice = two_relay_client(&alice_id, &ports);
    let mut bob = two_relay_client(&bob_id, &ports);
    alice.connect_and_wait().await;
    bob.connect_and_wait().await;

    // Bob's chain is registered on both relays; the frames below show which relay carried them.
    let chain = Chain::new(0x31, 64);
    register_on(&mut bob, "relay-a.test", &chain).await;
    register_on(&mut bob, "relay-b.test", &chain).await;
    let both = ["relay-a.test", "relay-b.test"];
    // Alice's own chain on relay A, so Bob can write to her over that relay later (registered before the block: a blocked
    // link refuses REGISTER_CHAIN too).
    let back = Chain::new(0x32, 64);
    register_on(&mut alice, "relay-a.test", &back).await;

    assert!(!alice.client.link("relay-a.test").unwrap().is_outbound_blocked());
    assert!(alice.client.set_outbound_blocked("relay-a.test", true));
    assert!(!alice.client.set_outbound_blocked("unknown.test", true), "an unknown relay is reported, not ignored");
    assert!(alice.client.link("relay-a.test").unwrap().is_outbound_blocked());
    assert!(!alice.client.link("relay-b.test").unwrap().is_outbound_blocked());

    // The fanout reaches Bob through relay B alone; relay A is not attempted.
    let r = alice.client.fanout_send(&bob_id.id, 1, b"through-b", 3600, &tokens(&chain, 1, &both)).await;
    let a = r.outcomes.iter().find(|(h, _)| h == "relay-a.test").map(|(_, o)| o.clone());
    let b = r.outcomes.iter().find(|(h, _)| h == "relay-b.test").map(|(_, o)| o.clone());
    assert_eq!(a, Some(RelayOutcome::NotAttempted));
    assert_eq!(b, Some(RelayOutcome::Ack));
    assert_eq!(r.verdict, SendVerdict::Delivered);
    assert_eq!(bob.wait_frame(10).await, Incoming::Send { sealed: b"through-b".to_vec() });
    assert!(bob.no_frame_within(800).await, "relay A must not have delivered a copy");

    // Direct sends and push registration over the blocked link are refused as well; the status request is not.
    let la = alice.client.link("relay-a.test").unwrap().clone();
    assert_eq!(la.send_sealed(&bob_id.id, 1, b"direct", 3600, &chain.token(2)).await, RelayOutcome::NotAttempted);
    assert_eq!(la.register_push(b"push-token").await, RelayOutcome::NotAttempted);
    assert_eq!(la.state(), LinkState::Connected, "the connection stays up");
    assert_eq!(la.request_status().await, RelayOutcome::Ack);
    alice.wait_for(10, |e| matches!(e, Event::Frame { relay, frame: Incoming::Status(_) } if relay == "relay-a.test").then_some(())).await;

    // Receiving over the blocked relay keeps working: Bob writes to Alice over relay A only.
    let lb = bob.client.link("relay-a.test").unwrap().clone();
    assert_eq!(lb.send_sealed(&alice_id.id, 1, b"to-alice", 3600, &back.token(1)).await, RelayOutcome::Ack);
    let got = alice.wait_for(10, |e| match e {
        Event::Frame { relay, frame: Incoming::Send { sealed } } => Some((relay.clone(), sealed.clone())),
        _ => None,
    })
    .await;
    assert_eq!(got, ("relay-a.test".to_string(), b"to-alice".to_vec()));

    // Lifting the block restores sending over relay A.
    assert!(alice.client.set_outbound_blocked("relay-a.test", false));
    assert_eq!(la.send_sealed(&bob_id.id, 1, b"direct-again", 3600, &chain.token(3)).await, RelayOutcome::Ack);
    assert_eq!(bob.wait_frame(10).await, Incoming::Send { sealed: b"direct-again".to_vec() });
}
