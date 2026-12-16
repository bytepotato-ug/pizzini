//! The client against the real relay binary: protocol versions 3 and 4, sealed
//! frames, the absence of relay level acknowledgments, reconnects, the offline
//! queue, first contact bundle requests with hashcash.
//!
//! Frames carry opaque byte strings as "sealed" payloads: the relay never looks
//! inside (PROTOCOL 7.11), and the sealing itself is exercised through the
//! UniFFI bindings (android/core, Kotlin) and the crypto core's own tests.

mod common;

use std::collections::HashMap;

use common::*;
use pizzini_client_core::client::{Event, LinkState};
use pizzini_client_core::fleet::{RelayOutcome, SendVerdict};
use pizzini_client_core::wire::Incoming;

fn tokens_for(client: &TestClient, chain: &Chain, i: u32) -> HashMap<String, Vec<u8>> {
    let mut m = HashMap::new();
    for l in client.client.links() {
        m.insert(l.descriptor().host.clone(), chain.token(i));
    }
    m
}

/// Register `chain` on every relay of `client` (the recipient mints, PROTOCOL 8.2), and wait until the
/// relay has PROCESSED it. A completed write proves nothing: another connection's SEND can overtake it.
/// The relay handles the frames of one connection in order, so the STATUS_RESPONSE to a STATUS_REQUEST
/// sent behind the registration is the barrier (consumes the next Status event of that client).
async fn register(client: &mut TestClient, chain: &Chain) {
    for l in client.client.links().to_vec() {
        assert_eq!(l.register_chain(chain.id, chain.root(), chain.length, 0).await, RelayOutcome::Ack);
        assert_eq!(l.request_status().await, RelayOutcome::Ack);
        client.wait_for(10, |e| matches!(e, Event::Frame { frame: Incoming::Status(_), .. }).then_some(())).await;
    }
}

#[tokio::test]
async fn two_v4_clients_exchange_sealed_messages() {
    let relay = Relay::start();
    let (alice_id, bob_id) = (Identity::new(), Identity::new());
    let mut alice = new_client(&relay, &alice_id, 1, 4, Vec::new());
    let mut bob = new_client(&relay, &bob_id, 1, 4, Vec::new());
    alice.connect_and_wait().await;
    bob.connect_and_wait().await;

    // Bob mints a chain and registers it; Alice presents tokens 1, 2, 3.
    let chain = Chain::new(0x11, 64);
    register(&mut bob, &chain).await;
    for (i, body) in [(1u32, "one"), (2, "two"), (3, "three")] {
        let r = alice
            .client
            .fanout_send(&bob_id.id, 1, body.as_bytes(), 3600, &tokens_for(&alice, &chain, i))
            .await;
        assert_eq!(r.verdict, SendVerdict::Delivered, "write completed on the only relay");
    }
    for want in ["one", "two", "three"] {
        match bob.wait_frame(10).await {
            Incoming::Send { sealed } => assert_eq!(sealed, want.as_bytes()),
            other => panic!("expected SEND, got {other:?}"),
        }
    }

    // The way back, as ACK, with Alice's own chain.
    let back = Chain::new(0x22, 64);
    register(&mut alice, &back).await;
    let l = bob.client.links()[0].clone();
    assert_eq!(l.send_ack(&alice_id.id, 1, b"ack-envelope", 3600, &back.token(1)).await, RelayOutcome::Ack);
    assert_eq!(alice.wait_frame(10).await, Incoming::Ack { sealed: b"ack-envelope".to_vec() });
}

#[tokio::test]
async fn relay_acknowledges_nothing_and_drops_bad_tokens_silently() {
    let relay = Relay::start();
    let (alice_id, bob_id) = (Identity::new(), Identity::new());
    let mut alice = new_client(&relay, &alice_id, 1, 4, Vec::new());
    let mut bob = new_client(&relay, &bob_id, 1, 4, Vec::new());
    alice.connect_and_wait().await;
    bob.connect_and_wait().await;
    let chain = Chain::new(0x33, 64);
    register(&mut bob, &chain).await;
    let link = alice.client.links()[0].clone();

    // No token, a token of an unknown chain, a replayed index: the client sees
    // "Ack" (the write completed, the only thing it can know), Bob sees nothing.
    assert_eq!(link.send_sealed(&bob_id.id, 1, b"no-token", 60, &[]).await, RelayOutcome::Ack);
    let other = Chain::new(0x99, 8);
    assert_eq!(link.send_sealed(&bob_id.id, 1, b"unknown-chain", 60, &other.token(1)).await, RelayOutcome::Ack);
    assert_eq!(link.send_sealed(&bob_id.id, 1, b"good", 60, &chain.token(5)).await, RelayOutcome::Ack);
    assert_eq!(link.send_sealed(&bob_id.id, 1, b"replay", 60, &chain.token(5)).await, RelayOutcome::Ack);
    // A retry of the same sealed bytes with a fresh token is dropped by the relay's dedupe window.
    assert_eq!(link.send_sealed(&bob_id.id, 1, b"good", 60, &chain.token(6)).await, RelayOutcome::Ack);
    assert_eq!(link.send_sealed(&bob_id.id, 1, b"last", 60, &chain.token(7)).await, RelayOutcome::Ack);

    // Frames of one connection keep their order; only the accepted ones arrive.
    assert_eq!(bob.wait_frame(10).await, Incoming::Send { sealed: b"good".to_vec() });
    assert_eq!(bob.wait_frame(10).await, Incoming::Send { sealed: b"last".to_vec() });
    assert!(bob.no_frame_within(500).await, "nothing else must arrive");
}

#[tokio::test]
async fn v3_client_talks_to_v4_client_through_device_one() {
    let relay = Relay::start();
    let (carol_id, bob_id) = (Identity::new(), Identity::new());
    let mut carol = new_client(&relay, &carol_id, 1, 3, Vec::new());
    let mut bob = new_client(&relay, &bob_id, 1, 4, Vec::new());
    carol.connect_and_wait().await;
    bob.connect_and_wait().await;
    let (cl, bl) = (carol.client.links()[0].clone(), bob.client.links()[0].clone());
    assert_eq!((cl.wire_version(), bl.wire_version()), (Some(3), Some(4)));
    assert!(cl.can_address(1) && !cl.can_address(2), "a version 3 connection reaches device 1 only");
    assert!(bl.can_address(2));
    assert_eq!(cl.send_sealed(&bob_id.id, 2, b"x", 60, &[]).await, RelayOutcome::NotAttempted);

    let (cb, cc) = (Chain::new(0x41, 32), Chain::new(0x42, 32));
    register(&mut bob, &cb).await;
    register(&mut carol, &cc).await;
    assert_eq!(cl.send_sealed(&bob_id.id, 1, b"v3 to v4", 60, &cb.token(1)).await, RelayOutcome::Ack);
    assert_eq!(bl.send_sealed(&carol_id.id, 1, b"v4 to v3", 60, &cc.token(1)).await, RelayOutcome::Ack);
    assert_eq!(bob.wait_frame(10).await, Incoming::Send { sealed: b"v3 to v4".to_vec() });
    assert_eq!(carol.wait_frame(10).await, Incoming::Send { sealed: b"v4 to v3".to_vec() });

    // STATUS_RESPONSE reports the protocol version of the asking connection (7.13.1).
    assert_eq!(cl.request_status().await, RelayOutcome::Ack);
    assert_eq!(bl.request_status().await, RelayOutcome::Ack);
    let cs = carol.wait_frame(10).await;
    let bs = bob.wait_frame(10).await;
    match (cs, bs) {
        (Incoming::Status(c), Incoming::Status(b)) => {
            assert_eq!((c.protocol_version, b.protocol_version), (3, 4));
            assert_eq!(c.binary_sha256, b.binary_sha256);
            assert!(!c.crate_version.is_empty());
        }
        other => panic!("expected two STATUS_RESPONSE, got {other:?}"),
    }
}

#[tokio::test]
async fn device_other_than_one_never_speaks_version_3() {
    let relay = Relay::start();
    let id = Identity::new();
    let mut c = new_client(&relay, &id, 2, 3, Vec::new());
    c.client.connect();
    let state = c
        .wait_for(10, |e| match e {
            Event::State { state: LinkState::Failed(m), .. } => Some(m.clone()),
            _ => None,
        })
        .await;
    assert_eq!(state, "This relay is too old for linked devices.");
}

#[tokio::test]
async fn second_device_with_a_signed_list_gets_its_own_queue() {
    let relay = Relay::start();
    let (alice_id, bob_id) = (Identity::new(), Identity::new());
    let list = bob_id.list(&[1, 2], 1_000);
    let mut alice = new_client(&relay, &alice_id, 1, 4, Vec::new());
    let mut bob1 = new_client(&relay, &bob_id, 1, 4, list.clone());
    let mut bob2 = new_client(&relay, &bob_id, 2, 4, list);
    alice.connect_and_wait().await;
    bob1.connect_and_wait().await;
    bob2.connect_and_wait().await;
    let (c1, c2) = (Chain::new(0x51, 16), Chain::new(0x52, 16));
    register(&mut bob1, &c1).await;
    register(&mut bob2, &c2).await;
    let l = alice.client.links()[0].clone();
    assert_eq!(l.send_sealed(&bob_id.id, 2, b"for device 2", 60, &c2.token(1)).await, RelayOutcome::Ack);
    assert_eq!(l.send_sealed(&bob_id.id, 1, b"for device 1", 60, &c1.token(1)).await, RelayOutcome::Ack);
    assert_eq!(bob2.wait_frame(10).await, Incoming::Send { sealed: b"for device 2".to_vec() });
    assert_eq!(bob1.wait_frame(10).await, Incoming::Send { sealed: b"for device 1".to_vec() });
    assert!(bob1.no_frame_within(300).await && bob2.no_frame_within(10).await);
}

#[tokio::test]
async fn offline_frames_drain_on_connect_and_survive_a_relay_restart() {
    let mut relay = Relay::start();
    let (alice_id, bob_id) = (Identity::new(), Identity::new());
    let mut alice = new_client(&relay, &alice_id, 1, 4, Vec::new());
    let mut bob = new_client(&relay, &bob_id, 1, 4, Vec::new());
    alice.connect_and_wait().await;
    bob.connect_and_wait().await;
    let chain = Chain::new(0x61, 64);
    register(&mut bob, &chain).await;

    // Bob goes offline; Alice's frame is queued by the relay.
    bob.client.disconnect();
    bob.wait_for(10, |e| matches!(e, Event::State { state: LinkState::Idle, .. }).then_some(())).await;
    let l = alice.client.links()[0].clone();
    assert_eq!(l.send_sealed(&bob_id.id, 1, b"while offline", 3600, &chain.token(1)).await, RelayOutcome::Ack);
    // The relay persists its queue every 5 seconds; wait past that, then restart it.
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    relay.restart();

    // Alice's link notices and comes back by itself (backoff 100 ms in the test timing).
    alice
        .wait_for(20, |e| match e {
            Event::State { state: LinkState::Connected, .. } => Some(()),
            _ => None,
        })
        .await;
    bob.client.connect();
    assert_eq!(bob.wait_frame(20).await, Incoming::Send { sealed: b"while offline".to_vec() });

    // After the restart the chain state is still there (persisted): the next index is accepted.
    assert_eq!(l.send_sealed(&bob_id.id, 1, b"after restart", 3600, &chain.token(2)).await, RelayOutcome::Ack);
    assert_eq!(bob.wait_frame(10).await, Incoming::Send { sealed: b"after restart".to_vec() });
}

#[tokio::test]
async fn reconnect_after_relay_restart_reports_states_and_re_registers_push() {
    let mut relay = Relay::start();
    let id = Identity::new();
    let mut c = new_client(&relay, &id, 1, 4, Vec::new());
    c.connect_and_wait().await;
    let l = c.client.links()[0].clone();
    // A cached push token is registered again by every connection (nothing observable
    // from outside here; the fake relay test checks the bytes), and must not break the HELLO.
    let token: Vec<u8> = (1..=32).collect();
    assert_eq!(l.register_push(&token).await, RelayOutcome::Ack);

    relay.restart();
    // Failed or Idle, then Connecting, then Connected again, without any call from the host.
    let mut saw_down = false;
    loop {
        let ev = c
            .wait_for(30, |e| match e {
                Event::State { state, .. } => Some(state.clone()),
                _ => None,
            })
            .await;
        match ev {
            LinkState::Idle | LinkState::Failed(_) => saw_down = true,
            LinkState::Connected if saw_down => break,
            _ => {}
        }
    }
    assert_eq!(l.state(), LinkState::Connected);
    assert_eq!(l.request_status().await, RelayOutcome::Ack);
    match c.wait_frame(10).await {
        Incoming::Status(s) => assert_eq!(s.protocol_version, 4),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn bundle_request_with_hashcash_and_response() {
    let relay = Relay::start();
    let (alice_id, bob_id) = (Identity::new(), Identity::new());
    let mut alice = new_client(&relay, &alice_id, 1, 4, Vec::new());
    let mut bob = new_client(&relay, &bob_id, 1, 4, Vec::new());
    alice.connect_and_wait().await;
    bob.connect_and_wait().await;

    // 22 bits of work, computed once for the fanout.
    let started = std::time::Instant::now();
    let r = alice.client.fanout_request_bundle(&bob_id.id, 1).await.expect("hashcash");
    eprintln!("hashcash (22 bits) + send: {:?}", started.elapsed());
    assert_eq!(r.verdict, SendVerdict::Delivered);
    assert_eq!(bob.wait_frame(30).await, Incoming::BundleRequest { from: alice_id.id.clone(), from_device: 1 });

    let bundle = vec![0xB0u8; 1860];
    let bl = bob.client.links()[0].clone();
    assert_eq!(bl.send_bundle(&alice_id.id, 1, &bundle).await, RelayOutcome::Ack);
    assert_eq!(alice.wait_frame(10).await, Incoming::BundleResponse { from: bob_id.id.clone(), from_device: 1, bundle });

    // The relay verifies the proof: a request with a wrong nonce is dropped silently.
    let al = alice.client.links()[0].clone();
    assert_eq!(al.request_bundle(&bob_id.id, 1, 0).await, RelayOutcome::Ack);
    assert!(bob.no_frame_within(500).await, "a request without valid work must not be forwarded");

    // CHAIN_SEED_DELIVERY goes through the no token pipe.
    assert_eq!(al.send_chain_seed(&bob_id.id, 1, b"seed-envelope").await, RelayOutcome::Ack);
    assert_eq!(
        bob.wait_frame(10).await,
        Incoming::ChainSeed { from: alice_id.id.clone(), from_device: 1, sealed: b"seed-envelope".to_vec() }
    );
}

#[tokio::test]
async fn idle_connection_stays_up_on_cover_traffic_and_disconnect_is_clean() {
    let relay = Relay::start();
    let id = Identity::new();
    let mut c = new_client(&relay, &id, 1, 4, Vec::new());
    c.connect_and_wait().await;
    // Cover interval is 300 ms: several COVER frames of exactly 257 bytes go out; a wrong size would
    // make the relay close the connection (PROTOCOL 7.10).
    tokio::time::sleep(std::time::Duration::from_millis(1800)).await;
    assert_eq!(c.client.links()[0].state(), LinkState::Connected);
    c.client.disconnect();
    c.wait_for(10, |e| matches!(e, Event::State { state: LinkState::Idle, .. }).then_some(())).await;
    assert_eq!(c.client.links()[0].send_sealed(&[1; 33], 1, b"x", 60, &[]).await, RelayOutcome::NotAttempted);
}
