//! Builds a state directory with every table at its limit, for the full-load
//! measurement of `relay/tests/full_load.rs` (see there for the whole recipe).
//! It is a tool, not a check, so the test is ignored:
//!
//! `FULL_LOAD_DIR=<dir> cargo test --release -p pizzini-relay --bin pizzini-relay -- --ignored --nocapture write_full_state`
//!
//! It writes `<dir>/state` (the relay's state directory) and
//! `<dir>/identities.hex` (the key pairs of the identities the measurement logs
//! in with, one hex line each). Every identity in the file is recorded as
//! established, so the measurement can fill the shares reserved for those.

use super::*;

use libsignal_protocol::IdentityKeyPair;
use std::path::PathBuf;
use rand::TryRngCore;

/// Identities the measurement logs in with: the senders, the recipients that do
/// not read and about a thousand more that make up the bound connections above
/// the share of new identities.
const LIVE_IDENTITIES: usize = 1100;
/// Offline recipients that make the pool full: 100 frames of 4000 bytes each is
/// the most one queue holds, and 164 of them reach the 16,384 frames of the pool.
const POOL_RECIPIENTS: usize = 164;
/// Owners that hold the chain register full: 512 chains each.
const CHAIN_OWNERS: usize = 196;

fn random_peer() -> Vec<u8> {
    let mut p = vec![5u8];
    p.extend_from_slice(&rand::random::<[u8; 32]>());
    p
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "builds the state of the full-load measurement"]
async fn write_full_state() {
    let root = PathBuf::from(std::env::var("FULL_LOAD_DIR").expect("FULL_LOAD_DIR"));
    let state = root.join("state");
    std::fs::create_dir_all(&state).unwrap();

    // The identities of the measurement.
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let mut lines = String::new();
    let mut live_ids = Vec::new();
    for _ in 0..LIVE_IDENTITIES {
        let kp = IdentityKeyPair::generate(&mut rng);
        live_ids.push(kp.identity_key().serialize().to_vec());
        lines.push_str(&encrypted_file::hex_encode(&kp.serialize()));
        lines.push('\n');
    }
    std::fs::write(root.join("identities.hex"), lines).unwrap();

    // Peers that fill the book of identities, the pins and the offline pool.
    let pool_peers: Vec<Vec<u8>> = (0..POOL_RECIPIENTS).map(|_| random_peer()).collect();
    let chain_owners: Vec<Vec<u8>> = (0..CHAIN_OWNERS).map(|_| random_peer()).collect();

    // Book of identities: the limit is 50,000.
    let mut auth = device_auth_store::DeviceAuthStore::load_or_create(&state).unwrap();
    let max = auth.max_peers();
    for peer in live_ids.iter().chain(&pool_peers).chain(&chain_owners) {
        auth.insert_established(peer);
    }
    while auth.len() < max {
        auth.insert_established(&random_peer());
    }
    auth.flush().unwrap();
    println!("device-auth: {} records", auth.len());

    // Pins: the limit is 50,000.
    let mut pins = pq_pin_store::PqPinStore::load_or_create(&state).unwrap();
    let now = encrypted_file::unix_now();
    while pins.len() < pins.max_peers() {
        pins.admit_v5(&random_peer(), &rand::random::<[u8; 32]>(), now).unwrap();
    }
    pins.flush().unwrap();
    println!("pq-pin: {} records", pins.len());

    // Push registrations: the limit is 50,000, each with a long endpoint.
    let mut push = PushTokenStore::load_or_create(&state).unwrap();
    let endpoint = format!("https://ntfy.example.org/{}", "x".repeat(480));
    for i in 0..50_000u32 {
        let mut key = devices::store_key(&random_peer(), 1);
        key.extend_from_slice(&i.to_be_bytes());
        push.insert_unified_push(key, endpoint.clone()).unwrap();
    }
    push.flush().unwrap();
    println!("push-token: {} entries", push.len());

    // Chain register: 100,000 chains in the books of established owners.
    let mut chains = chain_validator_store::ChainValidatorStore::load_or_create(&state, CHAIN_VALIDATOR_IDLE_TTL).unwrap();
    let mut n = 0u32;
    'chains: for owner in chain_owners.iter().cycle() {
        let mut peer_id = [0u8; 33];
        peer_id.copy_from_slice(owner);
        let mut chain_id = [0u8; 16];
        chain_id[..4].copy_from_slice(&n.to_be_bytes());
        let reg = chain_validator_store::ChainRegistration { peer_id, chain_id, root: rand::random(), length: 1000, step_version: 0 };
        chains.register_for(reg, 1, Tier::Established, encrypted_file::unix_now()).unwrap();
        n += 1;
        if chains.len() >= chain_validator_store::MAX_TOTAL_CHAINS || n > 120_000 {
            break 'chains;
        }
    }
    println!("chain register: {} chains", chains.len());
    drop(chains);

    // Counters of bundle requests, both tables at their limit.
    let hour = current_hour_bucket();
    let mut counts = BundleReqRateStore::load_or_create(&state, hour).unwrap();
    for i in 0..200_000u32 {
        let mut who = random_peer();
        who.extend_from_slice(&i.to_be_bytes());
        counts.increment(who.clone(), hour);
        counts.increment_requester(who, hour);
    }
    counts.flush().unwrap();
    println!("bundle-req-rate: {} keys", counts.len());

    // The offline pool, full: 16,384 frames of 4000 bytes in 164 queues.
    let mut pool = PendingStore::load_or_create(&state, MAX_PENDING_PER_PEER, MAX_PENDING_TOTAL_FRAMES, MAX_PENDING_TOTAL_BYTES).unwrap();
    for (i, peer) in pool_peers.iter().enumerate() {
        let key = devices::store_key(peer, 1);
        for j in 0..100u32 {
            let f = PendingFrame::new(vec![(i % 251) as u8; 4000], encrypted_file::unix_now() + 3 * 24 * 3600).with_chain(&[(i % 200) as u8; 16]);
            let _ = pool.enqueue(key.clone(), f, pending_store::Origin::Chain([(i % 200) as u8; 16]), Tier::Established).unwrap();
            let _ = j;
        }
    }
    pool.flush().unwrap();
    println!("pending: {} frames", pool.total_frames());
}
