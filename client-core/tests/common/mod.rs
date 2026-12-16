//! Shared harness of the integration tests: a real `pizzini-relay` process on
//! a loopback port (the pattern of `relay/tests/linked_devices.rs`), a test
//! identity with real XEd25519 keys, and helpers to wait for events.
//!
//! Not every test file uses every helper.
#![allow(dead_code)]

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use libsignal_protocol::{IdentityKeyPair, KeyPair};
use pizzini_client_core::client::{Client, ClientConfig, Event, HelloSigner, LinkState, Timing};
use pizzini_client_core::connector::LoopbackConnector;
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::wire::Incoming;
use pizzini_device_list::{encode_signed, signing_input, ListBody, ListEntry, TAG_IDENTITY, TAG_LIST};
use rand::TryRngCore;
use tokio::sync::mpsc;

// ---------------------------------------------------------------------
// The relay process
// ---------------------------------------------------------------------

fn relay_binary() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        // A finished relay binary (PZ_RELAY_BIN) wins over building the relay of this working copy, so the tests can
        // run against a relay built from another state of the tree.
        if let Some(path) = std::env::var_os("PZ_RELAY_BIN") {
            let bin = PathBuf::from(path);
            assert!(bin.is_file(), "PZ_RELAY_BIN does not point to a file: {}", bin.display());
            return bin;
        }
        // target/<profile>/deps/<test exe>  ->  target/<profile>/pizzini-relay
        let exe = std::env::current_exe().expect("current exe");
        let profile_dir = exe.parent().and_then(|p| p.parent()).expect("profile dir").to_path_buf();
        let release = profile_dir.file_name().map(|n| n == "release").unwrap_or(false);
        // Always run cargo once per test process: a no-op when the binary is current, a build when it is not
        // (`cargo test -p pizzini-client-core` alone does not build the relay).
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut cmd = Command::new(cargo);
        cmd.current_dir(&root).args(["build", "-q", "-p", "pizzini-relay"]);
        if release {
            cmd.arg("--release");
        }
        if let Some(target) = profile_dir.parent() {
            cmd.arg("--target-dir").arg(target);
        }
        let status = cmd.status().expect("run cargo build -p pizzini-relay");
        assert!(status.success(), "building the relay failed");
        let bin = profile_dir.join("pizzini-relay");
        assert!(bin.exists(), "relay binary not found at {}", bin.display());
        bin
    })
}

pub struct Relay {
    child: Option<Child>,
    pub port: u16,
    pub state_dir: tempfile::TempDir,
    /// Extra environment of the relay process (the channel key directory, ...).
    env: Vec<(String, String)>,
    /// The directory of the relay's channel keys, when it has any, and the public key of the one made by `start_with_channel`.
    pub keys_dir: Option<tempfile::TempDir>,
}

/// Make a channel key with the relay binary's own `channel-keygen` and return its public half.
pub fn channel_keygen(dir: &std::path::Path) -> pizzini_relay_channel::PinnedKey {
    let out = Command::new(relay_binary()).args(["channel-keygen", dir.to_str().unwrap()]).output().expect("run channel-keygen");
    assert!(out.status.success(), "channel-keygen failed");
    let text = String::from_utf8(out.stdout).unwrap();
    let hex = text.lines().find_map(|l| l.strip_prefix("pinned key")).expect("pinned key line").trim().to_string();
    pizzini_relay_channel::PinnedKey::from_hex(&hex).expect("valid pinned key")
}

impl Relay {
    pub fn start() -> Relay {
        Self::start_with(&[])
    }

    pub fn start_with(env: &[(&str, &str)]) -> Relay {
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let env = env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let mut r = Relay { child: None, port, state_dir: tempfile::tempdir().unwrap(), env, keys_dir: None };
        r.spawn();
        r
    }

    /// A relay that offers the post-quantum channel with one fresh key; returns its public half (what the app pins).
    pub fn start_with_channel(extra: &[(&str, &str)]) -> (Relay, pizzini_relay_channel::PinnedKey) {
        let keys = tempfile::tempdir().unwrap();
        let pinned = channel_keygen(keys.path());
        let mut env: Vec<(String, String)> = extra.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        env.push(("PIZZINI_RELAY_CHANNEL_KEYS".into(), keys.path().to_str().unwrap().into()));
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut r = Relay { child: None, port, state_dir: tempfile::tempdir().unwrap(), env, keys_dir: Some(keys) };
        r.spawn();
        (r, pinned)
    }

    /// The descriptor of this relay with the channel key pinned.
    pub fn descriptor_with_keys(&self, keys: Vec<pizzini_relay_channel::PinnedKey>) -> RelayDescriptor {
        self.descriptor().with_pq_keys(keys)
    }

    /// Start the relay and wait for ITS OWN "listening on" line: a port picked by
    /// binding 0 can be taken by another test before the relay binds, and a
    /// plain connect probe would then succeed against the wrong process.
    fn spawn(&mut self) {
        for attempt in 0..5 {
            if attempt > 0 {
                let l = TcpListener::bind("127.0.0.1:0").unwrap();
                self.port = l.local_addr().unwrap().port();
            }
            let mut cmd = Command::new(relay_binary());
            cmd.env("PIZZINI_RELAY_BIND", format!("127.0.0.1:{}", self.port))
                .env("PIZZINI_RELAY_HEALTH_BIND", "off")
                .env("PIZZINI_RELAY_STATE_DIR", self.state_dir.path())
                .stdout(Stdio::piped())
                .stderr(if std::env::var("PZ_RELAY_LOG").is_ok() { Stdio::inherit() } else { Stdio::null() });
            for (k, v) in &self.env {
                cmd.env(k, v);
            }
            let mut child = cmd.spawn().expect("spawn relay");
            let stdout = child.stdout.take().expect("relay stdout");
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                use std::io::BufRead;
                let mut tx = Some(tx);
                for line in std::io::BufReader::new(stdout).lines() {
                    let Ok(line) = line else { break };
                    if line.contains(" listening on ") {
                        if let Some(tx) = tx.take() {
                            let _ = tx.send(());
                        }
                    }
                }
            });
            match rx.recv_timeout(Duration::from_secs(30)) {
                Ok(()) => {
                    self.child = Some(child);
                    return;
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        panic!("relay did not start listening");
    }

    pub fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    /// Stop the process and start it again on the same state directory (and port, if still free).
    pub fn restart(&mut self) {
        self.kill();
        self.spawn();
    }

    pub fn descriptor(&self) -> RelayDescriptor {
        RelayDescriptor::new("local", "127.0.0.1", self.port)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.kill();
    }
}

// ---------------------------------------------------------------------
// Identity and signer
// ---------------------------------------------------------------------

pub struct Identity {
    pub kp: IdentityKeyPair,
    pub id: Vec<u8>,
    pub devs: Vec<KeyPair>,
    pub list_kp: KeyPair,
}

impl Identity {
    pub fn new() -> Arc<Identity> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let kp = IdentityKeyPair::generate(&mut rng);
        let id = kp.identity_key().serialize().to_vec();
        let devs = (0..5).map(|_| KeyPair::generate(&mut rng)).collect();
        let list_kp = KeyPair::generate(&mut rng);
        Arc::new(Identity { kp, id, devs, list_kp })
    }

    pub fn dev_pub(&self, device: u8) -> Vec<u8> {
        self.devs[(device.clamp(1, 5) - 1) as usize].public_key.serialize().to_vec()
    }

    /// A signed device list (identity key and list key) naming `ids`.
    pub fn list(&self, ids: &[u8], counter: u32) -> Vec<u8> {
        let body = ListBody {
            counter,
            list_pub: self.list_kp.public_key.serialize().to_vec(),
            entries: ids.iter().map(|i| ListEntry { id: *i, added_at: 1, device_pub: self.dev_pub(*i) }).collect(),
        }
        .encode();
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let isig = self.kp.private_key().calculate_signature(&signing_input(TAG_IDENTITY, &body), &mut rng).unwrap();
        let lsig = self.list_kp.private_key.calculate_signature(&signing_input(TAG_LIST, &body), &mut rng).unwrap();
        encode_signed(&body, &isig, &lsig)
    }

    pub fn verify_key(&self) -> Vec<u8> {
        vec![7u8; 33]
    }
}

/// Signs as `device` of `identity` with the list `list`.
pub struct TestSigner {
    pub identity: Arc<Identity>,
    pub device: u8,
    pub list: Vec<u8>,
}

impl HelloSigner for TestSigner {
    fn sign_identity(&self, message: &[u8]) -> Option<Vec<u8>> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        Some(self.identity.kp.private_key().calculate_signature(message, &mut rng).ok()?.to_vec())
    }
    fn device_public(&self) -> Option<Vec<u8>> {
        Some(self.identity.dev_pub(self.device))
    }
    fn device_list(&self) -> Vec<u8> {
        self.list.clone()
    }
    fn sign_device(&self, message: &[u8]) -> Option<Vec<u8>> {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let kp = &self.identity.devs[(self.device - 1) as usize];
        Some(kp.private_key.calculate_signature(message, &mut rng).ok()?.to_vec())
    }
}

pub fn fast_timing() -> Timing {
    Timing {
        cover_interval: Duration::from_millis(300),
        dial_budget: Duration::from_secs(20),
        dial_retries: 0,
        dial_retry_delay: Duration::from_millis(50),
        backoff_floor: Duration::from_millis(100),
        backoff_ceiling: Duration::from_millis(400),
        send_timeout: Duration::from_secs(10),
    }
}

/// One test client against one relay.
pub struct TestClient {
    pub client: Client,
    pub events: mpsc::Receiver<Event>,
    pub identity: Arc<Identity>,
}

pub fn new_client(relay: &Relay, identity: &Arc<Identity>, device: u8, hello_version: u8, list: Vec<u8>) -> TestClient {
    new_client_for(&[relay.descriptor()], identity, device, hello_version, list)
}

pub fn new_client_for(relays: &[RelayDescriptor], identity: &Arc<Identity>, device: u8, hello_version: u8, list: Vec<u8>) -> TestClient {
    let (client, events) = Client::new(ClientConfig {
        peer_id: identity.id.clone(),
        verify_key: identity.verify_key(),
        device_id: device,
        hello_version,
        signer: Arc::new(TestSigner { identity: identity.clone(), device, list }),
        relays: relays.to_vec(),
        connector: Arc::new(LoopbackConnector),
        timing: fast_timing(),
        event_capacity: 64,
    })
    .expect("client config");
    TestClient { client, events, identity: identity.clone() }
}

impl TestClient {
    /// Connect and wait until every relay is connected.
    pub async fn connect_and_wait(&mut self) {
        self.client.connect();
        let n = self.client.links().len();
        let mut up = std::collections::HashSet::new();
        let deadline = Instant::now() + Duration::from_secs(20);
        while up.len() < n {
            let left = deadline.saturating_duration_since(Instant::now());
            let ev = tokio::time::timeout(left, self.events.recv()).await.expect("connect timed out").expect("event channel closed");
            if let Event::State { relay, state: LinkState::Connected } = ev {
                up.insert(relay);
            }
        }
        // "Connected" means the HELLO is written, not that the relay has registered the route: a frame for this
        // client sent by another client in that window is dropped (bundle requests are not queued). The relay
        // handles one connection's frames in order and registers the route before its frame loop, so a STATUS
        // answer proves registration.
        for link in self.client.links() {
            link.request_status().await;
        }
        let mut answered = std::collections::HashSet::new();
        while answered.len() < n {
            let left = deadline.saturating_duration_since(Instant::now());
            let ev = tokio::time::timeout(left, self.events.recv()).await.expect("status timed out").expect("event channel closed");
            if let Event::Frame { relay, frame: Incoming::Status(_) } = ev {
                answered.insert(relay);
            }
        }
    }

    /// The next event satisfying `pick`, discarding the others; panics after `secs`.
    pub async fn wait_for<T>(&mut self, secs: u64, mut pick: impl FnMut(&Event) -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let ev = tokio::time::timeout(left, self.events.recv()).await.expect("timed out waiting for an event").expect("event channel closed");
            if let Some(t) = pick(&ev) {
                return t;
            }
        }
    }

    pub async fn wait_frame(&mut self, secs: u64) -> Incoming {
        self.wait_for(secs, |e| match e {
            Event::Frame { frame, .. } => Some(frame.clone()),
            _ => None,
        })
        .await
    }

    /// True if no frame event arrives within `ms`.
    pub async fn no_frame_within(&mut self, ms: u64) -> bool {
        let deadline = Instant::now() + Duration::from_millis(ms);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, self.events.recv()).await {
                Err(_) => return true,
                Ok(None) => return true,
                Ok(Some(Event::Frame { .. })) => return false,
                Ok(Some(_)) => {}
            }
        }
    }
}

// ---------------------------------------------------------------------
// Delivery token chain (PROTOCOL 8.2), minted by the recipient
// ---------------------------------------------------------------------

pub struct Chain {
    pub id: [u8; 16],
    positions: Vec<[u8; 32]>,
    pub length: u32,
}

impl Chain {
    pub fn new(tag: u8, length: u32) -> Chain {
        let mut positions = vec![[tag; 32]];
        for _ in 0..length {
            let last = *positions.last().unwrap();
            positions.push(*blake3::hash(&last).as_bytes());
        }
        Chain { id: [tag; 16], positions, length }
    }

    pub fn root(&self) -> [u8; 32] {
        self.positions[self.length as usize]
    }

    /// The 52 byte token for sender index `i` (1 based).
    pub fn token(&self, i: u32) -> Vec<u8> {
        let mut t = Vec::with_capacity(52);
        t.extend_from_slice(&self.id);
        t.extend_from_slice(&i.to_be_bytes());
        t.extend_from_slice(&self.positions[(self.length - i) as usize]);
        t
    }
}
