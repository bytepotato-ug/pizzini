//! The review contact against real relay processes: a reviewer with ONE device pastes the card and is answered; the contact
//! survives a restart, keeps no message text, refuses beyond its limits and forgets idle conversations.
//!
//! Two relays on purpose (as in the other end to end tests): every frame fans out to both, so each receive path sees its
//! message twice, which is what the production fleet does with three.

use std::collections::HashMap;
use std::io;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use pizzini_client_core::client::Timing;
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::envelope::Inner;
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{AcceptUnknown, MessengerEvent};
use crate::activity::Retention;
use crate::bot::{forget_idle, Limits, NOTICE};
use crate::node::{self, Node, NodeConfig};
use crate::probe::{self, ProbeConfig, Steps};

// ───── local relays ────────────────────────────────────────────────────────

fn relay_binary() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let exe = std::env::current_exe().expect("current exe");
        let profile_dir = exe.parent().and_then(|p| p.parent()).expect("profile dir").to_path_buf();
        let release = profile_dir.file_name().map(|n| n == "release").unwrap_or(false);
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut cmd = Command::new(cargo);
        cmd.current_dir(&root).args(["build", "-q", "-p", "pizzini-relay"]);
        if release {
            cmd.arg("--release");
        }
        if let Some(target) = profile_dir.parent() {
            cmd.arg("--target-dir").arg(target);
        }
        assert!(cmd.status().expect("run cargo build -p pizzini-relay").success(), "building the relay failed");
        let bin = profile_dir.join("pizzini-relay");
        assert!(bin.exists(), "relay binary not found at {}", bin.display());
        bin
    })
}

struct Relay {
    child: Option<Child>,
    port: u16,
    _state: tempfile::TempDir,
}

impl Relay {
    fn start() -> Relay {
        let state = tempfile::tempdir().unwrap();
        for _ in 0..5 {
            let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let mut child = Command::new(relay_binary())
                .env("PIZZINI_RELAY_BIND", format!("127.0.0.1:{port}"))
                .env("PIZZINI_RELAY_HEALTH_BIND", "off")
                .env("PIZZINI_RELAY_STATE_DIR", state.path())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn relay");
            let stdout = child.stdout.take().unwrap();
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
            if rx.recv_timeout(Duration::from_secs(30)).is_ok() {
                return Relay { child: Some(child), port, _state: state };
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        panic!("relay did not start listening");
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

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

fn fast_timing() -> Timing {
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

struct World {
    _relays: Vec<Relay>,
    list: Vec<(String, u16)>,
}

impl World {
    fn new() -> World {
        let relays = vec![Relay::start(), Relay::start()];
        let list = vec![("relay-a.test".to_string(), relays[0].port), ("relay-b.test".to_string(), relays[1].port)];
        World { _relays: relays, list }
    }

    fn descriptors(&self) -> Vec<RelayDescriptor> {
        self.list.iter().map(|(h, p)| RelayDescriptor::new(h, h, *p)).collect()
    }

    fn connector(&self) -> Arc<dyn Connector> {
        Arc::new(MapConnector(self.list.iter().cloned().collect()))
    }

    fn node_config(&self, dir: &std::path::Path) -> NodeConfig {
        NodeConfig {
            state_dir: dir.to_path_buf(),
            relays: self.descriptors(),
            connector: self.connector(),
            timing: fast_timing(),
            tick_interval: Some(Duration::from_millis(500)),
            accept: AcceptUnknown { serve_cooldown_secs: 1.0, ..AcceptUnknown::default() },
            limits: Limits::default(),
            group_jitter: Duration::ZERO,
            status_file: None,
            maintenance_every: Duration::from_secs(3600),
        }
    }

    fn probe_config(&self, card: &str, steps: Steps) -> ProbeConfig {
        ProbeConfig { relays: self.descriptors(), connector: self.connector(), timing: fast_timing(), card: card.to_string(), step_timeout: Duration::from_secs(60), steps }
    }

    async fn start_bot(&self, dir: &std::path::Path) -> Node {
        let node = node::start(self.node_config(dir)).await.expect("start the review contact");
        // Connected only means the HELLO is written; a STATUS answer proves the relay registered the route.
        for link in node.client.links() {
            link.request_status().await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        node
    }
}

// ───── the tests ───────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reviewer_with_one_device_gets_text_file_and_group() {
    let w = World::new();
    let dir = tempfile::tempdir().unwrap();
    let bot = w.start_bot(dir.path()).await;
    assert!(bot.card.starts_with("pizzini1://") && bot.card.contains("?l=") && bot.card.contains("&q="), "the card carries the list and post-quantum fingerprints: {}", bot.card);
    assert_eq!(std::fs::read_to_string(dir.path().join("card.txt")).unwrap().trim(), bot.card);

    let lines = probe::run(w.probe_config(&bot.card, Steps::default())).await.expect("the probe passes");
    assert_eq!(lines.len(), 4, "{lines:?}");
    let counters = &bot.counters;
    use std::sync::atomic::Ordering::Relaxed;
    assert!(counters.texts.load(Relaxed) >= 1 && counters.files.load(Relaxed) >= 1 && counters.groups_joined.load(Relaxed) == 1);
    // Nothing of the conversation stays in memory.
    for c in bot.messenger.contacts() {
        assert!(bot.messenger.rows(&c.identity).is_empty(), "rows of a contact are dropped after the answer");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn state_survives_a_restart_and_holds_no_message() {
    let w = World::new();
    let dir = tempfile::tempdir().unwrap();
    let bot = w.start_bot(dir.path()).await;
    let card = bot.card.clone();
    let (mut p, _) = probe::pair(&w.probe_config(&card, Steps::default())).await.expect("pairing");
    let bot_id = p.bot.clone();
    let secret = "a sentence that must not reach the disk";
    p.m.send_text(&bot_id, secret).await.unwrap();
    p.expect_chat(Duration::from_secs(60), "echo before the restart", &format!("Echo: {secret}")).await.unwrap();

    // The service is stopped and started again on the same directory.
    drop(bot);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let key = std::fs::read(dir.path().join("db.key")).unwrap();
    {
        let store = pizzini_storage::Store::open(&dir.path().join("state.db"), &<[u8; 32]>::try_from(key.as_slice()).unwrap()).unwrap();
        let loaded = store.load_all().unwrap();
        assert_eq!(loaded.contacts.len(), 1, "the contact is on disk");
        assert!(loaded.logs.is_empty(), "no conversation rows on disk");
        assert!(loaded.device_store.is_some());
    }
    let bot2 = w.start_bot(dir.path()).await;
    assert_eq!(bot2.card, card, "the same identity, so the card in the notes stays valid");
    assert_eq!(bot2.messenger.contacts().len(), 1);

    p.m.send_text(&bot_id, "second message").await.unwrap();
    p.expect_chat(Duration::from_secs(60), "echo after the restart", "Echo: second message").await.unwrap();
    // The database file is encrypted; the text is not in it in the clear either way.
    let raw = std::fs::read(dir.path().join("state.db")).unwrap();
    assert!(!raw.windows(secret.len()).any(|w| w == secret.as_bytes()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_table_limit_gives_the_decoy_not_a_contact() {
    let w = World::new();
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = w.node_config(dir.path());
    cfg.accept = AcceptUnknown { max_contacts: 1, per_hour: 30, serve_cooldown_secs: 1.0 };
    let bot = node::start(cfg).await.unwrap();
    for link in bot.client.links() {
        link.request_status().await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (_first, _) = probe::pair(&w.probe_config(&bot.card, Steps::default())).await.expect("the first reviewer is accepted");
    let mut c2 = w.probe_config(&bot.card, Steps::default());
    c2.step_timeout = Duration::from_secs(8);
    let second = probe::pair(&c2).await;
    assert!(second.is_err(), "a second contact beyond the limit is not accepted");
    assert_eq!(bot.messenger.contacts().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn it_does_not_answer_itself_and_stops_at_its_rate_limit() {
    let w = World::new();
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = w.node_config(dir.path());
    cfg.limits.per_scope = 3;
    let bot = node::start(cfg).await.unwrap();
    for link in bot.client.links() {
        link.request_status().await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (mut p, _) = probe::pair(&w.probe_config(&bot.card, Steps::default())).await.expect("pairing");
    let id = p.bot.clone();

    // A text that carries the notice is another copy of this bot: no answer.
    p.m.send_text(&id, &format!("loop {NOTICE}")).await.unwrap();
    assert!(p.expect_chat(Duration::from_secs(5), "an answer to an automatic text", "Echo:").await.is_err());

    // Three answers per window, the rest stays quiet.
    for i in 0..6 {
        p.m.send_text(&id, &format!("burst {i}")).await.unwrap();
    }
    let mut got = 0;
    while p.expect_chat(Duration::from_secs(8), "an echo", "Echo: burst").await.is_ok() {
        got += 1;
    }
    assert_eq!(got, 3, "exactly the limit of 3 per window");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_conversations_are_forgotten() {
    let w = World::new();
    let dir = tempfile::tempdir().unwrap();
    let bot = w.start_bot(dir.path()).await;
    let lines = probe::run(w.probe_config(&bot.card, Steps::default())).await.expect("the probe passes");
    assert_eq!(lines.len(), 4);
    assert_eq!(bot.messenger.contacts().len(), 1);
    assert_eq!(bot.messenger.groups().len(), 1);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let activity = std::sync::Mutex::new(crate::activity::Activity::new());
    let zero = Retention { unestablished: 0, silent: 0, talked: 0 };
    // An activity table that has never seen the scopes counts them as seen now: nothing is forgotten on the first pass.
    let (c, g) = forget_idle(&bot.messenger, &activity, &zero).await;
    assert_eq!((c, g), (0, 0));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (c, g) = forget_idle(&bot.messenger, &activity, &zero).await;
    assert_eq!((c, g), (1, 1));
    assert!(bot.messenger.contacts().is_empty());
    assert!(bot.messenger.groups().is_empty());
    let _ = MessengerEvent::StateChanged;
    let _ = Inner::Ack { message_id: [0; 16] };
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_table_gives_up_the_oldest_silent_contact_and_the_status_says_so() {
    let w = World::new();
    let dir = tempfile::tempdir().unwrap();
    let status = dir.path().join("status");
    let mut cfg = w.node_config(dir.path());
    cfg.accept = AcceptUnknown { max_contacts: 2, per_hour: 30, serve_cooldown_secs: 1.0 };
    cfg.limits.evict_after = Duration::ZERO;
    cfg.status_file = Some(status.clone());
    let mut bot = node::start(cfg).await.unwrap();
    for link in bot.client.links() {
        link.request_status().await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;

    let mut reviewers = Vec::new();
    for round in 0..3 {
        let (p, _) = probe::pair(&w.probe_config(&bot.card, Steps::default())).await.unwrap_or_else(|e| panic!("reviewer {round}: {e}"));
        reviewers.push(p);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(bot.messenger.contacts().len() < 2, "a place stays free");
    }
    assert_eq!(bot.counters.accepted_hour(), 3);

    tokio::time::sleep(Duration::from_secs(20)).await;
    let line = std::fs::read_to_string(&status).unwrap();
    assert!(line.starts_with("tick_unix=") && line.contains(" unix=") && line.trim_end().ends_with(" accepted_hour=3"), "{line}");
    let tick: u64 = line["tick_unix=".len()..line.find(' ').unwrap()].parse().unwrap();
    assert!(tick > 0, "{line}");

    bot.stop();
    let ended = tokio::time::timeout(Duration::from_secs(5), bot.task_ended()).await.expect("an ended task is reported");
    assert!(ended.contains("background task"), "{ended}");
}
