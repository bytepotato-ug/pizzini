//! Start the review contact: the key and the store on disk, the client over the given connector, the messenger with the
//! "accept unknown requesters" policy, the bot, the clean-up and the status file (docs/REVIEW-CONTACT.md 6 and 7).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pizzini_client_core::card::ContactCard;
use pizzini_client_core::client::{Client, ClientConfig, Timing};
use pizzini_client_core::connector::Connector;
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{AcceptUnknown, Messenger, MessengerConfig, Persister, StoreSigner};
use pizzini_client_core::state::{StateSink, StateView};
use pizzini_crypto_core::DeviceStore;
use pizzini_storage::Store;
use tokio::task::JoinSet;

use crate::activity::Activity;
use crate::bot::{forget_idle, make_room, unix_now, Bot, Counters, Limits};

const ACTIVITY_KEY: &str = "review-contact.activity.v1";
const DB_FILE: &str = "state.db";
const KEY_FILE: &str = "db.key";
/// Public, for the notes the reviewers read; not a secret.
pub const CARD_FILE: &str = "card.txt";

pub struct NodeConfig {
    pub state_dir: PathBuf,
    pub relays: Vec<RelayDescriptor>,
    pub connector: Arc<dyn Connector>,
    pub timing: Timing,
    pub tick_interval: Option<Duration>,
    pub accept: AcceptUnknown,
    pub limits: Limits,
    pub group_jitter: Duration,
    /// Written every 20 seconds when set (`tick_unix=… unix=… links=a/b contacts=n groups=n accepted_hour=n`), for the watch script.
    pub status_file: Option<PathBuf>,
    /// How often idle conversations are forgotten and the activity table saved.
    pub maintenance_every: Duration,
}

pub struct Node {
    pub messenger: Messenger,
    pub client: Arc<Client>,
    pub store: Arc<Store>,
    pub card: String,
    pub identity: Vec<u8>,
    pub counters: Arc<Counters>,
    tasks: JoinSet<()>,
}

impl Node {
    /// Stop the background tasks and the links. The state on disk is complete at every moment, so this is only tidiness.
    pub fn stop(&mut self) {
        self.client.disconnect();
        self.tasks.abort_all();
    }

    /// The background tasks run for as long as the process does. Returns when one of them has ended all the same, with what
    /// happened: the contact is then half alive and has to be restarted.
    pub async fn task_ended(&mut self) -> String {
        match self.tasks.join_next().await {
            Some(Ok(())) => "a background task returned".into(),
            Some(Err(e)) => format!("a background task failed: {e}"),
            None => "no background task is running".into(),
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The ratchet snapshot goes to the database, nowhere else.
struct StorePersister(Arc<Store>);

impl Persister for StorePersister {
    fn persist(&self, snapshot: &[u8]) -> bool {
        self.0.save_device_store(snapshot).is_ok()
    }
}

/// The messenger keeps the text of every message it receives as a row; this sink hands everything but the rows to the store.
/// The bot also drops the rows from memory once it has answered, so a message text exists for the moment between the relay
/// and the reply (docs/REVIEW-CONTACT.md 6).
struct NoContent(Arc<Store>);

impl StateSink for NoContent {
    fn commit(&self, snapshot: Option<&[u8]>, view: &StateView) -> bool {
        let mut v = view.clone();
        v.logs.clear();
        self.0.commit_state(snapshot, &v).is_ok()
    }
}

fn io_err(e: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

#[cfg(unix)]
fn create_private_dir(p: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(p)?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn create_private_dir(p: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(p)
}

/// The 32 byte database key: read from the file, or made once with the system's random source (mode 0600).
fn load_or_create_key(path: &Path) -> std::io::Result<[u8; 32]> {
    use rand::TryRngCore as _;
    match std::fs::read(path) {
        Ok(b) => <[u8; 32]>::try_from(b.as_slice()).map_err(|_| io_err("the database key file is not 32 bytes")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut key = [0u8; 32];
            rand::rngs::OsRng.try_fill_bytes(&mut key).map_err(io_err)?;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(path)?;
            f.write_all(&key)?;
            f.sync_all()?;
            Ok(key)
        }
        Err(e) => Err(e),
    }
}

/// Write `text` to `path` through a temporary file, so a reader never sees half of it.
pub fn write_atomic(path: &Path, text: &str, mode: u32) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = mode;
        let mut f = opts.open(&tmp)?;
        f.write_all(text.as_bytes())?;
    }
    std::fs::rename(tmp, path)
}

pub async fn start(cfg: NodeConfig) -> std::io::Result<Node> {
    create_private_dir(&cfg.state_dir)?;
    let key = load_or_create_key(&cfg.state_dir.join(KEY_FILE))?;
    let store = Arc::new(Store::open(&cfg.state_dir.join(DB_FILE), &key).map_err(io_err)?);
    let loaded = store.load_all().map_err(io_err)?;

    let mut ds = match &loaded.device_store {
        Some(blob) => DeviceStore::from_serialized(blob).map_err(io_err)?,
        None => DeviceStore::fresh().map_err(io_err)?,
    };
    let mut changed = loaded.device_store.is_none();
    if !ds.holds_pq_identity() {
        // The post-quantum identity belongs on the card: a reviewer who pastes the card pins its fingerprint.
        if !ds.generate_pq_identity() {
            return Err(io_err("could not make the post-quantum identity"));
        }
        changed = true;
    }
    if changed {
        let blob = ds.serialize().map_err(io_err)?;
        store.save_device_store(&blob).map_err(io_err)?;
    }
    let identity = ds.identity_public_bytes();
    let card = {
        let id33: [u8; 33] = identity.as_slice().try_into().map_err(|_| io_err("identity length"))?;
        ContactCard::own(id33, ds.own_list_fingerprint()).with_pq(ds.own_pq_fingerprint()).encode()
    };
    let verify_key = ds.delivery_token_verify_key_bytes().map_err(io_err)?;
    let ds = Arc::new(Mutex::new(ds));

    let (client, events) = Client::new(ClientConfig {
        peer_id: identity.clone(),
        verify_key,
        device_id: 1,
        hello_version: 3,
        signer: Arc::new(StoreSigner::new(ds.clone())),
        relays: cfg.relays,
        connector: cfg.connector,
        timing: cfg.timing,
        event_capacity: ClientConfig::DEFAULT_EVENT_CAPACITY,
    })
    .map_err(|e| io_err(format!("client config: {e:?}")))?;
    let client = Arc::new(client);
    client.connect();

    let max_contacts = cfg.accept.max_contacts;
    let mcfg = MessengerConfig {
        tick_interval: cfg.tick_interval,
        accept_unknown: Some(cfg.accept),
        group_fanout_jitter_cap: cfg.group_jitter,
        ..MessengerConfig::default()
    };
    let (messenger, rx) = Messenger::start(client.clone(), events, ds, Arc::new(StorePersister(store.clone())), mcfg).map_err(|e| io_err(format!("messenger: {e:?}")))?;
    messenger.set_sink(Arc::new(NoContent(store.clone())));
    loaded.apply_to(&messenger).map_err(|e| io_err(format!("state: {e:?}")))?;
    messenger.ensure_own_device_list().await;

    write_atomic(&cfg.state_dir.join(CARD_FILE), &format!("{card}\n"), 0o644)?;

    let activity = Arc::new(Mutex::new(match store.meta_get(ACTIVITY_KEY) {
        Ok(Some(b)) => Activity::decode(&b),
        _ => Activity::new(),
    }));
    let counters = Arc::new(Counters::default());
    let mut tasks = JoinSet::new();

    let bot = Bot::new(messenger.clone(), cfg.limits.clone(), max_contacts, activity.clone(), counters.clone());
    tasks.spawn(bot.run(rx));

    // Forget idle conversations and save the activity table.
    {
        let (m, a, st, every, ret) = (messenger.clone(), activity.clone(), store.clone(), cfg.maintenance_every, cfg.limits.retention);
        let evict_after = cfg.limits.evict_after;
        tasks.spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                let (c, g) = forget_idle(&m, &a, &ret).await;
                make_room(&m, &a, max_contacts, evict_after).await;
                if c + g > 0 {
                    eprintln!("forgot {c} idle contacts and {g} idle groups");
                }
                let blob = a.lock().ok().and_then(|mut a| a.take_dirty().then(|| a.encode()));
                if let Some(b) = blob {
                    let _ = st.meta_put(ACTIVITY_KEY, &b);
                }
            }
        });
    }

    if let Some(path) = cfg.status_file {
        let (m, c, n) = (messenger.clone(), client.clone(), counters.clone());
        tasks.spawn(async move {
            loop {
                // `tick_unix` stays in front: a reader that looks for `unix=` takes the last match.
                let line = format!(
                    "tick_unix={} unix={} links={}/{} contacts={} groups={} accepted_hour={}\n",
                    n.tick_unix.load(Ordering::Relaxed),
                    unix_now(),
                    c.connected_links().len(),
                    c.links().len(),
                    m.contacts().len(),
                    m.groups().len(),
                    n.accepted_hour()
                );
                let _ = write_atomic(&path, &line, 0o644);
                tokio::time::sleep(Duration::from_secs(20)).await;
            }
        });
    }

    Ok(Node { messenger, client, store, card, identity, counters, tasks })
}
