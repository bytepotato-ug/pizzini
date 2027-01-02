//! A headless stand-in for a reviewer with one device: it pastes the review contact's card, writes, sends a file and
//! opens a group, and checks that each step is answered (docs/REVIEW-CONTACT.md 8). The end to end tests run it against
//! local relays; `pizzini-review-probe` runs it against the real fleet over Tor.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pizzini_client_core::card::ContactCard;
use pizzini_client_core::client::{Client, ClientConfig, Timing};
use pizzini_client_core::connector::Connector;
use pizzini_client_core::envelope::Inner;
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{Messenger, MessengerConfig, MessengerEvent, Persister, SendOutcome, StoreSigner};
use pizzini_crypto_core::DeviceStore;
use tokio::sync::mpsc;

use crate::bot::NOTICE;

pub struct ProbeConfig {
    pub relays: Vec<RelayDescriptor>,
    pub connector: Arc<dyn Connector>,
    pub timing: Timing,
    /// The card text the reviewer would paste.
    pub card: String,
    /// How long each step may take.
    pub step_timeout: Duration,
    pub steps: Steps,
}

#[derive(Debug, Clone, Copy)]
pub struct Steps {
    pub text: bool,
    pub file: bool,
    pub group: bool,
}

impl Default for Steps {
    fn default() -> Self {
        Self { text: true, file: true, group: true }
    }
}

struct NoSave;

impl Persister for NoSave {
    fn persist(&self, snapshot: &[u8]) -> bool {
        !snapshot.is_empty()
    }
}

/// A probe client that is connected and has the bot as a contact: what the steps run on.
pub struct Probe {
    pub m: Messenger,
    pub rx: mpsc::Receiver<MessengerEvent>,
    pub client: Arc<Client>,
    pub bot: Vec<u8>,
}

impl Probe {
    /// Wait for an event `pick` accepts; everything before it is dropped.
    pub async fn wait<T>(&mut self, secs: Duration, what: &str, mut pick: impl FnMut(&Messenger, &MessengerEvent) -> Option<T>) -> Result<T, String> {
        let deadline = Instant::now() + secs;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, self.rx.recv()).await {
                Err(_) => return Err(format!("timed out waiting for {what}")),
                Ok(None) => return Err(format!("the event channel closed while waiting for {what}")),
                Ok(Some(ev)) => {
                    if let MessengerEvent::Received { receipt, needs_ack: true, .. } = &ev {
                        let _ = self.m.confirm_received(*receipt).await;
                    }
                    if let Some(t) = pick(&self.m, &ev) {
                        return Ok(t);
                    }
                }
            }
        }
    }

    pub async fn expect_chat(&mut self, secs: Duration, what: &str, needle: &str) -> Result<String, String> {
        let bot = self.bot.clone();
        let needle = needle.to_string();
        self.wait(secs, what, move |_, e| match e {
            MessengerEvent::Received { from, inner: Inner::Chat { text, .. }, .. } if *from == bot && text.contains(&needle) => Some(text.clone()),
            _ => None,
        })
        .await
    }
}

/// Connect, paste the card and wait until the pairing is complete. Returns the probe and the seconds it took.
pub async fn pair(cfg: &ProbeConfig) -> Result<(Probe, f64), String> {
    let card = ContactCard::validate(&cfg.card).map_err(|e| format!("the card is not valid: {e:?}"))?;
    let mut ds = DeviceStore::fresh().map_err(|e| format!("{e}"))?;
    if !ds.holds_pq_identity() && !ds.generate_pq_identity() {
        return Err("could not make the post-quantum identity".into());
    }
    let identity = ds.identity_public_bytes();
    let verify_key = ds.delivery_token_verify_key_bytes().map_err(|e| format!("{e}"))?;
    // What the scanner of the app does with the card: pin the list key fingerprint it carries.
    if let Some(fp) = card.list_fingerprint {
        ds.pin_list_fingerprint(&card.peer_id, &fp);
    }
    let ds = Arc::new(Mutex::new(ds));
    let (client, events) = Client::new(ClientConfig {
        peer_id: identity.clone(),
        verify_key,
        device_id: 1,
        hello_version: 3,
        signer: Arc::new(StoreSigner::new(ds.clone())),
        relays: cfg.relays.clone(),
        connector: cfg.connector.clone(),
        timing: cfg.timing.clone(),
        event_capacity: ClientConfig::DEFAULT_EVENT_CAPACITY,
    })
    .map_err(|e| format!("client config: {e:?}"))?;
    let client = Arc::new(client);
    client.connect();
    let mcfg = MessengerConfig { group_fanout_jitter_cap: Duration::ZERO, ..MessengerConfig::default() };
    let (m, rx) = Messenger::start(client.clone(), events, ds, Arc::new(NoSave), mcfg).map_err(|e| format!("messenger: {e:?}"))?;
    let mut p = Probe { m, rx, client, bot: card.peer_id.to_vec() };

    // One relay is enough to start; a STATUS answer proves it registered our route, and a bundle request sent before that is
    // dropped (PROTOCOL 7.6).
    let t = Instant::now() + cfg.step_timeout;
    while p.client.connected_links().is_empty() {
        if Instant::now() > t {
            return Err("no relay connected".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for link in p.client.connected_links() {
        link.request_status().await;
    }
    p.wait(cfg.step_timeout, "a relay status", |_, e| matches!(e, MessengerEvent::RelayStatus { .. }).then_some(())).await?;

    let started = Instant::now();
    p.m.add_contact_with_pq(&card.peer_id, card.pq_fingerprint).await.map_err(|e| format!("add contact: {e:?}"))?;
    let bot = p.bot.clone();
    p.wait(cfg.step_timeout, "the chain from the review contact", move |_, e| matches!(e, MessengerEvent::ChainInstalled { peer } if *peer == bot).then_some(())).await?;
    Ok((p, started.elapsed().as_secs_f64()))
}

/// The whole run. Each line of the result is one step that passed; an error names the step that did not.
pub async fn run(cfg: ProbeConfig) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let (mut p, secs) = pair(&cfg).await?;
    out.push(format!("paired in {secs:.1} s"));
    let bot = p.bot.clone();

    if cfg.steps.text {
        let sent = Instant::now();
        let phrase = "hello review contact";
        match p.m.send_text(&bot, phrase).await.map_err(|e| format!("send: {e:?}"))? {
            SendOutcome::Sent { relayed: true, .. } | SendOutcome::Queued => {}
            SendOutcome::Sent { relayed: false, .. } => return Err("no relay took the text".into()),
        }
        let reply = p.expect_chat(cfg.step_timeout, "the echo of the text", &format!("Echo: {phrase}")).await?;
        if !reply.contains(NOTICE) {
            return Err("the echo does not say that it is automatic".into());
        }
        out.push(format!("text echoed in {:.1} s", sent.elapsed().as_secs_f64()));
    }

    if cfg.steps.file {
        let sent = Instant::now();
        let data = b"a small file from the probe".to_vec();
        p.m.send_file(&bot, "probe.txt", Some("text/plain"), &data, None).await.map_err(|e| format!("send file: {e:?}"))?;
        p.expect_chat(cfg.step_timeout, "the confirmation of the file", "Received your file \"probe.txt\"").await?;
        out.push(format!("file confirmed in {:.1} s", sent.elapsed().as_secs_f64()));
    }

    if cfg.steps.group {
        let sent = Instant::now();
        let gid = p.m.create_group("Probe group", std::slice::from_ref(&bot)).await.map_err(|e| format!("create group: {e:?}"))?;
        // The bot says hello once it has joined; only then are the chains in place in both directions.
        let b2 = bot.clone();
        p.wait(cfg.step_timeout, "the review contact in the group", move |m, e| match e {
            MessengerEvent::RowAdded { scope, row_id } if scope.as_slice() == gid.as_slice() => m
                .rows(scope)
                .iter()
                .find(|r| r.id == *row_id && r.sender_peer_id.as_deref() == Some(b2.as_slice()))
                .map(|_| ()),
            _ => None,
        })
        .await?;
        p.m.send_group_text(&gid, "group hello", None).await.map_err(|e| format!("group text: {e:?}"))?;
        let b3 = bot.clone();
        p.wait(cfg.step_timeout, "the answer in the group", move |m, e| match e {
            MessengerEvent::RowAdded { scope, row_id } if scope.as_slice() == gid.as_slice() => m
                .rows(scope)
                .iter()
                .find(|r| r.id == *row_id && r.sender_peer_id.as_deref() == Some(b3.as_slice()) && r.text == crate::bot::group_text())
                .map(|_| ()),
            _ => None,
        })
        .await?;
        out.push(format!("group joined and answered in {:.1} s", sent.elapsed().as_secs_f64()));
    }
    Ok(out)
}
