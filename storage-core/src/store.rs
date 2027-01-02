//! The store the messenger commits to: one open database, a shadow of what was written, and `StateSink`.
//!
//! Every commit is ONE transaction (`BEGIN IMMEDIATE` to `COMMIT`) that holds the libsignal snapshot together with every
//! changed contact, outbox entry, group, conversation row, ledger entry and refresh log row. A failure rolls the whole
//! transaction back, leaves the shadow untouched and returns `false`, so the messenger sends nothing that depends on it.
//! The shadow (a 16 byte fingerprint per stored item) is what keeps a commit small: an unchanged contact, outbox entry or
//! row is not written again.
//!
//! Rows are only deleted when the messenger says so: an outbox entry or a group that is in the shadow and no longer in the
//! messenger, a row that is in the shadow of its scope and no longer in its log. A contact is never deleted by absence.

use std::collections::{HashMap, HashSet};
use std::ops::Deref;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex};

use pizzini_client_core::actions::{ChatLog, Row};
use pizzini_client_core::devices::directory::DeviceStateView;
use pizzini_client_core::group::ChatGroup;
use pizzini_client_core::issued::IssuedChain;
use pizzini_client_core::ledger::Ledger;
use pizzini_client_core::messenger::{Contact, Messenger, MessengerError};
use pizzini_client_core::outbox::OutboxEntry;
use pizzini_client_core::refresh::LogKind;
use pizzini_client_core::state::{StateSink, StateView};
use ring::digest::{Context, SHA256};
use zeroize::Zeroize;

use crate::db::Database;
use crate::error::{Error, Result};
use crate::rollback::{self, CounterStore, Status, Tracker, Verdict};
use crate::{repo, schema};

type Fp = [u8; 16];

/// A fingerprint builder: length prefixed fields into SHA-256, the first 16 bytes.
struct Hash(Context);

impl Hash {
    fn new() -> Self {
        Hash(Context::new(&SHA256))
    }
    fn b(&mut self, v: &[u8]) -> &mut Self {
        self.0.update(&(v.len() as u64).to_be_bytes());
        self.0.update(v);
        self
    }
    fn ob(&mut self, v: &Option<Vec<u8>>) -> &mut Self {
        match v {
            Some(x) => self.b(&[1]).b(x),
            None => self.b(&[0]),
        }
    }
    fn f(&mut self, v: f64) -> &mut Self {
        self.b(&v.to_bits().to_be_bytes())
    }
    fn of(&mut self, v: Option<f64>) -> &mut Self {
        match v {
            Some(x) => self.b(&[1]).f(x),
            None => self.b(&[0]),
        }
    }
    fn s(&mut self, v: &str) -> &mut Self {
        self.b(v.as_bytes())
    }
    fn n(&mut self, v: u64) -> &mut Self {
        self.b(&v.to_be_bytes())
    }
    fn done(self) -> Fp {
        let d = self.0.finish();
        let mut out = [0u8; 16];
        out.copy_from_slice(&d.as_ref()[..16]);
        out
    }
}

fn fp_contact(c: &Contact) -> Fp {
    let mut h = Hash::new();
    h.b(&c.identity).n(u64::from(c.blocked)).n(u64::from(c.session_established)).s(&c.display_name).n(u64::from(c.ttl_seconds));
    h.ob(&c.peer_verify_key).of(c.last_bundle_served_at).of(c.last_chain_served_at).n(c.read_receipts as u64);
    h.ob(&c.outbound_chain.as_ref().map(pizzini_client_core::token::encode_chain));
    h.done()
}

fn fp_outbox(e: &OutboxEntry) -> Fp {
    let mut h = Hash::new();
    h.b(&e.message_id).b(&e.recipient_peer_id).b(&e.sealed).b(&e.token).f(e.ttl).f(e.sent_at).n(u64::from(e.retries));
    h.of(e.delivered_at).of(e.failed_at).of(e.relayed_at).ob(&e.attachment_id);
    h.n(e.chunk_index.map_or(u64::MAX, u64::from)).n(e.chunk_count.map_or(u64::MAX, u64::from)).ob(&e.group_message_id).of(e.read_at);
    h.n(e.recipient_device.map_or(u64::MAX, u64::from));
    h.ob(&pizzini_client_core::outbox::encode_companions(e.companions.as_deref()));
    h.done()
}

fn fp_row(r: &Row) -> Fp {
    let mut h = Hash::new();
    h.s(&r.id).n(r.side as u64).n(r.kind as u64).s(&r.text).f(r.timestamp).ob(&r.message_id);
    match &r.attachment {
        Some(a) => {
            h.b(&[1]).b(&a.attachment_id).s(a.sandbox_path.as_deref().unwrap_or("")).n(u64::from(a.sandbox_path.is_some()));
            h.s(&a.filename).n(a.byte_size).s(&a.mime).s(&a.tier).n(u64::from(a.is_inbound));
        }
        None => {
            h.b(&[0]);
        }
    }
    h.ob(&r.sender_peer_id).ob(&r.group_message_id).ob(&r.reply_to).of(r.edited_at).of(r.deleted_at).ob(&r.ref_id).of(r.read_at);
    h.n(r.reactions.len() as u64);
    for re in &r.reactions {
        h.b(&re.reactor).s(&re.emoji).f(re.at);
    }
    h.done()
}

fn fp_group(g: &ChatGroup) -> Fp {
    let mut h = Hash::new();
    h.s(&format!("{g:?}"));
    h.done()
}

/// The fingerprint of one row of the register of issued chains (every column; the seed is not stored anywhere).
fn fp_issued(c: &IssuedChain) -> Fp {
    let mut h = Hash::new();
    h.b(&c.base_chain_id).b(&c.owner_identity).n(u64::from(c.owner_device)).b(&c.root).n(u64::from(c.length));
    h.n(u64::from(c.step_version)).n(u64::from(c.state.code())).n(c.issued_at as u64).n(c.changed_at as u64);
    h.done()
}

#[derive(Default)]
struct Shadow {
    contacts: HashMap<Vec<u8>, Fp>,
    outbox: HashMap<[u8; 16], Fp>,
    groups: HashMap<[u8; 16], Fp>,
    /// scope -> row id bytes -> fingerprint.
    rows: HashMap<Vec<u8>, HashMap<[u8; 16], Fp>>,
    refresh: HashSet<(Vec<u8>, i64, i64)>,
    /// What was last written of the linked devices state (stage 4).
    devices: Option<DeviceStateView>,
    /// What was last written of the refresh serve times, in the form of `chain_refresh::normalize`.
    chain_refresh: Vec<(Vec<u8>, Vec<i64>)>,
    issued: HashMap<[u8; 16], Fp>,
}

/// What a commit changed in the shadow, applied only after the transaction committed.
#[derive(Default)]
struct Delta {
    contacts: Vec<(Vec<u8>, Fp)>,
    outbox_set: Vec<([u8; 16], Fp)>,
    outbox_del: Vec<[u8; 16]>,
    groups_set: Vec<([u8; 16], Fp)>,
    groups_del: Vec<[u8; 16]>,
    rows_scope_set: Vec<(Vec<u8>, HashMap<[u8; 16], Fp>)>,
    rows_scope_del: Vec<Vec<u8>>,
    refresh: Vec<(Vec<u8>, i64, i64)>,
    devices: Option<DeviceStateView>,
    chain_refresh: Option<Vec<(Vec<u8>, Vec<i64>)>>,
    issued_set: Vec<([u8; 16], Fp)>,
    issued_del: Vec<[u8; 16]>,
}

/// What `Store::load_all` read, ready to hand to a messenger with [`Loaded::apply_to`].
#[derive(Default)]
pub struct Loaded {
    pub device_store: Option<Vec<u8>>,
    pub contacts: Vec<Contact>,
    pub outbox: Vec<OutboxEntry>,
    pub refresh_log: Vec<(Vec<u8>, LogKind, f64)>,
    pub groups: Vec<ChatGroup>,
    pub logs: Vec<(Vec<u8>, ChatLog)>,
    pub ledger: Ledger,
    /// The linked devices state (stage 4); trivial for an account without a second device.
    pub devices: DeviceStateView,
    /// Per contact, the times of the last chain refresh serves (seconds).
    pub chain_refresh_served: Vec<(Vec<u8>, Vec<f64>)>,
    /// The register of the chains this device issued.
    pub issued: Vec<IssuedChain>,
}

impl Loaded {
    /// Import everything into a fresh messenger. Nothing is sent. Fails on the first contact the messenger refuses, so
    /// the caller does not attach the store (a half imported state could delete what it did not take over).
    pub fn apply_to(&self, m: &Messenger) -> std::result::Result<(), MessengerError> {
        for c in &self.contacts {
            m.import_contact(c.clone())?;
        }
        for g in &self.groups {
            m.import_group(g.clone());
        }
        for (scope, log) in &self.logs {
            m.import_rows(scope, log.rows.clone());
        }
        m.import_ledger(self.ledger.clone());
        m.import_outbox(self.outbox.clone());
        m.import_refresh_log(self.refresh_log.clone());
        m.import_device_state(self.devices.clone());
        m.import_chain_refresh_served(self.chain_refresh_served.clone());
        m.import_issued(self.issued.clone());
        Ok(())
    }
}

type Clock = Box<dyn Fn() -> i64 + Send + Sync>;

pub struct Store {
    db: Mutex<Database>,
    shadow: Mutex<Shadow>,
    now_ms: Clock,
    /// The counter outside the database (rollback detection, `rollback.rs`); `None` for a store opened without one.
    tracker: Option<Tracker>,
    verdict: Verdict,
    /// How often a use of the connection ended, or the next one began, with a transaction still open that was rolled back.
    healed: AtomicU64,
}

/// The connection, locked. When it is let go after a use that changed rows, the generation of the database goes out to the
/// counter outside it (the commit is durable by then: every write of the store ends in its own `COMMIT`).
struct Locked<'a> {
    guard: std::sync::MutexGuard<'a, Database>,
    store: &'a Store,
}

impl Deref for Locked<'_> {
    type Target = Database;
    fn deref(&self) -> &Database {
        &self.guard
    }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        let conn = self.guard.conn();
        // No transaction reaches over the end of a use. One that is still open was never committed: roll it back, so the
        // next use does not write into it and report success for rows that no commit ever made durable.
        self.store.heal(conn);
        let Some(t) = &self.store.tracker else { return };
        // Still inside a transaction (the rollback failed): the generation is not committed, wait for a later use.
        if !conn.is_autocommit() {
            return;
        }
        let now = conn.total_changes() as i64;
        if t.seen_changes.swap(now, SeqCst) != now {
            if let Ok(Some(g)) = rollback::read_gen(conn) {
                t.push(g);
            }
        }
    }
}

fn system_now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

impl Store {
    /// Open (or create) the database and bring the schema to the current version. A database written by a newer build
    /// is refused with [`Error::NewerThanCode`] and left untouched.
    pub fn open(path: &Path, key: &[u8; 32]) -> Result<Store> {
        Self::open_with_clock(path, key, Box::new(system_now_ms))
    }

    pub fn open_with_clock(path: &Path, key: &[u8; 32], now_ms: Clock) -> Result<Store> {
        Self::open_inner(path, key, now_ms, None)
    }

    /// Open with the rollback guard (`rollback.rs`): the generation of the database is compared with `counter` and, when the
    /// database is older than what this device committed, every session is dropped before anything can use it. Read the outcome
    /// with [`Store::rollback_status`].
    pub fn open_guarded(path: &Path, key: &[u8; 32], counter: Arc<dyn CounterStore>) -> Result<Store> {
        Self::open_guarded_with_clock(path, key, counter, Box::new(system_now_ms))
    }

    pub fn open_guarded_with_clock(path: &Path, key: &[u8; 32], counter: Arc<dyn CounterStore>, now_ms: Clock) -> Result<Store> {
        Self::open_inner(path, key, now_ms, Some(counter))
    }

    fn open_inner(path: &Path, key: &[u8; 32], now_ms: Clock, counter: Option<Arc<dyn CounterStore>>) -> Result<Store> {
        let db = Database::open(path, key)?;
        schema::migrate(db.conn())?;
        let conn = db.conn();
        let found = rollback::read_gen(conn)?;
        let verdict = match &counter {
            Some(c) => rollback::decide(found, c.load(), rollback::has_identity(conn)?),
            None => Verdict::InSync,
        };
        // The row first, then the triggers that raise it: from here on every write is counted, guarded open or not.
        rollback::ensure_row(conn, 0)?;
        rollback::install_triggers(conn)?;
        let tracker = counter.map(Tracker::new);
        let store = Store { db: Mutex::new(db), shadow: Mutex::new(Shadow::default()), now_ms, tracker, verdict, healed: AtomicU64::new(0) };
        if store.tracker.is_some() {
            if let Verdict::Regressed { database, seen } = verdict {
                store.fail_safe(database, seen)?;
            }
            // The baseline: what the counter holds from now on is what this database holds.
            if let Some(t) = &store.tracker {
                let (g, n) = store.with_db(|db| Ok((rollback::read_gen(db.conn())?, db.conn().total_changes() as i64)))?;
                if let Some(g) = g {
                    t.push(g);
                }
                t.seen_changes.store(n, SeqCst);
            }
        }
        Ok(store)
    }

    /// A database that is older than this device's own commits: drop every session (the steps of a restored backup), owe a
    /// session refresh towards every contact and keep a notice for the user. All in one transaction.
    fn fail_safe(&self, database: Option<u64>, seen: Option<u64>) -> Result<()> {
        // The new baseline lies above every generation this device ever wrote down, so no older copy (this one again, or another one
        // from between) can pass later as "in sync".
        let floor = database.unwrap_or(0).max(seen.unwrap_or(0)) + 1;
        let notice = format!("{},{},{}", (self.now_ms)(), database.map_or(-1, |d| d as i64), seen.map_or(-1, |s| s as i64));
        // One transaction: the dropped sessions, the baseline, the notice and the task become durable together. The baseline is what
        // makes the next open "in sync", so it must never be written without the notice and the task, and a crash before the commit
        // leaves everything as it was (the next open finds the same rollback and does it all again).
        if let Some(t) = &self.tracker {
            t.held.store(true, SeqCst);
        }
        self.with_db(|db| {
            let conn = db.conn();
            conn.execute_batch("BEGIN IMMEDIATE;")?;
            let run = || -> Result<()> {
                Self::invalidate_in_tx(conn)?;
                rollback::ensure_row(conn, floor)?;
                repo::meta_put(conn, rollback::NOTICE_KEY, notice.as_bytes())?;
                repo::meta_put(conn, rollback::TASK_KEY, b"restore")?;
                Ok(())
            };
            match run() {
                Ok(()) => {
                    repo::commit(conn)?;
                    // The baseline is durable: the outside value may follow it now (the use ends right after this).
                    if let Some(t) = &self.tracker {
                        t.held.store(false, SeqCst);
                    }
                    Ok(())
                }
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    Err(e)
                }
            }
        })?;
        self.reset_shadow();
        Ok(())
    }

    /// What the comparison at open found, and what is still owed. Cheap: two meta reads.
    pub fn rollback_status(&self) -> Result<Status> {
        let (notice, task) = self.with_db(|db| {
            Ok((repo::meta_get(db.conn(), rollback::NOTICE_KEY)?.is_some(), repo::meta_get(db.conn(), rollback::TASK_KEY)?.is_some()))
        })?;
        Ok(Status {
            verdict: self.verdict,
            notice_pending: notice,
            task_pending: task,
            counter_failing: self.tracker.as_ref().map_or(false, |t| t.failing.load(SeqCst)),
        })
    }

    /// The notice was shown.
    pub fn rollback_notice_seen(&self) -> Result<()> {
        self.meta_delete(rollback::NOTICE_KEY)
    }

    /// The session refresh towards every contact is done.
    pub fn rollback_task_done(&self) -> Result<()> {
        self.meta_delete(rollback::TASK_KEY)
    }

    /// The generation of the database now (tests and diagnostics).
    pub fn generation(&self) -> Result<Option<u64>> {
        self.with_db(|db| rollback::read_gen(db.conn()))
    }

    pub fn meta_delete(&self, key: &str) -> Result<()> {
        self.lock().conn().execute("DELETE FROM meta WHERE key = ?1", [key])?;
        Ok(())
    }

    /// Open with a key the caller owns and wipe the local copy. Convenience for hosts that hold the key in a `Vec`.
    pub fn open_zeroizing(path: &Path, mut key: Vec<u8>) -> Result<Store> {
        let r = (|| {
            let k: [u8; 32] = key.as_slice().try_into().map_err(|_| Error::Invalid("the database key is 32 bytes"))?;
            let r = Store::open(path, &k);
            let mut k = k;
            k.zeroize();
            r
        })();
        key.zeroize();
        r
    }

    fn lock(&self) -> Locked<'_> {
        let locked = Locked { guard: self.db.lock().unwrap_or_else(|e| e.into_inner()), store: self };
        // A use that was cut short (a panic past the drop is the other way in) must not hand its transaction on.
        self.heal(locked.guard.conn());
        locked
    }

    /// Roll back a transaction left open on the connection and count it. Nothing that stood in it counts as written.
    fn heal(&self, conn: &rusqlite::Connection) {
        if !conn.is_autocommit() {
            let _ = conn.execute_batch("ROLLBACK;");
            self.healed.fetch_add(1, SeqCst);
        }
    }

    /// How many open transactions were rolled back instead of being left on the connection (diagnostics and tests; a
    /// value above zero means a commit failed or a use ended without one).
    pub fn healed_transactions(&self) -> u64 {
        self.healed.load(SeqCst)
    }

    /// Run `f` with the connection (read access for the host: counts, meta values, integrity).
    pub fn with_db<T>(&self, f: impl FnOnce(&Database) -> Result<T>) -> Result<T> {
        f(&self.lock())
    }

    /// Forget what was written (the shadow of fingerprints). Called after the database was replaced by a snapshot import
    /// (`snapshot`): the next `load_all` records the imported rows again.
    pub fn reset_shadow(&self) {
        *self.shadow.lock().unwrap_or_else(|e| e.into_inner()) = Shadow::default();
    }

    pub fn user_version(&self) -> Result<i32> {
        schema::user_version(self.lock().conn())
    }

    pub fn rekey(&self, new_key: &[u8; 32]) -> Result<()> {
        self.lock().rekey(new_key)
    }

    pub fn meta_get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        repo::meta_get(self.lock().conn(), key)
    }

    pub fn meta_put(&self, key: &str, value: &[u8]) -> Result<()> {
        repo::meta_put(self.lock().conn(), key, value)
    }

    pub fn load_device_store(&self) -> Result<Option<Vec<u8>>> {
        repo::load_device_store(self.lock().conn())
    }

    pub fn save_device_store(&self, blob: &[u8]) -> Result<()> {
        repo::save_device_store(self.lock().conn(), blob, (self.now_ms)())
    }

    /// Read everything the messenger keeps and remember it as written.
    pub fn load_all(&self) -> Result<Loaded> {
        let db = self.lock();
        let conn = db.conn();
        let mut shadow = Shadow::default();
        let contacts = repo::load_contacts(conn)?;
        for c in &contacts {
            shadow.contacts.insert(c.identity.clone(), fp_contact(c));
        }
        let outbox = repo::load_outbox(conn)?;
        for e in &outbox {
            shadow.outbox.insert(e.message_id, fp_outbox(e));
        }
        let groups = repo::load_groups(conn)?;
        for g in &groups {
            shadow.groups.insert(g.id, fp_group(g));
        }
        let mut logs = Vec::new();
        for scope in repo::log_scopes(conn)? {
            let log = repo::load_log(conn, &scope)?;
            let mut rows = HashMap::new();
            for r in &log.rows {
                rows.insert(repo::row_id_bytes(&r.id), fp_row(r));
            }
            shadow.rows.insert(scope.clone(), rows);
            logs.push((scope, log));
        }
        let refresh_log = repo::load_refresh_log(conn)?;
        for (peer, kind, at) in &refresh_log {
            shadow.refresh.insert((peer.clone(), if *kind == LogKind::Initiated { 0 } else { 1 }, repo::ms(*at)));
        }
        let ledger = repo::load_ledger(conn)?;
        let device_store = repo::load_device_store(conn)?;
        let devices = crate::devices::load(conn)?;
        shadow.devices = Some(devices.clone());
        let chain_refresh = crate::chain_refresh::load(conn)?;
        shadow.chain_refresh = chain_refresh.clone();
        let chain_refresh_served = chain_refresh.into_iter().map(|(i, t)| (i, t.into_iter().map(|m| m as f64 / 1000.0).collect())).collect();
        let issued = repo::load_issued(conn)?;
        for c in &issued {
            shadow.issued.insert(c.base_chain_id, fp_issued(c));
        }
        *self.shadow.lock().unwrap_or_else(|e| e.into_inner()) = shadow;
        Ok(Loaded { device_store, contacts, outbox, refresh_log, groups, logs, ledger, devices, chain_refresh_served, issued })
    }

    fn commit_inner(&self, snapshot: Option<&[u8]>, view: &StateView, meta: Option<(&str, &[u8])>) -> Result<Delta> {
        let db = self.lock();
        let conn = db.conn();
        let now = (self.now_ms)();
        let shadow = self.shadow.lock().unwrap_or_else(|e| e.into_inner());
        let mut d = Delta::default();
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let mut run = || -> Result<()> {
            if let Some(s) = snapshot {
                repo::save_device_store(conn, s, now)?;
            }
            if let Some((k, v)) = meta {
                repo::meta_put(conn, k, v)?;
            }
            for c in &view.contacts {
                let f = fp_contact(c);
                if shadow.contacts.get(&c.identity) != Some(&f) {
                    repo::upsert_contact(conn, c, now)?;
                    d.contacts.push((c.identity.clone(), f));
                }
            }
            // Groups before logs: a group log needs its group row.
            if let Some(groups) = &view.groups {
                let live: HashSet<[u8; 16]> = groups.iter().map(|g| g.id).collect();
                for g in groups {
                    let f = fp_group(g);
                    if shadow.groups.get(&g.id) != Some(&f) {
                        repo::upsert_group(conn, g, now)?;
                        d.groups_set.push((g.id, f));
                    }
                }
                for gone in shadow.groups.keys().filter(|k| !live.contains(*k)) {
                    repo::delete_group(conn, gone)?;
                    d.groups_del.push(*gone);
                }
            }
            for (scope, log) in &view.logs {
                match log {
                    Some(log) => {
                        // A log is stored only under a contact or a group row that exists (a foreign key of the schema).
                        let owner_exists = match scope.len() {
                            33 => repo::contact_id(conn, scope)?.is_some(),
                            16 => conn.query_row("SELECT 1 FROM groups WHERE id = ?1", [scope.as_slice()], |_| Ok(())).is_ok(),
                            _ => false,
                        };
                        if !owner_exists {
                            continue;
                        }
                        let old = shadow.rows.get(scope);
                        let mut now_rows: HashMap<[u8; 16], Fp> = HashMap::new();
                        let mut newest = i64::MIN;
                        for r in &log.rows {
                            let id = repo::row_id_bytes(&r.id);
                            let f = fp_row(r);
                            if old.and_then(|o| o.get(&id)) != Some(&f) {
                                repo::upsert_row(conn, scope, r)?;
                            }
                            now_rows.insert(id, f);
                            newest = newest.max(repo::ms(r.timestamp));
                        }
                        if let Some(old) = old {
                            for id in old.keys().filter(|k| !now_rows.contains_key(*k)) {
                                repo::delete_row(conn, id)?;
                            }
                        }
                        if newest > i64::MIN {
                            repo::touch_last_message(conn, scope, newest)?;
                        }
                        d.rows_scope_set.push((scope.clone(), now_rows));
                    }
                    None => {
                        if scope.len() == 33 || scope.len() == 16 {
                            // The log was removed: its rows (and for a group, the group itself cascades) go.
                            if let Ok(ids) = repo::row_ids(conn, scope) {
                                for id in ids {
                                    repo::delete_row(conn, &id)?;
                                }
                            }
                        }
                        d.rows_scope_del.push(scope.clone());
                    }
                }
            }
            let live_out: HashSet<[u8; 16]> = view.outbox.iter().map(|e| e.message_id).collect();
            for e in &view.outbox {
                let f = fp_outbox(e);
                if shadow.outbox.get(&e.message_id) != Some(&f) {
                    repo::upsert_outbox(conn, e)?;
                    d.outbox_set.push((e.message_id, f));
                }
            }
            for gone in shadow.outbox.keys().filter(|k| !live_out.contains(*k)) {
                repo::delete_outbox(conn, gone)?;
                d.outbox_del.push(*gone);
            }
            if let Some(l) = &view.ledger {
                repo::save_ledger(conn, l)?;
            }
            if let Some(dv) = &view.devices {
                if shadow.devices.as_ref() != Some(dv) {
                    crate::devices::save(conn, dv, now)?;
                    d.devices = Some(dv.clone());
                }
            }
            let served = crate::chain_refresh::normalize(&view.chain_refresh_served);
            if served != shadow.chain_refresh {
                crate::chain_refresh::save(conn, &shadow.chain_refresh, &served)?;
                d.chain_refresh = Some(served);
            }
            // The register is handed out whole: changed rows are written, rows that are gone (aged out) are deleted.
            let live_issued: HashSet<[u8; 16]> = view.issued.iter().map(|c| c.base_chain_id).collect();
            for c in &view.issued {
                let f = fp_issued(c);
                if shadow.issued.get(&c.base_chain_id) != Some(&f) {
                    repo::upsert_issued(conn, c)?;
                    d.issued_set.push((c.base_chain_id, f));
                }
            }
            for gone in shadow.issued.keys().filter(|k| !live_issued.contains(*k)) {
                repo::delete_issued(conn, gone)?;
                d.issued_del.push(*gone);
            }
            let fresh: Vec<_> = view
                .refresh_log
                .iter()
                .filter(|(p, k, at)| !shadow.refresh.contains(&(p.clone(), if *k == LogKind::Initiated { 0 } else { 1 }, repo::ms(*at))))
                .cloned()
                .collect();
            repo::save_refresh_log(conn, &fresh, now)?;
            for (p, k, at) in &fresh {
                d.refresh.push((p.clone(), if *k == LogKind::Initiated { 0 } else { 1 }, repo::ms(*at)));
            }
            Ok(())
        };
        match run() {
            Ok(()) => {
                repo::commit(conn)?;
                Ok(d)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    fn apply_delta(&self, d: Delta) {
        let mut s = self.shadow.lock().unwrap_or_else(|e| e.into_inner());
        for (k, f) in d.contacts {
            s.contacts.insert(k, f);
        }
        for (k, f) in d.outbox_set {
            s.outbox.insert(k, f);
        }
        for k in d.outbox_del {
            s.outbox.remove(&k);
        }
        for (k, f) in d.groups_set {
            s.groups.insert(k, f);
        }
        for k in d.groups_del {
            s.groups.remove(&k);
            s.rows.remove(k.as_slice());
        }
        for (scope, rows) in d.rows_scope_set {
            s.rows.insert(scope, rows);
        }
        for scope in d.rows_scope_del {
            s.rows.remove(&scope);
        }
        for k in d.refresh {
            s.refresh.insert(k);
        }
        if d.devices.is_some() {
            s.devices = d.devices;
        }
        if let Some(c) = d.chain_refresh {
            s.chain_refresh = c;
        }
        for (k, f) in d.issued_set {
            s.issued.insert(k, f);
        }
        for k in d.issued_del {
            s.issued.remove(&k);
        }
    }

    /// The commit the messenger calls through [`StateSink`], with the error kept.
    pub fn commit_state(&self, snapshot: Option<&[u8]>, view: &StateView) -> Result<()> {
        let delta = self.commit_inner(snapshot, view, None)?;
        self.apply_delta(delta);
        Ok(())
    }

    /// [`Store::commit_state`] plus one `meta` row in the same transaction (a marker that a one time import is done).
    pub fn commit_with_mark(&self, snapshot: Option<&[u8]>, view: &StateView, key: &str, value: &[u8]) -> Result<()> {
        let delta = self.commit_inner(snapshot, view, Some((key, value)))?;
        self.apply_delta(delta);
        Ok(())
    }
}

impl StateSink for Store {
    fn commit(&self, snapshot: Option<&[u8]>, view: &StateView) -> bool {
        self.commit_state(snapshot, view).is_ok()
    }
}
