//! The SQLCipher store through UniFFI (docs/ANDROID.md stage 3).
//!
//! `PizziniStorage` opens the database the iOS app also uses (same file format, schema and migrations, crate
//! `pizzini-storage`). The host passes the 32 byte database key; it never reaches Keystore or Keychain from here and the
//! copies Rust holds are wiped. `PizziniMessenger.with_storage` then runs the messenger on it: the ratchet snapshot, the
//! contacts, the outbox, the rows, the groups and the ledger are committed in one transaction before a ciphertext leaves
//! and before a received message is announced, and everything is loaded again at the next start.
//!
//! `import_legacy` moves the data of the interim persistence (sealed files holding `export_rows`, `export_group`,
//! `export_ledger`, `contact_states` and a snapshot) into the database once.

use std::path::Path;
use std::sync::Arc;

use pizzini_client_core::state::StateView;
use pizzini_storage::{CounterRead, CounterStore, Error as StorageError, RollbackVerdict, Store};
use zeroize::Zeroize;

use crate::backup::HostError;
use crate::messaging::{contact_from_state, ContactStateRecord};
use crate::{invalid, persist, PizziniError};

pub(crate) fn storage_error(e: StorageError) -> PizziniError {
    match e {
        StorageError::WrongKeyOrNotADatabase => PizziniError::StorageWrongKey,
        StorageError::Corrupted(_) => PizziniError::StorageCorrupt,
        StorageError::NewerThanCode { on_disk, code } => PizziniError::StorageNewer { on_disk, code },
        StorageError::Invalid(r) => invalid(r),
        StorageError::Sqlite(_) | StorageError::Io(_) => PizziniError::Internal,
    }
}

/// The key of the database, 32 bytes, wiped when the caller's vector is dropped here.
fn key32(mut key: Vec<u8>) -> Result<[u8; 32], PizziniError> {
    let r = <[u8; 32]>::try_from(key.as_slice()).map_err(|_| invalid("the database key must be 32 bytes"));
    key.zeroize();
    r
}

/// One conversation log of the interim persistence: `scope` is a contact identity (33 bytes) or a group id (16 bytes),
/// `blob` what `export_rows` returned.
#[derive(Debug, Clone, uniffi::Record)]
pub struct LegacyRows {
    pub scope: Vec<u8>,
    pub blob: Vec<u8>,
}

/// Everything the interim persistence of the Android app holds.
#[derive(Debug, Clone, uniffi::Record)]
pub struct LegacyState {
    /// The libsignal snapshot (`PizziniStore.snapshot`).
    pub snapshot: Vec<u8>,
    pub contacts: Vec<ContactStateRecord>,
    pub rows: Vec<LegacyRows>,
    /// Blobs of `export_group`.
    pub groups: Vec<Vec<u8>>,
    /// The blob of `export_ledger`, empty when there is none.
    pub ledger: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct LegacyImportReport {
    /// False when the data had been imported before: nothing was written.
    pub imported: bool,
    pub contacts: u32,
    pub groups: u32,
    pub conversations: u32,
    pub rows: u32,
}

const LEGACY_MARK: &str = "pizzini.legacy_import.android.v1";

// ───── Rollback detection (storage-core `rollback.rs`) ─────────────────

/// What the host's counter holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RollbackCounterRead {
    /// Nothing was stored yet.
    Missing,
    Value { generation: u64 },
    /// Something is there that cannot be authenticated (a changed file, a Keystore key that is gone).
    Invalid,
}

/// The number the host keeps OUTSIDE the database, where a copy of the database does not reach (on Android a file signed with a
/// Keystore key). `store` is called after each commit that changed something, on the thread that committed.
#[uniffi::export(with_foreign)]
pub trait RollbackCounterHost: Send + Sync {
    fn load(&self) -> Result<RollbackCounterRead, HostError>;
    /// Durable when it returns. May lower the value (after a detected rollback the database is the new baseline).
    fn store(&self, generation: u64) -> Result<(), HostError>;
}

struct HostCounter(Arc<dyn RollbackCounterHost>);

impl CounterStore for HostCounter {
    fn load(&self) -> CounterRead {
        match self.0.load() {
            Ok(RollbackCounterRead::Missing) => CounterRead::Missing,
            Ok(RollbackCounterRead::Value { generation }) => CounterRead::Value(generation),
            // A host that cannot say is a host that cannot vouch: the same as a value that does not verify.
            Ok(RollbackCounterRead::Invalid) | Err(_) => CounterRead::Invalid,
        }
    }
    fn store(&self, generation: u64) -> Result<(), String> {
        self.0.store(generation).map_err(|e| e.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RollbackVerdictRecord {
    /// A new, wiped or older (pre guard) database: the counter now follows it.
    Initialized,
    InSync,
    /// The database was ahead of the counter (a crash between commit and counter write). No alarm.
    CaughtUp,
    /// The database is older than what this device committed. Every session was dropped; a session refresh towards every contact is
    /// owed (`post_import_run(Restore)`) and a notice is waiting.
    Regressed,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RollbackStatusRecord {
    pub verdict: RollbackVerdictRecord,
    /// Generation of the database found at open (`None` = it had none), only set with `Regressed`.
    pub database_generation: Option<u64>,
    /// Generation the counter held (`None` = it held nothing readable), only set with `Regressed`.
    pub seen_generation: Option<u64>,
    /// The notice has not been shown yet (`rollback_notice_seen` clears it).
    pub notice_pending: bool,
    /// The session refresh towards every contact is still owed (`rollback_task_done` clears it).
    pub task_pending: bool,
    /// The last write to the counter failed: the protection is off until one works.
    pub counter_failing: bool,
}

#[derive(uniffi::Object)]
pub struct PizziniStorage {
    pub(crate) store: Arc<Store>,
}

#[uniffi::export]
impl PizziniStorage {
    /// Open or create the database at `path` and bring its schema to the current version. `key` is the 32 byte
    /// database key (on iOS the Argon2id output of a hardware wrapped seed). A wrong key is `StorageWrongKey`, a database
    /// from a newer build `StorageNewer` (nothing is changed then).
    #[uniffi::constructor]
    pub fn open(path: String, key: Vec<u8>) -> Result<Arc<Self>, PizziniError> {
        let mut k = key32(key)?;
        let r = Store::open(Path::new(&path), &k);
        k.zeroize();
        Ok(Arc::new(Self { store: Arc::new(r.map_err(storage_error)?) }))
    }

    /// [`PizziniStorage::open`] with rollback detection: the generation of the database is compared with `counter` (kept outside
    /// the data directory) and the counter follows every commit. When the database is older than what this device committed, every
    /// session is dropped before this returns and `rollback_status` says what is owed.
    #[uniffi::constructor]
    pub fn open_guarded(path: String, key: Vec<u8>, counter: Arc<dyn RollbackCounterHost>) -> Result<Arc<Self>, PizziniError> {
        let mut k = key32(key)?;
        let r = Store::open_guarded(Path::new(&path), &k, Arc::new(HostCounter(counter)));
        k.zeroize();
        Ok(Arc::new(Self { store: Arc::new(r.map_err(storage_error)?) }))
    }

    pub fn rollback_status(&self) -> Result<RollbackStatusRecord, PizziniError> {
        let st = self.store.rollback_status().map_err(storage_error)?;
        let (verdict, database_generation, seen_generation) = match st.verdict {
            RollbackVerdict::Initialized => (RollbackVerdictRecord::Initialized, None, None),
            RollbackVerdict::InSync => (RollbackVerdictRecord::InSync, None, None),
            RollbackVerdict::CaughtUp => (RollbackVerdictRecord::CaughtUp, None, None),
            RollbackVerdict::Regressed { database, seen } => (RollbackVerdictRecord::Regressed, database, seen),
        };
        Ok(RollbackStatusRecord {
            verdict,
            database_generation,
            seen_generation,
            notice_pending: st.notice_pending,
            task_pending: st.task_pending,
            counter_failing: st.counter_failing,
        })
    }

    /// The user has seen the notice.
    pub fn rollback_notice_seen(&self) -> Result<(), PizziniError> {
        self.store.rollback_notice_seen().map_err(storage_error)
    }

    /// The session refresh towards every contact is done (`post_import_run` returned true).
    pub fn rollback_task_done(&self) -> Result<(), PizziniError> {
        self.store.rollback_task_done().map_err(storage_error)
    }

    pub fn schema_version(&self) -> Result<i32, PizziniError> {
        self.store.user_version().map_err(storage_error)
    }

    /// Re-encrypt the whole database under `new_key` (the weekly key rotation of the iOS app). On an error close and
    /// open again with the OLD key.
    pub fn rekey(&self, new_key: Vec<u8>) -> Result<(), PizziniError> {
        let mut k = key32(new_key)?;
        let r = self.store.rekey(&k);
        k.zeroize();
        r.map_err(storage_error)
    }

    /// Every page verifies (HMAC) and the b-trees are sound.
    pub fn integrity_ok(&self) -> Result<bool, PizziniError> {
        self.store
            .with_db(|db| Ok(db.cipher_integrity_check()?.is_empty() && db.integrity_check()? == vec!["ok".to_string()]))
            .map_err(storage_error)
    }

    /// The libsignal snapshot, `None` before the first save.
    pub fn load_device_store(&self) -> Result<Option<Vec<u8>>, PizziniError> {
        self.store.load_device_store().map_err(storage_error)
    }

    pub fn save_device_store(&self, snapshot: Vec<u8>) -> Result<(), PizziniError> {
        self.store.save_device_store(&snapshot).map_err(storage_error)
    }

    pub fn meta_get(&self, key: String) -> Result<Option<Vec<u8>>, PizziniError> {
        self.store.meta_get(&key).map_err(storage_error)
    }

    pub fn meta_put(&self, key: String, value: Vec<u8>) -> Result<(), PizziniError> {
        self.store.meta_put(&key, &value).map_err(storage_error)
    }

    /// Move the data of the interim persistence into the database, in ONE transaction. Safe to call again: after the first
    /// success it writes nothing and reports `imported: false`. An error leaves the database as it was.
    pub fn import_legacy(&self, legacy: LegacyState) -> Result<LegacyImportReport, PizziniError> {
        if self.store.meta_get(LEGACY_MARK).map_err(storage_error)?.is_some() {
            return Ok(LegacyImportReport { imported: false, contacts: 0, groups: 0, conversations: 0, rows: 0 });
        }
        let decoded = decode_legacy(&legacy)?;
        let report = LegacyImportReport {
            imported: true,
            contacts: decoded.view.contacts.len() as u32,
            groups: decoded.groups.len() as u32,
            conversations: decoded.view.logs.len() as u32,
            rows: decoded.rows,
        };
        let mut view = decoded.view;
        view.groups = Some(decoded.groups);
        let snapshot = if legacy.snapshot.is_empty() { None } else { Some(legacy.snapshot.as_slice()) };
        self.store.commit_with_mark(snapshot, &view, LEGACY_MARK, b"1").map_err(storage_error)?;
        Ok(report)
    }

    /// How many items of each kind the database holds, counted in the file (the host calls it on a freshly opened
    /// connection to see what really reached the disk).
    pub fn stored_counts(&self) -> Result<StoredCounts, PizziniError> {
        self.store
            .with_db(|db| {
                let n = |sql: &str| -> pizzini_storage::Result<u32> { Ok(db.conn().query_row(sql, [], |r| r.get::<_, i64>(0))? as u32) };
                Ok(StoredCounts {
                    contacts: n("SELECT COUNT(*) FROM contacts")?,
                    groups: n("SELECT COUNT(*) FROM groups")?,
                    conversations: n(
                        "SELECT COUNT(*) FROM (SELECT contact_id FROM messages WHERE contact_id IS NOT NULL GROUP BY contact_id
                                               UNION ALL SELECT group_id FROM messages WHERE group_id IS NOT NULL GROUP BY group_id)",
                    )?,
                    messages: n("SELECT COUNT(*) FROM messages")?,
                    reactions: n("SELECT COUNT(*) FROM message_reactions")?,
                    outbox: n("SELECT COUNT(*) FROM outbox")?,
                })
            })
            .map_err(storage_error)
    }

    /// Read the database back through the loaders the messenger uses and compare it with `legacy` (the blobs that went into
    /// `import_legacy`): the snapshot byte for byte, every contact, every group, every row of every conversation (id, text,
    /// time to the millisecond, message ids, edit and delete marks, reactions, attachment id) and the size of the ledger.
    /// Returns what differs, an empty list when the import is complete. The strings name counts, never message text.
    pub fn verify_legacy(&self, legacy: LegacyState) -> Result<Vec<String>, PizziniError> {
        let decoded = decode_legacy(&legacy)?;
        let loaded = self.store.load_all().map_err(storage_error)?;
        let mut bad = Vec::new();
        if !legacy.snapshot.is_empty() && loaded.device_store.as_deref() != Some(legacy.snapshot.as_slice()) {
            bad.push("the libsignal snapshot differs".to_string());
        }
        // The database keeps times to the millisecond (and the device-only member set in memory): compare what it can hold.
        let ms = |t: f64| (t * 1000.0).round() as i64;
        let to_ms = |t: f64| ms(t) as f64 / 1000.0;
        let norm_contact = |c: &pizzini_client_core::messenger::Contact| {
            let mut c = c.clone();
            c.last_bundle_served_at = c.last_bundle_served_at.map(to_ms);
            c.last_chain_served_at = c.last_chain_served_at.map(to_ms);
            c
        };
        let norm_group = |g: &pizzini_client_core::group::ChatGroup| {
            let mut g = g.clone();
            g.created_at = to_ms(g.created_at);
            g.last_rotated_at = to_ms(g.last_rotated_at);
            g.skdm_device_recipients.clear();
            // The members are a set: the database lists them by identity, the interim blob in the order they were added.
            g.members.sort_by_key(|m| m.peer_id);
            g
        };
        if loaded.contacts.len() != decoded.view.contacts.len() {
            bad.push(format!("contacts: {} stored, {} expected", loaded.contacts.len(), decoded.view.contacts.len()));
        }
        for c in &decoded.view.contacts {
            match loaded.contacts.iter().find(|l| l.identity == c.identity) {
                None => bad.push("a contact is missing".to_string()),
                Some(l) if norm_contact(l) != norm_contact(c) => bad.push("a contact differs".to_string()),
                Some(_) => {}
            }
        }
        let mut want_groups: Vec<_> = decoded.groups.iter().map(norm_group).collect();
        want_groups.sort_by_key(|g| g.id);
        let mut have_groups: Vec<_> = loaded.groups.iter().map(norm_group).collect();
        have_groups.sort_by_key(|g| g.id);
        if want_groups.len() != have_groups.len() {
            bad.push(format!("groups: {} stored, {} expected", have_groups.len(), want_groups.len()));
        } else {
            for (w, h) in want_groups.iter().zip(&have_groups) {
                let fields = group_diff(w, h);
                if !fields.is_empty() {
                    bad.push(format!("a group differs in {}", fields.join(", ")));
                }
            }
        }
        let want_ledger = decoded.view.ledger.clone().unwrap_or_default();
        if loaded.ledger.tombstones().len() != want_ledger.tombstones().len() || loaded.ledger.pending().len() != want_ledger.pending().len() {
            bad.push("the ledger has another size".to_string());
        }
        for (scope, log) in &decoded.view.logs {
            let Some(want) = log else { continue };
            let Some((_, have)) = loaded.logs.iter().find(|(s, _)| s == scope) else {
                if !want.rows.is_empty() {
                    bad.push(format!("a conversation of {} rows is missing", want.rows.len()));
                }
                continue;
            };
            if have.rows.len() != want.rows.len() {
                bad.push(format!("a conversation has {} rows stored, {} expected", have.rows.len(), want.rows.len()));
                continue;
            }
            for w in &want.rows {
                // A row id of the interim persistence has 24 hex digits; the database keeps 16 bytes (four zero bytes added).
                let id = if w.id.len() == 24 { format!("{}00000000", w.id) } else { w.id.clone() };
                let Some(h) = have.rows.iter().find(|h| h.id == id) else {
                    bad.push("a row is missing".to_string());
                    continue;
                };
                let same = h.text == w.text
                    && ms(h.timestamp) == ms(w.timestamp)
                    && h.side == w.side
                    && h.kind == w.kind
                    && h.message_id == w.message_id
                    && h.sender_peer_id == w.sender_peer_id
                    && h.group_message_id == w.group_message_id
                    && h.reply_to == w.reply_to
                    && h.ref_id == w.ref_id
                    && h.edited_at.map(ms) == w.edited_at.map(ms)
                    && h.deleted_at.map(ms) == w.deleted_at.map(ms)
                    && h.reactions.len() == w.reactions.len()
                    && h.reactions.iter().zip(&w.reactions).all(|(a, b)| a.reactor == b.reactor && a.emoji == b.emoji)
                    && h.attachment.as_ref().map(|a| &a.attachment_id) == w.attachment.as_ref().map(|a| &a.attachment_id);
                if !same {
                    bad.push("a row differs".to_string());
                }
            }
        }
        Ok(bad)
    }
}

/// The id of the group a blob of `export_group` holds (the host needs it to find the rows of that group).
#[uniffi::export]
pub fn legacy_group_id(blob: Vec<u8>) -> Result<Vec<u8>, PizziniError> {
    persist::decode_group(&blob).map(|g| g.id.to_vec()).map_err(|e| invalid(e.0))
}

/// The names of the fields in which two groups differ (never their content).
fn group_diff(w: &pizzini_client_core::group::ChatGroup, h: &pizzini_client_core::group::ChatGroup) -> Vec<&'static str> {
    let mut d = Vec::new();
    macro_rules! field {
        ($f:ident) => {
            if w.$f != h.$f {
                d.push(stringify!($f));
            }
        };
    }
    field!(id);
    field!(display_name);
    field!(members);
    field!(created_at);
    field!(current_epoch);
    field!(last_op_digest);
    field!(pending_ops);
    field!(my_current_distribution_id);
    field!(member_distribution_ids);
    field!(device_distribution_ids);
    field!(skdm_device_recipients);
    field!(previous_member_distribution_ids);
    field!(sent_since_rotation);
    field!(last_rotated_at);
    field!(my_skdm_recipients);
    field!(pending_invitation);
    field!(recent_op_digests);
    field!(pq);
    d
}

/// What the database holds, by kind.
#[derive(Debug, Clone, uniffi::Record)]
pub struct StoredCounts {
    pub contacts: u32,
    pub groups: u32,
    /// Conversations with at least one message.
    pub conversations: u32,
    pub messages: u32,
    pub reactions: u32,
    pub outbox: u32,
}

struct DecodedLegacy {
    view: StateView,
    groups: Vec<pizzini_client_core::group::ChatGroup>,
    rows: u32,
}

/// The blobs of the interim persistence as typed values (the one decoder the import and its verification share).
fn decode_legacy(legacy: &LegacyState) -> Result<DecodedLegacy, PizziniError> {
    let mut view = StateView::default();
    for c in &legacy.contacts {
        view.contacts.push(contact_from_state(c.clone())?);
    }
    let mut groups = Vec::new();
    for g in &legacy.groups {
        groups.push(persist::decode_group(g).map_err(|e| invalid(e.0))?);
    }
    let mut rows = 0u32;
    for r in &legacy.rows {
        let decoded = persist::decode_rows(&r.blob).map_err(|e| invalid(e.0))?;
        rows += decoded.len() as u32;
        view.logs.push((r.scope.clone(), Some(pizzini_client_core::actions::ChatLog { rows: decoded })));
    }
    if !legacy.ledger.is_empty() {
        view.ledger = Some(persist::decode_ledger(&legacy.ledger).map_err(|e| invalid(e.0))?);
    }
    Ok(DecodedLegacy { view, groups, rows })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pizzini_client_core::actions::{Attachment, Reaction, Row, RowKind, Side};
    use pizzini_client_core::group::{ChatGroup, GroupMember, GroupRole, MemberStatus};
    use pizzini_client_core::ledger::{Ledger, Pending, PendingKind, Tombstone};
    use std::collections::{BTreeMap, BTreeSet};

    fn id33(b: u8) -> Vec<u8> {
        let mut v = vec![0x05];
        v.extend_from_slice(&[b; 32]);
        v
    }

    fn state_record(b: u8) -> ContactStateRecord {
        ContactStateRecord {
            identity: id33(b),
            blocked: b == 2,
            session_established: true,
            outbound_chain: pizzini_client_core::token::encode_chain(&pizzini_client_core::token::Chain {
                chain_id: [b; 16],
                seed: [b + 1; 32],
                length: 50,
                root: [b + 2; 32],
                next_index: 3,
                version: 0,
            }),
            peer_verify_key: vec![b; 33],
            last_bundle_served_at: Some(1_700_000_000.123_456),
            last_chain_served_at: None,
            ttl_seconds: 86_400,
            display_name: format!("Legacy {b}"),
            read_receipts: "on".into(),
        }
    }

    /// Rows as the interim persistence wrote them: ids of 24 hex digits, attachments with the two old fields only.
    fn legacy_rows(scope_group: bool) -> Vec<Row> {
        (1..=4u8)
            .map(|n| Row {
                id: format!("{:02x}", if scope_group { n + 16 } else { n }).repeat(12),
                side: if n % 2 == 0 { Side::Me } else { Side::Peer },
                kind: if n == 3 { RowKind::Attachment } else { RowKind::Text },
                text: format!("old {n}"),
                timestamp: 1_699_000_000.0 + f64::from(n),
                message_id: Some(vec![n; 16]),
                attachment: (n == 3).then(|| Attachment { attachment_id: vec![3; 16], sandbox_path: Some("a/b".into()), ..Attachment::default() }),
                sender_peer_id: scope_group.then(|| id33(1)),
                group_message_id: scope_group.then(|| vec![n; 16]),
                reactions: vec![Reaction { reactor: Vec::new(), emoji: "👍".into(), at: 1_699_000_100.0 }],
                ..Row::default()
            })
            .collect()
    }

    fn legacy_group() -> ChatGroup {
        let me: [u8; 33] = id33(1).try_into().unwrap();
        ChatGroup {
            id: [7; 16],
            display_name: "Old group".into(),
            members: vec![GroupMember { peer_id: me, display_name: "me".into(), role: GroupRole::Admin, joined_at_epoch: 0, status: MemberStatus::Active, added_by: None }],
            created_at: 1_698_000_000.000_7,
            current_epoch: 3,
            last_op_digest: [9; 32],
            pending_ops: Vec::new(),
            my_current_distribution_id: Some([5; 16]),
            member_distribution_ids: BTreeMap::new(),
            device_distribution_ids: BTreeMap::new(),
            skdm_device_recipients: BTreeSet::new(),
            previous_member_distribution_ids: BTreeMap::new(),
            sent_since_rotation: 1,
            last_rotated_at: 1_698_000_001.0,
            my_skdm_recipients: BTreeSet::new(),
            pending_invitation: false,
            recent_op_digests: BTreeMap::new(),
            undo: Default::default(),
            head_records: Default::default(),
            pq: false,
        }
    }

    fn legacy() -> LegacyState {
        let ledger = Ledger::from_parts(
            vec![Tombstone { scope: id33(1), reference: vec![1; 32], author: id33(1), expires_at: 1_700_500_000.0 }],
            vec![Pending { scope: id33(1), target: vec![2; 32], author: id33(1), kind: PendingKind::Edit, text: Some("x".into()), sent_at: 1_700_000_000.0, expires_at: 1_700_500_000.0 }],
        );
        LegacyState {
            snapshot: b"old libsignal snapshot".to_vec(),
            contacts: vec![state_record(1), state_record(2)],
            rows: vec![
                LegacyRows { scope: id33(1), blob: persist::encode_rows(&legacy_rows(false)) },
                LegacyRows { scope: vec![7; 16], blob: persist::encode_rows(&legacy_rows(true)) },
            ],
            groups: vec![persist::encode_group(&legacy_group())],
            ledger: persist::encode_ledger(&ledger),
        }
    }

    fn open(dir: &tempfile::TempDir) -> Arc<PizziniStorage> {
        PizziniStorage::open(dir.path().join("p.db").to_string_lossy().into_owned(), vec![5u8; 32]).unwrap()
    }

    #[test]
    fn the_interim_persistence_moves_into_the_database_once() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(&dir);
        assert_eq!(s.schema_version().unwrap(), 7);
        let r = s.import_legacy(legacy()).unwrap();
        assert!(r.imported);
        assert_eq!((r.contacts, r.groups, r.conversations, r.rows), (2, 1, 2, 8));
        // Everything is in the database, readable after a restart.
        drop(s);
        let s = open(&dir);
        let l = s.store.load_all().unwrap();
        assert_eq!(l.device_store.as_deref(), Some(&b"old libsignal snapshot"[..]));
        assert_eq!(l.contacts.len(), 2);
        assert!(l.contacts.iter().any(|c| c.identity == id33(2) && c.blocked));
        assert!(l.contacts.iter().all(|c| c.outbound_chain.is_some() && c.read_receipts == pizzini_client_core::messenger::ReadReceiptsMode::AlwaysOn));
        // Times are kept to the millisecond.
        let mut want = legacy_group();
        want.created_at = 1_698_000_000.001;
        assert_eq!(l.groups, vec![want]);
        assert_eq!(l.ledger.tombstones().len(), 1);
        assert_eq!(l.ledger.pending().len(), 1);
        let log = l.logs.iter().find(|(sc, _)| *sc == id33(1)).unwrap();
        let want = legacy_rows(false);
        assert_eq!(log.1.rows.len(), 4);
        for (got, old) in log.1.rows.iter().zip(&want) {
            assert_eq!(got.text, old.text);
            assert_eq!(got.timestamp, old.timestamp);
            assert_eq!(got.message_id, old.message_id);
            assert_eq!(got.reactions, old.reactions);
            assert_eq!(got.id, format!("{}00000000", old.id), "a 24 digit id gains four zero bytes");
        }
        assert_eq!(log.1.rows[2].attachment.as_ref().unwrap().sandbox_path.as_deref(), Some("a/b"));
        // The second call writes nothing.
        let before = s.store.with_db(|db| Ok(db.conn().total_changes())).unwrap();
        let again = s.import_legacy(legacy()).unwrap();
        assert!(!again.imported);
        assert_eq!(s.store.with_db(|db| Ok(db.conn().total_changes())).unwrap(), before);
    }

    #[test]
    fn a_verified_import_is_complete_and_a_changed_one_is_caught() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(&dir);
        assert!(s.import_legacy(legacy()).unwrap().imported);
        drop(s);
        // A fresh connection, as the host does it: what is on disk equals what went in.
        let s = open(&dir);
        let c = s.stored_counts().unwrap();
        assert_eq!((c.contacts, c.groups, c.conversations, c.messages, c.reactions, c.outbox), (2, 1, 2, 8, 8, 0));
        assert_eq!(s.verify_legacy(legacy()).unwrap(), Vec::<String>::new());
        assert_eq!(legacy_group_id(persist::encode_group(&legacy_group())).unwrap(), vec![7u8; 16]);
        assert!(legacy_group_id(vec![1, 2, 3]).is_err());
        // Another snapshot, another text, a lost row and another group are each reported, without the text itself.
        let mut other = legacy();
        other.snapshot = b"another snapshot".to_vec();
        assert!(s.verify_legacy(other).unwrap().iter().any(|m| m.contains("snapshot")));
        let mut other = legacy();
        let mut rows = legacy_rows(false);
        rows[1].text = "SECRET changed".into();
        other.rows[0].blob = persist::encode_rows(&rows);
        let bad = s.verify_legacy(other).unwrap();
        assert_eq!(bad, vec!["a row differs".to_string()]);
        let mut other = legacy();
        let mut rows = legacy_rows(false);
        rows.pop();
        other.rows[0].blob = persist::encode_rows(&rows);
        assert!(s.verify_legacy(other).unwrap().iter().any(|m| m.contains("rows stored")));
        let mut other = legacy();
        other.groups.clear();
        assert!(s.verify_legacy(other).unwrap().iter().any(|m| m.contains("groups")));
        // A database that was never imported fails the check.
        let empty = tempfile::tempdir().unwrap();
        let e = open(&empty);
        assert!(!e.verify_legacy(legacy()).unwrap().is_empty());
    }

    #[test]
    fn a_damaged_legacy_blob_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(&dir);
        let mut bad = legacy();
        bad.rows[1].blob.truncate(10);
        assert!(s.import_legacy(bad).is_err());
        let l = s.store.load_all().unwrap();
        assert!(l.contacts.is_empty() && l.groups.is_empty() && l.logs.is_empty() && l.device_store.is_none());
        assert!(s.meta_get(LEGACY_MARK.into()).unwrap().is_none(), "no mark: the import can be tried again");
        assert!(s.import_legacy(legacy()).unwrap().imported);
    }

    #[test]
    fn errors_map_to_typed_errors_and_the_key_is_checked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.db").to_string_lossy().into_owned();
        drop(PizziniStorage::open(path.clone(), vec![5u8; 32]).unwrap());
        assert!(matches!(PizziniStorage::open(path.clone(), vec![6u8; 32]), Err(PizziniError::StorageWrongKey)));
        assert!(matches!(PizziniStorage::open(path, vec![5u8; 31]), Err(PizziniError::InvalidArgument { .. })));
    }

    #[test]
    fn rekey_and_integrity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.db").to_string_lossy().into_owned();
        let s = PizziniStorage::open(path.clone(), vec![5u8; 32]).unwrap();
        assert!(s.integrity_ok().unwrap());
        s.rekey(vec![6u8; 32]).unwrap();
        drop(s);
        assert!(PizziniStorage::open(path.clone(), vec![5u8; 32]).is_err());
        assert!(PizziniStorage::open(path, vec![6u8; 32]).unwrap().integrity_ok().unwrap());
    }

    struct MemCounter(std::sync::Mutex<RollbackCounterRead>);

    impl RollbackCounterHost for MemCounter {
        fn load(&self) -> Result<RollbackCounterRead, HostError> {
            Ok(*self.0.lock().unwrap())
        }
        fn store(&self, generation: u64) -> Result<(), HostError> {
            *self.0.lock().unwrap() = RollbackCounterRead::Value { generation };
            Ok(())
        }
    }

    #[test]
    fn the_host_counter_follows_commits_and_a_rollback_comes_back_as_a_status() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.db").to_string_lossy().into_owned();
        let counter = Arc::new(MemCounter(std::sync::Mutex::new(RollbackCounterRead::Missing)));
        let s = PizziniStorage::open_guarded(path.clone(), vec![5u8; 32], counter.clone()).unwrap();
        assert_eq!(s.rollback_status().unwrap().verdict, RollbackVerdictRecord::Initialized);
        s.meta_put("a".into(), vec![1]).unwrap();
        let image = dir.path().join("image.db");
        s.store.with_db(|db| db.checkpoint_truncate()).unwrap();
        std::fs::copy(&path, &image).unwrap();
        s.meta_put("a".into(), vec![2]).unwrap();
        let RollbackCounterRead::Value { generation } = *counter.0.lock().unwrap() else { panic!("no value") };
        drop(s);
        std::fs::copy(&image, &path).unwrap();
        let _ = std::fs::remove_file(format!("{path}-wal"));
        let _ = std::fs::remove_file(format!("{path}-shm"));
        let s = PizziniStorage::open_guarded(path, vec![5u8; 32], counter.clone()).unwrap();
        let st = s.rollback_status().unwrap();
        assert_eq!(st.verdict, RollbackVerdictRecord::Regressed);
        assert_eq!(st.seen_generation, Some(generation));
        assert!(st.database_generation.unwrap() < generation);
        assert!(st.notice_pending && st.task_pending);
        s.rollback_task_done().unwrap();
        s.rollback_notice_seen().unwrap();
        let st = s.rollback_status().unwrap();
        assert!(!st.notice_pending && !st.task_pending);
    }
}
